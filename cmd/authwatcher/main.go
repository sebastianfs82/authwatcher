package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	dockerclient "github.com/docker/docker/client"

	"github.com/sebastianfs82/authwatcher/internal/config"
	"github.com/sebastianfs82/authwatcher/internal/idp"
	"github.com/sebastianfs82/authwatcher/internal/idp/pocketid"
	"github.com/sebastianfs82/authwatcher/internal/provider"
	"github.com/sebastianfs82/authwatcher/internal/reconciler"
	"github.com/sebastianfs82/authwatcher/internal/secrets"
	"github.com/sebastianfs82/authwatcher/internal/spec"
	"github.com/sebastianfs82/authwatcher/internal/watcher"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load configuration", "error", err)
		os.Exit(1)
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(cfg.LogLevel)); err != nil {
		logger.Warn("unknown LOG_LEVEL, using info", "value", cfg.LogLevel)
		level = slog.LevelInfo
	}
	logger = slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level}))

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var ip idp.Provider = pocketid.New(cfg.PocketIDURL, cfg.PocketIDAPIKey)

	var store secrets.Store
	if cfg.SecretStore == config.StoreInfisical {
		store = secrets.NewInfisical(secrets.InfisicalOptions{
			URL:          cfg.InfisicalURL,
			ClientID:     cfg.InfisicalClientID,
			ClientSecret: cfg.InfisicalClientSecret,
			ProjectID:    cfg.InfisicalProjectID,
			Environment:  cfg.InfisicalEnvironment,
			TagIDs:       cfg.InfisicalTagIDs,
		})
	}

	defaults := provider.Defaults{
		Groups:          cfg.DefaultGroups,
		PKCE:            cfg.DefaultPKCE,
		SecretStore:     store != nil,
		ClientIDKey:     cfg.SecretClientIDKey,
		ClientSecretKey: cfg.SecretClientSecretKey,
	}
	providers := map[string]watcher.Provider{}
	watch := map[string]bool{}
	var docker *dockerclient.Client
	if cfg.DockerEnabled {
		// DOCKER_HOST selects a socket proxy; the default is the Unix socket.
		docker, err = dockerclient.NewClientWithOpts(dockerclient.FromEnv, dockerclient.WithAPIVersionNegotiation())
		if err != nil {
			logger.Error("failed to create Docker client", "error", err)
			os.Exit(1)
		}
		defer func() { _ = docker.Close() }()
		providers[spec.SourceDocker] = provider.NewDocker(docker, cfg.LabelPrefix, defaults, logger.With("provider", "docker"))
		watch[spec.SourceDocker] = true
	}
	if cfg.ConfigPath != "" {
		providers[spec.SourceFile] = provider.NewFile(cfg.ConfigPath, defaults, cfg.PollInterval, logger.With("provider", "file"))
		watch[spec.SourceFile] = cfg.WatchConfig
	}

	rec := reconciler.New(ip, store, reconciler.Options{
		AdoptExisting: cfg.AdoptExisting,
		StopAction:    cfg.StopAction,
		DryRun:        cfg.DryRun,
	}, logger)
	w := watcher.New(providers, watch, rec, cfg.ReconcileInterval, cfg.Debounce, logger)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", healthHandler(docker, ip, store, w))
	srv := &http.Server{Addr: cfg.HealthAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("health server error", "error", err)
		}
	}()
	defer func() { _ = srv.Shutdown(context.Background()) }()

	logger.Info("authwatcher started",
		"version", version,
		"provider", ip.Kind(),
		"provider_url", cfg.PocketIDURL,
		"secret_store", cfg.SecretStore,
		"docker", cfg.DockerEnabled,
		"config_path", cfg.ConfigPath,
		"label_prefix", cfg.LabelPrefix,
		"default_groups", cfg.DefaultGroups,
		"adopt_existing", cfg.AdoptExisting,
		"stop_action", cfg.StopAction,
		"dry_run", cfg.DryRun,
	)
	w.Run(ctx)
	logger.Info("authwatcher shutting down")
}

// healthHandler reports 200 when Docker (if used), the identity provider and
// the secret store (if used) answer and the last reconciliation could read
// the identity provider. Problems with single definitions are listed but do
// not make the check fail.
func healthHandler(docker *dockerclient.Client, ip idp.Provider, store secrets.Store, w *watcher.Watcher) http.HandlerFunc {
	type result struct {
		Docker      string         `json:"docker,omitempty"`
		Provider    string         `json:"provider"`
		SecretStore string         `json:"secret_store,omitempty"`
		Status      watcher.Status `json:"reconcile"`
	}
	return func(rw http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()

		res := result{Provider: "ok", Status: w.Status()}
		healthy := true
		check := func(field *string, err error) {
			*field = "ok"
			if err != nil {
				*field = err.Error()
				healthy = false
			}
		}
		if docker != nil {
			_, err := docker.Ping(ctx)
			check(&res.Docker, err)
		}
		check(&res.Provider, ip.Ping(ctx))
		if store != nil {
			check(&res.SecretStore, store.Ping(ctx))
		}
		if res.Status.LastError != "" {
			healthy = false
		}

		rw.Header().Set("Content-Type", "application/json")
		if healthy {
			rw.WriteHeader(http.StatusOK)
		} else {
			rw.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(rw).Encode(res)
	}
}
