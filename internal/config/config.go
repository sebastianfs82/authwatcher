// Package config reads the runtime configuration from environment variables.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sebastianfs82/authwatcher/internal/reconciler"
	"github.com/sebastianfs82/authwatcher/internal/spec"
)

// Identity providers authwatcher can configure.
const ProviderPocketID = "pocketid"

// Secret stores authwatcher can publish client IDs and secrets to.
const (
	StoreNone      = "none"
	StoreInfisical = "infisical"
)

// Config holds all runtime configuration.
type Config struct {
	// Provider is the identity provider; only "pocketid" for now.
	Provider string
	// PocketIDURL is the base URL of Pocket ID, e.g. http://pocketid:1411.
	PocketIDURL    string
	PocketIDAPIKey string

	// SecretStore is "infisical" or "none".
	SecretStore           string
	InfisicalURL          string
	InfisicalClientID     string
	InfisicalClientSecret string
	InfisicalProjectID    string
	InfisicalEnvironment  string
	InfisicalTagIDs       []string
	SecretClientIDKey     string
	SecretClientSecretKey string

	// DockerEnabled turns the Docker label provider on.
	DockerEnabled bool
	// LabelPrefix is the prefix of all Docker labels, without the dot.
	LabelPrefix string

	// ConfigPath is a file or a directory of *.yml/*.yaml/*.json files with
	// client definitions. Empty disables the file provider.
	ConfigPath   string
	WatchConfig  bool
	PollInterval time.Duration

	// DefaultGroups are allowed to sign in with clients that name no groups.
	DefaultGroups []string
	// DefaultPKCE is used by clients that do not say whether they use PKCE.
	DefaultPKCE bool

	AdoptExisting bool
	StopAction    string
	DryRun        bool

	ReconcileInterval time.Duration
	Debounce          time.Duration
	HealthAddr        string
	LogLevel          string
}

// Load reads and validates the configuration.
func Load() (*Config, error) {
	var errs []string
	fail := func(err error) {
		if err != nil {
			errs = append(errs, err.Error())
		}
	}

	cfg := &Config{
		Provider:              strings.ToLower(getEnv("PROVIDER", ProviderPocketID)),
		PocketIDURL:           strings.TrimRight(getEnv("POCKETID_URL", ""), "/"),
		InfisicalURL:          strings.TrimRight(getEnv("INFISICAL_URL", ""), "/"),
		InfisicalClientID:     getEnv("INFISICAL_CLIENT_ID", ""),
		InfisicalProjectID:    getEnv("INFISICAL_PROJECT_ID", ""),
		InfisicalEnvironment:  getEnv("INFISICAL_ENVIRONMENT", ""),
		InfisicalTagIDs:       spec.SplitList(getEnv("INFISICAL_TAG_IDS", "")),
		SecretClientIDKey:     getEnv("SECRET_CLIENT_ID_KEY", "OIDC_CLIENT_ID"),
		SecretClientSecretKey: getEnv("SECRET_CLIENT_SECRET_KEY", "OIDC_CLIENT_SECRET"),
		ConfigPath:            getEnv("CONFIG_PATH", ""),
		DefaultGroups:         spec.SplitList(getEnv("DEFAULT_GROUPS", "")),
		StopAction:            strings.ToLower(getEnv("STOP_ACTION", reconciler.StopDisable)),
		HealthAddr:            getEnv("HEALTH_ADDR", ":8080"),
		LogLevel:              getEnv("LOG_LEVEL", "info"),
	}

	var err error
	cfg.PocketIDAPIKey, err = getSecret("POCKETID_API_KEY")
	fail(err)
	cfg.InfisicalClientSecret, err = getSecret("INFISICAL_CLIENT_SECRET")
	fail(err)

	defaultStore := StoreNone
	if cfg.InfisicalURL != "" {
		defaultStore = StoreInfisical
	}
	cfg.SecretStore = strings.ToLower(getEnv("SECRET_STORE", defaultStore))
	// Labels are named after the identity provider (pocketid.*, later authentik.*),
	// so that containers can carry labels for several watchers side by side.
	cfg.LabelPrefix = strings.TrimSuffix(getEnv("LABEL_PREFIX", cfg.Provider), ".")

	cfg.DockerEnabled, err = getBool("DOCKER_ENABLED", true)
	fail(err)
	cfg.WatchConfig, err = getBool("WATCH_CONFIG", true)
	fail(err)
	cfg.DefaultPKCE, err = getBool("DEFAULT_PKCE", true)
	fail(err)
	cfg.AdoptExisting, err = getBool("ADOPT_EXISTING", true)
	fail(err)
	cfg.DryRun, err = getBool("DRY_RUN", false)
	fail(err)
	cfg.ReconcileInterval, err = getDuration("RECONCILE_INTERVAL", 5*time.Minute)
	fail(err)
	cfg.Debounce, err = getDuration("DEBOUNCE", 2*time.Second)
	fail(err)
	cfg.PollInterval, err = getDuration("WATCH_POLL_INTERVAL", 5*time.Second)
	fail(err)

	switch cfg.Provider {
	case ProviderPocketID:
		if cfg.PocketIDURL == "" {
			errs = append(errs, "POCKETID_URL is required")
		}
		if cfg.PocketIDAPIKey == "" {
			errs = append(errs, "POCKETID_API_KEY or POCKETID_API_KEY_FILE is required")
		}
	default:
		errs = append(errs, fmt.Sprintf("PROVIDER %q is not supported (pocketid)", cfg.Provider))
	}

	switch cfg.SecretStore {
	case StoreNone:
	case StoreInfisical:
		for k, v := range map[string]string{
			"INFISICAL_URL":       cfg.InfisicalURL,
			"INFISICAL_CLIENT_ID": cfg.InfisicalClientID,
			"INFISICAL_CLIENT_SECRET or INFISICAL_CLIENT_SECRET_FILE": cfg.InfisicalClientSecret,
			"INFISICAL_PROJECT_ID":  cfg.InfisicalProjectID,
			"INFISICAL_ENVIRONMENT": cfg.InfisicalEnvironment,
		} {
			if v == "" {
				errs = append(errs, k+" is required for SECRET_STORE=infisical")
			}
		}
	default:
		errs = append(errs, fmt.Sprintf("SECRET_STORE %q is not supported (infisical, none)", cfg.SecretStore))
	}

	switch cfg.StopAction {
	case reconciler.StopDisable, reconciler.StopKeep:
	default:
		errs = append(errs, fmt.Sprintf("STOP_ACTION %q is not supported (disable, keep)", cfg.StopAction))
	}
	if !cfg.DockerEnabled && cfg.ConfigPath == "" {
		errs = append(errs, "nothing to watch: DOCKER_ENABLED is false and CONFIG_PATH is empty")
	}
	if cfg.LabelPrefix == "" {
		errs = append(errs, "LABEL_PREFIX must not be empty")
	}
	if cfg.SecretClientIDKey == "" || cfg.SecretClientSecretKey == "" || cfg.SecretClientIDKey == cfg.SecretClientSecretKey {
		errs = append(errs, "SECRET_CLIENT_ID_KEY and SECRET_CLIENT_SECRET_KEY must be set and differ")
	}
	if cfg.Debounce < 0 {
		errs = append(errs, "DEBOUNCE must not be negative")
	}
	if cfg.PollInterval < 0 {
		errs = append(errs, "WATCH_POLL_INTERVAL must not be negative")
	}

	if len(errs) > 0 {
		return nil, fmt.Errorf("invalid configuration: %s", strings.Join(errs, "; "))
	}
	return cfg, nil
}

// getEnv returns the variable, or fallback when it is unset or empty: Docker
// Compose sets an unset ${VAR} to "".
func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// getSecret reads KEY, or the file named by KEY_FILE (Docker secrets style).
func getSecret(key string) (string, error) {
	if path := os.Getenv(key + "_FILE"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", key, err)
		}
		return strings.TrimRight(string(data), "\r\n"), nil
	}
	return os.Getenv(key), nil
}

func getBool(key string, fallback bool) (bool, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback, fmt.Errorf("%s: invalid boolean %q", key, v)
	}
	return b, nil
}

func getDuration(key string, fallback time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback, fmt.Errorf("%s: invalid duration %q", key, v)
	}
	return d, nil
}
