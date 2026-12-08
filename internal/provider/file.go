package provider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/template"
	"time"

	"github.com/fsnotify/fsnotify"
	"gopkg.in/yaml.v3"

	"github.com/sebastianfs82/authwatcher/internal/spec"
)

// fileDoc is the schema of a configuration file:
//
//	clients:
//	  Gitea:
//	    callback_urls: [https://git.example.com/user/oauth2/Pocket%20ID/callback]
//	    launch_url: https://git.example.com/user/oauth2/Pocket%20ID/redirect
//	    pkce: false
//	    secret:
//	      path: /gitea
type fileDoc struct {
	Clients map[string]fileClient `yaml:"clients"`
}

type fileClient struct {
	ClientID           string      `yaml:"client_id"`
	Description        string      `yaml:"description"`
	CallbackURLs       []string    `yaml:"callback_urls"`
	LogoutCallbackURLs []string    `yaml:"logout_callback_urls"`
	LaunchURL          string      `yaml:"launch_url"`
	Public             bool        `yaml:"public"`
	PKCE               *bool       `yaml:"pkce"`
	Reauthenticate     bool        `yaml:"reauthenticate"`
	Groups             *[]string   `yaml:"groups"`
	GroupRestricted    *bool       `yaml:"group_restricted"`
	Secret             *fileSecret `yaml:"secret"`
	Enabled            *bool       `yaml:"enabled"`
}

type fileSecret struct {
	Path            string `yaml:"path"`
	ClientIDKey     string `yaml:"client_id_key"`
	ClientSecretKey string `yaml:"client_secret_key"`
}

// File reads client definitions from a file or from every *.yml, *.yaml and
// *.json file in a directory (not recursive), like Traefik's file provider.
type File struct {
	path         string
	defaults     Defaults
	pollInterval time.Duration
	logger       *slog.Logger
}

// NewFile creates a file provider for path. pollInterval is used when the
// files cannot be watched with inotify; 0 disables polling.
func NewFile(path string, defaults Defaults, pollInterval time.Duration, logger *slog.Logger) *File {
	return &File{path: path, defaults: defaults, pollInterval: pollInterval, logger: logger}
}

// Load parses all files. Any error makes the whole result unusable: a file
// that fails to parse must not read as "all its clients were removed".
func (f *File) Load(_ context.Context) ([]spec.Client, error) {
	files, err := f.files()
	if err != nil {
		return nil, err
	}
	var clients []spec.Client
	seen := map[string]string{}
	for _, path := range files {
		got, err := LoadFile(path, f.defaults)
		if err != nil {
			return nil, err
		}
		for _, c := range got {
			if other, dup := seen[c.Name]; dup {
				return nil, fmt.Errorf("client %q is defined in both %s and %s", c.Name, other, path)
			}
			seen[c.Name] = path
			clients = append(clients, c)
		}
	}
	return clients, nil
}

func (f *File) files() ([]string, error) {
	info, err := os.Stat(f.path)
	if err != nil {
		return nil, fmt.Errorf("config path: %w", err)
	}
	if !info.IsDir() {
		return []string{f.path}, nil
	}
	entries, err := os.ReadDir(f.path)
	if err != nil {
		return nil, fmt.Errorf("config path: %w", err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || !isConfigFile(e.Name()) {
			continue
		}
		out = append(out, filepath.Join(f.path, e.Name()))
	}
	slices.Sort(out)
	return out, nil
}

func isConfigFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".yml", ".yaml", ".json":
		return true
	}
	return false
}

// LoadFile parses one configuration file. The file is first rendered as a Go
// template, which offers {{ env "NAME" }}, {{ envOr "NAME" "fallback" }} and
// {{ file "/path" }}. Unlike Docker labels, a client from a file publishes its
// client ID and secret only when it has a secret block.
func LoadFile(path string, defaults Defaults) ([]spec.Client, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rendered, err := render(path, raw)
	if err != nil {
		return nil, err
	}

	var doc fileDoc
	dec := yaml.NewDecoder(bytes.NewReader(rendered))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) { // an empty file is valid
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	base := filepath.Base(path)
	var clients []spec.Client
	for _, name := range slices.Sorted(maps.Keys(doc.Clients)) {
		fc := doc.Clients[name]
		if fc.Enabled != nil && !*fc.Enabled {
			continue
		}
		c := spec.Client{
			Name:               name,
			ClientID:           fc.ClientID,
			Description:        fc.Description,
			CallbackURLs:       fc.CallbackURLs,
			LogoutCallbackURLs: fc.LogoutCallbackURLs,
			LaunchURL:          fc.LaunchURL,
			Public:             fc.Public,
			PKCE:               defaults.PKCE,
			Reauthenticate:     fc.Reauthenticate,
			Groups:             defaults.Groups,
			Source:             spec.SourceFile,
			Origin:             base,
		}
		if fc.PKCE != nil {
			c.PKCE = *fc.PKCE
		}
		if fc.Groups != nil {
			c.Groups = *fc.Groups
		}
		c.GroupRestricted = len(c.Groups) > 0
		if fc.GroupRestricted != nil {
			c.GroupRestricted = *fc.GroupRestricted
		}
		if fc.Secret != nil {
			if !defaults.SecretStore {
				return nil, fmt.Errorf("%s: client %q has a secret block but no secret store is configured", path, name)
			}
			c.Secret = &spec.SecretTarget{
				Path:            fc.Secret.Path,
				ClientIDKey:     or(fc.Secret.ClientIDKey, defaults.ClientIDKey),
				ClientSecretKey: or(fc.Secret.ClientSecretKey, defaults.ClientSecretKey),
			}
		}
		if err := c.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		clients = append(clients, c)
	}
	return clients, nil
}

func render(path string, raw []byte) ([]byte, error) {
	tmpl, err := template.New(filepath.Base(path)).
		Option("missingkey=error").
		Funcs(template.FuncMap{
			"env": func(name string) (string, error) {
				v, ok := os.LookupEnv(name)
				if !ok {
					return "", fmt.Errorf("environment variable %s is not set", name)
				}
				return v, nil
			},
			"envOr": func(name, fallback string) string {
				if v, ok := os.LookupEnv(name); ok {
					return v
				}
				return fallback
			},
			"file": func(name string) (string, error) {
				b, err := os.ReadFile(name)
				if err != nil {
					return "", err
				}
				return strings.TrimRight(string(b), "\r\n"), nil
			},
		}).
		Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: template: %w", path, err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, nil); err != nil {
		return nil, fmt.Errorf("%s: template: %w", path, err)
	}
	return buf.Bytes(), nil
}

// Watch calls trigger when a configuration file changes. It watches the
// directory rather than the files, so that editors and git, which replace a
// file instead of writing it in place, are noticed too.
//
// When inotify is not available (the host's fs.inotify.max_user_instances is
// used up, or a network filesystem), it logs one warning and polls the files'
// names, sizes and modification times every pollInterval instead.
func (f *File) Watch(ctx context.Context, trigger func(reason string)) {
	dir := f.path
	if info, err := os.Stat(f.path); err == nil && !info.IsDir() {
		dir = filepath.Dir(f.path)
	}
	err := f.watchDir(ctx, dir, trigger)
	if ctx.Err() != nil {
		return
	}
	if f.pollInterval <= 0 {
		f.logger.Warn("cannot watch configuration, changes are picked up by the periodic reconciliation only",
			"path", dir, "error", err)
		return
	}
	f.logger.Warn("cannot watch configuration with inotify, polling instead",
		"path", dir, "interval", f.pollInterval, "error", err)
	trigger("config watch switched to polling") // changes may have been missed
	f.poll(ctx, trigger)
}

// poll calls trigger whenever the fingerprint of the configuration changes.
func (f *File) poll(ctx context.Context, trigger func(string)) {
	t := time.NewTicker(f.pollInterval)
	defer t.Stop()
	last := f.fingerprint()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if fp := f.fingerprint(); fp != last {
				last = fp
				trigger("config changed (poll)")
			}
		}
	}
}

// fingerprint summarizes the configuration files: their names, sizes and
// modification times, or the error that prevents listing them.
func (f *File) fingerprint() string {
	files, err := f.files()
	if err != nil {
		return "error: " + err.Error()
	}
	var b strings.Builder
	for _, p := range files {
		info, err := os.Stat(p)
		if err != nil {
			fmt.Fprintf(&b, "%s:error;", p)
			continue
		}
		fmt.Fprintf(&b, "%s:%d:%d;", p, info.Size(), info.ModTime().UnixNano())
	}
	return b.String()
}

func (f *File) watchDir(ctx context.Context, dir string, trigger func(string)) error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer func() { _ = w.Close() }()
	if err := w.Add(dir); err != nil {
		return err
	}
	f.logger.Info("watching configuration", "path", dir)
	for {
		select {
		case <-ctx.Done():
			return nil
		case err, ok := <-w.Errors:
			if !ok {
				return errors.New("watcher closed")
			}
			return err
		case ev, ok := <-w.Events:
			if !ok {
				return errors.New("watcher closed")
			}
			if ev.Op == fsnotify.Chmod {
				continue
			}
			if dir != f.path && ev.Name != f.path {
				continue // single-file mode: ignore siblings
			}
			if dir == f.path && !isConfigFile(ev.Name) {
				continue
			}
			trigger("config changed: " + filepath.Base(ev.Name))
		}
	}
}
