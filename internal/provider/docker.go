// Package provider turns Docker labels and configuration files into desired
// OIDC client definitions.
package provider

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/events"
	"github.com/docker/docker/api/types/filters"

	"github.com/sebastianfs82/authwatcher/internal/spec"
)

// composeProjectLabel is set by Docker Compose on every container.
const composeProjectLabel = "com.docker.compose.project"

// DockerAPI is the subset of the Docker client the provider uses.
type DockerAPI interface {
	ContainerList(ctx context.Context, opts container.ListOptions) ([]container.Summary, error)
	Events(ctx context.Context, opts events.ListOptions) (<-chan events.Message, <-chan error)
}

// Defaults apply to every definition that does not set the value itself.
type Defaults struct {
	Groups []string
	PKCE   bool
	// SecretStore is true when a secret store is configured. Containers then
	// publish their client ID and secret unless they set <prefix>.secret=false.
	SecretStore     bool
	ClientIDKey     string
	ClientSecretKey string
}

// Docker reads client definitions from the labels of running containers.
type Docker struct {
	api      DockerAPI
	prefix   string // label prefix without the dot, e.g. "pocketid"
	defaults Defaults
	logger   *slog.Logger
}

// NewDocker creates a Docker label provider.
func NewDocker(api DockerAPI, prefix string, defaults Defaults, logger *slog.Logger) *Docker {
	return &Docker{api: api, prefix: prefix, defaults: defaults, logger: logger}
}

func (d *Docker) label(name string) string { return d.prefix + "." + name }

// Load returns the clients of all running containers with <prefix>.enabled=true.
// Containers with invalid labels are logged and skipped; the error is only set
// when Docker itself cannot be queried, so that the caller does not mistake an
// unreachable daemon for "every container stopped".
func (d *Docker) Load(ctx context.Context) ([]spec.Client, error) {
	containers, err := d.api.ContainerList(ctx, container.ListOptions{
		Filters: filters.NewArgs(filters.Arg("label", d.label("enabled"))),
	})
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}

	var clients []spec.Client
	for _, c := range containers {
		if c.State != container.StateRunning {
			continue
		}
		name := containerName(c)
		cl, enabled, err := d.FromLabels(name, c.Labels)
		if err != nil {
			d.logger.Error("invalid labels, container skipped", "container", name, "error", err)
			continue
		}
		if enabled {
			clients = append(clients, *cl)
		}
	}
	slices.SortFunc(clients, func(a, b spec.Client) int { return strings.Compare(a.Origin, b.Origin) })
	return clients, nil
}

// FromLabels builds a client definition from a container's labels. enabled is
// false when <prefix>.enabled is not true.
func (d *Docker) FromLabels(containerName string, labels map[string]string) (cl *spec.Client, enabled bool, err error) {
	get := func(k string) string { return strings.TrimSpace(labels[d.label(k)]) }
	boolean := func(k string, fallback bool) (bool, error) {
		v := get(k)
		if v == "" {
			return fallback, nil
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, fmt.Errorf("invalid %s value %q", d.label(k), v)
		}
		return b, nil
	}

	if on, err := boolean("enabled", false); err != nil || !on {
		return nil, false, err
	}

	cl = &spec.Client{
		Name:               get("name"),
		ClientID:           get("client-id"),
		Description:        get("description"),
		CallbackURLs:       spec.SplitList(get("callback-urls")),
		LogoutCallbackURLs: spec.SplitList(get("logout-callback-urls")),
		LaunchURL:          get("launch-url"),
		Groups:             d.defaults.Groups,
		Source:             spec.SourceDocker,
		Origin:             containerName,
	}
	if cl.Name == "" {
		cl.Name = containerName
	}
	if v, ok := labels[d.label("groups")]; ok {
		cl.Groups = spec.SplitList(v)
	}
	if cl.Public, err = boolean("public", false); err != nil {
		return nil, true, err
	}
	if cl.PKCE, err = boolean("pkce", d.defaults.PKCE); err != nil {
		return nil, true, err
	}
	if cl.Reauthenticate, err = boolean("reauthenticate", false); err != nil {
		return nil, true, err
	}
	if cl.GroupRestricted, err = boolean("group-restricted", len(cl.Groups) > 0); err != nil {
		return nil, true, err
	}

	publish, err := boolean("secret", d.defaults.SecretStore)
	if err != nil {
		return nil, true, err
	}
	if publish {
		if !d.defaults.SecretStore {
			return nil, true, fmt.Errorf("%s is true but no secret store is configured", d.label("secret"))
		}
		path := get("secret.path")
		if path == "" {
			project := strings.TrimSpace(labels[composeProjectLabel])
			if project == "" {
				project = containerName
			}
			path = "/" + project
		}
		cl.Secret = &spec.SecretTarget{
			Path:            path,
			ClientIDKey:     or(get("secret.client-id-key"), d.defaults.ClientIDKey),
			ClientSecretKey: or(get("secret.client-secret-key"), d.defaults.ClientSecretKey),
		}
	} else {
		for _, k := range []string{"secret.path", "secret.client-id-key", "secret.client-secret-key"} {
			if get(k) != "" {
				return nil, true, fmt.Errorf("%s is set but the secret is not published (%s=false or no secret store)", d.label(k), d.label("secret"))
			}
		}
	}

	if err := cl.Validate(); err != nil {
		return nil, true, err
	}
	return cl, true, nil
}

// Watch calls trigger whenever a labelled container starts, stops or is
// removed. It reconnects with back-off until ctx ends.
func (d *Docker) Watch(ctx context.Context, trigger func(reason string)) {
	f := filters.NewArgs(
		filters.Arg("type", string(events.ContainerEventType)),
		filters.Arg("label", d.label("enabled")),
		filters.Arg("event", string(events.ActionStart)),
		filters.Arg("event", string(events.ActionDie)),
		filters.Arg("event", string(events.ActionDestroy)),
	)
	for attempt := 0; ctx.Err() == nil; attempt++ {
		eventCh, errCh := d.api.Events(ctx, events.ListOptions{Filters: f})
		if attempt > 0 {
			// Events may have been missed while disconnected.
			trigger("docker events reconnected")
		}
		err := d.consume(ctx, eventCh, errCh, trigger, func() { attempt = 0 })
		if ctx.Err() != nil {
			return
		}
		delay := min(time.Duration(1<<min(attempt, 6))*time.Second, time.Minute)
		d.logger.Error("docker event stream lost, reconnecting", "error", err, "delay", delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (d *Docker) consume(ctx context.Context, eventCh <-chan events.Message, errCh <-chan error, trigger func(string), connected func()) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errCh:
			return err
		case ev, ok := <-eventCh:
			if !ok {
				return fmt.Errorf("event stream closed")
			}
			connected()
			name := ev.Actor.Attributes["name"]
			d.logger.Debug("container event", "action", ev.Action, "container", name)
			trigger(fmt.Sprintf("container %s %s", name, ev.Action))
		}
	}
}

func containerName(c container.Summary) string {
	if len(c.Names) > 0 {
		return strings.TrimPrefix(c.Names[0], "/")
	}
	if len(c.ID) > 12 {
		return c.ID[:12]
	}
	return c.ID
}

func or(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}
