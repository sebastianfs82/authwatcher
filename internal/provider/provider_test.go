package provider

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/events"

	"github.com/sebastianfs82/authwatcher/internal/spec"
)

var logger = slog.New(slog.NewTextHandler(io.Discard, nil))

var defaults = Defaults{Groups: []string{"owner"}, PKCE: true, SecretStore: true, ClientIDKey: "OIDC_CLIENT_ID", ClientSecretKey: "OIDC_CLIENT_SECRET"}

func labels(kv ...string) map[string]string {
	m := map[string]string{"pocketid.enabled": "true", "com.docker.compose.project": "mealie"}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

func TestLabelsDefaults(t *testing.T) {
	d := NewDocker(nil, "pocketid", defaults, logger)
	c, on, err := d.FromLabels("mealie", labels("pocketid.name", "Mealie", "pocketid.callback-urls", "https://m/login"))
	if err != nil || !on {
		t.Fatalf("err=%v on=%v", err, on)
	}
	if c.Name != "Mealie" || !c.PKCE || !c.GroupRestricted || !slices.Equal(c.Groups, []string{"owner"}) || c.Public {
		t.Errorf("client = %+v", c)
	}
	if c.Secret == nil || *c.Secret != (spec.SecretTarget{Path: "/mealie", ClientIDKey: "OIDC_CLIENT_ID", ClientSecretKey: "OIDC_CLIENT_SECRET"}) {
		t.Errorf("secret = %+v", c.Secret)
	}
}

func TestLabelsFull(t *testing.T) {
	d := NewDocker(nil, "pocketid", defaults, logger)
	c, _, err := d.FromLabels("traefik", labels(
		"pocketid.client-id", "traefik",
		"pocketid.callback-urls", "https://a/cb, https://b/cb",
		"pocketid.logout-callback-urls", "https://a/cb",
		"pocketid.launch-url", "https://a",
		"pocketid.pkce", "false",
		"pocketid.reauthenticate", "true",
		"pocketid.groups", "owner,family",
		"pocketid.secret.path", "/proxy",
		"pocketid.secret.client-secret-key", "TRAEFIK_SECRET",
		"pocketid.description", "Dashboard",
	))
	if err != nil {
		t.Fatal(err)
	}
	if c.ClientID != "traefik" || c.PKCE || !c.Reauthenticate || len(c.CallbackURLs) != 2 || c.LaunchURL != "https://a" || c.Description != "Dashboard" {
		t.Errorf("client = %+v", c)
	}
	if !slices.Equal(c.Groups, []string{"owner", "family"}) || c.Secret.Path != "/proxy" || c.Secret.ClientSecretKey != "TRAEFIK_SECRET" || c.Secret.ClientIDKey != "OIDC_CLIENT_ID" {
		t.Errorf("client = %+v secret=%+v", c, c.Secret)
	}
}

func TestLabelsUnrestrictedAndNoSecret(t *testing.T) {
	d := NewDocker(nil, "pocketid", defaults, logger)
	c, _, err := d.FromLabels("pulse", labels("pocketid.callback-urls", "https://p/cb", "pocketid.group-restricted", "false", "pocketid.secret", "false"))
	if err != nil || c.GroupRestricted || c.Secret != nil {
		t.Fatalf("client=%+v err=%v", c, err)
	}
	// Without a secret store, nothing is published by default.
	noStore := defaults
	noStore.SecretStore = false
	c, _, err = NewDocker(nil, "pocketid", noStore, logger).FromLabels("pulse", labels("pocketid.callback-urls", "https://p/cb"))
	if err != nil || c.Secret != nil {
		t.Fatalf("client=%+v err=%v", c, err)
	}
}

func TestLabelsErrors(t *testing.T) {
	noStore := defaults
	noStore.SecretStore = false
	for name, tc := range map[string]struct {
		d      Defaults
		labels map[string]string
	}{
		"no callback":         {defaults, labels()},
		"bad bool":            {defaults, labels("pocketid.callback-urls", "https://a/cb", "pocketid.pkce", "maybe")},
		"restricted no group": {defaults, labels("pocketid.callback-urls", "https://a/cb", "pocketid.groups", "", "pocketid.group-restricted", "true")},
		"bad client id":       {defaults, labels("pocketid.callback-urls", "https://a/cb", "pocketid.client-id", "a b")},
		"long name":           {defaults, labels("pocketid.callback-urls", "https://a/cb", "pocketid.name", "123456789012345678901234567890123456789012345678901")},
		"bad url":             {defaults, labels("pocketid.callback-urls", "not a url")},
		"bad launch":          {defaults, labels("pocketid.callback-urls", "https://a/cb", "pocketid.launch-url", "ftp://x")},
		"secret no store":     {noStore, labels("pocketid.callback-urls", "https://a/cb", "pocketid.secret", "true")},
		"path without secret": {defaults, labels("pocketid.callback-urls", "https://a/cb", "pocketid.secret", "false", "pocketid.secret.path", "/x")},
		"relative path":       {defaults, labels("pocketid.callback-urls", "https://a/cb", "pocketid.secret.path", "x")},
	} {
		if _, _, err := NewDocker(nil, "pocketid", tc.d, logger).FromLabels("c", tc.labels); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, on, err := NewDocker(nil, "pocketid", defaults, logger).FromLabels("c", map[string]string{"pocketid.enabled": "false"}); on || err != nil {
		t.Errorf("disabled: on=%v err=%v", on, err)
	}
}

func TestCustomSchemeAndWildcardCallbacks(t *testing.T) {
	c, _, err := NewDocker(nil, "pocketid", defaults, logger).FromLabels("books", labels("pocketid.callback-urls", "https://books/cb,bookorbit://oauth2-callback,https://*.example.com/cb"))
	if err != nil || len(c.CallbackURLs) != 3 {
		t.Fatalf("client=%+v err=%v", c, err)
	}
}

type fakeDocker struct{ list []container.Summary }

func (f fakeDocker) ContainerList(context.Context, container.ListOptions) ([]container.Summary, error) {
	return f.list, nil
}

func (f fakeDocker) Events(context.Context, events.ListOptions) (<-chan events.Message, <-chan error) {
	return nil, nil
}

func TestDockerLoadSkipsInvalidAndStopped(t *testing.T) {
	d := NewDocker(fakeDocker{list: []container.Summary{
		{Names: []string{"/b"}, State: container.StateRunning, Labels: labels("pocketid.callback-urls", "https://b/cb")},
		{Names: []string{"/a"}, State: container.StateRunning, Labels: labels("pocketid.callback-urls", "https://a/cb")},
		{Names: []string{"/bad"}, State: container.StateRunning, Labels: labels()},
		{Names: []string{"/stopped"}, State: container.StateExited, Labels: labels("pocketid.callback-urls", "https://s/cb")},
	}}, "pocketid", defaults, logger)
	got, err := d.Load(context.Background())
	if err != nil || len(got) != 2 || got[0].Origin != "a" || got[1].Origin != "b" {
		t.Fatalf("got=%+v err=%v", got, err)
	}
}

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFileProvider(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GITEA_HOST", "git.example.com")
	write(t, dir, "clients.yml", `
clients:
  Gitea:
    callback_urls: ['https://{{ env "GITEA_HOST" }}/user/oauth2/Pocket%20ID/callback']
    launch_url: https://git.example.com/login
    pkce: false
    secret:
      path: /gitea
  Beszel:
    callback_urls: [https://monitor/cb]
    group_restricted: false
  Off:
    enabled: false
    callback_urls: [https://off/cb]
`)
	write(t, dir, "notes.txt", "ignored")
	got, err := NewFile(dir, defaults, 0, logger).Load(context.Background())
	if err != nil || len(got) != 2 {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	b, g := got[0], got[1]
	if b.Name != "Beszel" || b.GroupRestricted || b.Secret != nil || !b.PKCE {
		t.Errorf("beszel = %+v", b)
	}
	if g.CallbackURLs[0] != "https://git.example.com/user/oauth2/Pocket%20ID/callback" || g.PKCE || g.Secret.Path != "/gitea" || g.Secret.ClientSecretKey != "OIDC_CLIENT_SECRET" || g.Source != spec.SourceFile {
		t.Errorf("gitea = %+v secret=%+v", g, g.Secret)
	}
}

func TestFileProviderErrors(t *testing.T) {
	for name, content := range map[string]string{
		"unknown field": "clients:\n  A:\n    callback_urls: [https://a/cb]\n    colour: red\n",
		"missing env":   "clients:\n  A:\n    callback_urls: ['{{ env \"NOPE_NOT_SET\" }}']\n",
		"invalid":       "clients:\n  A:\n    callback_urls: []\n",
	} {
		dir := t.TempDir()
		write(t, dir, "c.yml", content)
		if _, err := NewFile(dir, defaults, 0, logger).Load(context.Background()); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	dir := t.TempDir()
	write(t, dir, "a.yml", "clients:\n  A:\n    callback_urls: [https://a/cb]\n")
	write(t, dir, "b.yml", "clients:\n  A:\n    callback_urls: [https://a/cb]\n")
	if _, err := NewFile(dir, defaults, 0, logger).Load(context.Background()); err == nil {
		t.Error("duplicate: expected error")
	}
	noStore := defaults
	noStore.SecretStore = false
	dir = t.TempDir()
	write(t, dir, "a.yml", "clients:\n  A:\n    callback_urls: [https://a/cb]\n    secret: {path: /a}\n")
	if _, err := NewFile(dir, noStore, 0, logger).Load(context.Background()); err == nil {
		t.Error("secret without store: expected error")
	}
}

func TestPollDetectsChanges(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.yml", "clients: {}\n")
	f := NewFile(dir, defaults, 20*time.Millisecond, logger)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan string, 4)
	go f.poll(ctx, func(r string) { got <- r })
	time.Sleep(50 * time.Millisecond)
	write(t, dir, "b.yml", "clients: {}\n")
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("change not detected")
	}
}
