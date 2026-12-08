package reconciler

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/sebastianfs82/authwatcher/internal/idp"
	"github.com/sebastianfs82/authwatcher/internal/spec"
)

var logger = slog.New(slog.NewTextHandler(io.Discard, nil))

func docker(name string, mod ...func(*spec.Client)) spec.Client {
	c := spec.Client{
		Name:            name,
		CallbackURLs:    []string{"https://" + strings.ToLower(name) + ".example.com/cb"},
		PKCE:            true,
		GroupRestricted: true,
		Groups:          []string{"owner"},
		Secret:          &spec.SecretTarget{Path: "/" + strings.ToLower(name), ClientIDKey: "OIDC_CLIENT_ID", ClientSecretKey: "OIDC_CLIENT_SECRET"},
		Source:          spec.SourceDocker,
		Origin:          strings.ToLower(name),
	}
	for _, m := range mod {
		m(&c)
	}
	return c
}

func complete() map[string]bool {
	return map[string]bool{spec.SourceDocker: true, spec.SourceFile: true}
}

func run(t *testing.T, r *Reconciler, clients ...spec.Client) *Result {
	t.Helper()
	res, err := r.Reconcile(context.Background(), Desired{Clients: clients, Complete: complete()})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestCreatePublishesIDAndSecret(t *testing.T) {
	f, s := newFakeIDP("owner"), newFakeStore()
	r := New(f, s, Options{AdoptExisting: true}, logger)

	res := run(t, r, docker("Mealie"))
	if len(res.Problems) > 0 {
		t.Fatal(res.Problems)
	}
	c := f.clients["id-1"]
	if c == nil || c.Name != "Mealie" || c.Description != "[authwatcher:docker]" || !slices.Equal(c.GroupIDs, []string{"g-owner"}) || !c.GroupRestricted {
		t.Fatalf("client = %+v", c)
	}
	if s.values["/mealie/OIDC_CLIENT_ID"] != "id-1" || s.values["/mealie/OIDC_CLIENT_SECRET"] != "created-secret-id-1" {
		t.Fatalf("store = %v", s.values)
	}

	// A second run changes nothing.
	f.calls, s.writes = nil, nil
	if res := run(t, r, docker("Mealie")); res.Changes != 0 || len(f.calls) != 0 || len(s.writes) != 0 {
		t.Fatalf("second run: changes=%d calls=%v writes=%v", res.Changes, f.calls, s.writes)
	}
}

func TestAdoptKeepsIDAndSecretAndPreservesUnrestricted(t *testing.T) {
	f, s := newFakeIDP("owner"), newFakeStore()
	f.add(idp.Client{ID: "tf-1", Name: "Mealie", CallbackURLs: []string{"https://mealie.example.com/cb"}, GroupRestricted: false, GroupIDs: []string{"g-owner"}})
	s.values["/mealie/OIDC_CLIENT_ID"] = "tf-1"
	s.values["/mealie/OIDC_CLIENT_SECRET"] = "terraform-secret"
	r := New(f, s, Options{AdoptExisting: true}, logger)

	def := docker("Mealie", func(c *spec.Client) { c.GroupRestricted = false; c.PKCE = false })
	res := run(t, r, def)
	if len(res.Problems) > 0 {
		t.Fatal(res.Problems)
	}
	if !slices.Equal(f.calls, []string{"update Mealie"}) {
		t.Fatalf("calls = %v (only the marker should change)", f.calls)
	}
	if f.clients["tf-1"].Description != "[authwatcher:docker]" || len(s.writes) != 0 || len(f.secrets["tf-1"]) != 0 {
		t.Fatalf("client=%+v writes=%v", f.clients["tf-1"], s.writes)
	}
}

func TestAdoptDisabled(t *testing.T) {
	f := newFakeIDP("owner")
	f.add(idp.Client{ID: "x", Name: "Mealie", CallbackURLs: []string{"https://mealie.example.com/cb"}})
	r := New(f, nil, Options{AdoptExisting: false}, logger)
	res := run(t, r, docker("Mealie"))
	if len(res.Problems) != 1 || len(f.calls) != 0 {
		t.Fatalf("problems=%v calls=%v", res.Problems, f.calls)
	}
}

func TestUpdateFieldsAndGroups(t *testing.T) {
	f := newFakeIDP("owner", "family")
	f.add(idp.Client{ID: "a", Name: "App", Description: "[authwatcher:docker]", CallbackURLs: []string{"https://old/cb"}, PKCE: true, GroupRestricted: true, GroupIDs: []string{"g-owner"}})
	r := New(f, nil, Options{}, logger)
	run(t, r, docker("App", func(c *spec.Client) { c.Groups = []string{"owner", "family"}; c.Secret = nil }))
	c := f.clients["a"]
	if c.CallbackURLs[0] != "https://app.example.com/cb" || !slices.Equal(c.GroupIDs, []string{"g-owner", "g-family"}) {
		t.Fatalf("client = %+v", c)
	}
}

func TestMissingSecretIsGeneratedExistingIsKept(t *testing.T) {
	f, s := newFakeIDP("owner"), newFakeStore()
	f.add(idp.Client{ID: "a", Name: "App", Description: "[authwatcher:docker]", CallbackURLs: []string{"https://app.example.com/cb"}, PKCE: true, GroupRestricted: true, GroupIDs: []string{"g-owner"}})
	s.values["/app/OIDC_CLIENT_ID"] = "a"
	r := New(f, s, Options{}, logger)

	run(t, r, docker("App"))
	if s.values["/app/OIDC_CLIENT_SECRET"] != "secret-a-1" {
		t.Fatalf("store = %v", s.values)
	}
	run(t, r, docker("App"))
	if len(f.secrets["a"]) != 1 {
		t.Fatalf("secret regenerated: %v", f.secrets["a"])
	}
}

func TestStaleSecretOfAnotherClientIsReplaced(t *testing.T) {
	f, s := newFakeIDP("owner"), newFakeStore()
	s.values["/app/OIDC_CLIENT_ID"] = "deleted-client"
	s.values["/app/OIDC_CLIENT_SECRET"] = "old"
	f.add(idp.Client{ID: "a", Name: "App", Description: "[authwatcher:docker]", CallbackURLs: []string{"https://app.example.com/cb"}, PKCE: true, GroupRestricted: true, GroupIDs: []string{"g-owner"}})
	r := New(f, s, Options{}, logger)
	run(t, r, docker("App"))
	if s.values["/app/OIDC_CLIENT_ID"] != "a" || s.values["/app/OIDC_CLIENT_SECRET"] != "secret-a-1" {
		t.Fatalf("store = %v", s.values)
	}
}

func TestPublicClientGetsNoSecret(t *testing.T) {
	f, s := newFakeIDP("owner"), newFakeStore()
	r := New(f, s, Options{}, logger)
	run(t, r, docker("Spa", func(c *spec.Client) { c.Public = true }))
	if _, ok := s.values["/spa/OIDC_CLIENT_SECRET"]; ok || s.values["/spa/OIDC_CLIENT_ID"] == "" || len(f.secrets) != 0 {
		t.Fatalf("store = %v secrets=%v", s.values, f.secrets)
	}
}

func TestStoppedContainerIsDisabledAndRestored(t *testing.T) {
	f := newFakeIDP("owner")
	f.add(idp.Client{ID: "a", Name: "App", Description: "[authwatcher:docker]", CallbackURLs: []string{"https://app.example.com/cb"}, PKCE: true, GroupRestricted: false})
	r := New(f, nil, Options{StopAction: StopDisable}, logger)

	run(t, r) // container gone
	if c := f.clients["a"]; !c.GroupRestricted || len(c.GroupIDs) != 0 {
		t.Fatalf("not disabled: %+v", c)
	}
	f.calls = nil
	run(t, r) // already disabled: nothing to do
	if len(f.calls) != 0 {
		t.Fatalf("calls = %v", f.calls)
	}
	run(t, r, docker("App", func(c *spec.Client) { c.GroupRestricted = false; c.Secret = nil }))
	if c := f.clients["a"]; c.GroupRestricted {
		t.Fatalf("not restored: %+v", c)
	}
}

func TestStopKeepAndUnmanagedAndIncomplete(t *testing.T) {
	f := newFakeIDP("owner")
	f.add(idp.Client{ID: "a", Name: "App", Description: "[authwatcher:docker]", CallbackURLs: []string{"x:/cb"}})
	f.add(idp.Client{ID: "b", Name: "Manual", CallbackURLs: []string{"x:/cb"}})
	run(t, New(f, nil, Options{StopAction: StopKeep}, logger))
	if len(f.calls) != 0 {
		t.Fatalf("keep: calls = %v", f.calls)
	}
	r := New(f, nil, Options{StopAction: StopDisable}, logger)
	if _, err := r.Reconcile(context.Background(), Desired{Complete: map[string]bool{}}); err != nil || len(f.calls) != 0 {
		t.Fatalf("incomplete source: err=%v calls=%v", err, f.calls)
	}
}

func TestFileClientRemovedIsDeleted(t *testing.T) {
	f := newFakeIDP("owner")
	f.add(idp.Client{ID: "a", Name: "Gitea", Description: "[authwatcher:file]", CallbackURLs: []string{"x:/cb"}})
	r := New(f, nil, Options{}, logger)
	run(t, r)
	if _, ok := f.clients["a"]; ok {
		t.Fatal("not deleted")
	}
}

func TestProblemsDoNotOrphan(t *testing.T) {
	f := newFakeIDP("owner")
	f.add(idp.Client{ID: "a", Name: "App", Description: "[authwatcher:docker]", CallbackURLs: []string{"https://app.example.com/cb"}, GroupRestricted: true, GroupIDs: []string{"g-owner"}})
	r := New(f, nil, Options{StopAction: StopDisable}, logger)
	res := run(t, r, docker("App", func(c *spec.Client) { c.Groups = []string{"nope"}; c.Secret = nil }))
	if len(res.Problems) != 1 || len(f.calls) != 0 {
		t.Fatalf("problems=%v calls=%v", res.Problems, f.calls)
	}

	// Duplicate definitions: both ignored, the existing client left alone.
	res = run(t, r, docker("App"), docker("App", func(c *spec.Client) { c.Source = spec.SourceFile }))
	if len(res.Problems) != 1 || len(f.calls) != 0 {
		t.Fatalf("problems=%v calls=%v", res.Problems, f.calls)
	}
}

func TestRequestedClientIDAndConflict(t *testing.T) {
	f := newFakeIDP("owner")
	r := New(f, nil, Options{}, logger)
	run(t, r, docker("App", func(c *spec.Client) { c.ClientID = "app"; c.Secret = nil }))
	if _, ok := f.clients["app"]; !ok {
		t.Fatalf("clients = %v", f.clients)
	}
	res := run(t, r, docker("App", func(c *spec.Client) { c.ClientID = "other"; c.Secret = nil }))
	if len(res.Problems) != 1 {
		t.Fatalf("problems = %v", res.Problems)
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	f, s := newFakeIDP("owner"), newFakeStore()
	f.add(idp.Client{ID: "a", Name: "Old", Description: "[authwatcher:file]", CallbackURLs: []string{"x:/cb"}})
	r := New(f, s, Options{DryRun: true}, logger)
	res := run(t, r, docker("New"))
	if res.Changes == 0 || len(f.calls) != 0 || len(s.writes) != 0 {
		t.Fatalf("changes=%d calls=%v writes=%v", res.Changes, f.calls, s.writes)
	}
}

func TestStoreFailureIsAProblem(t *testing.T) {
	f, s := newFakeIDP("owner"), newFakeStore()
	s.failOn = "/app/OIDC_CLIENT_SECRET"
	res := run(t, New(f, s, Options{}, logger), docker("App"))
	if len(res.Problems) != 1 {
		t.Fatalf("problems = %v", res.Problems)
	}
}
