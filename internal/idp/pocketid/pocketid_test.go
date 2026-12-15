package pocketid

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/sebastianfs82/authwatcher/internal/idp"
)

const storedClient = `{
  "id": "c1", "name": "Old", "notes": "", "hasLogo": true, "hasDarkLogo": false,
  "launchURL": null, "requiresReauthentication": false, "clientType": "standard",
  "callbackURLs": ["https://old/cb"], "logoutCallbackURLs": [],
  "backchannelLogoutURL": "https://app/bcl", "isPublic": false, "pkceEnabled": false,
  "requiresPushedAuthorizationRequests": true, "skipConsent": true, "disabled": false,
  "credentials": {"federatedIdentities": [{"issuer": "https://ci", "replayProtection": false}], "secrets": [{"id": "s1", "isActive": true}]},
  "isGroupRestricted": true, "accessTokenDurationMinutes": 15, "refreshTokenDurationMinutes": 4320,
  "allowedUserGroups": [{"id": "g1", "name": "owner"}]
}`

func TestUpdateSendsMergePatchOfManagedFields(t *testing.T) {
	var patch map[string]any
	var contentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "PATCH /api/admin/clients/c1":
			contentType = r.Header.Get("Content-Type")
			_ = json.NewDecoder(r.Body).Decode(&patch)
			_, _ = io.WriteString(w, storedClient)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "key")
	err := c.UpdateClient(context.Background(), idp.Client{
		ID: "c1", Name: "New", Description: "[authwatcher:docker]",
		CallbackURLs: []string{"https://new/cb"}, PKCE: true, GroupRestricted: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "application/merge-patch+json" {
		t.Errorf("Content-Type = %q", contentType)
	}
	for k, want := range map[string]any{
		"name": "New", "notes": "[authwatcher:docker]", "pkceEnabled": true, "isGroupRestricted": true,
	} {
		if patch[k] != want {
			t.Errorf("%s = %v, want %v", k, patch[k], want)
		}
	}
	// An empty launch URL is sent as null, which removes it in a merge patch
	if v, ok := patch["launchURL"]; !ok || v != nil {
		t.Errorf("launchURL = %v (present %v), want null", v, ok)
	}
	// Unmanaged fields stay out of the patch, so Pocket ID keeps them
	for _, k := range []string{"id", "description", "allowedUserGroups", "hasLogo", "clientType", "credentials",
		"backchannelLogoutURL", "skipConsent", "disabled", "accessTokenDurationMinutes"} {
		if _, ok := patch[k]; ok {
			t.Errorf("unmanaged field %s was sent", k)
		}
	}
}

func TestListCreateAndErrors(t *testing.T) {
	var created map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/admin/clients":
			if r.URL.Query().Get("pagination[page]") == "1" {
				_, _ = io.WriteString(w, `{"data":[`+storedClient+`],"pagination":{"totalPages":2}}`)
			} else {
				_, _ = io.WriteString(w, `{"data":[{"id":"c2","name":"Two","launchURL":"https://two","allowedUserGroups":[]}],"pagination":{"totalPages":2}}`)
			}
		case "POST /api/admin/clients":
			_ = json.NewDecoder(r.Body).Decode(&created)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"wanted","name":"App","callbackURLs":["https://a/cb"],"createdSecret":{"id":"s","secret":"generated"}}`)
		case "POST /api/admin/clients/wanted/secrets":
			_, _ = io.WriteString(w, `{"id":"s2","secret":"another"}`)
		case "PUT /api/admin/clients/wanted/allowed-user-groups":
			w.WriteHeader(http.StatusBadRequest)
			w.Header().Set("Content-Type", "application/problem+json")
			_, _ = io.WriteString(w, `{"type":"about:blank","title":"Bad Request","status":400,"detail":"Invalid group","code":"invalid_input"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "key")
	ctx := context.Background()

	clients, err := c.ListClients(ctx)
	if err != nil || len(clients) != 2 {
		t.Fatalf("clients=%v err=%v", clients, err)
	}
	if !slices.Equal(clients[0].GroupIDs, []string{"g1"}) || clients[1].LaunchURL != "https://two" || clients[1].CallbackURLs == nil {
		t.Errorf("clients = %+v", clients)
	}

	got, secret, err := c.CreateClient(ctx, idp.Client{ID: "wanted", Name: "App", CallbackURLs: []string{"https://a/cb"}, Public: false})
	if err != nil || got.ID != "wanted" || secret != "generated" {
		t.Fatalf("got=%+v secret=%q err=%v", got, secret, err)
	}
	if created["id"] != "wanted" || created["launchURL"] != nil || created["logoutCallbackURLs"] == nil || created["notes"] != "" {
		t.Errorf("create body = %v", created)
	}

	if s, err := c.CreateSecret(ctx, "wanted"); err != nil || s != "another" {
		t.Errorf("secret=%q err=%v", s, err)
	}
	if err := c.SetGroups(ctx, "wanted", nil); err == nil || !strings.Contains(err.Error(), "Invalid group") {
		t.Errorf("err = %v, want the problem detail", err)
	}
	if err := c.DeleteClient(ctx, "missing"); !errors.Is(err, idp.ErrNotFound) {
		t.Errorf("err = %v", err)
	}
}
