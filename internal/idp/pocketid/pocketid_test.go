package pocketid

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/sebastianfs82/authwatcher/internal/idp"
)

const storedClient = `{
  "id": "c1", "name": "Old", "description": "", "hasLogo": true, "hasDarkLogo": false,
  "launchURL": null, "requiresReauthentication": false, "clientType": "confidential",
  "callbackURLs": ["https://old/cb"], "logoutCallbackURLs": [],
  "backchannelLogoutURL": "https://app/bcl", "isPublic": false, "pkceEnabled": false,
  "requiresPushedAuthorizationRequests": true, "skipConsent": true,
  "credentials": {"federatedIdentities": [{"issuer": "https://ci", "replayProtection": false}], "secrets": [{"id": "s1", "isActive": true}]},
  "isGroupRestricted": true, "accessTokenDurationMinutes": 15, "refreshTokenDurationMinutes": 4320,
  "allowedUserGroups": [{"id": "g1", "name": "owner"}]
}`

func TestUpdateKeepsUnmanagedFields(t *testing.T) {
	var put map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/oidc/clients/c1":
			_, _ = io.WriteString(w, storedClient)
		case "PUT /api/oidc/clients/c1":
			_ = json.NewDecoder(r.Body).Decode(&put)
			_, _ = io.WriteString(w, storedClient)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "key")
	err := c.UpdateClient(context.Background(), idp.Client{
		ID: "c1", Name: "New", Description: "[authwatcher:docker]",
		CallbackURLs: []string{"https://new/cb"}, LaunchURL: "https://new", PKCE: true, GroupRestricted: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{
		"name": "New", "description": "[authwatcher:docker]", "launchURL": "https://new", "pkceEnabled": true,
		"backchannelLogoutURL": "https://app/bcl", "skipConsent": true, "requiresPushedAuthorizationRequests": true,
		"accessTokenDurationMinutes": float64(15), "refreshTokenDurationMinutes": float64(4320),
	} {
		if put[k] != want {
			t.Errorf("%s = %v, want %v", k, put[k], want)
		}
	}
	for _, k := range []string{"id", "allowedUserGroups", "hasLogo", "clientType"} {
		if _, ok := put[k]; ok {
			t.Errorf("read-only field %s was sent", k)
		}
	}
	cred := put["credentials"].(map[string]any)
	if _, ok := cred["secrets"]; ok || len(cred["federatedIdentities"].([]any)) != 1 {
		t.Errorf("credentials = %v", cred)
	}
}

func TestListCreateAndErrors(t *testing.T) {
	var created map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /api/oidc/clients":
			if r.URL.Query().Get("pagination[page]") == "1" {
				_, _ = io.WriteString(w, `{"data":[`+storedClient+`],"pagination":{"totalPages":2}}`)
			} else {
				_, _ = io.WriteString(w, `{"data":[{"id":"c2","name":"Two","launchURL":"https://two","allowedUserGroups":[]}],"pagination":{"totalPages":2}}`)
			}
		case "POST /api/oidc/clients":
			_ = json.NewDecoder(r.Body).Decode(&created)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"wanted","name":"App","callbackURLs":["https://a/cb"],"createdSecret":{"id":"s","secret":"generated"}}`)
		case "POST /api/oidc/clients/wanted/secrets":
			_, _ = io.WriteString(w, `{"id":"s2","secret":"another"}`)
		case "PUT /api/oidc/clients/wanted/allowed-user-groups":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"Invalid group"}`)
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
	if created["id"] != "wanted" || created["launchURL"] != nil || created["logoutCallbackURLs"] == nil {
		t.Errorf("create body = %v", created)
	}

	if s, err := c.CreateSecret(ctx, "wanted"); err != nil || s != "another" {
		t.Errorf("secret=%q err=%v", s, err)
	}
	if err := c.SetGroups(ctx, "wanted", nil); err == nil || err.Error() == "" {
		t.Error("expected error")
	}
	if err := c.DeleteClient(ctx, "missing"); !errors.Is(err, idp.ErrNotFound) {
		t.Errorf("err = %v", err)
	}
}
