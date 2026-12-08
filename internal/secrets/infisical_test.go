package secrets

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInfisicalGetSetAndRelogin(t *testing.T) {
	logins := 0
	token := "t1"
	var posted, patched map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/universal-auth/login" {
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in["clientId"] != "id" || in["clientSecret"] != "sec" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			logins++
			_, _ = io.WriteString(w, `{"accessToken":"`+token+`","expiresIn":3600}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"message":"token expired"}`)
			return
		}
		q := r.URL.Query()
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v3/secrets/raw/OIDC_CLIENT_ID":
			if q.Get("secretPath") != "/app" || q.Get("workspaceId") != "proj" || q.Get("environment") != "default" || q.Get("include_imports") != "false" {
				t.Errorf("query = %v", q)
			}
			_, _ = io.WriteString(w, `{"secret":{"secretKey":"OIDC_CLIENT_ID","secretValue":"abc"}}`)
		case "GET /api/v3/secrets/raw/OIDC_CLIENT_SECRET":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Secret not found"}`)
		case "POST /api/v3/secrets/raw/OIDC_CLIENT_SECRET":
			_ = json.NewDecoder(r.Body).Decode(&posted)
		case "PATCH /api/v3/secrets/raw/OIDC_CLIENT_ID":
			_ = json.NewDecoder(r.Body).Decode(&patched)
		case "POST /api/v3/secrets/raw/MISSING_FOLDER":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Folder with path '/nope' not found"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	s := NewInfisical(InfisicalOptions{URL: srv.URL + "/", ClientID: "id", ClientSecret: "sec", ProjectID: "proj", Environment: "default", TagIDs: []string{"tag"}})
	ctx := context.Background()

	if v, ok, err := s.Get(ctx, "/app", "OIDC_CLIENT_ID"); err != nil || !ok || v != "abc" {
		t.Fatalf("v=%q ok=%v err=%v", v, ok, err)
	}
	if _, ok, err := s.Get(ctx, "/app", "OIDC_CLIENT_SECRET"); err != nil || ok {
		t.Fatalf("missing: ok=%v err=%v", ok, err)
	}
	if err := s.Set(ctx, "/app", "OIDC_CLIENT_SECRET", "v", false); err != nil {
		t.Fatal(err)
	}
	if posted["secretValue"] != "v" || posted["secretPath"] != "/app" || posted["type"] != "shared" || posted["tagIds"] == nil {
		t.Errorf("posted = %v", posted)
	}

	// The token is rotated server-side: the next call signs in again.
	token = "t2"
	if err := s.Set(ctx, "/app", "OIDC_CLIENT_ID", "new", true); err != nil {
		t.Fatal(err)
	}
	if patched["secretValue"] != "new" || patched["tagIds"] != nil || logins != 2 {
		t.Errorf("patched=%v logins=%d", patched, logins)
	}

	err := s.Set(ctx, "/nope", "MISSING_FOLDER", "v", false)
	if err == nil || !strings.Contains(err.Error(), "Folder with path") || strings.Contains(err.Error(), `"v"`) {
		t.Errorf("err = %v", err)
	}

	bad := NewInfisical(InfisicalOptions{URL: srv.URL, ClientID: "id", ClientSecret: "wrong"})
	if err := bad.Ping(ctx); err == nil {
		t.Error("expected sign-in error")
	}
}
