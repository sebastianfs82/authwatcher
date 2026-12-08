package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// InfisicalOptions configure the Infisical store.
type InfisicalOptions struct {
	URL string // e.g. https://app.infisical.com
	// ClientID and ClientSecret of a machine identity with Universal Auth that
	// may read and write secrets in the project (role "member" or higher).
	ClientID     string
	ClientSecret string
	ProjectID    string
	Environment  string // environment slug, e.g. "prod"
	// TagIDs are attached to the secrets authwatcher creates.
	TagIDs []string
}

// Infisical stores secrets in an Infisical project through its REST API.
type Infisical struct {
	opts InfisicalOptions
	http *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

// NewInfisical creates an Infisical store.
func NewInfisical(opts InfisicalOptions) *Infisical {
	opts.URL = strings.TrimRight(opts.URL, "/")
	return &Infisical{opts: opts, http: &http.Client{Timeout: 30 * time.Second}}
}

var _ Store = (*Infisical)(nil)

// Kind implements Store.
func (s *Infisical) Kind() string { return "infisical" }

// Ping signs in, which checks the URL and the credentials.
func (s *Infisical) Ping(ctx context.Context) error {
	_, err := s.accessToken(ctx, false)
	return err
}

// Get implements Store. Imported secrets are ignored: only a key stored in
// the folder itself counts.
func (s *Infisical) Get(ctx context.Context, path, key string) (string, bool, error) {
	q := url.Values{
		"workspaceId":            {s.opts.ProjectID},
		"environment":            {s.opts.Environment},
		"secretPath":             {path},
		"type":                   {"shared"},
		"include_imports":        {"false"},
		"expandSecretReferences": {"false"},
	}
	var out struct {
		Secret struct {
			SecretValue string `json:"secretValue"`
		} `json:"secret"`
	}
	status, err := s.do(ctx, http.MethodGet, "/api/v3/secrets/raw/"+url.PathEscape(key)+"?"+q.Encode(), nil, &out)
	if status == http.StatusNotFound {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("infisical: read %s%s: %w", folder(path), key, err)
	}
	return out.Secret.SecretValue, out.Secret.SecretValue != "", nil
}

// Set implements Store.
func (s *Infisical) Set(ctx context.Context, path, key, value string, exists bool) error {
	body := map[string]any{
		"workspaceId": s.opts.ProjectID,
		"environment": s.opts.Environment,
		"secretPath":  path,
		"secretValue": value,
		"type":        "shared",
	}
	method := http.MethodPatch
	if !exists {
		method = http.MethodPost
		if len(s.opts.TagIDs) > 0 {
			body["tagIds"] = s.opts.TagIDs
		}
	}
	if _, err := s.do(ctx, method, "/api/v3/secrets/raw/"+url.PathEscape(key), body, nil); err != nil {
		return fmt.Errorf("infisical: write %s%s: %w", folder(path), key, err)
	}
	return nil
}

func folder(path string) string {
	if strings.HasSuffix(path, "/") {
		return path
	}
	return path + "/"
}

// accessToken returns a cached token, signing in when there is none, it is
// about to expire, or renew is set.
func (s *Infisical) accessToken(ctx context.Context, renew bool) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !renew && s.token != "" && time.Now().Before(s.expires) {
		return s.token, nil
	}
	body, _ := json.Marshal(map[string]string{"clientId": s.opts.ClientID, "clientSecret": s.opts.ClientSecret})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.opts.URL+"/api/v1/auth/universal-auth/login", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("infisical: sign-in: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	payload, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("infisical: sign-in: HTTP %d: %s", resp.StatusCode, errorMessage(payload))
	}
	var out struct {
		AccessToken string `json:"accessToken"`
		ExpiresIn   int64  `json:"expiresIn"`
	}
	if err := json.Unmarshal(payload, &out); err != nil || out.AccessToken == "" {
		return "", errors.New("infisical: sign-in: response has no access token")
	}
	ttl := time.Duration(out.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	s.token = out.AccessToken
	s.expires = time.Now().Add(ttl * 9 / 10)
	return s.token, nil
}

// do sends an authenticated request, signing in again once on HTTP 401.
func (s *Infisical) do(ctx context.Context, method, path string, in, out any) (int, error) {
	var raw []byte
	if in != nil {
		var err error
		if raw, err = json.Marshal(in); err != nil {
			return 0, err
		}
	}
	for attempt := 0; ; attempt++ {
		token, err := s.accessToken(ctx, attempt > 0)
		if err != nil {
			return 0, err
		}
		var body io.Reader
		if raw != nil {
			body = bytes.NewReader(raw)
		}
		req, err := http.NewRequestWithContext(ctx, method, s.opts.URL+path, body)
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if raw != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := s.http.Do(req)
		if err != nil {
			return 0, err
		}
		payload, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		if err != nil {
			return resp.StatusCode, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, errorMessage(payload))
		}
		if out != nil && len(payload) > 0 {
			if err := json.Unmarshal(payload, out); err != nil {
				return resp.StatusCode, fmt.Errorf("decode response: %w", err)
			}
		}
		return resp.StatusCode, nil
	}
}

// errorMessage extracts Infisical's error message. Error responses never
// contain secret values.
func errorMessage(payload []byte) string {
	var e struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	if json.Unmarshal(payload, &e) == nil {
		if e.Message != "" {
			return e.Message
		}
		if e.Error != "" {
			return e.Error
		}
	}
	s := strings.TrimSpace(string(payload))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}
