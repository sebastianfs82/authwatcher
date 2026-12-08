// Package pocketid implements idp.Provider for Pocket ID (v2.19 or later)
// through its REST API and an API key.
package pocketid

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
	"time"

	"github.com/sebastianfs82/authwatcher/internal/idp"
)

// Client talks to the Pocket ID API.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

// New creates a client for the Pocket ID instance at baseURL, e.g.
// http://pocketid:1411. The API key needs the scopes oidc-clients:read,
// oidc-clients:write and groups:read.
func New(baseURL, apiKey string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		http:    &http.Client{Timeout: 30 * time.Second},
	}
}

var _ idp.Provider = (*Client)(nil)

// Kind implements idp.Provider.
func (c *Client) Kind() string { return "pocketid" }

// Ping checks that Pocket ID answers and accepts the API key.
func (c *Client) Ping(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, "/api/user-groups?pagination%5Blimit%5D=1", nil, nil)
}

// apiClient is the client as the API returns it. Fields authwatcher does not
// manage are kept in raw so that an update can send them back unchanged:
// Pocket ID's PUT replaces the whole client.
type apiClient struct {
	ID                       string   `json:"id"`
	Name                     string   `json:"name"`
	Description              string   `json:"description"`
	CallbackURLs             []string `json:"callbackURLs"`
	LogoutCallbackURLs       []string `json:"logoutCallbackURLs"`
	LaunchURL                *string  `json:"launchURL"`
	IsPublic                 bool     `json:"isPublic"`
	PkceEnabled              bool     `json:"pkceEnabled"`
	RequiresReauthentication bool     `json:"requiresReauthentication"`
	IsGroupRestricted        bool     `json:"isGroupRestricted"`
	AllowedUserGroups        []struct {
		ID string `json:"id"`
	} `json:"allowedUserGroups"`
}

func (a apiClient) toIDP() idp.Client {
	out := idp.Client{
		ID:                 a.ID,
		Name:               a.Name,
		Description:        a.Description,
		CallbackURLs:       nonNil(a.CallbackURLs),
		LogoutCallbackURLs: nonNil(a.LogoutCallbackURLs),
		Public:             a.IsPublic,
		PKCE:               a.PkceEnabled,
		Reauthenticate:     a.RequiresReauthentication,
		GroupRestricted:    a.IsGroupRestricted,
		GroupIDs:           []string{},
	}
	if a.LaunchURL != nil {
		out.LaunchURL = *a.LaunchURL
	}
	for _, g := range a.AllowedUserGroups {
		out.GroupIDs = append(out.GroupIDs, g.ID)
	}
	return out
}

type page[T any] struct {
	Data       []T `json:"data"`
	Pagination struct {
		TotalPages int `json:"totalPages"`
	} `json:"pagination"`
}

func list[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var out []T
	for p := 1; ; p++ {
		var pg page[T]
		q := url.Values{"pagination[page]": {fmt.Sprint(p)}, "pagination[limit]": {"100"}}
		if err := c.do(ctx, http.MethodGet, path+"?"+q.Encode(), nil, &pg); err != nil {
			return nil, err
		}
		out = append(out, pg.Data...)
		if p >= pg.Pagination.TotalPages || p >= 1000 {
			return out, nil
		}
	}
}

// ListClients implements idp.Provider.
func (c *Client) ListClients(ctx context.Context) ([]idp.Client, error) {
	items, err := list[apiClient](ctx, c, "/api/oidc/clients")
	if err != nil {
		return nil, fmt.Errorf("list clients: %w", err)
	}
	out := make([]idp.Client, 0, len(items))
	for _, a := range items {
		out = append(out, a.toIDP())
	}
	return out, nil
}

// ListGroups implements idp.Provider.
func (c *Client) ListGroups(ctx context.Context) ([]idp.Group, error) {
	items, err := list[struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}](ctx, c, "/api/user-groups")
	if err != nil {
		return nil, fmt.Errorf("list groups: %w", err)
	}
	out := make([]idp.Group, 0, len(items))
	for _, g := range items {
		out = append(out, idp.Group{ID: g.ID, Name: g.Name})
	}
	return out, nil
}

// managedFields writes the fields authwatcher manages into body, the JSON
// object sent to Pocket ID.
func managedFields(body map[string]any, ic idp.Client) {
	body["name"] = ic.Name
	body["description"] = ic.Description
	body["callbackURLs"] = nonNil(ic.CallbackURLs)
	body["logoutCallbackURLs"] = nonNil(ic.LogoutCallbackURLs)
	if ic.LaunchURL == "" {
		body["launchURL"] = nil
	} else {
		body["launchURL"] = ic.LaunchURL
	}
	body["isPublic"] = ic.Public
	body["pkceEnabled"] = ic.PKCE || ic.Public
	body["requiresReauthentication"] = ic.Reauthenticate
	body["isGroupRestricted"] = ic.GroupRestricted
}

// CreateClient implements idp.Provider.
func (c *Client) CreateClient(ctx context.Context, ic idp.Client) (idp.Client, string, error) {
	body := map[string]any{"credentials": map[string]any{"federatedIdentities": []any{}}}
	managedFields(body, ic)
	if ic.ID != "" {
		body["id"] = ic.ID
	}
	var created struct {
		apiClient
		CreatedSecret *struct {
			Secret string `json:"secret"`
		} `json:"createdSecret"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/oidc/clients", body, &created); err != nil {
		return idp.Client{}, "", fmt.Errorf("create client %q: %w", ic.Name, err)
	}
	if created.ID == "" {
		return idp.Client{}, "", fmt.Errorf("create client %q: response has no id", ic.Name)
	}
	secret := ""
	if created.CreatedSecret != nil {
		secret = created.CreatedSecret.Secret
	}
	return created.toIDP(), secret, nil
}

// UpdateClient implements idp.Provider. It reads the client first and sends
// every field back, changing only the managed ones, because the PUT replaces
// the client: an omitted field would be reset (token lifetimes, federated
// credentials, back-channel logout URL, consent and PAR settings).
func (c *Client) UpdateClient(ctx context.Context, ic idp.Client) error {
	var current map[string]any
	if err := c.do(ctx, http.MethodGet, "/api/oidc/clients/"+url.PathEscape(ic.ID), nil, &current); err != nil {
		return fmt.Errorf("read client %q: %w", ic.Name, err)
	}
	// Read-only fields of the response that the update does not take.
	for _, k := range []string{"id", "allowedUserGroups", "clientType", "pkceSupported", "hasLogo", "hasDarkLogo"} {
		delete(current, k)
	}
	// Secrets are managed by their own endpoints; Pocket ID ignores them here.
	if cred, ok := current["credentials"].(map[string]any); ok {
		delete(cred, "secrets")
	}
	managedFields(current, ic)
	if err := c.do(ctx, http.MethodPut, "/api/oidc/clients/"+url.PathEscape(ic.ID), current, nil); err != nil {
		return fmt.Errorf("update client %q: %w", ic.Name, err)
	}
	return nil
}

// SetGroups implements idp.Provider.
func (c *Client) SetGroups(ctx context.Context, id string, groupIDs []string) error {
	body := map[string]any{"userGroupIds": nonNil(groupIDs)}
	if err := c.do(ctx, http.MethodPut, "/api/oidc/clients/"+url.PathEscape(id)+"/allowed-user-groups", body, nil); err != nil {
		return fmt.Errorf("set allowed groups: %w", err)
	}
	return nil
}

// DeleteClient implements idp.Provider.
func (c *Client) DeleteClient(ctx context.Context, id string) error {
	if err := c.do(ctx, http.MethodDelete, "/api/oidc/clients/"+url.PathEscape(id), nil, nil); err != nil {
		return fmt.Errorf("delete client: %w", err)
	}
	return nil
}

// CreateSecret implements idp.Provider.
func (c *Client) CreateSecret(ctx context.Context, id string) (string, error) {
	var out struct {
		Secret string `json:"secret"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/oidc/clients/"+url.PathEscape(id)+"/secrets", map[string]any{}, &out); err != nil {
		return "", fmt.Errorf("create secret: %w", err)
	}
	if out.Secret == "" {
		return "", errors.New("create secret: response has no secret")
	}
	return out.Secret, nil
}

// do sends a request and decodes the JSON response into out (if not nil).
// Response bodies of errors are shortened and never contain secrets: Pocket
// ID only returns a secret in successful create responses.
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-KEY", c.apiKey)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s %s", idp.ErrNotFound, method, path)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, errorMessage(payload))
	}
	if out != nil && len(payload) > 0 {
		if err := json.Unmarshal(payload, out); err != nil {
			return fmt.Errorf("%s %s: decode response: %w", method, path, err)
		}
	}
	return nil
}

func errorMessage(payload []byte) string {
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(payload, &e) == nil {
		if e.Error != "" {
			return e.Error
		}
		if e.Message != "" {
			return e.Message
		}
	}
	s := strings.TrimSpace(string(payload))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
