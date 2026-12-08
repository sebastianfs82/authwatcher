// Package spec defines the desired state of an OIDC client as the providers
// (Docker labels, configuration files) describe it, independent of the
// identity provider that stores it.
package spec

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Sources a client can come from. The source is recorded in the identity
// provider (see WithMarker) so that a later run knows which provider is
// responsible for it.
const (
	SourceDocker = "docker"
	SourceFile   = "file"
)

// Limits of Pocket ID's client fields.
const (
	MaxNameLength        = 50
	MaxDescriptionLength = 150
)

// Client is the desired state of one OIDC client.
type Client struct {
	// Name is the display name and the key authwatcher finds the client by.
	Name string
	// ClientID is the client ID to use when the client is created. Empty lets
	// the identity provider generate one. It cannot change afterwards.
	ClientID    string
	Description string

	CallbackURLs       []string
	LogoutCallbackURLs []string
	LaunchURL          string

	// Public clients have no secret and always use PKCE.
	Public bool
	PKCE   bool
	// Reauthenticate makes users authenticate again on every sign-in.
	Reauthenticate bool

	// GroupRestricted limits sign-in to members of Groups. An unrestricted
	// client lets every user sign in and ignores Groups.
	GroupRestricted bool
	Groups          []string

	// Secret says where the client ID and secret are published for the app.
	// nil publishes nothing.
	Secret *SecretTarget

	// Source is SourceDocker or SourceFile.
	Source string
	// Origin names where the definition came from (container or file name),
	// for log messages only.
	Origin string
}

// SecretTarget is a folder in the secret store and the keys the client ID and
// secret are written to.
type SecretTarget struct {
	Path            string
	ClientIDKey     string
	ClientSecretKey string
}

var (
	clientIDPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,128}$`)
	keyPattern      = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

// Validate mirrors the identity provider's validation, so that a bad
// definition is reported with its origin instead of as an opaque API error.
func (c *Client) Validate() error {
	if strings.TrimSpace(c.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if len([]rune(c.Name)) > MaxNameLength {
		return fmt.Errorf("name %q is longer than %d characters", c.Name, MaxNameLength)
	}
	if c.ClientID != "" && !clientIDPattern.MatchString(c.ClientID) {
		return fmt.Errorf("client %q: invalid client ID %q: 2 to 128 letters, digits, '.', '_' or '-'", c.Name, c.ClientID)
	}
	if n := len([]rune(WithMarker(c.Description, c.Source))); n > MaxDescriptionLength {
		return fmt.Errorf("client %q: description is too long (%d of %d characters including the authwatcher marker)", c.Name, n, MaxDescriptionLength)
	}
	if len(c.CallbackURLs) == 0 {
		return fmt.Errorf("client %q: at least one callback URL is required", c.Name)
	}
	for _, u := range append(slices.Clone(c.CallbackURLs), c.LogoutCallbackURLs...) {
		if err := validateCallbackURL(u); err != nil {
			return fmt.Errorf("client %q: %w", c.Name, err)
		}
	}
	if c.LaunchURL != "" {
		u, err := url.Parse(c.LaunchURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("client %q: invalid launch URL %q", c.Name, c.LaunchURL)
		}
	}
	if c.GroupRestricted && len(c.Groups) == 0 {
		return fmt.Errorf("client %q: a group-restricted client needs at least one group, otherwise nobody can sign in", c.Name)
	}
	for _, g := range c.Groups {
		if strings.TrimSpace(g) == "" {
			return fmt.Errorf("client %q: empty group name", c.Name)
		}
	}
	if t := c.Secret; t != nil {
		if !strings.HasPrefix(t.Path, "/") {
			return fmt.Errorf("client %q: secret path %q must start with /", c.Name, t.Path)
		}
		for _, k := range []string{t.ClientIDKey, t.ClientSecretKey} {
			if !keyPattern.MatchString(k) {
				return fmt.Errorf("client %q: invalid secret key %q", c.Name, k)
			}
		}
		if t.ClientIDKey == t.ClientSecretKey {
			return fmt.Errorf("client %q: the client ID and secret keys must differ", c.Name)
		}
	}
	return nil
}

// validateCallbackURL accepts absolute URLs with any scheme (apps register
// custom schemes such as bookorbit://callback) and the "*" wildcards Pocket
// ID allows.
func validateCallbackURL(raw string) error {
	if strings.TrimSpace(raw) != raw || raw == "" {
		return fmt.Errorf("invalid callback URL %q", raw)
	}
	u, err := url.Parse(strings.ReplaceAll(raw, "*", "x"))
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("invalid callback URL %q", raw)
	}
	return nil
}

// SplitList splits a comma-separated value, trimming whitespace, dropping
// empty entries and duplicates while keeping the order.
func SplitList(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		p := strings.TrimSpace(part)
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// Ownership marker
// ---------------------------------------------------------------------------

// authwatcher appends a marker to the client description:
// "Photo library [authwatcher:docker]". It identifies the clients authwatcher
// may change or remove, and the source decides what happens when the
// definition disappears.
var markerPattern = regexp.MustCompile(`\s*\[authwatcher:(docker|file)\]\s*$`)

// WithMarker returns the description as stored in the identity provider.
func WithMarker(description, source string) string {
	m := "[authwatcher:" + source + "]"
	if description == "" {
		return m
	}
	return description + " " + m
}

// ParseMarker splits a stored description into the user-facing description and
// the source of the marker; ok is false for clients authwatcher does not manage.
func ParseMarker(stored string) (description, source string, ok bool) {
	m := markerPattern.FindStringSubmatchIndex(stored)
	if m == nil {
		return stored, "", false
	}
	return stored[:m[0]], stored[m[2]:m[3]], true
}
