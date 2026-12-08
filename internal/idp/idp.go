// Package idp defines what authwatcher needs from an identity provider.
// Pocket ID implements it (package pocketid); authentik can follow.
package idp

import (
	"context"
	"errors"
)

// ErrNotFound is returned when a client does not exist (any more).
var ErrNotFound = errors.New("not found")

// Client is an OIDC client as the identity provider stores it, reduced to the
// fields authwatcher manages. Implementations keep every other field of a
// client unchanged on update.
type Client struct {
	ID                 string
	Name               string
	Description        string
	CallbackURLs       []string
	LogoutCallbackURLs []string
	LaunchURL          string
	Public             bool
	PKCE               bool
	Reauthenticate     bool
	GroupRestricted    bool
	// GroupIDs are the IDs of the groups allowed to sign in.
	GroupIDs []string
}

// Group is a user group.
type Group struct {
	ID   string
	Name string
}

// Provider is an identity provider holding OIDC clients.
type Provider interface {
	// Kind names the provider in logs, e.g. "pocketid".
	Kind() string
	Ping(ctx context.Context) error

	ListClients(ctx context.Context) ([]Client, error)
	ListGroups(ctx context.Context) ([]Group, error)

	// CreateClient creates c (c.ID is the requested client ID, or empty) and
	// returns it with its ID. secret is the client secret the provider
	// generated with it, or empty if it did not (public clients, or a
	// provider that creates secrets separately).
	CreateClient(ctx context.Context, c Client) (created Client, secret string, err error)
	// UpdateClient sets the managed fields of client c.ID and keeps the others.
	UpdateClient(ctx context.Context, c Client) error
	// SetGroups replaces the groups allowed to sign in with client id.
	SetGroups(ctx context.Context, id string, groupIDs []string) error
	DeleteClient(ctx context.Context, id string) error
	// CreateSecret adds a new secret to a confidential client and returns its
	// value. Existing secrets stay valid.
	CreateSecret(ctx context.Context, id string) (string, error)
}
