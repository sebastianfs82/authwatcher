// Package secrets publishes client IDs and secrets where the apps read them.
package secrets

import "context"

// Store is a secret store organized in folders (paths) of key/value pairs.
type Store interface {
	// Kind names the store in logs, e.g. "infisical".
	Kind() string
	Ping(ctx context.Context) error
	// Get returns the value of key in path; found is false when the key does
	// not exist or is empty.
	Get(ctx context.Context, path, key string) (value string, found bool, err error)
	// Set creates or updates key in path. exists tells whether Get found it.
	Set(ctx context.Context, path, key, value string, exists bool) error
}
