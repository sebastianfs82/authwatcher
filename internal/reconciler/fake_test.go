package reconciler

import (
	"context"
	"fmt"
	"slices"
	"sort"

	"github.com/sebastianfs82/authwatcher/internal/idp"
)

// fakeIDP is an in-memory identity provider with Pocket ID's semantics:
// turning the group restriction off clears the allowed groups.
type fakeIDP struct {
	clients map[string]*idp.Client
	groups  []idp.Group
	secrets map[string][]string // generated secrets by client ID
	next    int
	calls   []string
}

func newFakeIDP(groups ...string) *fakeIDP {
	f := &fakeIDP{clients: map[string]*idp.Client{}, secrets: map[string][]string{}}
	for _, g := range groups {
		f.groups = append(f.groups, idp.Group{ID: "g-" + g, Name: g})
	}
	return f
}

func (f *fakeIDP) add(c idp.Client) {
	cp := c
	f.clients[c.ID] = &cp
}

func (f *fakeIDP) Kind() string               { return "fake" }
func (f *fakeIDP) Ping(context.Context) error { return nil }

func (f *fakeIDP) ListClients(context.Context) ([]idp.Client, error) {
	ids := make([]string, 0, len(f.clients))
	for id := range f.clients {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]idp.Client, 0, len(ids))
	for _, id := range ids {
		c := *f.clients[id]
		c.GroupIDs = slices.Clone(c.GroupIDs)
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeIDP) ListGroups(context.Context) ([]idp.Group, error) { return f.groups, nil }

func (f *fakeIDP) CreateClient(_ context.Context, c idp.Client) (idp.Client, string, error) {
	f.calls = append(f.calls, "create "+c.Name)
	if c.ID == "" {
		f.next++
		c.ID = fmt.Sprintf("id-%d", f.next)
	}
	if _, dup := f.clients[c.ID]; dup {
		return idp.Client{}, "", fmt.Errorf("client ID exists")
	}
	c.GroupIDs = nil
	f.add(c)
	secret := ""
	if !c.Public {
		secret = "created-secret-" + c.ID
		f.secrets[c.ID] = append(f.secrets[c.ID], secret)
	}
	return c, secret, nil
}

func (f *fakeIDP) UpdateClient(_ context.Context, c idp.Client) error {
	f.calls = append(f.calls, "update "+c.Name)
	cur, ok := f.clients[c.ID]
	if !ok {
		return idp.ErrNotFound
	}
	groups := cur.GroupIDs
	if !c.GroupRestricted {
		groups = nil
	}
	c.GroupIDs = groups
	f.add(c)
	return nil
}

func (f *fakeIDP) SetGroups(_ context.Context, id string, groupIDs []string) error {
	f.calls = append(f.calls, "groups "+id)
	c, ok := f.clients[id]
	if !ok {
		return idp.ErrNotFound
	}
	c.GroupIDs = slices.Clone(groupIDs)
	return nil
}

func (f *fakeIDP) DeleteClient(_ context.Context, id string) error {
	f.calls = append(f.calls, "delete "+id)
	delete(f.clients, id)
	return nil
}

func (f *fakeIDP) CreateSecret(_ context.Context, id string) (string, error) {
	f.calls = append(f.calls, "secret "+id)
	s := fmt.Sprintf("secret-%s-%d", id, len(f.secrets[id])+1)
	f.secrets[id] = append(f.secrets[id], s)
	return s, nil
}

// fakeStore is an in-memory secret store keyed by "path/key".
type fakeStore struct {
	values map[string]string
	writes []string
	failOn string
}

func newFakeStore() *fakeStore { return &fakeStore{values: map[string]string{}} }

func (s *fakeStore) Kind() string               { return "fake" }
func (s *fakeStore) Ping(context.Context) error { return nil }

func (s *fakeStore) Get(_ context.Context, path, key string) (string, bool, error) {
	v := s.values[path+"/"+key]
	return v, v != "", nil
}

func (s *fakeStore) Set(_ context.Context, path, key, value string, _ bool) error {
	if path+"/"+key == s.failOn {
		return fmt.Errorf("write refused")
	}
	s.writes = append(s.writes, path+"/"+key)
	s.values[path+"/"+key] = value
	return nil
}
