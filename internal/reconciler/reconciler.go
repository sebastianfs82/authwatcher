// Package reconciler makes the identity provider match the desired client
// definitions and publishes client IDs and secrets to the secret store.
package reconciler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/sebastianfs82/authwatcher/internal/idp"
	"github.com/sebastianfs82/authwatcher/internal/secrets"
	"github.com/sebastianfs82/authwatcher/internal/spec"
)

// What happens to the client of a container that is no longer running.
const (
	// StopKeep leaves the client as it is.
	StopKeep = "keep"
	// StopDisable restricts the client to no group, so that nobody can sign
	// in, until the container starts again.
	StopDisable = "disable"
)

// Options control how the reconciler treats existing objects.
type Options struct {
	// AdoptExisting takes over a client with the same name that authwatcher
	// did not create (e.g. one created by Terraform or in the UI).
	AdoptExisting bool
	// StopAction is StopKeep or StopDisable.
	StopAction string
	// DryRun logs every change without making it.
	DryRun bool
}

// Desired is the input of one reconciliation.
type Desired struct {
	Clients []spec.Client
	// Complete records, per source, whether Clients holds everything that
	// source defines. A source that could not be read is incomplete, and its
	// clients are then neither disabled nor deleted.
	Complete map[string]bool
}

// Result summarizes a reconciliation.
type Result struct {
	Changes int
	// Problems lists definitions that could not be applied (invalid, name
	// conflicts, unknown groups, API refusals for a single object). They do
	// not make the reconciliation fail.
	Problems []string
}

func (r *Result) problem(logger *slog.Logger, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	logger.Warn(msg)
	r.Problems = append(r.Problems, msg)
}

// Reconciler applies desired state to an identity provider.
type Reconciler struct {
	idp    idp.Provider
	store  secrets.Store // nil when no secret store is configured
	opts   Options
	logger *slog.Logger
}

// New creates a Reconciler. store may be nil.
func New(provider idp.Provider, store secrets.Store, opts Options, logger *slog.Logger) *Reconciler {
	if opts.StopAction == "" {
		opts.StopAction = StopDisable
	}
	return &Reconciler{idp: provider, store: store, opts: opts, logger: logger}
}

// state is the identity provider's clients and groups during one run.
type state struct {
	byID      map[string]idp.Client
	byName    map[string][]idp.Client
	groupByID map[string]string // name by ID
	groupIDs  map[string]string // ID by name
	handled   map[string]bool   // IDs a definition is responsible for
}

// Reconcile makes the identity provider match d. It returns an error only
// when the identity provider cannot be read; problems with single objects
// are collected in Result.
func (r *Reconciler) Reconcile(ctx context.Context, d Desired) (*Result, error) {
	res := &Result{}

	clients, err := r.idp.ListClients(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := r.idp.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	st := &state{
		byID:      map[string]idp.Client{},
		byName:    map[string][]idp.Client{},
		groupByID: map[string]string{},
		groupIDs:  map[string]string{},
		handled:   map[string]bool{},
	}
	for _, c := range clients {
		st.byID[c.ID] = c
		st.byName[c.Name] = append(st.byName[c.Name], c)
	}
	for _, g := range groups {
		st.groupByID[g.ID] = g.Name
		st.groupIDs[g.Name] = g.ID
	}

	desired, contested := r.dedupe(d.Clients, res)
	for i := range desired {
		r.syncClient(ctx, &desired[i], st, res)
	}

	// Clients whose definition is gone.
	for _, c := range clients {
		if st.handled[c.ID] || contested[c.Name] {
			continue
		}
		_, source, managed := spec.ParseMarker(c.Description)
		if !managed || !d.Complete[source] {
			// Not ours, or its source could not be read (or is switched off),
			// so absence proves nothing: leave the client exactly as it is.
			continue
		}
		if source == spec.SourceFile {
			r.logger.Info("deleting client", "client", c.Name, "id", c.ID, "source", source, "dry_run", r.opts.DryRun)
			res.Changes++
			if !r.opts.DryRun {
				if err := r.idp.DeleteClient(ctx, c.ID); err != nil {
					res.problem(r.logger, "delete client %q: %v", c.Name, err)
				}
			}
			continue
		}
		if r.opts.StopAction == StopDisable {
			r.disable(ctx, c, res)
		}
	}
	return res, nil
}

// dedupe drops definitions whose name is defined more than once; contested
// lists those names so that their existing client is left alone.
func (r *Reconciler) dedupe(in []spec.Client, res *Result) ([]spec.Client, map[string]bool) {
	origins := map[string][]string{}
	for _, c := range in {
		origins[c.Name] = append(origins[c.Name], c.Source+":"+c.Origin)
	}
	contested := map[string]bool{}
	var out []spec.Client
	for _, c := range in {
		if o := origins[c.Name]; len(o) > 1 {
			if !contested[c.Name] {
				res.problem(r.logger, "client %q is defined more than once (%s), all of them are ignored", c.Name, strings.Join(o, ", "))
			}
			contested[c.Name] = true
			continue
		}
		out = append(out, c)
	}
	return out, contested
}

// syncClient creates or updates the client of def and publishes its
// credentials. The existing client is marked handled even when the
// definition cannot be applied, so that it is not mistaken for an orphan.
func (r *Reconciler) syncClient(ctx context.Context, def *spec.Client, st *state, res *Result) {
	log := r.logger.With("client", def.Name, "origin", def.Origin)

	var target *idp.Client
	if def.ClientID != "" {
		if c, ok := st.byID[def.ClientID]; ok {
			target = &c
		}
	}
	if target == nil {
		switch named := st.byName[def.Name]; {
		case len(named) > 1:
			for _, c := range named {
				st.handled[c.ID] = true
			}
			res.problem(log, "client %q: %d clients have this name, rename or delete the extra ones", def.Name, len(named))
			return
		case len(named) == 1:
			target = &named[0]
		}
	}
	if target != nil {
		if st.handled[target.ID] {
			res.problem(log, "client %q: client ID %s is already used by another definition", def.Name, target.ID)
			return
		}
		st.handled[target.ID] = true
		if def.ClientID != "" && target.ID != def.ClientID {
			res.problem(log, "client %q exists with client ID %s; the client ID cannot be changed to %s (delete the client to recreate it)", def.Name, target.ID, def.ClientID)
			return
		}
		if _, _, managed := spec.ParseMarker(target.Description); !managed && !r.opts.AdoptExisting {
			res.problem(log, "client %q exists and is not managed by authwatcher; set ADOPT_EXISTING=true to take it over", def.Name)
			return
		}
	}

	groupIDs, ok := r.groupIDs(def, st, res, log)
	if !ok {
		return
	}
	want := idp.Client{
		Name:               def.Name,
		Description:        spec.WithMarker(def.Description, def.Source),
		CallbackURLs:       def.CallbackURLs,
		LogoutCallbackURLs: def.LogoutCallbackURLs,
		LaunchURL:          def.LaunchURL,
		Public:             def.Public,
		PKCE:               def.PKCE || def.Public,
		Reauthenticate:     def.Reauthenticate,
		GroupRestricted:    def.GroupRestricted,
		GroupIDs:           groupIDs,
	}

	var id, createdSecret string
	if target == nil {
		want.ID = def.ClientID
		log.Info("creating client", "groups", def.Groups, "dry_run", r.opts.DryRun)
		res.Changes++
		if r.opts.DryRun {
			return
		}
		created, secret, err := r.idp.CreateClient(ctx, want)
		if err != nil {
			res.problem(log, "client %q: %v", def.Name, err)
			return
		}
		id, createdSecret = created.ID, secret
		st.handled[id] = true
		if want.GroupRestricted {
			if err := r.idp.SetGroups(ctx, id, groupIDs); err != nil {
				res.problem(log, "client %q: %v", def.Name, err)
			}
		}
	} else {
		id = target.ID
		want.ID = id
		if changed := diff(*target, want); len(changed) > 0 {
			log.Info("updating client", "id", id, "changed", changed, "dry_run", r.opts.DryRun)
			res.Changes++
			if !r.opts.DryRun {
				if err := r.idp.UpdateClient(ctx, want); err != nil {
					res.problem(log, "client %q: %v", def.Name, err)
					return
				}
			}
		}
		// With the restriction on, Pocket ID keeps the previous groups, so
		// the comparison with the groups read before the update holds.
		if want.GroupRestricted && !sameSet(target.GroupIDs, groupIDs) {
			log.Info("setting allowed groups", "id", id, "groups", def.Groups, "dry_run", r.opts.DryRun)
			res.Changes++
			if !r.opts.DryRun {
				if err := r.idp.SetGroups(ctx, id, groupIDs); err != nil {
					res.problem(log, "client %q: %v", def.Name, err)
				}
			}
		}
	}

	if def.Secret != nil && r.store != nil {
		r.publish(ctx, def, id, createdSecret, res, log)
	}
}

func (r *Reconciler) groupIDs(def *spec.Client, st *state, res *Result, log *slog.Logger) ([]string, bool) {
	if !def.GroupRestricted {
		return nil, true
	}
	ids := make([]string, 0, len(def.Groups))
	var missing []string
	for _, name := range def.Groups {
		if gid, ok := st.groupIDs[name]; ok {
			ids = append(ids, gid)
		} else {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		res.problem(log, "client %q: unknown group(s) %s; create them in %s first", def.Name, strings.Join(missing, ", "), r.idp.Kind())
		return nil, false
	}
	return ids, true
}

// publish writes the client ID and, for confidential clients, a secret to the
// secret store. An existing secret is never replaced, unless the stored
// client ID shows it belongs to another client: a secret can only be read
// when it is created, so authwatcher cannot tell whether a stored one is
// still valid.
func (r *Reconciler) publish(ctx context.Context, def *spec.Client, id, createdSecret string, res *Result, log *slog.Logger) {
	t := def.Secret
	log = log.With("store", r.store.Kind(), "path", t.Path)

	storedID, idFound, err := r.store.Get(ctx, t.Path, t.ClientIDKey)
	if err != nil {
		res.problem(log, "client %q: %v", def.Name, err)
		return
	}
	staleSecret := idFound && storedID != id
	if !idFound || storedID != id {
		log.Info("publishing client ID", "key", t.ClientIDKey, "dry_run", r.opts.DryRun)
		res.Changes++
		if !r.opts.DryRun {
			if err := r.store.Set(ctx, t.Path, t.ClientIDKey, id, idFound); err != nil {
				res.problem(log, "client %q: %v", def.Name, err)
				return
			}
		}
	}
	if def.Public {
		return
	}

	_, secretFound, err := r.store.Get(ctx, t.Path, t.ClientSecretKey)
	if err != nil {
		res.problem(log, "client %q: %v", def.Name, err)
		return
	}
	if secretFound && !staleSecret && createdSecret == "" {
		return
	}
	reason := "missing"
	switch {
	case createdSecret != "":
		reason = "client created"
	case staleSecret:
		reason = "stored secret belongs to client " + storedID
	}
	log.Info("publishing new client secret", "key", t.ClientSecretKey, "reason", reason, "dry_run", r.opts.DryRun)
	res.Changes++
	if r.opts.DryRun {
		return
	}
	secret := createdSecret
	if secret == "" {
		if secret, err = r.idp.CreateSecret(ctx, id); err != nil {
			res.problem(log, "client %q: %v", def.Name, err)
			return
		}
	}
	if err := r.store.Set(ctx, t.Path, t.ClientSecretKey, secret, secretFound); err != nil {
		// The secret only exists in this process now; the next run creates
		// another one, since the store still lacks it.
		res.problem(log, "client %q: %v", def.Name, err)
	}
}

// disable restricts the client of a stopped container to no group.
func (r *Reconciler) disable(ctx context.Context, c idp.Client, res *Result) {
	if c.GroupRestricted && len(c.GroupIDs) == 0 {
		return
	}
	r.logger.Info("disabling client, its container is not running", "client", c.Name, "id", c.ID, "dry_run", r.opts.DryRun)
	res.Changes++
	if r.opts.DryRun {
		return
	}
	if !c.GroupRestricted {
		c.GroupRestricted = true
		if err := r.idp.UpdateClient(ctx, c); err != nil {
			res.problem(r.logger, "disable client %q: %v", c.Name, err)
			return
		}
	}
	if err := r.idp.SetGroups(ctx, c.ID, nil); err != nil && !errors.Is(err, idp.ErrNotFound) {
		res.problem(r.logger, "disable client %q: %v", c.Name, err)
	}
}

// diff lists the managed fields in which have differs from want. Groups are
// compared separately.
func diff(have, want idp.Client) []string {
	var out []string
	add := func(name string, differs bool) {
		if differs {
			out = append(out, name)
		}
	}
	add("name", have.Name != want.Name)
	add("description", have.Description != want.Description)
	add("callback_urls", !slices.Equal(have.CallbackURLs, want.CallbackURLs))
	add("logout_callback_urls", !slices.Equal(nonNil(have.LogoutCallbackURLs), nonNil(want.LogoutCallbackURLs)))
	add("launch_url", have.LaunchURL != want.LaunchURL)
	add("public", have.Public != want.Public)
	add("pkce", have.PKCE != want.PKCE)
	add("reauthenticate", have.Reauthenticate != want.Reauthenticate)
	add("group_restricted", have.GroupRestricted != want.GroupRestricted)
	return out
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
