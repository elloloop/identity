package apps

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// SayAppProviderOff refuses a call about the apps of a project that opens none. The console page looks for it.
const SayAppProviderOff = "this project does not open other apps"

// clientPrefix and secretPrefix mark the ids and the secrets of apps, so that a secret found in a log or a repository
// is known for what it is.
const (
	clientPrefix = "oidc_"
	secretPrefix = "oidcs_"
)

const (
	defaultPage = 50
	maxPage     = 100
)

// What an owner did to an app, as the audit list says it.
const (
	didCreate       = "created"
	didChange       = "changed"
	didRotateSecret = "secret_rotated"
	didRemove       = "removed"
)

// CreateClient registers an app of the project's own, and returns it with its secret where it holds one. The secret is
// shown this once, so an error after the app was written undoes it.
func (s *Service) CreateClient(ctx context.Context, projectID, clientType string, r Registration) (Listed, string, error) {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return Listed{}, "", err
	}
	provider, err := s.serving(ctx)
	if err != nil {
		return Listed{}, "", err
	}
	r, err = checkedApp(ctx, provider, clientType, "", r)
	if err != nil {
		return Listed{}, "", err
	}
	app, secret := s.newApp(ctx, "", clientType, r)
	var listed Listed
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if err := s.checkLines(ctx, "", app.Lines); err != nil {
			return err
		}
		if err := s.checkServices(ctx, "", r.ActsAt); err != nil {
			return err
		}
		written, err := s.d.Clients.InsertWithin(ctx, app.Client, s.d.Limits.ProjectApps)
		if err != nil {
			return fmt.Errorf("writing the client of a new app: %w", err)
		}
		if !written {
			return identity.Refuse(connect.CodeFailedPrecondition, refusal.AppsTooMany, "the project has as many apps as it may")
		}
		if err := s.saveApp(ctx, app); err != nil {
			return err
		}
		if err := s.noteCreated(ctx, app); err != nil {
			return err
		}
		listed, err = s.statusOf(ctx, app)
		return err
	})
	if err != nil {
		return Listed{}, "", err
	}
	return listed, secret, nil
}

// GetClient returns one of the project's own apps with how it is doing.
func (s *Service) GetClient(ctx context.Context, projectID, clientID string) (Listed, error) {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return Listed{}, err
	}
	if _, err := s.serving(ctx); err != nil {
		return Listed{}, err
	}
	app, err := s.owned(ctx, "", clientID)
	if err != nil {
		return Listed{}, err
	}
	return s.statusOf(ctx, *app)
}

// ListClients returns the project's own apps by id, after one of them, with how each is doing.
func (s *Service) ListClients(ctx context.Context, projectID, afterID string, limit int) ([]Listed, error) {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if _, err := s.serving(ctx); err != nil {
		return nil, err
	}
	if limit < 0 || limit > maxPage {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.AppSettingsInvalid,
			"a page has at most "+strconv.Itoa(maxPage)+" apps")
	}
	if limit == 0 {
		limit = defaultPage
	}
	if afterID != "" && !goodClientID(afterID) {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.AppSettingsInvalid,
			"a page starts after the id of an app")
	}
	clients, err := s.d.Clients.Page(ctx, afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("reading a page of clients: %w", err)
	}
	ids := make([]string, len(clients))
	for i, client := range clients {
		ids[i] = client.ID
	}
	apps, err := s.d.Apps.Some(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("reading the apps of a page of clients: %w", err)
	}
	lines, err := s.d.Lines.Of(ctx, ids...)
	if err != nil {
		return nil, fmt.Errorf("reading the lines of a page of clients: %w", err)
	}
	return s.statuses(ctx, appsTogether(clients, apps, lines))
}

// appsTogether puts what was read of some apps into one value for each, in the order of the clients. A client with no
// app beside it is a project's app that nobody may open.
func appsTogether(clients []store.OIDCClient, apps []identity.App, lines []identity.AppAccess) []Registered {
	appOf := make(map[string]identity.App, len(apps))
	for _, app := range apps {
		appOf[app.ClientID] = app
	}
	linesOf := make(map[string][]identity.AppAccess, len(clients))
	for _, line := range lines {
		linesOf[line.ClientID] = append(linesOf[line.ClientID], line)
	}
	whole := make([]Registered, len(clients))
	for i, client := range clients {
		app, there := appOf[client.ID]
		if !there {
			app = identity.App{
				ProjectID: client.ProjectID, ClientID: client.ID, Kind: KindOIDC, SessionSeconds: defaultSessionSeconds,
			}
		}
		whole[i] = Registered{Client: client, App: app, Lines: linesOf[client.ID]}
	}
	return whole
}

// UpdateClient replaces the settings of one of the project's own apps where it is still at the revision that was read.
func (s *Service) UpdateClient(ctx context.Context, projectID, clientID string, wasRevision int64, r Registration) (Listed, error) {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return Listed{}, err
	}
	return s.change(ctx, "", clientID, wasRevision, r)
}

// change replaces what an owner set of an app. Everybody inside is put out, as each came in under what it said before:
// the app is told by the address it had when they came in, which the row of each keeps. A save that changes nothing
// writes nothing and puts nobody out.
//
// The new revision also ends what was given under the old one and is in nobody's app session yet. Requests that wait,
// codes and what people agreed to each name the revision they were made at.
func (s *Service) change(ctx context.Context, tenantID, clientID string, wasRevision int64, r Registration) (Listed, error) {
	if err := checkRevision(wasRevision); err != nil {
		return Listed{}, err
	}
	app, err := s.owned(ctx, tenantID, clientID)
	if err != nil {
		return Listed{}, err
	}
	provider, err := s.serving(ctx)
	if err != nil {
		return Listed{}, err
	}
	r.idle = len(app.Client.Scopes) == 0
	r, err = checkedApp(ctx, provider, app.Client.Type, tenantID, r)
	if err != nil {
		return Listed{}, err
	}
	if err := s.checkApart(ctx, tenantID, r); err != nil {
		return Listed{}, err
	}
	// What is written is made from what was just read, the digest of the secret too, so it has to be that revision.
	if app.Client.Revision != wasRevision {
		return Listed{}, appStale()
	}
	next := rows(*app, r, tenantID, identity.CallerOf(ctx).By(), s.now())
	changes, err := changesOf(app, &next)
	if err != nil {
		return Listed{}, err
	}
	if len(changes) == 0 {
		return s.statusOf(ctx, *app)
	}
	var listed Listed
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		next := next
		if err := s.checkLines(ctx, tenantID, next.Lines); err != nil {
			return err
		}
		if err := s.checkServices(ctx, tenantID, r.ActsAt); err != nil {
			return err
		}
		written, err := s.d.Clients.Change(ctx, next.Client, wasRevision)
		if err != nil {
			return fmt.Errorf("writing the client of an app: %w", err)
		}
		if !written {
			return appStale()
		}
		next.Client.Revision = wasRevision + 1
		if err := s.saveApp(ctx, next); err != nil {
			return err
		}
		out, err := s.shut(ctx, store.AppSessionsOf{ClientID: clientID}, EndedAppChanged)
		if err != nil {
			return fmt.Errorf("putting everybody out of a changed app: %w", err)
		}
		err = s.noteApp(ctx, next, didChange, changes, map[string]any{
			"revision": next.Client.Revision, "on": !next.Client.Disabled, "lines": len(next.Lines), "put_out": out,
		})
		if err != nil {
			return err
		}
		listed, err = s.statusOf(ctx, next)
		return err
	})
	if err != nil {
		return Listed{}, err
	}
	return listed, nil
}

// RotateSecret gives an app of the project a new secret, shown this once. The old one stops at once. An error after the
// new one was written undoes it, as nobody was shown it.
func (s *Service) RotateSecret(ctx context.Context, projectID, clientID string, wasRevision int64) (Listed, string, error) {
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return Listed{}, "", err
	}
	app, err := s.owned(ctx, "", clientID)
	if err != nil {
		return Listed{}, "", err
	}
	var (
		listed Listed
		secret string
	)
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		var err error
		if secret, err = s.newSecretFor(ctx, app, wasRevision); err != nil {
			return err
		}
		listed, err = s.statusOf(ctx, *app)
		return err
	})
	if err != nil {
		return Listed{}, "", err
	}
	return listed, secret, nil
}

// newSecretFor writes a new secret of an app and returns it. app is then as it stands. It belongs into a transaction of
// the caller's. Whoever is inside the app stays there, as they did nothing.
func (s *Service) newSecretFor(ctx context.Context, app *Registered, wasRevision int64) (string, error) {
	if err := checkRevision(wasRevision); err != nil {
		return "", err
	}
	if !app.Client.Confidential() {
		return "", identity.Refuse(connect.CodeFailedPrecondition, refusal.AppHasNoSecret, "a public app has no secret")
	}
	if app.Client.Revision != wasRevision {
		return "", appStale()
	}
	now, next := s.now(), app.Client
	secret, hash := newSecret()
	next.SecretHash, next.SecretRotatedAtMs, next.UpdatedAtMs = hash, now, now
	written, err := s.d.Clients.Change(ctx, next, wasRevision)
	if err != nil {
		return "", fmt.Errorf("writing the new secret of an app: %w", err)
	}
	if !written {
		return "", appStale()
	}
	next.Revision = wasRevision + 1
	app.Client = next
	other := []identity.AuditChange{{Field: settingSecret}}
	if err := s.noteApp(ctx, *app, didRotateSecret, other, map[string]any{"revision": next.Revision}); err != nil {
		return "", err
	}
	return secret, nil
}

// newSecret makes a client secret and the digest that is kept of it.
func newSecret() (secret, hash string) {
	secret = secretPrefix + rand.Text() + rand.Text()
	return secret, digest(secret)
}

// digest is what is kept of every secret an app or a browser holds: its SHA-256, in hex. An empty one has none, so
// nothing is ever found by an empty secret.
func digest(secret string) string {
	if secret == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// newApp makes the rows of an app that is not there yet, and its secret where it holds one.
func (s *Service) newApp(ctx context.Context, tenantID, clientType string, r Registration) (Registered, string) {
	now := s.now()
	client := store.OIDCClient{
		ProjectID: identity.ProjectOf(ctx).ID, ID: clientPrefix + strings.ToLower(rand.Text()), Type: clientType,
		Revision: 1, CreatedAtMs: now, UpdatedAtMs: now,
	}
	var secret string
	if client.Confidential() {
		secret, client.SecretHash = newSecret()
		client.SecretRotatedAtMs = now
	}
	return rows(Registered{Client: client}, r, tenantID, identity.CallerOf(ctx).By(), now), secret
}

// saveApp writes what makes a client an app: its row and its lines. The caller's transaction has written the client's
// row before, and so holds it.
func (s *Service) saveApp(ctx context.Context, app Registered) error {
	written, err := s.d.Apps.Put(ctx, app.App)
	if err != nil {
		return fmt.Errorf("writing an app: %w", err)
	}
	if !written {
		return identity.Refuse(connect.CodeAlreadyExists, refusal.AppEntityTaken, "another app has this entity id")
	}
	if err := s.d.Lines.Replace(ctx, app.Client.ID, app.Lines); err != nil {
		return fmt.Errorf("writing the lines of an app: %w", err)
	}
	return nil
}

// checkedApp returns a registration with its defaults in it, or refuses one that contradicts itself.
func checkedApp(ctx context.Context, provider Provider, clientType, tenantID string, r Registration) (Registration, error) {
	r = filled(r, provider.MaxAccessTokenSeconds)
	if err := check(r, clientType, tenantID, provider.MaxAccessTokenSeconds, identity.ProjectOf(ctx).Look.LogoHosts); err != nil {
		return Registration{}, err
	}
	return r, nil
}

// checkLines refuses lines that name a group or a person who is not the owner's. One of another owner and one that
// does not exist are refused in the same words, so nobody learns which ids there are.
//
// It belongs into the transaction that writes the lines, before the client's row is locked. Places are locked before
// groups, as an opening does it. A group stays locked, so whoever deletes it at this moment either came first, and the
// line is refused, or waits and then finds the line.
func (s *Service) checkLines(ctx context.Context, tenantID string, lines []identity.AppAccess) error {
	for _, id := range namedBy(lines, WhoHuman) {
		is, err := s.isOwners(ctx, tenantID, id)
		if err != nil {
			return err
		}
		if !is {
			return notTheOwners()
		}
	}
	for _, id := range namedBy(lines, WhoGroup) {
		group, err := s.d.Groups.Lock(ctx, id)
		if err != nil {
			return fmt.Errorf("locking a group that a line names: %w", err)
		}
		if group == nil || group.TenantID != tenantID {
			return notTheOwners()
		}
	}
	return nil
}

// namedBy returns the ids that the lines of one kind name, each once and in their order, which is the order that places
// and groups are locked in.
func namedBy(lines []identity.AppAccess, whoKind string) []string {
	var ids []string
	for _, line := range lines {
		if line.WhoKind == whoKind {
			ids = append(ids, line.Who)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// isOwners says whether a person belongs to the owner of an app: to the company, or to the project where tenantID is
// empty. Their place in a company stays locked, so whoever removes it at this moment either came first, and the line is
// refused, or waits and then drops the line with the place.
func (s *Service) isOwners(ctx context.Context, tenantID, userID string) (bool, error) {
	if tenantID == "" {
		account, err := s.d.People.Account(ctx, userID)
		if err != nil {
			return false, fmt.Errorf("reading an account that a line names: %w", err)
		}
		return account != nil && account.Kind == identity.UserKindHuman, nil
	}
	places, err := s.d.Places.Lock(ctx, identity.ProjectOf(ctx).ID, identity.Places{TenantID: tenantID, UserID: userID})
	if err != nil {
		return false, fmt.Errorf("locking a place that a line names: %w", err)
	}
	return len(places) == 1 && places[0].Status != identity.PlaceInactive, nil
}

func notTheOwners() error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.AppLineInvalid,
		"a line names a group or a person who is not yours")
}

// checkServices refuses services that are none of the project's, and scopes that a service has not. An app of a company
// may name only those that take programs in companies. One that is there and takes none is refused in the words for one
// that is not there, so a company learns nothing of it.
//
// What a service takes away later is not looked for here: whoever asks for a token is given no more than the service
// has then.
func (s *Service) checkServices(ctx context.Context, tenantID string, reach []identity.ProgramReach) error {
	for i, at := range reach {
		service, err := s.d.Services.At(ctx, at.Resource)
		if err != nil {
			return fmt.Errorf("reading a service that an app is to act at: %w", err)
		}
		if service == nil || tenantID != "" && service.Places == identity.PlacesOwnSpace {
			return badReach(i, "the project has no such service for this app")
		}
		var has []identity.ServiceScope
		if err := json.Unmarshal(service.Scopes, &has); err != nil {
			return fmt.Errorf("reading the scopes of a service: %w", err)
		}
		for _, scope := range at.Scopes {
			if !slices.ContainsFunc(has, func(one identity.ServiceScope) bool { return one.Scope == scope }) {
				return badReach(i, "the service has no such scope")
			}
		}
	}
	return nil
}

// checkRevision refuses a change that does not say which revision was read.
func checkRevision(was int64) error {
	if was < 1 {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.AppSettingsInvalid,
			"a change names the revision of the app that was read")
	}
	return nil
}

func appStale() error {
	return identity.Refuse(connect.CodeAborted, refusal.AppRevisionStale, "the app changed; read it again")
}

// serving returns how the project serves its apps, or refuses where it does not.
func (s *Service) serving(ctx context.Context) (Provider, error) {
	provider, err := s.d.Settings.Provider(ctx)
	if err != nil {
		return Provider{}, fmt.Errorf("reading how the project serves its apps: %w", err)
	}
	if !provider.On {
		return Provider{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.AppProviderOff,
			SayAppProviderOff)
	}
	return provider, nil
}

func (s *Service) noteCreated(ctx context.Context, app Registered) error {
	changes, err := changesOf(nil, &app)
	if err != nil {
		return err
	}
	return s.noteApp(ctx, app, didCreate, changes, map[string]any{
		"type": app.Client.Type, "kind": app.App.Kind, "lines": len(app.Lines),
	})
}

// noteApp writes the audit line of what an owner did to an app, and one log line once that is kept. The audit line has
// changes, which the owner's list shows, and more, which it does not. The log has none of either.
func (s *Service) noteApp(ctx context.Context, app Registered, did string, changes []identity.AuditChange, more map[string]any) error {
	more["what"] = did
	if len(changes) > 0 {
		more["changes"] = changes
	}
	details, err := json.Marshal(more)
	if err != nil {
		return fmt.Errorf("writing what was done to an app: %w", err)
	}
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: "app_changed", TenantID: app.App.TenantID, Target: app.Client.ID, Success: true, Details: details,
	})
	if err != nil {
		return fmt.Errorf("writing to the audit list what was done to an app: %w", err)
	}
	by := identity.CallerOf(ctx).By()
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("app_changed", refusal.ProjectID(identity.ProjectOf(ctx).ID),
			refusal.TenantID(app.App.TenantID), zap.String("client_id", app.Client.ID), zap.String("what", did), zap.String("by", by))
	})
	return nil
}
