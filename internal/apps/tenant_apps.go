package apps

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// errNoTenant keeps a call for a company's app that names no company from the apps of the project itself, which are
// kept with an empty one.
var errNoTenant = errors.New("apps: the app of a company was asked for without the company")

// TenantApp is what a company asks for one of its apps.
type TenantApp struct {
	TenantID string
	// ClientID is empty for a new app.
	ClientID    string
	WasRevision int64
	// Type is for a new app only.
	Type string
	Registration
	NewSecret bool
	// RequestID and Request make a repeat of the same call answer as the first did.
	RequestID string
	Request   proto.Message
}

// SetTenantApp adds an app of a company, or changes one. The secret is returned once, where a new one was made: a
// repeat answers with the app as it stands and without one, as nothing keeps a secret.
func (s *Service) SetTenantApp(ctx context.Context, want TenantApp) (Listed, string, error) {
	if want.TenantID == "" {
		return Listed{}, "", errNoTenant
	}
	provider, err := s.serving(ctx)
	if err != nil {
		return Listed{}, "", err
	}
	if err := checkAsked(want); err != nil {
		return Listed{}, "", err
	}
	// Before the transaction, as making a key takes long.
	if want.Kind == KindSAML {
		if err := s.makeTenantKey(ctx, want.TenantID); err != nil {
			return Listed{}, "", err
		}
	}
	var (
		clientID string // what is kept for a repeat
		listed   Listed
		secret   string
		ran      bool
	)
	err = s.d.Events.Once(ctx, want.RequestID, want.Request, &clientID, func(ctx context.Context) error {
		var err error
		listed, secret, err = s.setTenantApp(ctx, provider, want)
		clientID, ran = listed.Client.ID, true
		return err
	})
	if err != nil {
		return Listed{}, "", err
	}
	if ran {
		return listed, secret, nil
	}
	app, err := s.owned(ctx, want.TenantID, clientID)
	if err != nil {
		return Listed{}, "", err
	}
	listed, err = s.statusOf(ctx, *app)
	return listed, "", err
}

// checkAsked refuses a new app that says what only one that is there has, and a change of what never changes.
func checkAsked(want TenantApp) error {
	isNew := want.ClientID == ""
	if isNew != (want.Type != "") {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.AppTypeFixed,
			"a new app says its type, and it cannot be changed later")
	}
	if isNew && (want.WasRevision != 0 || want.NewSecret) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.AppSettingsInvalid,
			"a new app has no revision yet, and gets its first secret unasked")
	}
	return nil
}

// setTenantApp is what SetTenantApp does once, within its transaction.
func (s *Service) setTenantApp(ctx context.Context, provider Provider, want TenantApp) (Listed, string, error) {
	if want.ClientID == "" {
		app, secret, err := s.addTenantApp(ctx, provider, want)
		if err != nil {
			return Listed{}, "", err
		}
		listed, err := s.statusOf(ctx, app)
		return listed, secret, err
	}
	listed, err := s.change(ctx, want.TenantID, want.ClientID, want.WasRevision, want.Registration)
	if err != nil {
		return Listed{}, "", err
	}
	if !want.NewSecret {
		return listed, "", nil
	}
	secret, err := s.newSecretFor(ctx, &listed.Registered, listed.Client.Revision)
	if err != nil {
		return Listed{}, "", err
	}
	return listed, secret, nil
}

// addTenantApp writes a new app of a company, where it may have one more. It belongs into the transaction of
// SetTenantApp. Whose app it is never changes after.
func (s *Service) addTenantApp(ctx context.Context, provider Provider, want TenantApp) (Registered, string, error) {
	most := identity.ProjectOf(ctx).Ways.TenantApps
	if most <= 0 {
		return Registered{}, "", identity.Refuse(connect.CodeFailedPrecondition, refusal.AppsNotTaken,
			"this product takes no apps of its customers")
	}
	r, err := checkedApp(ctx, provider, want.Type, want.TenantID, want.Registration)
	if err != nil {
		return Registered{}, "", err
	}
	if err := s.checkApart(ctx, want.TenantID, r); err != nil {
		return Registered{}, "", err
	}
	// Two at once take turns at the company's rule, so both cannot have the last place.
	if _, err := s.d.Rules.Hold(ctx, want.TenantID); err != nil {
		return Registered{}, "", fmt.Errorf("holding a company while it adds an app: %w", err)
	}
	there, err := s.d.Apps.OfTenant(ctx, want.TenantID)
	if err != nil {
		return Registered{}, "", fmt.Errorf("reading the apps of a company: %w", err)
	}
	if len(there) >= most {
		return Registered{}, "", identity.Refuse(connect.CodeFailedPrecondition, refusal.AppsTooMany,
			"the company has as many apps as it may")
	}
	app, secret := s.newApp(ctx, want.TenantID, want.Type, r)
	if err := s.checkLines(ctx, want.TenantID, app.Lines); err != nil {
		return Registered{}, "", err
	}
	if err := s.checkServices(ctx, want.TenantID, r.ActsAt); err != nil {
		return Registered{}, "", err
	}
	if err := s.d.Clients.Insert(ctx, app.Client); err != nil {
		return Registered{}, "", fmt.Errorf("writing the client of a new app: %w", err)
	}
	if err := s.saveApp(ctx, app); err != nil {
		return Registered{}, "", err
	}
	if err := s.noteCreated(ctx, app); err != nil {
		return Registered{}, "", err
	}
	return app, secret, nil
}

// RemoveTenantApp removes an app of a company. Everybody inside is put out, and the app is told: the rows of its
// sessions stay until then, as they keep where. A repeat answers as the first did.
func (s *Service) RemoveTenantApp(ctx context.Context, tenantID, clientID string) error {
	if tenantID == "" {
		return errNoTenant
	}
	if !goodClientID(clientID) {
		return notTheirApp()
	}
	app, err := s.registered(ctx, clientID)
	if err != nil {
		return fmt.Errorf("reading an app to remove: %w", err)
	}
	if app == nil {
		return nil
	}
	if app.App.TenantID != tenantID {
		return notTheirApp()
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		client, err := s.d.Clients.Lock(ctx, clientID)
		if err != nil {
			return fmt.Errorf("locking an app to remove: %w", err)
		}
		if client == nil {
			return nil
		}
		out, err := s.shut(ctx, store.AppSessionsOf{ClientID: clientID}, EndedAppRemoved)
		if err != nil {
			return fmt.Errorf("putting everybody out of a removed app: %w", err)
		}
		if _, err := s.d.Programs.EndApp(ctx, clientID); err != nil {
			return fmt.Errorf("ending what a removed app did for people: %w", err)
		}
		if _, err := s.d.Clients.Delete(ctx, clientID); err != nil {
			return fmt.Errorf("deleting an app: %w", err)
		}
		changes, err := changesOf(app, nil)
		if err != nil {
			return err
		}
		if err := s.noteApp(ctx, *app, didRemove, changes, map[string]any{"put_out": out}); err != nil {
			return err
		}
		return s.noteStaffRemoved(ctx, *app)
	})
}

// noteStaffRemoved writes the line that tells a company's owners and admins that the product's staff removed an app of
// theirs. It writes none for anybody else.
func (s *Service) noteStaffRemoved(ctx context.Context, app Registered) error {
	if !identity.CallerOf(ctx).Staff {
		return nil
	}
	err := s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: "staff_change", TenantID: app.App.TenantID, Target: app.Client.ID, Success: true,
		Details: json.RawMessage(`{"what":"app_removed"}`),
	})
	if err != nil {
		return fmt.Errorf("writing that the staff removed an app: %w", err)
	}
	return nil
}

func notTheirApp() error {
	return identity.Refuse(connect.CodeNotFound, refusal.AppUnknown, "no such app")
}

// TenantApps returns the apps of a company with how each is doing, in the order of their names.
func (s *Service) TenantApps(ctx context.Context, tenantID string) ([]Listed, error) {
	if tenantID == "" {
		return nil, errNoTenant
	}
	apps, err := s.d.Apps.OfTenant(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading the apps of a company: %w", err)
	}
	ids := make([]string, len(apps))
	for i, app := range apps {
		ids[i] = app.ClientID
	}
	clients, err := s.d.Clients.Some(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("reading the clients of a company's apps: %w", err)
	}
	lines, err := s.d.Lines.Of(ctx, ids...)
	if err != nil {
		return nil, fmt.Errorf("reading the lines of a company's apps: %w", err)
	}
	slices.SortFunc(clients, func(a, b store.OIDCClient) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
	})
	return s.statuses(ctx, appsTogether(clients, apps, lines))
}
