package apps

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// beginning is an opening about to be written.
type beginning struct {
	// App is the app as whoever judged the opening read it, and Revision the one of its client then.
	App      identity.App
	Revision int64
	UserID   string
	SID      string
	Network  string
	// Role is what the person was shown they would be. An opening as anything else is not written.
	Role string
	// SinceMs is how old a proof may be for this opening.
	SinceMs int64
}

// hold locks what an opening hangs on, reads it again and judges it once more. It refuses where the app is not open to
// the person any more, and where the app or what they would be there is not what they were shown.
//
// A project's app reads the role in the project, whose writers lock the account first, so holding the account holds the
// role too.
func (s *Service) hold(ctx context.Context, b beginning) (Opened, error) {
	held, err := s.holdHuman(ctx, b)
	if err != nil {
		return Opened{}, err
	}
	if !held {
		return Opened{}, notOpenNow(nil)
	}

	app, err := s.registered(ctx, b.App.ClientID)
	if err != nil {
		return Opened{}, fmt.Errorf("reading an app: %w", err)
	}
	if app == nil {
		return Opened{}, changedSinceShown()
	}
	who, err := s.visitor(ctx, app.App, b.UserID, b.SID, b.Network)
	if err != nil {
		return Opened{}, err
	}
	o := Open(app.App, app.Lines, who.Token, who.Visitor, who.Groups, b.SinceMs)
	// Each round takes one group away, so there are at most as many as the app has lines with a group.
	for o.MayOpen && o.Line.WhoKind == WhoGroup {
		in, err := s.holdGroup(ctx, o.Line.Who, b.UserID)
		if err != nil {
			return Opened{}, err
		}
		if in {
			break
		}
		left := o.Line.Who
		who.Groups = slices.DeleteFunc(who.Groups, func(id string) bool { return id == left })
		o = Open(app.App, app.Lines, who.Token, who.Visitor, who.Groups, b.SinceMs)
	}

	client, err := s.d.Clients.Hold(ctx, b.App.ClientID)
	if err != nil {
		return Opened{}, fmt.Errorf("holding the client of an app: %w", err)
	}
	if client == nil || client.Disabled || client.Revision != app.Client.Revision {
		return Opened{}, changedSinceShown()
	}
	if !o.MayOpen {
		return Opened{}, notOpenNow(o.Missing)
	}
	// Changing an app puts everybody out of it, so nobody comes in by what it was before. It is told by its revision and
	// not by when it was changed: two changes of one millisecond, or by two servers' clocks, have one time.
	if o.AppRole != b.Role || app.Client.Revision != b.Revision {
		return Opened{}, changedSinceShown()
	}
	o.Name = app.Client.Name
	return o, nil
}

// holdHuman locks the account, the company's rule, the place there and the session, and says whether the account and
// the session are still ones that open anything.
func (s *Service) holdHuman(ctx context.Context, b beginning) (bool, error) {
	may, err := s.d.Holds.HoldAccount(ctx, b.UserID)
	if err != nil {
		return false, fmt.Errorf("holding the account of whoever opens an app: %w", err)
	}
	if !may {
		return false, nil
	}
	if tenantID := b.App.TenantID; tenantID != "" {
		if _, err := s.d.Rules.Hold(ctx, tenantID); err != nil {
			return false, fmt.Errorf("holding the rule of an app's company: %w", err)
		}
		place := identity.Places{TenantID: tenantID, UserID: b.UserID}
		if _, err := s.d.Places.Lock(ctx, identity.ProjectOf(ctx).ID, place); err != nil {
			return false, fmt.Errorf("holding a place in an app's company: %w", err)
		}
	}
	session, err := s.d.Holds.Hold(ctx, b.SID)
	if err != nil {
		return false, fmt.Errorf("holding the session that opens an app: %w", err)
	}
	return session != nil && session.RevokedAtMs == 0 && session.UserID == b.UserID, nil
}

// holdGroup keeps the members of a group as they are, and says whether somebody is still one of them.
func (s *Service) holdGroup(ctx context.Context, groupID, userID string) (bool, error) {
	group, err := s.d.Groups.Lock(ctx, groupID)
	if err != nil {
		return false, fmt.Errorf("holding the group that opens an app: %w", err)
	}
	if group == nil {
		return false, nil
	}
	now, err := s.d.Groups.OfUser(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("reading the groups of somebody again: %w", err)
	}
	return slices.ContainsFunc(now, func(g store.Group) bool { return g.ID == groupID }), nil
}

// notOpenNow refuses an opening that is not one any more, with the steps that would open it.
func notOpenNow(missing identity.Missing) error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.AppNotOpened, "this app is not open to you").Until(missing)
}

// changedSinceShown refuses an opening of an app that is not what the person was shown.
func changedSinceShown() error {
	return identity.Refuse(connect.CodeAborted, refusal.AppSessionChanged, "the app changed; start again from it")
}

// visitor reads somebody at the door of an app's owner, with the groups of theirs that are that owner's and what is
// true of their account now.
//
// A company that is not live is a door shut for everybody: its visitor is given no place there.
func (s *Service) visitor(ctx context.Context, app identity.App, userID, sid, network string) (seen, error) {
	v, err := s.d.Visitors.Visitor(ctx, sid, app.TenantID, network)
	if err != nil {
		return seen{}, fmt.Errorf("reading somebody at the door of an app: %w", err)
	}
	token, err := s.d.People.Standing(ctx, userID)
	if err != nil {
		return seen{}, fmt.Errorf("reading what is true of an account: %w", err)
	}
	of, err := s.d.Groups.OfUser(ctx, userID)
	if err != nil {
		return seen{}, fmt.Errorf("reading the groups of somebody: %w", err)
	}
	var groups []string
	for _, g := range of {
		if g.TenantID == app.TenantID {
			groups = append(groups, g.ID)
		}
	}
	if app.TenantID != "" {
		shown, err := s.d.Looks.Shown(ctx, app.TenantID)
		if err != nil {
			return seen{}, fmt.Errorf("reading the state of an app's company: %w", err)
		}
		if !shown[app.TenantID].Live {
			v.Membership = identity.TenantMembership{}
		}
	}
	return seen{Visitor: v, Token: token, Groups: groups}, nil
}

// seen is what one read of a person at an app's door gives.
type seen struct {
	Visitor identity.Visitor
	Token   identity.Claims
	Groups  []string
}

// newSession makes the row of an app session. Nothing in it can be guessed, as its id is all that the app is given. It
// has no renewal token yet: the first one is given with the first access token.
func newSession(o Opened, b beginning, nowMs int64) identity.AppSession {
	return identity.AppSession{
		ID:          identity.NewID(),
		ProjectID:   b.App.ProjectID,
		ClientID:    b.App.ClientID,
		UserID:      b.UserID,
		SID:         b.SID,
		TenantID:    b.App.TenantID,
		AppRole:     o.AppRole,
		BeganAtMs:   nowMs,
		ExpiresAtMs: o.ExpiresAtMs,
	}
}

// write writes an app session in place of the one the same session had in the same app, and says that it was used. It
// is called in the transaction that holds what the session hangs on. The app is told that the older one is over.
func (s *Service) write(ctx context.Context, session identity.AppSession, o Opened, a identity.App) error {
	tell, err := tellOf(a, session.UserID, o.Address)
	if err != nil {
		return err
	}
	if err := s.d.Sessions.Used(ctx, session.SID, session.TenantID); err != nil {
		return fmt.Errorf("writing that a session opened an app: %w", err)
	}
	if _, err := s.shut(ctx, store.AppSessionsOf{ClientID: session.ClientID, SID: session.SID}, EndedReplaced); err != nil {
		return err
	}
	if err := s.d.Openings.Insert(ctx, store.AppSessionRow{AppSession: session, Tell: tell}); err != nil {
		return fmt.Errorf("writing an app session: %w", err)
	}

	// The name stays in the line, as the app may be renamed or gone when somebody reads it.
	details, _ := json.Marshal(map[string]string{ // never fails: it is made of strings
		"app_session_id": session.ID, "app_name": o.Name, "role": session.AppRole,
	})
	err = s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: "app_opened", TenantID: session.TenantID, Actor: session.UserID, Target: session.ClientID,
		Success: true, Details: details,
	})
	if err != nil {
		return fmt.Errorf("writing to the audit list that an app was opened: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("app opened", refusal.ProjectID(session.ProjectID),
			refusal.TenantID(session.TenantID), refusal.UserID(session.UserID), zap.String("client_id", session.ClientID))
	})
	return nil
}

// tellOf returns how an app is to be told that a session ended, or nil for one that is told nothing. A SAML app that
// knows people by their address cannot be told of somebody who has none, and so is not opened to them.
func tellOf(a identity.App, userID, address string) (*store.AppTelling, error) {
	if a.SignOutURL == "" {
		return nil, nil //nolint:nilnil // Nil is an app that is told nothing.
	}
	tell := &store.AppTelling{Kind: a.Kind, URL: a.SignOutURL}
	if a.Kind != KindSAML {
		return tell, nil
	}
	var settings SAMLSettings
	if err := json.Unmarshal(a.SAML, &settings); err != nil {
		return nil, fmt.Errorf("reading the SAML settings of an app: %w", err)
	}
	name, _, named := nameIDOf(settings, userID, address)
	if !named {
		return nil, identity.Refuse(connect.CodeFailedPrecondition, refusal.AppNoAddress,
			"this app needs an address, and you have none it may be told")
	}
	tell.NameID = name
	return tell, nil
}
