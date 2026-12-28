package apps

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Ask answers an app about one of its sessions: whether it is open, and the session. One that ended, one that never
// was and one of another app are answered alike.
//
// network is where the person's request to the app came from, or empty where the app does not say. From a network that
// the app's company takes nobody from the answer is no and the session stays, as the person may be back at a desk in a
// minute.
//
// An error is never a no: a gate that hears nothing goes on with its last answer, and one that hears no closes.
func (s *Service) Ask(ctx context.Context, clientID, appSessionID, network string) (identity.AppSession, bool, error) {
	if !goodSessionID(appSessionID) {
		return identity.AppSession{}, false, nil
	}
	now := s.now()
	row, err := s.d.Openings.Get(ctx, appSessionID, clientID)
	if err != nil {
		return identity.AppSession{}, false, fmt.Errorf("reading the app session an app asks about: %w", err)
	}
	if row == nil || row.EndedAtMs != 0 || row.ExpiresAtMs <= now {
		return identity.AppSession{}, false, nil
	}
	elsewhere, err := s.elsewhere(ctx, row.AppSession, network)
	if err != nil || elsewhere {
		return identity.AppSession{}, false, err
	}
	used, err := s.used(ctx, row.AppSession)
	if err != nil || !used {
		return identity.AppSession{}, false, err
	}
	if err := s.d.Apps.Saw(ctx, clientID, store.SeenAsking, now); err != nil {
		return identity.AppSession{}, false, fmt.Errorf("writing that an app asks: %w", err)
	}
	return row.AppSession, true, nil
}

// goodSessionID says whether something is the id of an app session by its shape, which is that of identity.NewID.
func goodSessionID(id string) bool {
	return len(id) == renewalIDLen && strings.Trim(id, "0123456789abcdef") == ""
}

// elsewhere says whether somebody asks from a network that the company of their app session takes nobody from. Nothing
// else of the door is asked here: whatever else closes it has ended the app session.
func (s *Service) elsewhere(ctx context.Context, session identity.AppSession, network string) (bool, error) {
	if network == "" || session.TenantID == "" {
		return false, nil
	}
	v, err := s.d.Visitors.Visitor(ctx, session.SID, session.TenantID, network)
	var over *identity.Refusal
	if errors.As(err, &over) { // The session is over, which used finds as well and ends the app session for.
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading where somebody inside an app is: %w", err)
	}
	return door.Closed(v) == door.OtherNetwork, nil
}

// used says that somebody is at work in an app, so that their visit to its company does not run idle, and whether the
// session and the visit stand yet. Where they do not, the app session ends too.
func (s *Service) used(ctx context.Context, session identity.AppSession) (bool, error) {
	stands := false
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		stands = false
		err := s.d.Sessions.Used(ctx, session.SID, session.TenantID)
		var over *identity.Refusal
		if errors.As(err, &over) {
			_, err := s.shut(ctx, store.AppSessionsOf{ClientID: session.ClientID, SID: session.SID}, EndedVisits)
			return err
		}
		if err != nil {
			return fmt.Errorf("writing that a session is at work in an app: %w", err)
		}
		stands = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return stands, nil
}

// Standing is what an app is told of somebody inside it. The zero value is a session that is not open.
type Standing struct {
	Open        bool
	UserID      string
	Name        string
	Address     string
	AppRole     string
	ExpiresAtMs int64
}

// Check is Ask with the words an app shows: who it is, by the name and the address its owner knows them by. clientID is
// the caller's own, which the gate let in by that app's secret.
func (s *Service) Check(ctx context.Context, clientID, appSessionID, network string) (Standing, error) {
	session, open, err := s.Ask(ctx, clientID, appSessionID, network)
	if err != nil || !open {
		return Standing{}, err
	}
	app, err := s.d.Apps.Get(ctx, clientID)
	if err != nil {
		return Standing{}, fmt.Errorf("reading the app that asks: %w", err)
	}
	if app == nil {
		return Standing{}, nil
	}
	who, err := s.known(ctx, *app, session)
	if err != nil || who == nil {
		return Standing{}, err
	}
	return Standing{
		Open: true, UserID: session.UserID, Name: who.Account.Name, Address: who.Address,
		AppRole: session.AppRole, ExpiresAtMs: session.ExpiresAtMs,
	}, nil
}

// known is what an app may be told of a person.
type known struct {
	Account identity.User
	Address string
	// Groups are the names of the person's groups that are the owner's, in the order of the alphabet.
	Groups []string
}

// known reads what an app may be told of the person of a session: never another company, another address or a phone. It
// is nil where the account or the session is gone.
//
// A read that fails is an error, and never a claim left out: an app that is told no groups takes somebody's rights
// away.
func (s *Service) known(ctx context.Context, app identity.App, session identity.AppSession) (*known, error) {
	account, err := s.d.People.Account(ctx, session.UserID)
	if err != nil {
		return nil, fmt.Errorf("reading the account of somebody inside an app: %w", err)
	}
	if account == nil || account.MergedIntoUserID != "" || !identity.StatusCanSignIn(account.Status) {
		return nil, nil //nolint:nilnil // Nil is an account that is gone.
	}
	at, err := s.visitor(ctx, app, session.UserID, session.SID, "")
	var over *identity.Refusal
	if errors.As(err, &over) {
		return nil, nil //nolint:nilnil // Nil is a session that ended a moment ago.
	}
	if err != nil {
		return nil, err
	}
	groups, err := s.d.Groups.Some(ctx, at.Groups)
	if err != nil {
		return nil, fmt.Errorf("reading the names of somebody's groups: %w", err)
	}
	names := make([]string, len(groups))
	for i, group := range groups {
		names[i] = group.Name
	}
	slices.Sort(names)
	return &known{Account: *account, Address: knownBy(app, at.Visitor), Groups: names}, nil
}

// AppClient says whether a secret is the one of an app that is on, for the gate. An unknown app, one that is switched
// off, one that keeps no secret and a wrong secret are answered alike, and the log has which it was.
func (s *Service) AppClient(ctx context.Context, clientID, secret string) (bool, error) {
	why, err := s.whyWrong(ctx, clientID, secret)
	if err != nil || why == "" {
		return err == nil, err
	}
	// The gate refuses the call in a line of its own, which has no more than that a credential was wrong.
	observability.LoggerFor(ctx, s.d.Log).Warn("app secret refused", wrongSecret(ctx, clientID, why)...)
	return false, nil
}

// whyWrong says why a secret is not the one of an app that is on, or is empty where it is. The token endpoint and the
// gate both ask here, so an app is known the same way everywhere.
//
// Wrong secrets are counted for the app and the network they came from. Past the limit one more is refused, and the
// right one is taken all the same, so nobody shuts an app out by sending wrong ones.
func (s *Service) whyWrong(ctx context.Context, clientID, secret string) (string, error) {
	var client *store.OIDCClient
	if goodClientID(clientID) {
		var err error
		if client, err = s.d.Clients.Get(ctx, clientID); err != nil {
			return "", fmt.Errorf("reading the client of an app that calls: %w", err)
		}
	}
	why := whyNot(client, secret)
	if why == "" {
		return "", nil
	}

	there := ""
	if client != nil {
		there = client.ID
	}
	s.d.Meters.Refused(ctx, there, "secret")
	if !s.d.Tries.Allow(requester(there, identity.CallerOf(ctx).Network), time.UnixMilli(s.now())) {
		return "", identity.Refuse(connect.CodeResourceExhausted, refusal.AppSecretTries, "too many tries; wait a while")
	}
	return why, nil
}

// wrongSecret is what a line has of an app whose secret was not taken. What is no id by its shape may be a secret that
// was sent in the place of one, so the line leaves it out.
func wrongSecret(ctx context.Context, clientID, why string) []zap.Field {
	fields := []zap.Field{refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.String("why", why)}
	if goodClientID(clientID) {
		fields = append(fields, zap.String("client_id", clientID))
	}
	return fields
}

// noDigest is compared with where an app has no digest of a secret, so that the answer takes as long. No secret has it.
var noDigest = strings.Repeat("0", len(digest("any")))

// whyNot says why a secret is not taken as the one of an app, or is empty where it is. client is nil for an app there
// is none of.
func whyNot(client *store.OIDCClient, secret string) string {
	kept := noDigest
	if client != nil && client.SecretHash != "" {
		kept = client.SecretHash
	}
	right := subtle.ConstantTimeCompare([]byte(digest(secret)), []byte(kept)) == 1
	switch {
	case client == nil:
		return "unknown"
	case client.Disabled:
		return "off"
	case !client.Confidential():
		return "public"
	case !right:
		return "wrong"
	default:
		return ""
	}
}

// Calling returns the app that calls the token endpoint. One that keeps no secret is known by its id alone, and proves
// that a code is its own by the verifier it began with.
func (s *Service) Calling(ctx context.Context, clientID, secret string) (*Registered, error) {
	var app *Registered
	if goodClientID(clientID) {
		var err error
		if app, err = s.registered(ctx, clientID); err != nil {
			return nil, err
		}
	}
	if app != nil && !app.Client.Confidential() && !app.Client.Disabled && secret == "" {
		return app, nil
	}
	// An app there is none of is asked for its secret as well, so that it takes as long. A public one was given none, so
	// any that it sends is wrong.
	why, err := s.whyWrong(ctx, clientID, secret)
	if err != nil {
		return nil, err
	}
	if app == nil || why != "" {
		refusal.Log(ctx, observability.LoggerFor(ctx, s.d.Log), refusal.MsgRPC, refusal.AppSecretWrong,
			wrongSecret(ctx, clientID, why)...)
		return nil, identity.Refuse(connect.CodeUnauthenticated, refusal.AppSecretWrong, "no such app, or not its secret")
	}
	return app, nil
}

// clientRandomLen is how long the random part of a client id is: one rand.Text, which gives 26 characters of base32.
const clientRandomLen = 26

// goodClientID says whether something is a client id by its shape: "oidc_" and 26 characters of base32 in small letters,
// or 26 in capitals alone, as the ids of apps are that were registered as programs. It keeps a malformed id from
// reaching a statement or a log.
func goodClientID(id string) bool {
	letters := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	random, ours := strings.CutPrefix(id, clientPrefix)
	if ours {
		letters = strings.ToLower(letters)
	}
	return len(random) == clientRandomLen && strings.Trim(random, letters+"234567") == ""
}
