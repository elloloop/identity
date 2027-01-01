package session

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// refreshTokenBytes is how much chance is in a refresh token.
const refreshTokenBytes = 32

// Open opens a session for an account that was just proved, in the transaction that finishes the proof. It refuses an
// account that may not sign in, and that transaction then fails with the refusal, which undoes whatever was written.
//
// It locks the account, so whatever else that transaction locks of accounts comes before it: names an account gets with
// this proof are given first, as that locks everybody who has one of them in one order.
//
// Every refusal of a sign-in is on the audit list, however often it is tried.
func (s *Service) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	if !store.Inside(ctx) {
		return identity.SignedIn{}, errors.New("opening a session: there is no transaction to open it in")
	}
	if len(n.Proved) == 0 {
		return identity.SignedIn{}, errors.New("opening a session: nothing was proved")
	}
	in, err := s.open(ctx, n)
	if reason := reasonOf(err); reason != "" {
		s.notIn(ctx, n.UserID, reason)
		err = about(err, identity.Whom{UserID: n.UserID, TenantID: n.TenantID})
	}
	return in, err
}

func (s *Service) open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	v, err := s.mayOpen(ctx, n)
	if err != nil {
		return identity.SignedIn{}, err
	}
	if err := s.useAttached(ctx, *v, n.Proved); err != nil {
		return identity.SignedIn{}, err
	}
	v.Session = store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: identity.NewID(),
		UserID: v.Account.ID, CreatedAtMs: v.NowMs,
	}
	if err := s.d.Sessions.Insert(ctx, v.Session); err != nil {
		return identity.SignedIn{}, fmt.Errorf("writing a session: %w", err)
	}
	v.Proofs = proofRows(v.Session.ProjectID, v.Session.SID, n.Proved, v.NowMs)
	if err := s.d.Proofs.Insert(ctx, v.Proofs); err != nil {
		return identity.SignedIn{}, fmt.Errorf("writing the proofs of a session: %w", err)
	}
	if err := s.notePhones(ctx, *v, v.Proofs); err != nil {
		return identity.SignedIn{}, err
	}
	if v.Account.DeletionScheduledAtMs != 0 {
		if err := s.d.People.Stay(ctx, v.Account.ID); err != nil {
			return identity.SignedIn{}, fmt.Errorf("calling off the closing of an account: %w", err)
		}
	}
	if n.Recovers {
		if err := s.gotBack(ctx, v); err != nil {
			return identity.SignedIn{}, err
		}
	}
	ways := amrOf(v.Proofs, door.InHold(v.Visitor))
	if err := s.note(ctx, *v, auditSignedIn, entryDetails{Ways: ways}); err != nil {
		return identity.SignedIn{}, err
	}
	return s.signedIn(ctx, v.Session.SID, n.TenantID, n.NewAccount)
}

// mayOpen returns the account a session is opened for, at its own space, or the refusal of one that may not sign in. The
// account's row stays as it is until the transaction ends, so nobody switches it off in between.
func (s *Service) mayOpen(ctx context.Context, n identity.NewSession) (*store.Visiting, error) {
	now := s.now()
	// This writes the account's row, so it comes before the row is shared below: two that share it and then both write
	// it would wait for each other. A sign-in that is refused is undone with the transaction, and so is no last sign-in.
	if err := s.d.People.Seen(ctx, n.UserID, true, now); err != nil {
		return nil, fmt.Errorf("writing when an account last signed in: %w", err)
	}
	// Whether it may sign in is read below with the rest of the account, which also says why it may not.
	if _, err := s.d.Sessions.HoldAccount(ctx, n.UserID); err != nil {
		return nil, fmt.Errorf("holding the account of a sign-in: %w", err)
	}
	v, err := s.d.Visitors.Of(ctx, n.UserID, "")
	if err != nil {
		return nil, fmt.Errorf("reading the visitor: %w", err)
	}
	if v == nil {
		return nil, notActive()
	}
	done, err := s.completed(ctx, []store.Visiting{*v}, now)
	if err != nil {
		return nil, err
	}
	v = &done[0]
	if err := mayBe(v.Account); err != nil {
		return nil, err
	}
	if err := s.pass(ctx, *v, n); err != nil {
		return nil, err
	}
	return v, nil
}

// notIn writes that a sign-in was refused. The transaction it was refused in fails, so the line is written once that is
// over.
func (s *Service) notIn(ctx context.Context, userID string, reason refusal.Reason) {
	who := store.Visiting{Account: store.VisitedAccount{ID: userID}}
	store.OnEnd(asHuman(ctx, who), func(ctx context.Context) {
		details, err := json.Marshal(entryRefused{Reason: string(reason)})
		if err == nil {
			err = s.d.Events.Audit(ctx, identity.AuditEvent{
				EventType: auditNotIn, Actor: userID, Target: userID, Details: details,
			})
		}
		if err != nil {
			// The caller has its answer already, so all that is left is to say that the line is missing.
			observability.LoggerFor(ctx, s.d.Log).Error("refused_sign_in_not_audited",
				refusal.UserID(userID), zap.String("reason", string(reason)), zap.Error(err))
		}
	})
}

// entryRefused is what a line of the audit list says of a sign-in that opened no session.
type entryRefused struct {
	Reason string `json:"reason"`
}

// notActive is the refusal of an account that may not be signed in to, whatever the cause: somebody who holds a way to it
// is told no more than that.
func notActive() *identity.Refusal {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.AccountNotActive, "the account is not active")
}

// mayBe says whether an account's own state lets it be signed in to and lets a session of it go on, and refuses where it
// does not.
//
// Every token made from a visitor says that a person holds it, so a non-human identity gets none here, whatever call it
// comes by: its session and its tokens are made in nonhuman.go.
//
// An account a company made and nobody set up is refused here and nowhere else, as no door sees it. The link that sets it
// up opens one, and so does the first proof of its name, and both do before anybody asks for a session of it.
//
// Two things are for whoever checked the proof and are not asked here. That the password has to be changed is answered
// with a ticket of its own. And a lock after wrong passwords refuses the password alone, as anybody who knows an address
// can lock its account by guessing, and would else keep the person out of it.
func mayBe(a store.VisitedAccount) error {
	switch {
	case a.Kind == identity.UserKindNonHuman:
		return identity.Refuse(connect.CodePermissionDenied, refusal.NonHumanIdentitySignIn,
			"a non-human identity signs in and renews with its key")
	case a.Status == identity.StatusPendingParentalConsent:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ParentalConsentRequired,
			"a parent has to consent before this account can be used")
	case !identity.StatusCanSignIn(a.Status) || a.MergedIntoUserID != "":
		return notActive()
	case outOfStanding(a):
		return notActive()
	}
	return nil
}

// outOfStanding says whether an account that a company made may not be used there now: it was never set up, or its place
// or the company itself is suspended.
func outOfStanding(a store.VisitedAccount) bool {
	return a.ManagedByTenantID != "" && (a.ManagedByStanding != identity.PlaceActive || a.SetUpAtMs == 0)
}

// spends says whether a refusal of an account's own state ends the session that met it, and with which reason. An
// account that was closed is not there to be read, and whoever finds that ends its sessions as closed.
func spends(a store.VisitedAccount) (why string, ok bool) {
	switch {
	case a.MergedIntoUserID != "":
		return whyAccountMerged, true
	case a.Kind == identity.UserKindNonHuman, !identity.StatusCanSignIn(a.Status), outOfStanding(a):
		return whyAccountSuspended, true
	default:
		return "", false
	}
}

// pass asks what the project, the host and the law ask of an account before it is signed in to. n is what a sign-in goes
// on with after the account gave what was missing.
func (s *Service) pass(ctx context.Context, v store.Visiting, n identity.NewSession) error {
	set, err := s.settings(ctx)
	if err != nil {
		return err
	}
	has := func(states ...string) bool {
		return slices.ContainsFunc(v.Identifiers, func(i identity.Identifier) bool { return slices.Contains(states, i.State) })
	}
	// Somebody with no address at all, as their company took back the only one, signs in by what else is theirs. The app
	// then asks for a new one (NeedsAddress).
	waits := has(identity.IdentifierUnproved, identity.IdentifierSuspended) && !has(identity.IdentifierActive)
	if set.ProvedAddress && !v.Account.IsAnonymous && waits {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.EmailNotVerified,
			"prove your address before you sign in")
	}
	u, err := s.d.People.User(ctx, v.Account.ID)
	if err != nil {
		return fmt.Errorf("reading the account of a sign-in: %w", err)
	}
	if u == nil {
		return notActive()
	}
	return s.gates(ctx, u, n)
}

// gates asks what the project, the host and the law ask of an account before it is signed in to.
func (s *Service) gates(ctx context.Context, u *identity.User, n identity.NewSession) error {
	for _, gate := range s.d.Gates {
		if err := gate.Enter(ctx, u, n); err != nil {
			return err
		}
	}
	return nil
}

// useAttached keeps that a phone or an address a company attached to the account was just used. A name that was proved
// and is not the account's counts as one: the company, or its rule, may have taken it off since, and then the proof is
// refused, as it opens nothing any more.
//
// It locks each such login, in the order of their ids. Whoever takes one off locks it as well, and then the sessions it
// opened, so this comes after the account is held and before a session is.
func (s *Service) useAttached(ctx context.Context, v store.Visiting, proved []identity.SessionProof) error {
	var used []string
	for _, p := range proved {
		id := nameProved(p)
		if id != "" && !slices.ContainsFunc(v.Identifiers, func(i identity.Identifier) bool { return i.ID == id }) {
			used = append(used, id)
		}
	}
	slices.Sort(used)
	for _, id := range slices.Compact(used) {
		if _, err := s.d.Attached.Use(ctx, id, v.Account.ID); err != nil {
			return fmt.Errorf("noting that an attached login was used: %w", err)
		}
	}
	return nil
}

// notePhones keeps that a number of the person's own was just used, as one ends that nobody uses. A number that went
// quiet and opened nothing yet stays quiet, so a second try still asks for the second way.
func (s *Service) notePhones(ctx context.Context, v store.Visiting, proved []identity.SessionProof) error {
	if len(s.door.OwnSpace(v.Visitor)) > 0 {
		return nil
	}
	for _, p := range proved {
		if !isOwnPhone(v, p.IdentifierID) {
			continue
		}
		if err := s.d.People.PhoneUsed(ctx, p.IdentifierID, v.NowMs); err != nil {
			return fmt.Errorf("noting that a phone was used: %w", err)
		}
	}
	return nil
}

// isOwnPhone says whether an identifier is a number of the person's own.
func isOwnPhone(v store.Visiting, id string) bool {
	isPhone := slices.ContainsFunc(v.Identifiers, func(i identity.Identifier) bool {
		return i.ID == id && i.Kind == identity.KindPhone
	})
	return isPhone && slices.ContainsFunc(door.Ways(v.Visitor), func(way door.Held) bool {
		return way.Kind == door.HeldIdentifier && way.ID == id && way.Own
	})
}

// gotBack begins the time in which a session that got an account back changes nothing, and says so. That time runs from
// when the address first got the account back, so signing in once more makes it no longer.
func (s *Service) gotBack(ctx context.Context, v *store.Visiting) error {
	by := lastProof(*v).IdentifierID
	untilMs, err := s.d.People.Recovered(ctx, by)
	if err != nil {
		return fmt.Errorf("beginning the hold of a session that got an account back: %w", err)
	}
	if untilMs > 0 {
		days := int64(v.Project.Times.RecoveryHoldDays)
		for i := range v.Identifiers {
			if v.Identifiers[i].ID == by {
				v.Identifiers[i].HoldStartedAtMs = untilMs - days*24*time.Hour.Milliseconds()
			}
		}
	}
	return s.tellRecovered(ctx, v.Session.SID, v.Account.ID, cmp.Or(untilMs, v.NowMs))
}

// tellRecovered tells the other addresses of a person that their account was got back, so whoever did not do it can act
// before the hold is over.
func (s *Service) tellRecovered(ctx context.Context, sid, userID string, untilMs int64) error {
	err := s.d.Teller.Tell(ctx, recoveryUsed, identity.Told{
		ProjectID: identity.ProjectOf(ctx).ID, EventID: sid, UserID: userID,
		Fields: map[string]string{
			"device": deviceName(identity.CallerOf(ctx).UserAgent),
			"until":  strconv.FormatInt(untilMs, 10),
		},
	})
	if err != nil {
		return fmt.Errorf("telling somebody that their account was got back: %w", err)
	}
	who := store.Visiting{Account: store.VisitedAccount{ID: userID}, Session: store.SessionRow{SID: sid}}
	return s.note(ctx, who, auditRecovered, entryDetails{})
}

// signedIn makes the answer of a session that is there: its tokens, and what an app's first screen needs. The token is
// for the company named where its door is open. Nothing is refused where it is not: the token is then for no company, and
// the place says what is missing. A server that gives out no tokens for companies gives none here either: it would turn
// them away itself.
func (s *Service) signedIn(ctx context.Context, sid, tenantID string, newAccount bool) (identity.SignedIn, error) {
	set, err := s.settings(ctx)
	if err != nil {
		return identity.SignedIn{}, err
	}
	if !set.TenantTokens {
		tenantID = ""
	}
	all, err := s.everyDoor(ctx, sid)
	if err != nil {
		return identity.SignedIn{}, err
	}
	own := all[0]
	refreshToken, row, err := s.renewal(ctx, set, sid, own.Account.ID, own.Session.CreatedAtMs)
	if err != nil {
		return identity.SignedIn{}, err
	}
	if err := s.d.Renewals.Insert(ctx, row); err != nil {
		return identity.SignedIn{}, fmt.Errorf("writing a refresh token: %w", err)
	}
	a, err := firstDoor(all, set, tenantID)
	if err != nil {
		return identity.SignedIn{}, err
	}
	written, err := s.write(ctx, a)
	if err != nil {
		return identity.SignedIn{}, err
	}
	if !written {
		return identity.SignedIn{}, errVisitChanges
	}
	in, err := s.shown(ctx, set, all)
	if err != nil {
		return identity.SignedIn{}, err
	}
	// Nothing is written after this, so the transaction waits for the signer once.
	signed, err := s.sign(ctx, a.claims, a.lifeSeconds)
	if err != nil {
		return identity.SignedIn{}, err
	}
	in.NewAccount = newAccount
	return withTokens(in, a.token(signed), refreshToken), nil
}

// withTokens puts the two tokens of a session into its answer.
func withTokens(in identity.SignedIn, token identity.Token, refreshToken string) identity.SignedIn {
	in.AccessToken, in.ExpiresIn, in.TenantID = token.AccessToken, token.ExpiresIn, token.TenantID
	in.RefreshToken = refreshToken
	return in
}

// everyDoor reads a session of this transaction at the person's own space, which comes first, and at each company they
// have a place in.
func (s *Service) everyDoor(ctx context.Context, sid string) ([]store.Visiting, error) {
	all, err := s.d.Visitors.Everywhere(ctx, sid)
	if err != nil {
		return nil, fmt.Errorf("reading the visitor at every door: %w", err)
	}
	if len(all) == 0 {
		return nil, errors.New("reading the visitor at every door: the session is not there")
	}
	return s.completed(ctx, all, s.now())
}

// firstDoor is where a session that was just opened comes in: the company named, or no company where that has no place
// for the person or its door is closed. all[0] is their own space.
func firstDoor(all []store.Visiting, set Settings, tenantID string) (admission, error) {
	for _, v := range all[1:] {
		if v.Tenant.ID != tenantID {
			continue
		}
		if a, err := admit(v, set, false); reasonOf(err) == "" {
			return a, err
		}
	}
	return admit(all[0], set, false)
}

// shown is what a session opens, with the steps to what it does not open yet. A session that opens companies alone is
// told of those it may know of, as the list of its places is. The own space of an account whose every way is one
// company's has no steps, as it is the company's to open.
func (s *Service) shown(ctx context.Context, set Settings, all []store.Visiting) (identity.SignedIn, error) {
	ownOpen := len(s.door.OwnSpace(all[0].Visitor)) == 0
	in := summary(slices.DeleteFunc(slices.Clone(all), func(v store.Visiting) bool {
		return v.Tenant.ID != "" && !mayKnowPlace(v, ownOpen)
	}), set.ProvedAddress)
	missing, tenantIDs := make([]identity.Missing, 0, len(in.Places)+1), make([]string, 0, len(in.Places))
	for _, place := range in.Places {
		missing, tenantIDs = append(missing, place.Missing), append(tenantIDs, place.TenantID)
	}
	if in.HeldByTenantID == "" {
		missing = append(missing, in.Own)
	}
	k, err := s.knows(ctx, all[0], missing, tenantIDs...)
	if err != nil {
		return identity.SignedIn{}, fmt.Errorf("naming the companies and the steps of a session: %w", err)
	}
	places := in.Places[:0]
	for _, place := range in.Places {
		tenant, there := k.tenants[place.TenantID]
		if !there {
			continue // The company was deleted after its place was read, and the place with it.
		}
		place.Name, place.Domain, place.LogoURL = tenant.Name, tenant.Domain, tenant.LogoURL
		place.Steps = optionsOf(place.Missing, k)
		places = append(places, place)
	}
	in.Places = places
	if in.HeldByTenantID == "" {
		in.OwnSteps = optionsOf(in.Own, k)
	}
	return in, nil
}

// summary is what a session opens, from its visitor at every door. all[0] is the person's own space. How each company is
// shown is not in it. wantsAddress says that the project wants everybody to have an address.
func summary(all []store.Visiting, wantsAddress bool) identity.SignedIn {
	own := all[0]
	in := identity.SignedIn{
		UserID:         own.Account.ID,
		SID:            own.Session.SID,
		Opens:          identity.OpensAccount,
		Own:            door.New().OwnSpace(own.Visitor),
		OwnWays:        door.OwnWays(own.Visitor),
		MarkedWays:     door.MarkedWays(own.Visitor),
		HeldByTenantID: door.HeldBy(own.Visitor),
		NeedsAddress:   needsAddress(own, wantsAddress),
	}
	if len(in.Own) > 0 {
		in.Opens = identity.OpensTenants
	}
	for _, v := range all[1:] {
		in.Places = append(in.Places, placeOf(v))
	}
	return in
}

// needsAddress says whether somebody should be asked for an address of their own: nothing of theirs opens the account,
// every address they sign in with is a company's to take back, or they have neither an address nor a number and the
// project wants everybody to have one, which wanted says. An account a company made, a child's and one without a name are not asked.
func needsAddress(v store.Visiting, wanted bool) bool {
	if v.Account.ManagedByTenantID != "" || v.Account.HasGuardian || v.Account.IsAnonymous {
		return false
	}
	if door.OwnWays(v.Visitor) == 0 {
		return true
	}
	addresses := 0
	for _, way := range door.Ways(v.Visitor) {
		switch {
		case !way.Live:
		case isSignIn(v, way, identity.KindPhone):
			wanted = false // A number does for a project that wants everybody to have an address.
		case isSignIn(v, way, identity.KindEmail) && way.TenantID == "":
			return false
		case isSignIn(v, way, identity.KindEmail):
			addresses++
		}
	}
	return wanted || addresses > 0
}

// isSignIn says whether a way is a name of a kind that somebody signs in with.
func isSignIn(v store.Visiting, way door.Held, kind string) bool {
	return way.Kind == door.HeldIdentifier && slices.ContainsFunc(v.Identifiers, func(i identity.Identifier) bool {
		return i.ID == way.ID && i.Kind == kind && i.Use == identity.ForSignIn
	})
}

// renewal makes a refresh token and the row that is kept of it, and writes nothing. Only the digest of the token is in
// the row. It is one that a sign-in gives, and so was given out for no other.
func (s *Service) renewal(ctx context.Context, set Settings, sid, userID string, startedAtMs int64) (token string, row store.RefreshTokenRow, err error) {
	random := make([]byte, refreshTokenBytes)
	if _, err := rand.Read(random); err != nil {
		return "", store.RefreshTokenRow{}, fmt.Errorf("making a refresh token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(random)
	caller, now := identity.CallerOf(ctx), s.now()
	return token, store.RefreshTokenRow{
		ID:                 identity.NewID(),
		ProjectID:          identity.ProjectOf(ctx).ID,
		TokenHash:          digestOf(token),
		UserID:             userID,
		DeviceName:         deviceName(caller.UserAgent),
		IPAddress:          caller.Network,
		UserAgent:          cutUserAgent(caller.UserAgent),
		ExpiresAtMs:        now + set.RenewSeconds*1000,
		CreatedAtMs:        now,
		LastUsedAtMs:       now,
		SessionStartedAtMs: startedAtMs,
		SID:                sid,
		IssuedFor:          new(string),
	}, nil
}
