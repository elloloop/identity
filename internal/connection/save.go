package connection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

// Saving is a connection as somebody sends it. ID is empty for a new one. Secret is empty to keep the one there is.
// Request is the call itself, which RequestID makes safe to send again.
type Saving struct {
	TenantID        string
	ID              string
	Name            string
	Protocol        string
	Settings        Settings
	Secret          string
	State           string
	MakesAccounts   bool
	DomainID        string
	TrierUserID     string
	ExpectedVersion int64
	RequestID       string
	Request         proto.Message
}

// The things a save can do.
const (
	saveNothing   = "nothing"
	saveNewDraft  = "new_draft"
	saveDraft     = "change_draft"
	saveTurnedOff = "turn_off"
)

// What the audit line of a connection says was done.
const (
	whatDraftMade     = "draft_made"
	whatDraftChanged  = "draft_changed"
	whatTurnedOn      = "turned_on"
	whatTurnedOff     = "turned_off"
	whatRemoved       = "removed"
	whatDomainDropped = "domain_dropped"
)

// savePlan is what a save does: to which row, and what it is to hold. Of a row that is there already, the version is
// the one the change starts at. Fresh says that the secret sent is to be encrypted, and otherwise row carries the one
// that stays.
type savePlan struct {
	do    string
	row   identity.SignInConnection
	fresh bool
}

// writesDraft says whether the plan writes what somebody sent, and so whether their provider is asked first.
func (p savePlan) writesDraft() bool { return p.do == saveNewDraft || p.do == saveDraft }

// Save creates or changes a company's connection. Whatever is saved is a draft, which signs nobody in until it was
// tried. One that is on goes on working as it was, with the draft beside it, and only turning it off changes it at
// once. The same call sent again answers as the first time.
//
// The provider is asked before the transaction begins, and what is there by then is decided on once more under the
// lock: of two who save at once, the second is told that the first was there.
func (s *Service) Save(ctx context.Context, in Saving) (Shown, error) {
	if !companyWayTaken(ctx) {
		return Shown{}, refuseNotTaken()
	}
	in, err := checkSaving(in)
	if err != nil {
		return Shown{}, err
	}
	in, refused, err := s.ahead(ctx, in)
	if err != nil {
		return Shown{}, err
	}

	var shown Shown
	err = s.deps.Events.Once(ctx, in.RequestID, in.Request, &shown, func(ctx context.Context) error {
		shown = Shown{}
		ctx, rows, err := s.hold(ctx, in.TenantID)
		if err != nil {
			return err
		}
		if !companyWayTaken(ctx) {
			return refuseNotTaken()
		}
		all, err := s.openAll(rows)
		if err != nil {
			return err
		}
		plan, err := planSave(all, in)
		if err != nil {
			return err
		}
		if plan.writesDraft() && refused != nil {
			return refused
		}
		row, err := s.carryOut(ctx, rows, in, plan)
		if err != nil {
			return err
		}
		shown, err = s.shown(ctx, row)
		return err
	})
	if err != nil {
		return Shown{}, err
	}
	return shown, nil
}

// ahead asks the provider what a save needs of it, while no transaction is open. It returns what is sent with what
// the provider said in it, and the refusal for a save that goes on to write a draft. That one waits until then, so
// that a call sent again is answered as the first was, even while the provider is down.
func (s *Service) ahead(ctx context.Context, in Saving) (Saving, *identity.Refusal, error) {
	rows, err := s.deps.Connections.Of(ctx, in.TenantID)
	if err != nil {
		return Saving{}, nil, fmt.Errorf("reading the connections of a company: %w", err)
	}
	all, err := s.openAll(rows)
	if err != nil {
		return Saving{}, nil, err
	}
	plan, err := planSave(all, in)
	if err == nil {
		if !plan.writesDraft() {
			// Where it has become one by the time the rows are locked, its provider was not asked.
			return in, refuseStale(), nil
		}
		var read Settings
		if read, err = s.reach(ctx, in); err == nil {
			in.Settings = read
			return in, nil, nil
		}
	}
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return in, refused, nil
	}
	return Saving{}, nil, err
}

// hold locks what a change of a company's connections is decided on until the transaction ends: the company and its
// rule, then the project's settings, then the connections. Whoever saves the rule, gives a domain up or changes
// another connection of the company waits. It returns the context with the settings that are held.
func (s *Service) hold(ctx context.Context, tenantID string) (context.Context, []identity.SignInConnection, error) {
	if _, err := s.deps.Rules.Hold(ctx, tenantID); err != nil {
		return ctx, nil, fmt.Errorf("holding the rule of a company: %w", err)
	}
	ctx, err := s.deps.Projects.Hold(ctx)
	if err != nil {
		return ctx, nil, fmt.Errorf("holding the project's settings: %w", err)
	}
	rows, err := s.deps.Connections.Lock(ctx, tenantID)
	if err != nil {
		return ctx, nil, fmt.Errorf("holding the connections of a company: %w", err)
	}
	return ctx, rows, nil
}

// carryOut does what was planned and records it, and returns the row as it is now. A plan to do nothing leaves
// nothing behind.
func (s *Service) carryOut(ctx context.Context, rows []identity.SignInConnection, in Saving, plan savePlan) (identity.SignInConnection, error) {
	row, what, was := plan.row, "", connectionIn(rows, plan.row.ID)
	var err error
	switch plan.do {
	case saveNewDraft:
		what, was = whatDraftMade, connectionIn(rows, plan.row.ReplacesID)
		row, err = s.writeDraft(ctx, in, plan)
	case saveDraft:
		what = whatDraftChanged
		row, err = s.writeDraft(ctx, in, plan)
	case saveTurnedOff:
		what = whatTurnedOff
		row, err = s.turnOff(ctx, rows, row)
	default:
		return row, nil
	}
	if err != nil {
		return identity.SignInConnection{}, err
	}
	changes, err := s.changesFrom(was, row, what)
	if err != nil {
		return identity.SignInConnection{}, fmt.Errorf("listing what changed of a connection: %w", err)
	}
	if err := s.record(ctx, row, what, changes); err != nil {
		return identity.SignInConnection{}, err
	}
	store.After(ctx, func(ctx context.Context) {
		s.logOf(ctx, row).Info("connection_saved", zap.String("what", what))
	})
	return row, nil
}

// writeDraft writes a new draft or changes the one there is, once its domain and whoever is to try it are right.
func (s *Service) writeDraft(ctx context.Context, in Saving, plan savePlan) (identity.SignInConnection, error) {
	if err := s.checkDomain(ctx, in.TenantID, in.DomainID); err != nil {
		return identity.SignInConnection{}, err
	}
	if in.TrierUserID != "" {
		if err := s.checkTrier(ctx, in.TenantID, in.TrierUserID); err != nil {
			return identity.SignInConnection{}, err
		}
	}
	row := plan.row
	if plan.fresh {
		sealed, err := secretcrypto.Encrypt(in.Secret, s.deps.SecretKey)
		if err != nil {
			return identity.SignInConnection{}, fmt.Errorf("encrypting a client secret: %w", err)
		}
		row.SecretEncrypted = []byte(sealed)
	}
	if plan.do == saveDraft {
		return s.change(ctx, row)
	}
	row.ProjectID, row.CreatedBy, row.CreatedAtMs = identity.ProjectOf(ctx).ID, identity.CallerOf(ctx).By(), s.now()
	added, err := s.deps.Connections.Add(ctx, row)
	switch {
	case err != nil:
		return identity.SignInConnection{}, fmt.Errorf("writing a draft: %w", err)
	case !added:
		return identity.SignInConnection{}, refuseDraftWaits()
	}
	return row, nil
}

// turnOff turns the connection off that is on, while everybody it let in has another way.
func (s *Service) turnOff(ctx context.Context, rows []identity.SignInConnection, row identity.SignInConnection) (identity.SignInConnection, error) {
	if err := s.keepsDoorsOpen(ctx, row.TenantID, rows, row.ID); err != nil {
		return identity.SignInConnection{}, err
	}
	row, err := s.change(ctx, row)
	if err != nil {
		return identity.SignInConnection{}, err
	}
	return row, s.letGo(ctx, rows, row.ID)
}

// change writes a row that is locked and returns it at its next version. Nobody else can have changed it, so one that
// is not written is a fault.
func (s *Service) change(ctx context.Context, row identity.SignInConnection) (identity.SignInConnection, error) {
	written, err := s.deps.Connections.Change(ctx, row, row.Version)
	switch {
	case err != nil:
		return identity.SignInConnection{}, fmt.Errorf("changing the connection %s: %w", row.ID, err)
	case !written:
		return identity.SignInConnection{}, fmt.Errorf("the connection %s changed while it was held", row.ID)
	}
	row.Version++
	return row, nil
}

// shown is a row as its company sees it.
func (s *Service) shown(ctx context.Context, row identity.SignInConnection) (Shown, error) {
	set, err := readSettings(row)
	if err != nil {
		return Shown{}, err
	}
	origin, err := s.deps.Origins.Of(ctx)
	if err != nil {
		return Shown{}, fmt.Errorf("reading at which address the project's pages are: %w", err)
	}
	return show(row, set, origin), nil
}

// planSave decides what a save does to the connections a company has. It changes nothing and asks nobody.
//
// What is there already is changed by nobody who sends it again, whatever version they send, as that is a call that
// was sent twice. Everything else must have been made from the version there is.
func planSave(rows []opened, in Saving) (savePlan, error) {
	draft := openedOf(rows, in.DomainID, StateDraft)
	if in.ID == "" {
		switch {
		case in.State == StateOn || in.State == StateOff:
			return savePlan{}, identity.Refuse(connect.CodeInvalidArgument, refusal.ConnectionNotTried,
				"A new sign-in is a draft until somebody came in through it.")
		case draft == nil:
			return planDraft(rows, nil, in)
		case sameContents(*draft, in):
			return leave(*draft), nil
		default:
			return savePlan{}, refuseDraftWaits()
		}
	}

	at := slices.IndexFunc(rows, func(row opened) bool { return row.ID == in.ID })
	if at < 0 {
		return savePlan{}, refuseNotFound()
	}
	have := rows[at]
	switch {
	case have.DomainID != in.DomainID:
		return savePlan{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionDomainInvalid,
			"A sign-in stays with the domain it was made for. Make a new one for another domain.")
	case in.State == StateOn && have.State != StateOn:
		return savePlan{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionNotTried,
			"This sign-in turns on by itself once somebody who may try it came in through it.")
	case in.State == StateOff:
		return planOff(have, in)
	}

	switch stale := have.Version != in.ExpectedVersion; {
	case have.State != StateOff && sameContents(have, in):
		return leave(have), nil
	case have.State == StateOn && draft != nil && sameContents(*draft, in):
		return leave(*draft), nil
	case stale:
		return savePlan{}, refuseStale()
	case have.State != StateDraft && draft != nil:
		return savePlan{}, refuseDraftWaits()
	default:
		return planDraft(rows, &have, in)
	}
}

// planOff decides what a call does that asks for a connection to be off. It changes nothing else of one, so that
// turning a sign-in off never waits for a provider that is down.
func planOff(have opened, in Saving) (savePlan, error) {
	switch {
	case have.State == StateDraft:
		return savePlan{}, refuseSetting("A draft is not on, so it is not turned off. Remove it instead.")
	case have.State == StateOff && sameContents(have, in):
		return leave(have), nil
	case have.Version != in.ExpectedVersion:
		return savePlan{}, refuseStale()
	case !sameContents(have, in):
		return savePlan{}, refuseSetting("Turning a sign-in off changes nothing else of it. Send the changes in a call of their own.")
	}
	row := have.SignInConnection
	row.State = StateOff
	return savePlan{do: saveTurnedOff, row: row}, nil
}

// planDraft makes the draft a save writes. It is the row of have where that is a draft or is off, and a new one
// where that is on or nil. It names the one that is on for its domain as the one whose place it takes. What was
// tried before is not what it holds now, so it counts as not tried.
func planDraft(rows []opened, have *opened, in Saving) (savePlan, error) {
	plan := savePlan{do: saveNewDraft, fresh: in.Secret != ""}
	if have != nil && have.State != StateOn {
		plan.do, plan.row = saveDraft, have.SignInConnection
	} else {
		plan.row = identity.SignInConnection{ID: identity.NewID(), TenantID: in.TenantID, DomainID: in.DomainID, Version: 1}
	}
	set := in.Settings
	set.Health, set.Provider = Health{}, Provider{}
	if plan.do == saveDraft {
		set.Provider = have.settings.Provider
	}
	settings, err := set.row()
	if err != nil {
		return savePlan{}, fmt.Errorf("writing the settings of a connection: %w", err)
	}
	secret, err := secretLeft(have, in)
	if err != nil {
		return savePlan{}, err
	}
	row := &plan.row
	row.Name, row.Protocol, row.Settings, row.SecretEncrypted = in.Name, in.Protocol, settings, secret
	row.MakesAccounts, row.TrierUserID = in.MakesAccounts, in.TrierUserID
	row.State, row.ReplacesID, row.TriedAtMs, row.TriedBy = StateDraft, "", 0, ""
	if on := openedOf(rows, in.DomainID, StateOn); on != nil {
		row.ReplacesID = on.ID
	}
	return plan, nil
}

// secretLeft returns the encrypted secret of have that goes on with what somebody sends, or none: they sent one, or
// there was none, or SAML needs none. Where the one there is was given for another issuer or client, whoever sends
// this has to give one again.
func secretLeft(have *opened, in Saving) ([]byte, error) {
	switch {
	case in.Secret != "", in.Protocol != ProtocolOIDC, have == nil, have.secret == "":
		return nil, nil
	case secretStays(have.settings, in.Settings):
		return have.SecretEncrypted, nil
	default:
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.ConnectionSecretNeeded,
			"The issuer or the client is another one now, so its secret must be given too.")
	}
}

// openedOf returns the connection of a company that is in a state for a domain, or nil. There is one draft and one
// that is on for a domain at most.
func openedOf(rows []opened, domainID, state string) *opened {
	at := slices.IndexFunc(rows, func(row opened) bool { return row.DomainID == domainID && row.State == state })
	if at < 0 {
		return nil
	}
	return &rows[at]
}

// leave is the plan that changes nothing and answers with a row as it is.
func leave(row opened) savePlan { return savePlan{do: saveNothing, row: row.SignInConnection} }

// reach asks the provider for what it says of itself, so that a mistyped address is refused while whoever typed it
// is still there. It runs outside any transaction, and returns the settings with what was read.
//
// A refusal says whether nothing answered or what did was wrong, and never what that was: the address may be
// anybody's, and nobody reads pages through this server.
func (s *Service) reach(ctx context.Context, in Saving) (Settings, error) {
	if in.Protocol == ProtocolOIDC {
		err := s.deps.Issuers.Reach(ctx, issuerToRead(*in.Settings.OIDC))
		switch {
		case err == nil:
			return in.Settings, nil
		case isNoAnswer(err):
			return Settings{}, s.unreached(ctx, in.TenantID, err, "no_answer", "The provider does not answer at this address.")
		default:
			return Settings{}, s.unreached(ctx, in.TenantID, err, "not_as_typed", "What is at this address is not the description of the "+
				"issuer you typed. Check it to the last letter, a slash at its end included.")
		}
	}
	set := *in.Settings.SAML
	if set.MetadataURL != "" {
		xml, err := s.fetchMetadata(ctx, set.MetadataURL)
		if err != nil {
			return Settings{}, s.unreached(ctx, in.TenantID, err, "no_metadata", "The provider's metadata cannot be read at this address. Check it.")
		}
		set.MetadataXML, set.ReadAtMs = xml, s.now()
	}
	if _, err := readMetadata(set.MetadataXML); err != nil {
		return Settings{}, err
	}
	return Settings{SAML: &set}, nil
}

// isNoAnswer says whether nothing answered at an address. One inside the host's own network counts as one where
// nothing is, so that nobody finds out through this server what is there.
func isNoAnswer(err error) bool {
	var network net.Error
	return errors.Is(err, netguard.ErrBlocked) || errors.As(err, &network)
}

// unreached is the refusal of a provider that could not be read, for a reason that goes into the log.
func (s *Service) unreached(ctx context.Context, tenantID string, err error, why, say string) error {
	if errors.Is(err, context.Canceled) {
		// The caller hung up, which says nothing of the provider. What it was asked for stays out of the error.
		return fmt.Errorf("asking a company's provider: %w", context.Canceled)
	}
	observability.LoggerFor(ctx, s.deps.Log).Info("connection_unreachable",
		refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.TenantID(tenantID), zap.String("why", why))
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionUnreachable, say)
}

// checkDomain refuses a connection for a domain it could never speak for. Another company's domain is refused as one
// that nobody has: neither is among this company's.
func (s *Service) checkDomain(ctx context.Context, tenantID, domainID string) error {
	domains, err := s.deps.Domains.Of(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("reading the domains of a company: %w", err)
	}
	refuse := func(say string) error {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionDomainInvalid, say)
	}
	if domainID == "" {
		if !slices.ContainsFunc(domains, speaksForItself) {
			return refuse("Verify a domain first. A company's own sign-in only speaks for addresses on its domains.")
		}
		return nil
	}
	at := slices.IndexFunc(domains, func(d identity.Domain) bool { return d.ID == domainID })
	switch {
	case at < 0:
		return refuse("The company does not have this domain.")
	case domains[at].AliasOfDomainID != "":
		return refuse("This domain stands for another of the company's. Choose that one.")
	case !speaksForItself(domains[at]):
		return refuse("Verify this domain first.")
	}
	return nil
}

// speaksForItself says whether a company verified a domain that stands for no other of its own.
func speaksForItself(d identity.Domain) bool {
	return d.Status == "verified" && d.AliasOfDomainID == ""
}

// checkTrier refuses to name somebody for a try who could not make it. The refusal is the same for an account that
// does not exist, one elsewhere and one that is not active. Whether they hold an address on the domain is asked when
// they try, as they may add it first.
func (s *Service) checkTrier(ctx context.Context, tenantID, userID string) error {
	place, err := s.deps.Places.Place(ctx, tenantID, userID)
	if err != nil {
		return fmt.Errorf("reading the place of whoever is to try a draft: %w", err)
	}
	if place == nil || place.Status != identity.PlaceActive {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionTrierInvalid,
			"Whoever is to try this sign-in must be an active member of the company.")
	}
	return nil
}

// Remove takes a connection away. One that is on goes only while everybody who belongs to the company has another
// way in.
//
// A sign-in that is under way through it ends refused. The sessions it opened stay until their own end: what they
// proved was true.
func (s *Service) Remove(ctx context.Context, tenantID, connectionID string) error {
	return s.deps.DB.InTx(ctx, func(ctx context.Context) error {
		ctx, rows, err := s.hold(ctx, tenantID)
		if err != nil {
			return err
		}
		row := connectionIn(rows, connectionID)
		if row == nil {
			return refuseNotFound()
		}
		if row.State == StateOn {
			if err := s.keepsDoorsOpen(ctx, tenantID, rows, row.ID); err != nil {
				return err
			}
		}
		if err := s.letGo(ctx, rows, row.ID); err != nil {
			return err
		}
		return s.end(ctx, *row, whatRemoved)
	})
}

// end deletes a connection that is locked, with the accounts at its provider: nobody asks that one any more, so they
// open nothing and must not count as a way in.
//
// The list says only what its own columns held: settings that cannot be read must not keep a connection there.
func (s *Service) end(ctx context.Context, row identity.SignInConnection, what string) error {
	if _, err := s.deps.Connections.Delete(ctx, row.ID); err != nil {
		return fmt.Errorf("deleting the connection %s: %w", row.ID, err)
	}
	if _, err := s.deps.Subjects.EndSource(ctx, identity.KindCompany, row.ID); err != nil {
		return fmt.Errorf("ending the accounts at the provider of the connection %s: %w", row.ID, err)
	}
	changes, err := identity.ChangesBetween(columnValues(row), nil)
	if err != nil {
		return fmt.Errorf("listing what a connection was: %w", err)
	}
	if err := s.record(ctx, row, what, changes); err != nil {
		return err
	}
	store.After(ctx, func(ctx context.Context) {
		s.logOf(ctx, row).Info("connection_removed", zap.String("what", what))
	})
	return nil
}

// keepsDoorsOpen refuses to let a connection go while somebody could enter the company no other way. An owner who
// may come in past the rule does not count as a way in: that is for a day when something is broken. The rule is
// held, so the one it counts under is the one that stands when the transaction ends.
func (s *Service) keepsDoorsOpen(ctx context.Context, tenantID string, rows []identity.SignInConnection, goneID string) error {
	var left []identity.SignInConnection
	for _, row := range rows {
		if row.State == StateOn && row.ID != goneID {
			left = append(left, row)
		}
	}
	n, err := s.deps.WaysLeft.ShutOut(ctx, tenantID, left)
	if err != nil {
		return fmt.Errorf("counting who could come in no other way: %w", err)
	}
	if n == 0 {
		return nil
	}
	who := "One person"
	if n > 1 {
		who = strconv.Itoa(n) + " people"
	}
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionLastWayIn,
		who+" could enter no other way. Change the rule first.")
}

// letGo makes a draft forget the connection it was to replace, when that one is turned off or removed. It then turns
// on by itself once tried. Its version goes up, so a try that is under way is refused and begins again.
func (s *Service) letGo(ctx context.Context, rows []identity.SignInConnection, goneID string) error {
	for _, row := range rows {
		if row.ReplacesID != goneID {
			continue
		}
		row.ReplacesID = ""
		if _, err := s.change(ctx, row); err != nil {
			return err
		}
	}
	return nil
}

// record writes that a connection changed, and what each setting was and is. Every owner and admin of the company is told,
// whoever did it.
//
// What the product's staff do has a second line, which tells the company so.
func (s *Service) record(ctx context.Context, row identity.SignInConnection, what string, changes []identity.AuditChange) error {
	caller := identity.CallerOf(ctx)
	event := identity.Event{Type: "sign_in.changed", TenantID: row.TenantID, UserID: caller.UserID}
	if err := s.deps.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("writing the event of a connection: %w", err)
	}
	line := func(kind string, details map[string]any) (identity.AuditEvent, error) {
		raw, err := json.Marshal(details)
		return identity.AuditEvent{TenantID: row.TenantID, EventType: kind, Target: row.ID, Success: true, Details: raw}, err
	}
	details := map[string]any{"what": what, "protocol": row.Protocol, "domain_id": row.DomainID, "version": row.Version}
	if len(changes) > 0 {
		details["changes"] = changes
	}
	changed, err := line("connection_changed", details)
	if err != nil {
		return fmt.Errorf("writing down a change of a connection: %w", err)
	}
	lines := []identity.AuditEvent{changed}
	if caller.Staff {
		staffs, err := line("staff_change", map[string]any{"what": what})
		if err != nil {
			return fmt.Errorf("writing down a change of a connection: %w", err)
		}
		lines = append(lines, staffs)
	}
	if err := s.deps.Events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing the audit lines of a connection: %w", err)
	}
	return nil
}

// Dropped ends the connections of a domain the company is giving up, in the transaction that gives it up. It does not
// ask who could still come in: the addresses on the domain are the company's no more, and whoever gives a domain up
// is refused for that before this is called.
//
// One that names no domain stays: it speaks for whatever verified domains are left.
//
// It is recorded as work nobody asked for. Whoever calls may be of the company that proved the domain now, and this one
// must not learn from its own list who they are. Who gives a domain up stands in the line of the domain.
func (s *Service) Dropped(ctx context.Context, tenantID, domainID string) error {
	ctx = identity.WithCaller(ctx, identity.Caller{})
	rows, err := s.deps.Connections.Lock(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("holding the connections of a company: %w", err)
	}
	for _, row := range rows {
		if row.DomainID != domainID {
			continue
		}
		if err := s.end(ctx, row, whatDomainDropped); err != nil {
			return err
		}
	}
	return nil
}

// refuseNotTaken is the refusal where the project does not let companies use a sign-in of their own.
func refuseNotTaken() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionNotAllowed,
		"This product does not let companies use a sign-in of their own.")
}

// refuseNotFound is the refusal of a connection the company does not have. The second of two who remove one at once
// is told so too.
func refuseNotFound() error {
	return identity.NoSuchConnection()
}

// refuseDraftWaits is the refusal of a second draft for one domain.
func refuseDraftWaits() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.ConnectionDraftWaits,
		"This domain already has a draft that waits to be tried. Change that one, or remove it.")
}

// refuseStale is the refusal of a change that was made from what the connection no longer is.
func refuseStale() *identity.Refusal {
	return identity.Refuse(connect.CodeAborted, refusal.ConnectionVersionStale,
		"Somebody changed this sign-in in the meantime. Look at it again, and save once more.")
}
