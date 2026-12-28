package nonhuman

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/events"
)

// NewIdentity is an identity to make. OwnerUserID or TenantID says whose it will be, and neither means the caller's
// own. RequestID is the caller's word for this request: the same one again answers with the same identity.
type NewIdentity struct {
	Name        string
	AvatarURL   string
	OwnerUserID string
	TenantID    string
	RequestID   string
}

// owner is whose an identity is to be: one of the two is set.
type owner struct {
	userID   string
	tenantID string
}

// Create makes a non-human identity: for the caller, for somebody else by an admin of the project, or as a company's
// own by one of its admins. The same request sent again answers with what it made the first time, for as long as
// neither the identity, nor its owner, nor its maker changed in a way that ends that.
func (s *Service) Create(ctx context.Context, surface Surface, n NewIdentity) (Identity, error) {
	policy, err := s.policyNow(ctx, surface, ActionCreate)
	if err != nil {
		return Identity{}, err
	}
	if n.Name, n.AvatarURL, err = readProfile(n.Name, n.AvatarURL); err != nil {
		return Identity{}, err
	}
	if err := readRequestID(n.RequestID); err != nil {
		return Identity{}, err
	}
	caller := identity.CallerOf(ctx)
	o, err := ownerOf(surface, caller, n)
	if err != nil {
		return Identity{}, err
	}
	var made store.NonHumanAccount
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		atMs, err := s.holdOwner(ctx, policy, surface, caller, o)
		if err != nil {
			return err
		}
		made, err = s.makeOnce(ctx, policy, receiptCaller(surface, caller), n, o, atMs)
		return err
	})
	if err != nil {
		return Identity{}, err
	}
	return oneDescribed(policy, made)
}

// holdOwner locks whoever asks for a new identity and whoever is to own it, and refuses where either may not. It
// returns the moment the identity is made at, read once there is nothing left to wait for.
//
// An owner that is not there, one that may own none and one of another project have the same answer.
func (s *Service) holdOwner(ctx context.Context, p Policy, surface Surface, caller identity.Caller, o owner) (atMs int64, err error) {
	ids := []string{o.userID}
	if surface == SurfaceOwn { // Everybody else's account is in another project, or is none.
		ids = append(ids, caller.UserID)
	}
	held, err := s.d.Accounts.LockPeople(ctx, identity.ProjectOf(ctx).ID, ids)
	if err != nil {
		return 0, fmt.Errorf("locking the owner of a new non-human identity: %w", err)
	}
	if o.tenantID != "" {
		if _, err := s.d.Places.Hold(ctx, o.tenantID); err != nil {
			return 0, fmt.Errorf("locking the company of a new non-human identity: %w", err)
		}
	}
	atMs = s.now()
	if err := mayCreate(p, surface, caller, among(held, caller.UserID), o); err != nil {
		return 0, err
	}
	if o.userID != "" {
		if err := s.canOwn(ctx, among(held, o.userID), connect.CodeInvalidArgument); err != nil {
			return 0, err
		}
	}
	return atMs, nil
}

// among returns one of the accounts that were locked, or nil where it was not there.
func among(held map[string]store.NonHumanAccount, id string) *store.NonHumanAccount {
	account, ok := held[id]
	if !ok {
		return nil
	}
	return &account
}

// makeOnce makes the identity, or answers with the one that the same request made before. The receipt is written before
// the identity, so of two at once the second waits for the first there, and never makes one.
func (s *Service) makeOnce(ctx context.Context, p Policy, callerID string, n NewIdentity, o owner, atMs int64) (store.NonHumanAccount, error) {
	id := identity.NewID()
	if n.RequestID == "" {
		return s.insert(ctx, p, id, n, o, atMs)
	}
	receipt := store.NonHumanReceipt{
		ProjectID:   identity.ProjectOf(ctx).ID,
		CallerID:    callerID,
		RequestID:   n.RequestID,
		Fingerprint: fingerprint(n.Name, n.AvatarURL, o),
		IdentityID:  id,
		OwnerID:     o.userID,
	}
	first, err := s.d.Receipts.Insert(ctx, receipt)
	if err != nil {
		return store.NonHumanAccount{}, fmt.Errorf("keeping the receipt of a new non-human identity: %w", err)
	}
	if !first {
		return s.replayed(ctx, callerID, n.RequestID, receipt.Fingerprint)
	}
	return s.insert(ctx, p, id, n, o, atMs)
}

// insert writes a new identity in the transaction of Create, with its place where it is a company's own. It is made a
// member, whoever makes it.
//
// A company is one owner. The owner's row, or the company, is held, so two at once are counted one after the other.
func (s *Service) insert(ctx context.Context, p Policy, id string, n NewIdentity, o owner, atMs int64) (store.NonHumanAccount, error) {
	has, err := s.count(ctx, o)
	if err != nil {
		return store.NonHumanAccount{}, err
	}
	if has >= p.MaxPerOwner {
		return store.NonHumanAccount{}, identity.Refuse(connect.CodeResourceExhausted, refusal.NonHumanLimit,
			"this owner has reached the project's limit of non-human identities")
	}
	who := store.NonHumanAccount{
		ID:              id,
		Kind:            identity.UserKindNonHuman,
		Name:            n.Name,
		AvatarURL:       n.AvatarURL,
		Role:            identity.RoleMember,
		Status:          identity.StatusActive,
		AtHome:          true,
		CreatedAtMs:     atMs,
		UpdatedAtMs:     atMs,
		OwnerUserID:     o.userID,
		OwnerTenantID:   o.tenantID,
		AllowedNetworks: json.RawMessage("[]"),
	}
	if err := s.d.Accounts.Insert(ctx, identity.ProjectOf(ctx).ID, who); err != nil {
		return store.NonHumanAccount{}, fmt.Errorf("adding a non-human identity: %w", err)
	}
	if o.tenantID != "" {
		place := identity.NewPlace{TenantID: o.tenantID, UserID: id, Source: identity.ByCreating, Role: identity.RoleMember}
		if _, err := s.d.Members.Join(ctx, place); err != nil {
			return store.NonHumanAccount{}, fmt.Errorf("giving a new non-human identity its place in its company: %w", err)
		}
	}
	if err := s.announce(ctx, who, atMs, events.EventUserCreated); err != nil {
		return store.NonHumanAccount{}, err
	}
	return who, s.keepLine(ctx, audit.EventNonHumanIdentityCreated, who, nil)
}

// count says how many identities an owner has, suspended ones too.
func (s *Service) count(ctx context.Context, o owner) (has int, err error) {
	projectID := identity.ProjectOf(ctx).ID
	if o.tenantID != "" {
		has, err = s.d.Accounts.CountByTenant(ctx, projectID, o.tenantID)
	} else {
		has, err = s.d.Accounts.CountByOwner(ctx, projectID, o.userID)
	}
	if err != nil {
		return 0, fmt.Errorf("counting the non-human identities of an owner: %w", err)
	}
	return has, nil
}

// replayed answers a request that was carried out before. It writes no event, as nothing happened.
//
// Once the identity, its owner or its maker changed in a way that ended the receipt, the request is refused for ever:
// whoever sends it may have no more to do with the identity.
func (s *Service) replayed(ctx context.Context, callerID, requestID, print string) (store.NonHumanAccount, error) {
	projectID := identity.ProjectOf(ctx).ID
	receipt, err := s.d.Receipts.Get(ctx, projectID, callerID, requestID)
	if err != nil {
		return store.NonHumanAccount{}, fmt.Errorf("reading the receipt of a non-human identity: %w", err)
	}
	switch {
	case receipt == nil:
		return store.NonHumanAccount{}, errors.New("reading the receipt of a non-human identity: it is gone although it was just found")
	case receipt.Fingerprint != print:
		return store.NonHumanAccount{}, identity.Refuse(connect.CodeAlreadyExists, refusal.NonHumanRequestReused,
			"client_request_id was used for another non-human identity")
	case receipt.Invalidated:
		return store.NonHumanAccount{}, identity.Refuse(connect.CodePermissionDenied, refusal.NonHumanReceiptEnded,
			"caller may not manage this non-human identity")
	}
	who, err := s.d.Accounts.Get(ctx, projectID, receipt.IdentityID)
	if err != nil {
		return store.NonHumanAccount{}, fmt.Errorf("reading the non-human identity of a receipt: %w", err)
	}
	if who == nil {
		return store.NonHumanAccount{}, errors.New("reading the non-human identity of a receipt: it is gone and its receipt still answers")
	}
	return *who, s.keepLine(ctx, audit.EventNonHumanIdentityCreated, *who, map[string]any{"replayed": true})
}

// ownerOf says whose a new identity is to be, from what the request names and where it came from. That a caller may
// name somebody else, or this company, is the gate's to say.
func ownerOf(surface Surface, caller identity.Caller, n NewIdentity) (owner, error) {
	o := owner{userID: strings.TrimSpace(n.OwnerUserID), tenantID: strings.TrimSpace(n.TenantID)}
	switch {
	case o.userID != "" && o.tenantID != "":
		return owner{}, identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid,
			"name an owner or an organisation, not both")
	case o.tenantID != "" && surface != SurfaceOwn:
		return owner{}, identity.Refuse(connect.CodeFailedPrecondition, refusal.NonHumanCompanysOwn,
			"an organisation's own non-human identity is made from inside the organisation")
	case o != (owner{}):
		return o, nil
	case surface == SurfaceOwn && caller.UserID != "":
		return owner{userID: caller.UserID}, nil
	default:
		return owner{}, identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid, "owner_user_id is required")
	}
}

// mayCreate refuses who may not make this identity now, by the project's setting for people's own. account is the
// caller's row, or nil where the project has none.
//
// A company's own is not asked here: that the caller may make one was the gate's, and the project's setting is about
// people's own only.
func mayCreate(p Policy, surface Surface, caller identity.Caller, account *store.NonHumanAccount, o owner) error {
	if surface != SurfaceOwn || o.tenantID != "" {
		return nil
	}
	runsProject := caller.Claims.Role == identity.RoleOwner || caller.Claims.Role == identity.RoleAdmin
	if account == nil || account.Role == identity.RoleGuest || (p.WhoMayCreate == createAdmins && !runsProject) {
		return identity.Refuse(connect.CodePermissionDenied, refusal.NonHumanAdminsOnly,
			"caller may not manage this non-human identity")
	}
	return nil
}

// readProfile cleans and checks the name and the picture of an identity. A picture is an address other people's apps
// fetch, so it is an https one or none.
func readProfile(name, avatarURL string) (cleanName, cleanURL string, err error) {
	invalid := func(what string) error {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid, what)
	}
	name, avatarURL = strings.TrimSpace(name), strings.TrimSpace(avatarURL)
	switch {
	case name == "":
		return "", "", invalid("name is required")
	case !utf8.ValidString(name):
		return "", "", invalid("name is not valid UTF-8")
	case utf8.RuneCountInString(name) > maxNameRunes:
		return "", "", invalid(fmt.Sprintf("name is longer than %d characters", maxNameRunes))
	case strings.ContainsFunc(name, unseen):
		return "", "", invalid("name contains control or invisible formatting characters")
	case identity.ReadsAsMailbox(name):
		return "", "", invalid("name reads as an email address")
	case avatarURL == "":
		return name, "", nil
	case len(avatarURL) > maxAvatarBytes:
		return "", "", invalid(fmt.Sprintf("avatar_url is longer than %d bytes", maxAvatarBytes))
	}
	if at, err := url.Parse(avatarURL); err != nil || at.Scheme != "https" || at.Host == "" || !utf8.ValidString(avatarURL) {
		return "", "", invalid("avatar_url must be an absolute https URL")
	}
	return name, avatarURL, nil
}

// unseen says whether a character of a name would not be seen, or would make the name look like another: a control, a
// break of the line, or invisible formatting. The zero-width joiner and non-joiner are formatting too, and are let
// through, as Persian, the Indic scripts and emoji are written with them.
func unseen(r rune) bool {
	if r == '\u200c' || r == '\u200d' {
		return false
	}
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// readRequestID checks a client_request_id. None is allowed.
func readRequestID(id string) error {
	if len(id) > maxRequestIDBytes || !utf8.ValidString(id) || strings.ContainsFunc(id, unicode.IsControl) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.NonHumanInvalid,
			fmt.Sprintf("client_request_id must be at most %d UTF-8 bytes without controls", maxRequestIDBytes))
	}
	return nil
}

// fingerprint is a digest of what a creation asks for, so the same request is told from another under the same id. Each
// value comes after its length, so none can run into the next.
//
// A receipt keeps it for ever: a digest made another way would refuse every request that is sent again from before. A
// company's own has a value more, so it never equals a person's.
func fingerprint(name, avatarURL string, o owner) string {
	values := []string{name, avatarURL, o.userID}
	if o.tenantID != "" {
		values = append(values, "tenant:"+o.tenantID)
	}
	h := sha256.New()
	_, _ = h.Write([]byte("agent-create-v1"))
	for _, value := range values {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(value))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// receiptCaller names whoever sent a creation in its receipt. Callers with no account in the project get a name of
// their own kind, so that none ever answers another's request. No id of an account has a colon in it.
func receiptCaller(surface Surface, caller identity.Caller) string {
	switch {
	case surface == SurfaceProject:
		return "console:" + caller.UserID
	case surface == SurfaceOperator && caller.UserID == "":
		return "operator:admin-secret"
	case surface == SurfaceOperator:
		return "operator:" + caller.UserID
	default:
		return caller.UserID
	}
}

// ConsoleLeft ends what a console account's creations still answer in the project, when its place among the project's
// owners ends. An account of the project needs no such call: the database ends its receipts when its row changes.
//
// It belongs in the transaction of whoever ends that place, asks nothing of the caller and writes no line: the end of
// the place is the line.
func (s *Service) ConsoleLeft(ctx context.Context, accountID string) error {
	callerID := receiptCaller(SurfaceProject, identity.Caller{UserID: accountID})
	if err := s.d.Receipts.EndCaller(ctx, identity.ProjectOf(ctx).ID, callerID); err != nil {
		return fmt.Errorf("ending the receipts of a console account: %w", err)
	}
	return nil
}
