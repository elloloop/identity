package attach

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// errOtherProject says that a call asked for the attached logins of a project that is not its own.
var errOtherProject = errors.New("attached logins are of another project than the call")

// onlyPublicMail is what ProjectWays.OwnAddresses says where only an address at a public mail provider is a person's
// own.
const onlyPublicMail = "public_mail"

// dayMs is how long a day is.
const dayMs = int64(24 * 60 * 60 * 1000)

// Accounts lists the logins a phone or an address signs in with now, each to an account a company made, in the order
// they were attached. Only whoever proved the phone or the address may be told any of it: a caller that asks before
// that, such as to decide whether a code is sent, answers the same whatever it finds. The person's own account is not
// among them.
//
// A rule that cannot be read fails the call. An account left out silently would let the person into their own account
// without asking which one they meant. So does another project than the call's, whose days and rules are not known here.
//
// The project may have changed which addresses are a person's own since one was attached, and then that one opens
// nothing either.
func (s *Service) Accounts(ctx context.Context, projectID, kind, value string) ([]identity.AttachedLogin, error) {
	if kind != identity.KindPhone && kind != identity.KindEmail {
		return nil, nil
	}
	project := identity.ProjectOf(ctx)
	if projectID != project.ID {
		return nil, errOtherProject
	}
	if kind == identity.KindEmail && !s.ownAddress(project.Ways, value[strings.LastIndex(value, "@")+1:]) {
		return nil, nil
	}
	now := s.now()
	live := liveAfter(now, project.Ways.AttachedUnusedDays)
	openings, err := s.attached.Openings(ctx, projectID, kind, value, live, now)
	if err != nil {
		return nil, fmt.Errorf("reading what a phone or an address is attached to: %w", err)
	}
	// A company has a phone or an address on one account at most, so each rule here is read once.
	var logins []identity.AttachedLogin
	for _, o := range openings {
		rule, err := s.rules.Of(ctx, o.TenantID)
		if err != nil {
			return nil, fmt.Errorf("reading a company's rule: %w", err)
		}
		if opens(o, rule, live) {
			logins = append(logins, o.AttachedLogin)
		}
	}
	return logins, nil
}

// Use says that a login has just signed in to its account, and refuses one that no longer opens it. Whoever writes a
// proof made with one has locked the account and calls it first, in the same transaction, whether that opens a session
// or adds to one. The row stays locked until then, so taking the login off at the same moment either comes first and
// this refuses, or waits and then ends the session this one opened.
//
// A refusal leaves the login as it was, also where the caller's transaction goes on.
func (s *Service) Use(ctx context.Context, id, userID string) (identity.AttachedLogin, error) {
	var used identity.AttachedLogin
	err := s.db.InTx(ctx, func(ctx context.Context) error {
		project, now := identity.ProjectOf(ctx), s.now()
		login, err := s.attached.Stamp(ctx, project.ID, id, userID, liveAfter(now, project.Ways.AttachedUnusedDays), now)
		if err != nil {
			return fmt.Errorf("noting that an attached login was used: %w", err)
		}
		if login == nil {
			return opensNoMore()
		}
		open, err := s.Accounts(ctx, project.ID, login.Kind, login.Value)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(open, func(o identity.AttachedLogin) bool { return o.ID == login.ID }) {
			return opensNoMore()
		}
		used = *login
		return nil
	})
	if err != nil {
		return identity.AttachedLogin{}, err
	}
	return used, nil
}

// opensNoMore is one answer for a login that was taken off, went unused too long or is not allowed any more.
func opensNoMore() error {
	return identity.Refuse(connect.CodeFailedPrecondition, refusal.AttachedOpensNoMore,
		"This phone or address no longer opens that account.")
}

// Of returns what is attached to accounts and was used recently enough to sign in, account by account, in the order it
// was attached. One that went unused too long is as good as deleted, so it is in no list. The values are whole: whoever
// shows them to a company's admins shows identity.Hidden of them.
//
// It does not ask the company's rule, as turning a kind off deletes what was attached by it. An address that the
// project no longer counts as a person's own opens nothing and is still listed: it is kept, and can be taken off.
func (s *Service) Of(ctx context.Context, userIDs ...string) ([]identity.AttachedLogin, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}
	project := identity.ProjectOf(ctx)
	logins, err := s.attached.OfAccounts(ctx, project.ID, userIDs, liveAfter(s.now(), project.Ways.AttachedUnusedDays))
	if err != nil {
		return nil, fmt.Errorf("reading what is attached to accounts: %w", err)
	}
	return logins, nil
}

// opens decides whether a login signs in to its account now. The account must be active and in its company, as it
// opens nothing else. An address whose domain a company has verified is that company's, so it opens nothing here even
// in the moment before it is deleted.
func opens(o store.AttachedOpening, rule identity.TenantRule, liveAfterMs int64) bool {
	return allows(rule, o.Kind) &&
		identity.IsActiveStatus(o.UserStatus) &&
		o.PlaceActive &&
		!o.TenantSuspended &&
		!o.OnCompanyDomain &&
		o.LastUsedAtMs > liveAfterMs
}

// ownAddress says whether the project counts an address on a domain as a person's own. One on a domain that the product
// keeps to give companies names under never is, also while no company has it: the mail service that makes the mailboxes
// there may hand the same address to somebody else.
func (s *Service) ownAddress(ways identity.ProjectWays, domain string) bool {
	return !door.OfProduct(ways.MailDomains, domain) &&
		(ways.OwnAddresses != onlyPublicMail || s.mailProviders.IsPublicEmailDomain(domain))
}

// allows says whether a rule lets people attach something of kind. The two kinds are settings of their own.
func allows(rule identity.TenantRule, kind string) bool {
	switch kind {
	case identity.KindPhone:
		return rule.AttachedPhonesAllowed
	case identity.KindEmail:
		return rule.AttachedAddressesAllowed
	default:
		return false
	}
}

// liveAfter is the time after which a login must have been used to sign in still: days before nowMs. One last used at
// that time or before is quiet, which is the moment identity.AttachedLogin.StopsAtMs names.
func liveAfter(nowMs int64, days int) int64 {
	return nowMs - int64(days)*dayMs
}
