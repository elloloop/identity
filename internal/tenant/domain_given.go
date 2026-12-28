package tenant

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// namesOfHosts are parts of a name that mail programs, name servers and browsers look for by themselves, without the
// number a second one has, as in mx2. Whoever had one under the product's own domain would be taken for the product's
// servers. They are beside the names that speak for a domain (identity.SpeaksForDomain).
var namesOfHosts = []string{
	"account", "api", "app", "auth", "autoconfig", "autodiscover", "caldav", "calendar", "carddav", "cdn", "console",
	"dav", "dns", "exchange", "gateway", "groupware", "host", "id", "identity", "imap", "imaps", "jmap", "localhost",
	"login", "mail", "mailbox", "mailhost", "mailserver", "mobile", "mta", "mtasts", "mx", "ns", "owa", "pop",
	"proxy", "relay", "server", "sftp", "signin", "smtp", "smtps", "sso", "static", "status", "submission",
	"test", "vpn", "webmail", "wpad",
}

// mailServiceSays says whether the product's mail service calls, with the credential "mail_host". The gate lets no
// other credential that does not speak for the staff in to the calls about a domain.
func mailServiceSays(c identity.Caller) bool { return c.Credential != "" && !staffSay(c) }

// notOfProduct refuses a domain that the product gives companies names under, or one under it, by the settings in ctx.
func notOfProduct(ctx context.Context, domain string) error {
	if door.OfProduct(identity.ProjectOf(ctx).Ways.MailDomains, domain) {
		return ofProduct("this is one of the product's own domains, and only its mail service gives a company a name under it")
	}
	return nil
}

func ofProduct(why string) error {
	return identity.Refuse(connect.CodePermissionDenied, refusal.DomainOfTheProduct, why)
}

// mayGive says why the product's mail service cannot give a company a domain, by the settings in ctx: it gives exactly
// one part more than a domain the project lists, and none that passes for one of the product's own servers.
func mayGive(ctx context.Context, domain string) error {
	listed := identity.ProjectOf(ctx).Ways.MailDomains
	label, above, _ := strings.Cut(domain, ".")
	if !slices.Contains(listed, above) || slices.Contains(listed, domain) {
		return ofProduct("the mail service gives a company one name directly under a domain the project lists, and nothing else")
	}
	plain := strings.TrimRight(strings.ReplaceAll(label, "-", ""), "0123456789")
	if identity.SpeaksForDomain(label) || slices.Contains(namesOfHosts, plain) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.DomainInvalid,
			"this name would pass for the product itself: choose another")
	}
	return nil
}

// giveDomain gives a company a domain under one of the product's own, on the word of the product's mail service. It is
// verified at once, and its mailboxes open with this login.
//
// A claim on the name that the company made itself, from before the product listed the domain above it, becomes this
// one. No name server is asked, so the call counts against no limit.
func (s *Service) giveDomain(ctx context.Context, tenantID, domain, method string) (Added, error) {
	if strings.ToLower(strings.TrimSpace(method)) != byProduct {
		return Added{}, identity.Refuse(connect.CodeInvalidArgument, refusal.DomainMethodNotOffered,
			`the mail service gives a domain with the method "product"`)
	}
	domain, err := tidyDomain(domain)
	if err != nil {
		return Added{}, err
	}
	var row identity.Domain
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.Hold(ctx, tenantID); err != nil {
			return err
		}
		settings, err := s.d.Projects.Hold(ctx)
		if err != nil {
			return fmt.Errorf("holding which domains are the project's own: %w", err)
		}
		if err := mayGive(settings, domain); err != nil {
			return err
		}
		if err := s.holdNames(ctx, domain); err != nil {
			return err
		}
		holder, err := s.d.Domains.Verified(ctx, domain)
		if err != nil {
			return fmt.Errorf("reading who has a domain verified: %w", err)
		}
		if holder != nil && holder.TenantID != tenantID {
			return domainElsewhere()
		}
		if row, err = s.claimOn(ctx, tenantID, domain); err != nil {
			return err
		}
		row, err = s.writeGiven(ctx, row)
		return err
	})
	if err != nil {
		return Added{}, err
	}
	return Added{Domain: row}, nil
}

// claimOn returns the claim a company has on a domain that nobody verified, and makes one where it has none.
func (s *Service) claimOn(ctx context.Context, tenantID, domain string) (identity.Domain, error) {
	now := s.now()
	row := identity.Domain{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Domain: domain,
		VerificationMethod: byProduct, Status: domainPending, CreatedAtMs: now, UpdatedAtMs: now,
	}
	added, err := s.d.Domains.Add(ctx, row)
	if err != nil {
		return identity.Domain{}, fmt.Errorf("writing a domain: %w", err)
	}
	if added {
		return row, nil
	}
	rows, err := s.ListDomains(ctx, tenantID)
	if err != nil {
		return identity.Domain{}, err
	}
	at := slices.IndexFunc(rows, func(d identity.Domain) bool { return d.Domain == domain && d.Status != domainVerified })
	if at < 0 {
		return identity.Domain{}, alreadyAdded()
	}
	return rows[at], nil
}

// writeGiven makes a claim the company's domain, with all that follows. The caller holds the company, the settings and
// the name.
func (s *Service) writeGiven(ctx context.Context, row identity.Domain) (identity.Domain, error) {
	before, now := row, s.now()
	given := store.DomainState{Status: domainVerified, Method: byProduct, VerifiedAtMs: now, AtMs: now}
	if err := s.setState(ctx, row, given); err != nil {
		return identity.Domain{}, err
	}
	row.Status, row.VerificationMethod, row.VerifiedAtMs = domainVerified, byProduct, now
	row, err := s.writeMailboxes(ctx, row, true, identity.MailboxesByProduct)
	if err != nil {
		return identity.Domain{}, err
	}
	if err := s.dropAttached(ctx, row); err != nil {
		return identity.Domain{}, err
	}
	// It names nobody: Address is the domain.
	err = s.d.Events.Write(ctx, identity.Event{Type: "domain.verified", TenantID: row.TenantID, Address: row.Domain})
	if err != nil {
		return identity.Domain{}, fmt.Errorf("telling that a domain is verified: %w", err)
	}
	return row, s.recordDomain(ctx, &before, &row, domainLine{Action: domainGiven, Reason: identity.CallerOf(ctx).Reason})
}

// mayGiveUp says why somebody cannot take a domain from a company. What the product's mail service gave, it alone takes
// back, and it takes nothing else.
func mayGiveUp(c identity.Caller, d identity.Domain) error {
	given := d.VerificationMethod == byProduct
	switch {
	case given == mailServiceSays(c):
		return nil
	case given:
		return ofProduct("the product's mail service gave this domain, and it alone takes it back")
	default:
		return ofProduct("the mail service takes back a domain it gave, and no other")
	}
}
