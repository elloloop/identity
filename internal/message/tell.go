package message

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/emailaddr"
)

// Tell keeps one message for each address the kind goes to, in the transaction of the change it tells of. They leave
// after that transaction commits, and never when it does not. Told twice of one event, each address gets it once.
//
// Nobody to tell is no error, as an account may have no address, or only one its project keeps as a digest. A kind
// that is not listed, one that carries a code, and one whose values are missing are faults of the caller, and end the
// transaction: a change nobody can be told of must not look as if they were.
func (s *Service) Tell(ctx context.Context, kind string, about identity.Told) error {
	what, err := kindOf(kind)
	if err != nil {
		return err
	}
	if what.GoesTo == identity.ToTyped {
		return fmt.Errorf("telling somebody of %s: it is sent while they wait, and never kept", kind)
	}
	wanted, err := s.wanted(ctx, kind, what, about)
	if err != nil || !wanted {
		return err
	}
	people, err := s.whoGets(ctx, kind, what, about)
	if err != nil {
		return err
	}
	if len(people) == 0 {
		s.toldNobody(ctx, kind, about)
		return nil
	}
	if err := s.keep(ctx, kind, what, about, people); err != nil {
		return err
	}
	s.wakeAfter(ctx)
	return nil
}

// TellDomain tells everybody who has an address on a domain, in the transaction that verified it: a company now runs
// their mailbox. Told twice of one event, each address gets it once.
//
// Everybody on the domain is told in that one transaction, so a domain with many addresses makes a long one. The
// caller holds only the domain's own row.
func (s *Service) TellDomain(ctx context.Context, kind, domain string, about identity.Told) error {
	what, err := kindOf(kind)
	if err != nil {
		return err
	}
	if what.GoesTo != identity.ToThat {
		return fmt.Errorf("telling a domain of %s: it goes to %q", kind, what.GoesTo)
	}
	wanted, err := s.wanted(ctx, kind, what, about)
	if err != nil || !wanted {
		return err
	}
	last, anybody := "", false
	for {
		page, err := s.Recipients.OnDomain(ctx, identity.ProjectOf(ctx).ID, strings.ToLower(domain), last, pageOfPeople)
		if err != nil {
			return fmt.Errorf("reading who is on a domain: %w", err)
		}
		if err := s.keep(ctx, kind, what, about, eachOnce(page)); err != nil {
			return err
		}
		anybody = anybody || len(page) > 0
		if len(page) < pageOfPeople {
			break
		}
		last = page[len(page)-1].IdentifierID
	}
	if !anybody {
		s.toldNobody(ctx, kind, about)
		return nil
	}
	s.wakeAfter(ctx)
	return nil
}

// wanted says whether a piece of news is kept at all: the project may have stopped its kind, or send no mail. The
// event itself reaches the product's own listeners all the same.
func (s *Service) wanted(ctx context.Context, name string, kind identity.MessageKind, about identity.Told) (bool, error) {
	project := identity.ProjectOf(ctx)
	log := observability.LoggerFor(ctx, s.Log)
	if stopped(name, kind, project.Look) {
		log.Debug("message_kind_stopped", zap.String("project_id", project.ID), zap.String("kind", name),
			zap.String("event_id", about.EventID))
		return false, nil
	}
	route, err := s.Mail.Route(ctx)
	if err != nil {
		return false, fmt.Errorf("reading whose relay takes the mail: %w", err)
	}
	if route == FromNone {
		log.Info("message_without_relay", zap.String("project_id", project.ID), zap.String("kind", name),
			zap.String("event_id", about.EventID))
		return false, nil
	}
	return true, nil
}

// toldNobody writes down that nobody was told of something, as no address was left to tell.
func (s *Service) toldNobody(ctx context.Context, kind string, about identity.Told) {
	observability.LoggerFor(ctx, s.Log).Info("message_to_nobody",
		zap.String("project_id", identity.ProjectOf(ctx).ID), zap.String("kind", kind), zap.String("event_id", about.EventID),
		zap.String("user_id", about.UserID), zap.String("tenant_id", about.TenantID))
}

// wakeAfter asks for the project's messages to be sent once the transaction of ctx has committed.
func (s *Service) wakeAfter(ctx context.Context) {
	project := identity.ProjectOf(ctx).ID
	store.After(ctx, func(context.Context) { s.wake(project) })
}

// whoGets reads who a kind goes to, and chooses their addresses. News of a thing that is a company's own goes to its
// admins where the news names one, and otherwise to the person whose thing it is.
func (s *Service) whoGets(ctx context.Context, name string, kind identity.MessageKind, about identity.Told) ([]store.Recipient, error) {
	project := identity.ProjectOf(ctx)
	own := s.ownRule(project)

	goesTo := kind.GoesTo
	if goesTo == identity.ToHumanOrAdmins && about.TenantID != "" {
		goesTo = identity.ToAdmins
	}
	switch goesTo {
	case identity.ToAdmins:
		if about.TenantID == "" {
			return nil, fmt.Errorf("telling the admins of a company of %s: no company is named", name)
		}
		rs, err := s.Recipients.Admins(ctx, project.ID, about.TenantID, s.now())
		if err != nil {
			return nil, fmt.Errorf("reading the admins of a company: %w", err)
		}
		except := ""
		if name == helpAsked {
			except = about.UserID
		}
		return adminsOf(rs, except, own), nil
	case identity.ToThat:
		if about.Typed == "" {
			return nil, fmt.Errorf("telling an address of %s: no address is named", name)
		}
		return eachOnce([]store.Recipient{{Address: about.Typed, Domain: domainOf(about.Typed)}}), nil
	default:
		if about.UserID == "" {
			return nil, fmt.Errorf("telling somebody of %s: no account is named", name)
		}
		rs, err := s.Recipients.Of(ctx, project.ID, about.UserID, about.TenantID)
		if err != nil {
			return nil, fmt.Errorf("reading the addresses of an account: %w", err)
		}
		return pickHuman(kind, about, rs, own)
	}
}

// ownRule is which addresses count as a person's own in a project.
func (s *Service) ownRule(project identity.Project) ownRule {
	return ownRule{OwnAddresses: project.Ways.OwnAddresses, Public: s.PublicMail.IsPublicEmailDomain}
}

// nameFor is how one mailbox reads an address, a number or a username of the account that the news is about.
//
// A mailbox of the person's own reads it in full. One that a company runs, or that the account does not hold, reads
// enough of it for the person to know which is meant: whoever else reads that mailbox would learn where to find them.
// Of an address that another company runs it reads nothing, as the domain alone says where the person is. An address
// that the same company runs is no news to it.
func (s *Service) nameFor(ctx context.Context, r store.Recipient, name string) (string, error) {
	project := identity.ProjectOf(ctx)
	if r.IdentifierID != "" && s.ownRule(project).counts(r) || emailaddr.SameMailbox(r.Address, name) {
		return name, nil
	}
	company, err := s.Recipients.RunBy(ctx, project.ID, domainOf(name))
	if err != nil {
		return "", fmt.Errorf("reading which company runs an address: %w", err)
	}
	if company == "" {
		return hiddenName(name), nil
	}
	reader, err := s.Recipients.RunBy(ctx, project.ID, domainOf(r.Address))
	if err != nil {
		return "", fmt.Errorf("reading which company runs a mailbox: %w", err)
	}
	if company == reader {
		return name, nil
	}
	return identity.Hidden("", name), nil
}

// keep writes one row for each person. The row of an admin names the admin and not whoever the news is about: it says
// whose message it is.
func (s *Service) keep(ctx context.Context, name string, kind identity.MessageKind, about identity.Told, people []store.Recipient) error {
	if carriesSecret(kind) {
		return errors.New("keeping a message that carries a code or a link")
	}
	project, caller, now := identity.ProjectOf(ctx), identity.CallerOf(ctx), s.now()
	tenant, err := s.tenantName(ctx, about.TenantID)
	if err != nil {
		return err
	}
	for _, r := range people {
		values := newsFields(kind, about, r, tenant, caller, now)
		if field := nameIn(name, values); values[field] != "" {
			if values[field], err = s.nameFor(ctx, r, values[field]); err != nil {
				return err
			}
		}
		if err := s.Words.CheckFields(name, values, nil); err != nil {
			return fmt.Errorf("telling somebody of %s: %w", name, err)
		}
		fields, err := json.Marshal(values)
		if err != nil {
			return fmt.Errorf("writing the values of a message: %w", err)
		}
		digests, err := s.digestsOf(ctx, r.Address)
		if err != nil {
			return err
		}
		_, err = s.Outgoing.Add(ctx, identity.Outgoing{
			ID: identity.NewID(), ProjectID: project.ID, Kind: name, Channel: kind.Channel, EventID: about.EventID,
			UserID: r.UserID, TenantID: about.TenantID, ToAddress: r.Address, ToDigest: digests[0], ToDomain: domainOf(r.Address),
			Language: about.Language, Fields: fields, CreatedAtMs: now, NextTryAtMs: now,
		})
		if err != nil {
			return fmt.Errorf("keeping a message until it is sent: %w", err)
		}
	}
	return nil
}

// tenantName is the name of the company a message is about, and empty where it is about none.
func (s *Service) tenantName(ctx context.Context, tenantID string) (string, error) {
	if tenantID == "" {
		return "", nil
	}
	name, err := s.Recipients.TenantName(ctx, identity.ProjectOf(ctx).ID, tenantID)
	if err != nil {
		return "", fmt.Errorf("reading the name of a company: %w", err)
	}
	return name, nil
}
