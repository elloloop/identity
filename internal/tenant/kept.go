package tenant

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// addressKept is the type of the audit line about an address that a company keeps for nobody or keeps no longer, and
// with addressFreed what its owners and admins are told the staff did.
const (
	addressKept  = "address_kept"
	addressFreed = "address_freed"
)

// mostAddressNote is how many characters the note of a kept address has at most.
const mostAddressNote = 200

// KeepAddress keeps an address on a domain of the company's for nobody, such as the one its help desk reads. Nobody gets
// it from then on: no code goes there, nobody signs up or in with it, and nobody is given it, by whichever name of its
// domain. The company's own open invitations to it end. An invitation of another company's stays, as that one learns
// nothing of this, and nobody can accept it.
//
// It is refused while somebody has the address. Kept again it takes the new note, and with the same one nothing is
// written.
func (s *Service) KeepAddress(ctx context.Context, tenantID, typed, note string) (Address, error) {
	note, err := addressNote(note)
	if err != nil {
		return Address{}, err
	}
	var shown Address
	err = s.d.DB.InTx(ctx, func(ctx context.Context) error {
		held, err := s.holdAddress(ctx, tenantID, typed, "", "")
		if err != nil {
			return err
		}
		_, main, _ := strings.Cut(held.name.Value, "@")
		also := alsoOn(identity.Identifier{Address: held.name.Value, Domain: main}, held.domains)
		now := s.now()
		kept, changed, err := s.d.People.KeepAddress(ctx, held.name, also, identity.KeptAddress{
			ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, Note: note, KeptBy: keptBy(identity.CallerOf(ctx)),
			CreatedAtMs: now, UpdatedAtMs: now,
		})
		if err != nil {
			return fmt.Errorf("keeping an address for nobody: %w", err)
		}
		if kept == nil {
			return addressHeld()
		}
		if shown = keptShown(*kept, held.domains); !changed {
			return nil
		}
		reach := append([]string{held.name.Address, held.name.Value}, also...)
		if _, err := s.d.Invitations.RevokeOwnTo(ctx, identity.ProjectOf(ctx).ID, tenantID, reach); err != nil {
			return fmt.Errorf("revoking a company's invitations to an address that is kept: %w", err)
		}
		return s.recordKept(ctx, tenantID, mainOf(held.on), addressKept)
	})
	if err != nil {
		return Address{}, err
	}
	return shown, nil
}

// FreeAddress ends that the company keeps an address for nobody: from then on it is as any other. One that the company
// does not keep is no error, and says nothing of who has it. A joiner of the company's directory who waited for the
// address has it now.
func (s *Service) FreeAddress(ctx context.Context, tenantID, typed string) error {
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.d.People.Typed(ctx, identity.KindEmail, typed); err != nil {
			return err
		}
		if _, err := s.Hold(ctx, tenantID); err != nil {
			return err
		}
		// Under which domain the address is kept stays as it is from here on.
		name, err := s.d.People.Typed(ctx, identity.KindEmail, typed)
		if err != nil {
			return err
		}
		freed, err := s.d.People.FreeAddress(ctx, tenantID, name)
		if err != nil {
			return fmt.Errorf("keeping an address for nobody no longer: %w", err)
		}
		if freed == nil {
			return nil
		}
		domain, err := s.d.Domains.Verified(ctx, freed.Domain)
		if err != nil {
			return fmt.Errorf("reading the domain of an address that is freed: %w", err)
		}
		if domain == nil || domain.TenantID != tenantID {
			return fmt.Errorf("company %s kept an address on a domain that is not its own", tenantID)
		}
		if err := s.recordKept(ctx, tenantID, domain.ID, addressFreed); err != nil {
			return err
		}
		if err := s.d.Waiting.Arrived(ctx, tenantID, name); err != nil {
			return fmt.Errorf("giving a free address to whoever waited for it: %w", err)
		}
		return nil
	})
}

// addressNote returns a note as it is kept: one line of plain text, or none.
func addressNote(note string) (string, error) {
	note = strings.TrimSpace(note)
	refused := identity.Refuse(connect.CodeInvalidArgument, refusal.TenantRequestInvalid,
		"note: one line of plain text, of at most 200 characters")
	if !utf8.ValidString(note) || utf8.RuneCountInString(note) > mostAddressNote {
		return "", refused
	}
	before := ' '
	for _, r := range note {
		// The two joiners that some scripts and emoji are written with are seen in what is beside them.
		joins := (r == '\u200c' || r == '\u200d') && unicode.In(before, unicode.L, unicode.M, unicode.S)
		hidden := unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point)
		if hidden && !joins {
			return "", refused
		}
		before = r
	}
	return note, nil
}

// keptBy is the account that an address is kept by. The product's mail service has none, and of its staff the company
// learns only that it was them.
func keptBy(caller identity.Caller) string {
	if staffSay(caller) || mailServiceSays(caller) {
		return ""
	}
	return caller.UserID
}

// keptAddresses returns up to limit addresses that a company keeps, after one, in their order.
func (s *Service) keptAddresses(ctx context.Context, tenantID, after string, limit int) ([]Address, error) {
	rows, err := s.kept.Page(ctx, tenantID, after, limit)
	if err != nil {
		return nil, fmt.Errorf("reading the addresses a company keeps for nobody: %w", err)
	}
	if len(rows) == 0 {
		return []Address{}, nil
	}
	domains, err := s.d.Domains.Of(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("reading a company's domains: %w", err)
	}
	shown := make([]Address, len(rows))
	for i, row := range rows {
		shown[i] = keptShown(row, domains)
	}
	return shown, nil
}

// keptShown is a kept address as the company's admins see it. Who kept it stands in the audit list and not here.
func keptShown(row identity.KeptAddress, domains []identity.Domain) Address {
	is := identity.Identifier{
		ProjectID: row.ProjectID, Kind: identity.KindEmail, Value: row.Value, Address: row.Address, Domain: row.Domain,
		AddedAtMs: row.CreatedAtMs,
	}
	return Address{
		TenantAddressRow: store.TenantAddressRow{Identifier: is}, Also: alsoOn(is, domains), Kept: true, Note: row.Note,
	}
}

// recordKept writes the audit line about an address that is kept or freed, and beside it, where staff did it, the line
// that has the company's owners and admins told. The line names the domain and never the address, as no line does.
func (s *Service) recordKept(ctx context.Context, tenantID, domainID, what string) error {
	caller := identity.CallerOf(ctx)
	action := "kept"
	if what == addressFreed {
		action = "freed"
	}
	details, err := json.Marshal(struct {
		Action string `json:"action"`
		Reason string `json:"reason,omitempty"`
	}{action, caller.Reason})
	if err != nil {
		return fmt.Errorf("writing down that an address is %s: %w", action, err)
	}
	lines := []identity.AuditEvent{{
		EventType: addressKept, TenantID: tenantID, Target: domainID, Success: true, Details: details,
	}}
	if staffSay(caller) {
		told, err := staffChange(caller, tenantID, domainID, what)
		if err != nil {
			return err
		}
		lines = append(lines, told)
	}
	if err := s.d.Events.Audit(ctx, lines...); err != nil {
		return fmt.Errorf("writing down that an address is %s: %w", action, err)
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info(addressKept, zap.String("tenant_id", tenantID),
			zap.String("domain_id", domainID), zap.String("action", action), zap.String("by", caller.By()))
	})
	return nil
}
