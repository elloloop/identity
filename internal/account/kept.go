package account

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// KeepAddress keeps an address for nobody and returns what is kept, and whether that changed anything. It returns nil
// where somebody has the address. An account that only typed it loses it, as with Offer: the company speaks for its
// domain.
//
// address is as Typed returns it. also is the same address on the other names of its domain, as an account at a provider
// may name it there. row says for which company it is kept, by whom, with which note and when. The caller holds the
// accounts that typed the address and then the company, and writes the event, the audit line and the message.
func (s *Service) KeepAddress(ctx context.Context, address identity.Name, also []string, row identity.KeptAddress) (kept *identity.KeptAddress, changed bool, err error) {
	names, err := s.holdName(ctx, address)
	if err != nil {
		return nil, false, err
	}
	holders, err := s.d.Identifiers.Holders(ctx, names, true)
	if err != nil {
		return nil, false, fmt.Errorf("reading who holds an address: %w", err)
	}
	for _, holder := range holders {
		if holder.State != identity.IdentifierUnproved {
			return nil, false, nil
		}
		if err := s.letGoUnproved(ctx, holder); err != nil {
			return nil, false, err
		}
	}
	row = keptAs(row, address.Value, names[0])
	kept, changed, err = s.kept.Keep(ctx, row, append(valuesOf(names), also...))
	if err != nil {
		return nil, false, fmt.Errorf("keeping an address for nobody: %w", err)
	}
	if kept == nil {
		return nil, false, nil
	}
	// A code that is on its way there opens nothing any more.
	if _, err := s.d.Proofs.Void(ctx, address); err != nil {
		return nil, false, fmt.Errorf("ending the proofs of an address that is kept: %w", err)
	}
	return kept, changed, nil
}

// FreeAddress ends that a company keeps an address for nobody, and returns what it kept, or nil where it kept none.
// address is as Typed returns it.
func (s *Service) FreeAddress(ctx context.Context, tenantID string, address identity.Name) (*identity.KeptAddress, error) {
	if _, err := s.holdName(ctx, address); err != nil {
		return nil, err
	}
	freed, err := s.kept.Free(ctx, tenantID, address.Value)
	if err != nil {
		return nil, fmt.Errorf("freeing an address: %w", err)
	}
	return freed, nil
}

// KeptForNobody returns what is kept of an address where a company keeps it for nobody, or nil: also of a number, and of
// a name without an address. n is as Typed or Kept returns it. An account at a provider is one by the address it names,
// as that is written there.
//
// It asks the tables for any name, so whoever measures how long the answer to a page takes learns nothing from it.
func (s *Service) KeptForNobody(ctx context.Context, n identity.Name) (*identity.KeptAddress, error) {
	names, err := s.Kept(ctx, n)
	if err != nil {
		return nil, err
	}
	forms := valuesOf(names)
	if n.Kind == identity.KindProvider || n.Kind == identity.KindCompany {
		for i, name := range names {
			forms[i] = name.Address
		}
	}
	kept, err := s.kept.Find(ctx, forms...)
	if err != nil {
		return nil, fmt.Errorf("reading whether an address is kept for nobody: %w", err)
	}
	return kept, nil
}

// KeepElsewhere keeps the addresses that a company keeps on one domain on another too, where that begins or stops being
// another name of it, and on the first one no longer unless they stay. The caller holds the company and the domains, and
// has seen that nobody has one of them there.
func (s *Service) KeepElsewhere(ctx context.Context, tenantID, from, to string, stay bool) error {
	rows, err := s.kept.On(ctx, tenantID, from)
	if err != nil {
		return fmt.Errorf("reading the addresses that are kept on a domain: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	settled, err := s.d.Digests.Hold(ctx)
	if err != nil {
		return fmt.Errorf("holding how a project keeps addresses: %w", err)
	}
	for i, row := range rows {
		mailbox, _, _ := strings.Cut(row.Address, "@")
		address := mailbox + "@" + to
		names, err := s.Kept(settled, identity.Name{Kind: identity.KindEmail, Value: address, Address: address, Domain: to})
		if err != nil {
			return err
		}
		rows[i] = keptAs(row, address, names[0])
	}
	if !stay {
		if err := s.KeepNone(ctx, tenantID, from); err != nil {
			return err
		}
	}
	if err := s.kept.Add(ctx, rows...); err != nil {
		return fmt.Errorf("keeping addresses on another domain: %w", err)
	}
	return nil
}

// KeepNone ends that a company keeps any address on a domain, as when the domain is its own no more.
func (s *Service) KeepNone(ctx context.Context, tenantID, domain string) error {
	if _, err := s.kept.Drop(ctx, tenantID, domain); err != nil {
		return fmt.Errorf("freeing the addresses on a domain: %w", err)
	}
	return nil
}

// keptAs returns a kept address as it is written: address under the main name of its domain, found by the newest form
// that the project keeps it in.
func keptAs(row identity.KeptAddress, address string, newest identity.Name) identity.KeptAddress {
	_, domain, _ := strings.Cut(address, "@")
	row.Address, row.Domain, row.Value, row.ValueKeyVersion = address, domain, newest.Value, newest.KeyVersion
	return row
}

func valuesOf(names []identity.Name) []string {
	values := make([]string, len(names))
	for i, name := range names {
		values[i] = name.Value
	}
	return values
}

// written is the answer to writing an identifier: a refusal where a company keeps its address for nobody. what says what
// was being done, for any other error.
func written(err error, what string) error {
	if errors.Is(err, store.ErrAddressKept) {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.AddressKept,
			"The company of this address keeps it for nobody.")
	}
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}
