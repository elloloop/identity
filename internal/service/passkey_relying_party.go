package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/origin"
)

// A project's own relying party stands on a domain the project has proven it
// controls, and on that domain alone. WebAuthn lets any page under an rp_id's
// domain use that rp_id, and a passkey works wherever its rp_id does, so an
// rp_id that covers another party's domain would let passkeys registered for
// one project work for another. An rp_id is therefore held to three rules:
//
//   - it is a registrable parent of one of the project's verified auth
//     domains, so the project controls what it registers under;
//   - it is not the host's relying party (GATEWAY_PASSKEY_RP_ID, or the rp_id
//     of an entry in GATEWAY_PASSKEY_RELYING_PARTIES), nor a parent of it, so
//     a project never shares the host's passkeys;
//   - it is not, nor a parent of, a verified auth domain of another project,
//     so two projects never share one.
//
// The first two are checked on every write and on every ceremony; the third
// needs a lookup across projects, so it is checked on every write and, for
// a project's own relying party, once per resolution of the project
// (ProjectScope.PasskeyRPIDShared), which also catches another project
// verifying a domain after the rp_id was set. The host's ids are compared
// without regard to case, and boot refuses one that is not a lower-case DNS
// name.
//
// A relying party of its own is served only where the project's source does
// not say otherwise: with passkey.source none a project has no passkeys, so
// values beside it are refused when written and never served.

var (
	errPasskeyRelyingPartyIncomplete = errors.New("passkey.rp_id and passkey.origin must both be set")
	errPasskeyRPIDSharedWithHost     = errors.New("passkey.rp_id must not be, or be a parent of, the host's relying party")
	errPasskeyRPIDSharedWithProject  = errors.New("passkey.rp_id must not be, or be a parent of, a verified auth domain of another project")
	errPasskeyNoneOwnValues          = errors.New("passkey.rp_id and passkey.origin are the project's own relying party; clear them or set passkey.source to project, because passkey.source none means the project has no passkeys")
	errPasskeyHostDefaultOwnValues   = errors.New("passkey.rp_id and passkey.origin are the project's own relying party; clear them or set passkey.source to project")
)

// usesHostRelyingParty reports whether the project's passkeys use the host's
// relying party.
func (p ProjectPasskeyConfig) usesHostRelyingParty() bool {
	return usesHostDefault(p.Source)
}

// hasNoPasskeys reports whether the project chose, with source none, to have
// no passkeys. Whatever relying party values sit beside it are not served, and
// a write that sets both is refused. An empty source is not that choice: a
// project that names a relying party of its own and no source has always had
// it served, so an empty source beside values is the project's own relying
// party.
func (p ProjectPasskeyConfig) hasNoPasskeys() bool {
	return p.Source == IntegrationSourceNone
}

// hasOwnRelyingParty reports whether the project names any part of a
// relying party of its own.
func (p ProjectPasskeyConfig) hasOwnRelyingParty() bool {
	return p.RPID != "" || p.Origin != ""
}

// checkOwnRelyingParty holds the project's own relying party to what makes it
// safe to serve: both rp_id and origin set; rp_id a registrable suffix of one
// of verifiedDomains (the hostnames of the project's verified auth domains),
// so the project controls the domain it registers passkeys under; and the
// origin an https page under that rp_id, as a browser enforces during a
// ceremony, whose host is itself a verified auth domain or a subdomain of
// one: a page the project has not shown it controls cannot run a ceremony
// for its users, even when it sits under the rp_id. hostRPIDs are the
// relying-party ids the host serves (config.PasskeyHostRPIDs): the rp_id is
// none of them and no parent of one.
func (p ProjectPasskeyConfig) checkOwnRelyingParty(verifiedDomains, hostRPIDs []string) error {
	if p.RPID == "" || p.Origin == "" {
		return errPasskeyRelyingPartyIncomplete
	}
	if !slices.ContainsFunc(verifiedDomains, func(domain string) bool {
		return origin.IsRegistrableSuffix(p.RPID, domain)
	}) {
		return fmt.Errorf("passkey.rp_id %q must be a registrable parent of one of the project's verified auth domains", p.RPID)
	}
	// hostRPIDs come lower-cased, and the domain check above has already
	// refused an rp_id that is not, so this compares like with like.
	if slices.ContainsFunc(hostRPIDs, func(hostRPID string) bool {
		return origin.IsRegistrableSuffix(strings.ToLower(p.RPID), strings.ToLower(hostRPID))
	}) {
		return fmt.Errorf("passkey.rp_id %q: %w", p.RPID, errPasskeyRPIDSharedWithHost)
	}
	u, err := url.Parse(p.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.Scheme+"://"+u.Host != p.Origin || !origin.IsSerializedPort(u) {
		return fmt.Errorf("passkey.origin %q must be a lower-case https://host[:port] with nothing after it", p.Origin)
	}
	if !origin.IsRegistrableSuffix(p.RPID, u.Hostname()) {
		return fmt.Errorf("passkey.origin %q must be on passkey.rp_id %q or a subdomain of it", p.Origin, p.RPID)
	}
	if !slices.ContainsFunc(verifiedDomains, func(domain string) bool {
		return origin.IsRegistrableSuffix(domain, u.Hostname())
	}) {
		return fmt.Errorf("passkey.origin %q must be on one of the project's verified auth domains or a subdomain of one", p.Origin)
	}
	return nil
}

// storedPasskey is the passkey section of a project's stored config. A stored
// config that does not parse has no section to read, so a write over it is
// checked as if it were all new.
func storedPasskey(storedConfig string) ProjectPasskeyConfig {
	parsed, err := parseStoredConfig(storedConfig)
	if err != nil {
		return ProjectPasskeyConfig{}
	}
	return parsed.Passkey
}

// ProjectAuthDomainReader reads the domains a project has proven it controls.
// Both write paths, the operator's and the console's, check a project's own
// relying party against it through checkPasskeyWrite, so they cannot disagree
// about which domains count or about a project that is suspended.
type ProjectAuthDomainReader interface {
	// VerifiedAuthHostnames returns the lower-cased hostnames of the
	// project's verified auth domains, whether or not the project is
	// active, in a stable order. A project with none has an empty list.
	VerifiedAuthHostnames(ctx context.Context, projectID string) ([]string, error)
	// AnotherProjectVerifiedUnder reports whether a project other than
	// projectID has a verified auth domain that is domain or a subdomain
	// of it, whether or not that project is active.
	AnotherProjectVerifiedUnder(ctx context.Context, projectID, domain string) (bool, error)
}

// checkPasskeyWrite refuses a config write that gives the project a relying
// party of its own on a domain it has not proven it controls, one the host or
// another project already stands on, or a host default alongside one
// (checkPasskeyChange). serverConfig is the host's configuration, whose
// relying parties a project may not share. current is the stored config,
// which may not parse, and next the config being written.
func checkPasskeyWrite(ctx context.Context, domains ProjectAuthDomainReader, serverConfig *config.Config, projectID, current, next string) error {
	after, err := ParseProjectConfig(next)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	return checkPasskeyChange(ctx, domains, serverConfig.PasskeyHostRPIDs(), projectID, storedPasskey(current), after.Passkey)
}

// checkPasskeyChange refuses a passkey section a project may not store. It
// checks only a section that differs from current, so a project whose
// stored relying party predates a domain change can still have its other
// settings edited. domains is read only when the project names a relying
// party of its own.
func checkPasskeyChange(ctx context.Context, domains ProjectAuthDomainReader, hostRPIDs []string, projectID string, current, next ProjectPasskeyConfig) error {
	if next == current {
		return nil
	}
	if next.usesHostRelyingParty() {
		if next.hasOwnRelyingParty() {
			return fmt.Errorf("%w: %w", ErrInvalidArgument, errPasskeyHostDefaultOwnValues)
		}
		return nil
	}
	if !next.hasOwnRelyingParty() {
		return nil
	}
	if next.hasNoPasskeys() {
		return fmt.Errorf("%w: %w", ErrInvalidArgument, errPasskeyNoneOwnValues)
	}
	verified, err := domains.VerifiedAuthHostnames(ctx, projectID)
	if err != nil {
		return err
	}
	if err := next.checkOwnRelyingParty(verified, hostRPIDs); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidArgument, err)
	}
	shared, err := domains.AnotherProjectVerifiedUnder(ctx, projectID, next.RPID)
	if err != nil {
		return err
	}
	if shared {
		return fmt.Errorf("%w: passkey.rp_id %q: %w", ErrInvalidArgument, next.RPID, errPasskeyRPIDSharedWithProject)
	}
	return nil
}
