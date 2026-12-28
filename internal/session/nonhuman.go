package session

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/jwt"
)

// A non-human identity signs in with a key, in a part of its own. Its session has a row in sessions like any other, so
// it ends like any other, and its tokens are signed here, so there is one place that says what a token says. It has no
// refresh token and no proofs: it signs again to renew.

// errNoRole is a company named for a non-human identity without its role there. A token of it would read as one of no
// company.
var errNoRole = errors.New("a non-human identity has a company and no role there")

// Begin writes the session of a non-human identity whose key was checked, in the transaction of the context, and
// returns its sid. It asks nothing, and writes no audit line: whoever calls it has decided that the identity may come
// in, holds its account, and writes the line with the key in it.
func (s *Service) Begin(ctx context.Context, userID string, atMs int64) (string, error) {
	if !store.Inside(ctx) {
		return "", errors.New("beginning the session of a non-human identity: there is no transaction to write it in")
	}
	row := store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: identity.NewID(), UserID: userID, CreatedAtMs: atMs,
	}
	if err := s.d.Sessions.Insert(ctx, row); err != nil {
		return "", fmt.Errorf("writing the session of a non-human identity: %w", err)
	}
	return row.SID, nil
}

// Sign returns an access token for the session of a non-human identity, good for lastsSeconds. claims says what the
// caller read of its place: Role, Kind, Tenant, TenantRole, TenantDuties and AuthTime. Nothing else of it is used.
//
// The key may be kept by another service, so it is called after the caller's transaction.
func (s *Service) Sign(ctx context.Context, userID, sid string, claims identity.Claims, lastsSeconds int64) (string, error) {
	if claims.Kind != identity.ClaimNonHuman {
		return "", errors.New("signing for a non-human identity: the claims are not of one")
	}
	u, err := s.d.People.User(ctx, userID)
	if err != nil {
		return "", fmt.Errorf("reading the account of a non-human identity: %w", err)
	}
	if u == nil {
		return "", errGone
	}
	set, err := s.settings(ctx)
	if err != nil {
		return "", err
	}
	says, err := identityClaims(u, sid, claims, set, identity.ProjectOf(ctx).ID)
	if err != nil {
		return "", err
	}
	return s.sign(ctx, says, lastsSeconds)
}

// identityClaims are the claims of a non-human identity's token. What is its own is all it has, and a company's door was
// asked when its session began, so every one of them opens the account.
//
// It says no address, no way it signed in and no word of who owns it: no verifier learns a person's name from their
// program.
func identityClaims(u *identity.User, sid string, claims identity.Claims, set Settings, projectID string) (jwt.Claims, error) {
	issuer, audience := scope(set, projectID)
	says := jwt.Claims{
		Sub:       u.ID,
		Name:      u.Name,
		AvatarURL: u.AvatarURL,
		Kind:      identity.UserKindNonHuman,
		Role:      roleSaid(claims.Role),
		Managed:   u.ManagedByTenantID != "",
		Tenant:    set.DefaultTenantID,
		Opens:     jwt.OpensAccount,
		AuthTime:  claims.AuthTime,
		Project:   projectID,
		SID:       sid,
		Issuer:    issuer,
		Audience:  audience,
	}
	if claims.Tenant == "" {
		return says, nil
	}
	if claims.TenantRole == "" {
		return jwt.Claims{}, errNoRole
	}
	says.Tenant, says.TenantRole = claims.Tenant, claims.TenantRole
	says.TenantDuties = dutiesOf(claims.TenantRole, claims.TenantDuties)
	return says, nil
}

// Limits returns how long a session of a non-human identity may go without being renewed, and how long it may last in
// all, in a company or in none, 0 for no limit.
//
// Where its company says nothing of idle sessions, what bounds a person's session that nobody uses bounds it too. Where
// a person would prove themself again, a program signs in again, so its session ends. A rule that cannot be read is an
// error: no session begins without its limits.
func (s *Service) Limits(ctx context.Context, tenantID string) (idleMs, longestMs int64, err error) {
	set, err := s.settings(ctx)
	if err != nil {
		return 0, 0, err
	}
	idleMs = set.RenewSeconds * time.Second.Milliseconds()
	if tenantID == "" {
		return idleMs, 0, nil
	}
	asks, err := s.rule(ctx, tenantID)
	if err != nil {
		return 0, 0, err
	}
	if asks.IdleSeconds > 0 {
		idleMs = asks.IdleSeconds * time.Second.Milliseconds()
	}
	return idleMs, asks.AgainAfterSeconds * time.Second.Milliseconds(), nil
}

// rule is what a company asks of its members: its own rule, or the project's where it has set none.
func (s *Service) rule(ctx context.Context, tenantID string) (identity.DoorRule, error) {
	rule, err := s.d.Rules.Of(ctx, tenantID)
	if err != nil {
		return identity.DoorRule{}, fmt.Errorf("reading the rule of a company: %w", err)
	}
	if rule == nil {
		usual, err := door.Default(identity.ProjectOf(ctx).Ways, tenantID)
		if err != nil {
			return identity.DoorRule{}, err
		}
		rule = &usual
	}
	asks, err := door.Read(rule.Members)
	if err != nil {
		return identity.DoorRule{}, fmt.Errorf("reading what a company asks of its members: %w", err)
	}
	return asks, nil
}

// identityLine is a session of a non-human identity as the list of its own sessions shows it. It ends when its time is
// over or when it was not renewed for too long, whichever comes first, and says 0 where neither is set.
func identityLine(row store.NonHumanSession) store.LiveSession {
	ends := row.ExpiresAtMs
	if row.IdleTimeoutMs > 0 {
		idle := row.RenewedAtMs + row.IdleTimeoutMs
		if ends == 0 || idle < ends {
			ends = idle
		}
	}
	return store.LiveSession{
		ID:           row.SID,
		SID:          row.SID,
		DeviceName:   deviceName(row.UserAgent),
		IPAddress:    row.IPAddress,
		UserAgent:    row.UserAgent,
		StartedAtMs:  row.CreatedAtMs,
		LastUsedAtMs: row.RenewedAtMs,
		ExpiresAtMs:  ends,
	}
}
