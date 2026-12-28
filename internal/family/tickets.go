package family

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/pkg/jwt"
)

var (
	errTicketOfNobody = errors.New("a ticket needs a purpose, an account and a project")
	errTicketCarries  = errors.New("a ticket carries JSON or nothing")
	// errTicketElsewhere is a ticket of another project than the call's.
	errTicketElsewhere = errors.New("a ticket of another project")
)

// SignedTickets makes and reads tickets as tokens with a purpose, signed with the key of the access tokens. No call
// takes one for an access token, as a token with a purpose is refused there. Log is told why a ticket did not serve.
type SignedTickets struct {
	Signer jwt.Signer
	// Tenant and Issuer are what every token of this server says. Audience is who they are for, empty for nobody in
	// particular, and AudienceRequired refuses one that does not say it. ProjectAudience adds the project to it.
	Tenant, Issuer   string
	Audience         string
	AudienceRequired bool
	ProjectAudience  bool
	Log              *zap.Logger
}

// Mint signs a ticket for an account. Whatever it carries can be read by whoever holds it, so it is never a secret.
// The key may be kept by another service: call it outside a transaction wherever that can be done.
func (t SignedTickets) Mint(ctx context.Context, purpose, userID string, carried json.RawMessage, lasts time.Duration) (string, error) {
	project := identity.ProjectOf(ctx).ID
	if purpose == "" || userID == "" || project == "" {
		return "", errTicketOfNobody
	}
	if carried != nil && !json.Valid(carried) {
		return "", fmt.Errorf("%w: %s", errTicketCarries, purpose)
	}
	claims := jwt.Claims{Sub: userID, Purpose: purpose, Carried: carried, Tenant: t.Tenant, Project: project, Issuer: t.Issuer}
	if t.Audience != "" {
		claims.Audience = append(claims.Audience, t.Audience)
	}
	if t.ProjectAudience && project != t.Audience {
		claims.Audience = append(claims.Audience, project)
	}
	ticket, err := t.Signer.SignAccessToken(ctx, claims, lasts)
	if err != nil {
		return "", fmt.Errorf("signing a ticket for %s: %w", purpose, err)
	}
	return ticket, nil
}

// Read returns whom a ticket stands for and what it carries. ok is false, and nothing says why, for one that is not
// ours, is for another purpose or another project, or is too old.
func (t SignedTickets) Read(ctx context.Context, purpose, ticket string) (userID string, carried json.RawMessage, ok bool, err error) {
	project := identity.ProjectOf(ctx).ID
	if purpose == "" || project == "" {
		return "", nil, false, errTicketOfNobody
	}
	claims, why := jwt.VerifyPurposeToken(ticket, t.Signer, t.Tenant, t.Audience, t.AudienceRequired, purpose)
	if why == nil && claims.Project != project {
		why = errTicketElsewhere
	}
	if why != nil {
		observability.LoggerFor(ctx, t.Log).Debug("ticket_refused", zap.String("purpose", purpose), zap.String("reason", ticketWord(why)))
		return "", nil, false, nil
	}
	return claims.Sub, claims.Carried, true, nil
}

// ticketWord says in a word of ours why a ticket did not serve. The error itself may quote what is in the ticket.
func ticketWord(why error) string {
	switch {
	case errors.Is(why, jwt.ErrTokenExpired):
		return "expired"
	case errors.Is(why, jwt.ErrTokenAudience):
		return "other_audience"
	case errors.Is(why, errTicketElsewhere):
		return "other_project"
	default:
		return "invalid"
	}
}
