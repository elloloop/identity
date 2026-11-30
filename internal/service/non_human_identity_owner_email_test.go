package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNonHumanIdentitySignIn_PrecedesEmailVerification(t *testing.T) {
	f := newNonHumanIdentityFixture(t)
	f.svc.cfg.AuthRequireVerifiedEmail = true
	nonHumanIdentity := seedUser(f.repo, "unproven-non-human-identity@example.com", "", StatusActive)
	forceNonHumanIdentity(f.repo, nonHumanIdentity, f.owner.ID)

	_, _, err := f.svc.issueTokens(context.Background(), nonHumanIdentity, "", "", credentialEnrollment{Trusted: true})
	requireNonHumanIdentitySignInRefusal(t, f.repo, err, nonHumanIdentity.ID)
	assert.Zero(t, f.writer.countByEventType("login_failure"))
}
