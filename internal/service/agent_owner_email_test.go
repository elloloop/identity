package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAgentSignIn_PrecedesEmailVerification(t *testing.T) {
	f := newAgentFixture(t)
	f.svc.cfg.AuthRequireVerifiedEmail = true
	agent := seedUser(f.repo, "unproven-agent@example.com", "", StatusActive)
	forceAgent(f.repo, agent, f.owner.ID)

	_, _, err := f.svc.issueTokens(context.Background(), agent, "", "", credentialEnrollment{Trusted: true})
	requireAgentSignInRefusal(t, f.repo, err, agent.ID)
	assert.Zero(t, f.writer.countByEventType("login_failure"))
}
