package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/audit"
)

const (
	// recipientNotFoundStep and recipientNotEligibleStep are what a refused
	// transfer is audited with: the answer is one for every recipient, the
	// record says which kind it was.
	recipientNotFoundStep    = "owner_not_found"
	recipientNotEligibleStep = "owner_not_eligible"
	unknownRecipientID       = "no-such-user"
)

// transferRecipient is one recipient a transfer must refuse, and the step its
// audit event names.
type transferRecipient struct {
	name string
	step string
	// id seeds the recipient in the project's store and returns the id the
	// transfer names.
	id func(repo *fakeRepo) string
}

// unusableTransferRecipients is every kind of recipient that may not own an
// identity, as the store answers for it: an id no account has reads as
// ErrNotFound, as a real store's does.
func unusableTransferRecipients() []transferRecipient {
	seed := func(mutate func(u *User)) func(repo *fakeRepo) string {
		return func(repo *fakeRepo) string {
			u := seedHuman(repo, "")
			repo.mu.Lock()
			mutate(u)
			repo.mu.Unlock()
			return u.ID
		}
	}
	return []transferRecipient{
		{"an id no account has", recipientNotFoundStep, func(repo *fakeRepo) string {
			repo.mu.Lock()
			defer repo.mu.Unlock()
			if repo.getUserErrByID == nil {
				repo.getUserErrByID = map[string]error{}
			}
			repo.getUserErrByID[unknownRecipientID] = ErrNotFound
			return unknownRecipientID
		}},
		{"an id the store returns nothing for", recipientNotFoundStep, func(*fakeRepo) string { return unknownRecipientID }},
		{"a non-human identity", recipientNotEligibleStep, func(repo *fakeRepo) string { return seedNonHumanIdentity(repo, "").ID }},
		{"a deactivated human", recipientNotEligibleStep, seed(func(u *User) { u.Status = StatusDeactivated })},
		{"an anonymous account", recipientNotEligibleStep, seed(func(u *User) { u.IsAnonymous = true })},
		{"an account merged away", recipientNotEligibleStep, seed(func(u *User) { u.MergedIntoUserID = "survivor" })},
	}
}

// wantUniformRefusal fails the test unless err is the one refusal, and the
// transfer event the call logged names step.
func wantUniformRefusal(t *testing.T, err error, writer *recordingAuditWriter, step string) {
	t.Helper()
	require.Equal(t, errNonHumanIdentityOwnerNotEligible, err)
	assert.Positive(t, writer.countByEventTypeAndDetail(string(audit.EventNonHumanIdentityTransferred), "step", step))
}

// A transfer to a recipient who cannot own an identity is refused with one
// answer whichever kind of recipient it is, so the call does not say which
// ids are accounts; the audit event keeps the specific reason. The same holds
// whoever makes the call: the owner, a project admin, the operator.
func TestTransferNonHumanIdentity_EveryUnusableRecipientIsRefusedAlike(t *testing.T) {
	callers := map[string]func(f *nonHumanIdentityFixture) NonHumanIdentityCaller{
		"the owner": func(f *nonHumanIdentityFixture) NonHumanIdentityCaller {
			return HumanCaller(f.owner.ID, SessionSignIn{}, "", "")
		},
		"an admin": func(f *nonHumanIdentityFixture) NonHumanIdentityCaller {
			return HumanCaller(f.admin.ID, SessionSignIn{}, "", "")
		},
		"the operator": func(*nonHumanIdentityFixture) NonHumanIdentityCaller {
			return operatorCaller(operatorPrincipal{kind: OperatorKindAdminSecret}, SessionSignIn{}, "", "")
		},
	}
	for callerName, caller := range callers {
		for _, recipient := range unusableTransferRecipients() {
			t.Run(callerName+" to "+recipient.name, func(t *testing.T) {
				f := newNonHumanIdentityFixture(t)
				identity := seedNonHumanIdentity(f.repo, f.owner.ID)
				to := recipient.id(f.repo)

				_, err := f.svc.TransferNonHumanIdentity(context.Background(), caller(f), identity.ID, to)

				wantUniformRefusal(t, err, f.writer, recipient.step)
				stored, _ := f.repo.GetUser(context.Background(), identity.ID)
				assert.Equal(t, f.owner.ID, stored.OwnerUserID)
				assert.Empty(t, stored.PendingOwnerUserID, "a refused transfer offers nothing")
			})
		}
	}
}

// An orphan is handed over at once, so the recipient is judged the same way
// there: an unusable one is refused alike and the orphan stays unowned.
func TestTransferNonHumanIdentity_OrphanRecipientIsRefusedAlike(t *testing.T) {
	for _, recipient := range unusableTransferRecipients() {
		t.Run(recipient.name, func(t *testing.T) {
			f := newNonHumanIdentityFixture(t)
			ctx := context.Background()
			identity := seedNonHumanIdentity(f.repo, f.owner.ID)
			require.NoError(t, f.repo.DeleteUser(ctx, f.owner.ID))
			to := recipient.id(f.repo)

			_, err := f.svc.TransferNonHumanIdentity(ctx, HumanCaller(f.admin.ID, SessionSignIn{}, "", ""), identity.ID, to)

			wantUniformRefusal(t, err, f.writer, recipient.step)
			stored, _ := f.repo.GetUser(ctx, identity.ID)
			assert.Equal(t, f.owner.ID, stored.OwnerUserID, "the orphan keeps its stale owner")
		})
	}
}

// The operator's and the console's transfers run the same method, so the
// same answer comes back through both.
func TestTransferNonHumanIdentity_OperatorAndConsoleRefuseAlike(t *testing.T) {
	for _, recipient := range unusableTransferRecipients() {
		t.Run("operator to "+recipient.name, func(t *testing.T) {
			f := newOperatorIdentityFixture(t)
			to := recipient.id(f.target)
			_, err := f.admin.AdminTransferNonHumanIdentity(context.Background(), f.call(), f.identity.ID, to)
			require.Equal(t, errNonHumanIdentityOwnerNotEligible, err)
		})
		t.Run("console to "+recipient.name, func(t *testing.T) {
			f := newNonHumanIdentityConsoleFixture(t)
			to := recipient.id(f.target)
			_, err := f.svc.TransferProjectNonHumanIdentity(consoleCtx(), f.call(), f.identity.ID, to)
			require.Equal(t, errNonHumanIdentityOwnerNotEligible, err)
		})
	}
}
