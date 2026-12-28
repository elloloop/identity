package connect

import (
	"reflect"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/idv"
)

// familyCallsNewChild is a request with something else in every field, but for the older date of birth and the passkey
// of the step-up, which the newer date and the password stand in for.
func familyCallsNewChild() *identitypb.CreateManagedChildAccountRequest {
	return &identitypb.CreateManagedChildAccountRequest{
		Username:          "robin",
		DisplayName:       "Robin",
		DateOfBirthUnixMs: new(int64(1_500_000_000_000)),
		Market:            "GB",
		AvatarUrl:         "https://example.com/robin.png",
		Password:          "Robins-password-7",
		PasskeyEnrolment:  true,
		PolicyVersion:     "2026-01",
		StepUpPassword:    "Alices-password-7",
		TenantId:          "acme",
		ClientRequestId:   "the-first-try",
	}
}

func TestNewChildOf(t *testing.T) {
	t.Parallel()
	whole, err := newChildOf(familyCallsNewChild())
	require.NoError(t, err)
	assert.Equal(t, family.NewChild{
		Username:         "robin",
		DisplayName:      "Robin",
		DateOfBirthMs:    new(int64(1_500_000_000_000)),
		Market:           "GB",
		PictureURL:       "https://example.com/robin.png",
		Password:         "Robins-password-7",
		PasskeyEnrolment: true,
		PolicyVersion:    "2026-01",
		TenantID:         "acme",
		StepUp:           family.StepUp{Password: "Alices-password-7"},
	}, whole)

	t.Run("no field is forgotten", func(t *testing.T) {
		t.Parallel()
		v := reflect.ValueOf(whole)
		for i := range v.NumField() {
			assert.False(t, v.Field(i).IsZero(), v.Type().Field(i).Name)
		}
	})

	t.Run("every field of the request", func(t *testing.T) {
		t.Parallel()
		fields := (&identitypb.CreateManagedChildAccountRequest{}).ProtoReflect().Descriptor().Fields()
		for i := range fields.Len() {
			req, field := familyCallsNewChild(), fields.Get(i)
			switch field.Name() {
			case "date_of_birth_ms": // It is the same date in the older field, which the newer one stands in for.
				req.DateOfBirthMs, req.DateOfBirthUnixMs = req.GetDateOfBirthUnixMs(), nil
				got, err := newChildOf(req)
				require.NoError(t, err)
				assert.Equal(t, whole, got)
				continue
			case "step_up_passkey":
				req.StepUpPasskey = &identitypb.PasskeyReauthentication{ChallengeId: "challenge"}
			default:
				req.ProtoReflect().Clear(field)
			}
			got, err := newChildOf(req)
			require.NoError(t, err)
			// The id of a request is for whoever tells a repeat, and no part of the child.
			assert.Equal(t, field.Name() == "client_request_id", reflect.DeepEqual(whole, got), string(field.Name()))
		}
	})

	t.Run("two dates that differ", func(t *testing.T) {
		t.Parallel()
		req := familyCallsNewChild()
		req.DateOfBirthMs = 1_400_000_000_000
		got, err := newChildOf(req)
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
		assert.Equal(t, refusal.DateOfBirthInvalid, refused.Reason)
		assert.Zero(t, got)
	})

	for name, c := range map[string]struct {
		older int64
		newer *int64
		want  *int64
	}{
		"no date":                      {},
		"before 1970, the older field": {older: -86_400_000, want: new(int64(-86_400_000))},
		"before 1970, the newer field": {newer: new(int64(-86_400_000)), want: new(int64(-86_400_000))},
		"the first day of 1970":        {newer: new(int64(0)), want: new(int64(0))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := newChildOf(&identitypb.CreateManagedChildAccountRequest{DateOfBirthMs: c.older, DateOfBirthUnixMs: c.newer})
			require.NoError(t, err)
			assert.Equal(t, family.NewChild{DateOfBirthMs: c.want}, got)
		})
	}
}

func TestStepUpOf(t *testing.T) {
	t.Parallel()
	passkey := &identitypb.PasskeyReauthentication{ChallengeId: "challenge", CredentialJson: `{"id":"key"}`}
	answer := &family.PasskeyAnswer{ChallengeID: "challenge", CredentialJSON: `{"id":"key"}`}
	for name, c := range map[string]struct {
		password string
		passkey  *identitypb.PasskeyReauthentication
		want     family.StepUp
	}{
		"a password":                 {"a password", nil, family.StepUp{Password: "a password"}},
		"a password as it was typed": {" a password ", nil, family.StepUp{Password: " a password "}},
		"a passkey":                  {"", passkey, family.StepUp{Passkey: answer}},
		"both":                       {"a password", passkey, family.StepUp{Password: "a password", Passkey: answer}},
		"neither":                    {"", nil, family.StepUp{}},
		"a passkey with nothing in it": {
			"", &identitypb.PasskeyReauthentication{}, family.StepUp{Passkey: &family.PasskeyAnswer{}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for call, req := range map[string]guardianRequest{
				"CreateManagedChildAccount":     &identitypb.CreateManagedChildAccountRequest{StepUpPassword: c.password, StepUpPasskey: c.passkey},
				"GetManagedChildProfile":        &identitypb.GetManagedChildProfileRequest{StepUpPassword: c.password, StepUpPasskey: c.passkey},
				"SetManagedChildPassword":       &identitypb.SetManagedChildPasswordRequest{StepUpPassword: c.password, StepUpPasskey: c.passkey},
				"SetManagedChildUsername":       &identitypb.SetManagedChildUsernameRequest{StepUpPassword: c.password, StepUpPasskey: c.passkey},
				"RevokeManagedChildSessions":    &identitypb.RevokeManagedChildSessionsRequest{StepUpPassword: c.password, StepUpPasskey: c.passkey},
				"DeactivateManagedChildAccount": &identitypb.DeactivateManagedChildAccountRequest{StepUpPassword: c.password, StepUpPasskey: c.passkey},
				"ReactivateManagedChildAccount": &identitypb.ReactivateManagedChildAccountRequest{StepUpPassword: c.password, StepUpPasskey: c.passkey},
				"DeleteManagedChildAccount":     &identitypb.DeleteManagedChildAccountRequest{StepUpPassword: c.password, StepUpPasskey: c.passkey},
				"GrantParentalConsent":          &identitypb.GrantParentalConsentRequest{StepUpPassword: c.password, StepUpPasskey: c.passkey},
			} {
				assert.Equal(t, c.want, stepUpOf(req), call)
			}
		})
	}
}

func TestConsentProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[store.ParentalConsent]()
	filled.Factors = "identity_verification,passkey,verified_phone"
	callsAllSet(t, consentProto(filled))
	callsAllArrive(t, filled, func(c store.ParentalConsent) proto.Message { return consentProto(c) },
		// Everybody who reads it is in that project.
		"ProjectID")

	given := store.ParentalConsent{
		ID: "pconsent_1", ProjectID: "the project", ChildUserID: "robin", ConsentingUserID: "alice", PolicyVersion: "2026-01",
		Factors: "passkey,verified_phone", SteppedUp: true, ConsentIP: "192.0.2.7", ConsentUserAgent: "phone/1",
		GrantedAtMs: 1_800_000_000_123, Market: "GB",
	}
	written := func(change func(*identitypb.ConsentRecord)) *identitypb.ConsentRecord {
		record := &identitypb.ConsentRecord{
			Id: "pconsent_1", ChildUserId: "robin", ConsentingUserId: "alice", PolicyVersion: "2026-01",
			VerificationFactors: []identitypb.ParentalConsentVerificationFactor{
				identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_PASSKEY,
				identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_VERIFIED_PHONE,
			},
			SteppedUp: true, ConsentIp: "192.0.2.7", ConsentUserAgent: "phone/1",
			GrantedAt: timestamppb.New(time.UnixMilli(1_800_000_000_123)), Market: "GB",
		}
		change(record)
		return record
	}
	taken := given
	taken.RevokedAtMs, taken.RevokedByUserID = 1_800_000_060_000, "alice"

	stands := consentProto(given)
	callsSame(t, written(func(*identitypb.ConsentRecord) {}), stands)
	assert.Nil(t, stands.GetRevokedAt(), "it stands")
	callsSame(t, written(func(c *identitypb.ConsentRecord) {
		c.RevokedAt, c.RevokedByUserId = timestamppb.New(time.UnixMilli(1_800_000_060_000)), "alice"
	}), consentProto(taken))
	assert.Empty(t, consentProto(store.ParentalConsent{ID: "pconsent_1"}).GetVerificationFactors())
}

func TestConsentFactorProto(t *testing.T) {
	t.Parallel()
	words := map[identitypb.ParentalConsentVerificationFactor]string{
		identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_VERIFIED_PHONE:        family.FactorVerifiedPhone,
		identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_PASSKEY:               family.FactorPasskey,
		identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_IDENTITY_VERIFICATION: family.FactorIdentityCheck,
	}
	const unspecified = identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_UNSPECIFIED
	for number, name := range identitypb.ParentalConsentVerificationFactor_name {
		factor := identitypb.ParentalConsentVerificationFactor(number)
		if factor == unspecified {
			continue
		}
		require.Contains(t, words, factor, name)
		assert.Equal(t, factor, consentFactorProto(words[factor]))
	}
	assert.Equal(t, unspecified, consentFactorProto(""))
	assert.Equal(t, unspecified, consentFactorProto("a letter from school"))
}

func TestIdentityCheckProto(t *testing.T) {
	t.Parallel()
	filled := callsFilled[store.IdentityVerification]()
	filled.Status = idv.StatusRejected
	callsAllSet(t, identityCheckProto(filled))
	callsAllArrive(t, filled, func(v store.IdentityVerification) proto.Message { return identityCheckProto(v) },
		// It is what the person asked by, and the message has no field for it.
		"VerificationID")

	begun := store.IdentityVerification{
		ID: "the row", ProjectID: "the project", VerificationID: "idv_1", UserID: "alice", Provider: "stub", ProviderSessionID: "a session",
		Status: idv.StatusPending, CreatedAtMs: 1_800_000_000_123, UpdatedAtMs: 1_800_000_000_123,
	}
	written := func(status identitypb.IdentityVerificationStatus, updatedAtMs int64) *identitypb.IdentityVerification {
		return &identitypb.IdentityVerification{
			Id: "the row", UserId: "alice", TenantId: "the project", Provider: "stub", ProviderSessionId: "a session", Status: status,
			CreatedAt: timestamppb.New(time.UnixMilli(1_800_000_000_123)), UpdatedAt: timestamppb.New(time.UnixMilli(updatedAtMs)),
		}
	}

	undecided := identityCheckProto(begun)
	callsSame(t, written(identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_PENDING, 1_800_000_000_123), undecided)
	assert.Nil(t, undecided.GetCompletedAt(), "nothing was decided")

	approved := begun
	approved.Status, approved.UpdatedAtMs, approved.CompletedAtMs = idv.StatusApproved, 1_800_000_060_000, 1_800_000_059_000
	want := written(identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_APPROVED, 1_800_000_060_000)
	want.CompletedAt = timestamppb.New(time.UnixMilli(1_800_000_059_000))
	callsSame(t, want, identityCheckProto(approved))

	rejected := approved
	rejected.Status, rejected.RejectionReason = idv.StatusRejected, "the document has expired"
	want.Status = identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_REJECTED
	want.RejectionReason = "the document has expired"
	callsSame(t, want, identityCheckProto(rejected))
}

func TestIdentityCheckStatusProto(t *testing.T) {
	t.Parallel()
	words := map[identitypb.IdentityVerificationStatus]string{
		identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_PENDING:   idv.StatusPending,
		identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_IN_REVIEW: idv.StatusInReview,
		identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_APPROVED:  idv.StatusApproved,
		identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_REJECTED:  idv.StatusRejected,
		identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_EXPIRED:   idv.StatusExpired,
	}
	const unspecified = identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_UNSPECIFIED
	for number, name := range identitypb.IdentityVerificationStatus_name {
		status := identitypb.IdentityVerificationStatus(number)
		if status == unspecified {
			continue
		}
		require.Contains(t, words, status, name)
		assert.Equal(t, status, identityCheckStatusProto(words[status]))
	}
	assert.Equal(t, unspecified, identityCheckStatusProto(""))
	assert.Equal(t, unspecified, identityCheckStatusProto("lost in the post"), "never taken for a yes")
}
