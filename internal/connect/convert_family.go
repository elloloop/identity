package connect

import (
	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/idv"
)

// newChildOf reads what a request to make a child's account says. What is missing or wrong in it is for the rules to
// say, but for two dates of birth that differ, as only the request has both.
func newChildOf(req *identitypb.CreateManagedChildAccountRequest) (family.NewChild, error) {
	born, err := dateOfBirthInput(req.GetDateOfBirthMs(), req.DateOfBirthUnixMs)
	if err != nil {
		return family.NewChild{}, err
	}
	return family.NewChild{
		Username:         req.GetUsername(),
		DisplayName:      req.GetDisplayName(),
		DateOfBirthMs:    born,
		Market:           req.GetMarket(),
		PictureURL:       req.GetAvatarUrl(),
		Password:         req.GetPassword(),
		PasskeyEnrolment: req.GetPasskeyEnrolment(),
		PolicyVersion:    req.GetPolicyVersion(),
		TenantID:         req.GetTenantId(),
		StepUp:           stepUpOf(req),
	}, nil
}

// guardianRequest is any request a guardian confirms with a password or a passkey.
type guardianRequest interface {
	GetStepUpPassword() string
	GetStepUpPasskey() *identitypb.PasskeyReauthentication
}

// stepUpOf reads how a guardian shows that they are there. Both given are passed on, so that the rules refuse them. So
// is a passkey message with nothing in it: it is a wrong answer, and not none.
func stepUpOf(req guardianRequest) family.StepUp {
	given := family.StepUp{Password: req.GetStepUpPassword()}
	if answer := req.GetStepUpPasskey(); answer != nil {
		given.Passkey = &family.PasskeyAnswer{ChallengeID: answer.GetChallengeId(), CredentialJSON: answer.GetCredentialJson()}
	}
	return given
}

// consentProto is a consent as the contract has it.
func consentProto(consent store.ParentalConsent) *identitypb.ConsentRecord {
	shown := family.Factors(consent)
	factors := make([]identitypb.ParentalConsentVerificationFactor, len(shown))
	for i, factor := range shown {
		factors[i] = consentFactorProto(factor)
	}
	return &identitypb.ConsentRecord{
		Id:                  consent.ID,
		ChildUserId:         consent.ChildUserID,
		ConsentingUserId:    consent.ConsentingUserID,
		PolicyVersion:       consent.PolicyVersion,
		GrantedAt:           msToTimestamp(consent.GrantedAtMs),
		VerificationFactors: factors,
		SteppedUp:           consent.SteppedUp,
		ConsentIp:           consent.ConsentIP,
		ConsentUserAgent:    consent.ConsentUserAgent,
		RevokedAt:           msToTimestamp(consent.RevokedAtMs),
		RevokedByUserId:     consent.RevokedByUserID,
		Market:              consent.Market,
	}
}

// consentFactorProto is a way a grown-up had shown who they are, as the contract names it. One nobody knows is
// unspecified, so that it is seen and not dropped.
func consentFactorProto(factor string) identitypb.ParentalConsentVerificationFactor {
	switch factor {
	case family.FactorVerifiedPhone:
		return identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_VERIFIED_PHONE
	case family.FactorPasskey:
		return identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_PASSKEY
	case family.FactorIdentityCheck:
		return identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_IDENTITY_VERIFICATION
	default:
		return identitypb.ParentalConsentVerificationFactor_PARENTAL_CONSENT_VERIFICATION_FACTOR_UNSPECIFIED
	}
}

// identityCheckProto is an identity check as the contract has it. Its id is the row's own, while the verification_id
// that the call which began it answered with is the one to ask by. tenant_id holds the project's id: the name of the
// field is part of the contract.
func identityCheckProto(check store.IdentityVerification) *identitypb.IdentityVerification {
	return &identitypb.IdentityVerification{
		Id:                check.ID,
		UserId:            check.UserID,
		TenantId:          check.ProjectID,
		Provider:          check.Provider,
		ProviderSessionId: check.ProviderSessionID,
		Status:            identityCheckStatusProto(check.Status),
		CreatedAt:         msToTimestamp(check.CreatedAtMs),
		UpdatedAt:         msToTimestamp(check.UpdatedAtMs),
		CompletedAt:       msToTimestamp(check.CompletedAtMs),
		RejectionReason:   check.RejectionReason,
	}
}

// identityCheckStatusProto is the status of an identity check, as the contract names it.
func identityCheckStatusProto(status string) identitypb.IdentityVerificationStatus {
	switch status {
	case idv.StatusPending:
		return identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_PENDING
	case idv.StatusInReview:
		return identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_IN_REVIEW
	case idv.StatusApproved:
		return identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_APPROVED
	case idv.StatusRejected:
		return identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_REJECTED
	case idv.StatusExpired:
		return identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_EXPIRED
	default:
		return identitypb.IdentityVerificationStatus_IDENTITY_VERIFICATION_STATUS_UNSPECIFIED
	}
}
