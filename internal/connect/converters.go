package connect

import (
	"math"
	"time"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/service"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func intToProtoInt32(n int) int32 {
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	if n < math.MinInt32 {
		return math.MinInt32
	}
	return int32(n) // #nosec G115 -- bounds checked above.
}

// ─── Domain → Proto converters ──────────────────────────────────────────────
//
// These functions convert service-layer domain types to proto messages.
// They are nil-safe: a nil input returns nil.
//
// Note on timestamps: the AuthService User type uses time.Time for
// CreatedAt/UpdatedAt while other service types (Session, Group, etc.)
// use int64 epoch milliseconds. The converters handle both representations
// and will be unified when the type discrepancy in the service layer is
// reconciled. For now, converters use time.Time since auth.go's User is
// the authoritative definition (most complete, with PasswordHash, etc.).

// optionalTimestamp is ms as a timestamp, unset for zero.
func optionalTimestamp(ms int64) *timestamppb.Timestamp {
	if ms == 0 {
		return nil
	}
	return timestamppb.New(time.UnixMilli(ms))
}

// userKindToProto reports an account's kind. Every account that is not a
// non-human identity is a human, including a row written before kinds existed.
func userKindToProto(u *service.User) identitypb.UserKind {
	if u.IsNonHumanIdentity() {
		return identitypb.UserKind_USER_KIND_NON_HUMAN
	}
	return identitypb.UserKind_USER_KIND_HUMAN
}

func userStatusToProto(s string) identitypb.UserStatus {
	switch s {
	case "active":
		return identitypb.UserStatus_USER_STATUS_ACTIVE
	case "invited":
		return identitypb.UserStatus_USER_STATUS_INVITED
	case "deactivated":
		return identitypb.UserStatus_USER_STATUS_DEACTIVATED
	case "suspended":
		return identitypb.UserStatus_USER_STATUS_SUSPENDED
	case "pending_parental_consent":
		return identitypb.UserStatus_USER_STATUS_PENDING_PARENTAL_CONSENT
	case "pending_deletion":
		return identitypb.UserStatus_USER_STATUS_PENDING_DELETION
	default:
		return identitypb.UserStatus_USER_STATUS_UNSPECIFIED
	}
}

func protoToUserStatusString(s identitypb.UserStatus) string {
	switch s {
	case identitypb.UserStatus_USER_STATUS_ACTIVE:
		return "active"
	case identitypb.UserStatus_USER_STATUS_INVITED:
		return "invited"
	case identitypb.UserStatus_USER_STATUS_DEACTIVATED:
		return "deactivated"
	case identitypb.UserStatus_USER_STATUS_SUSPENDED:
		return "suspended"
	case identitypb.UserStatus_USER_STATUS_PENDING_PARENTAL_CONSENT:
		return "pending_parental_consent"
	case identitypb.UserStatus_USER_STATUS_PENDING_DELETION:
		return "pending_deletion"
	default:
		return ""
	}
}

func ageBandToProto(b string) identitypb.AgeBand {
	switch b {
	case "CHILD":
		return identitypb.AgeBand_AGE_BAND_CHILD
	case "TEEN":
		return identitypb.AgeBand_AGE_BAND_TEEN
	case "ADULT":
		return identitypb.AgeBand_AGE_BAND_ADULT
	default:
		return identitypb.AgeBand_AGE_BAND_UNSPECIFIED
	}
}

func helpRequestStatusToProto(s string) identitypb.HelpRequestStatus {
	switch s {
	case "pending":
		return identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_PENDING
	case "resolved":
		return identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_RESOLVED
	case "rejected":
		return identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_REJECTED
	default:
		return identitypb.HelpRequestStatus_HELP_REQUEST_STATUS_UNSPECIFIED
	}
}

func qrLoginStatusToProto(s string) identitypb.QrLoginStatus {
	switch s {
	case "pending":
		return identitypb.QrLoginStatus_QR_LOGIN_STATUS_PENDING
	case "approved":
		return identitypb.QrLoginStatus_QR_LOGIN_STATUS_APPROVED
	case "rejected":
		return identitypb.QrLoginStatus_QR_LOGIN_STATUS_REJECTED
	case "expired":
		return identitypb.QrLoginStatus_QR_LOGIN_STATUS_EXPIRED
	case "consumed":
		return identitypb.QrLoginStatus_QR_LOGIN_STATUS_CONSUMED
	default:
		return identitypb.QrLoginStatus_QR_LOGIN_STATUS_UNSPECIFIED
	}
}

// msToTimestamp converts epoch milliseconds to a proto Timestamp.
// Returns nil for zero or negative values.
func msToTimestamp(ms int64) *timestamppb.Timestamp {
	if ms <= 0 {
		return nil
	}
	sec := ms / 1000
	nsec := (ms % 1000) * 1_000_000
	return &timestamppb.Timestamp{
		Seconds: sec,
		Nanos:   int32(nsec),
	}
}

// ─── Slice converters ───────────────────────────────────────────────────────
