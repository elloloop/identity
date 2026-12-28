package family

import (
	"context"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/agegate"
)

// Thresholds are the ages one market draws its lines at: somebody of ChildMaxAge or less is a child, and somebody of
// AdultAge or more an adult.
type Thresholds struct {
	ChildMaxAge int
	AdultAge    int
}

// AgeRules is what a project says of ages, guardians and identity checks, each with the host's word already in it
// where the project leaves it to the host.
type AgeRules struct {
	// Bands says that ages are told apart at all. Without it nobody is a child, and no date of birth is asked for.
	Bands bool
	// DateOfBirthRequired says that nobody gets a session before their date of birth is known.
	DateOfBirthRequired bool
	// KeepLess says that a child gives no more than they need for the service, such as no picture and no number.
	KeepLess bool
	// Markets are the project's own lines, by the code of the market in capitals. DefaultMarket is the one for an
	// account that names none. Otherwise are the lines of a project that sets none of its own.
	Markets       map[string]Thresholds
	DefaultMarket string
	Otherwise     Thresholds
	// GuardianKnownAdult says that a guardian's own date of birth has to be known.
	GuardianKnownAdult bool
	// GuardianUnproved says that a guardian who has no password may act without a step-up.
	GuardianUnproved bool
	// CheckRequired says that nobody gets a session before their identity was checked.
	CheckRequired bool
	// ProductMinimum is the lowest age band the product of the call lets in, empty for none.
	ProductMinimum string
}

// Settings reads the age rules of the project of the context, for the product of the call.
type Settings interface {
	Ages(ctx context.Context) (AgeRules, error)
}

// The ways a grown-up can have shown who they are that count for giving consent, as a consent keeps them.
const (
	FactorVerifiedPhone = "verified_phone"
	FactorPasskey       = "passkey"
	FactorIdentityCheck = "identity_verification"
)

// bandsByAge orders the bands, the youngest first. An unknown one is not among them.
var bandsByAge = map[agegate.AgeBand]int{agegate.BandChild: 1, agegate.BandTeen: 2, agegate.BandAdult: 3}

func isMinor(band agegate.AgeBand) bool {
	return band == agegate.BandChild || band == agegate.BandTeen
}

// marketCode is the form a market is kept and compared in: capitals, with nothing around them.
func marketCode(typed string) string { return strings.ToUpper(strings.TrimSpace(typed)) }

// thresholds returns the lines that decide for an account in a market. A market the project does not know never makes
// anybody count as older: the strictest of all its lines then holds.
func (r AgeRules) thresholds(market string) Thresholds {
	if len(r.Markets) == 0 {
		return r.Otherwise
	}
	if own, ok := r.Markets[marketCode(market)]; ok {
		return own
	}
	if usual, ok := r.Markets[r.DefaultMarket]; ok {
		return usual
	}
	var strictest Thresholds
	for _, lines := range r.Markets {
		strictest.ChildMaxAge = max(strictest.ChildMaxAge, lines.ChildMaxAge)
		strictest.AdultAge = max(strictest.AdultAge, lines.AdultAge)
	}
	return strictest
}

// band says whether a date of birth is a child's, a teenager's or an adult's now, or unknown.
func (r AgeRules) band(dateOfBirthMs *int64, market string, nowMs int64) (agegate.AgeBand, error) {
	if !r.Bands {
		return agegate.BandUnknown, nil
	}
	lines := r.thresholds(market)
	judge, err := agegate.NewThreshold(lines.ChildMaxAge, lines.AdultAge)
	if err != nil {
		return agegate.BandUnknown, fmt.Errorf("drawing the lines between ages: %w", err)
	}
	return judge.Determine(dateOfBirthMs, time.UnixMilli(nowMs).UTC()).Band, nil
}

// fill puts the band, and whether they are a minor, on one account.
func (r AgeRules) fill(u *identity.User, nowMs int64) error {
	band, err := r.band(u.DateOfBirthMs, u.Market, nowMs)
	if err != nil {
		return err
	}
	u.AgeBand, u.IsMinor = string(band), isMinor(band)
	return nil
}

// market returns the code an account keeps, and refuses one the project draws no lines for.
func (r AgeRules) market(typed string) (string, error) {
	code := marketCode(typed)
	if code == "" || len(r.Markets) == 0 {
		return code, nil
	}
	if _, ok := r.Markets[code]; !ok {
		return "", identity.Refuse(connect.CodeInvalidArgument, refusal.MarketUnknown, "market is not one of this project's configured jurisdictions")
	}
	return code, nil
}

// recordedMarket is the market a consent says it was given under: the one whose lines decided, or empty where the
// project has none.
func (r AgeRules) recordedMarket(market string) string {
	if len(r.Markets) == 0 {
		return ""
	}
	code := marketCode(market)
	if _, ok := r.Markets[code]; ok {
		return code
	}
	return r.DefaultMarket
}

// checkDateOfBirth refuses a date that is missing or cannot be somebody's date of birth.
func checkDateOfBirth(dateOfBirthMs *int64, nowMs int64) error {
	if dateOfBirthMs == nil {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.DateOfBirthInvalid, "date of birth is required")
	}
	if *dateOfBirthMs > nowMs {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.DateOfBirthInvalid, "date of birth cannot be in the future")
	}
	oldest := time.UnixMilli(nowMs).UTC().AddDate(-agegate.MaxRecordedAgeYears, 0, 0)
	if *dateOfBirthMs < oldest.UnixMilli() {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.DateOfBirthInvalid, "date of birth is implausibly old")
	}
	return nil
}

// admits says whether the product of the call lets somebody of an age band in. Nobody's unknown age is held against
// them, except where they are anonymous and so could never give it.
func (r AgeRules) admits(band agegate.AgeBand, anonymous bool) bool {
	lowest, ok := bandsByAge[agegate.AgeBand(strings.ToUpper(r.ProductMinimum))]
	if !ok {
		return true
	}
	if anonymous {
		return false
	}
	age, known := bandsByAge[band]
	return !known || age >= lowest
}

// guardianMayAct refuses a grown-up who may not decide for a child: one whose account is not active, a known minor,
// and, where the project asks for that, one whose age is not known.
func (r AgeRules) guardianMayAct(guardian *identity.User, nowMs int64) error {
	if guardian == nil || guardian.IsAnonymous || guardian.IsNonHumanIdentity() || guardian.MergedIntoUserID != "" ||
		!identity.IsActiveStatus(guardian.Status) {
		return errAccountInactive
	}
	band, err := r.band(guardian.DateOfBirthMs, guardian.Market, nowMs)
	if err != nil {
		return err
	}
	if isMinor(band) {
		return identity.Refuse(connect.CodePermissionDenied, refusal.GuardianNotAdult, "a minor cannot act for a child")
	}
	if r.GuardianKnownAdult && band != agegate.BandAdult {
		return identity.Refuse(connect.CodePermissionDenied, refusal.GuardianNotAdult, "a known adult profile is required")
	}
	return nil
}

// standing is the status an account starts or goes on with at a date of birth: a child waits for a parent's consent.
func (r AgeRules) standing(dateOfBirthMs *int64, market string, nowMs int64) (string, error) {
	band, err := r.band(dateOfBirthMs, market, nowMs)
	if err != nil {
		return "", err
	}
	if band == agegate.BandChild {
		return identity.StatusPendingParentalConsent, nil
	}
	return identity.StatusActive, nil
}
