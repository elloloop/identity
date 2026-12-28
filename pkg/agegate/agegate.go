// Package agegate says which side of the lines between ages somebody stands on:
// a date of birth, the lines and the time now give an AgeBand, and whether they
// are a minor.
//
// Neither is kept. Whoever asks works it out again from the date of birth, so
// that the lines can move without any account being rewritten.
package agegate

// MaxRecordedAgeYears bounds plausible recorded dates of birth.
const MaxRecordedAgeYears = 150

// AgeBand is the coarse age classification derived from a date of birth.
type AgeBand string

const (
	// BandUnknown is returned when no date of birth is available (the
	// zero-value / un-collected case). The service treats an unknown band
	// as non-minor.
	BandUnknown AgeBand = ""
	// BandChild is a user at or below the configured child-max age (the
	// COPPA-protected band).
	BandChild AgeBand = "CHILD"
	// BandTeen is a user above the child-max age but still a minor (below
	// the adult age).
	BandTeen AgeBand = "TEEN"
	// BandAdult is a user at or above the adult age.
	BandAdult AgeBand = "ADULT"
)

// Decision is the result of classifying a date of birth.
type Decision struct {
	Band    AgeBand
	IsMinor bool
	// HasDOB is false when no usable date of birth was supplied, in which
	// case Band is BandUnknown and IsMinor is false.
	HasDOB bool
}
