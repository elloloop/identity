package service

import (
	"crypto/sha256"
)

// ValidS256Challenge says whether challenge has the form of an S256 code challenge.
func ValidS256Challenge(challenge string) bool {
	if len(challenge) != (sha256.Size*8+5)/6 {
		return false
	}
	for _, r := range challenge {
		if r < 'a' || r > 'z' {
			if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
				continue
			}
			return false
		}
	}
	return true
}
