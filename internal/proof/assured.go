package proof

import (
	"context"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// SayNotAssured refuses a call from an app that did not show it is a genuine one. The console page looks for it.
const SayNotAssured = "assurance token required"

// Assured refuses to begin a proof of a name somebody typed without the app's word that a person is there, where the
// project or the host asks for that word. The layer that reads the header asks this before anything else, so the
// refusal is the same whether or not anybody holds the name.
//
// The calls that begin a proof do not ask it themselves: the older calls and the hosted pages use them too, and have
// asked by their own names for it already.
func (s *Service) Assured(ctx context.Context, st identity.Start, token string) error {
	if strings.TrimSpace(st.Address) == "" || st.IdentifierID != "" {
		// Without a typed name it is the caller's own account, or that of the step before, and nobody is guessed at.
		return nil
	}
	for _, endpoint := range assuredBy(st) {
		if err := s.People.Assured(ctx, endpoint, token); err != nil {
			return err
		}
	}
	return nil
}

// assuredBy lists the names by which a project asks for that word where a proof begins like this. A provider's and a
// company's own page look after it themselves, and a passkey is not guessed.
func assuredBy(st identity.Start) []string {
	switch st.Way {
	case identity.WayPassword:
		return []string{"password_login"}
	case identity.WayEmailCode, identity.WayPhoneCode:
		if st.RedirectURI != "" {
			return []string{"email_login_code", "magic_link"}
		}
		return []string{"email_login_code"}
	default:
		return nil
	}
}
