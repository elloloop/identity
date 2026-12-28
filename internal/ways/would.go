package ways

import (
	"context"

	"github.com/elloloop/identity/internal/identity"
)

// Would says what the answer to a code would be, and sends none. It is for a name that may not be told that nothing was
// sent, so it runs the same checks as the real one and refuses for the same reasons, none of which is about an account.
// The two functions are the ones Ask begins with, so the two answers cannot come apart: a new check goes in there. A way
// that sends no code gives the zero CodeSent.
func (s *Service) Would(ctx context.Context, st identity.Start, n identity.Name) (identity.CodeSent, error) {
	switch st.Way {
	case identity.WayEmailCode:
		return s.mailed(ctx, st, n)
	case identity.WayPhoneCode:
		return s.texted(ctx, st, n)
	default:
		return identity.CodeSent{}, nil
	}
}
