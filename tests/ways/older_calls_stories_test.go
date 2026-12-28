//go:build e2e

package ways

import (
	"cmp"
	"context"
	"slices"

	"connectrpc.com/connect"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
)

// olderCallsCase is one story about a call. It is told twice, with an app from before and with a newer one, and what
// comes out of it is compared.
type olderCallsCase struct {
	story string
	does  func(s *olderCallsSide) *Refusal
	// said is what the app from before is told.
	said olderCallsSaid
	// unlike is set where one of the two apps is refused and the other is not, though the same comes out of it.
	unlike bool
}

// olderCallsEither is a story in which each app does something of its own.
func olderCallsEither(older, newer func(s *olderCallsSide) *Refusal) func(*olderCallsSide) *Refusal {
	return func(s *olderCallsSide) *Refusal {
		if s.older {
			return older(s)
		}
		return newer(s)
	}
}

// olderCallsAlone is a story about a request that only an app from before can make.
func olderCallsAlone(older func(s *olderCallsSide) *Refusal) func(*olderCallsSide) *Refusal {
	return olderCallsEither(older, func(*olderCallsSide) *Refusal { return olderCallsNothing() })
}

// olderCallsBlank is a request without something that the call needs.
func olderCallsBlank[Req, Res any](
	what string, call func(Client, context.Context, *connect.Request[Req]) (*connect.Response[Res], error), req *Req, said olderCallsSaid,
) olderCallsCase {
	return olderCallsCase{story: "without " + what, said: said, does: olderCallsAlone(func(s *olderCallsSide) *Refusal {
		_, refused := Try(s.w, func(ctx context.Context, r *connect.Request[Req]) (*connect.Response[Res], error) {
			return call(s.app.Client, ctx, r)
		}, req)
		return refused
	})}
}

// olderCallsUnfit is what a request is told that no answer could serve.
func olderCallsUnfit(says string) olderCallsSaid {
	return olderCallsSaid{Code: connect.CodeInvalidArgument, Says: says}
}

// olderCallsGoes begins and answers rightly.
func olderCallsGoes(s *olderCallsSide) *Refusal {
	s.w.T.Helper()
	s.begun()
	return s.sends(s.answer())
}

// olderCallsRight is the right answer in time.
func olderCallsRight() olderCallsCase {
	return olderCallsCase{story: "the right answer", does: olderCallsGoes}
}

// olderCallsWrong is an answer with one thing wrong in it.
func olderCallsWrong(f olderCallsFlow) olderCallsCase {
	return olderCallsCase{story: "a wrong answer", said: f.wrong, does: func(s *olderCallsSide) *Refusal {
		s.begun()
		return s.sends(olderCallsSpoiled(s.w, s.answer()))
	}}
}

// olderCallsOver is the right answer long after it was asked for. The code of an authenticator is the one of that later
// time, so nothing but the time is wrong with it.
func olderCallsOver(f olderCallsFlow) olderCallsCase {
	return olderCallsCase{story: "the right answer when it is over", said: f.wrong, does: func(s *olderCallsSide) *Refusal {
		s.begun()
		if s.totp != nil {
			s.passes(olderCallsLate)
			return s.sends(s.answer())
		}
		answer := s.answer()
		s.passes(olderCallsLate)
		return s.sends(answer)
	}}
}

// olderCallsUsed is an answer that worked, sent once more a while later. For a sign-in it comes from another device.
func olderCallsUsed(f olderCallsFlow) olderCallsCase {
	return olderCallsCase{story: "an answer that was used", said: f.wrong, does: func(s *olderCallsSide) *Refusal {
		s.begun()
		answer := s.answer()
		if refused := s.sends(answer); refused != nil {
			s.w.T.Fatalf("the right answer was refused: %v, %s (%s)", refused.Code, refused.Says, refused.Reason)
		}
		s.passes(2 * codeEvery)
		if s.flow.use == pb.ProofUse_PROOF_USE_SIGN_IN {
			s.app = s.alice.Device("Tablet")
		}
		return s.sends(answer)
	}}
}

// olderCallsTwice is the right answer from two apps at once. One of them gets what it asked for at least, and the other
// is told what a used answer is.
func olderCallsTwice() olderCallsCase {
	type came struct {
		led     olderCallsLed
		refused *Refusal
	}
	return olderCallsCase{story: "the right answer twice at once", does: func(s *olderCallsSide) *Refusal {
		s.begun()
		answer := s.answer()
		both := AtOnce(s.w, 2, func(int) came {
			led, refused := s.sent(answer)
			return came{led, refused}
		})
		worked := slices.IndexFunc(both, func(one came) bool { return one.refused == nil })
		if worked < 0 {
			return both[0].refused
		}
		for _, one := range both {
			if s.older && one.refused != nil {
				Equal(s.w.T, "what the later of two apps is told", olderCallsTold(one.refused), s.flow.wrong)
			}
		}
		s.keeps(both[worked].led)
		return nil
	}}
}

// olderCallsTooMany is the right answer after as many wrong ones as there may be.
func olderCallsTooMany(f olderCallsFlow) olderCallsCase {
	return olderCallsCase{story: "the right answer after too many wrong ones", said: f.wrong, does: func(s *olderCallsSide) *Refusal {
		s.begun()
		right := s.answer()
		wrong := olderCallsSpoiled(s.w, right)
		for range signInTries {
			if s.sends(wrong) == nil {
				s.w.T.Fatal("a wrong answer worked")
			}
		}
		s.passes(codeEvery) // What one network may ask for in a minute is another limit.
		return s.sends(right)
	}}
}

// olderCallsUnasked is a good answer to something else than what the app names.
func olderCallsUnasked(f olderCallsFlow) olderCallsCase {
	return olderCallsCase{story: "an answer that nobody asked for", said: f.wrong, does: func(s *olderCallsSide) *Refusal {
		s.begun()
		answer := s.answer()
		answer.ProofId = identity.NewID()
		return s.sends(answer)
	}}
}

// olderCallsElsewhere is the right answer at another product of the same host.
func olderCallsElsewhere(said olderCallsSaid) olderCallsCase {
	return olderCallsCase{story: "the right answer at another product", said: said, does: func(s *olderCallsSide) *Refusal {
		there := s.beta().Person(s.alice.Names...).Device("Phone")
		if s.flow.alone {
			s.app = there
			return s.sends(s.answer())
		}
		s.begun()
		answer := s.answer()
		s.app = there
		return s.sends(answer)
	}}
}

// olderCallsMixed is an answer to what the other kind of app asked for. An app from before says nothing of what it
// asked, so a newer one has nothing to name.
func olderCallsMixed(f olderCallsFlow) olderCallsCase {
	return olderCallsCase{story: "an answer to what the other kind of app asked", said: f.wrong, does: func(s *olderCallsSide) *Refusal {
		s.older = !s.older
		s.begun()
		s.older = !s.older
		answer := s.answer()
		answer.ProofId = cmp.Or(answer.GetProofId(), identity.NewID())
		return s.sends(answer)
	}}
}

// olderCallsNobodyAt is the first sign-in with an account at a provider.
func olderCallsNobodyAt(at olderCallsKeyAt) olderCallsCase {
	return olderCallsCase{story: "an account elsewhere that nobody here has", does: func(s *olderCallsSide) *Refusal {
		s.name = s.address("new")
		s.alice = s.w.Person(s.name)
		s.app = s.alice.Device("Phone")
		s.key = at(s, s.at.Account(s.name))
		return olderCallsGoes(s)
	}}
}

// olderCallsByOther is the right answer in the account of somebody else, who is there because of other.
func olderCallsByOther(f olderCallsFlow, other func(s *olderCallsSide) *Device) olderCallsCase {
	return olderCallsCase{story: "the right answer in another account", said: f.wrong, does: func(s *olderCallsSide) *Refusal {
		carol := other(s)
		s.begun()
		answer := s.answer()
		s.app = carol
		return s.sends(answer)
	}}
}

// olderCallsCarol is somebody else with an account.
func olderCallsCarol(s *olderCallsSide) *Device { return s.joins(s.address("other")) }

// olderCallsTaken is the right answer after somebody else got what it is for. Whoever proved it is told so.
func olderCallsTaken(says string, by func(s *olderCallsSide)) olderCallsCase {
	return olderCallsCase{
		story: "the right answer after somebody else got it", said: olderCallsSaid{Code: connect.CodeAlreadyExists, Says: says},
		does: func(s *olderCallsSide) *Refusal {
			s.begun()
			answer := s.answer()
			s.passes(codeEvery)
			by(s)
			return s.sends(answer)
		},
	}
}

// olderCallsJoins has somebody else sign up by the name that alice proves.
func olderCallsJoins(s *olderCallsSide) { s.joins(s.name) }

// olderCallsAsksForTaken is a request for a name somebody else has. Nothing says so: who proves it is told.
func olderCallsAsksForTaken() olderCallsCase {
	return olderCallsCase{story: "a name somebody else has", does: func(s *olderCallsSide) *Refusal {
		s.joins(s.name)
		return s.begins()
	}}
}

// olderCallsAgain is a request a moment after the first. An app from before is not told that nothing was sent.
func olderCallsAgain() olderCallsCase {
	return olderCallsCase{story: "asked again at once", unlike: true, does: func(s *olderCallsSide) *Refusal {
		s.begun()
		return s.begins()
	}}
}

// olderCallsTooManyNames is the right answer for an account that has as many as it may.
func olderCallsTooManyNames(says string, fills func(s *olderCallsSide)) olderCallsCase {
	return olderCallsCase{
		story: "the right answer above the limit", said: olderCallsSaid{Code: connect.CodeResourceExhausted, Says: says},
		does: func(s *olderCallsSide) *Refusal {
			fills(s)
			return olderCallsGoes(s)
		},
	}
}

// olderCallsStandard is what every call is told that ends a proof.
func olderCallsStandard(f olderCallsFlow, more ...olderCallsCase) []olderCallsCase {
	return append([]olderCallsCase{
		olderCallsRight(), olderCallsWrong(f), olderCallsOver(f), olderCallsUsed(f), olderCallsTwice(),
	}, more...)
}
