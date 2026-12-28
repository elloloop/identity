package grant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// The reasons of an end that this package gives itself, beside endedByHuman. identity.ProgramEndReasons and
// identity.EndReasons say what each means.
const (
	endedByCompany      = "ended_by_company"
	endedByProject      = "ended_by_project"
	endedByProgram      = "ended_by_program"
	endedProgramRefused = "program_refused"
	endedShutOut        = "shut_out"
	endedUnused         = "unused"
	endedExpired        = "expired"
	endedRenewalReused  = "renewal_reused"
	endedCodeReused     = "code_reused"
	endedServiceRemoved = "service_removed"
	endedAppRemoved     = "app_removed"
)

// The reasons of other areas that End reads for what they mean.
const (
	ruleChanged   = "rule_changed"
	accessChanged = "access_changed"
	visitsEnded   = "visits_ended"
)

// placeEnds are what the end or the pause of a place in a company is called for app sessions. Whoever calls End says one
// word to both, and for a grant each of these is that its person may not act there now.
var placeEnds = []string{"left", "paused", "suspended"}

var (
	errNothingNamed = errors.New("grant: nothing but a project was named to end grants of")
	errNotInside    = errors.New("grant: grants end in the transaction of whoever takes away what they stand on, and there is none")
)

// End ends the live grants that a change takes away, in the transaction of that change, and says how many. What was
// asked and answered but is not traded yet is made dead with them, so that no grant comes of it a second later.
//
// The end of one session ends no grant: people sign out of a browser and expect their agent to go on. Nor does the end
// of somebody's visits to a company, which asks them to come in again and takes nothing else, nor a whole company's
// changed rule: every use reads the rule of today, and the sweep ends what it shuts out.
func (s *Service) End(ctx context.Context, which identity.Which, why string) (int, error) {
	whole := which.UserID == ""
	if which.SID != "" || why == visitsEnded || whole && (why == ruleChanged || why == accessChanged) {
		return 0, nil
	}
	if whole && which.TenantID == "" {
		return 0, errNothingNamed
	}
	if slices.Contains(placeEnds, why) {
		why = accessChanged
	}
	if err := checkEnd(ctx, why); err != nil {
		return 0, err
	}
	ctx, err := s.in(ctx, which.ProjectID)
	if err != nil {
		return 0, err
	}
	of := store.ProgramGrantsOf{TenantID: which.TenantID, UserID: which.UserID}
	ended, err := s.endThese(ctx, of, identity.End{Why: why, By: byWhom(ctx)}, "")
	return len(ended), err
}

// EndApp ends every grant of the program that an app is, in the transaction that removes the app. What tells its people
// reads the app's name, so this comes before its rows go.
func (s *Service) EndApp(ctx context.Context, clientID string) (int, error) {
	if clientID == "" {
		return 0, errNothingNamed
	}
	if err := checkEnd(ctx, endedAppRemoved); err != nil {
		return 0, err
	}
	of, end := store.ProgramGrantsOf{ClientID: clientID}, identity.End{Why: endedAppRemoved, By: byWhom(ctx)}
	ended, err := s.endThese(ctx, of, end, "")
	return len(ended), err
}

// checkEnd refuses a reason that nobody could read later, and a call outside a transaction.
func checkEnd(ctx context.Context, why string) error {
	if !slices.Contains(identity.EndReasons, why) && !slices.Contains(identity.ProgramEndReasons, why) {
		return fmt.Errorf("grant: %q is no reason that a grant ends for", why)
	}
	if !store.Inside(ctx) {
		return errNotInside
	}
	return nil
}

// byWhom is who a grant is ended by: the account or the credential of the call, and empty in work that nobody asked for.
func byWhom(ctx context.Context) string {
	caller := identity.CallerOf(ctx)
	if caller.UserID == "" && caller.Credential == "" {
		return ""
	}
	return caller.By()
}

// Recheck asks again for every live grant of somebody, after a change to their place, their role or their groups, in the
// transaction of that change, and ends those that may not act any more. One that only lacks a proof goes on and answers
// nothing until it has it: the rule that asks for it may be another one tomorrow.
func (s *Service) Recheck(ctx context.Context, projectID, userID, why string) (int, error) {
	if err := checkEnd(ctx, why); err != nil {
		return 0, err
	}
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return 0, err
	}
	live, err := s.d.Grants.Lock(ctx, store.ProgramGrantsOf{UserID: userID})
	if err != nil {
		return 0, fmt.Errorf("holding what somebody's programs were given: %w", err)
	}
	ended := 0
	for _, g := range live {
		j, err := s.kept(ctx, g, anywhere)
		if err != nil {
			return 0, err
		}
		if !shutOut(j.verdict) {
			continue
		}
		if err := s.endJudged(ctx, j, g.ID, identity.End{Why: why, By: byWhom(ctx)}); err != nil {
			return 0, err
		}
		ended++
	}
	return ended, nil
}

// endJudged ends one grant that the caller holds and that was judged to be over. One whose time had run out before
// anybody changed anything ended for that.
func (s *Service) endJudged(ctx context.Context, j judged, grantID string, end identity.End) error {
	if j.Why == whyOverdue {
		end = identity.End{Why: endedExpired}
	}
	_, err := s.endThese(ctx, store.ProgramGrantsOf{ID: grantID}, end, "")
	return err
}

// Unproved takes the proofs made with ways that are gone out of the grants that keep them, in the transaction that takes
// the ways away, and ends those that no longer open their place. One that lacks a proof ends here too, as nobody can
// prove more to a yes that was said.
func (s *Service) Unproved(ctx context.Context, projectID string, ids []string, end identity.End) (int, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	if err := checkEnd(ctx, end.Why); err != nil {
		return 0, err
	}
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return 0, err
	}
	proved, err := s.d.Grants.ProvedWith(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("holding the grants that were proved with a way that is gone: %w", err)
	}
	ended := 0
	for _, g := range proved {
		if g.Proofs, err = proofsWithout(g.Proofs, ids); err != nil {
			return 0, err
		}
		if err := s.d.Grants.SetProofs(ctx, g.ID, g.Proofs); err != nil {
			return 0, fmt.Errorf("taking proofs out of a grant: %w", err)
		}
		j, err := s.kept(ctx, g, anywhere)
		if err != nil {
			return 0, err
		}
		if j.State == Open {
			continue
		}
		if err := s.endJudged(ctx, j, g.ID, end); err != nil {
			return 0, err
		}
		ended++
	}
	return ended, nil
}

// Joined has the proofs that grants keep of one identifier count as made with another of the same account, in the
// transaction that makes the two one name. No grant ends for it.
func (s *Service) Joined(ctx context.Context, projectID, goesID, staysID string) error {
	if !store.Inside(ctx) {
		return errNotInside
	}
	ctx, err := s.in(ctx, projectID)
	if err != nil {
		return err
	}
	proved, err := s.d.Grants.ProvedWith(ctx, []string{goesID})
	if err != nil {
		return fmt.Errorf("holding the grants that were proved with a name that joins another: %w", err)
	}
	for _, g := range proved {
		proofs, err := readProofs(g.Proofs)
		if err != nil {
			return err
		}
		for i := range proofs {
			if proofs[i].IdentifierID == goesID {
				proofs[i].IdentifierID = staysID
			}
		}
		raw, err := writeProofs(proofs)
		if err != nil {
			return err
		}
		if err := s.d.Grants.SetProofs(ctx, g.ID, raw); err != nil {
			return fmt.Errorf("moving the proofs of a grant to the name that stays: %w", err)
		}
	}
	return nil
}

// proofsWithout are the proofs of a grant without those that were made with one of these ways.
func proofsWithout(raw json.RawMessage, ids []string) (json.RawMessage, error) {
	proofs, err := readProofs(raw)
	if err != nil {
		return nil, err
	}
	left := slices.DeleteFunc(proofs, func(p identity.SessionProof) bool {
		return slices.Contains(ids, p.IdentifierID) || slices.Contains(ids, p.CredentialID)
	})
	if len(left) == 0 {
		return json.RawMessage("[]"), nil
	}
	return writeProofs(left)
}

// shutOut says whether a verdict ends a grant that is there, and does not only leave it without an answer for a while.
// A rule that cannot be read ends nothing: that is a fault of ours. Nor does the switch that turns all programs off, so
// that one who turned it by mistake finds everything as it was.
func shutOut(v verdict) bool {
	if v.Why == whyRuleBroken || v.Why == whyOff {
		return false
	}
	return v.State != MoreProof && v.State != Open
}

// endThese ends the live grants that these name, makes the requests dead that hang on the same, and writes down each
// end. Every end of a grant goes through here or through endEach. reason is what somebody wrote who ended it, and is empty otherwise.
func (s *Service) endThese(ctx context.Context, of store.ProgramGrantsOf, end identity.End, reason string) ([]identity.ProgramGrant, error) {
	var ended []identity.ProgramGrant
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		// A request that became a grant is traded, so nothing hangs on the grant alone. An id would be a request's here.
		if of.ID == "" {
			if _, err := s.d.Requests.End(ctx, of, s.now()); err != nil {
				return fmt.Errorf("ending what programs asked for: %w", err)
			}
		}
		var err error
		if ended, err = s.d.Grants.End(ctx, of, end.Why, end.By, s.now()); err != nil {
			return fmt.Errorf("ending what programs were given: %w", err)
		}
		return s.noteEnded(ctx, ended, end, reason)
	})
	if err != nil {
		return nil, err
	}
	return ended, nil
}

// endEach ends the live grants with these ids in one transaction and as one end, so that a person is told once of all
// that a program loses by it. It is for whoever has chosen them one by one, and holds them or takes them in the order of
// their ids.
func (s *Service) endEach(ctx context.Context, ids []string, end identity.End, reason string) ([]identity.ProgramGrant, error) {
	var ended []identity.ProgramGrant
	err := s.d.DB.InTx(ctx, func(ctx context.Context) error {
		ended = nil
		for _, id := range slices.Sorted(slices.Values(ids)) {
			one, err := s.d.Grants.End(ctx, store.ProgramGrantsOf{ID: id}, end.Why, end.By, s.now())
			if err != nil {
				return fmt.Errorf("ending what a program was given: %w", err)
			}
			ended = append(ended, one...)
		}
		return s.noteEnded(ctx, ended, end, reason)
	})
	if err != nil {
		return nil, err
	}
	return ended, nil
}

// Revoke ends the grant of a token that a program hands back (RFC 7009). It answers alike whether there was one: a
// caller learns nothing about a token that is not theirs. A token that a person made by hand is ended by whoever has
// it, as no program stands behind it that could show who it is.
func (s *Service) Revoke(ctx context.Context, c Credentials, token string) error {
	has, err := s.find(ctx, token)
	if err != nil {
		return err
	}
	if has == nil || has.Kind != identity.ProgramByHand {
		p, err := s.calling(ctx, c)
		if err != nil {
			return err
		}
		if has == nil || has.Grant.ClientID != p.ClientID {
			return nil
		}
	}
	if has.Grant.EndedAtMs != 0 {
		return nil
	}
	return s.d.DB.InTx(ctx, func(ctx context.Context) error {
		// Its answer is not asked for: a program may give back what it has for an account that is suspended, too.
		if _, err := s.d.Holds.HoldAccount(ctx, has.Grant.UserID); err != nil {
			return fmt.Errorf("holding the account whose program gives its token back: %w", err)
		}
		_, err := s.endThese(ctx, store.ProgramGrantsOf{ID: has.Grant.ID}, identity.End{Why: endedByProgram}, "")
		return err
	})
}
