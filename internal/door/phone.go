package door

import (
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// phoneStep asks for a proved phone of the calling codes the rule names. It asks that the account has one, not that
// this session proved it. A phone attached at this company is one too, which is how an account a company made has any.
//
// Where the account has as many phones as it may have, the step is the same: the call that adds a phone says what is in
// the way. Where the project has no phone codes nobody can prove one, so no way meets the step.
func phoneStep(v identity.Visitor, rule identity.DoorRule) []identity.Need {
	if !rule.VerifiedPhone || hasPhone(v, rule) {
		return nil
	}
	if !projectHas(v.Project, identity.WayPhoneCode) {
		return []identity.Need{}
	}
	return []identity.Need{{Way: identity.WayPhoneCode, CallingCodes: rule.PhoneCallingCodes, Add: true}}
}

// hasPhone says whether the account has a proved phone the rule takes.
func hasPhone(v identity.Visitor, rule identity.DoorRule) bool {
	for _, i := range v.Identifiers {
		if i.Kind == identity.KindPhone && i.State == identity.IdentifierActive && signsIn(i) &&
			CallingCodeTaken(rule.PhoneCallingCodes, i.Value) {
			return true
		}
	}
	return slices.ContainsFunc(v.Attached, func(login identity.AttachedLogin) bool {
		return login.Kind == identity.KindPhone && CallingCodeTaken(rule.PhoneCallingCodes, login.Value) &&
			attachedStands(v, rule, login.ID)
	})
}

// CallingCodeTaken says whether a number begins with one of the calling codes. None named takes every number. A number
// is as the store keeps it, a "+" and digits; anything else is no number. A code may be written with its "+" or without.
//
// 1 takes every number that begins with it, as several countries share it. A rule that means one of them names its
// longer codes.
func CallingCodeTaken(codes []string, number string) bool {
	digits, plus := strings.CutPrefix(number, "+")
	if !plus || digits == "" || strings.Trim(digits, "0123456789") != "" {
		return false
	}
	if len(codes) == 0 {
		return true
	}
	return slices.ContainsFunc(codes, func(code string) bool {
		code = strings.TrimPrefix(code, "+")
		return code != "" && strings.HasPrefix(digits, code)
	})
}
