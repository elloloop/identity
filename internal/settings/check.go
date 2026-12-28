package settings

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// invalid is the refusal of a setting that is not what it may be. The sentence names it by its path, and never repeats
// its value.
func invalid(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.SettingInvalid, say)
}

// CheckWays refuses settings of the section ways that no project may have, whatever companies it has. It is asked
// before every write, and of the server's own settings when it starts.
func CheckWays(ways identity.ProjectWays) error {
	raw, err := json.Marshal(ways)
	if err != nil {
		return fmt.Errorf("encoding the section ways: %w", err)
	}
	if err := checkValues(sectionWays, raw); err != nil {
		return err
	}
	if err := checkAllowed(ways); err != nil {
		return err
	}
	if err := checkTogether(ways); err != nil {
		return err
	}
	if err := checkTimes(ways.Times); err != nil {
		return err
	}
	if err := checkMailDomains(ways.MailDomains); err != nil {
		return err
	}
	return checkDefaultRule(ways)
}

// checkValues holds each value of a section to its row: the words it may be, the least and the most, how long.
func checkValues(section string, raw json.RawMessage) error {
	rows, shape := lookRows(), reflect.TypeFor[identity.ProjectLook]()
	if section == sectionWays {
		rows, shape = slices.Concat(waysRows(), timesRows(), programsRows()), reflect.TypeFor[identity.ProjectWays]()
	}
	return checkRows(raw, section, shape, rows)
}

// checkRows holds what the object at a path says to the rows of its settings. A setting it leaves out is not looked at.
func checkRows(raw json.RawMessage, path string, shape reflect.Type, rows []Row) error {
	values, err := written(raw, shape)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	for _, row := range rows {
		value, there := valueAt(values, strings.TrimPrefix(row.Path, path+"."))
		if !there {
			continue
		}
		if err := checkValue(row, value); err != nil {
			return err
		}
	}
	return nil
}

// checkValue holds one value to its row. A switch is always what it may be.
func checkValue(row Row, value any) error {
	switch value := value.(type) {
	case json.Number:
		number, err := strconv.ParseInt(value.String(), 10, 64)
		if err != nil || number < row.Bounds.Least || number > row.Bounds.Most {
			return invalid(fmt.Sprintf("%s must be between %d and %d.", row.Path, row.Bounds.Least, row.Bounds.Most))
		}
	case string:
		start, err := Default(row.Path)
		if err != nil {
			return err
		}
		mayBeEmpty := string(start) == `""`
		if value == "" && !mayBeEmpty || value != "" && !fitsRow(row, value) {
			return invalid(row.Path + " must be " + mayBe(row) + ".")
		}
	case []any:
		return checkList(row, value)
	}
	return nil
}

// checkList holds each member of a list to its row. Every list of these settings is one of texts.
func checkList(row Row, members []any) error {
	if row.Most > 0 && len(members) > row.Most {
		return invalid(row.Path + " may have at most " + strconv.Itoa(row.Most) + " members.")
	}
	seen := map[string]bool{}
	for _, member := range members {
		text, _ := member.(string)
		switch {
		case text == "":
			return invalid(row.Path + " has an empty member.")
		case seen[text]:
			return invalid(row.Path + " has the same member twice.")
		case !fitsRow(row, text):
			return invalid("Each member of " + row.Path + " must be " + mayBe(row) + ".")
		}
		seen[text] = true
	}
	return nil
}

// fitsRow says whether a text that is not empty, or a member of a list, is what its row says. Of the forms it knows
// the one of a rule: those of a look are judged where the look is drawn.
func fitsRow(row Row, text string) bool {
	switch {
	case row.Words != nil:
		return slices.Contains(row.Words, text)
	case row.Format == FormatCallingCode:
		return door.IsCallingCode(text)
	default:
		return row.Longest == 0 || utf8.RuneCountInString(text) <= row.Longest
	}
}

// fewWords is how many words a refusal names one by one. The names of a rule's fields are more than anybody reads.
const fewWords = 12

// mayBe says what a text of a row may be.
func mayBe(row Row) string {
	switch {
	case len(row.Words) > fewWords:
		return "one of those DescribeProjectSettings lists for it"
	case row.Words != nil:
		return "one of " + strings.Join(row.Words, ", ")
	case row.Format == FormatCallingCode:
		return "a calling code of one to four digits, without a plus and without a zero before it"
	default:
		return "at most " + strconv.Itoa(row.Longest) + " characters long"
	}
}

// checkAllowed asks that somebody could sign in at all with the ways allowed.
func checkAllowed(ways identity.ProjectWays) error {
	allows := func(way string) bool { return slices.Contains(ways.Allowed, way) }
	alone := func(way string) bool { return way != identity.WayAuthenticator && way != identity.WayRecoveryCode }
	switch {
	case !slices.ContainsFunc(ways.Allowed, alone):
		return invalid("ways.allowed must have a way that opens an account by itself: a code, a password, a passkey, a provider or a company's own sign-in.")
	case allows(identity.WayCompany) != ways.CompanySignIn:
		return invalid("ways.allowed must have company when ways.company_sign_in is on, and only then.")
	case allows(identity.WayRecoveryCode) && !allows(identity.WayAuthenticator):
		return invalid("ways.allowed may have recovery_code only beside authenticator, which it stands in for.")
	case ways.TwoSteps && !allows(identity.WayPasskey) && !allows(identity.WayCompany) && !allows(identity.WayAuthenticator):
		return invalid("ways.two_steps needs passkey, company or authenticator in ways.allowed, as nobody could do the second step.")
	}
	return nil
}

// checkTogether asks that settings which hang on each other agree.
func checkTogether(ways identity.ProjectWays) error {
	allows := func(way string) bool { return slices.Contains(ways.Allowed, way) }
	digests := ways.AddressesKept == keptDigestOfWork
	switch {
	case ways.BasicAuth == basicAuthTenantPassword && !allows(identity.WayPassword):
		return invalid("ways.basic_auth may be tenant_password_too only with password in ways.allowed.")
	case digests && ways.OwnAddresses != ownPublicMail:
		return invalid("ways.addresses_kept may be digest_of_work only where ways.own_addresses is public_mail, which decides whose address is kept as a digest.")
	case digests && ways.AddressInTokens:
		return invalid("ways.address_in_tokens must be off where ways.addresses_kept is digest_of_work, as a token would show what is not kept.")
	case digests && ways.AddressesListed:
		return invalid("ways.addresses_listed must be off where ways.addresses_kept is digest_of_work, as a list would show what is not kept.")
	case ways.MaxPhones == 0 && allows(identity.WayPhoneCode):
		return invalid("ways.max_phones must be 1 at least with phone_code in ways.allowed, as nobody could add a number.")
	case ways.MaxProviders == 0 && allows(identity.WayProvider):
		return invalid("ways.max_providers must be 1 at least with provider in ways.allowed, as nobody could add one.")
	}
	return nil
}

// checkTimes asks that lifetimes which hang on each other agree.
func checkTimes(times identity.Times) error {
	switch {
	case times.TenantAccountTokenSeconds > times.TenantTokenSeconds:
		return invalid("ways.times.tenant_account_token_seconds must be at most ways.times.tenant_token_seconds.")
	case times.ProofKeptSeconds < times.ProofSeconds+times.OneCallSeconds:
		return invalid("ways.times.proof_kept_seconds must be at least ways.times.proof_seconds and ways.times.one_call_seconds together, as a proof that is still needed would be gone.")
	case times.ReplaySeconds >= times.ProofSeconds:
		return invalid("ways.times.replay_seconds must be less than ways.times.proof_seconds.")
	case times.NewAddressDays > times.AuditKeptDays:
		return invalid("ways.times.new_address_days must be at most ways.times.audit_kept_days, so that a company can see why an address went for as long as somebody may ask.")
	}
	return nil
}

// checkDefaultRule asks that the rule a company starts with is one a company may have: whoever changes one field of it
// later is not refused for another they never wrote. It may say nothing that only one company can.
func checkDefaultRule(ways identity.ProjectWays) error {
	shape, err := readShape(ways.DefaultRule)
	if err != nil {
		return err
	}
	if err := checkRows(ways.DefaultRule, rulePath, reflect.TypeFor[RuleShape](), ruleRows()); err != nil {
		return err
	}
	for _, part := range []struct {
		name string
		rule identity.DoorRule
	}{
		{"members", shape.Members}, {"guests", shape.Guests}, {"ours", shape.Ours}, {"children", shape.Children},
	} {
		if len(part.rule.TakesStepsOfTenantIDs) > 0 {
			return invalid(rulePath + "." + part.name + ".takes_steps_of_tenant_ids must be empty, as each company names its own.")
		}
	}
	if len(shape.Programs.GroupIDs) > 0 {
		return invalid(rulePath + ".programs.group_ids must be empty, as each company names its own.")
	}

	rule, err := door.Default(ways, "")
	var why string
	if err == nil {
		why, err = door.Unfit(rule, ways)
	}
	switch {
	case err != nil:
		return invalid(rulePath + " cannot be read as the rule of a company.")
	case why != "":
		return invalid(rulePath + "." + why + ".")
	case isEmptyRule(rule.Ours):
		return invalid(rulePath + ".ours must say something or be left out, as an empty rule lets a company's own people in past the one for members.")
	case isEmptyRule(rule.Children):
		return invalid(rulePath + ".children must say something or be left out, as an empty rule lets children in past the one for members.")
	}
	return nil
}

// isEmptyRule tells a rule that is there and says nothing. It stands in place of the one for members and asks for
// nothing, which nobody means who clears its fields one by one.
func isEmptyRule(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	return raw != nil && json.Unmarshal(raw, &fields) == nil && len(fields) == 0
}

// checkLook refuses a look that could not be drawn, or whose numbers no project may have.
func (s *Service) checkLook(look identity.ProjectLook) error {
	raw, err := json.Marshal(look)
	if err != nil {
		return fmt.Errorf("encoding the section look: %w", err)
	}
	// The part that draws a look says more about its texts than their length.
	drawn := func(row Row) bool { return row.Words == nil && row.Bounds == nil }
	rows := slices.DeleteFunc(lookRows(), drawn)
	if err := checkRows(raw, sectionLook, reflect.TypeFor[identity.ProjectLook](), rows); err != nil {
		return err
	}
	return s.lookFits(look)
}
