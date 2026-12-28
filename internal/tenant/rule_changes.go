package tenant

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/identity"
)

// settingsOf is every setting of a rule with its value, by the names of the contract. A part the company is without has
// none. The rule for a group has the id of the group in its name and not its place, as that is another once the order
// changes: groups itself is that order.
func settingsOf(rule identity.TenantRule, d Doors) map[string]any {
	settings := fieldValues(rule, d)
	settings["break_glass_user_ids"], settings["admins_may_change"] = rule.BreakGlassUserIDs, rule.AdminsMayChange
	settings[partGroups] = ruledGroups(d.Groups)
	for _, group := range d.Groups {
		for name, value := range doorValues(group.Rule) {
			settings[partGroups+"["+group.GroupID+"].rule."+name] = value
		}
	}
	for part, without := range map[string]bool{
		partOurs: d.Ours == nil, partChildren: d.Children == nil, partPrograms: d.Programs == nil,
	} {
		if without {
			maps.DeleteFunc(settings, func(name string, _ any) bool { return strings.HasPrefix(name, part+".") })
		}
	}
	return settings
}

// changesOf says what each setting was and is that a change of a rule changes. Where a part begins or ends it is every
// setting of it, also those that ask nothing: they hold in place of another's then.
func changesOf(c change) ([]identity.AuditChange, error) {
	return identity.ChangesBetween(settingsOf(tidied(c.was, c.wasDoors)), settingsOf(tidied(c.next, c.doors)))
}

var errNoChanges = errors.New("the changes in it are no list of settings")

// changesIn reads what an audit line says was changed, and nothing where it says none. The database keeps JSON with
// blanks that nobody wrote, so the values are written without any.
func changesIn(details map[string]json.RawMessage) ([]identity.AuditChange, error) {
	raw, there := details["changes"]
	if !there {
		return nil, nil
	}
	var tidy bytes.Buffer
	if err := json.Compact(&tidy, raw); err != nil {
		return nil, errNoChanges
	}
	var changes []identity.AuditChange
	if err := json.Unmarshal(tidy.Bytes(), &changes); err != nil || changes == nil {
		return nil, errNoChanges
	}
	if slices.ContainsFunc(changes, func(changed identity.AuditChange) bool { return changed.Field == "" }) {
		return nil, errNoChanges
	}
	return changes, nil
}
