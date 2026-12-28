package door

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/elloloop/identity/internal/identity"
)

// defaultRule is what a project's setting may say of the rule its companies start with. It has no field for what only
// one company can say: which other companies it names, which owners may come in past its rule, and that its people may
// attach a phone or an address of their own.
type defaultRule struct {
	Members             json.RawMessage `json:"members"`
	Guests              json.RawMessage `json:"guests"`
	Ours                json.RawMessage `json:"ours"`
	Children            json.RawMessage `json:"children"`
	GuestsAllowed       bool            `json:"guests_allowed"`
	GuestsElsewhere     string          `json:"guests_elsewhere"`
	GuestsEndAfterDays  int32           `json:"guests_end_after_days"`
	AppPasswordsAllowed bool            `json:"app_passwords_allowed"`
	PasswordMinLength   int32           `json:"password_min_length"`
	AddressWays         []string        `json:"address_ways"`
	AddressProviders    []string        `json:"address_providers"`
	NonHuman            json.RawMessage `json:"non_human"`
	Programs            json.RawMessage `json:"programs"`
}

// Default is the rule a company starts with: the project's own (ProjectWays.DefaultRule), at version 0, with its
// admins free to change the fields the project says. What the setting leaves out is as the table has it for a new
// company. It fails where the project's setting cannot be read.
//
// It names nobody who may come in past the rule, as a project does not know a company's owners. Whoever asks for the
// rule of a company sets them. Nor may anybody attach a phone or an address under it: a company turns that on itself.
func Default(ways identity.ProjectWays, tenantID string) (identity.TenantRule, error) {
	setting := defaultRule{GuestsAllowed: true}
	if err := decode(ways.DefaultRule, &setting); err != nil {
		return identity.TenantRule{}, fmt.Errorf("reading ways.default_rule: %w", err)
	}
	return identity.TenantRule{
		TenantID:                 tenantID,
		Members:                  orEmptyRule(setting.Members),
		Guests:                   orEmptyRule(setting.Guests),
		GuestsAllowed:            setting.GuestsAllowed,
		GuestsElsewhere:          cmp.Or(setting.GuestsElsewhere, identity.GuestsElsewhereAnywhere),
		GuestsElsewhereTenantIDs: []string{},
		GuestsEndAfterDays:       setting.GuestsEndAfterDays,
		Children:                 orNoRule(setting.Children),
		BreakGlassUserIDs:        []string{},
		AppPasswordsAllowed:      setting.AppPasswordsAllowed,
		PasswordMinLength:        setting.PasswordMinLength,
		Ours:                     orNoRule(setting.Ours),
		AddressWays:              ownList(setting.AddressWays),
		AddressProviders:         ownList(setting.AddressProviders),
		NonHuman:                 orEmptyRule(setting.NonHuman),
		Programs:                 orEmptyRule(setting.Programs),
		AdminsMayChange:          ownList(ways.AdminsMayChange),
	}, nil
}

// Read reads one door rule as the table keeps it. No rule, and an empty one, take whatever the project allows.
func Read(raw json.RawMessage) (identity.DoorRule, error) {
	var rule identity.DoorRule
	if err := decode(raw, &rule); err != nil {
		return identity.DoorRule{}, err
	}
	switch rule.Address {
	case "":
		rule.Address = identity.AddressAny
	case identity.AddressAny, identity.AddressTheOneTheyBelong, identity.AddressOnOurDomains:
	default:
		return identity.DoorRule{}, errors.New("address is none of its words")
	}
	if rule.AgainAfterSeconds < 0 {
		return identity.DoorRule{}, errors.New("again_after_seconds is below zero")
	}
	if rule.IdleSeconds < 0 {
		return identity.DoorRule{}, errors.New("idle_seconds is below zero")
	}
	return rule, nil
}

// Check says whether every rule a decision for this visitor hangs on can be read. Whoever reads a visitor calls it
// once, so a rule that is broken is a fault of ours in the log, and never looks like a refusal.
func Check(v identity.Visitor) error {
	if v.Membership.ID == "" {
		return nil
	}
	if _, err := asked(v); err != nil {
		return fmt.Errorf("reading the rule of company %s: %w", v.Rule.TenantID, err)
	}
	return nil
}

// RuleFor is the rule that holds for this visitor, with its ways narrowed to what the project allows. A rule none of
// whose ways is left has an empty list of ways and not none: it takes nothing.
func RuleFor(v identity.Visitor) (identity.DoorRule, error) {
	rule, err := asked(v)
	if err != nil {
		return identity.DoorRule{}, err
	}
	rule.Ways = narrow(rule.Ways, v.Project.Allowed)
	return rule, nil
}

// asked is the rule that holds for this visitor, as the company wrote it.
func asked(v identity.Visitor) (identity.DoorRule, error) {
	raw, err := whichRule(v)
	if err != nil {
		return identity.DoorRule{}, err
	}
	return Read(raw)
}

// whichRule picks the company's rule for whoever is at its door: a child one of its members manages, somebody in one of
// its groups, somebody who belongs by an address on its own domains, a guest, or a member. The first three only where
// the company has a rule of its own for them, and of the groups the first in its order that has one. A guest in such a
// group gets the group's rule, and one who belongs by the company's address the rule for its addresses.
func whichRule(v identity.Visitor) (json.RawMessage, error) {
	if v.ManagedChild && isSet(v.Rule.Children) {
		return v.Rule.Children, nil
	}
	if group, err := ruleOfGroup(v); group != nil || err != nil {
		return group, err
	}
	belongs := identifierAmong(v.Identifiers, v.Membership.IdentifierID)
	onOurs := belongs != nil && v.Membership.TenantID != "" && v.ControlledBy[belongs.ID] == v.Membership.TenantID
	switch {
	case onOurs && isSet(v.Rule.Ours):
		return v.Rule.Ours, nil
	case v.Membership.Role == identity.RoleGuest:
		return v.Rule.Guests, nil
	default:
		return v.Rule.Members, nil
	}
}

// narrow keeps of the ways a rule names those the project allows, in the project's order. A rule that names none takes
// all the project's. A recovery code is taken wherever an authenticator is, as it stands in for one.
func narrow(rule, allowed []string) []string {
	kept := []string{}
	for _, way := range allowed {
		if len(rule) == 0 || slices.Contains(rule, way) {
			kept = append(kept, way)
		}
	}
	if slices.Contains(kept, identity.WayAuthenticator) && !slices.Contains(kept, identity.WayRecoveryCode) {
		kept = append(kept, identity.WayRecoveryCode)
	}
	return kept
}

// projectHas says whether a project has a way at all. It has recovery codes where it has authenticators.
func projectHas(project identity.ProjectWays, way string) bool {
	return slices.Contains(narrow(nil, project.Allowed), way)
}

// CanBeMet says whether anybody at all could meet a rule in this project, whatever they have. A rule nobody meets
// is refused when it is saved, and counted when a project takes a way away.
//
// The way of one's own that a rule may ask for need not be one the rule takes, so nothing is asked of it here.
func CanBeMet(rule identity.DoorRule, project identity.ProjectWays) bool {
	ways := narrow(rule.Ways, project.Allowed)
	if !slices.ContainsFunc(ways, func(way string) bool { return opensFirst(rule, way) }) {
		return false
	}
	if rule.TwoSteps && !slices.ContainsFunc(ways, bringsSecond) {
		return false
	}
	return !rule.VerifiedPhone || projectHas(project, identity.WayPhoneCode)
}

// opensFirst says whether a way is a first step under a rule. A provider is where the rule takes any or names one.
func opensFirst(rule identity.DoorRule, way string) bool {
	if way == identity.WayProvider && len(rule.Providers) > 0 {
		return slices.ContainsFunc(rule.Providers, func(name string) bool { return name != "" })
	}
	return isFirst(way)
}

// bringsSecond says whether a way can make two steps of a sign-in. A recovery code only stands in for an authenticator,
// so it does not without one.
func bringsSecond(way string) bool {
	return way != identity.WayRecoveryCode && slices.Contains(secondWays, way)
}

// decode reads one JSON object into out. Nothing, and null, leave out as it is. A field that out does not have and
// anything after the object are refused, so a rule is never half understood.
func decode(raw json.RawMessage, out any) error {
	if !isSet(raw) {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("something follows the object")
	}
	return nil
}

// isSet says whether a column has a value: one that was never written is empty, and a jsonb null is none either.
func isSet(raw json.RawMessage) bool {
	value := bytes.TrimSpace(raw)
	return len(value) > 0 && !bytes.Equal(value, []byte("null"))
}

// orEmptyRule is a rule for a column that always has one.
func orEmptyRule(raw json.RawMessage) json.RawMessage {
	if !isSet(raw) {
		return json.RawMessage("{}")
	}
	return raw
}

// orNoRule is a rule for a column that is NULL where a company has none.
func orNoRule(raw json.RawMessage) json.RawMessage {
	if !isSet(raw) {
		return nil
	}
	return raw
}

// ownList is a copy of a list, so that no two companies share one. It is never nil, as the column takes no NULL.
func ownList(list []string) []string {
	return append([]string{}, list...)
}
