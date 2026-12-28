package door

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

func TestPrograms(t *testing.T) {
	t.Parallel()

	start := identity.ProgramRule{Allowed: identity.ProgramsAny, ChangesAllowed: true, TokensByHandAllowed: true, NonHumanAllowed: true}
	with := func(change func(*identity.ProgramRule)) identity.ProgramRule {
		rule := start
		change(&rule)
		return rule
	}
	for says, c := range map[string]struct {
		project, company string
		want             identity.ProgramRule
	}{
		"nobody said anything":              {``, ``, start},
		"a rule from before there were any": {`{"guests_allowed":true}`, `{}`, start},
		"the project's, where the company said nothing": {
			`{"programs":{"allowed":"known","changes_allowed":false,"group_ids":["a"]}}`, `{}`,
			with(func(r *identity.ProgramRule) {
				r.Allowed, r.ChangesAllowed, r.GroupIDs = identity.ProgramsKnown, false, []string{"a"}
			}),
		},
		"the company's own beats the project's": {
			`{"programs":{"allowed":"known","changes_allowed":false,"longest_seconds":60,"group_ids":["a"]}}`,
			`{"allowed":"listed","changes_allowed":true,"longest_seconds":0,"tokens_by_hand_allowed":false,"codes_allowed":true,` +
				`"any_network":true,"non_human_allowed":false,"guests_allowed":true,"group_ids":[]}`,
			identity.ProgramRule{
				Allowed: identity.ProgramsListed, ChangesAllowed: true, CodesAllowed: true, AnyNetwork: true, GuestsAllowed: true,
				GroupIDs: []string{},
			},
		},
		"what one never said is the other's": {
			`{"programs":{"longest_seconds":60}}`, `{"allowed":"nobody"}`,
			with(func(r *identity.ProgramRule) { r.Allowed, r.LongestSeconds = identity.ProgramsNobody, 60 }),
		},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			got, err := Programs(
				identity.TenantRule{TenantID: "acme", Programs: json.RawMessage(c.company)},
				identity.ProjectWays{DefaultRule: json.RawMessage(c.project)})
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestPrograms_WhatCannotBeReadLetsNoneIn(t *testing.T) {
	t.Parallel()

	for says, c := range map[string]struct{ project, company, why string }{
		"a word it does not know":           {``, `{"allowed":"most"}`, "none of its words"},
		"an empty word":                     {``, `{"allowed":""}`, "none of its words"},
		"a field it does not know":          {``, `{"allow":"any"}`, "rule of company acme says of programs"},
		"something behind the object":       {``, `{} {}`, "something follows"},
		"a time below zero":                 {``, `{"longest_seconds":-1}`, "below zero"},
		"the project's, with such a word":   {`{"programs":{"allowed":"most"}}`, `{}`, "none of its words"},
		"the project's, with such a field":  {`{"programs":{"allow":"any"}}`, `{}`, "ways.default_rule.programs"},
		"the project's rule, not an object": {`[]`, `{}`, "reading ways.default_rule"},
	} {
		t.Run(says, func(t *testing.T) {
			t.Parallel()
			got, err := Programs(
				identity.TenantRule{TenantID: "acme", Programs: json.RawMessage(c.company)},
				identity.ProjectWays{DefaultRule: json.RawMessage(c.project)})
			require.ErrorContains(t, err, c.why)
			assert.Zero(t, got)
		})
	}
}

func TestDefault_SaysWhatTheProjectSaysOfPrograms(t *testing.T) {
	t.Parallel()

	said, err := Default(identity.ProjectWays{DefaultRule: json.RawMessage(`{"programs":{"allowed":"listed"}}`)}, "acme")
	require.NoError(t, err)
	assert.JSONEq(t, `{"allowed":"listed"}`, string(said.Programs))

	silent, err := Default(identity.ProjectWays{}, "acme")
	require.NoError(t, err)
	assert.JSONEq(t, `{}`, string(silent.Programs))
}
