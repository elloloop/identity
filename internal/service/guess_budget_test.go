package service

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/config"
)

// An operator's bound holds the budget like any policy value: a project that
// asks for more than the bound allows, and one that asks for nothing, get no
// more than it.
func TestCodeGuessBudget_IsHeldToTheOperatorsBounds(t *testing.T) {
	const bound = 8
	host := policyHost()
	host.CodeGuessBudget = bound
	cfg := withHostBounds(t, host, `{"`+config.PolicyCodeGuessBudget+`":{"max":8}}`)

	greedy := resolveAuthPolicy(cfg, &ProjectScope{ProjectID: "acme", Lifetimes: ProjectLifetimesConfig{CodeGuessBudget: 50}})
	assert.EqualValues(t, bound, greedy.CodeGuessBudget(), "a stored value above the bound is held to it")
	unset := resolveAuthPolicy(cfg, &ProjectScope{ProjectID: "acme"})
	assert.EqualValues(t, bound, unset.CodeGuessBudget(), "so is the compiled default of a project that sets none")

	_, err := ParseProjectConfig(`{"lifetimes":{"code_guess_budget":50}}`)
	require.NoError(t, err, "the compiled range alone allows it")
	require.ErrorContains(t, validateProjectConfigJSON(cfg, `{"lifetimes":{"code_guess_budget":50}}`), config.PolicyCodeGuessBudget,
		"a write above the operator's bound is refused")
	require.ErrorContains(t, validateProjectConfigJSON(nil, `{"lifetimes":{"code_guess_budget":1}}`), config.PolicyCodeGuessBudget,
		"and one below what no project may hold")
}
