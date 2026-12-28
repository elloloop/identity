package service

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/settings"
)

func TestParseProjectConfigWaysAndLook(t *testing.T) {
	t.Parallel()

	t.Run("nothing stored gives every default", func(t *testing.T) {
		t.Parallel()
		for _, stored := range []string{"", "{}", "null", `{"access":{"mode":"open"}}`, `{"ways":null,"look":{}}`} {
			cfg, err := ParseProjectConfig(stored)
			require.NoError(t, err, stored)
			assert.Equal(t, settings.DefaultWays(), cfg.Ways, stored)
			assert.Equal(t, settings.DefaultLook(), cfg.Look, stored)
			assert.Zero(t, cfg.AddressKeys, stored)
		}
	})

	t.Run("a false and a 0 stay", func(t *testing.T) {
		t.Parallel()
		cfg, err := ParseProjectConfig(`{"ways":{"address_in_tokens":false,"max_phones":0,"times":{"replay_seconds":0}},"look":{"code_in_subject":false}}`)
		require.NoError(t, err)
		want := settings.Defaults()
		want.Ways.AddressInTokens, want.Ways.MaxPhones, want.Ways.Times.ReplaySeconds = false, 0, 0
		want.Look.CodeInSubject = false
		assert.Equal(t, want.Ways, cfg.Ways)
		assert.Equal(t, want.Look, cfg.Look)
	})

	t.Run("the keys of the addresses", func(t *testing.T) {
		t.Parallel()
		cfg, err := ParseProjectConfig(`{"address_keys":{"version":2,"key_enc":"now","made_at_ms":1700000000000,"before_key_enc":"before"}}`)
		require.NoError(t, err)
		assert.Equal(t, settings.AddressKeys{Version: 2, KeyEnc: "now", MadeAtMs: 1_700_000_000_000, BeforeKeyEnc: "before"}, cfg.AddressKeys)
	})

	t.Run("a key nobody reads is passed over", func(t *testing.T) {
		t.Parallel()
		cfg, err := ParseProjectConfig(`{"a_section_that_went":{"enabled":true},"ways":{"a_setting_that_went":7}}`)
		require.NoError(t, err)
		assert.Equal(t, settings.DefaultWays(), cfg.Ways)
	})

	t.Run("a bad section says which", func(t *testing.T) {
		t.Parallel()
		for stored, place := range map[string]string{
			`{"ways":{"max_phones":"two"}}`:                   "ways.max_phones",
			`{"look":{"name":7}}`:                             "look.name",
			`{"ways":{"times":{"recent_seconds":"a while"}}}`: "ways.times.recent_seconds",
		} {
			_, err := ParseProjectConfig(stored)
			require.ErrorContains(t, err, place, stored)
		}
	})
}

func TestCanonicalSectionWays(t *testing.T) {
	t.Parallel()
	ways := func(t *testing.T, value string) identity.ProjectWays {
		t.Helper()
		section, err := canonicalSection("ways", json.RawMessage(value))
		require.NoError(t, err)
		var got identity.ProjectWays
		require.NoError(t, json.Unmarshal(section, &got))
		return got
	}

	t.Run("a part leaves the rest at its default", func(t *testing.T) {
		t.Parallel()
		want := settings.DefaultWays()
		want.MaxEmails = 3
		assert.Equal(t, want, ways(t, `{"max_emails":3}`))
	})

	t.Run("a false and no phones stay", func(t *testing.T) {
		t.Parallel()
		got := ways(t, `{"addresses_listed":false,"max_phones":0}`)
		assert.False(t, got.AddressesListed)
		assert.Zero(t, got.MaxPhones)
		section, err := canonicalSection("ways", json.RawMessage(`{"addresses_listed":false,"max_phones":0}`))
		require.NoError(t, err)
		assert.Contains(t, string(section), `"max_phones":0`, "it is written out, so a new default never changes it")
	})

	t.Run("a look is written out too", func(t *testing.T) {
		t.Parallel()
		section, err := canonicalSection("look", json.RawMessage(`{"name":"Acme"}`))
		require.NoError(t, err)
		var got identity.ProjectLook
		require.NoError(t, json.Unmarshal(section, &got))
		want := settings.DefaultLook()
		want.Name = "Acme"
		assert.Equal(t, want, got)
	})

	t.Run("a key that is no setting", func(t *testing.T) {
		t.Parallel()
		for value, path := range map[string]string{
			`{"max_fax_numbers":1}`:             "ways.max_fax_numbers",
			`{"times":{"coffee_break_days":1}}`: "ways.times.coffee_break_days",
		} {
			_, err := canonicalSection("ways", json.RawMessage(value))
			require.ErrorIs(t, err, ErrInvalidArgument)
			require.ErrorContains(t, err, path)
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, refusal.SettingUnknown, refused.Reason)
		}
	})

	t.Run("a value of another kind", func(t *testing.T) {
		t.Parallel()
		for value, path := range map[string]string{`{"two_steps":"yes"}`: "ways.two_steps", `7`: "ways"} {
			_, err := canonicalSection("ways", json.RawMessage(value))
			require.ErrorIs(t, err, ErrInvalidArgument, value)
			require.ErrorContains(t, err, path, value)
		}
	})

	t.Run("null clears it", func(t *testing.T) {
		t.Parallel()
		section, err := canonicalSection("ways", json.RawMessage(jsonNull))
		require.NoError(t, err)
		assert.Nil(t, section)
	})

	t.Run("an older section drops its zeros", func(t *testing.T) {
		t.Parallel()
		section, err := canonicalSection("access", json.RawMessage(`{"mode":"open","allowed_emails":[],"block_public_email_domains":false}`))
		require.NoError(t, err)
		assert.JSONEq(t, `{"mode":"open"}`, string(section))
	})
}

// A member changes a section with a server that does not know every key a newer one wrote into it.
func TestApplyMemberSettings_KeepsWhatANewerServerWrote(t *testing.T) {
	t.Parallel()
	const stored = `{"ways":{"max_emails":2,"later":{"a":7},"times":{"soon_seconds":60}},"look":{"shade":"dark"}}`
	apply := func(t *testing.T, sent string) (ways, look map[string]any, changed []string) {
		t.Helper()
		next, changed, err := ApplyMemberSettings(stored, sent, []string{"ways", "look"})
		require.NoError(t, err)
		var config struct{ Ways, Look map[string]any }
		require.NoError(t, json.Unmarshal([]byte(next), &config))
		return config.Ways, config.Look, changed
	}

	shown, err := MemberSettings(stored, []string{"ways", "look"})
	require.NoError(t, err)
	for _, key := range []string{"later", "soon_seconds", "shade"} {
		assert.NotContains(t, shown, key)
	}
	ways, look, changed := apply(t, shown)
	assert.Empty(t, changed, "sent back as shown")
	assert.Equal(t, map[string]any{"a": 7.0}, ways["later"])
	assert.Equal(t, 60.0, ways["times"].(map[string]any)["soon_seconds"])
	assert.Equal(t, "dark", look["shade"])

	ways, look, changed = apply(t, `{"ways":{"max_emails":3}}`)
	assert.Equal(t, []string{"ways"}, changed)
	assert.Equal(t, 3.0, ways["max_emails"])
	assert.Equal(t, map[string]any{"a": 7.0}, ways["later"])
	assert.Equal(t, 60.0, ways["times"].(map[string]any)["soon_seconds"])
	assert.Equal(t, map[string]any{"shade": "dark"}, look, "a section that is not sent stays as it is")

	ways, _, changed = apply(t, `{"ways":null}`)
	assert.Equal(t, []string{"ways"}, changed)
	assert.Nil(t, ways, "cleared")

	_, _, err = ApplyMemberSettings(stored, `{"ways":{"later":{"a":7}}}`, []string{"ways", "look"})
	require.ErrorIs(t, err, ErrInvalidArgument, "a member is not shown it, so it is one they misspelt")
}

func TestMemberSettingsWays(t *testing.T) {
	t.Parallel()
	editable := []string{"access", "ways"}
	shown := func(t *testing.T, stored string) (string, identity.ProjectWays) {
		t.Helper()
		text, err := MemberSettings(stored, editable)
		require.NoError(t, err)
		var got struct {
			Ways identity.ProjectWays `json:"ways"`
		}
		require.NoError(t, json.Unmarshal([]byte(text), &got))
		return text, got.Ways
	}

	t.Run("nothing stored", func(t *testing.T) {
		t.Parallel()
		text, ways := shown(t, "{}")
		assert.Equal(t, settings.DefaultWays(), ways)
		assert.NotContains(t, decodeForTest(t, text), "look", "a section that is kept from owners is not there")
	})

	t.Run("one value and a false", func(t *testing.T) {
		t.Parallel()
		text, ways := shown(t, `{"ways":{"max_emails":2,"addresses_listed":false}}`)
		want := settings.DefaultWays()
		want.MaxEmails, want.AddressesListed = 2, false
		assert.Equal(t, want, ways)
		assert.Contains(t, text, `"addresses_listed":false`)
	})

	t.Run("saving what was read changes nothing", func(t *testing.T) {
		t.Parallel()
		for _, stored := range []string{
			"{}",
			`{"ways":{"max_emails":2}}`,
			`{"ways":{"default_rule":{"members":{"two_steps":true,"idle_seconds":0},"guests_allowed":false}},"access":{"mode":"open"}}`,
		} {
			text, _ := shown(t, stored)
			_, changed, err := ApplyMemberSettings(stored, text, editable)
			require.NoError(t, err, stored)
			assert.Empty(t, changed, stored)
		}
	})

	t.Run("the order of keys changes nothing", func(t *testing.T) {
		t.Parallel()
		stored := `{"ways":{"default_rule":{"guests_allowed":false,"members":{"two_steps":true}}}}`
		_, changed, err := ApplyMemberSettings(stored, `{"ways":{"default_rule":{"members":{"two_steps":true},"guests_allowed":false}}}`, editable)
		require.NoError(t, err)
		assert.Empty(t, changed)
	})

	t.Run("one value changes the section", func(t *testing.T) {
		t.Parallel()
		next, changed, err := ApplyMemberSettings(`{"access":{"mode":"open"}}`, `{"ways":{"max_phones":0}}`, editable)
		require.NoError(t, err)
		assert.Equal(t, []string{"ways"}, changed)
		cfg, err := ParseProjectConfig(next)
		require.NoError(t, err)
		assert.Zero(t, cfg.Ways.MaxPhones)
		assert.Equal(t, settings.DefaultWays().MaxEmails, cfg.Ways.MaxEmails)
		assert.Equal(t, "open", cfg.Access.Mode)
	})

	t.Run("a null is the defaults", func(t *testing.T) {
		t.Parallel()
		_, changed, err := ApplyMemberSettings(`{"ways":{"max_emails":5}}`, `{"ways":null}`, editable)
		require.NoError(t, err)
		assert.Empty(t, changed, "5 is the default")
		next, changed, err := ApplyMemberSettings(`{"ways":{"max_emails":2}}`, `{"ways":null}`, editable)
		require.NoError(t, err)
		assert.Equal(t, []string{"ways"}, changed)
		cfg, err := ParseProjectConfig(next)
		require.NoError(t, err)
		assert.Equal(t, settings.DefaultWays(), cfg.Ways)
	})
}

func TestSettingMetadataOfWaysAndLook(t *testing.T) {
	t.Parallel()
	described := map[string]ProjectSetting{}
	for _, s := range mustCatalog(t).Settings {
		if checkedWhenSaved(s) || s.Section == "address_keys" {
			described[s.Path] = s
		}
	}

	rows := settings.Rows()
	for _, row := range rows {
		s, there := described[row.Path]
		if !assert.True(t, there, row.Path) {
			continue
		}
		assert.Equal(t, row.Says, s.Description, row.Path)
		assert.ElementsMatch(t, row.Words, s.AllowedValues, row.Path)
		assert.Equal(t, row.Longest, int(s.MaxLength), row.Path)
		assert.Equal(t, settingFormats[row.Format], s.Format, row.Path)
		if row.Bounds != nil {
			assert.Equal(t, row.Bounds.Least, *s.Minimum, row.Path)
			assert.Equal(t, row.Bounds.Most, *s.Maximum, row.Path)
		}
	}
	assert.Len(t, described, len(rows)+4, "each row, the four of address_keys, and no other")

	for path, want := range map[string]string{
		"ways.max_emails":                       strconv.Itoa(settings.DefaultWays().MaxEmails),
		"ways.two_steps":                        "false",
		"look.logo_hosts":                       "[]",
		"look.name":                             `""`,
		"ways.default_rule.members.two_steps":   "false",
		"ways.default_rule.guests_allowed":      "true",
		"ways.default_rule.members.networks":    "[]",
		"ways.default_rule.non_human.may_add":   strconv.Quote(identity.NonHumanAddOwnersAdmins),
		"ways.times.directory_hold_seconds":     strconv.FormatInt(settings.DefaultWays().Times.DirectoryHoldSeconds, 10),
		"address_keys.version":                  "0",
		"address_keys.made_at_ms":               "0",
		"address_keys.key_enc":                  "",
		"address_keys.before_key_enc":           "",
		"ways.default_rule.password_min_length": "0",
	} {
		assert.Equal(t, want, described[path].DefaultJSON, path)
	}
	for _, path := range []string{"address_keys.key_enc", "address_keys.before_key_enc"} {
		assert.True(t, described[path].Secret, path)
		assert.Equal(t, rpcSetProjectSecret, described[path].SetByRPC, path)
	}
	for _, format := range []settings.Format{
		settings.FormatNone, settings.FormatEmail, settings.FormatHostname, settings.FormatHTTPSURL, settings.FormatCallingCode,
	} {
		assert.Contains(t, settingFormats, format)
	}
}

func TestShapeOfTheDefaultRule(t *testing.T) {
	t.Parallel()
	type ways struct {
		DefaultRule json.RawMessage `json:"default_rule"`
	}
	type config struct {
		Ways ways `json:"ways"`
	}
	shape, err := reflectSettings(reflect.TypeFor[config]())
	require.NoError(t, err)
	var paths []string
	for _, leaf := range shape.leaves {
		paths = append(paths, strings.TrimPrefix(leaf.path, defaultRulePath+settingPathSeparator))
	}
	slices.Sort(paths)
	// These are each company's own to say, so they are no part of the rule a
	// new one starts with.
	companysOwn := []string{"attached_addresses_allowed", "attached_phones_allowed", "groups", "guests_elsewhere_tenant_ids"}
	want := slices.DeleteFunc(settings.RuleNames(), func(name string) bool { return slices.Contains(companysOwn, name) })
	assert.Equal(t, want, paths)

	for name, other := range map[string]any{
		"a raw value beside it": struct {
			Ways struct {
				OtherRule json.RawMessage `json:"other_rule"`
			} `json:"ways"`
		}{},
		"a raw section": struct {
			Raw json.RawMessage `json:"raw"`
		}{},
	} {
		_, err := reflectSettings(reflect.TypeOf(other))
		require.Error(t, err, name)
	}
}

func TestDescribeProjectSettingsIsOneList(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	staff, err := f.svc.AdminDescribeProjectSettings(asOperator(t.Context()))
	require.NoError(t, err)
	owners, err := DescribeProjectSettings()
	require.NoError(t, err)
	assert.Equal(t, staff, owners)

	owners.Sections[0].Name = "changed"
	for i := range owners.Settings {
		s := &owners.Settings[i]
		s.Path = "changed"
		for j := range s.AllowedValues {
			s.AllowedValues[j] = "changed"
		}
		for _, limit := range []*int64{s.Minimum, s.Maximum} {
			if limit != nil {
				*limit = -1
			}
		}
		for j := range s.Keys {
			s.Keys[j].Path = "changed"
		}
	}
	again, err := DescribeProjectSettings()
	require.NoError(t, err)
	assert.Equal(t, staff, again, "each caller has an answer of its own")
}
