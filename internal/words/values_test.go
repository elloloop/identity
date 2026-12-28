package words

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// valuesNow is 1 January 2026, 14:00 UTC.
const valuesNow = int64(1_767_276_000_000)

// valuesNames are the names of what the words of a kind may use, in order.
func valuesNames(kind string) []string {
	var names []string
	for _, v := range ValuesOf(kind) {
		names = append(names, v.Name)
	}
	return names
}

// valuesLook is a product with a name and an address to ask for help at.
func valuesLook() identity.ProjectLook {
	return identity.ProjectLook{Name: "Example", Support: "help@example.com"}
}

func TestValuesOfAKind(t *testing.T) {
	t.Parallel()
	byOthers := []string{"invitation", "product_invitation", "set_up_account", "guardian_invitation"}
	for kind, k := range identity.Kinds {
		names := valuesNames(kind)
		require.GreaterOrEqual(t, len(names), len(k.Required), kind)
		assert.Equal(t, append([]string{}, k.Required...), append([]string{}, names[:len(k.Required)]...), kind)
		assert.Len(t, slices.Compact(slices.Sorted(slices.Values(names))), len(names), "%s: each once", kind)
		if k.Channel == "text" {
			assert.Equal(t, []string{"code", "product", "expires_in"}, names, kind)
			continue
		}
		asked := slices.DeleteFunc(slices.Clone(always), func(name string) bool {
			return name == "asked_from" && slices.Contains(byOthers, kind)
		})
		assert.Subset(t, names, asked, kind)
		assert.Equal(t, slices.Contains(asked, "asked_from"), slices.Contains(names, "asked_from"), kind)
	}
	assert.Contains(t, valuesNames("sign_in_code"), "link")
	assert.NotContains(t, identity.Kinds["sign_in_code"].Required, "link")
	assert.Equal(t, []string{
		"tenant", "what", "who", "reason", "product", "support", "name", "asked_from", "asked_at", "expires_in",
	}, valuesNames("staff_acted"))
	assert.Empty(t, ValuesOf("greeting"))

	for _, v := range ValuesOf("invitation") {
		if v.Name == "expires_in" {
			assert.Equal(t, "604800", v.Example, "an invitation does not end in ten minutes")
		}
	}
	assert.Equal(t, "600", values["expires_in"].Example, "one kind's example is not another's")
}

func TestEveryKindIsGroupedAndItsValuesAreKnown(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, slices.Collect(maps.Keys(identity.Kinds)), testKinds())
	for kind := range extra {
		assert.Contains(t, identity.Kinds, kind)
	}
	for kind, own := range examples {
		for name, example := range own {
			assert.Contains(t, valuesNames(kind), name)
			assert.True(t, valueOf(kind, name).fits(example), "%s of %s", name, kind)
		}
	}
	for _, kind := range slices.Concat(strangers, askedByOthers) {
		assert.Contains(t, identity.Kinds, kind)
	}
	for name := range fixed {
		assert.Equal(t, asWord, values[name].form, name)
	}
	for _, why := range fixed["why"] {
		assert.Contains(t, slices.Concat(identity.EndReasons, identity.ProgramEndReasons), why, "a program's grant ends so")
	}
	assert.NotContains(t, fixed["why"], "ended_by_person", "nobody is told of what they did themselves")
	mayStop := 0
	for kind, k := range identity.Kinds {
		for _, name := range slices.Concat(k.Required, extra[kind]) {
			assert.Contains(t, values, name, kind)
		}
		if !k.MayStop {
			continue
		}
		mayStop++
		for _, name := range k.Required {
			assert.False(t, values[name].secret(), "%s carries %s and can be stopped", kind, name)
		}
		assert.NotContains(t, Groups[1].Kinds, kind, "news of the ways in is never stopped")
	}
	assert.Equal(t, "ways", Groups[1].ID)
	assert.Equal(t, 12, mayStop)

	for name := range values {
		v := valueOf("", name)
		assert.NotEmpty(t, v.Meaning, name)
		assert.Equal(t, v.ofLook(), v.Example == "", name)
		assert.True(t, v.fits(v.Example) || v.ofLook(), name)
		assert.Equal(t, slices.Contains([]form{asTyped, asNamed, asWho}, v.form), v.longest > 0, name)
		assert.True(t, v.none == "" || v.form == asTyped && slices.Contains(phraseKeys, v.none), name)
	}
}

func TestFieldsFitTheirKind(t *testing.T) {
	t.Parallel()

	t.Run("each required value is asked for", func(t *testing.T) {
		t.Parallel()
		for kind, k := range identity.Kinds {
			for _, name := range k.Required {
				fields, secret := exampleOf(kind, "Acme", valuesNow)
				delete(fields, name)
				delete(secret, name)
				if name == "inviter_address" || name == "account" && slices.Contains(k.Required, "code") {
					assert.NoError(t, CheckFields(kind, fields, secret), "%s: something stands for %s", kind, name)
					continue
				}
				assert.ErrorContains(t, CheckFields(kind, fields, secret), "needs "+name, kind)

				fields[name] = ""
				if values[name].secret() {
					delete(fields, name)
					secret[name] = ""
				}
				assert.ErrorContains(t, CheckFields(kind, fields, secret), "needs "+name, "%s: empty", kind)
			}
		}
	})

	for name, c := range map[string]struct {
		kind           string
		fields, secret map[string]string
		names          string
	}{
		"a kind that is not listed":     {"greeting", nil, nil, `"greeting"`},
		"a field nobody knows":          {"way_added", map[string]string{"what": "passkey", "colour": "hidden"}, nil, "colour"},
		"a field of another kind":       {"way_added", map[string]string{"what": "passkey", "count": "3"}, nil, "count"},
		"a code among the fields":       {"sign_in_code", map[string]string{"code": "987654"}, nil, "code"},
		"a code for news":               {"way_added", map[string]string{"what": "passkey", "code": "987654"}, nil, "code"},
		"a link among the fields":       {"reset_password", map[string]string{"link": "hidden"}, nil, "link"},
		"a field among the secrets":     {"sign_in_code", nil, map[string]string{"code": "987654", "tenant": "hidden"}, "tenant"},
		"a secret for news":             {"way_added", map[string]string{"what": "passkey"}, map[string]string{"code": "987654"}, "code"},
		"a word for what that is none":  {"way_added", map[string]string{"what": "hidden"}, nil, "what"},
		"a word for role that is none":  {"place_given", map[string]string{"tenant": "Acme", "role": "hidden"}, nil, "role"},
		"a word for asked that is none": {"reset_password", map[string]string{"asked": "hidden"}, map[string]string{"link": "t"}, "asked"},
		"a wait that is no number":      {"sign_in_code", map[string]string{"expires_in": "hidden"}, map[string]string{"code": "1"}, "expires_in"},
		"a wait of nothing":             {"sign_in_code", map[string]string{"expires_in": "0"}, map[string]string{"code": "1"}, "expires_in"},
		"a time before 1970":            {"sign_in_code", map[string]string{"asked_at": "-1"}, map[string]string{"code": "1"}, "asked_at"},
		"a time with a sign":            {"sign_in_code", map[string]string{"asked_at": "+1"}, map[string]string{"code": "1"}, "asked_at"},
		"a count that is no number":     {"directory_held", map[string]string{"tenant": "Acme", "count": "hidden"}, nil, "count"},
		"a code with a space in it":     {"sign_in_code", nil, map[string]string{"code": "987 654"}, "code"},
		"a device on two lines":         {"recovery_used", map[string]string{"device": "Chrome\nhidden"}, nil, "device"},
		"a word for why that is none":   {"program_ended", map[string]string{"program": "Notes", "why": "hidden"}, nil, "why"},
		"a host with a path":            {"program_asked", map[string]string{"tenant": "Acme", "program": "Notes", "host": "hidden.example/x"}, nil, "host"},
		"a host with a letter like one": {"program_asked", map[string]string{"tenant": "Acme", "program": "Notes", "host": "hidden.ex\u0430mple"}, nil, "host"},
		"a link that has no token":      {"program_connected", map[string]string{"program": "Notes", "service": "Notes"}, map[string]string{"link": "987"}, "link"},
		"the same, among the fields":    {"program_connected", map[string]string{"program": "Notes", "service": "Notes", "link": "987"}, nil, "link"},
		"a page for a link of no token": {"program_connected", map[string]string{"program": "Notes", "service": "Notes", "page": "hidden"}, nil, "page"},
		"a page on two lines":           {"reset_password", map[string]string{"page": "confirm\nhidden"}, map[string]string{"link": "t"}, "page"},
		"redirect without a link":       {"way_added", map[string]string{"what": "passkey", "redirect": "https://example.com"}, nil, "redirect"},
		"page without a link":           {"way_added", map[string]string{"what": "passkey", "page": "confirm"}, nil, "page"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := CheckFields(c.kind, c.fields, c.secret)
			require.ErrorContains(t, err, c.names)
			assert.NotContains(t, err.Error(), "hidden", "what is in a field is never said")
			assert.NotContains(t, err.Error(), "987", "what is in a secret is never said")
		})
	}

	for name, c := range map[string]struct {
		kind           string
		fields, secret map[string]string
	}{
		"redirect with a link":           {"sign_in_code", map[string]string{"redirect": "https://example.com/in"}, map[string]string{"code": "123456"}},
		"page with a link":               {"reset_password", map[string]string{"page": "confirm"}, map[string]string{"link": "t"}},
		"what every message is given":    {"sign_in_code_text", map[string]string{"tenant": "Acme", "asked_from": "", "asked_at": "1", "expires_in": "600"}, map[string]string{"code": "123456"}},
		"a count of none":                {"guests_paused", map[string]string{"tenant": "Acme", "count": "0"}, nil},
		"an empty value that may be so":  {"sign_in_code", map[string]string{"expires_in": "", "asked_at": ""}, map[string]string{"code": "abcXYZ789", "link": ""}},
		"the product from its look only": {"sign_in_code", map[string]string{"product": "Example"}, map[string]string{"code": "123456"}},
		"nothing that is needed":         {"existing_account", nil, nil},
		"a program that proved no host":  {"program_asked", map[string]string{"tenant": "Acme", "program": "Notes", "host": ""}, nil},
		"a program's host with a port":   {"program_asked", map[string]string{"tenant": "Acme", "program": "Notes", "host": "a-1.agent.example:8443"}, nil},
		"a program with all it may say":  {"program_connected", map[string]string{"program": "Notes", "service": "Notes", "host": "agent.example", "as": "Night report", "until": "1"}, nil},
		"a person's name for an account": {"help_asked", map[string]string{"tenant": "Acme", "account": "Alice\nSmith"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, CheckFields(c.kind, c.fields, c.secret))
			require.NoError(t, (&Service{}).CheckFields(c.kind, c.fields, c.secret))
		})
	}
}

func TestACodeForAnAccountWithoutAnAddress(t *testing.T) {
	t.Parallel()
	l := testLibrary(t, "pt")
	secret := map[string]string{"code": "123456"}
	for _, kind := range []string{"add_address_code", "merge_code"} {
		for _, fields := range []map[string]string{{"expires_in": "600"}, {"expires_in": "600", "account": ""}} {
			require.NoError(t, CheckFields(kind, fields, secret), kind)
			drawn, err := l.valuesFor(kind, fields, secret, valuesLook(), "pt")
			require.NoError(t, err, kind)
			assert.Equal(t, "pt account none", drawn["account"], kind)
		}
		drawn, err := l.valuesFor(kind, map[string]string{"account": "a•••@acme.example"}, secret, valuesLook(), "pt")
		require.NoError(t, err, kind)
		assert.NotContains(t, drawn["account"], "none", kind)
	}

	tenant := map[string]string{"tenant": "Acme"}
	require.ErrorContains(t, CheckFields("set_up_account", tenant, map[string]string{"link": "t"}), "needs account")
	drawn, err := l.valuesFor("sign_in_code", nil, secret, valuesLook(), "pt")
	require.NoError(t, err)
	assert.NotContains(t, drawn, "account", "a code that names no account")
}

func TestExamplesFitEveryKind(t *testing.T) {
	t.Parallel()
	for kind := range identity.Kinds {
		fields, secret := exampleOf(kind, "", valuesNow)
		require.NoError(t, CheckFields(kind, fields, secret), kind)
		for _, v := range ValuesOf(kind) {
			switch {
			case v.ofLook():
				assert.NotContains(t, fields, v.Name, kind)
			case v.secret():
				assert.Equal(t, v.Example, secret[v.Name], kind)
				assert.NotContains(t, fields, v.Name, kind)
			default:
				assert.NotEmpty(t, fields[v.Name], "%s of %s", v.Name, kind)
				assert.NotContains(t, secret, v.Name, kind)
			}
		}
	}

	fields, secret := exampleOf("invitation", "Beta", valuesNow)
	assert.Equal(t, "Beta", fields["tenant"])
	assert.Equal(t, strconv.FormatInt(valuesNow, 10), fields["asked_at"])
	assert.Equal(t, map[string]string{"link": "example", "report_link": "example"}, secret)
	fields, _ = exampleOf("invitation", "", valuesNow)
	assert.Equal(t, "Acme", fields["tenant"])
	fields, _ = exampleOf("recovery_used", "", valuesNow)
	assert.Equal(t, "1767535200000", fields["until"], "three days after it was asked")
}

func TestValuesAreDrawnInTheLanguage(t *testing.T) {
	t.Parallel()
	l := testLibrary(t, "pt")

	t.Run("each in its form", func(t *testing.T) {
		t.Parallel()
		fields, secret := exampleOf("invitation", "Acme", valuesNow)
		drawn, err := l.valuesFor("invitation", fields, secret, valuesLook(), "pt")
		require.NoError(t, err)
		assert.Equal(t, map[string]string{
			"product":         "Example",
			"support":         "help@example.com",
			"tenant":          "pt “Acme”",
			"inviter":         "Dana Jones",
			"inviter_address": "dana@beta.example",
			"role":            "pt role member",
			"note":            "Welcome to the team",
			"asked_at":        "pt 1 pt January 2026 at 14:00 UTC",
			"expires_in":      "pt 7 days",
		}, drawn, "the links, the name of the reader and the browser of the inviter are not there")
	})
	t.Run("a count, a what and the staff", func(t *testing.T) {
		t.Parallel()
		drawn, err := l.valuesFor("guests_paused", map[string]string{"tenant": "Acme", "count": "3"}, nil, valuesLook(), "pt")
		require.NoError(t, err)
		assert.Equal(t, "3", drawn["count"])
		drawn, err = l.valuesFor("staff_acted", map[string]string{"tenant": "Acme", "what": "rule_changed", "who": Staff}, nil,
			valuesLook(), "pt")
		require.NoError(t, err)
		assert.Equal(t, "pt what rule changed", drawn["what"])
		assert.Equal(t, "pt the product's staff", drawn["who"])
	})
	t.Run("a language with no phrases takes the English ones", func(t *testing.T) {
		t.Parallel()
		drawn, err := l.valuesFor("place_given", map[string]string{"tenant": "Acme", "role": "admin"}, nil, valuesLook(), "de")
		require.NoError(t, err)
		assert.Equal(t, "role admin", drawn["role"])
		assert.Equal(t, "“Acme”", drawn["tenant"])
	})
	t.Run("a page for help is left to the foot", func(t *testing.T) {
		t.Parallel()
		for _, support := range []string{"https://example.com/help", "https://example.com/@help", ""} {
			drawn, err := l.valuesFor("way_added", map[string]string{"what": "passkey"}, nil,
				identity.ProjectLook{Name: "Example", Support: support}, English)
			require.NoError(t, err)
			assert.NotContains(t, drawn, "support", support)
		}
	})
	t.Run("the look says what the product is, and not a caller", func(t *testing.T) {
		t.Parallel()
		drawn, err := l.valuesFor("way_added", map[string]string{"what": "passkey", "product": "Other", "support": "x@beta.example"},
			nil, identity.ProjectLook{}, English)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"what": "what passkey"}, drawn)
	})
	t.Run("a code as it is", func(t *testing.T) {
		t.Parallel()
		drawn, err := l.valuesFor("sign_in_code_text", map[string]string{"tenant": "Acme", "asked_from": "", "expires_in": "600"},
			map[string]string{"code": "aB12"}, valuesLook(), English)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"code": "aB12", "product": "Example", "expires_in": "10 minutes"}, drawn)
	})
	t.Run("a browser that said nothing, and one nobody asked", func(t *testing.T) {
		t.Parallel()
		drawn, err := l.valuesFor("way_added", map[string]string{"what": "passkey", "asked_from": ""}, nil, valuesLook(), English)
		require.NoError(t, err)
		assert.Equal(t, "an unknown browser", drawn["asked_from"])
		drawn, err = l.valuesFor("way_added", map[string]string{"what": "passkey"}, nil, valuesLook(), English)
		require.NoError(t, err)
		assert.NotContains(t, drawn, "asked_from")
	})
	t.Run("the browser of an admin who asked is not shown", func(t *testing.T) {
		t.Parallel()
		fields := map[string]string{"asked_from": values["asked_from"].Example}
		secret := map[string]string{"link": "token"}
		drawn, err := l.valuesFor("reset_password", fields, secret, valuesLook(), "pt")
		require.NoError(t, err)
		assert.Equal(t, "pt pt browser chrome on pt system macos", drawn["asked_from"], "the person's own")
		fields["asked"] = "admin"
		drawn, err = l.valuesFor("reset_password", fields, secret, valuesLook(), "pt")
		require.NoError(t, err)
		assert.NotContains(t, drawn, "asked_from")
	})
	t.Run("a program is a name in quotation marks, and beside it the host it proved", func(t *testing.T) {
		t.Parallel()
		for _, kind := range []string{"program_connected", "program_ended", "program_answered", "program_asked"} {
			fields, _ := exampleOf(kind, "Acme", valuesNow)
			drawn, err := l.valuesFor(kind, fields, nil, valuesLook(), "pt")
			require.NoError(t, err)
			assert.Equal(t, "pt “Build machine”", drawn["program"], kind)
			assert.Equal(t, "agent\u2060.\u2060example", drawn["host"], kind)

			fields["host"] = ""
			drawn, err = l.valuesFor(kind, fields, nil, valuesLook(), "pt")
			require.NoError(t, err)
			assert.Equal(t, "pt host none", drawn["host"], "%s: it proved none", kind)
			delete(fields, "host")
			drawn, err = l.valuesFor(kind, fields, nil, valuesLook(), "pt")
			require.NoError(t, err)
			assert.Equal(t, "pt host none", drawn["host"], "%s: nobody says it proved one", kind)
		}
	})
	t.Run("only a kind about a program says that there is no host", func(t *testing.T) {
		t.Parallel()
		drawn, err := l.valuesFor("place_ended", map[string]string{"tenant": "Acme"}, nil, valuesLook(), English)
		require.NoError(t, err)
		assert.NotContains(t, drawn, "host")
	})
	t.Run("the company stands for an inviter it knows by no address", func(t *testing.T) {
		t.Parallel()
		fields, secret := exampleOf("invitation", "acme.example", valuesNow)
		for _, given := range []string{"", " \u200b\n"} {
			fields["inviter_address"] = given
			drawn, err := l.valuesFor("invitation", fields, secret, valuesLook(), English)
			require.NoError(t, err)
			assert.Equal(t, "“acme\u2060.\u2060example”", drawn["inviter_address"])
		}
	})
	t.Run("what CheckFields refuses is a fault here", func(t *testing.T) {
		t.Parallel()
		for name, given := range map[string]string{
			"what": "hidden", "asked_at": "hidden", "expires_in": "0", "tenant": "",
		} {
			fields := map[string]string{"what": "passkey", name: given}
			_, err := l.valuesFor("way_added", fields, nil, valuesLook(), English)
			if given == "" {
				require.NoError(t, err)
				continue
			}
			require.ErrorContains(t, err, name)
			assert.NotContains(t, err.Error(), "hidden")
		}
	})
}

func TestTypedValuesAreCleaned(t *testing.T) {
	t.Parallel()
	l := testLibrary(t)
	const j = "\u2060"
	for name, c := range map[string]struct {
		kind, field, given string
		want               string // Empty where the value is not there.
	}{
		"a company":                         {"place_ended", "tenant", "Acme", "“Acme”"},
		"a company that reads as a page":    {"place_ended", "tenant", "acme.example", "“acme" + j + "." + j + "example”"},
		"a company on two lines, reversed":  {"place_ended", "tenant", "Acme\n\u202eexe", "“Acme exe”"},
		"a company of spaces":               {"place_ended", "tenant", " \t\u200b\n", ""},
		"a company with a long name":        {"place_ended", "tenant", strings.Repeat("a", 101), "“" + strings.Repeat("a", 99) + "…”"},
		"a company with a brace":            {"place_ended", "tenant", "{code}", "“{code}”"},
		"the staff":                         {"rule_changed", "who", Staff, "the product's staff"},
		"an admin by their address":         {"rule_changed", "who", "bob@acme.example", "bob@acme.example"},
		"an admin by a username":            {"rule_changed", "who", "bob", "bob"},
		"a program by a name like a page's": {"rule_changed", "who", "acme.example", "acme" + j + "." + j + "example"},
		"a program by a page's address":     {"rule_changed", "who", "acme.example/x", "acme" + j + "." + j + "example" + j + "/" + j + "x"},
		"an account by its address":         {"help_asked", "account", "alice@acme.example", "alice@acme.example"},
		"an account by a name on two lines": {"help_asked", "account", "Alice\r\nSmith\x00", "Alice Smith"},
		"an account by a name like a page":  {"help_asked", "account", "acme.example", "acme" + j + "." + j + "example"},
		"an account by a long name":         {"help_asked", "account", strings.Repeat("a", 101), strings.Repeat("a", 99) + "…"},
		"an account that is not the staff":  {"help_asked", "account", Staff, Staff},
		"an address on two lines":           {"main_address_changed", "address", "a@acme.example\nb", "a" + j + "@" + j + "acme" + j + "." + j + "example b"},
		"an inviter's address":              {"invitation", "inviter_address", "dana@beta.example", "dana@beta.example"},
		"an inviter's company":              {"invitation", "inviter_address", "beta.example", "beta" + j + "." + j + "example"},
		"a company with quotation marks":    {"place_ended", "tenant", "Acme” ends today. “Beta", "“Acme’ ends today. ‘Beta”"},
		"a company with other marks":        {"place_ended", "tenant", `«A» "B" „C‟ 「D」 ＂E＂`, "“‹A› 'B' ‚C‛ 『D』 ＇E＇”"},
		"a program like a page":             {"program_connected", "program", "agent.example", "“agent" + j + "." + j + "example”"},
		"a program with quotation marks":    {"program_connected", "program", "Notes” is made by “Acme", "“Notes’ is made by ‘Acme”"},
		"a program on two lines":            {"program_asked", "program", "Notes\n\nIt was checked.", "“Notes It was checked.”"},
		"a program with a long name":        {"program_ended", "program", strings.Repeat("a", 101), "“" + strings.Repeat("a", 99) + "…”"},
		"a program with a name of nothing":  {"program_connected", "program", " \u200b\u202e\n", "program none"},
		"a program of a company of spaces":  {"program_connected", "tenant", " \u200b", ""},
		"a place it acts like a page":       {"program_connected", "service", "notes.example", "notes" + j + "." + j + "example"},
		"whom it acts as, on two lines":     {"program_connected", "as", "Night\nreport", "Night report"},
		"a person with quotation marks":     {"way_added", "name", "Alice “Al” Smith", "Alice “Al” Smith"},
		"a reason with an address in it":    {"staff_acted", "reason", "See example.com now", "See example" + j + "." + j + "com now"},
		"a reason of the most":              {"staff_acted", "reason", strings.Repeat("é", 500), strings.Repeat("é", 500)},
		"a note on three lines":             {"invitation", "note", "Hello\n\n\n\nyou\nthere", "Hello\n\nyou\nthere"},
		"a passkey's name on two lines":     {"way_added", "which", "My\nlaptop", "My laptop"},
		"a name for a code to sign in":      {"sign_in_code", "name", "Alice Smith", "Alice Smith"},
		"a name for a code to add":          {"add_address_code", "name", "Alice Smith", ""},
		"a name for a code to merge":        {"merge_code", "name", "Alice Smith", ""},
		"a name for an invitation":          {"invitation", "name", "Alice Smith", ""},
		"a name for a product's invitation": {"product_invitation", "name", "Alice Smith", ""},
		"a name for a guardian's":           {"guardian_invitation", "name", "Alice Smith", ""},
		"a name at an address of nobody":    {"address_kept", "name", "Alice Smith", ""},
		"a guardian like a page":            {"guardian_changed", "guardian", "bob.example", "bob" + j + "." + j + "example"},
		"a guardian with a name of nothing": {"guardian_changed", "guardian", " \u200b\u202e\n", "name none"},
		"a child with a name of nothing":    {"guardian_changed", "child", " \u200b", "name none"},
		"a child to look after, the same":   {"guardian_invitation", "child", " \u200b", "name none"},
		"who asks to look after, the same":  {"guardian_invitation", "inviter", " \u200b", "name none"},
		"who invites to a company, not so":  {"invitation", "inviter", " \u200b", ""},
		"a child on two lines":              {"guardian_invitation", "child", "Sam\nCall me", "Sam Call me"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fields, secret := exampleOf(c.kind, "Acme", valuesNow)
			fields[c.field] = c.given
			drawn, err := l.valuesFor(c.kind, fields, secret, valuesLook(), English)
			require.NoError(t, err)
			got, ok := drawn[c.field]
			assert.Equal(t, c.want != "", ok)
			assert.Equal(t, c.want, got)
		})
	}
}
