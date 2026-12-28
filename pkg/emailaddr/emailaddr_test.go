package emailaddr

import "testing"

func TestCanonicalize(t *testing.T) {
	cases := []struct{ in, want string }{
		{"alice@example.com", "alice@example.com"},
		{"  Alice@Example.COM ", "alice@example.com"},
		{"alice+news@example.com", "alice@example.com"},
		{"alice+a+b@example.com", "alice@example.com"},
		{"first.last@example.com", "first.last@example.com"},
		{"first.last@gmail.com", "firstlast@gmail.com"},
		{"First.Last+tag@GMail.com", "firstlast@gmail.com"},
		{"f.i.r.s.t@googlemail.com", "first@gmail.com"},
		{"first.last@gmail.com.", "firstlast@gmail.com"},
		{`"a@b"@example.com`, `"a@b"@example.com`},
		{"+x@corp.example", "@corp.example"},
		{"user@bücher.example", "user@xn--bcher-kva.example"},
		{"no-at-sign", "no-at-sign"},
		{"", ""},
	}
	for _, c := range cases {
		if got := Canonicalize(c.in); got != c.want {
			t.Errorf("Canonicalize(%q) = %q, want %q", c.in, got, c.want)
		}
		if again := Canonicalize(Canonicalize(c.in)); again != c.want {
			t.Errorf("Canonicalize is not idempotent on %q: %q", c.in, again)
		}
	}
}

func TestCanonicalizeDomain(t *testing.T) {
	cases := []struct{ in, want string }{
		{"Example.COM", "example.com"},
		{"example.com.", "example.com"},
		{"googlemail.com", "gmail.com"},
		{"bücher.example", "xn--bcher-kva.example"},
	}
	for _, c := range cases {
		if got := CanonicalizeDomain(c.in); got != c.want {
			t.Errorf("CanonicalizeDomain(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestMailbox(t *testing.T) {
	cases := map[string]bool{
		"alice@example.com":       true,
		"alice@example":           false,
		"alice example@test.com":  false,
		"alice@example.com\nbcc":  false,
		"@example.com":            false,
		"alice@":                  false,
		"alice@sub.example.com":   true,
		"alice+label@example.com": true,
		"+label@example.com":      false, // nothing left of the local part once the tag is dropped
		"+@example.com":           false,
		"":                        false,
	}
	for addr, want := range cases {
		if _, got := Mailbox(addr); got != want {
			t.Errorf("Mailbox(%q) usable = %v, want %v", addr, got, want)
		}
	}
}

func TestMailbox_RefusesAnAddressThatIsNotPlain(t *testing.T) {
	for _, local := range []string{
		`"alice"`, `"alice smith"`, `<alice>`, `alice(comment)`, `(comment)alice`, `group:alice`, `alice,bob`, `alice;bob`,
		`alice@bob`, `alice\bob`, `[alice]`, "ali\x00ce", "ali\x7fce", "ali\u00a0ce", "ali\u2028ce", "ali\u200bce", "ali\xffce",
	} {
		if got, usable := Mailbox(local + "@example.com"); usable {
			t.Errorf("Mailbox(%q) = %q, usable", local+"@example.com", got)
		}
	}
	for _, domain := range []string{`[192.0.2.1]`, `<example.com>`, `example.com(comment)`, `example.com,b.example`, "example.com\x00"} {
		if got, usable := Mailbox("alice@" + domain); usable {
			t.Errorf("Mailbox(%q) = %q, usable", "alice@"+domain, got)
		}
	}
}

// Every character an address may hold without quotes stays allowed.
func TestMailbox_TakesEveryPlainLocalPart(t *testing.T) {
	for _, local := range []string{
		"alice", "alice.smith", "alice_smith", "alice-smith", "a", "007", "o'neil", "a!b#c$d%e&f*g/h=i?j^k`l{m|n}o~p",
		"\u017bo\u0142\u0105\u0144ski", "\u7528\u6237", "\u0930\u093e\u092e",
		"\u0645\u06cc\u200c\u0631\u0648\u0645", "\u0915\u094d\u200d\u0937", // written with a joiner that does not print
	} {
		if _, usable := Mailbox(local + "@example.com"); !usable {
			t.Errorf("Mailbox(%q) is refused", local+"@example.com")
		}
	}
}

func TestPlain(t *testing.T) {
	for addr, want := range map[string]bool{
		"alice@example.com":           true,
		"o'brien+tag@example.com":     true,
		"admin@localhost":             true, // no mailbox to sign up with, but written plainly
		"alice":                       true,
		"":                            true,
		`"alice"@example.com`:         false,
		`alice smith@example.com`:     false,
		"alice@[192.0.2.1]":           false,
		"al\u200bice@example.com":     false, // a space of no width
		"al\u202eice@example.com":     false, // turns the direction of the text round
		"alice@exam\u200dple.com":     false, // no domain has a joiner once canonical
		"\u200c@example.com":          false, // nothing to join, and nothing to see
		"\xc3\u200d\xa9@example.com":  false, // a letter cut in two
		"alice@example.com (comment)": false,
		`"alice"`:                     false,
	} {
		if got := Plain(addr); got != want {
			t.Errorf("Plain(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestSameMailbox(t *testing.T) {
	if SameMailbox("", "") || SameMailbox("+a@corp.example", "+b@corp.example") {
		t.Error("addresses with no mailbox are never the same mailbox")
	}
	if !SameMailbox("first.last@gmail.com", "firstlast+x@googlemail.com") {
		t.Error("two spellings of one Gmail inbox must be the same mailbox")
	}
	if SameMailbox("first.last@example.com", "firstlast@example.com") {
		t.Error("dots are significant outside Gmail")
	}
}
