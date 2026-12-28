package ways

import (
	"context"
	"fmt"
	"math"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/origin"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	passkeyAlice = "account-of-alice"
	passkeyBob   = "account-of-bob"
)

// passkeyContext is a call to a project that is in no database.
func passkeyContext(t *testing.T) context.Context {
	t.Helper()
	return identity.WithProject(t.Context(), identity.Project{ID: "project-1"})
}

// asks begins a proof by passkey and returns what is kept of it, with the challenge the browser got.
func (w *passkeyWorld) asks(ctx context.Context, t *testing.T, userID string) (a identity.ProofAttempt, challenge string) {
	t.Helper()
	asked, err := passkey{w.Service}.Ask(ctx, identity.ProofAttempt{ID: "proof-1"}, identity.Start{Way: identity.WayPasskey, UserID: userID})
	require.NoError(t, err)
	return asked.Attempt, readPasskeyOptions(t, asked.PasskeyOptionsJSON).Challenge
}

func TestPasskeyAsk(t *testing.T) {
	t.Parallel()
	first, second, bobs := newPasskeyDevice(t), newPasskeyDevice(t), newPasskeyDevice(t)
	home := func() *passkeyWorld {
		return newPasskeyWorld(&passkeyBook{kept: []identity.PasskeyCredRecord{
			first.record(t, passkeyAlice), bobs.record(t, passkeyBob), second.record(t, passkeyAlice),
		}})
	}
	attempt := identity.ProofAttempt{ID: "proof-1", Way: identity.WayPasskey}

	for _, tc := range []struct {
		name  string
		start identity.Start
		want  []passkeyChoice
	}{
		{name: "signed out"},
		{name: "signed out with an address typed", start: identity.Start{Address: "alice@acme.example"}},
		{name: "in a session", start: identity.Start{UserID: passkeyAlice}, want: passkeyChoices(first, second)},
		{
			name:  "as a second step",
			start: identity.Start{UserID: passkeyAlice, AfterProofID: "proof-0"}, want: passkeyChoices(first, second),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			asked, err := passkey{home().Service}.Ask(passkeyContext(t), attempt, tc.start)
			require.NoError(t, err)

			options := readPasskeyOptions(t, asked.PasskeyOptionsJSON)
			assert.Equal(t, tc.want, options.AllowCredentials)
			assert.Equal(t, passkeySite, options.RPID)
			assert.Equal(t, "preferred", options.UserVerification)

			ch, err := kept[passkeyChallenge](asked.Attempt)
			require.NoError(t, err)
			assert.Equal(t, passkeyChallenge{Challenge: options.Challenge, UserID: tc.start.UserID}, ch)
			asked.Attempt.Challenge = nil
			assert.Equal(t, attempt, asked.Attempt, "nothing else of the proof changes")
			assert.Nil(t, asked.Sent)
			assert.Empty(t, asked.RedirectURL)
		})
	}

	t.Run("an address that is typed changes nothing", func(t *testing.T) {
		t.Parallel()
		w := home()
		options := func(address string) string {
			asked, err := passkey{w.Service}.Ask(passkeyContext(t), attempt, identity.Start{Address: address})
			require.NoError(t, err)
			challenge := readPasskeyOptions(t, asked.PasskeyOptionsJSON).Challenge
			return strings.ReplaceAll(asked.PasskeyOptionsJSON, challenge, "")
		}
		assert.Equal(t, options(""), options("alice@acme.example"))
		assert.Equal(t, options(""), options("nobody@acme.example"))
	})
	t.Run("an account without one", func(t *testing.T) {
		t.Parallel()
		_, err := passkey{home().Service}.Ask(passkeyContext(t), attempt, identity.Start{UserID: "account-of-carol"})
		passkeyRefused(t, err, connect.CodeFailedPrecondition, refusal.WayNotSetUp)
	})
	t.Run("a project without passkeys", func(t *testing.T) {
		t.Parallel()
		w := home()
		w.sites.set.Source = FromNone
		_, err := passkey{w.Service}.Ask(passkeyContext(t), attempt, identity.Start{UserID: passkeyAlice})
		passkeyRefused(t, err, connect.CodeUnavailable, refusal.PasskeysUnavailable)
	})
	t.Run("the account cannot be read", func(t *testing.T) {
		t.Parallel()
		w := newPasskeyWorld(&passkeyBook{err: errPasskeysDown})
		_, err := passkey{w.Service}.Ask(passkeyContext(t), attempt, identity.Start{UserID: passkeyAlice})
		require.ErrorIs(t, err, errPasskeysDown)
	})
}

func TestPasskeyCheck(t *testing.T) {
	t.Parallel()
	device, bobs := newPasskeyDevice(t), newPasskeyDevice(t)

	for _, tc := range []struct {
		name    string
		session string // who is signed in, if anybody
		from    passkeyDevice
		says    func(*passkeySays)
		steps   bool
		why     string // empty where the answer proves alice
	}{
		{name: "signed out", from: device, steps: true},
		{name: "signed out and the holder not checked", from: device, says: func(s *passkeySays) { s.flags = passkeyTouched }},
		{name: "in a session", session: passkeyAlice, from: device, steps: true},
		{
			name: "in a session and the holder not checked", session: passkeyAlice, from: device,
			says: func(s *passkeySays) { s.flags = passkeyTouched },
		},
		{
			name: "somebody else's in a session", session: passkeyAlice, from: bobs,
			says: func(s *passkeySays) { s.handle = passkeyBob }, why: "the passkey is of another account",
		},
		{
			name: "to another challenge", from: device,
			says: func(s *passkeySays) { s.challenge = passkeyText([]byte("a challenge of another proof")) },
			why:  "the answer does not hold",
		},
		{name: "a passkey nobody has here", from: newPasskeyDevice(t), why: "the passkey is not known"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			book := &passkeyBook{kept: []identity.PasskeyCredRecord{device.record(t, passkeyAlice), bobs.record(t, passkeyBob)}}
			w, ctx := newPasskeyWorld(book), passkeyContext(t)
			attempt, challenge := w.asks(ctx, t, tc.session)
			says := passkeyRight(challenge, passkeyAlice, 7)
			if tc.says != nil {
				tc.says(&says)
			}

			got, err := passkey{w.Service}.Check(ctx, attempt, identity.Answer{PasskeyJSON: tc.from.answers(t, says)})
			if tc.why != "" {
				passkeyNoGood(t, err)
				why, _ := w.why(t)
				assert.Equal(t, tc.why, why)
				return
			}
			require.NoError(t, err)
			assert.Empty(t, book.used, "a check writes nothing")
			require.NoError(t, got.Spend(ctx))
			assert.Equal(t, []passkeyUse{{credentialID: device.credential(), signCount: 7}}, book.used)
			got.Spend = nil
			assert.Equal(t, identity.Proven{
				Way: identity.WayPasskey, UserID: passkeyAlice, CredentialID: device.credential(), TwoSteps: tc.steps,
			}, got, "it proves the account and no name")
		})
	}

	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		w, ctx := newPasskeyWorld(&passkeyBook{}), passkeyContext(t)
		attempt, _ := w.asks(ctx, t, "")
		_, err := passkey{w.Service}.Check(ctx, attempt, identity.Answer{})
		passkeyNoGood(t, err)
	})
	t.Run("a proof that asked for no passkey", func(t *testing.T) {
		t.Parallel()
		w := newPasskeyWorld(&passkeyBook{kept: []identity.PasskeyCredRecord{device.record(t, passkeyAlice)}})
		answer := device.answers(t, passkeyRight("", passkeyAlice, 7))
		_, err := passkey{w.Service}.Check(passkeyContext(t), identity.ProofAttempt{}, identity.Answer{PasskeyJSON: answer})
		passkeyNoGood(t, err)
	})
}

func TestPasskeyCheckRefusesACopy(t *testing.T) {
	t.Parallel()
	device := newPasskeyDevice(t)

	for _, tc := range []struct {
		name    string
		kept    int64
		says    uint32
		refused bool
	}{
		{name: "it went on", kept: 7, says: 8},
		{name: "it went back", kept: 7, says: 6, refused: true},
		{name: "it stood still", kept: 7, says: 7, refused: true},
		{name: "it stopped counting", kept: 7, says: 0, refused: true},
		{name: "it always says 0", kept: 0, says: 0},
		{name: "it began to count", kept: 0, says: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := device.record(t, passkeyAlice)
			rec.SignCount = tc.kept
			w, ctx := newPasskeyWorld(&passkeyBook{kept: []identity.PasskeyCredRecord{rec}}), passkeyContext(t)
			attempt, challenge := w.asks(ctx, t, "")

			answer := identity.Answer{PasskeyJSON: device.answers(t, passkeyRight(challenge, passkeyAlice, tc.says))}
			_, err := passkey{w.Service}.Check(ctx, attempt, answer)
			if !tc.refused {
				require.NoError(t, err)
				return
			}
			passkeyNoGood(t, err)
			why, level := w.why(t)
			assert.Equal(t, "the answer does not hold", why)
			assert.Equal(t, zapcore.WarnLevel, level, "somebody may have a copy")
		})
	}
}

func TestPasskeySpendTwiceAtOnce(t *testing.T) {
	t.Parallel()
	h, ctx := newPasskeyHome(t)
	device := h.has(ctx, t, h.alice, false)

	// Two proofs with a challenge each, and two answers that say the same count: one of them is from a copy.
	answered := func() identity.Proven {
		attempt, challenge := h.asks(ctx, t, "")
		answer := identity.Answer{PasskeyJSON: device.answers(t, passkeyRight(challenge, h.alice, 5))}
		got, err := passkey{h.Service}.Check(ctx, attempt, answer)
		require.NoError(t, err)
		return got
	}
	one, other := answered(), answered()

	passkeyOnce(t, h.together(ctx, one.Spend, other.Spend))
	assert.Equal(t, int64(5), h.row(ctx, t, device).SignCount)
	why, level := h.why(t)
	assert.Equal(t, "another answer moved the counter first", why)
	assert.Equal(t, zapcore.WarnLevel, level)
}

func TestAsserted(t *testing.T) {
	t.Parallel()
	device := newPasskeyDevice(t)
	challenge := passkeyText([]byte("a challenge of 16 bytes or more"))
	whole := passkeyTouched | passkeyHolderSeen

	for _, tc := range []struct {
		name     string
		kept     func(*identity.PasskeyCredRecord)
		says     func(*passkeySays)
		answer   string // instead of what the device says
		of       string
		verified bool
		why      string // empty where the answer holds
		level    zapcore.Level
		want     assertion
		backedUp bool
	}{
		{name: "it holds", want: assertion{Verified: true}},
		{name: "it holds for the account that has to answer", of: passkeyAlice, verified: true, want: assertion{Verified: true}},
		{name: "it holds without a check of the holder", says: func(s *passkeySays) { s.flags = passkeyTouched }},
		{
			name: "one that may approve", kept: func(rec *identity.PasskeyCredRecord) { rec.ReauthenticationEligible = true },
			want: assertion{Verified: true, Approves: true},
		},
		{name: "unknown", kept: func(rec *identity.PasskeyCredRecord) { rec.CredentialID = "b3RoZXI" }, why: "the passkey is not known"},
		{name: "another account's", of: passkeyBob, why: "the passkey is of another account"},
		{
			name: "a kept counter below 0", kept: func(rec *identity.PasskeyCredRecord) { rec.SignCount = -1 },
			why: "the passkey is not kept as one that can answer", level: zapcore.WarnLevel,
		},
		{
			name: "a kept counter over 32 bits", kept: func(rec *identity.PasskeyCredRecord) { rec.SignCount = math.MaxUint32 + 1 },
			why: "the passkey is not kept as one that can answer", level: zapcore.WarnLevel,
		},
		{
			name: "a synced passkey", kept: func(rec *identity.PasskeyCredRecord) { rec.BackupEligible = true },
			says: func(s *passkeySays) { s.flags = whole | passkeySynced | passkeyBackedUp },
			want: assertion{Verified: true}, backedUp: true,
		},
		{
			name: "a synced passkey kept without its flags",
			says: func(s *passkeySays) { s.flags = whole | passkeySynced | passkeyBackedUp }, why: "the answer does not hold",
		},
		{
			name: "no check of the holder where one is asked for", verified: true,
			says: func(s *passkeySays) { s.flags = passkeyTouched }, why: "the answer does not hold",
		},
		{name: "another site's page", says: func(s *passkeySays) { s.page = "https://other.example" }, why: "the answer does not hold"},
		{name: "another site's passkey", says: func(s *passkeySays) { s.site = "other.example" }, why: "the answer does not hold"},
		{name: "not JSON", answer: "yes", why: "the answer cannot be read"},
		{name: "an id the database takes for no text", answer: `{"id":"YWxp\u0000Y2U"}`, why: "the answer cannot be read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec, says, answer := device.record(t, passkeyAlice), passkeyRight(challenge, passkeyAlice, 7), tc.answer
			if tc.kept != nil {
				tc.kept(&rec)
			}
			if tc.says != nil {
				tc.says(&says)
			}
			if answer == "" {
				answer = device.answers(t, says)
			}
			book := &passkeyBook{kept: []identity.PasskeyCredRecord{rec}}
			w, ctx := newPasskeyWorld(book), passkeyContext(t)

			got, err := w.asserted(ctx, answer, challenge, tc.of, tc.verified)
			if tc.why != "" {
				passkeyNoGood(t, err)
				why, level := w.why(t)
				assert.Equal(t, tc.why, why)
				assert.Equal(t, tc.level, level)
				return
			}
			require.NoError(t, err)
			require.NoError(t, got.spend(ctx))
			assert.Equal(t, []passkeyUse{{device.credential(), 7, tc.backedUp}}, book.used)
			got.spend = nil
			tc.want.UserID, tc.want.CredentialID = passkeyAlice, device.credential()
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("the passkey cannot be read", func(t *testing.T) {
		t.Parallel()
		w := newPasskeyWorld(&passkeyBook{err: errPasskeysDown})
		_, err := w.asserted(passkeyContext(t), device.answers(t, passkeyRight(challenge, passkeyAlice, 7)), challenge, "", false)
		require.ErrorIs(t, err, errPasskeysDown)
	})
	t.Run("the counter cannot be written", func(t *testing.T) {
		t.Parallel()
		book := &passkeyBook{kept: []identity.PasskeyCredRecord{device.record(t, passkeyAlice)}}
		w, ctx := newPasskeyWorld(book), passkeyContext(t)
		got, err := w.asserted(ctx, device.answers(t, passkeyRight(challenge, passkeyAlice, 7)), challenge, "", false)
		require.NoError(t, err)
		book.err = errPasskeysDown
		require.ErrorIs(t, got.spend(ctx), errPasskeysDown)
	})
}

func TestAssertedLogsNoCredential(t *testing.T) {
	t.Parallel()
	device := newPasskeyDevice(t)
	challenge := passkeyText([]byte("a challenge of 16 bytes or more"))
	rec := device.record(t, passkeyAlice)
	rec.SignCount = 9
	right := device.answers(t, passkeyRight(challenge, passkeyAlice, 10))
	book := &passkeyBook{kept: []identity.PasskeyCredRecord{rec}}
	w, ctx := newPasskeyWorld(book), passkeyContext(t)

	refused := 0
	for _, answer := range []string{
		right[:len(right)-1],
		fmt.Sprintf(`{"id":%q}`, device.credential()),
		device.answers(t, passkeyRight(challenge, passkeyAlice, 9)),
		device.answers(t, passkeyRight(challenge, passkeyBob, 10)),
		device.answers(t, passkeyRight(passkeyText([]byte("a challenge of another proof")), passkeyAlice, 10)),
		newPasskeyDevice(t).answers(t, passkeyRight(challenge, passkeyAlice, 10)),
	} {
		_, err := w.asserted(ctx, answer, challenge, "", false)
		passkeyNoGood(t, err)
		refused++
	}
	_, err := w.asserted(ctx, right, challenge, passkeyBob, false)
	passkeyNoGood(t, err)
	refused++

	lines := w.logs.All()
	require.Len(t, lines, refused, "one line for each")
	for _, line := range lines {
		said := fmt.Sprint(line.Message, line.ContextMap())
		assert.NotContains(t, said, device.credential())
		assert.NotContains(t, said, challenge)
		assert.NotContains(t, said, "clientDataJSON")
		assert.Contains(t, said, "project-1")
	}
	assert.Equal(t, rec.NodeID, lines[len(lines)-1].ContextMap()["passkey_id"], "the row is named in its place")
}

func TestCredentialOf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, answer, want string // want is empty where it is refused
	}{
		{name: "its id", answer: `{"id":"YWxpY2U","rawId":"Ym9i"}`, want: "YWxpY2U"},
		{name: "its raw id alone", answer: `{"rawId":"Ym9i"}`, want: "Ym9i"},
		{name: "padded", answer: `{"id":"Ym9iYQ=="}`, want: "Ym9iYQ"},
		{name: "none", answer: `{}`},
		{name: "a NUL in it", answer: `{"id":"YWxp\u0000Y2U"}`},
		{name: "in another alphabet", answer: `{"id":"+/+/"}`},
		{name: "not JSON", answer: `YWxpY2U`},
		{name: "empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := credentialOf(tc.answer)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.want == "", err != nil)
		})
	}
}

func TestReadable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*identity.PasskeyCredRecord)
		want   bool
	}{
		{name: "0", change: func(*identity.PasskeyCredRecord) {}, want: true},
		{name: "the largest", change: func(rec *identity.PasskeyCredRecord) { rec.SignCount = math.MaxUint32 }, want: true},
		{name: "one more", change: func(rec *identity.PasskeyCredRecord) { rec.SignCount = math.MaxUint32 + 1 }},
		{name: "below 0", change: func(rec *identity.PasskeyCredRecord) { rec.SignCount = -1 }},
		{name: "no key", change: func(rec *identity.PasskeyCredRecord) { rec.PublicKey = "" }},
		{name: "no account", change: func(rec *identity.PasskeyCredRecord) { rec.UserID = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rec := identity.PasskeyCredRecord{UserID: passkeyAlice, PublicKey: "a2V5"}
			tc.change(&rec)
			assert.Equal(t, tc.want, readable(&rec))
		})
	}
}

func TestParty(t *testing.T) {
	t.Parallel()
	own := Party{ID: passkeySite, Name: "Acme", Origins: []string{passkeyPage}}
	server := Party{ID: "example.com", Name: "Example", Origins: []string{"https://example.com"}}

	for _, tc := range []struct {
		name  string
		set   PartySettings
		host  string
		want  string // the site of the relying party, or empty where there is none
		level zapcore.Level
		why   string
	}{
		{name: "its own", set: PartySettings{Source: FromProject, Own: own, Host: server}, want: passkeySite},
		{name: "the server's", set: PartySettings{Source: FromHost, Own: own, Host: server}, want: "example.com"},
		{
			name: "none", set: PartySettings{Source: FromNone, Own: own, Host: server},
			level: zapcore.DebugLevel, why: "the project has no passkeys",
		},
		{
			name: "never set up", set: PartySettings{Source: FromProject, Host: server},
			level: zapcore.DebugLevel, why: "the relying party is not complete",
		},
		{
			name: "a setting with a fault", set: PartySettings{Source: FromProject, Own: own, OwnFault: "its domain is not verified"},
			level: zapcore.WarnLevel, why: "its domain is not verified",
		},
		{
			name: "a host the server does not have", set: PartySettings{Source: FromHost, Hosts: map[string]Party{"example.com": server}},
			host: "acme.example", level: zapcore.WarnLevel, why: "the server has no relying party for this host",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newPasskeyWorld(&passkeyBook{})
			w.sites.set, w.sites.host = tc.set, tc.host

			party, err := w.party(passkeyContext(t))
			if tc.want != "" {
				require.NoError(t, err)
				options, _, err := party.BeginAuthentication(nil)
				require.NoError(t, err)
				assert.Equal(t, tc.want, readPasskeyOptions(t, options).RPID)
				assert.Zero(t, w.logs.Len())
				return
			}
			passkeyRefused(t, err, connect.CodeUnavailable, refusal.PasskeysUnavailable)
			lines := w.logs.FilterMessage("passkeys_unavailable").All()
			require.Len(t, lines, 1)
			assert.Equal(t, tc.level, lines[0].Level)
			assert.Equal(t, map[string]any{"project_id": "project-1", "why": tc.why, "host": tc.host}, lines[0].ContextMap())
		})
	}

	t.Run("a setting that does not hold", func(t *testing.T) {
		t.Parallel()
		w := newPasskeyWorld(&passkeyBook{})
		w.sites.set.Own.ID = "https://acme.example"
		_, err := w.party(passkeyContext(t))
		passkeyRefused(t, err, connect.CodeUnavailable, refusal.PasskeysUnavailable)
		lines := w.logs.All()
		require.Len(t, lines, 1)
		assert.Equal(t, zapcore.WarnLevel, lines[0].Level)
		assert.NotEmpty(t, lines[0].ContextMap()["why"])
	})
	t.Run("a host as long as a caller likes", func(t *testing.T) {
		t.Parallel()
		w := newPasskeyWorld(&passkeyBook{})
		w.sites.set, w.sites.host = PartySettings{Source: FromNone}, strings.Repeat("a", 10*origin.MaxDNSNameLen)
		_, err := w.party(passkeyContext(t))
		passkeyRefused(t, err, connect.CodeUnavailable, refusal.PasskeysUnavailable)
		lines := w.logs.All()
		require.Len(t, lines, 1)
		assert.Equal(t, strings.Repeat("a", origin.MaxDNSNameLen), lines[0].ContextMap()["host"])
	})
	t.Run("the settings cannot be read", func(t *testing.T) {
		t.Parallel()
		w := newPasskeyWorld(&passkeyBook{})
		w.sites.err = errPasskeysDown
		_, err := w.party(passkeyContext(t))
		require.ErrorIs(t, err, errPasskeysDown)
	})
}
