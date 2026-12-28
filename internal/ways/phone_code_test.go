package ways

import (
	"cmp"
	"encoding/json"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestPhoneCodeAsk(t *testing.T) {
	t.Parallel()

	const alice, bob = "account-alice", "account-bob"
	world := func() *codesWorld {
		w := newCodesWorld()
		w.names.held[alice] = []identity.Identifier{{
			UserID: alice, Kind: identity.KindEmail, Value: "alice@mail.example", Address: "alice@mail.example",
			IsMain: true, State: identity.IdentifierActive,
		}}
		w.accounts.held["+15550101"] = identity.Identifier{UserID: bob, State: identity.IdentifierActive}
		return w
	}

	t.Run("each use has its message", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]struct {
			use    string
			caller identity.Caller
			st     identity.Start
			to     string
			kind   string
		}{
			"signing in": {
				identity.ProofSignIn,
				identity.Caller{},
				identity.Start{Address: "+1 555 0101"},
				"+15550101", "sign_in_code_text",
			},
			"a second step": {
				identity.ProofSignIn,
				identity.Caller{},
				identity.Start{Address: "+15550101", IdentifierID: "identifier-2", AfterProofID: "attempt-0"},
				"+15550101", "sign_in_code_text",
			},
			"adding": {
				identity.ProofOneCall,
				identity.Caller{UserID: alice, SID: "session-1"},
				identity.Start{Address: "+1 555 0100"},
				codesNumber, "add_phone_code_text",
			},
			"merging": {
				identity.ProofOneCall,
				identity.Caller{UserID: alice, SID: "session-1"},
				identity.Start{Address: "+1 555 0101"},
				"+15550101", "merge_code_text",
			},
		} {
			w := world()
			c.st.Way, c.st.Language = identity.WayPhoneCode, "de"

			asked, err := w.ask(codesContext(t, c.caller), t, "attempt-1", c.use, c.st)
			require.NoError(t, err, name)

			made := w.teller.last(t)
			assert.Len(t, w.teller.made, 1, name)
			assert.Equal(t, c.kind, made.kind, name)
			assert.Equal(t, codesProject, made.about.ProjectID, name)
			assert.Equal(t, c.to, made.about.Typed, name)
			assert.Equal(t, "de", made.about.Language, name)
			assert.Equal(t, "600", made.about.Fields["expires_in"], name)
			assert.Empty(t, made.about.UserID, name)
			assert.Len(t, made.secret, 1, name)
			assert.Regexp(t, `^[0-9]{6}$`, made.secret["code"], name)

			assert.Equal(t, w.digest(ofCode, "attempt-1", made.secret["code"]), asked.Attempt.SecretSHA256, name)
			require.NotNil(t, asked.Sent, name)
			assert.Equal(t, "+15550199", asked.Sent.From, name)
			assert.Zero(t, w.logs.Len(), name)
		}
	})

	t.Run("an address to come back to changes nothing", func(t *testing.T) {
		t.Parallel()
		w := world()

		_, err := w.ask(codesContext(t, identity.Caller{}), t, "attempt-1", identity.ProofSignIn, identity.Start{
			Way: identity.WayPhoneCode, Address: codesNumber, RedirectURI: "https://elsewhere.example.com",
		})
		require.NoError(t, err)

		made := w.teller.last(t)
		assert.Equal(t, map[string]string{"expires_in": "600"}, made.about.Fields)
		assert.NotContains(t, made.secret, "link")
	})

	t.Run("no channel took it", func(t *testing.T) {
		t.Parallel()
		w := world()
		w.teller.err = identity.Refuse(connect.CodeUnavailable, refusal.RelayRefused, "The carrier did not take "+codesNumber+".")

		asked, err := w.ask(codesContext(t, identity.Caller{}), t, "attempt-1", identity.ProofSignIn, identity.Start{
			Way: identity.WayPhoneCode, Address: codesNumber,
		})

		refused := codesRefusal(t, err)
		assert.Equal(t, connect.CodeUnavailable, refused.Code)
		assert.Equal(t, refusal.RelayRefused, refused.Reason)
		assert.Equal(t, "A text cannot be sent just now.", refused.Say)
		assert.Zero(t, asked)
		require.Equal(t, 1, w.logs.Len())
		assert.Equal(t, map[string]any{"way": identity.WayPhoneCode, "attempt_id": "attempt-1"}, w.logs.All()[0].ContextMap())
	})

	t.Run("a fault stays one", func(t *testing.T) {
		t.Parallel()
		w := world()
		w.teller.err = fmt.Errorf("writing the message: %w", errCodesDown)

		_, err := w.ask(codesContext(t, identity.Caller{}), t, "attempt-1", identity.ProofSignIn, identity.Start{
			Way: identity.WayPhoneCode, Address: codesNumber,
		})

		require.ErrorIs(t, err, errCodesDown)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
	})

	t.Run("nothing is sent where something cannot be read", func(t *testing.T) {
		t.Parallel()
		for name, breaks := range map[string]func(*codesWorld){
			"the names":              func(w *codesWorld) { w.names.err = errCodesDown },
			"the project's channels": func(w *codesWorld) { w.senders.err = errCodesDown },
			"the holder":             func(w *codesWorld) { w.accounts.err = errCodesDown },
		} {
			w := world()
			ctx := codesContext(t, identity.Caller{UserID: alice, SID: "session-1"})
			st := identity.Start{Way: identity.WayPhoneCode, Address: codesNumber}
			a := w.attempt(ctx, t, "attempt-1", identity.ProofOneCall, st)
			breaks(w)

			_, err := phoneCode{w.Service}.Ask(ctx, a, st)

			require.ErrorIs(t, err, errCodesDown, name)
			assert.NotContains(t, err.Error(), "555", name)
			assert.Empty(t, w.teller.made, name)
		}
	})
}

func TestPhoneCodeKeepsNoSecret(t *testing.T) {
	t.Parallel()

	w := newCodesWorld()
	asked, err := w.ask(codesContext(t, identity.Caller{}), t, "attempt-1", identity.ProofSignIn, identity.Start{
		Way: identity.WayPhoneCode, Address: codesNumber,
	})
	require.NoError(t, err)

	// Without the times and the numbers, in which any six digits may turn up.
	challenge, err := kept[codeChallenge](asked.Attempt)
	require.NoError(t, err)
	assert.Equal(t, codeChallenge{Address: codesNumber}, challenge)
	left, err := json.Marshal(asked.Attempt.SecretSHA256)
	require.NoError(t, err)
	code := w.teller.last(t).secret["code"]
	assert.NotContains(t, string(left), code)
	assert.Equal(t, identity.CodeSent{Shown: codesNumber, Digits: 6, From: "+15550199"}, *asked.Sent)
	assert.Zero(t, w.logs.Len())
}

func TestPhoneCodeProvesWhatTheAttemptKept(t *testing.T) {
	t.Parallel()

	w := newCodesWorld()
	w.names.digests = true
	ctx := codesContext(t, identity.Caller{})
	asked, err := w.ask(ctx, t, "attempt-1", identity.ProofSignIn, identity.Start{
		Way: identity.WayPhoneCode, Address: codesNumber,
	})
	require.NoError(t, err)
	made := w.teller.last(t)
	assert.Equal(t, codesNumber, made.about.Typed, "the text still goes to the number")
	assert.NotContains(t, string(asked.Attempt.Challenge), codesNumber)

	w.names.oneKey = true // The key from before ends between the text and its code.
	proven, err := phoneCode{w.Service}.Check(ctx, asked.Attempt, identity.Answer{Code: made.secret["code"]})

	require.NoError(t, err)
	assert.Equal(t, []identity.Name{{
		Kind: identity.KindPhone, Value: codesDigest("new key", codesNumber), KeyVersion: 2,
		Before: codesDigest("old key", codesNumber),
	}}, proven.Names)
}

func TestPhoneCodeCheck(t *testing.T) {
	t.Parallel()

	w := newCodesWorld()
	ctx := codesContext(t, identity.Caller{})
	st := identity.Start{Way: identity.WayPhoneCode, Address: codesNumber}
	begin := func(id string) (identity.ProofAttempt, string) {
		asked, err := w.ask(ctx, t, id, identity.ProofSignIn, st)
		require.NoError(t, err)
		return asked.Attempt, w.teller.last(t).secret["code"]
	}

	attempt, code := begin("attempt-1")
	other, others := begin("attempt-2")
	unsent := w.attempt(ctx, t, "attempt-3", identity.ProofSignIn, st)

	for name, c := range map[string]struct {
		attempt identity.ProofAttempt
		answer  identity.Answer
		right   bool
	}{
		"the code":                              {attempt, identity.Answer{Code: code}, true},
		"the code with a hyphen":                {attempt, identity.Answer{Code: code[:3] + "-" + code[3:]}, true},
		"a wrong one":                           {attempt, identity.Answer{Code: codesOther(code)}, false},
		"that of another proof":                 {other, identity.Answer{Code: codesUnlike(code, others)}, false},
		"five digits":                           {attempt, identity.Answer{Code: code[:5]}, false},
		"empty":                                 {attempt, identity.Answer{}, false},
		"the code as a link's secret":           {attempt, identity.Answer{LinkSecret: code}, false},
		"a code for a proof that sent nothing":  {unsent, identity.Answer{Code: code}, false},
		"nothing for a proof that sent nothing": {unsent, identity.Answer{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			proven, err := phoneCode{w.Service}.Check(ctx, c.attempt, c.answer)
			if !c.right {
				assert.Equal(t, refuse(refusal.CodeWrong), err)
				assert.Zero(t, proven)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, identity.Proven{
				Way:   identity.WayPhoneCode,
				Names: []identity.Name{{Kind: identity.KindPhone, Value: codesNumber, Address: codesNumber}},
			}, proven, "a name, and nobody's account")
		})
	}

	t.Run("a challenge that cannot be read is a fault", func(t *testing.T) {
		t.Parallel()
		broken := attempt
		broken.Challenge = json.RawMessage(`{"way":"another"}`)

		_, err := phoneCode{w.Service}.Check(ctx, broken, identity.Answer{Code: code})

		require.Error(t, err)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
	})
}

func TestTexted(t *testing.T) {
	t.Parallel()

	sms := Channel{Name: "sms", Whose: FromProject, From: "+15550199"}
	app := Channel{Name: "message", Whose: FromHost, From: "+15550198"}

	for name, c := range map[string]struct {
		number   string
		codes    []string
		channels []Channel
		textName string
		from     string
		code     connect.Code
		reason   refusal.Reason
	}{
		"a country it texts":     {codes: []string{"+44", "+1"}, channels: []Channel{sms}, from: "+15550199"},
		"one it does not":        {codes: []string{"+44"}, channels: []Channel{sms}, code: connect.CodeFailedPrecondition, reason: refusal.PhoneCountryNotAllowed},
		"no list of countries":   {channels: []Channel{sms}, from: "+15550199"},
		"no channel":             {code: connect.CodeUnavailable, reason: refusal.WayUnavailable},
		"a name for texts":       {number: "+4915550100", channels: []Channel{sms}, textName: "Acme", from: "Acme"},
		"no name in a country":   {channels: []Channel{sms}, textName: "Acme", from: "+15550199"},
		"two channels":           {channels: []Channel{app, sms}, from: "+15550198"},
		"a country, no channel":  {codes: []string{"+44"}, code: connect.CodeFailedPrecondition, reason: refusal.PhoneCountryNotAllowed},
		"the two the other way":  {channels: []Channel{sms, app}, from: "+15550199"},
		"a name on two channels": {number: "+4915550100", channels: []Channel{sms, app}, textName: "Acme", from: "Acme"},
		"an app shows its own":   {number: "+4915550100", channels: []Channel{app, sms}, textName: "Acme", from: "+15550198"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newCodesWorld()
			w.senders.codes, w.senders.channels = c.codes, c.channels
			ctx := identity.WithProject(t.Context(), identity.Project{ID: codesProject, Look: identity.ProjectLook{TextName: c.textName}})
			number := cmp.Or(c.number, codesNumber)
			n := identity.Name{Kind: identity.KindPhone, Value: number, Address: number}

			got, err := w.texted(ctx, identity.Start{Address: "+1 555 0100"}, n)

			if c.reason == "" {
				require.NoError(t, err)
				assert.Equal(t, identity.CodeSent{Shown: "+1 555 0100", Digits: 6, From: c.from}, got)
				return
			}
			refused := codesRefusal(t, err)
			assert.Equal(t, c.code, refused.Code)
			assert.Equal(t, c.reason, refused.Reason)
			assert.Zero(t, got)
		})
	}
}

func TestCallable(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		number string
		codes  []string
		want   bool
	}{
		"no list":                          {codesNumber, nil, true},
		"the country":                      {codesNumber, []string{"+1"}, true},
		"one of several":                   {codesNumber, []string{"+44", "+1"}, true},
		"another":                          {codesNumber, []string{"+44"}, false},
		"a code that only begins like it":  {"+4915550100", []string{"+44"}, false},
		"a shorter code that was listed":   {"+4415550100", []string{"+4"}, true},
		"a longer code than the country's": {"+4415550100", []string{"+441"}, true},
		"a number that is only a code":     {"+1", []string{"+1"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, callable(c.number, c.codes))
		})
	}
}
