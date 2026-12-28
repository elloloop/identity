package ways

import (
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestEmailCodeAsk(t *testing.T) {
	t.Parallel()

	const alice, bob = "account-alice", "account-bob"
	world := func() *codesWorld {
		w := newCodesWorld()
		// Her main address is her own, and the session came in by the one a company gave her.
		w.names.held[alice] = []identity.Identifier{
			{
				ID: "address-own", UserID: alice, Kind: identity.KindEmail, Value: "alice@mail.example", Address: "alice@mail.example",
				IsMain: true, State: identity.IdentifierActive,
			},
			{
				ID: "address-work", UserID: alice, Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example",
				State: identity.IdentifierActive,
			},
		}
		w.proved.of["session-1"] = []identity.SessionProof{{SID: "session-1", Way: identity.WayEmailCode, IdentifierID: "address-work"}}
		w.proved.of["session-2"] = []identity.SessionProof{{SID: "session-2", Way: identity.WayPasskey, CredentialID: "passkey-1"}}
		w.accounts.held["bob@acme.example"] = identity.Identifier{UserID: bob, State: identity.IdentifierActive}
		return w
	}

	t.Run("each use has its message", func(t *testing.T) {
		t.Parallel()
		shown := identity.Hidden(identity.KindEmail, "alice@acme.example")
		for name, c := range map[string]struct {
			use     string
			caller  identity.Caller
			address string
			kind    string
			fields  map[string]string
		}{
			"signing in": {
				identity.ProofSignIn,
				identity.Caller{},
				"bob@acme.example",
				"sign_in_code",
				map[string]string{"expires_in": "600"},
			},
			"proving it is still them": {
				identity.ProofSession,
				identity.Caller{UserID: alice, SID: "session-1"},
				"alice@mail.example",
				"sign_in_code",
				map[string]string{"expires_in": "600"},
			},
			"adding": {
				identity.ProofOneCall,
				identity.Caller{UserID: alice, SID: "session-1"},
				"new@acme.example",
				"add_address_code",
				map[string]string{"expires_in": "600", "account": shown},
			},
			"merging": {
				identity.ProofOneCall,
				identity.Caller{UserID: alice, SID: "session-1"},
				"bob@acme.example",
				"merge_code",
				map[string]string{"expires_in": "600", "account": shown},
			},
			"adding, after a passkey": {
				identity.ProofOneCall,
				identity.Caller{UserID: alice, SID: "session-2"},
				"new@acme.example",
				"add_address_code",
				map[string]string{"expires_in": "600"},
			},
			"merging, after a passkey": {
				identity.ProofOneCall,
				identity.Caller{UserID: alice, SID: "session-2"},
				"bob@acme.example",
				"merge_code",
				map[string]string{"expires_in": "600"},
			},
		} {
			w := world()
			ctx := codesContext(t, c.caller)

			asked, err := w.ask(ctx, t, "attempt-1", c.use, identity.Start{
				Way: identity.WayEmailCode, Address: c.address, Language: "de",
			})
			require.NoError(t, err, name)

			made := w.teller.last(t)
			assert.Len(t, w.teller.made, 1, name)
			assert.Equal(t, c.kind, made.kind, name)
			assert.Equal(t, identity.Told{
				ProjectID: codesProject, Typed: c.address, Language: "de", Fields: c.fields,
			}, made.about, name)
			assert.Len(t, made.secret, 1, name)
			assert.Regexp(t, `^[0-9]{6}$`, made.secret["code"], name)

			assert.Equal(t, w.digest(ofCode, "attempt-1", made.secret["code"]), asked.Attempt.SecretSHA256, name)
			require.NotNil(t, asked.Sent, name)
			assert.Equal(t, codesFrom, asked.Sent.From, name)
			assert.Zero(t, w.logs.Len(), name)
		}
	})

	t.Run("a link comes with an address to come back to", func(t *testing.T) {
		t.Parallel()
		w := world()

		asked, err := w.ask(codesContext(t, identity.Caller{}), t, "attempt-1", identity.ProofSignIn, identity.Start{
			Way: identity.WayEmailCode, Address: "alice@mail.example", RedirectURI: codesReturn,
		})
		require.NoError(t, err)

		made := w.teller.last(t)
		assert.Equal(t, map[string]string{"expires_in": "600", "redirect": codesReturn}, made.about.Fields)
		assert.Len(t, made.secret, 2)
		challenge, err := kept[codeChallenge](asked.Attempt)
		require.NoError(t, err)
		assert.Equal(t, w.digest(ofLink, "attempt-1", made.secret["link"]), challenge.Link)
		assert.NotEqual(t, challenge.Link, asked.Attempt.SecretSHA256)
	})

	t.Run("a link comes for an older page", func(t *testing.T) {
		t.Parallel()
		w := world()

		_, err := w.ask(codesContext(t, identity.Caller{}), t, "attempt-1", identity.ProofSignIn, identity.Start{
			Way: identity.WayEmailCode, Address: "alice@mail.example", Page: "verify-email",
		})
		require.NoError(t, err)

		made := w.teller.last(t)
		assert.Equal(t, map[string]string{"expires_in": "600", "page": "verify-email"}, made.about.Fields)
		assert.NotEmpty(t, made.secret["link"])
	})

	t.Run("a project without a page for links sends the code alone", func(t *testing.T) {
		t.Parallel()
		w := world()
		ctx := identity.WithProject(codesContext(t, identity.Caller{}), identity.Project{ID: codesProject})

		asked, err := w.ask(ctx, t, "attempt-1", identity.ProofSignIn, identity.Start{
			Way: identity.WayEmailCode, Address: "alice@mail.example", RedirectURI: codesReturn,
		})
		require.NoError(t, err)

		made := w.teller.last(t)
		assert.Equal(t, map[string]string{"expires_in": "600"}, made.about.Fields)
		assert.Len(t, made.secret, 1)
		challenge, err := kept[codeChallenge](asked.Attempt)
		require.NoError(t, err)
		assert.Empty(t, challenge.Link)
	})

	t.Run("a tag is left out where a host may not know it", func(t *testing.T) {
		t.Parallel()
		w := world()

		_, err := w.ask(codesContext(t, identity.Caller{}), t, "attempt-1", identity.ProofSignIn, identity.Start{
			Way: identity.WayEmailCode, Address: "alice+news@mail.example",
		})
		require.NoError(t, err)

		assert.Equal(t, "alice@mail.example", w.teller.last(t).about.Typed)
	})

	t.Run("the company of the address is shown", func(t *testing.T) {
		t.Parallel()
		w := world()
		w.rules.tenants["acme.example"] = "tenant-acme"

		_, err := w.ask(codesContext(t, identity.Caller{}), t, "attempt-1", identity.ProofSignIn, identity.Start{
			Way: identity.WayEmailCode, Address: "bob@acme.example", TenantID: "tenant-acme",
		})
		require.NoError(t, err)

		assert.Equal(t, "tenant-acme", w.teller.last(t).about.TenantID)
	})

	for name, refused := range map[string]*identity.Refusal{
		"an address that mail comes back from": identity.Refuse(connect.CodeFailedPrecondition, refusal.AddressUnreachable, "No mail reaches this address."),
		"a relay that refuses":                 identity.Refuse(connect.CodeUnavailable, refusal.RelayRefused, "The mail could not be sent."),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := world()
			w.teller.err = refused

			asked, err := w.ask(codesContext(t, identity.Caller{}), t, "attempt-1", identity.ProofSignIn, identity.Start{
				Way: identity.WayEmailCode, Address: "alice@mail.example",
			})

			assert.Same(t, refused, codesRefusal(t, err), "it comes back as it is")
			assert.Zero(t, asked, "there is nothing to answer")
			require.Equal(t, 1, w.logs.Len())
			line := w.logs.All()[0]
			assert.Equal(t, "code_not_sent", line.Message)
			assert.Equal(t, map[string]any{"way": identity.WayEmailCode, "attempt_id": "attempt-1"}, line.ContextMap())
		})
	}

	t.Run("nothing is sent where something cannot be read", func(t *testing.T) {
		t.Parallel()
		for name, breaks := range map[string]func(*codesWorld){
			"the names":              func(w *codesWorld) { w.names.err = errCodesDown },
			"the addresses to go to": func(w *codesWorld) { w.returns.err = errCodesDown },
			"the project's sender":   func(w *codesWorld) { w.mail.err = errCodesDown },
			"the holder":             func(w *codesWorld) { w.accounts.err = errCodesDown },
			"the session's proofs":   func(w *codesWorld) { w.proved.err = errCodesDown },
			"the domain":             func(w *codesWorld) { w.rules.err = errCodesDown },
		} {
			w := world()
			ctx := codesContext(t, identity.Caller{UserID: alice, SID: "session-1"})
			st := identity.Start{
				Way: identity.WayEmailCode, Address: "bob@acme.example", RedirectURI: codesReturn, TenantID: "tenant-acme",
			}
			a := w.attempt(ctx, t, "attempt-1", identity.ProofOneCall, st)
			breaks(w)

			_, err := emailCode{w.Service}.Ask(ctx, a, st)

			require.ErrorIs(t, err, errCodesDown, name)
			assert.NotContains(t, err.Error(), "bob", name)
			assert.Empty(t, w.teller.made, name)
		}
	})
}

func TestEmailCodeKeepsNoSecret(t *testing.T) {
	t.Parallel()

	w := newCodesWorld()
	asked, err := w.ask(codesContext(t, identity.Caller{}), t, "attempt-1", identity.ProofSignIn, identity.Start{
		Way: identity.WayEmailCode, Address: "alice@acme.example", RedirectURI: codesReturn,
	})
	require.NoError(t, err)

	// Without the times, in which any six digits may turn up.
	asked.Attempt.CreatedAtMs, asked.Attempt.ExpiresAtMs = 0, 0
	left, err := json.Marshal(asked)
	require.NoError(t, err)
	secret := w.teller.last(t).secret
	assert.NotContains(t, string(left), secret["code"])
	assert.NotContains(t, string(left), secret["link"])
	assert.Zero(t, w.logs.Len())
}

func TestEmailCodeKeepsNoAddressWhereNoneIsKept(t *testing.T) {
	t.Parallel()

	digest := codesDigest("new key", "alice@acme.example")
	for name, c := range map[string]struct {
		oneKey bool
		before string
	}{
		"while the key from before lives": {before: codesDigest("old key", "alice@acme.example")},
		"after it is over":                {oneKey: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newCodesWorld()
			w.names.digests, w.names.oneKey = true, c.oneKey
			ctx := codesContext(t, identity.Caller{})
			asked, err := w.ask(ctx, t, "attempt-1", identity.ProofSignIn, identity.Start{
				Way: identity.WayEmailCode, Address: "alice@acme.example",
			})
			require.NoError(t, err)

			made := w.teller.last(t)
			assert.Equal(t, "alice@acme.example", made.about.Typed, "the mail still goes to the address")
			assert.Equal(t, digest, asked.Attempt.Value)
			assert.NotContains(t, string(asked.Attempt.Challenge), "alice")

			w.names.oneKey = true // What the code proves is what the attempt kept, whatever became of the key meanwhile.
			proven, err := emailCode{w.Service}.Check(ctx, asked.Attempt, identity.Answer{Code: made.secret["code"]})
			require.NoError(t, err)
			assert.Equal(t, []identity.Name{{
				Kind: identity.KindEmail, Value: digest, Domain: "acme.example", KeyVersion: 2, Before: c.before,
			}}, proven.Names, "with the key its digest was made with")
		})
	}
}

func TestEmailCodeCheck(t *testing.T) {
	t.Parallel()

	w := newCodesWorld()
	ctx := codesContext(t, identity.Caller{})
	st := identity.Start{Way: identity.WayEmailCode, Address: "Alice+News@Gmail.com", RedirectURI: codesReturn}
	begin := func(id string, st identity.Start) (identity.ProofAttempt, map[string]string) {
		asked, err := w.ask(ctx, t, id, identity.ProofSignIn, st)
		require.NoError(t, err)
		return asked.Attempt, w.teller.last(t).secret
	}

	attempt, secret := begin("attempt-1", st)
	other, others := begin("attempt-2", st)
	st.RedirectURI = ""
	plain, plains := begin("attempt-3", st)
	unsent := w.attempt(ctx, t, "attempt-4", identity.ProofSignIn, st)
	code := secret["code"]

	for name, c := range map[string]struct {
		attempt identity.ProofAttempt
		answer  identity.Answer
		right   bool
	}{
		"the code":                              {attempt, identity.Answer{Code: code}, true},
		"the code with a space":                 {attempt, identity.Answer{Code: code[:3] + " " + code[3:]}, true},
		"the link":                              {attempt, identity.Answer{LinkSecret: secret["link"]}, true},
		"a wrong code":                          {attempt, identity.Answer{Code: codesOther(code)}, false},
		"the code of another proof":             {other, identity.Answer{Code: codesUnlike(code, others["code"])}, false},
		"the link of another proof":             {other, identity.Answer{LinkSecret: secret["link"]}, false},
		"the link's secret as a code":           {attempt, identity.Answer{Code: secret["link"]}, false},
		"the code as the link's secret":         {attempt, identity.Answer{LinkSecret: code}, false},
		"a wrong link beside the right code":    {attempt, identity.Answer{Code: code, LinkSecret: others["link"]}, false},
		"a link where none was sent":            {plain, identity.Answer{LinkSecret: secret["link"]}, false},
		"the code where no link was sent":       {plain, identity.Answer{Code: plains["code"]}, true},
		"nothing":                               {attempt, identity.Answer{}, false},
		"a code for a proof that sent nothing":  {unsent, identity.Answer{Code: code}, false},
		"a link for a proof that sent nothing":  {unsent, identity.Answer{LinkSecret: secret["link"]}, false},
		"nothing for a proof that sent nothing": {unsent, identity.Answer{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			proven, err := emailCode{w.Service}.Check(ctx, c.attempt, c.answer)
			if !c.right {
				assert.Equal(t, refuse(refusal.CodeWrong), err)
				assert.Zero(t, proven)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, identity.Proven{
				Way: identity.WayEmailCode,
				Names: []identity.Name{{
					Kind: identity.KindEmail, Value: "alice@gmail.com", Address: "alice+news@gmail.com", Domain: "gmail.com",
				}},
			}, proven, "a name, and nobody's account")
		})
	}

	t.Run("a challenge that cannot be read is a fault", func(t *testing.T) {
		t.Parallel()
		broken := attempt
		broken.Challenge = json.RawMessage(`{"way":"another"}`)

		_, err := emailCode{w.Service}.Check(ctx, broken, identity.Answer{Code: code})

		require.Error(t, err)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
	})
}

func TestNamed(t *testing.T) {
	t.Parallel()

	ctx := codesContext(t, identity.Caller{})
	mail := identity.Start{Way: identity.WayEmailCode, Address: "Alice+News@Acme.example"}
	inFull := identity.Name{
		Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice+news@acme.example", Domain: "acme.example",
	}

	t.Run("an address with capitals and a tag", func(t *testing.T) {
		t.Parallel()
		w := newCodesWorld()
		send, keeps, err := w.named(ctx, w.attempt(ctx, t, "attempt-1", identity.ProofSignIn, mail), mail)
		require.NoError(t, err)
		assert.Equal(t, inFull, send)
		assert.Equal(t, inFull, keeps)
	})

	t.Run("a number with spaces", func(t *testing.T) {
		t.Parallel()
		w := newCodesWorld()
		text := identity.Start{Way: identity.WayPhoneCode, Address: "+1 555 0100"}
		send, keeps, err := w.named(ctx, w.attempt(ctx, t, "attempt-1", identity.ProofSignIn, text), text)
		require.NoError(t, err)
		want := identity.Name{Kind: identity.KindPhone, Value: codesNumber, Address: codesNumber}
		assert.Equal(t, want, send)
		assert.Equal(t, want, keeps)
	})

	t.Run("a project that keeps no such address", func(t *testing.T) {
		t.Parallel()
		w := newCodesWorld()
		w.names.digests = true
		send, keeps, err := w.named(ctx, w.attempt(ctx, t, "attempt-1", identity.ProofSignIn, mail), mail)
		require.NoError(t, err)
		assert.Equal(t, inFull, send)
		assert.Equal(t, identity.Name{
			Kind: identity.KindEmail, Value: codesDigest("new key", "alice@acme.example"), Domain: "acme.example", KeyVersion: 2,
			Before: codesDigest("old key", "alice@acme.example"),
		}, keeps)
	})

	t.Run("an attempt of another name", func(t *testing.T) {
		t.Parallel()
		w := newCodesWorld()
		a := w.attempt(ctx, t, "attempt-1", identity.ProofSignIn, identity.Start{Way: identity.WayEmailCode, Address: "bob@acme.example"})
		_, _, err := w.named(ctx, a, mail)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "attempt-1")
		assert.NotContains(t, err.Error(), "@")
	})

	t.Run("what is no name", func(t *testing.T) {
		t.Parallel()
		w := newCodesWorld()
		refused := identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "That is no address.")
		w.names.err = refused
		_, _, err := w.named(ctx, identity.ProofAttempt{ID: "attempt-1", Kind: identity.KindEmail}, mail)
		assert.Same(t, refused, codesRefusal(t, err))
	})
}

func TestMailed(t *testing.T) {
	t.Parallel()

	n := identity.Name{Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example"}
	sentFrom := func(address string) identity.CodeSent {
		return identity.CodeSent{Shown: "Alice@acme.example", Digits: 6, From: address}
	}

	for name, c := range map[string]struct {
		back   string
		mail   codesMail
		want   identity.CodeSent
		code   connect.Code
		reason refusal.Reason
	}{
		"no address to come back to":   {"", codesMail{address: codesFrom, whose: FromProject}, sentFrom(codesFrom), 0, ""},
		"one that is allowed":          {codesReturn, codesMail{address: codesFrom, whose: FromProject}, sentFrom(codesFrom), 0, ""},
		"one that is not":              {codesReturn + "/other", codesMail{address: codesFrom}, identity.CodeSent{}, connect.CodeInvalidArgument, refusal.ReturnNotAllowed},
		"the server's own sender":      {"", codesMail{address: "mail@example.com", whose: FromHost}, sentFrom("mail@example.com"), 0, ""},
		"a project that sends no mail": {"", codesMail{whose: FromNone}, identity.CodeSent{}, connect.CodeUnavailable, refusal.WayUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newCodesWorld()
			*w.mail = c.mail

			got, err := w.mailed(codesContext(t, identity.Caller{}), identity.Start{Address: "Alice@acme.example", RedirectURI: c.back}, n)

			assert.Equal(t, c.want, got)
			if c.reason == "" {
				require.NoError(t, err)
				return
			}
			refused := codesRefusal(t, err)
			assert.Equal(t, c.code, refused.Code)
			assert.Equal(t, c.reason, refused.Reason)
		})
	}

	t.Run("a session sees the address half hidden", func(t *testing.T) {
		t.Parallel()
		got, err := newCodesWorld().mailed(codesContext(t, identity.Caller{SID: "session-1"}), identity.Start{Address: "alice@acme.example"}, n)
		require.NoError(t, err)
		assert.Equal(t, identity.Hidden(identity.KindEmail, "alice@acme.example"), got.Shown)
	})
}

func TestMailbox(t *testing.T) {
	t.Parallel()

	for address, want := range map[string]string{
		"alice@acme.example":           "alice@acme.example",
		"Alice@Acme.example":           "Alice@Acme.example",
		"alice+news@acme.example":      "alice@acme.example",
		"a.lice@acme.example":          "a.lice@acme.example",
		"a.lice+news@gmail.com":        "a.lice+news@gmail.com",
		"a.lice+news@googlemail.com":   "a.lice+news@googlemail.com",
		"alice@bücher.example":         "alice@bücher.example",
		"alice+news@bücher.example":    "alice@xn--bcher-kva.example",
		"alice+news+more@acme.example": "alice@acme.example",
	} {
		assert.Equal(t, want, mailbox(identity.Name{Kind: identity.KindEmail, Address: address}), address)
	}
}

func TestSameMailbox(t *testing.T) {
	t.Parallel()

	for address, want := range map[string]bool{
		"alice@acme.example":        true,
		"Alice@Acme.example":        true,
		"a.lice@acme.example":       true,
		"alice+news@acme.example":   false,
		"alice+news@gmail.com":      true,
		"a.lice@gmail.com":          true,
		"alice+news@Googlemail.com": true,
		"+news@acme.example":        false,
		"+news@gmail.com":           false,
		"alice":                     false,
		"@acme.example":             false,
		"":                          false,
	} {
		assert.Equal(t, want, sameMailbox(address), address)
	}
}

func TestPurpose(t *testing.T) {
	t.Parallel()

	const alice, bob = "account-alice", "account-bob"
	mails := identity.Name{Kind: identity.KindEmail, Value: "a@acme.example", Address: "a@acme.example", Domain: "acme.example"}
	number := identity.Name{Kind: identity.KindPhone, Value: codesNumber, Address: codesNumber}
	holds := func(account, state string) *identity.Identifier {
		return &identity.Identifier{UserID: account, State: state}
	}

	for name, c := range map[string]struct {
		use    string
		n      identity.Name
		holder *identity.Identifier
		kind   string
	}{
		"signing in":                 {identity.ProofSignIn, mails, holds(bob, identity.IdentifierActive), "sign_in_code"},
		"signing in, a number":       {identity.ProofSignIn, number, holds(bob, identity.IdentifierActive), "sign_in_code_text"},
		"a session":                  {identity.ProofSession, mails, holds(alice, identity.IdentifierActive), "sign_in_code"},
		"a session, a number":        {identity.ProofSession, number, holds(alice, identity.IdentifierActive), "sign_in_code_text"},
		"nobody has it":              {identity.ProofOneCall, mails, nil, "add_address_code"},
		"nobody has it, a number":    {identity.ProofOneCall, number, nil, "add_phone_code_text"},
		"the caller has it":          {identity.ProofOneCall, mails, holds(alice, identity.IdentifierActive), "sign_in_code"},
		"the caller has it, number":  {identity.ProofOneCall, number, holds(alice, identity.IdentifierActive), "sign_in_code_text"},
		"another has it":             {identity.ProofOneCall, mails, holds(bob, identity.IdentifierActive), "merge_code"},
		"another has it, a number":   {identity.ProofOneCall, number, holds(bob, identity.IdentifierActive), "merge_code_text"},
		"another only claimed it":    {identity.ProofOneCall, mails, holds(bob, identity.IdentifierUnproved), "add_address_code"},
		"the caller only claimed it": {identity.ProofOneCall, mails, holds(alice, identity.IdentifierUnproved), "add_address_code"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newCodesWorld()
			if c.holder != nil {
				w.accounts.held[c.n.Value] = *c.holder
			}

			kind, err := w.purpose(codesContext(t, identity.Caller{UserID: alice, SID: "session-1"}), identity.ProofAttempt{Use: c.use}, c.n)

			require.NoError(t, err)
			assert.Equal(t, c.kind, kind)
		})
	}
}

func TestShownAccount(t *testing.T) {
	t.Parallel()

	const alice, sid = "account-alice", "session-1"
	// Her main address stands in every case, and only a session that came in by it may have it told to a mailbox.
	own := identity.Identifier{
		ID: "own", Kind: identity.KindEmail, Value: "alice@mail.example", Address: "alice@mail.example", Domain: "mail.example",
		IsMain: true, State: identity.IdentifierActive,
	}
	work := identity.Identifier{
		ID: "work", Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example",
		State: identity.IdentifierActive,
	}
	number := identity.Identifier{ID: "number", Kind: identity.KindPhone, Value: codesNumber, State: identity.IdentifierActive}
	username := identity.Identifier{ID: "username", Kind: identity.KindUsername, Value: "alice.smith", State: identity.IdentifierActive}
	digest := identity.Identifier{
		ID: "digest", Kind: identity.KindEmail, Value: codesDigest("new key", "alice@acme.example"), Domain: "acme.example",
		State: identity.IdentifierActive,
	}
	nameless := identity.Identifier{ID: "nameless", Kind: identity.KindProvider, Value: "1234", Source: "github", State: identity.IdentifierActive}
	provider := identity.Identifier{ID: "provider", Kind: identity.KindProvider, Value: "1234", Address: "alice@acme.example", State: identity.IdentifierActive}
	providerDigest := identity.Identifier{
		ID: "provider-digest", Kind: identity.KindProvider, Value: "1234", Address: digest.Value, Domain: "acme.example",
		State: identity.IdentifierActive,
	}
	claimed := work
	claimed.ID, claimed.State = "claimed", identity.IdentifierUnproved
	by := func(identifierID string) identity.SessionProof {
		return identity.SessionProof{SID: sid, Way: identity.WayEmailCode, IdentifierID: identifierID}
	}
	passkey := identity.SessionProof{SID: sid, Way: identity.WayPasskey, CredentialID: "passkey-1"}

	ofOwn, ofWork := identity.Hidden(identity.KindEmail, "alice@mail.example"), identity.Hidden(identity.KindEmail, "alice@acme.example")
	for name, c := range map[string]struct {
		held   []identity.Identifier
		proved []identity.SessionProof
		want   string
	}{
		"her own address":                     {[]identity.Identifier{own, work}, []identity.SessionProof{by("own")}, ofOwn},
		"a company's address":                 {[]identity.Identifier{own, work}, []identity.SessionProof{by("work")}, ofWork},
		"two, the one proved last":            {[]identity.Identifier{own, work}, []identity.SessionProof{by("own"), by("work")}, ofWork},
		"an address, then a passkey":          {[]identity.Identifier{own, work}, []identity.SessionProof{by("work"), passkey}, ofWork},
		"a number":                            {[]identity.Identifier{own, number}, []identity.SessionProof{by("number")}, identity.Hidden(identity.KindPhone, codesNumber)},
		"a username":                          {[]identity.Identifier{own, username}, []identity.SessionProof{by("username")}, identity.Hidden(identity.KindUsername, "alice.smith")},
		"a digest shows its domain":           {[]identity.Identifier{own, digest}, []identity.SessionProof{by("digest")}, "•••@acme.example"},
		"a provider's address":                {[]identity.Identifier{own, provider}, []identity.SessionProof{by("provider")}, ofWork},
		"a provider's address, a digest only": {[]identity.Identifier{own, providerDigest}, []identity.SessionProof{by("provider-digest")}, "•••@acme.example"},
		"a passkey":                           {[]identity.Identifier{own, work}, []identity.SessionProof{passkey}, ""},
		"a provider that names no address":    {[]identity.Identifier{own, nameless}, []identity.SessionProof{by("nameless")}, ""},
		"an address it lost since":            {[]identity.Identifier{own}, []identity.SessionProof{by("work")}, ""},
		"an address nobody proved":            {[]identity.Identifier{own, claimed}, []identity.SessionProof{by("claimed")}, ""},
		"nothing that is known":               {[]identity.Identifier{own, work}, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newCodesWorld()
			w.names.held[alice] = c.held
			w.proved.of[sid], w.proved.of["session-2"] = c.proved, []identity.SessionProof{by("own")}

			shown, err := w.shownAccount(codesContext(t, identity.Caller{UserID: alice, SID: sid}))

			require.NoError(t, err)
			assert.Equal(t, c.want, shown)
			assert.NotContains(t, shown, "alice")
		})
	}

	for name, breaks := range map[string]func(*codesWorld){
		"the accounts cannot be read": func(w *codesWorld) { w.names.err = errCodesDown },
		"the proofs cannot be read":   func(w *codesWorld) { w.proved.err = errCodesDown },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newCodesWorld()
			breaks(w)
			_, err := w.shownAccount(codesContext(t, identity.Caller{UserID: alice, SID: sid}))
			require.ErrorIs(t, err, errCodesDown)
		})
	}
}

func TestShownTenant(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		tenant, domain, want string
	}{
		"none asked for":            {"", "acme.example", ""},
		"the company of the domain": {"tenant-acme", "acme.example", "tenant-acme"},
		"another company":           {"tenant-beta", "acme.example", ""},
		"a public mail provider":    {"tenant-acme", "gmail.com", ""},
		"a number":                  {"tenant-acme", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newCodesWorld()
			w.rules.tenants["acme.example"] = "tenant-acme"

			got, err := w.shownTenant(codesContext(t, identity.Caller{}), identity.Start{TenantID: c.tenant}, identity.Name{Domain: c.domain})

			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

// codesOther is a code that is not this one.
func codesOther(code string) string {
	last := code[len(code)-1]
	return code[:len(code)-1] + string('0'+(last-'0'+1)%10)
}

// codesUnlike is a code, or another one where chance made it the same as own.
func codesUnlike(code, own string) string {
	if code == own {
		return codesOther(code)
	}
	return code
}
