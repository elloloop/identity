//go:build e2e

package ways

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/email"
)

const (
	keysAddress = "alice@acme.example"
	keysNumber  = "+15550123456"
	keysSite    = "harbour.example"
	// keysSecret is the secret of the test values in RFC 6238, as an app keeps it.
	keysSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
)

// keysLetter brings a code to a name: by text to a number, and by mail to an address.
func keysLetter(t *testing.T, w *World, to, shows string) {
	t.Helper()
	if isNumber(to) {
		w.Texts.keep(Letter{To: to, Text: "Harbour: " + shows + " is your code."})
		return
	}
	require.NoError(t, w.Post.Send(t.Context(), postMail(func(m *email.Message) {
		m.To, m.Text, m.HTML = to, "Your code is "+shows+".", "<p>Your code is <b>"+shows+"</b>.</p>"
	})))
}

// keysAsked is what the service answers whoever asked for a code.
func keysAsked(proof, shown string, digits int32) *pb.StartProofResponse {
	return &pb.StartProofResponse{ProofId: proof, Ask: &pb.StartProofResponse_CodeSent{
		CodeSent: &pb.CodeSent{Shown: shown, Digits: digits},
	}}
}

// keysTyped is the code a key answers with.
func keysTyped(w *World, key Key, asked *pb.StartProofResponse) string {
	r := &pb.FinishProofRequest{}
	key.Answer(w, asked, r)
	return r.GetCode()
}

func TestCodeKnowsAnAddressFromANumber(t *testing.T) {
	t.Parallel()
	w := postWorld(t)
	alice := &Person{w: w, Names: []string{keysAddress, keysNumber}}
	keysLetter(t, w, keysAddress, "418302")
	keysLetter(t, w, keysNumber, "550917")
	for name, c := range map[string]struct{ to, reads string }{
		"an address": {keysAddress, "418302"},
		"a number":   {keysNumber, "550917"},
	} {
		t.Run(name, func(t *testing.T) {
			key, is := alice.Code(c.to).(*code)
			require.True(t, is)
			letters := key.letters(w)
			require.Len(t, letters, 1)
			assert.Equal(t, c.reads, letters[0].Code(w))
		})
	}
}

func TestTheWayOfACode(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		to  string
		way pb.Way
	}{
		"an address": {keysAddress, pb.Way_WAY_EMAIL_CODE},
		"a number":   {keysNumber, pb.Way_WAY_PHONE_CODE},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.way, (&Person{}).Code(c.to).Way())
			assert.Equal(t, c.way, Typed{Name: c.to}.Way())
		})
	}
}

func TestStartOfACodeNamesTheAddress(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		to  string
		way pb.Way
	}{
		"an address": {keysAddress, pb.Way_WAY_EMAIL_CODE},
		"a number":   {keysNumber, pb.Way_WAY_PHONE_CODE},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := &pb.StartProofRequest{Use: pb.ProofUse_PROOF_USE_SIGN_IN}
			(&Person{w: postWorld(t)}).Code(c.to).Start(r)
			Equal(t, "what asks for the code", r, &pb.StartProofRequest{
				Use: pb.ProofUse_PROOF_USE_SIGN_IN, Way: c.way, Address: c.to,
			})
		})
	}
}

func TestAnswerReadsTheNewCode(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ to, hidden string }{
		"by mail": {keysAddress, "a•••@acme.example"},
		"by text": {keysNumber, "•••• 3456"},
	} {
		t.Run("the newest of two "+name, func(t *testing.T) {
			t.Parallel()
			w := postWorld(t)
			key := (&Person{w: w, Names: []string{"Alice@Acme.example", keysNumber}}).Code(c.to)
			keysLetter(t, w, c.to, "111222")
			key.Start(&pb.StartProofRequest{})
			keysLetter(t, w, c.to, "333444")
			asked := keysAsked("p-1", c.to, 6)
			assert.Equal(t, "333444", keysTyped(w, key, asked))

			keysLetter(t, w, c.to, "555666")
			assert.Equal(t, "333444", keysTyped(w, key, asked), "the same proof is answered with another code")

			key.Start(&pb.StartProofRequest{})
			keysLetter(t, w, c.to, "777888")
			assert.Equal(t, "777888", keysTyped(w, key, keysAsked("p-2", c.hidden, 6)))
		})
	}

	sent := keysAsked("p-1", keysAddress, 6)
	for name, c := range map[string]struct {
		reads string
		came  []string
		asked *pb.StartProofResponse
		says  string
	}{
		"none came": {keysAddress, nil, sent, "0 letters came to alice@acme.example since its code was asked for, and one must"},
		"two came":  {keysAddress, []string{"111222", "333444"}, sent, "2 letters came to alice@acme.example"},
		"a mailbox somebody lost": {
			"alice@example.com", []string{"111222"}, sent,
			"a code to alice@acme.example cannot be read by somebody who reads [alice@example.com]",
		},
		"the service asks for something else": {
			keysAddress, []string{"111222"},
			&pb.StartProofResponse{ProofId: "p-1", Ask: &pb.StartProofResponse_RedirectUrl{RedirectUrl: "https://example.com/"}},
			"and the service answered with *identityv1.StartProofResponse_RedirectUrl",
		},
		"the app is told of another address": {
			keysAddress, []string{"111222"}, keysAsked("p-1", "bob@acme.example", 6),
			`the app was told that the code went to "bob@acme.example", and it went to alice@acme.example`,
		},
		"the app is told of a longer code": {
			keysAddress, []string{"111222"}, keysAsked("p-1", keysAddress, 8),
			"the app was told of a code of 8 digits, and it has 6",
		},
		"the code is in the answer": {
			keysAddress, []string{"111222"}, keysAsked("p-111222", keysAddress, 6),
			"the answer to whoever asked for a code to alice@acme.example has the code in it",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := postWorld(t)
			key := (&Person{w: w, Names: []string{c.reads}}).Code(keysAddress)
			key.Start(&pb.StartProofRequest{})
			for _, shows := range c.came {
				keysLetter(t, w, keysAddress, shows)
			}
			peopleFails(t, w, c.says, func() { keysTyped(w, key, c.asked) })
		})
	}
}

func TestATypedKeySendsWhatWasTyped(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		key     Key
		begins  *pb.StartProofRequest
		answers *pb.FinishProofRequest
	}{
		"a code nobody read": {
			Typed{Name: keysNumber, Code: "000000"},
			&pb.StartProofRequest{Way: pb.Way_WAY_PHONE_CODE, Address: keysNumber},
			&pb.FinishProofRequest{Answer: &pb.FinishProofRequest_Code{Code: "000000"}},
		},
		"a password": {
			Password{Name: keysAddress, Secret: "Correct-Horse-9"},
			&pb.StartProofRequest{Way: pb.Way_WAY_PASSWORD, Address: keysAddress},
			&pb.FinishProofRequest{Answer: &pb.FinishProofRequest_Password{Password: "Correct-Horse-9"}},
		},
		"a recovery code": {
			RecoveryCode("ABCDEFGH23"),
			&pb.StartProofRequest{Way: pb.Way_WAY_RECOVERY_CODE},
			&pb.FinishProofRequest{Answer: &pb.FinishProofRequest_Code{Code: "ABCDEFGH23"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			begins, answers := &pb.StartProofRequest{}, &pb.FinishProofRequest{}
			c.key.Start(begins)
			c.key.Answer(postWorld(t), &pb.StartProofResponse{}, answers)
			assert.Equal(t, c.begins.GetWay(), c.key.Way())
			Equal(t, "what begins the proof", begins, c.begins)
			Equal(t, "what answers it", answers, c.answers)
		})
	}
}

func TestPasskeyBytesAreWrittenForAddresses(t *testing.T) {
	t.Parallel()
	written, err := json.Marshal(passkeyBytes{0xfb, 0xff, 0x01, 0x02})
	require.NoError(t, err)
	assert.Equal(t, `"-_8BAg"`, string(written))

	var read passkeyBytes
	require.NoError(t, json.Unmarshal(written, &read))
	assert.Equal(t, passkeyBytes{0xfb, 0xff, 0x01, 0x02}, read)
	require.Error(t, json.Unmarshal([]byte(`"+/8BAg=="`), &read))
}

// keysOptions are the options of a passkey as the service writes them, with some of them changed.
func keysOptions(t *testing.T, options, changed map[string]any) string {
	t.Helper()
	maps.Copy(options, changed)
	written, err := json.Marshal(map[string]any{"publicKey": options})
	require.NoError(t, err)
	return string(written)
}

// keysToMake are the options to make a passkey, with some of them changed.
func keysToMake(t *testing.T, changed map[string]any) string {
	t.Helper()
	return keysOptions(t, map[string]any{
		"challenge":              passkeyBytes(bytes.Repeat([]byte{7}, passkeyChallengeLeast)),
		"rp":                     map[string]any{"id": keysSite, "name": "Harbour"},
		"user":                   map[string]any{"id": passkeyBytes("u-1"), "name": keysAddress, "displayName": "Alice"},
		"pubKeyCredParams":       []passkeyKind{{Type: "public-key", Alg: passkeyES256}},
		"authenticatorSelection": map[string]any{"userVerification": "preferred"},
	}, changed)
}

// keysToSign asks for a passkey's signature of a challenge that nothing else has, with some of the options changed.
func keysToSign(t *testing.T, challenge byte, changed map[string]any) *pb.StartProofResponse {
	t.Helper()
	return &pb.StartProofResponse{ProofId: "p-1", Ask: &pb.StartProofResponse_PasskeyOptionsJson{
		PasskeyOptionsJson: keysOptions(t, map[string]any{
			"challenge": passkeyBytes(bytes.Repeat([]byte{challenge}, passkeyChallengeLeast)), "rpId": keysSite,
		}, changed),
	}}
}

// keysAllowed is a list of the passkeys that may sign.
func keysAllowed(ids ...[]byte) map[string]any {
	list := make([]map[string]any, len(ids))
	for i, id := range ids {
		list[i] = map[string]any{"type": "public-key", "id": passkeyBytes(id)}
	}
	return map[string]any{"allowCredentials": list}
}

func TestANewPasskeyFitsItsOptions(t *testing.T) {
	t.Parallel()
	t.Run("signs in afterwards", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		alice := w.Person("alice@example.com")
		passkey := alice.SignUp().MakePasskey("Laptop")
		assert.Equal(t, keysSite, passkey.Site)
		alice.Device("Phone").SignIn(passkey)
	})
	t.Run("options for another site", func(t *testing.T) {
		t.Parallel()
		w := New(t)
		alice := w.Person("alice@example.com")
		laptop := alice.SignUp()
		begun := Do(w, laptop.BeginPasskeyRegistration, &pb.BeginPasskeyRegistrationRequest{DeviceName: "Laptop"})
		options := strings.Replace(begun.GetOptionsJson(), `"id":"harbour.example"`, `"id":"beta.example"`, 1)
		require.NotEqual(t, begun.GetOptionsJson(), options, "the options do not name the product's site")

		passkey, credential := newPasskey(w, options)
		assert.Equal(t, "beta.example", passkey.Site)
		Refused(w, laptop.CompletePasskeyRegistration, &pb.CompletePasskeyRegistrationRequest{
			ChallengeId: begun.GetChallengeId(), CredentialJson: credential, DeviceName: "Laptop",
		}, connect.CodeUnauthenticated, refusal.PasskeyWrong)
		peopleFails(t, w, `a passkey of beta.example is asked for by "harbour.example", and signs for its own site alone`, func() {
			alice.Device("Phone").SignIn(passkey)
		})
	})
	for name, c := range map[string]struct {
		changed map[string]any
		says    string
	}{
		"options without a challenge": {
			map[string]any{"challenge": ""}, "the options of a passkey have a challenge of 0 bytes, and it takes 16 or more",
		},
		"options with a short challenge": {
			map[string]any{"challenge": passkeyBytes("short")}, "the options of a passkey have a challenge of 5 bytes",
		},
		"options that are none": {
			map[string]any{"challenge": 7}, "reading the options of a passkey",
		},
		"options for no site":    {map[string]any{"rp": nil}, "a passkey is to be made for no site"},
		"options for no account": {map[string]any{"user": nil}, "a passkey is to be made for no account"},
		"options without a kind every device has": {
			map[string]any{"pubKeyCredParams": []passkeyKind{{Type: "public-key", Alg: -257}}},
			"a passkey is to be made without ES256, which every device can: [{public-key -257}]",
		},
		"options that ask for no unlocking": {
			map[string]any{"authenticatorSelection": map[string]any{"userVerification": "discouraged"}},
			`a passkey is to be made without asking who holds the device: "discouraged"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := postWorld(t)
			options := keysToMake(t, c.changed)
			peopleFails(t, w, c.says, func() { newPasskey(w, options) })
		})
	}
}

func TestAPasskeySignsWhatItIsAsked(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person("alice@example.com")
	laptop := alice.SignUp()
	passkey := laptop.MakePasskey("Laptop")

	t.Run("good, each time it is asked", func(t *testing.T) {
		peopleIn(t, w)
		alice.Device("Phone").SignIn(passkey)
		alice.Device("Tablet").SignIn(passkey)
	})
	t.Run("asked by another page", func(t *testing.T) {
		peopleIn(t, w)
		passkey.Origin = "https://app.beta.example"
		defer func() { passkey.Origin = "" }()
		alice.Device("Phone").CannotSignIn(connect.CodeUnauthenticated, refusal.PasskeyWrong, passkey)
	})
	t.Run("the same signature twice", func(t *testing.T) {
		peopleIn(t, w)
		caught := &Again{Key: passkey}
		alice.Device("Phone").SignIn(caught)
		alice.Device("Tablet").CannotSignIn(connect.CodeUnauthenticated, refusal.PasskeyWrong, caught)
	})
	t.Run("locked, where two steps are asked for", func(t *testing.T) {
		peopleIn(t, w)
		app := laptop.MakeAuthenticator()
		alice.Device("Phone").SignIn(passkey)
		passkey.Locked = true
		defer func() { passkey.Locked = false }()
		alice.Device("Tablet").SignIn(passkey, app)
	})
}

func TestAPasskeyAnswersAsADeviceDoes(t *testing.T) {
	t.Parallel()
	w := postWorld(t)
	passkey, _ := newPasskey(w, keysToMake(t, nil))
	other := bytes.Repeat([]byte{9}, passkeyIDLength)

	t.Run("it signs the challenge, the site, the page and what the person did", func(t *testing.T) {
		peopleIn(t, w)
		for times, locked := range []bool{false, true} {
			passkey.Locked = locked
			r := &pb.FinishProofRequest{ProofId: "p-1"}
			passkey.Answer(w, keysToSign(t, 1, keysAllowed(other, passkey.ID)), r)
			var signed passkeyCredential
			require.NoError(t, json.Unmarshal([]byte(r.GetPasskeyJson()), &signed))
			assert.Equal(t, passkey.ID, []byte(signed.ID))
			assert.Equal(t, passkey.Handle, []byte(signed.Response.Handle))

			var page passkeyClient
			require.NoError(t, json.Unmarshal(signed.Response.Client, &page))
			assert.Equal(t, passkeyClient{
				Type: "webauthn.get", Challenge: bytes.Repeat([]byte{1}, passkeyChallengeLeast), Origin: "https://app.harbour.example",
			}, page)

			data := []byte(signed.Response.Data)
			site := sha256.Sum256([]byte(keysSite))
			require.Len(t, data, len(site)+5)
			assert.Equal(t, site[:], data[:len(site)])
			assert.Equal(t, !locked, data[len(site)]&passkeyUnlocked != 0, "what it says of who holds the device")
			assert.Equal(t, times+1, int(binary.BigEndian.Uint32(data[len(site)+1:])), "how often it was used")

			client := sha256.Sum256(signed.Response.Client)
			digest := sha256.Sum256(slices.Concat(data, client[:]))
			assert.True(t, ecdsa.VerifyASN1(&passkey.key.PublicKey, digest[:], signed.Response.Signature))
		}
	})
	for name, c := range map[string]struct {
		asked *pb.StartProofResponse
		says  string
	}{
		"something else is asked for": {
			keysAsked("p-1", keysAddress, 6),
			"a passkey was to sign, and the service answered with *identityv1.StartProofResponse_CodeSent",
		},
		"another site asks": {
			keysToSign(t, 1, map[string]any{"rpId": "beta.example"}),
			`a passkey of harbour.example is asked for by "beta.example", and signs for its own site alone`,
		},
		"only others may sign": {
			keysToSign(t, 1, keysAllowed(other)), "1 passkeys may sign, and this one is not among them",
		},
		"there is no challenge": {
			keysToSign(t, 1, map[string]any{"challenge": nil}), "the options of a passkey have a challenge of 0 bytes",
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := &pb.FinishProofRequest{}
			peopleFails(t, w, c.says, func() { passkey.Answer(w, c.asked, r) })
			assert.Nil(t, r.GetAnswer())
		})
	}
}

// keysAppAt is an authenticator app at a time in seconds, with the clock it goes by.
func keysAppAt(t *testing.T, seconds int64) (*Authenticator, *Clock) {
	t.Helper()
	w := postWorld(t)
	w.Clock = &Clock{now: time.Unix(seconds, 0)}
	return &Authenticator{w: w, Secret: keysSecret}, w.Clock
}

func TestNowIsTheNextUnusedCode(t *testing.T) {
	t.Parallel()
	t.Run("the first", func(t *testing.T) {
		t.Parallel()
		app, clock := keysAppAt(t, 1111111109)
		assert.Equal(t, "081804", app.Now())
		assert.Equal(t, int64(1111111109), clock.Now().Unix())
	})
	t.Run("asked again in the same half minute", func(t *testing.T) {
		t.Parallel()
		app, clock := keysAppAt(t, 1111111109)
		app.Now()
		assert.Equal(t, "050471", app.Now())
		assert.Equal(t, int64(1111111110), clock.Now().Unix(), "the clock is not at the start of the next half minute")
	})
	t.Run("asked again in the next one", func(t *testing.T) {
		t.Parallel()
		app, clock := keysAppAt(t, 1111111109)
		app.Now()
		clock.Pass(2 * time.Second)
		assert.Equal(t, "050471", app.Now())
		assert.Equal(t, int64(1111111111), clock.Now().Unix())
	})
	t.Run("a secret that is none", func(t *testing.T) {
		t.Parallel()
		app, _ := keysAppAt(t, 59)
		app.Secret = "not base32"
		peopleFails(t, app.w, "reading the code of an authenticator", func() { app.Now() })
	})
	for seconds, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		t.Run("a value of RFC 6238: "+want, func(t *testing.T) {
			t.Parallel()
			app, _ := keysAppAt(t, seconds)
			assert.Equal(t, want, keysTyped(app.w, app, nil))
		})
	}
}

func TestSameIsTheCodeOfBefore(t *testing.T) {
	t.Parallel()
	t.Run("typed once", func(t *testing.T) {
		t.Parallel()
		app, clock := keysAppAt(t, 1111111109)
		typed := app.Now()
		assert.Equal(t, typed, app.Same())
		clock.Pass(time.Minute)
		assert.Equal(t, typed, app.Same())
	})
	t.Run("never typed", func(t *testing.T) {
		t.Parallel()
		app, _ := keysAppAt(t, 59)
		peopleFails(t, app.w, "no code of this authenticator was typed yet", func() { app.Same() })
	})
}

func TestAgainAnswersTheSame(t *testing.T) {
	t.Parallel()
	w := postWorld(t)
	passkey, _ := newPasskey(w, keysToMake(t, nil))
	// answer is what a key says to a challenge. A passkey says something else each time.
	answer := func(key Key, challenge byte) *pb.FinishProofRequest {
		r := &pb.FinishProofRequest{ProofId: "p-" + string('0'+rune(challenge))}
		key.Answer(w, keysToSign(t, challenge, nil), r)
		return r
	}
	require.False(t, proto.Equal(answer(passkey, 1), answer(passkey, 1)))

	key := &Again{Key: passkey}
	first := answer(key, 1)
	assert.Equal(t, pb.Way_WAY_PASSKEY, key.Way())
	require.NotEmpty(t, first.GetPasskeyJson())

	t.Run("twice on one proof", func(t *testing.T) {
		Equal(t, "the second answer", answer(key, 1), first)
	})
	t.Run("on another proof", func(t *testing.T) {
		Equal(t, "the answer to the other", answer(key, 2), &pb.FinishProofRequest{ProofId: "p-2", Answer: first.GetAnswer()})
	})
	t.Run("two at once", func(t *testing.T) {
		both := &Again{Key: passkey}
		answers := AtOnce(w, 2, func(int) *pb.FinishProofRequest { return answer(both, 1) })
		Equal(t, "one of two answers", answers[0], answers[1])
	})
}
