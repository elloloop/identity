//go:build e2e || load

package ways

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

func TestEqualSaysWhatDiffers(t *testing.T) {
	t.Parallel()
	passkey := func() *pb.WayOption { return &pb.WayOption{Way: pb.Way_WAY_PASSKEY} }
	password := func() *pb.WayOption { return &pb.WayOption{Way: pb.Way_WAY_PASSWORD} }
	tests := map[string]struct {
		got, want any
		// says are what a failure tells, and none where they are equal.
		says []string
	}{
		"the same value":            {got: "in", want: "in"},
		"another value":             {got: 1, want: 2, says: []string{"got:  1", "want: 2"}},
		"another type":              {got: 1, want: int32(1), says: []string{"a int, where a int32 is wanted"}},
		"the same lists":            {got: []string{"a", "b"}, want: []string{"a", "b"}},
		"a list in another order":   {got: []string{"a", "b"}, want: []string{"b", "a"}, says: []string{`"a", "b"`, `"b", "a"`}},
		"the same JSON":             {got: json.RawMessage(`true`), want: json.RawMessage(`true`)},
		"other JSON":                {got: json.RawMessage(`true`), want: json.RawMessage(`false`), says: []string{"got:  true", "want: false"}},
		"the same message":          {got: passkey(), want: passkey()},
		"another message":           {got: passkey(), want: password(), says: []string{"WAY_PASSKEY", "WAY_PASSWORD"}},
		"nothing, for a message":    {got: nil, want: passkey(), says: []string{"WAY_PASSKEY"}},
		"the same messages":         {got: []*pb.WayOption{passkey(), password()}, want: []*pb.WayOption{passkey(), password()}},
		"no messages and none":      {got: []*pb.WayOption(nil), want: []*pb.WayOption{}},
		"one message too many":      {got: []*pb.WayOption{passkey()}, want: []*pb.WayOption{}, says: []string{"WAY_PASSKEY"}},
		"messages in another order": {got: []*pb.WayOption{passkey(), password()}, want: []*pb.WayOption{password(), passkey()}, says: []string{"WAY_PASSKEY", "WAY_PASSWORD"}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ended := false
			own := failing(t, func(own *worldT) {
				Equal(own, "what she sees", test.got, test.want)
				ended = true
			})
			assert.True(t, ended, "a journey goes on after a difference")
			if len(test.says) == 0 {
				assert.Empty(t, own.told())
				return
			}
			assert.Contains(t, own.told(), "what she sees is not as it must be")
			for _, text := range test.says {
				assert.Contains(t, own.told(), text)
			}
		})
	}
}

func TestAsksComparesTheSteps(t *testing.T) {
	t.Parallel()
	step := func(options ...*pb.WayOption) *pb.ProofStep { return &pb.ProofStep{AnyOf: options} }
	option := func(way pb.Way) *pb.WayOption { return &pb.WayOption{Way: way} }
	passkey, password := pb.Way_WAY_PASSKEY, pb.Way_WAY_PASSWORD
	code := pb.Way_WAY_EMAIL_CODE
	tests := map[string]struct {
		steps []*pb.ProofStep
		ways  []pb.Way
		wrong string
	}{
		"none":                      {},
		"one":                       {[]*pb.ProofStep{step(option(passkey))}, []pb.Way{passkey}, ""},
		"two":                       {[]*pb.ProofStep{step(option(password)), step(option(passkey))}, []pb.Way{password, passkey}, ""},
		"two in another order":      {[]*pb.ProofStep{step(option(passkey)), step(option(password))}, []pb.Way{password, passkey}, "step 1 must take"},
		"one of several":            {[]*pb.ProofStep{step(option(password), option(passkey))}, []pb.Way{passkey}, ""},
		"another way":               {[]*pb.ProofStep{step(option(password))}, []pb.Way{passkey}, "step 1 must take"},
		"a step nobody wants":       {[]*pb.ProofStep{step(option(password))}, nil, "1 steps are asked for, and 0 must be"},
		"a step that is missing":    {nil, []pb.Way{passkey}, "0 steps are asked for, and 1 must be"},
		"an address mostly hidden":  {[]*pb.ProofStep{step(&pb.WayOption{Way: code, Shown: "a•••@acme.example"})}, []pb.Way{code}, ""},
		"an address shown as it is": {[]*pb.ProofStep{step(&pb.WayOption{Way: code, Shown: "alice@acme.example"})}, []pb.Way{code}, `shows "alice@acme.example"`},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			own := failing(t, func(own *worldT) { Asks(own, test.steps, test.ways...) })
			if test.wrong == "" {
				assert.Empty(t, own.told())
				return
			}
			assert.Contains(t, own.told(), test.wrong)
		})
	}
}

func TestANameIsShownInPart(t *testing.T) {
	t.Parallel()
	for shown, tooMuch := range map[string]bool{
		"":                     false,
		"a•••@acme.example":    false,
		"•••@acme.example":     false,
		"acme.example":         false,
		"•••• 0123":            false,
		"a•••":                 false,
		"alice@acme.example":   true,
		"al•••@acme.example":   true,
		"a@acme.example":       true,
		"+15550100123":         true,
		"•••• 50123":           true,
		"alice":                true,
		"a•••e@acme.example":   true,
		"+1 ••• ••• 0123":      true,
		"•••• •••• 0123":       false,
		"signin.acme.example":  false,
		"15550100123.example.": true,
	} {
		assert.Equal(t, tooMuch, showsTooMuch(shown), "%q", shown)
	}
}

func TestSameSeesADifference(t *testing.T) {
	t.Parallel()
	const (
		oneID, otherID         = "0195e6a2-8c1f-7d3e-9b4a-2f6c8d0e1a35", "0195e6a2-9d20-7e4f-8c5b-306d9e1f2b46"
		oneText, otherText     = "q2xK-3vT_9sLmN4pR7wZaA", "bB1dE5fG8hJ0kM2nP6rS-_"
		shorter                = "q2xK-3vT"
		oneMinute, otherMinute = 60, 120
	)
	code := func(id, shown string, digits int32, at int64) *pb.StartProofResponse {
		return &pb.StartProofResponse{
			ProofId: id, ExpiresAt: &timestamppb.Timestamp{Seconds: at},
			Ask: &pb.StartProofResponse_CodeSent{CodeSent: &pb.CodeSent{Shown: shown, Digits: digits}},
		}
	}
	passkey := func(challenge, site string) *pb.StartProofResponse {
		return &pb.StartProofResponse{Ask: &pb.StartProofResponse_PasskeyOptionsJson{
			PasskeyOptionsJson: `{"publicKey":{"challenge":"` + challenge + `","rpId":"` + site + `","allowCredentials":[]}}`,
		}}
	}
	page := func(address, state string) *pb.StartProofResponse {
		return &pb.StartProofResponse{Ask: &pb.StartProofResponse_RedirectUrl{
			RedirectUrl: "https://google.example/authorize?login_hint=" + address + "&state=" + state,
		}}
	}
	step := func(shown string) *pb.MoreProofNeededDetails {
		return &pb.MoreProofNeededDetails{Steps: []*pb.ProofStep{{AnyOf: []*pb.WayOption{{IdentifierId: oneID, Shown: shown}}}}}
	}
	const shown = "a•••@acme.example"
	tests := map[string]struct {
		one, other proto.Message
		same       bool
	}{
		"another id and time":             {code(oneID, shown, 6, oneMinute), code(otherID, shown, 6, otherMinute), true},
		"no id":                           {code(oneID, shown, 6, oneMinute), code("", shown, 6, oneMinute), false},
		"an id of another form":           {code(oneID, shown, 6, oneMinute), code(oneText, shown, 6, oneMinute), false},
		"no time":                         {code(oneID, shown, 6, oneMinute), &pb.StartProofResponse{ProofId: oneID, Ask: code("", shown, 6, 0).Ask}, false},
		"another field":                   {code(oneID, shown, 6, oneMinute), code(oneID, shown, 8, oneMinute), false},
		"another name":                    {code(oneID, shown, 6, oneMinute), code(oneID, "b•••@acme.example", 6, oneMinute), false},
		"another ask":                     {code(oneID, shown, 6, oneMinute), passkey(oneText, "acme.example"), false},
		"another challenge":               {passkey(oneText, "acme.example"), passkey(otherText, "acme.example"), true},
		"a challenge of another length":   {passkey(oneText, "acme.example"), passkey(shorter, "acme.example"), false},
		"a challenge for another site":    {passkey(oneText, "acme.example"), passkey(otherText, "beta.example"), false},
		"another state":                   {page("alice", oneText), page("alice", otherText), true},
		"a state of another length":       {page("alice", oneText), page("alice", shorter), false},
		"a page that knows somebody":      {page("alice", oneText), page("bob", otherText), false},
		"the same steps":                  {step(shown), step(shown), true},
		"a step that shows somebody else": {step(shown), step("c•••@acme.example"), false},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			before := proto.Clone(test.one)
			own := failing(t, func(own *worldT) { Same(own, "what a stranger is told", test.one, test.other) })
			assert.True(t, proto.Equal(before, test.one), "comparing changes neither of them")
			if test.same {
				assert.Empty(t, own.told())
				return
			}
			assert.Contains(t, own.told(), "what a stranger is told: two callers were told different things")
		})
	}
}

func TestARandomTextIsItsForm(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"0195e6a2-8c1f-7d3e-9b4a-2f6c8d0e1a35": "(36 characters of an id)",
		"0195e6a28c1f":                         "(12 characters of hex)",
		"q2xK-3vT":                             "(8 characters of base64)",
		"alice@acme.example":                   "(18 characters of text)",
		"":                                     "(0 characters of hex)",
	} {
		assert.Equal(t, want, form(text), "%q", text)
	}
}

func TestATokenIsWhatItSays(t *testing.T) {
	t.Parallel()
	made := func(claims, signed string) string {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
		return header + "." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + "." + signed
	}
	one := made(`{"sub":"0195e6a28c1f","jti":"a1","iat":1924000000,"exp":1924000900,"role":"member"}`, "q2xK-3vT")
	assert.Equal(t, formOfToken(one),
		formOfToken(made(`{"sub":"7d3e9b4a2f6c","jti":"b2","iat":1924000007,"exp":1924000907,"role":"member"}`, "Zx81_abc")),
		"only what is another in every token differs")
	assert.NotEqual(t, formOfToken(one),
		formOfToken(made(`{"sub":"7d3e9b4a2f6c","jti":"b2","iat":1924000007,"exp":1924000907,"role":"admin"}`, "Zx81_abc")),
		"the role differs")
	assert.NotEqual(t, formOfToken(one),
		formOfToken(made(`{"sub":"7d3e9b4a2f6c","jti":"b2","iat":1924000007,"exp":1924000907,"role":"member","new":true}`, "Zx81_abc")),
		"one says more")
	for _, unread := range []string{"", "one.word", "a.b.c", "e30.!.c", made("no claims", "c")} {
		assert.Equal(t, form(unread), formOfToken(unread), "%q", unread)
	}
}

func TestEveryJourneyLooksForItsSecrets(t *testing.T) {
	t.Parallel()
	const (
		password = "Eleven larches by the gate! 7"
		from     = "Alice's password"
	)
	d := newDatabase(t, false)
	d.ask(func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "CREATE TABLE ways_notes (words text)")
		if err != nil {
			return err
		}
		_, err = conn.Exec(ctx, "INSERT INTO ways_notes VALUES ($1)", "in base64: "+base64.StdEncoding.EncodeToString([]byte("a token in a column")))
		return err
	})
	tests := map[string]struct {
		secret string
		// lines are what the service wrote.
		lines  []string
		failed bool
		wrong  string
	}{
		"nowhere":                       {secret: password, lines: []string{"signed in"}},
		"in a column":                   {secret: "a token in a column", wrong: from + " was written to ways_notes.words"},
		"in a line":                     {secret: password, lines: []string{"signed in", "tried " + password}, wrong: from + " is in line 2 of the log"},
		"in a line of a journey failed": {secret: password, lines: []string{"tried " + password}, failed: true, wrong: "it failed before"},
		"too short to be one":           {secret: "larch", wrong: from + " is too short to be a secret"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			own := failing(t, func(own *worldT) {
				w := &World{T: own, Database: &Database{t: own, DSN: d.DSN}, Log: newLog(own)}
				w.secret(from, test.secret)
				w.secret("the same again", test.secret)
				for _, line := range test.lines {
					zap.New(w.Log.core).Info(line)
				}
				if test.failed {
					own.Errorf("it failed before")
				}
				w.lookForSecrets()
			})
			assert.NotContains(t, own.told(), test.secret, "a failure says where a secret is and never what it is")
			assert.NotContains(t, own.told(), from+" is in line 1", "a journey that failed is not searched")
			if test.wrong == "" {
				assert.Empty(t, own.told())
				return
			}
			assert.Contains(t, own.told(), test.wrong)
			if len(test.secret) >= leastSought {
				assert.NotContains(t, own.told(), "the same again", "a secret is told of once")
			}
		})
	}
}

func TestTheLogOfAFailedJourneyIsPrinted(t *testing.T) {
	t.Parallel()
	const password = "Eleven larches by the gate! 7"
	tells := func(failed bool) string {
		return failing(t, func(own *worldT) {
			w := &World{T: own, Log: newLog(own)}
			w.secret("Alice's password", password)
			log := zap.New(w.Log.core)
			log.Info("signed in", zap.String("way", "passkey"))
			log.Info("tried", zap.String("with", password))
			if failed {
				own.Errorf("it failed")
			}
			w.printLog()
		}).logged()
	}
	assert.Empty(t, tells(false))
	printed := tells(true)
	assert.Contains(t, printed, `"way":"passkey"`)
	assert.Contains(t, printed, "2 (not shown, as it holds Alice's password)")
	assert.NotContains(t, printed, password)
}
