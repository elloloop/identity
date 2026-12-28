package ways

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/emailaddr"
	"github.com/elloloop/identity/pkg/sms"
	"github.com/elloloop/identity/pkg/templatemsg"
)

const (
	codesProject = "project-1"
	codesNow     = int64(1_767_276_000_000)
	codesReturn  = "https://app.example.com/signed-in"
	codesBase    = "https://app.example.com/account"
	codesFrom    = "hello@app.example.com"
	codesNumber  = "+15550100"
)

var errCodesDown = errors.New("it is down")

// codesWorld is a Service with everything around it made up, for one test.
type codesWorld struct {
	*Service
	teller   *codesTeller
	names    *codesNames
	proved   *codesProofs
	accounts *codesAccounts
	rules    *codesRules
	returns  *codesReturns
	mail     *codesMail
	senders  *codesSenders
	logs     *observer.ObservedLogs
}

// newCodesWorld is a project that sends mail and texts to anywhere, where nobody has an account.
func newCodesWorld() *codesWorld {
	core, logs := observer.New(zapcore.DebugLevel)
	w := &codesWorld{
		teller:   &codesTeller{},
		names:    &codesNames{held: map[string][]identity.Identifier{}},
		proved:   &codesProofs{of: map[string][]identity.SessionProof{}},
		accounts: &codesAccounts{held: map[string]identity.Identifier{}},
		rules:    &codesRules{tenants: map[string]string{}},
		returns:  &codesReturns{allowed: []string{codesReturn}},
		mail:     &codesMail{address: codesFrom, whose: FromProject},
		senders:  &codesSenders{channels: []Channel{{Name: "sms", Whose: FromProject, From: "+15550199"}}},
		logs:     logs,
	}
	w.Service = New(Deps{
		Accounts: w.accounts,
		Rules:    w.rules,
		Teller:   w.teller,
		Names:    w.names,
		Returns:  w.returns,
		Mail:     w.mail,
		Senders:  w.senders,
		Pepper:   []byte("a key of thirty-two bytes, or so."),
		Log:      zap.New(core),
	})
	w.now = func() int64 { return codesNow }
	w.proofs = w.proved
	return w
}

// ask runs a prover's Ask for an attempt made as whoever starts a proof makes it.
func (w *codesWorld) ask(ctx context.Context, t *testing.T, id, use string, st identity.Start) (identity.Asked, error) {
	t.Helper()
	return w.prover(t, st.Way).Ask(ctx, w.attempt(ctx, t, id, use, st), st)
}

func (w *codesWorld) prover(t *testing.T, way string) identity.Prover {
	t.Helper()
	for _, p := range w.Provers() {
		if p.Way() == way {
			return p
		}
	}
	t.Fatalf("no prover for %q", way)
	return nil
}

// attempt is one that was begun, and whose code was not sent yet.
func (w *codesWorld) attempt(ctx context.Context, t *testing.T, id, use string, st identity.Start) identity.ProofAttempt {
	t.Helper()
	name, err := w.names.Typed(ctx, codesKind(st.Way), st.Address)
	require.NoError(t, err)
	forms, err := w.names.Kept(ctx, name)
	require.NoError(t, err)
	return identity.ProofAttempt{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, Use: use, Way: st.Way, Kind: name.Kind, Value: forms[0].Value,
		Challenge: json.RawMessage("{}"), CreatedAtMs: codesNow, ExpiresAtMs: codesNow + 600_000,
	}
}

func codesKind(way string) string {
	if way == identity.WayPhoneCode {
		return identity.KindPhone
	}
	return identity.KindEmail
}

// codesContext is a call to a project whose links lead to codesBase.
func codesContext(t *testing.T, caller identity.Caller) context.Context {
	t.Helper()
	project := identity.Project{ID: codesProject, Look: identity.ProjectLook{LinkBase: codesBase}}
	return identity.WithCaller(identity.WithProject(t.Context(), project), caller)
}

// codesRefusal is the refusal an error is.
func codesRefusal(t *testing.T, err error) *identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	return refused
}

// codesMade is one message a codesTeller was handed.
type codesMade struct {
	kind   string
	about  identity.Told
	secret map[string]string
}

// codesTeller keeps what it is to send. With an err it says that it could not.
type codesTeller struct {
	identity.Teller
	made []codesMade
	err  error
}

func (c *codesTeller) Now(_ context.Context, kind string, about identity.Told, secret map[string]string) (identity.Outgoing, error) {
	c.made = append(c.made, codesMade{kind: kind, about: about, secret: secret})
	return identity.Outgoing{}, c.err
}

// last is the newest message.
func (c *codesTeller) last(t *testing.T) codesMade {
	t.Helper()
	require.NotEmpty(t, c.made)
	return c.made[len(c.made)-1]
}

// codesNames reads names as an account does, as far as a code needs it. With digests it is a project that keeps no
// address, whose key was changed once, and with oneKey the key from before is over.
type codesNames struct {
	Names
	digests bool
	oneKey  bool
	held    map[string][]identity.Identifier
	err     error
	// shared are the addresses their company keeps for nobody, and sharedErr is what reading them fails with.
	shared    []string
	sharedErr error
}

func (c *codesNames) KeptForNobody(_ context.Context, n identity.Name) (*identity.KeptAddress, error) {
	if c.sharedErr != nil || !slices.Contains(c.shared, n.Value) {
		return nil, c.sharedErr
	}
	return &identity.KeptAddress{TenantID: "tenant-acme", Value: n.Value}, nil
}

func (c *codesNames) Typed(_ context.Context, kind, typed string) (identity.Name, error) {
	if c.err != nil {
		return identity.Name{}, c.err
	}
	if kind == identity.KindPhone {
		number := strings.NewReplacer(" ", "", "-", "").Replace(typed)
		return identity.Name{Kind: kind, Value: number, Address: number}, nil
	}
	address := strings.ToLower(typed)
	_, domain, _ := strings.Cut(address, "@")
	return identity.Name{
		Kind: kind, Value: emailaddr.Canonicalize(address), Address: address, Domain: emailaddr.CanonicalizeDomain(domain),
	}, nil
}

func (c *codesNames) Kept(_ context.Context, n identity.Name) ([]identity.Name, error) {
	if !c.digests {
		return []identity.Name{n}, nil
	}
	value := n.Value
	n.Address, n.Value, n.KeyVersion = "", codesDigest("new key", value), 2
	if c.oneKey {
		return []identity.Name{n}, nil
	}
	older := n
	older.Value, older.KeyVersion = codesDigest("old key", value), 1
	n.Before = older.Value
	return []identity.Name{n, older}, nil
}

func (c *codesNames) Of(_ context.Context, userID string) ([]identity.Identifier, error) {
	return c.held[userID], c.err
}

// codesProofs is what each session came in by, by its sid.
type codesProofs struct {
	of  map[string][]identity.SessionProof
	err error
}

func (c *codesProofs) Of(_ context.Context, sid string) ([]identity.SessionProof, error) {
	return c.of[sid], c.err
}

func codesDigest(key, value string) string {
	sum := sha256.Sum256([]byte(key + value))
	return hex.EncodeToString(sum[:])
}

// codesAccounts finds holders by the value of a name.
type codesAccounts struct {
	identity.Accounts
	held  map[string]identity.Identifier
	asked int
	err   error
}

func (c *codesAccounts) Holder(_ context.Context, n identity.Name) (*identity.Identifier, error) {
	c.asked++
	if held, ok := c.held[n.Value]; ok {
		return &held, c.err
	}
	return nil, c.err
}

// codesRules knows the company of each domain.
type codesRules struct {
	identity.Rules
	tenants map[string]string
	err     error
}

func (c *codesRules) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	if tenant, ok := c.tenants[domain]; ok {
		return &identity.Controller{TenantID: tenant, Domain: domain}, c.err
	}
	return nil, c.err
}

type codesReturns struct {
	allowed []string
	err     error
}

func (c *codesReturns) Allows(_ context.Context, address string) (bool, error) {
	return slices.Contains(c.allowed, address), c.err
}

type codesMail struct {
	address, whose string
	err            error
}

func (c *codesMail) InUse(context.Context) (address, whose string, err error) {
	return c.address, c.whose, c.err
}

// codesSenders is what a project's texts leave through. With an err its settings cannot be read.
type codesSenders struct {
	channels           []Channel
	codes              []string
	carrier            codesCarrier
	app                codesApp
	template, language string
	err                error
}

func (c *codesSenders) Channels(context.Context) ([]Channel, error)    { return c.channels, c.err }
func (c *codesSenders) CallingCodes(context.Context) ([]string, error) { return c.codes, c.err }

func (c *codesSenders) SMS(context.Context) (sms.Sender, error) {
	if c.err != nil {
		return nil, c.err
	}
	return &c.carrier, nil
}

func (c *codesSenders) App(context.Context) (sender templatemsg.Sender, template, language string, err error) {
	if c.err != nil {
		return nil, "", "", c.err
	}
	return &c.app, c.template, c.language, nil
}

type codesCarrier struct {
	texts []sms.Message
	err   error
}

func (c *codesCarrier) Send(_ context.Context, m sms.Message) error {
	c.texts = append(c.texts, m)
	return c.err
}

type codesApp struct {
	texts []templatemsg.Message
	err   error
}

func (c *codesApp) Send(_ context.Context, m templatemsg.Message) error {
	c.texts = append(c.texts, m)
	return c.err
}

// codesCatcher is a mail catcher.
type codesCatcher struct {
	mails []email.Message
	err   error
}

func (c *codesCatcher) Send(_ context.Context, m email.Message) error {
	c.mails = append(c.mails, m)
	return c.err
}
