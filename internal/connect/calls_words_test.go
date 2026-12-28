package connect

import (
	"context"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/words"
)

// wordsCallsLook is the look of a project that set all of it.
func wordsCallsLook() identity.ProjectLook {
	return identity.ProjectLook{
		Name: "Example", LogoURL: "https://img.example.com/logo.png", LogoHosts: []string{"img.example.com"}, Color: "#336699",
		Support: "help@example.com", TermsURL: "https://example.com/terms", PrivacyURL: "https://example.com/privacy",
		SenderAddress: "hello@example.com", SenderName: "Example", ReplyTo: "help@example.com", TextName: "Example",
		LinkBase: "https://example.com", AuthenticatorName: "Example", DefaultLanguage: words.English,
	}
}

type wordsCallsEvents struct{ identity.Events }

func (wordsCallsEvents) Audit(context.Context, ...identity.AuditEvent) error { return nil }

// wordsCallsProjects knows no project but the one a call is in.
type wordsCallsProjects struct{ identity.Projects }

func (wordsCallsProjects) With(context.Context, string) (context.Context, error) {
	return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such project.")
}

// wordsCallsSettings are those of a project that set everything, or nothing where it has no look.
type wordsCallsSettings struct{}

func (wordsCallsSettings) OwnLook(ctx context.Context) (identity.ProjectLook, error) {
	return identity.ProjectOf(ctx).Look, nil
}

func (wordsCallsSettings) RelyingParty(ctx context.Context) (name, whose string, err error) {
	if identity.ProjectOf(ctx).Look.Name == "" {
		return "", words.FromNone, nil
	}
	return "example.com", words.FromProject, nil
}

func (wordsCallsSettings) Clients(context.Context) (map[string]string, error) {
	return map[string]string{"google": words.FromProject, "github": words.FromProject}, nil
}

// wordsCallsMail sends under the address the project set, and keeps what it sent.
type wordsCallsMail struct{ sent []identity.Outgoing }

func (*wordsCallsMail) InUse(ctx context.Context) (address, whose string, err error) {
	if address = identity.ProjectOf(ctx).Look.SenderAddress; address == "" {
		return "", words.FromNone, nil
	}
	return address, words.FromProject, nil
}

func (*wordsCallsMail) TextsFrom(ctx context.Context) (string, error) {
	if identity.ProjectOf(ctx).Look.TextName == "" {
		return words.FromNone, nil
	}
	return words.FromProject, nil
}

func (m *wordsCallsMail) Post(_ context.Context, message identity.Outgoing, _ identity.Drawn) error {
	m.sent = append(m.sent, message)
	return nil
}

// wordsCallsAddresses knows one address of Alice's.
type wordsCallsAddresses struct{}

func (wordsCallsAddresses) Mine(ctx context.Context, identifierID string) (*identity.Identifier, error) {
	if identifierID != "of-alice" || identity.CallerOf(ctx).UserID != "alice" {
		return nil, nil
	}
	return &identity.Identifier{
		ID: "of-alice", UserID: "alice", Kind: identity.KindEmail, Value: "alice@acme.example",
		Address: "alice@acme.example", State: identity.IdentifierActive, ProvedAtMs: 1,
	}, nil
}

// wordsCallsWorld is the calls on the real database and the words this service ships. ctx is a call of Alice's.
type wordsCallsWorld struct {
	wordsCalls
	db      *store.DB
	ctx     context.Context
	project string
	library *words.Library
	outbox  *wordsCallsMail
}

func newWordsCalls(t *testing.T) wordsCallsWorld {
	t.Helper()
	library, err := words.Load()
	require.NoError(t, err)
	db, ctx := storetest.New(t)
	w := wordsCallsWorld{db: db, project: identity.ProjectOf(ctx).ID, library: library, outbox: &wordsCallsMail{}}
	w.words = words.New(words.Deps{
		DB: db, Looks: store.NewTenantLooks(db), Words: store.NewMessageWords(db), Languages: store.NewAccountLanguages(db),
		Library: library, Projects: wordsCallsProjects{}, Events: wordsCallsEvents{}, Settings: wordsCallsSettings{},
		Mail: w.outbox, Addresses: wordsCallsAddresses{}, Tests: middleware.NewFixedWindowLimiter(time.Hour, 0, 0),
	})
	w.ctx = identity.WithCaller(w.with(ctx, wordsCallsLook()), identity.Caller{UserID: "alice", ProjectID: w.project})
	return w
}

// with is a call in the project while it has another look.
func (w wordsCallsWorld) with(ctx context.Context, look identity.ProjectLook) context.Context {
	return identity.WithProject(ctx, identity.Project{
		ID: w.project, Look: look, Ways: identity.ProjectWays{
			Allowed:   []string{identity.WayEmailCode, identity.WayPhoneCode, identity.WayAuthenticator, identity.WayPasskey},
			Companies: "people",
		},
	})
}

// company adds a company of the project and returns its id.
func (w wordsCallsWorld) company(t *testing.T, name, status string) string {
	t.Helper()
	id := identity.NewID()
	_, err := w.db.Exec(w.ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, $4, 1, 1)`,
		id, w.project, name, status)
	require.NoError(t, err)
	return id
}

func TestWordsCallsGetLook(t *testing.T) {
	t.Parallel()
	w := newWordsCalls(t)
	live, stopped := w.company(t, "Acme", "claimed"), w.company(t, "Beta", "suspended")
	alone := &identitypb.Look{
		Name: "Example", LogoUrl: "https://img.example.com/logo.png", Color: "#336699", Support: "help@example.com",
		TermsUrl: "https://example.com/terms", PrivacyUrl: "https://example.com/privacy", Languages: w.library.Languages(),
	}
	nobody := identity.WithCaller(w.ctx, identity.Caller{})
	for name, c := range map[string]struct {
		ctx      context.Context
		tenantID string
		tenant   *identitypb.TenantLook
	}{
		"nobody is signed in":         {ctx: nobody},
		"the project alone":           {ctx: w.ctx},
		"a company that is live":      {nobody, live, &identitypb.TenantLook{TenantId: live, Name: "Acme"}},
		"a company that is not live":  {ctx: nobody, tenantID: stopped},
		"a company that is not there": {ctx: nobody, tenantID: "none"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := w.GetLook(c.ctx, connect.NewRequest(&identitypb.GetLookRequest{TenantId: c.tenantID}))
			require.NoError(t, err)
			callsSame(t, c.tenant, got.Msg.GetLook().GetTenant())
			got.Msg.Look.Tenant = nil
			callsSame(t, alone, got.Msg.GetLook())
		})
	}
	t.Run("a database that does not answer", func(t *testing.T) {
		t.Parallel()
		gone, cancel := context.WithCancel(w.ctx)
		cancel()
		_, err := w.GetLook(gone, connect.NewRequest(&identitypb.GetLookRequest{}))
		assert.ErrorIs(t, err, context.Canceled)
	})
}

func TestWordsCallsSetTenantLook(t *testing.T) {
	t.Parallel()
	w := newWordsCalls(t)
	company := w.company(t, "Acme", "claimed")
	set := func(look *identitypb.TenantLook) (*identitypb.TenantLook, error) {
		got, err := w.SetTenantLook(w.ctx, connect.NewRequest(&identitypb.SetTenantLookRequest{TenantId: company, Look: look}))
		if err != nil {
			return nil, err
		}
		return got.Msg.GetLook(), nil
	}

	_, err := set(nil)
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.LookInvalid)
	_, err = set(&identitypb.TenantLook{TenantId: "another", Help: "Ask Dana"})
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.LookInvalid)

	saved, err := set(&identitypb.TenantLook{
		TenantId: company, LogoUrl: "https://img.example.com/acme.png", Help: "Ask Dana", Language: "de",
		// Neither is a company's to set here.
		Name: "Beta", Domain: "beta.example",
	})
	require.NoError(t, err)
	want := &identitypb.TenantLook{
		TenantId: company, Name: "Acme", LogoUrl: "https://img.example.com/acme.png", Help: "Ask Dana", Language: "de", Version: 1,
	}
	callsSame(t, want, saved)

	_, err = set(&identitypb.TenantLook{Help: "Ask Bob"})
	authenticatorCallsRefused(t, err, connect.CodeAborted, refusal.LookChangedSince)
	saved, err = set(&identitypb.TenantLook{Help: "Ask Bob", Version: 1})
	require.NoError(t, err)
	callsSame(t, &identitypb.TenantLook{TenantId: company, Name: "Acme", Help: "Ask Bob", Version: 2}, saved)
}

func TestWordsCallsListMessageKinds(t *testing.T) {
	t.Parallel()
	w := newWordsCalls(t)
	look := wordsCallsLook()
	look.Stopped = []string{"place_ended"}
	saved, err := w.SetMessageWords(w.ctx, connect.NewRequest(&identitypb.SetMessageWordsRequest{
		Words: &identitypb.MessageWords{Kind: "sign_in_code", Language: "de", Subject: "Anmelden", Body: "{code}"},
	}))
	require.NoError(t, err)

	got, err := w.ListMessageKinds(w.with(w.ctx, look), connect.NewRequest(&identitypb.ListMessageKindsRequest{ProjectId: w.project}))
	require.NoError(t, err)
	listed := map[string]bool{}
	for _, kind := range got.Msg.GetKinds() {
		listed[kind.GetId()] = true
		assert.Contains(t, identity.Kinds, kind.GetId())
		assert.NotEmpty(t, kind.GetValues(), kind.GetId())
		if assert.NotEmpty(t, kind.GetBuiltIn(), kind.GetId()) {
			assert.Equal(t, words.English, kind.GetBuiltIn()[0].GetLanguage())
			assert.NotEmpty(t, kind.GetBuiltIn()[0].GetBody())
		}
	}
	assert.Len(t, listed, len(identity.Kinds))
	assert.Len(t, got.Msg.GetKinds(), len(identity.Kinds))
	require.Len(t, got.Msg.GetOwn(), 1)
	callsSame(t, saved.Msg.GetWords(), got.Msg.GetOwn()[0])
	assert.Positive(t, got.Msg.GetOwn()[0].GetVersion())
	assert.WithinDuration(t, time.Now(), got.Msg.GetOwn()[0].GetUpdatedAt().AsTime(), time.Minute)
	assert.Equal(t, []string{"place_ended"}, got.Msg.GetStopped())

	_, err = w.ListMessageKinds(w.ctx, connect.NewRequest(&identitypb.ListMessageKindsRequest{ProjectId: "none"}))
	authenticatorCallsRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
}

func TestWordsCallsSetMessageWords(t *testing.T) {
	t.Parallel()
	w := newWordsCalls(t)
	set := func(own *identitypb.MessageWords) (*identitypb.MessageWords, error) {
		got, err := w.SetMessageWords(w.ctx, connect.NewRequest(&identitypb.SetMessageWordsRequest{Words: own}))
		if err != nil {
			return nil, err
		}
		return got.Msg.GetWords(), nil
	}
	said := func(body string, version int64) *identitypb.MessageWords {
		return &identitypb.MessageWords{Kind: "sign_in_code", Language: "en", Subject: "Come in", Body: body, Version: version}
	}

	_, err := set(nil)
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.WordsRefused)
	_, err = set(said("Come in with your code.", 0))
	assert.Contains(t, sessionCallsRefused(t, err, refusal.WordsRefused).Say, "{code}")
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.WordsRefused)

	saved, err := set(said("Come in with {code}.", 0))
	require.NoError(t, err)
	want := said("Come in with {code}.", saved.GetVersion())
	want.UpdatedAt = saved.GetUpdatedAt()
	callsSame(t, want, saved)
	assert.Positive(t, saved.GetVersion())
	assert.NotNil(t, saved.GetUpdatedAt())

	_, err = set(said("Mine: {code}.", 0))
	authenticatorCallsRefused(t, err, connect.CodeAborted, refusal.WordsChangedSince)

	none, err := set(&identitypb.MessageWords{Kind: "sign_in_code", Language: "en", Version: saved.GetVersion()})
	require.NoError(t, err)
	callsSame(t, &identitypb.MessageWords{Kind: "sign_in_code", Language: "en"}, none)

	_, err = w.SetMessageWords(w.ctx, connect.NewRequest(&identitypb.SetMessageWordsRequest{
		ProjectId: "none", Words: said("{code}", 0),
	}))
	authenticatorCallsRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
}

func TestWordsCallsGetMessagePreview(t *testing.T) {
	t.Parallel()
	w := newWordsCalls(t)
	company := w.company(t, "Beta", "claimed")
	_, err := w.SetMessageWords(w.ctx, connect.NewRequest(&identitypb.SetMessageWordsRequest{
		Words: &identitypb.MessageWords{Kind: "sign_in_code", Language: "en", Subject: "Come in", Body: "In use: {code}"},
	}))
	require.NoError(t, err)
	preview := func(ask *identitypb.GetMessagePreviewRequest) (*identitypb.GetMessagePreviewResponse, error) {
		got, err := w.GetMessagePreview(w.ctx, connect.NewRequest(ask))
		if err != nil {
			return nil, err
		}
		return got.Msg, nil
	}
	tried := func(kind, language string) *identitypb.MessageWords {
		return &identitypb.MessageWords{Kind: kind, Language: language, Subject: "Try", Body: "Tried: {code}"}
	}

	t.Run("the words in use", func(t *testing.T) {
		t.Parallel()
		got, err := preview(&identitypb.GetMessagePreviewRequest{ProjectId: w.project, Kind: "sign_in_code", Language: "en"})
		require.NoError(t, err)
		callsAllSet(t, got)
		assert.Equal(t, "Come in", got.GetSubject())
		assert.Contains(t, got.GetText(), "In use: 123456")
		assert.Contains(t, got.GetHtml(), "In use: 123456")
		assert.Contains(t, got.GetFrom(), "hello@example.com")
		assert.Equal(t, "help@example.com", got.GetReplyTo())
		assert.Equal(t, "en", got.GetLanguage())
	})
	t.Run("words that are not saved", func(t *testing.T) {
		t.Parallel()
		for name, own := range map[string]*identitypb.MessageWords{
			"of what is asked for": tried("sign_in_code", "de"), "that name neither": tried("", ""),
		} {
			got, err := preview(&identitypb.GetMessagePreviewRequest{Kind: "sign_in_code", Language: "de", Words: own})
			require.NoError(t, err, name)
			assert.Contains(t, got.GetText(), "Tried: 123456", name)
			assert.Equal(t, "de", got.GetLanguage(), name)
		}
	})
	t.Run("words of something else than is asked for", func(t *testing.T) {
		t.Parallel()
		for name, own := range map[string]*identitypb.MessageWords{
			"another kind": tried("merge_code", "en"), "another language": tried("sign_in_code", "de"),
		} {
			_, err := preview(&identitypb.GetMessagePreviewRequest{Kind: "sign_in_code", Language: "en", Words: own})
			require.Error(t, err, name)
			authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.WordsRefused)
		}
	})
	t.Run("a text has no subject and no HTML", func(t *testing.T) {
		t.Parallel()
		got, err := preview(&identitypb.GetMessagePreviewRequest{Kind: "sign_in_code_text"})
		require.NoError(t, err)
		callsAllSet(t, got, "subject", "html", "reply_to")
		assert.Contains(t, got.GetText(), "123456")
	})
	t.Run("the language it fell back to", func(t *testing.T) {
		t.Parallel()
		got, err := preview(&identitypb.GetMessagePreviewRequest{Kind: "sign_in_code", Language: "de"})
		require.NoError(t, err)
		assert.Equal(t, "en", got.GetLanguage())
	})
	t.Run("a company", func(t *testing.T) {
		t.Parallel()
		got, err := preview(&identitypb.GetMessagePreviewRequest{Kind: "place_ended", TenantId: company})
		require.NoError(t, err)
		assert.Contains(t, got.GetText(), "Beta")
		_, err = preview(&identitypb.GetMessagePreviewRequest{Kind: "place_ended", TenantId: "none"})
		authenticatorCallsRefused(t, err, connect.CodeNotFound, refusal.TenantNotShown)
	})
}

func TestWordsCallsSendTestMessage(t *testing.T) {
	t.Parallel()
	w := newWordsCalls(t)
	send := func(identifierID string) (string, error) {
		got, err := w.SendTestMessage(w.ctx, connect.NewRequest(&identitypb.SendTestMessageRequest{
			ProjectId: w.project, Kind: "sign_in_code", Language: "en", IdentifierId: identifierID,
		}))
		if err != nil {
			return "", err
		}
		return got.Msg.GetShown(), nil
	}

	shown, err := send("of-alice")
	require.NoError(t, err)
	assert.Equal(t, "a•••@acme.example", shown)
	require.Len(t, w.outbox.sent, 1)
	assert.Equal(t, "alice@acme.example", w.outbox.sent[0].ToAddress)
	assert.Equal(t, "sign_in_code", w.outbox.sent[0].Kind)
	assert.Equal(t, "en", w.outbox.sent[0].Language)

	_, err = send("")
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.TestAddressNotOwn)
	_, err = send("of-bob")
	authenticatorCallsRefused(t, err, connect.CodeFailedPrecondition, refusal.TestAddressNotOwn)

	_, err = w.SendTestMessage(w.ctx, connect.NewRequest(&identitypb.SendTestMessageRequest{
		Kind: "place_ended", TenantId: "none", IdentifierId: "of-alice",
	}))
	authenticatorCallsRefused(t, err, connect.CodeNotFound, refusal.TenantNotShown)

	for range 18 { // One went, and one was asked for and named a company that is not there.
		_, err = send("of-alice")
		require.NoError(t, err)
	}
	_, err = send("of-alice")
	authenticatorCallsRefused(t, err, connect.CodeResourceExhausted, refusal.TestsTooMany)
	assert.Len(t, w.outbox.sent, 19)
}

func TestWordsCallsListSurfaces(t *testing.T) {
	t.Parallel()
	w := newWordsCalls(t)
	order := slices.Concat(identity.SurfaceIDs, []string{"provider:github", "provider:google"})
	for name, c := range map[string]struct {
		look identity.ProjectLook
		// listed is the state of the rows that are always there. Each provider uses the project's own client.
		listed string
	}{
		"everything is set": {wordsCallsLook(), "ok"},
		"nothing is set":    {identity.ProjectLook{}, "missing"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := w.ListSurfaces(w.with(w.ctx, c.look), connect.NewRequest(&identitypb.ListSurfacesRequest{ProjectId: w.project}))
			require.NoError(t, err)
			ids := make([]string, len(got.Msg.GetSurfaces()))
			for i, row := range got.Msg.GetSurfaces() {
				ids[i] = row.GetId()
				assert.NotEmpty(t, row.GetSetting(), row.GetId())
				if i < len(identity.SurfaceIDs) {
					assert.Equal(t, c.listed, row.GetState(), row.GetId())
					continue
				}
				callsAllSet(t, row)
				assert.Equal(t, "ok", row.GetState(), row.GetId())
			}
			assert.Equal(t, order, ids)
		})
	}
	t.Run("a project that is not there", func(t *testing.T) {
		t.Parallel()
		_, err := w.ListSurfaces(w.ctx, connect.NewRequest(&identitypb.ListSurfacesRequest{ProjectId: "none"}))
		authenticatorCallsRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
	})
}
