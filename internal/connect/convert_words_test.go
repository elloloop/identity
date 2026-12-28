package connect

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/words"
)

func TestWordsLookOut(t *testing.T) {
	t.Parallel()
	whole := identity.Look{
		Name: "Example", LogoURL: "https://img.example.com/logo.png", Color: "#336699", Support: "help@example.com",
		TermsURL: "https://example.com/terms", PrivacyURL: "https://example.com/privacy", Languages: []string{"pt-BR", "en"},
		Tenant: &identity.ShownTenant{TenantID: "acme", Name: "Acme", Live: true},
	}
	callsAllSet(t, lookOut(whole))
	callsAllArrive(t, whole, func(l identity.Look) proto.Message { return lookOut(l) })
	callsSame(t, &identitypb.Look{
		Name: "Example", LogoUrl: "https://img.example.com/logo.png", Color: "#336699", Support: "help@example.com",
		TermsUrl: "https://example.com/terms", PrivacyUrl: "https://example.com/privacy", Languages: []string{"pt-BR", "en"},
		Tenant: &identitypb.TenantLook{TenantId: "acme", Name: "Acme"},
	}, lookOut(whole))

	alone := whole
	alone.Tenant = nil
	assert.Nil(t, lookOut(alone).GetTenant(), "no company is not a company with no name")
	callsSame(t, &identitypb.Look{}, lookOut(identity.Look{}))
}

func TestWordsTenantLookOut(t *testing.T) {
	t.Parallel()
	filled := callsFilled[identity.ShownTenant]()
	callsAllSet(t, tenantLookOut(filled))
	callsAllArrive(t, filled, func(s identity.ShownTenant) proto.Message { return tenantLookOut(s) },
		// Whoever shows a company that is not live decides that before, and the contract gives no time of a look.
		"UpdatedAtMs", "Live")

	callsSame(t, &identitypb.TenantLook{
		TenantId: "acme", Name: "Acme", Domain: "acme.example", LogoUrl: "https://img.example.com/acme.png",
		Help: "Ask Dana", Language: "de", Version: 3,
	}, tenantLookOut(identity.ShownTenant{
		TenantID: "acme", Name: "Acme", Domain: "acme.example", LogoURL: "https://img.example.com/acme.png",
		Help: "Ask Dana", Language: "de", Version: 3, UpdatedAtMs: 5, Live: true,
	}))
	callsSame(t, &identitypb.TenantLook{TenantId: "acme", Name: "Acme"},
		tenantLookOut(identity.ShownTenant{TenantID: "acme", Name: "Acme", Live: true}))
}

func TestWordsTenantLookIn(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		in   *identitypb.TenantLook
		want identity.TenantLook
	}{
		"whole": {
			&identitypb.TenantLook{LogoUrl: "https://img.example.com/acme.png", Help: "Ask Dana", Language: "de", Version: 3},
			identity.TenantLook{LogoURL: "https://img.example.com/acme.png", Help: "Ask Dana", Language: "de", Version: 3},
		},
		"spaces at the ends": {
			&identitypb.TenantLook{LogoUrl: " https://img.example.com/acme.png\n", Help: "\tAsk Dana ", Language: " de "},
			identity.TenantLook{LogoURL: "https://img.example.com/acme.png", Help: "Ask Dana", Language: "de"},
		},
		"its id, name and domain are not read": {
			&identitypb.TenantLook{TenantId: "beta", Name: "Beta", Domain: "beta.example", Help: "Ask Dana"},
			identity.TenantLook{Help: "Ask Dana"},
		},
		"only spaces are nothing": {&identitypb.TenantLook{LogoUrl: " ", Help: " ", Language: " ", Version: 4}, identity.TenantLook{Version: 4}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, tenantLookIn(c.in))
		})
	}
}

func TestWordsKindOut(t *testing.T) {
	t.Parallel()
	english := identity.Words{Kind: "sign_in_code", Language: "en", Subject: "Your code", Body: "{code}", Button: "Sign in"}
	got := kindOut(words.ListedKind{
		ID:   "place_ended",
		Kind: identity.MessageKind{Channel: "mail", With: "member.removed", GoesTo: identity.ToPlace, Required: []string{"tenant"}, MayStop: true},
		Values: []words.Value{
			{Name: "tenant", Meaning: "The company's name.", Example: "Acme"}, {Name: "product", Meaning: "The product's name."},
		},
		BuiltIn: []identity.Words{english},
	})
	callsAllSet(t, got)
	callsSame(t, &identitypb.MessageKind{
		Id: "place_ended", Channel: "mail", SentWith: "member.removed", GoesTo: "place", Required: []string{"tenant"}, MayStop: true,
		Values: []*identitypb.MessageValue{
			{Name: "tenant", Meaning: "The company's name.", Example: "Acme"}, {Name: "product", Meaning: "The product's name."},
		},
		BuiltIn: []*identitypb.MessageWords{wordsOut(english)},
	}, got)

	// An app that lists the kinds says of each who gets it, so a kind may only go where such an app has a sentence for.
	known := []string{"typed", "that", "place", "own", "all", "admins", "human_or_admins"}
	for _, id := range slices.Sorted(maps.Keys(identity.Kinds)) {
		out := kindOut(words.ListedKind{ID: id, Kind: identity.Kinds[id]})
		assert.Equal(t, id, out.GetId())
		assert.Contains(t, known, out.GetGoesTo(), id)
		assert.Contains(t, []string{"mail", "text"}, out.GetChannel(), id)
	}
}

func TestWordsWordsIn(t *testing.T) {
	t.Parallel()
	whole := &identitypb.MessageWords{
		Kind: "invitation", Language: "pt-BR", Subject: " Convite ", Body: "Olá,\r\n{link}", Button: "Entrar", Version: 7,
		UpdatedAt: timestamppb.New(time.UnixMilli(5)),
	}
	assert.Equal(t, identity.Words{
		Kind: "invitation", Language: "pt-BR", Subject: " Convite ", Body: "Olá,\r\n{link}", Button: "Entrar", Version: 7,
	}, wordsIn(whole), "when they were saved is not the caller's to say")
	assert.Equal(t, identity.Words{}, wordsIn(&identitypb.MessageWords{}))
}

func TestWordsWordsOut(t *testing.T) {
	t.Parallel()
	filled := callsFilled[identity.Words]()
	callsAllSet(t, wordsOut(filled))
	callsAllArrive(t, filled, func(w identity.Words) proto.Message { return wordsOut(w) }, "ProjectID", "UpdatedBy")

	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	callsSame(t, &identitypb.MessageWords{
		Kind: "invitation", Language: "en", Subject: "Join us", Body: "{link}", Button: "Join", Version: 7, UpdatedAt: timestamppb.New(at),
	}, wordsOut(identity.Words{
		ProjectID: "example", Kind: "invitation", Language: "en", Subject: "Join us", Body: "{link}", Button: "Join", Version: 7,
		UpdatedBy: "dana", UpdatedAtMs: at.UnixMilli(),
	}))
	assert.Nil(t, wordsOut(identity.Words{Kind: "invitation", Language: "en", Body: "{link}"}).GetUpdatedAt(),
		"built-in words were never saved")
}
