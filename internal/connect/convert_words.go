package connect

import (
	"strings"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/words"
)

// lookOut writes a look for the contract. No company leaves tenant unset.
func lookOut(l identity.Look) *identitypb.Look {
	out := &identitypb.Look{
		Name:       l.Name,
		LogoUrl:    l.LogoURL,
		Color:      l.Color,
		Support:    l.Support,
		TermsUrl:   l.TermsURL,
		PrivacyUrl: l.PrivacyURL,
		Languages:  l.Languages,
	}
	if l.Tenant != nil {
		out.Tenant = tenantLookOut(*l.Tenant)
	}
	return out
}

// tenantLookOut writes what a company shows. GetTenantInvitation and ListMyTenants answer with the same message.
func tenantLookOut(t identity.ShownTenant) *identitypb.TenantLook {
	return &identitypb.TenantLook{
		TenantId: t.TenantID,
		Name:     t.Name,
		Domain:   t.Domain,
		LogoUrl:  t.LogoURL,
		Help:     t.Help,
		Language: t.Language,
		Version:  t.Version,
	}
}

// tenantLookIn reads what a company saves. Its name and domain are not taken from the request.
func tenantLookIn(l *identitypb.TenantLook) identity.TenantLook {
	return identity.TenantLook{
		LogoURL:  strings.TrimSpace(l.GetLogoUrl()),
		Help:     strings.TrimSpace(l.GetHelp()),
		Language: strings.TrimSpace(l.GetLanguage()),
		Version:  l.GetVersion(),
	}
}

// kindOut writes one kind of message.
func kindOut(k words.ListedKind) *identitypb.MessageKind {
	values := make([]*identitypb.MessageValue, len(k.Values))
	for i, v := range k.Values {
		values[i] = &identitypb.MessageValue{Name: v.Name, Meaning: v.Meaning, Example: v.Example}
	}
	return &identitypb.MessageKind{
		Id:       k.ID,
		Channel:  k.Kind.Channel,
		SentWith: k.Kind.With,
		GoesTo:   string(k.Kind.GoesTo),
		Values:   values,
		Required: k.Kind.Required,
		MayStop:  k.Kind.MayStop,
		BuiltIn:  allWordsOut(k.BuiltIn),
	}
}

// wordsIn reads the words of a request.
func wordsIn(w *identitypb.MessageWords) identity.Words {
	return identity.Words{
		Kind:     w.GetKind(),
		Language: w.GetLanguage(),
		Subject:  w.GetSubject(),
		Body:     w.GetBody(),
		Button:   w.GetButton(),
		Version:  w.GetVersion(),
	}
}

// wordsOut writes words for the contract. Built-in ones were never saved, so they have no time.
func wordsOut(w identity.Words) *identitypb.MessageWords {
	return &identitypb.MessageWords{
		Kind:      w.Kind,
		Language:  w.Language,
		Subject:   w.Subject,
		Body:      w.Body,
		Button:    w.Button,
		Version:   w.Version,
		UpdatedAt: msToTimestamp(w.UpdatedAtMs),
	}
}

// allWordsOut writes a list of words, in its order.
func allWordsOut(list []identity.Words) []*identitypb.MessageWords {
	out := make([]*identitypb.MessageWords, len(list))
	for i, w := range list {
		out[i] = wordsOut(w)
	}
	return out
}

// surfaceOut writes one place where a name is seen.
func surfaceOut(s identity.Surface) *identitypb.Surface {
	return &identitypb.Surface{Id: s.ID, Shows: s.Shows, From: s.From, State: s.State, Setting: s.Setting}
}
