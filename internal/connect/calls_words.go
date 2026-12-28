package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/words"
)

// wordsCalls serves the calls about what people see: the looks, the messages and their words, and the list of places
// where a name is shown.
type wordsCalls struct{ words *words.Service }

// GetLook says what to show of the project the request resolved to, and of one of its companies. The product a request
// names has chosen the project before this runs, so it is not read here.
func (c wordsCalls) GetLook(ctx context.Context, req *connect.Request[identitypb.GetLookRequest]) (*connect.Response[identitypb.GetLookResponse], error) {
	look, err := c.words.Look(ctx, req.Msg.GetTenantId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetLookResponse{Look: lookOut(look)}), nil
}

// SetTenantLook saves a company's mark, who its people ask, and its language.
func (c wordsCalls) SetTenantLook(ctx context.Context, req *connect.Request[identitypb.SetTenantLookRequest]) (*connect.Response[identitypb.SetTenantLookResponse], error) {
	tenantID, look := req.Msg.GetTenantId(), req.Msg.GetLook()
	if look == nil {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.LookInvalid, "The request has no look to save.")
	}
	if look.GetTenantId() != "" && look.GetTenantId() != tenantID {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.LookInvalid,
			"The look names another company than the request.")
	}
	shown, err := c.words.SetTenantLook(ctx, tenantID, tenantLookIn(look))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetTenantLookResponse{Look: tenantLookOut(shown)}), nil
}

// ListMessageKinds lists every message a person can get.
func (c wordsCalls) ListMessageKinds(ctx context.Context, req *connect.Request[identitypb.ListMessageKindsRequest]) (*connect.Response[identitypb.ListMessageKindsResponse], error) {
	listed, err := c.words.ListKinds(ctx, req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	kinds := make([]*identitypb.MessageKind, len(listed.Kinds))
	for i, k := range listed.Kinds {
		kinds[i] = kindOut(k)
	}
	return connect.NewResponse(&identitypb.ListMessageKindsResponse{
		Kinds: kinds, Own: allWordsOut(listed.Own), Stopped: listed.Stopped,
	}), nil
}

// SetMessageWords saves the project's own words for one kind in one language, or takes them away.
func (c wordsCalls) SetMessageWords(ctx context.Context, req *connect.Request[identitypb.SetMessageWordsRequest]) (*connect.Response[identitypb.SetMessageWordsResponse], error) {
	if req.Msg.GetWords() == nil {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.WordsRefused, "The request has no words to save.")
	}
	kept, err := c.words.SetWords(ctx, req.Msg.GetProjectId(), wordsIn(req.Msg.GetWords()))
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SetMessageWordsResponse{Words: wordsOut(kept)}), nil
}

// GetMessagePreview draws a message with examples in it.
func (c wordsCalls) GetMessagePreview(ctx context.Context, req *connect.Request[identitypb.GetMessagePreviewRequest]) (*connect.Response[identitypb.GetMessagePreviewResponse], error) {
	preview := words.PreviewOf{
		ProjectID: req.Msg.GetProjectId(),
		Kind:      req.Msg.GetKind(),
		Language:  req.Msg.GetLanguage(),
		TenantID:  req.Msg.GetTenantId(),
	}
	if own := req.Msg.GetWords(); own != nil {
		if namesAnother(own.GetKind(), preview.Kind) || namesAnother(own.GetLanguage(), preview.Language) {
			return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.WordsRefused,
				"The words are of another kind or language than the request.")
		}
		tried := wordsIn(own)
		preview.Words = &tried
	}
	drawn, err := c.words.Preview(ctx, preview)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.GetMessagePreviewResponse{
		From:     drawn.From,
		ReplyTo:  drawn.ReplyTo,
		Subject:  drawn.Subject,
		Text:     drawn.Text,
		Html:     drawn.HTML,
		Language: drawn.Language,
	}), nil
}

// namesAnother says whether words name something, and something else than the request they came in. Words that name
// nothing are of what the request asks for.
func namesAnother(own, asked string) bool { return own != "" && own != asked }

// SendTestMessage sends the caller one message to an address or number of their own.
func (c wordsCalls) SendTestMessage(ctx context.Context, req *connect.Request[identitypb.SendTestMessageRequest]) (*connect.Response[identitypb.SendTestMessageResponse], error) {
	if req.Msg.GetIdentifierId() == "" {
		return nil, identity.Refuse(connect.CodeInvalidArgument, refusal.TestAddressNotOwn,
			"The request does not say which of the caller's own addresses or numbers the test goes to.")
	}
	shown, err := c.words.SendTest(ctx, words.PreviewOf{
		ProjectID: req.Msg.GetProjectId(),
		Kind:      req.Msg.GetKind(),
		Language:  req.Msg.GetLanguage(),
		TenantID:  req.Msg.GetTenantId(),
	}, req.Msg.GetIdentifierId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.SendTestMessageResponse{Shown: shown}), nil
}

// ListSurfaces lists every place where a person sees a name.
func (c wordsCalls) ListSurfaces(ctx context.Context, req *connect.Request[identitypb.ListSurfacesRequest]) (*connect.Response[identitypb.ListSurfacesResponse], error) {
	list, err := c.words.List(ctx, req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	surfaces := make([]*identitypb.Surface, len(list))
	for i, s := range list {
		surfaces[i] = surfaceOut(s)
	}
	return connect.NewResponse(&identitypb.ListSurfacesResponse{Surfaces: surfaces}), nil
}
