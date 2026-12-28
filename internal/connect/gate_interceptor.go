package connect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"golang.org/x/text/language"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
)

// The headers of two machine credentials, each "<public id>.<secret>": that of whoever carries the project's mail to its
// readers, and that of whoever has the mailboxes on its tenants' domains. The other headers are declared beside the calls
// that take them.
const (
	DeliveryReporterKeyHeader = "X-Delivery-Reporter-Key"
	MailHostKeyHeader         = "X-Mail-Host-Key"
)

// EdgeDeps is what an Edge works with.
type EdgeDeps struct {
	Gate     *gate.Service
	Names    *gate.Names
	Projects identity.Projects
	Offers   identity.Offers
	Log      *zap.Logger
}

// Edge stands before every handler, whichever way a call came. It asks the gate, hands the handler who calls and which
// project the call is about, and turns what a handler refuses into what the contract answers.
type Edge struct {
	gate     *gate.Service
	names    *gate.Names
	projects identity.Projects
	offers   identity.Offers
	log      *zap.Logger
}

var _ connect.Interceptor = (*Edge)(nil)

// NewEdge returns the edge of a server.
func NewEdge(d EdgeDeps) *Edge {
	return &Edge{gate: d.Gate, names: d.Names, projects: d.Projects, offers: d.Offers, log: d.Log}
}

// WrapUnary puts the gate before a handler. The interceptor that records outcomes stands outside of this one, so a
// refusal of the gate is counted like any other.
func (e *Edge) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if req.Spec().IsClient {
			return next(ctx, req)
		}
		msg, ok := req.Any().(proto.Message)
		if !ok {
			return nil, e.Answer(ctx, fmt.Errorf("the request of %s is no message", req.Spec().Procedure))
		}
		ctx, err := e.Admit(ctx, req.Spec().Procedure, msg, req.Header())
		if err != nil {
			// An app that makes an older call knows other words than the gate's, and no handler runs that could say them.
			return nil, e.Answer(ctx, older.AtTheDoor(shortName(req.Spec().Procedure), err))
		}
		res, err := next(ctx, req)
		if err != nil {
			return nil, e.Answer(ctx, err)
		}
		return res, nil
	}
}

// WrapStreamingClient leaves this server's own calls to others alone.
func (e *Edge) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

// WrapStreamingHandler serves no stream. The contract has none, and one added without a gate would be open to all.
func (e *Edge) WrapStreamingHandler(connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(context.Context, connect.StreamingHandlerConn) error {
		return connect.NewError(connect.CodeUnimplemented, nil)
	}
}

// Admit asks the gate about one call, and returns the context its handler runs in. procedure is the full one, with the
// service before the call's name. With an error too the context has whoever calls in it, for Answer.
//
// A handler reads its project from the context alone, whether the call came from inside the project or from the
// console.
func (e *Edge) Admit(ctx context.Context, procedure string, msg proto.Message, h http.Header) (context.Context, error) {
	v := middleware.VerifiedOf(ctx)
	caller := callerFrom(shortName(procedure), middleware.ClientIPFromContext(ctx), v, h)
	ctx = identity.WithCaller(ctx, caller)
	if v.Err != nil {
		// Nobody can say who asks, so no call is served, not even one that asks nothing of them.
		return ctx, e.fault(ctx, connect.CodeUnavailable, "who makes the call cannot be checked now; try again", v.Err)
	}
	if v.Refused == refusal.TokenOfAProgram {
		// A program acts for somebody in a service of the project, and never here: not even by a call that asks nothing, nor
		// beside a credential that would pass.
		return ctx, identity.Refuse(connect.CodeUnauthenticated, v.Refused, "the token of an app or a program opens no call here")
	}
	named, err := e.names.Named(caller.Procedure, msg)
	if err != nil {
		return ctx, err
	}
	admitted, err := e.gate.Admit(ctx, gate.Call{
		Procedure: caller.Procedure, Named: named, Caller: caller, Presented: presentedIn(h),
		Product: productIn(msg), Unnamed: middleware.ProjectUnnamed(ctx),
	})
	if err != nil {
		return ctx, whyNobody(err, v)
	}
	return e.passed(ctx, admitted)
}

// Again asks the gate about another call inside of one that passed, for the same caller. A call that does the work of a
// smaller one for many rows asks it for each, so that no row passes that the smaller call would refuse. call is the
// smaller one's name, and msg its request with everything in it that it names.
//
// The context it returns is the one that call's own handler would run in. A machine credential passes nothing here, as
// it was shown to the call that is running and to no other.
func (e *Edge) Again(ctx context.Context, call string, msg proto.Message) (context.Context, error) {
	caller := identity.CallerOf(ctx)
	if caller.ProjectID != identity.ProjectOf(ctx).ID {
		return ctx, fmt.Errorf("asking again about %s: the project here is not the one of the caller's token", call)
	}
	named, err := e.names.Named(call, msg)
	if err != nil {
		return ctx, err
	}
	admitted, err := e.gate.Admit(ctx, gate.Call{Procedure: call, Named: named, Caller: caller})
	if err != nil {
		return ctx, err
	}
	return e.passed(ctx, admitted)
}

// passed is the context a handler runs in once the gate has answered, and refuses a caller who has steps left to take.
func (e *Edge) passed(ctx context.Context, admitted gate.Admitted) (context.Context, error) {
	if len(admitted.Missing) > 0 {
		return ctx, identity.Refuse(connect.CodeFailedPrecondition, refusal.MoreProofNeeded,
			"prove more, and send the call again").Until(admitted.Missing)
	}
	// The caller goes in before the project: a suspended one is there for the operator and for nobody else.
	ctx = identity.WithCaller(ctx, admitted.Caller)
	if admitted.ProjectID == identity.ProjectOf(ctx).ID {
		return ctx, nil
	}
	in, err := e.projects.With(ctx, admitted.ProjectID)
	if err != nil {
		return ctx, err
	}
	return in, nil
}

// productIn is the product a request names, by which an app says whose it is, and empty where the request has no such
// field. A proof that is begun and finished in one call has it in the part that begins it.
func productIn(msg proto.Message) string {
	if finish, is := msg.(*identitypb.FinishProofRequest); is {
		return finish.GetStart().GetProduct()
	}
	if named, has := msg.(interface{ GetProduct() string }); has {
		return named.GetProduct()
	}
	return ""
}

// The most of a user agent that is kept, in characters.
const mostUserAgent = 512

// callerFrom says who calls, from what was verified and never from what a header claims. Staff, Operator, Credential
// and Reason stay empty: they are the gate's to say.
func callerFrom(procedure, network string, v middleware.Verified, h http.Header) identity.Caller {
	caller := identity.Caller{
		Procedure: procedure, Network: network, UserAgent: userAgentIn(h), Language: languageIn(h),
	}
	if v.Claims != nil {
		caller.UserID, caller.SID, caller.ProjectID = v.Claims.Sub, v.Claims.SID, v.Claims.Project
		caller.Claims = session.ClaimsOf(v.Claims)
	}
	return caller
}

// userAgentIn is what an app calls itself, fit for a list people read: on one line, and not without end.
func userAgentIn(h http.Header) string {
	kept, count := strings.Builder{}, 0
	for _, r := range h.Get("User-Agent") {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		if count == mostUserAgent {
			break
		}
		kept.WriteRune(r)
		count++
	}
	return kept.String()
}

// languageIn is the language a caller would rather read, in the form a message's language is kept in: a language,
// with its script and its region where they are said. It is empty where a request asks for none, or for any.
func languageIn(h http.Header) string {
	// A header that cannot be read asks for no language, and an app is not turned away for its browser's setting.
	tags, _, err := language.ParseAcceptLanguage(strings.Join(h.Values("Accept-Language"), ","))
	if err != nil {
		return ""
	}
	for _, tag := range tags {
		base, script, region := tag.Raw()
		if base.String() == "und" || base.String() == "mul" {
			continue
		}
		if plain, err := language.Compose(base, script, region); err == nil {
			return plain.String()
		}
	}
	return ""
}

// keyHeaders are the headers a project's machine credentials come in, and the kind each is for.
var keyHeaders = map[string]string{
	DirectoryKeyHeader:                 "directory_reader",
	middleware.TenantOperatorKeyHeader: "tenant_operator",
	AccountClassifierKeyHeader:         "account_classifier",
	ManagedChildKeyHeader:              "managed_child_reader",
	DeliveryReporterKeyHeader:          "delivery_reporter",
	MailHostKeyHeader:                  "mail_host",
}

// presentedIn reads the credentials a request came with. A header sent twice is none at all, as nobody can say which
// of the two was meant.
func presentedIn(h http.Header) gate.Presented {
	p := gate.Presented{
		AdminSecret: single(h, middleware.AdminAPISecretHeader),
		Keys:        map[string]string{},
		// The resolver goes by that key as soon as there is one, whether or not it is sent once.
		ProjectKey: h.Get(middleware.ProjectKeyHeader) != "",
	}
	for header, kind := range keyHeaders {
		if key := single(h, header); key != "" {
			p.Keys[kind] = key
		}
	}
	p.ClientID, p.ClientSecret = clientIn(single(h, "Authorization"))
	return p
}

// clientIn reads the id and the secret of a client from an Authorization header, where RFC 6749 section 2.3.1 has both
// in URL form, so either may have a colon in it. What cannot be read is none, and the gate then says that one is
// needed.
func clientIn(authorization string) (id, secret string) {
	id, secret, ok := (&http.Request{Header: http.Header{"Authorization": {authorization}}}).BasicAuth()
	if !ok {
		return "", ""
	}
	id, idErr := url.QueryUnescape(id)
	secret, secretErr := url.QueryUnescape(secret)
	if idErr != nil || secretErr != nil {
		return "", ""
	}
	return id, secret
}

// single is the value of a header that was sent once, and empty where it was not sent or was sent more than once.
func single(h http.Header, name string) string {
	if values := h.Values(name); len(values) == 1 {
		return values[0]
	}
	return ""
}

// whyNobody puts the reason a token was refused in place of "no token came", which is what the gate saw. The caller is
// told the same for every reason, so the client renews its token and learns no more. Only a token of another project
// is told so, as a new one of the same project would not pass either.
func whyNobody(err error, v middleware.Verified) error {
	var refused *identity.Refusal
	if v.Refused == "" || !errors.As(err, &refused) || refused.Reason != refusal.MissingBearer {
		return err
	}
	if v.Refused == refusal.TokenProjectMismatch {
		return identity.Refuse(connect.CodePermissionDenied, v.Refused, "access token was issued for a different project")
	}
	return identity.Refuse(connect.CodeUnauthenticated, v.Refused, "Invalid or expired access token")
}

// shortName is a call's name as identity.Asks has it.
func shortName(procedure string) string { return procedure[strings.LastIndexByte(procedure, '/')+1:] }
