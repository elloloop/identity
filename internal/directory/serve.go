package directory

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/scim"
)

// maxBody is the most one message may hold. A person is a few hundred bytes, and a directory that sends every
// attribute it has stays far below it.
const maxBody = 1 << 20

// maxGroupBody is the most one message about a group may hold. The largest names scim.MaxGroupMembers people, each with
// their id, their name and where they are found, which is some 200 bytes.
const maxGroupBody = 16 << 20

// heardEveryMs is how often it is written that a directory was heard from. It is shown by the day.
const heardEveryMs = 60_000

// wrongToken is what everybody is told who may not speak for a directory, whatever the reason.
const wrongToken = "The token is missing or is not this directory's."

// clientIPHeader is where the server puts the address a request came from, once it has read it from the proxies it
// trusts. Whatever a caller sent under this name is gone by then.
const clientIPHeader = "X-Client-IP"

// ServeHTTP serves every directory: the companies' and the projects'. It finds out from the path alone whose directory
// is meant, asks for that one's token, and only then reads what was sent. From there on the request can reach nothing
// but the people and the groups of that company, or the accounts the project's directory made itself.
//
// Everything is read and written in the project the path names, whatever address the request came to. A company that
// staff suspended is still listened to: whoever leaves meanwhile must be out when it comes back.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	a, named := whose(r.URL.Path)
	a.projectID = servedProject(a.projectID, identity.ProjectOf(ctx).ID, s.mainProject)
	if !named || a.projectID == "" {
		failed(w, http.StatusNotFound, "There is no directory at this address.")
		return
	}

	inProject, err := s.projects.With(ctx, a.projectID)
	var off *identity.Refusal
	switch {
	case errors.As(err, &off):
		s.refuse(ctx, w, r, a, refusal.DirectoryProjectOff)
		return
	case err != nil:
		s.unavailable(ctx, w, a, fmt.Errorf("reading the project of a directory: %w", err))
		return
	}
	ctx = inProject

	reason, err := s.listen(ctx, a, r.Header.Get("Authorization"))
	switch {
	case err != nil:
		s.unavailable(ctx, w, a, err)
		return
	case reason != "":
		s.refuse(ctx, w, r, a, reason)
		return
	}

	credential, id := "directory", "tenant:"+a.tenantID
	if a.tenantID == "" {
		credential, id = "project_directory", "project:"+a.projectID
	}
	observability.SetVerifiedCaller(ctx, "directory", id)
	ctx = identity.WithCaller(ctx, identity.Caller{
		Procedure: "SCIM " + r.Method, Credential: credential,
		Network: r.Header.Get(clientIPHeader), UserAgent: r.UserAgent(),
	})
	token, _ := bearer(r.Header.Get("Authorization"))
	r = r.WithContext(context.WithValue(ctx, spokenKey{}, spokenWith{token: token}))
	r.Body = http.MaxBytesReader(w, r.Body, mostOf(r.URL.Path, a))
	s.provider(a).Handler(a.base).ServeHTTP(w, r)
}

// mostOf is how many bytes the message at a path of a directory may hold.
func mostOf(path string, a asked) int64 {
	if a.tenantID != "" && strings.HasPrefix(path, a.base+"/Groups") {
		return maxGroupBody
	}
	return maxBody
}

// provider is the SCIM server of one directory. Only a company's has groups: the project's keeps accounts and nothing
// about who belongs together.
func (s *Service) provider(a asked) *scim.Provider {
	provider := scim.NewProvider(s.peopleOf(a))
	if a.tenantID == "" {
		return provider
	}
	return provider.WithGroups(groupStore{s: s, tenantID: a.tenantID})
}

// peopleOf is what the SCIM provider reads and writes for one directory, and the fence around it: a company's token
// gets the company's own store and no other, the project's gets the project's. Nothing else chooses.
func (s *Service) peopleOf(a asked) scim.Store {
	if a.tenantID == "" {
		return projectStore{s: s}
	}
	return companyStore{s: s, tenantID: a.tenantID}
}

// listen says why a request may not speak for a directory, or nothing when it carries that directory's token. It also
// keeps that the directory was heard from, which is how an admin sees that it went quiet.
//
// The tokens are read before the header is, so every reason costs the same read. A store that cannot write that the
// directory was heard from would lose what it sends next, so that is an error.
func (s *Service) listen(ctx context.Context, a asked, authorization string) (refusal.Reason, error) {
	tokens, err := s.tokensOf(ctx, a.tenantID)
	if err != nil {
		return "", err
	}
	if len(tokens.current) == 0 && len(tokens.before) == 0 {
		return refusal.DirectoryTokenNone, nil
	}
	presented, there := bearer(authorization)
	if !there {
		return refusal.DirectoryTokenMissing, nil
	}
	now := s.now()
	if !matches(presented, tokens.current, tokens.before, tokens.beforeUntilMs, now) {
		return refusal.DirectoryTokenUnknown, nil
	}
	if a.tenantID == "" {
		return "", nil
	}
	if err := s.tokens.Heard(ctx, a.tenantID, now, heardEveryMs); err != nil {
		return "", fmt.Errorf("keeping that a directory was heard from: %w", err)
	}
	return "", nil
}

// spokenKey is where the context of a directory's message has the token the message came with.
type spokenKey struct{}

// spokenWith is that token. It is a type of its own, as a context that is written down shows the text in it.
type spokenWith struct{ token string }

// stillSpeaks refuses a message whose token was taken away, or ran out, while the message waited for its turn. An
// admin who revokes a token wants nothing more of whoever has it, also not what is under way. An admin's own decision
// carries no token, and passes.
func (s *Service) stillSpeaks(ctx context.Context, tenantID string) error {
	with, isMessage := ctx.Value(spokenKey{}).(spokenWith)
	if !isMessage {
		return nil
	}
	tokens, err := s.tokensOf(ctx, tenantID)
	if err != nil {
		return err
	}
	if !matches(with.token, tokens.current, tokens.before, tokens.beforeUntilMs, s.now()) {
		return identity.Refuse(connect.CodeUnauthenticated, refusal.DirectoryTokenUnknown, wrongToken)
	}
	return nil
}

// tokensKept is what is kept of the tokens a directory is taken by: the one in use, and the one from before it, which
// is good until beforeUntilMs.
type tokensKept struct {
	current       []byte
	before        []byte
	beforeUntilMs int64
}

// tokensOf reads what is kept of the tokens of a company's directory, or of the project's own where tenantID is empty.
// It is empty where there are none.
func (s *Service) tokensOf(ctx context.Context, tenantID string) (tokensKept, error) {
	if tenantID == "" {
		row, err := s.projectTokens.ByProject(ctx)
		switch {
		case err != nil:
			return tokensKept{}, fmt.Errorf("reading the token of a project's directory: %w", err)
		case row == nil:
			return tokensKept{}, nil
		}
		return tokensKept{current: row.TokenSHA256}, nil
	}
	row, err := s.tokens.ByTenant(ctx, tenantID)
	switch {
	case err != nil:
		return tokensKept{}, fmt.Errorf("reading the token of a directory: %w", err)
	case row == nil:
		return tokensKept{}, nil
	}
	return tokensKept{current: row.TokenSHA256, before: row.BeforeSHA256, beforeUntilMs: row.BeforeUntilMs}, nil
}

// bearer reads the token out of an Authorization header, and says whether there is one. Nothing else is taken: a token
// in the URL would be in every log on the way.
func bearer(header string) (string, bool) {
	scheme, token, _ := strings.Cut(header, " ")
	token = strings.TrimSpace(token)
	if token == "" || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	return token, true
}
