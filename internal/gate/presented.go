package gate

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// The kinds of a project's machine credentials, as Rule.Credential and project_credentials.kind say them, and the two
// that are none of the project's credentials but a client's own id and secret.
const (
	directoryReader        = "directory_reader"
	projectDirectoryReader = "project_directory_reader"
	tenantOperator         = "tenant_operator"
	appClient              = "app_client"
	resourceServer         = "resource_server"
)

// credentialActive is the state of a credential that is in use.
const credentialActive = "active"

// Presented are the credentials a request came with beside its token, as the edge read them. It is never logged.
type Presented struct {
	// AdminSecret is the server's own secret.
	AdminSecret string
	// Keys are the machine credentials sent, by the kind their header is for, each "<public id>.<secret>".
	Keys map[string]string
	// ClientID and ClientSecret are an app's, or a resource server's, own.
	ClientID, ClientSecret string
	// ProjectKey says that the request named its project by that project's key, so that the project of the context is one
	// the caller chose. A machine credential of any other then does not serve.
	ProjectKey bool
}

// machine is a credential that was found right.
type machine struct {
	kind string
	// name is what the credential is called wherever a row says who did something: its public id.
	name string
	// projectID is the project it belongs to, and whose things it reaches.
	projectID string
}

// credentialsAsked says which kinds of credential a row takes for this request, each by itself. A row that takes
// "directory_reader" takes it only for a request that names a tenant, and asks for "project_directory_reader" where
// none is named. A row the product's staff may call takes "tenant_operator", beside a kind of its own where it has one.
func credentialsAsked(rule identity.Rule, named identity.Named) []string {
	var kinds []string
	switch {
	case rule.Credential == "":
	case rule.Credential == directoryReader && named.TenantID == "":
		kinds = append(kinds, projectDirectoryReader)
	default:
		kinds = append(kinds, rule.Credential)
	}
	if rule.Staff && rule.Credential != tenantOperator {
		kinds = append(kinds, tenantOperator)
	}
	return kinds
}

// credential checks the machine credential a row takes, where the request came with one. Nil without an error means it
// came with none, and the token decides. A wrong one is refused, and the token is never looked at in its place. So are
// two that the row would each take, as nobody could say which of them makes the call.
func (s *Service) credential(ctx context.Context, rule identity.Rule, named identity.Named, p Presented) (*machine, error) {
	var came []string
	for _, kind := range credentialsAsked(rule, named) {
		if p.brings(kind) {
			came = append(came, kind)
		}
	}
	switch {
	case len(came) == 0:
		return nil, nil //nolint:nilnil // Nil is "none came with the request", and the token decides.
	case len(came) > 1:
		return nil, s.credentialRefused(ctx, strings.Join(came, " and "), refusal.CredentialTwo, "")
	case came[0] == appClient:
		return s.clientOf(ctx, appClient, named, p, s.secrets.AppClient)
	case came[0] == resourceServer:
		return s.clientOf(ctx, resourceServer, named, p, s.secrets.ResourceServer)
	default:
		projects := []string{named.ProjectID}
		if p.ProjectKey {
			projects = append(projects, identity.ProjectOf(ctx).ID)
		}
		return s.machineOf(ctx, came[0], p.key(came[0]), projects)
	}
}

// brings says whether a credential of a kind came with the request, right or wrong.
func (p Presented) brings(kind string) bool {
	if kind == appClient || kind == resourceServer {
		return p.sentClient()
	}
	return p.key(kind) != ""
}

// key is what came in the header for a kind. Both kinds that read the directory are sent in one header, and the row
// says which one it is.
func (p Presented) key(kind string) string {
	if kind == projectDirectoryReader {
		kind = directoryReader
	}
	return p.Keys[kind]
}

// sentClient says whether a client's own id or secret came with the request. Half of the two is a wrong one.
func (p Presented) sentClient() bool { return p.ClientID != "" || p.ClientSecret != "" }

// clientOf checks an app's or a resource server's own id and secret. It is a client of the project the request came to,
// and asks about no other.
func (s *Service) clientOf(ctx context.Context, kind string, named identity.Named, p Presented,
	right func(ctx context.Context, id, secret string) (bool, error),
) (*machine, error) {
	ok, err := right(ctx, p.ClientID, p.ClientSecret)
	if err != nil {
		return nil, fmt.Errorf("checking a credential of the kind %s: %w", kind, err)
	}
	if !ok {
		// Whoever keeps these secrets says to nobody but its own log what was wrong.
		return nil, s.credentialRefused(ctx, kind, refusal.CredentialRefused, "")
	}
	project := identity.ProjectOf(ctx).ID
	if named.ProjectID != "" && named.ProjectID != project {
		return nil, s.credentialRefused(ctx, kind, refusal.CredentialOtherProject, p.ClientID)
	}
	return &machine{kind: kind, name: p.ClientID, projectID: project}, nil
}

// machineOf checks a key against the credential it names, which has to be of every project the request names.
func (s *Service) machineOf(ctx context.Context, kind, key string, projects []string) (*machine, error) {
	publicID, secret, ok := splitKey(key)
	if !ok {
		return nil, s.credentialRefused(ctx, kind, refusal.CredentialUnknown, "")
	}
	// The secret is hashed before the read, so an id nobody has takes as long as one somebody has.
	hash := hashOf(secret)
	row, err := s.reads.Credential(ctx, publicID)
	if err != nil {
		return nil, fmt.Errorf("reading a credential of the kind %s: %w", kind, err)
	}
	for _, project := range projects {
		if why := judgeCredential(row, kind, hash, project); why != "" {
			return nil, s.credentialRefused(ctx, kind, why, publicIDOf(row))
		}
	}
	return &machine{kind: kind, name: row.PublicID, projectID: row.ProjectID}, nil
}

// credentialRefused is the one answer for every credential that does not serve, and writes which it was. The id is in
// the line only where there is such a credential, as anything can be sent in its place.
func (s *Service) credentialRefused(ctx context.Context, kind string, why refusal.Reason, publicID string) error {
	fields := []zap.Field{zap.String("reason", string(why)), zap.String("kind", kind)}
	if publicID != "" {
		fields = append(fields, zap.String("credential", publicID))
	}
	observability.LoggerFor(ctx, s.log).Warn("machine_credential_refused", fields...)
	return identity.Refuse(connect.CodeUnauthenticated, refusal.CredentialRefused,
		"the credential is not valid for this call")
}

// publicIDOf is the public id of a credential, or nothing where there is none.
func publicIDOf(row *store.ProjectCredential) string {
	if row == nil {
		return ""
	}
	return row.PublicID
}

// splitKey parts a key into its public id and its secret.
func splitKey(key string) (publicID, secret string, ok bool) {
	publicID, secret, _ = strings.Cut(key, ".")
	if publicID == "" || secret == "" {
		return "", "", false
	}
	return publicID, secret, true
}

// judgeCredential says why a credential does not serve, or nothing. Its secret is compared before its state, so whoever
// lacks it does not learn that it was revoked.
func judgeCredential(row *store.ProjectCredential, kind, secretHash, wantProject string) refusal.Reason {
	switch {
	case row == nil || row.Kind != kind:
		return refusal.CredentialUnknown
	case subtle.ConstantTimeCompare([]byte(secretHash), []byte(row.SecretHash)) != 1:
		return refusal.CredentialSecret
	case row.Status != credentialActive:
		return refusal.CredentialRevoked
	case wantProject != "" && row.ProjectID != wantProject:
		return refusal.CredentialOtherProject
	default:
		return ""
	}
}

// hashOf is what is kept of a machine credential's secret. The secret is long and random, so one plain digest is enough.
func hashOf(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// serverSecret says whether this request may go on as the server itself, by its secret. Only the call that makes the
// first platform admin takes it, and that call changes nothing once there is one.
//
// The secret sent with any other call opens nothing there, and the token decides. It is counted all the same, as it is
// then in the hands of somebody who tries what it opens.
func (s *Service) serverSecret(ctx context.Context, procedure string, p Presented) (bool, error) {
	if procedure != firstPlatformAdmin {
		if p.AdminSecret != "" {
			s.meters.Secret(ctx, procedure, false)
			observability.LoggerFor(ctx, s.log).Warn("operator_secret_opens_nothing", zap.String("call", procedure))
		}
		return false, nil
	}
	err := s.firstAdminAllowed(p.AdminSecret)
	if p.AdminSecret != "" {
		s.meters.Secret(ctx, procedure, err == nil)
	}
	return err == nil, err
}

// firstAdminAllowed refuses the call that makes the first platform admin where this server does not serve it, and where
// the secret is not its own.
//
// Whether there is a platform admin already is for the statement that makes the first, as two calls may come at once,
// and as the same call sent again is answered as it was.
func (s *Service) firstAdminAllowed(secret string) error {
	switch {
	case s.host.AdminSecret == "" || s.host.StaffProjectID == "":
		return identity.Refuse(connect.CodeUnimplemented, refusal.OperatorNotSetUp,
			"this server has no project for its staff, or no secret to make its first platform admin with")
	case s.host.FirstAdminOff:
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.FirstAdminOff,
			"this server makes no first platform admin by its secret")
	case subtle.ConstantTimeCompare([]byte(hashOf(secret)), []byte(hashOf(s.host.AdminSecret))) != 1:
		return identity.Refuse(connect.CodePermissionDenied, refusal.OperatorSecretWrong,
			"this call takes the server's own secret")
	default:
		return nil
	}
}
