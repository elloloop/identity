package connect

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/settings"
)

// callsThatStay are the calls no area takes over: IdentityHandler answers them itself, over the services that go on as
// they are.
var callsThatStay = []string{
	// Projects, by the people who own them.
	"AddProjectAuthDomain", "CreateProject", "GetProjectConfig", "GetProjectEmailDelivery", "GetProjectSettings",
	"ListMyProjects", "ListProjectAuthDomains", "ListProjectSecrets", "SetPrimaryAuthDomain", "SetProjectSecret",
	"UpsertProjectConfig", "VerifyProjectAuthDomain",
	// Projects, by the host.
	"AdminAddProjectAuthDomain", "AdminAppointProjectOwner", "AdminClaimNativeProduct", "AdminCreateProject",
	"AdminCreateProjectCredential", "AdminDeleteProjectOAuthHostClient", "AdminDeleteProjectOAuthProvider",
	"AdminDescribeProjectSettings", "AdminGetProjectAssurance", "AdminGetServerSettings", "AdminListNativeProducts",
	"AdminListProjectMembers", "AdminListProjectOAuthProviders", "AdminListProjectSecrets", "AdminListProjects",
	"AdminReleaseNativeProduct", "AdminRemoveProjectMember", "AdminRevokeProjectCredential", "AdminSetProjectAssurance",
	"AdminSetProjectOAuthHostClient", "AdminSetProjectOAuthProvider",
	// The word of an app that a person is there.
	"CreateAssuranceChallenge", "IssueAssuranceToken", "RefreshAssuranceToken",
}

// methodsWrittenOn names the methods this package writes for a type itself, and not those the type has from what it
// embeds, which reflection does not tell apart.
func methodsWrittenOn(t *testing.T, typeName string) map[string]bool {
	t.Helper()
	files, err := os.ReadDir(".")
	require.NoError(t, err)
	written := map[string]bool{}
	for _, file := range files {
		if !strings.HasSuffix(file.Name(), ".go") || strings.HasSuffix(file.Name(), "_test.go") {
			continue
		}
		source, err := parser.ParseFile(token.NewFileSet(), file.Name(), nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, decl := range source.Decls {
			method, ok := decl.(*ast.FuncDecl)
			if !ok || method.Recv == nil {
				continue
			}
			receiver := method.Recv.List[0].Type
			if pointer, ok := receiver.(*ast.StarExpr); ok {
				receiver = pointer.X
			}
			if name, ok := receiver.(*ast.Ident); ok && name.Name == typeName {
				written[method.Name.Name] = true
			}
		}
	}
	return written
}

// areasAnswering names the call structs that have a method of that name.
func areasAnswering(call string) []string {
	var answering []string
	for part := range reflect.TypeFor[areaCalls]().Fields() {
		if part.Type == reflect.TypeFor[unbuilt]() {
			continue
		}
		if _, has := part.Type.MethodByName(call); has {
			answering = append(answering, part.Name)
		}
	}
	return answering
}

func TestEveryCallIsAnsweredOnce(t *testing.T) {
	t.Parallel()
	stays := map[string]bool{}
	for _, call := range callsThatStay {
		assert.False(t, stays[call], "%s is on the list twice", call)
		stays[call] = true
	}
	require.Len(t, stays, 36)

	onHandler := methodsWrittenOn(t, reflect.TypeFor[IdentityHandler]().Name())
	contract := reflect.TypeFor[identityv1connect.IdentityServiceHandler]()
	for i := range contract.NumMethod() {
		call := contract.Method(i).Name
		answering := areasAnswering(call)
		if stays[call] {
			assert.Empty(t, answering, "%s stays on the handler, and an area answers it too", call)
			assert.True(t, onHandler[call], "%s stays on the handler, which does not answer it", call)
			delete(stays, call)
			continue
		}
		assert.Len(t, answering, 1, "%s must be answered by one area: %v", call, answering)
	}
	assert.Empty(t, stays, "calls that stay and that the contract does not have")
}

func TestEveryCallStructHasItsServices(t *testing.T) {
	t.Parallel()
	given := Areas{
		Apps:        struct{ AppService }{},
		Looks:       struct{ AppLooks }{},
		Assurance:   struct{ Assurance }{},
		Attached:    struct{ identity.Attaching }{},
		Directories: struct{ Directories }{},
		Messages:    struct{ messages }{},
		Offers:      struct{ identity.Offers }{},
		Programs:    struct{ ProgramService }{},
	}
	places := reflect.ValueOf(&given).Elem()
	for i := range places.NumField() {
		if place := places.Field(i); place.Kind() == reflect.Pointer {
			place.Set(reflect.New(place.Type().Elem()))
		}
		require.False(t, places.Field(i).IsZero(), "this test gives no %s", places.Type().Field(i).Name)
	}

	made := reflect.ValueOf(newAreaCalls(given))
	for i := range made.NumField() {
		calls := made.Field(i)
		if calls.Type() == reflect.TypeFor[unbuilt]() {
			continue
		}
		for j := range calls.NumField() {
			assert.False(t, calls.Field(j).IsZero(), "%s has no %s", calls.Type().Name(), calls.Type().Field(j).Name)
		}
	}
}

func TestProjectSettingsAreReadWhereTheyAreKept(t *testing.T) {
	t.Parallel()
	kept, auth, console := &settings.Service{}, &service.AuthService{}, &service.ProjectConsoleService{}
	cfg := asksConfig()

	own := NewProjectSettings(kept, cfg, auth, console)
	assert.Same(t, kept, own.Service)
	assert.Same(t, cfg, own.cfg)
	assert.Same(t, auth, own.auth)
	assert.Same(t, console, own.console)

	assert.Equal(t, ProjectApps{cfg: cfg, auth: auth}, NewProjectApps(cfg, nil, auth))
	assert.Equal(t, projectScopes{cfg: cfg}, NewProjectScopes(cfg, nil))
	assert.Equal(t, olderProving{}, NewOlderProving(nil))
}
