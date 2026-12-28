package connect

import (
	"context"
	"reflect"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/directory"
	"github.com/elloloop/identity/internal/service"
)

// areasHandlerDirectories keeps the project it is asked about.
type areasHandlerDirectories struct {
	Directories
	asked []string
}

func (d *areasHandlerDirectories) ProjectToken(_ context.Context, projectID string) (directory.ProjectToken, error) {
	d.asked = append(d.asked, projectID)
	return directory.ProjectToken{}, nil
}

func TestAreasHandlerHasTheCallsOfEveryArea(t *testing.T) {
	t.Parallel()
	want := map[string]reflect.Type{}
	for part := range reflect.TypeFor[areaCalls]().Fields() {
		if part.Type != reflect.TypeFor[unbuilt]() {
			want[part.Name] = part.Type
		}
	}
	got := map[string]reflect.Type{}
	for part := range reflect.TypeFor[areasHandler]().Fields() {
		assert.True(t, part.Anonymous, "%s answers no call", part.Name)
		if part.Type != reflect.TypeFor[keptCalls]() {
			got[part.Name] = part.Type
		}
	}
	assert.Equal(t, want, got)

	// Each is the one made from the areas, and none was left empty.
	places := Areas{}
	filled := reflect.ValueOf(&places).Elem()
	for i := range filled.NumField() {
		if place := filled.Field(i); place.Kind() == reflect.Pointer {
			place.Set(reflect.New(place.Type().Elem()))
		}
	}
	made := reflect.ValueOf(newAreaCalls(places))
	handler := reflect.ValueOf(NewAreasHandler(places, &IdentityHandler{}))
	for name := range want {
		assert.True(t, made.FieldByName(name).Equal(handler.FieldByName(name)), "%s is another one", name)
	}
}

func TestAreasHandlerSendsACallWhereItIsAnswered(t *testing.T) {
	t.Parallel()
	directories := &areasHandlerDirectories{}
	handler := NewAreasHandler(Areas{Directories: directories}, &IdentityHandler{console: &service.ProjectConsoleService{}})

	// The kept handler has a method for this call as well.
	_, err := handler.GetProjectSCIMToken(t.Context(), connect.NewRequest(&identitypb.GetProjectSCIMTokenRequest{ProjectId: "acme"}))
	require.NoError(t, err)
	assert.Equal(t, []string{"acme"}, directories.asked)

	// No area answers this one, and the kept handler asks who calls.
	_, err = handler.ListMyProjects(t.Context(), connect.NewRequest(&identitypb.ListMyProjectsRequest{}))
	assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
}
