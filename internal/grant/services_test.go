package grant

import (
	"context"
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// servicesBroken gives a service scopes that nobody can read.
func servicesBroken(ctx context.Context, t *testing.T, b *bench, name string) string {
	t.Helper()
	at, _ := b.serves(ctx, t, name, name+":read")
	b.exec(ctx, t, `UPDATE project_resource_servers SET scopes = '{"scope": 1}' WHERE project_id = $1 AND id = $2`,
		at.ProjectID, at.ID)
	return at.Resource
}

func TestServiceAt(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	tasks, _ := b.serves(ctx, t, "tasks", "tasks:read", "tasks:write")

	t.Run("there", func(t *testing.T) {
		svc, err := b.serviceAt(ctx, tasks.Resource)
		require.NoError(t, err)
		require.NotNil(t, svc)
		assert.Equal(t, tasks.ID, svc.ID)
		require.Len(t, svc.Scopes, 2)
		assert.Equal(t, "tasks:read", svc.Scopes[0].Scope)
	})
	t.Run("not there", func(t *testing.T) {
		svc, err := b.serviceAt(ctx, "https://notes.example.com")
		require.NoError(t, err)
		assert.Nil(t, svc)
	})
	t.Run("another project's", func(t *testing.T) {
		svc, err := b.serviceAt(knownOther(ctx, t, b), tasks.Resource)
		require.NoError(t, err)
		assert.Nil(t, svc)
	})
	t.Run("scopes that cannot be read are an error and not none", func(t *testing.T) {
		_, err := b.serviceAt(ctx, servicesBroken(ctx, t, b, "broken"))
		require.Error(t, err)
	})
}

func TestHoldService(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	tasks, _ := b.serves(ctx, t, "tasks", "tasks:read")

	held, removed := make(chan struct{}), make(chan error, 1)
	go func() {
		<-held
		_, err := b.db.Exec(ctx, `DELETE FROM project_resource_servers WHERE project_id = $1 AND id = $2`, tasks.ProjectID, tasks.ID)
		removed <- err
	}()
	require.NoError(t, b.db.InTx(ctx, func(tx context.Context) error {
		svc, err := b.holdService(tx, tasks.Resource)
		if err != nil {
			return err
		}
		assert.NotNil(t, svc)
		close(held)
		knownWaits(ctx, t, b, "DELETE FROM project_resource_servers")
		select {
		case err := <-removed:
			assert.Fail(t, "the removal did not wait", "%v", err)
		default:
		}
		return nil
	}))
	require.NoError(t, <-removed)
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		svc, err := b.holdService(ctx, tasks.Resource)
		assert.Nil(t, svc)
		return err
	}))
}

func TestServices(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	none, err := b.services(ctx)
	require.NoError(t, err)
	assert.Empty(t, none)

	b.serves(ctx, t, "tasks", "tasks:read")
	b.serves(ctx, t, "notes")
	two, err := b.services(ctx)
	require.NoError(t, err)
	require.Len(t, two, 2, "one with no scopes is among them")
	assert.Less(t, two[0].ID, two[1].ID)
	other, err := b.services(knownOther(ctx, t, b))
	require.NoError(t, err)
	assert.Empty(t, other)

	servicesBroken(ctx, t, b, "broken")
	all, err := b.services(ctx)
	require.Error(t, err)
	assert.Nil(t, all, "no list goes out that one is missing from")
}

func TestOfServer(t *testing.T) {
	t.Parallel()
	row := identity.ResourceServer{
		ProjectID: "project", ID: "tasks", Resource: "https://tasks.example.com", SecretSHA256: benchDigest("a secret"),
		Name: "Tasks", Places: identity.PlacesTenants, NonHuman: true, Revision: 3,
		Scopes: json.RawMessage(`[{"scope": "tasks:write", "labels": {"en": "Change tasks"}, "changes": true, "by_default": true}]`),
	}
	want := service{
		ID: "tasks", Resource: "https://tasks.example.com", Name: "Tasks", Places: identity.PlacesTenants, NonHuman: true,
		Scopes: []identity.ServiceScope{{
			Scope: "tasks:write", Labels: map[string]string{"en": "Change tasks"}, Changes: true, ByDefault: true,
		}},
	}
	t.Run("every field", func(t *testing.T) {
		t.Parallel()
		svc, err := ofServer(row)
		require.NoError(t, err)
		assert.Equal(t, want, svc)
	})
	t.Run("one with no name is named by its resource", func(t *testing.T) {
		t.Parallel()
		row, want := row, want
		row.Name, want.Name = "", row.Resource
		svc, err := ofServer(row)
		require.NoError(t, err)
		assert.Equal(t, want, svc)
	})
	t.Run("scopes that cannot be read", func(t *testing.T) {
		t.Parallel()
		row := row
		row.Scopes = json.RawMessage(`{"scope"`)
		_, err := ofServer(row)
		require.Error(t, err)
	})
}

func TestAsked(t *testing.T) {
	t.Parallel()
	const tasks, notes, old = "https://tasks.example.com", "https://notes.example.com", "https://old.example.com"
	for name, c := range map[string]struct {
		takes []string // the services that take programs
		none  []string // those that have no scopes
		named []string
		want  string // empty is refused
	}{
		"none named, with one service":                 {takes: []string{"tasks"}, want: tasks},
		"none named, with two":                         {takes: []string{"tasks", "notes"}},
		"none named, with two that one takes programs": {takes: []string{"tasks"}, none: []string{"old"}, want: tasks},
		"none named, and none there":                   {},
		"none named, and none takes programs":          {none: []string{"old"}},
		"an empty one is none":                         {takes: []string{"tasks"}, named: []string{""}, want: tasks},
		"one":                                          {takes: []string{"tasks", "notes"}, named: []string{notes}, want: notes},
		"two":                                          {takes: []string{"tasks", "notes"}, named: []string{tasks, notes}},
		"the same twice":                               {takes: []string{"tasks", "notes"}, named: []string{notes, notes}, want: notes},
		"one that is not there":                        {takes: []string{"tasks"}, named: []string{notes}},
		"a slash more":                                 {takes: []string{"tasks"}, named: []string{tasks + "/"}},
		"one with no scopes":                           {takes: []string{"tasks"}, none: []string{"old"}, named: []string{old}},
		"what no table can hold":                       {takes: []string{"tasks"}, named: []string{tasks + "\x00"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newBench(t)
			for _, service := range c.takes {
				b.serves(ctx, t, service, service+":read")
			}
			for _, service := range c.none {
				b.serves(ctx, t, service)
			}
			svc, err := b.asked(ctx, c.named)
			if c.want == "" {
				benchRefused(t, err, connect.CodeInvalidArgument, refusal.ProgramServiceInvalid)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, svc.Resource)
		})
	}
}

// servicesOrigins says of each project that its pages are somewhere else.
type servicesOrigins struct{}

func (servicesOrigins) Of(ctx context.Context) (string, error) {
	return "https://" + identity.ProjectOf(ctx).ID + ".example.com", nil
}

func TestServiceMetadata(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	b.d.Origins = servicesOrigins{}

	t.Run("off", func(t *testing.T) {
		says, err := b.Metadata(b.ways(ctx, func(ways *identity.ProjectWays) { ways.Programs.On = false }))
		require.NoError(t, err)
		assert.Nil(t, says)
	})
	t.Run("no service", func(t *testing.T) {
		says, err := b.Metadata(ctx)
		require.NoError(t, err)
		assert.Equal(t, metadata("https://"+identity.ProjectOf(ctx).ID+".example.com", identity.ProjectOf(ctx).Ways.Programs, nil), says)
	})
	t.Run("two services with a scope of one name", func(t *testing.T) {
		b.serves(ctx, t, "tasks", "write", "read")
		b.serves(ctx, t, "notes", "read", "archive")
		says, err := b.Metadata(ctx)
		require.NoError(t, err)
		assert.Equal(t, []string{"archive", "read", "write", offlineAccess}, says["scopes_supported"])
	})
	t.Run("the issuer is this project's and no other's", func(t *testing.T) {
		other := knownOther(ctx, t, b)
		says, err := b.Metadata(other)
		require.NoError(t, err)
		assert.Equal(t, "https://"+identity.ProjectOf(other).ID+".example.com", says["issuer"])
		assert.Equal(t, []string{offlineAccess}, says["scopes_supported"], "nor are the scopes")
	})
}
