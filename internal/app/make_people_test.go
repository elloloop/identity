package app

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/apppassword"
	"github.com/elloloop/identity/internal/attach"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/merging"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/internal/words"
)

// peopleHost makes a host over a database, from hostGiven changed by change, with a clock that the test moves. The
// clock begins at hostTime and is in milliseconds.
func peopleHost(t *testing.T, db *store.DB, change ...func(*Deps)) (*host, *atomic.Int64) {
	t.Helper()
	clock := &atomic.Int64{}
	clock.Store(hostTime.UnixMilli())
	deps := hostGiven(t)
	deps.Clock = func() time.Time { return time.UnixMilli(clock.Load()) }
	deps.MeterProvider = metricnoop.NewMeterProvider()
	for _, c := range change {
		c(&deps)
	}
	h, err := hostOf(deps, db)
	require.NoError(t, err)
	return h, clock
}

// peopleTexts carries texts for nobody: a test that reached it would stop.
type peopleTexts struct{ ways.Senders }

// peopleKept stands in for the services that go on as they are. The areas are handed them, and no test of theirs calls
// one but the servers of resources.
func peopleKept(h *host, a *areas) error {
	h.kept = kept{
		auth:    &service.AuthService{},
		texts:   peopleTexts{},
		oauth:   &service.OAuthResolver{},
		checks:  &service.IdentityVerificationService{},
		servers: serversKept{},
	}
	h.own = identityconnect.NewProjectSettings(a.settings.Service, h.cfg, nil, nil)
	return nil
}

// peopleMakers are the makers in their order, with peopleKept in the place of makeKept.
func peopleMakers(t *testing.T) []maker {
	t.Helper()
	makers := makersOf(t.Context(), Deps{})
	at := slices.IndexFunc(makers, func(m maker) bool { return m.name == "kept" })
	require.GreaterOrEqual(t, at, 0)
	makers[at].make = peopleKept
	return makers
}

// peopleAreas makes every area over a host.
func peopleAreas(t *testing.T, h *host) *areas {
	t.Helper()
	a := &areas{}
	require.NoError(t, a.fill(h, peopleMakers(t)))
	return a
}

// peopleBefore makes the areas that are made before the one of a name, which is not there yet.
func peopleBefore(t *testing.T, h *host, name string) *areas {
	t.Helper()
	a, makers := &areas{}, peopleMakers(t)
	at := slices.IndexFunc(makers, func(m maker) bool { return m.name == name })
	require.GreaterOrEqual(t, at, 0, "no maker has the name %s", name)
	for _, m := range makers[:at] {
		require.NoError(t, m.make(h, a), m.name)
	}
	return a
}

// peopleMade says that a maker fills the place of its name and no other, and refuses to do so twice.
func peopleMade(t *testing.T, name string, makes func(*host, *areas) error) {
	t.Helper()
	h, _ := peopleHost(t, store.New(nil))
	a := peopleBefore(t, h, name)
	before := a.missing()
	require.Contains(t, before, name)
	require.NoError(t, makes(h, a))
	assert.ElementsMatch(t, slices.DeleteFunc(before, func(place string) bool { return place == name }), a.missing())
	assert.EqualError(t, makes(h, a), name+" is made twice")
}

// peopleIn puts the settings of the test's project in the context: those an area keeps, and the scope of the rest.
func peopleIn(ctx context.Context, project identity.Project, scope service.ProjectScope) context.Context {
	project.ID = identity.ProjectOf(ctx).ID
	scope.ProjectID = project.ID
	return service.WithProjectScope(identity.WithProject(ctx, project), &scope)
}

// peopleRefused says that a call was refused, with this code and for this reason.
func peopleRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
}

// peopleNeeds reads back what a Service was handed. An area keeps its Deps whole, or each part of it in a field of the
// same name.
func peopleNeeds[D any](t *testing.T, made any) D {
	t.Helper()
	var needs D
	out, in := reflect.ValueOf(&needs).Elem(), reflect.ValueOf(made).Elem()
	for i := range in.NumField() {
		if in.Field(i).Type() == out.Type() {
			out.Set(peopleReadable(in.Field(i)))
			return needs
		}
	}
	for i := range out.NumField() {
		name := out.Type().Field(i).Name
		held := in.FieldByNameFunc(func(other string) bool { return strings.EqualFold(other, name) })
		require.True(t, held.IsValid(), "the area holds no %s", name)
		out.Field(i).Set(peopleReadable(held))
	}
	return needs
}

// peopleReadable is a field that this package may read, whatever its name begins with.
func peopleReadable(field reflect.Value) reflect.Value {
	return reflect.NewAt(field.Type(), field.Addr().UnsafePointer()).Elem()
}

// peopleNil says whether nothing stands in a field, or nothing behind the interface in it.
func peopleNil(field reflect.Value) bool {
	switch field.Kind() {
	case reflect.Interface:
		return field.IsNil() || peopleNil(field.Elem())
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Chan, reflect.Slice:
		return field.IsNil()
	default:
		return false
	}
}

// peopleArea is an area of these makers, and what is asked of it.
type peopleArea struct {
	name  string
	check func(t *testing.T, a *areas, clock *atomic.Int64)
}

// peopleWhole asks of an area that it was handed all it asks for, that it is not made without any one of these, and
// that it reads the clock of the host. mayBeEmpty are the fields a host may choose to leave at zero.
func peopleWhole[D, S any](name string, standing func(*areas) *S, newOf func(D) *S, mayBeEmpty ...string) peopleArea {
	return peopleArea{name: name, check: func(t *testing.T, a *areas, clock *atomic.Int64) {
		t.Helper()
		needs := peopleNeeds[D](t, standing(a))
		require.NoError(t, whole(name, needs))

		all := reflect.ValueOf(needs)
		var asked []string
		for i := range all.NumField() {
			field := all.Type().Field(i).Name
			assert.False(t, peopleNil(all.Field(i)), "nobody handed over %s", field)
			if slices.Contains(mayBeEmpty, field) {
				continue
			}
			asked = append(asked, field)

			without := needs
			reflect.ValueOf(&without).Elem().Field(i).SetZero()
			var place *S
			require.EqualError(t, put(name, &place, newOf, without), "nothing serves "+name+": "+field)
			assert.Nil(t, place)
		}
		var nothing D
		var place *S
		require.EqualError(t, put(name, &place, newOf, nothing), "nothing serves "+name+": "+strings.Join(asked, ", "))

		now, is := all.FieldByName(clockField).Interface().(func() int64)
		require.True(t, is)
		assert.Equal(t, clock.Load(), now())
		clock.Add(time.Hour.Milliseconds())
		assert.Equal(t, clock.Load(), now(), "a clock of its own does not move with the one of the host")
	}}
}

func TestMakersHandOverEverything(t *testing.T) {
	t.Parallel()
	h, clock := peopleHost(t, store.New(nil))
	a := peopleAreas(t, h)

	// One after the other, as each moves the clock.
	for _, area := range []peopleArea{
		peopleWhole("settings", func(a *areas) *settings.Service { return a.settings.Service }, settings.New, "Host", "KeepMs", "NoPasswords"),
		peopleWhole("words", func(a *areas) *words.Service { return a.words.Service }, words.New),
		peopleWhole("session", func(a *areas) *session.Service { return a.session.Service }, session.New),
		peopleWhole("account", func(a *areas) *account.Service { return a.account.Service }, account.New, "SecretKey", "Pepper"),
		peopleWhole("ways", func(a *areas) *ways.Service { return a.ways.Service }, ways.New, "SecretKey", "Pepper"),
		peopleWhole("proof", func(a *areas) *proof.Service { return a.proof.Service }, proof.New),
		peopleWhole("family", func(a *areas) *family.Service { return a.family.Service }, family.New),
		peopleWhole("attach", func(a *areas) *attach.Service { return a.attach.Service }, attach.New),
		peopleWhole("merging", func(a *areas) *merging.Service { return a.merging.Service }, merging.New),
		peopleWhole("appPassword", func(a *areas) *apppassword.Service { return a.appPassword.Service }, apppassword.New),
		peopleWhole("message", func(a *areas) *message.Service { return a.message.Service }, message.New, "Relay", "Key"),
		peopleWhole("event", func(a *areas) *event.Service { return a.event.Service }, event.New, "Sending"),
	} {
		t.Run(area.name, func(t *testing.T) { area.check(t, a, clock) })
	}
}
