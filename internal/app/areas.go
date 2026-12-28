package app

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/apppassword"
	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/attach"
	"github.com/elloloop/identity/internal/connection"
	"github.com/elloloop/identity/internal/directory"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/family"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/merging"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/tenant"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/internal/words"
)

// areas holds the one Service of each area. Areas need each other in rings: a session ends when an account closes, and an
// account closes with a word to its sessions. So each is handed the place where another one will stand, which answers in
// its name, and not the other one itself. Every place is filled once, before the server answers anybody.
type areas struct {
	settings    struct{ *settings.Service }
	words       struct{ *words.Service }
	session     struct{ *session.Service }
	account     struct{ *account.Service }
	ways        struct{ *ways.Service }
	message     struct{ *message.Service }
	event       struct{ *event.Service }
	family      struct{ *family.Service }
	member      struct{ *member.Service }
	tenant      struct{ *tenant.Service }
	attach      struct{ *attach.Service }
	connection  struct{ *connection.Service }
	proof       struct{ *proof.Service }
	directory   struct{ *directory.Service }
	nonHuman    struct{ *nonhuman.Service }
	apps        struct{ *apps.Service }
	grant       struct{ *grant.Service }
	appPassword struct{ *apppassword.Service }
	merging     struct{ *merging.Service }
	gate        struct{ *gate.Service }
	older       struct{ *older.Service }
}

// opened is whatever somebody opened with a session or a yes: the apps they are inside, and the programs that act for
// them. Each area that ends some of it, or has it asked again, is handed this and never one area by its name, so that a
// change reaches all of it or none.
func (a *areas) opened() identity.Apps {
	return openings{&a.apps, &a.grant}
}

// ending is where sessions end, and where what was proved with a way that is gone goes with it, also out of what programs
// keep of it. It is handed out as opened is.
func (a *areas) ending() identity.Ending {
	return proofsGone{&a.session, &a.grant}
}

// maker makes one area, or the services that go on as they are, and sets it in its place.
type maker struct {
	name string
	make func(h *host, a *areas) error
}

// makeAreas makes every area, in the one order there is. It returns an error that names every need nothing serves, so
// that a server with a hole in it does not start. It calls no area and reads no table, so the schema need not be there.
func makeAreas(ctx context.Context, deps Deps, h *host) (*areas, error) {
	a := &areas{}
	if err := a.fill(h, makersOf(ctx, deps)); err != nil {
		return nil, err
	}
	return a, nil
}

// makersOf lists the makers in their order, which matters in three places alone: the settings are first, as what is
// kept and h.own read them; what is kept is next, as every other area may ask it; and proof comes after ways and
// connection, as it asks every way for its name when it is made.
func makersOf(ctx context.Context, deps Deps) []maker {
	return []maker{
		{"settings", makeSettings},
		{"kept", func(h *host, a *areas) error { return makeKept(ctx, deps, h, a) }},
		{"words", makeWords},
		{"session", makeSession},
		{"account", makeAccount},
		{"ways", makeWays},
		{"message", makeMessage},
		{"event", makeEvent},
		{"family", makeFamily},
		{"member", makeMember},
		{"tenant", makeTenant},
		{"attach", makeAttach},
		{"connection", makeConnection},
		{"proof", makeProof},
		{"directory", makeDirectory},
		{"nonHuman", makeNonHuman},
		{"apps", makeApps},
		{"grant", makeGrant},
		{"appPassword", makeAppPassword},
		{"merging", makeMerging},
		{"gate", makeGate},
		{"older", makeOlder},
	}
}

// fill runs the makers one after the other and stops at the first that fails. Every place must be filled at the end.
func (a *areas) fill(h *host, makers []maker) error {
	for _, m := range makers {
		if err := m.make(h, a); err != nil {
			return fmt.Errorf("making %s: %w", m.name, err)
		}
	}
	if left := a.missing(); len(left) > 0 {
		return errors.New("nothing makes " + strings.Join(left, ", "))
	}
	return nil
}

// put makes one area from what it needs and sets it in its place. It refuses an area that is there already, and one with
// a need that nothing serves.
func put[D, S any](name string, place **S, newOf func(D) *S, needs D) error {
	if *place != nil {
		return errors.New(name + " is made twice")
	}
	if err := whole(name, needs); err != nil {
		return err
	}
	made := newOf(needs)
	if made == nil {
		return errors.New(name + " was not made")
	}
	*place = made
	return nil
}

// clockField is the need every area has: the clock of the host, in milliseconds.
const clockField = "Now"

// whole says whether every need in a list of them is served, and names all that are not. A need that is missing would
// otherwise show the first time somebody needs it, which may be months later. An area that cannot be handed the clock of
// the host is refused too, as it would read another one than the rest.
func whole(name string, needs any) error {
	all := reflect.ValueOf(needs)
	if all.Kind() != reflect.Struct {
		return errors.New(name + " does not say what it needs")
	}
	var holes []string
	for i := range all.NumField() {
		if !served(all.Field(i)) {
			holes = append(holes, all.Type().Field(i).Name)
		}
	}
	if !takesClock(all.Type()) && !slices.Contains(holes, clockField) {
		holes = append(holes, clockField)
	}
	if len(holes) > 0 {
		return errors.New("nothing serves " + name + ": " + strings.Join(holes, ", "))
	}
	return nil
}

// takesClock says whether a list of needs has the clock in it, in the one form areas read it.
func takesClock(needs reflect.Type) bool {
	clock, there := needs.FieldByName(clockField)
	return there && clock.Type == reflect.TypeFor[func() int64]()
}

// served says whether something stands behind a need. A list of parts needs one at least, and no gap, and a struct of
// parts, such as the numbers an area counts, all of them. Texts, numbers, secrets and structs that hold one are not
// judged, as their zero may be what the host chose.
func served(need reflect.Value) bool {
	switch need.Kind() {
	case reflect.Interface:
		behind := need.Elem()
		return !need.IsNil() && (behind.Kind() == reflect.Struct || served(behind))
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Chan:
		return !need.IsNil()
	case reflect.Slice:
		return need.Type().Elem().Kind() != reflect.Interface || everyPart(need)
	case reflect.Struct:
		return !onlyParts(need.Type()) || everyField(need)
	default:
		return true
	}
}

// everyPart says whether a list of parts has one at least and none that is empty.
func everyPart(parts reflect.Value) bool {
	for i := range parts.Len() {
		if !served(parts.Index(i)) {
			return false
		}
	}
	return parts.Len() > 0
}

// onlyParts says whether a struct holds nothing but parts.
func onlyParts(held reflect.Type) bool {
	for i := range held.NumField() {
		if held.Field(i).Type.Kind() != reflect.Interface {
			return false
		}
	}
	return true
}

// everyField says whether no part of a struct is empty.
func everyField(parts reflect.Value) bool {
	for i := range parts.NumField() {
		if !served(parts.Field(i)) {
			return false
		}
	}
	return true
}

// missing names the places nobody filled, in the order of areas.
func (a *areas) missing() []string {
	var empty []string
	places := reflect.ValueOf(a).Elem()
	for i := range places.NumField() {
		if places.Field(i).Field(0).IsNil() {
			empty = append(empty, places.Type().Field(i).Name)
		}
	}
	return empty
}
