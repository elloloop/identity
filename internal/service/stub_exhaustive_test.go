package service

import (
	"errors"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errorType = reflect.TypeOf((*error)(nil)).Elem()

// failsClosed calls every method of stub that can fail, with zero arguments,
// and returns the names of the ones that did not answer ErrServiceUnavailable
// and the number of methods that cannot fail (they return no error).
func failsClosed(stub any) (open []string, infallible int) {
	v := reflect.ValueOf(stub)
	for i := range v.NumMethod() {
		method := v.Method(i)
		sig := method.Type()
		if sig.NumOut() == 0 || sig.Out(sig.NumOut()-1) != errorType {
			infallible++
			continue
		}
		args := make([]reflect.Value, sig.NumIn())
		for j := range args {
			args[j] = reflect.Zero(sig.In(j))
		}
		var out []reflect.Value
		if sig.IsVariadic() {
			out = method.CallSlice(args)
		} else {
			out = method.Call(args)
		}
		err, _ := out[len(out)-1].Interface().(error)
		if !errors.Is(err, ErrServiceUnavailable) {
			open = append(open, v.Type().Method(i).Name)
		}
	}
	return open, infallible
}

// A deployment with no persistence configured must refuse every read and
// write rather than appear to succeed: no method of the placeholder
// repository or graph store answers anything but ErrServiceUnavailable, so a
// method added to either without the sentinel fails here.
func TestStubs_RefuseEveryOperation(t *testing.T) {
	open, infallible := failsClosed(StubRepository{})
	assert.Empty(t, open, "repository methods that did not refuse")
	assert.Equal(t, 1, infallible, "only WithProject, which returns the stub itself, cannot fail")

	open, infallible = failsClosed(StubDB{})
	assert.Empty(t, open, "graph store methods that did not refuse")
	assert.Zero(t, infallible)
}

// The placeholder holds no data, so every project answers as the stub does.
func TestStubRepository_WithProjectIsTheStub(t *testing.T) {
	scoped := StubRepository{}.WithProject("acme")
	require.IsType(t, StubRepository{}, scoped)
	_, err := scoped.GetUser(t.Context(), "u")
	assert.ErrorIs(t, err, ErrServiceUnavailable)
}
