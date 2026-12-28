package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

type askedProbe func(context.Context) error

func (p askedProbe) Ready(ctx context.Context) error { return p(ctx) }

func TestReadyAsksThePool(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		probe askedProbe
		want  int
	}{
		"it answers": {func(context.Context) error { return nil }, http.StatusOK},
		"it does not answer in time": {func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		}, http.StatusServiceUnavailable},
		"it is closed": {func(context.Context) error { return errors.New("closed pool") }, http.StatusServiceUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			handler := HealthMiddleware(c.probe, http.NotFoundHandler())
			answer := httptest.NewRecorder()
			handler.ServeHTTP(answer, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			assert.Equal(t, c.want, answer.Code)
			assert.NotContains(t, answer.Body.String(), "closed pool")
		})
	}
}
