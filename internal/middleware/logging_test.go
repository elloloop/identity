package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResponseWriter_WriteHeader_DelegatesAndCaptures(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	rw := &responseWriter{ResponseWriter: rec, statusCode: http.StatusOK}

	rw.WriteHeader(http.StatusForbidden)

	assert.Equal(t, http.StatusForbidden, rw.statusCode)
	assert.Equal(t, http.StatusForbidden, rec.Code)
}
