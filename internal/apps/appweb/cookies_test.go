package appweb

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/apps"
)

func TestRememberAndForget(t *testing.T) {
	t.Parallel()
	kept := func(write func(w http.ResponseWriter)) *http.Cookie {
		w := httptest.NewRecorder()
		write(w)
		cookies := w.Result().Cookies() //nolint:bodyclose // A recorder's body holds nothing open.
		require.Len(t, cookies, 1)
		return cookies[0]
	}
	given := kept(func(w http.ResponseWriter) {
		remember(w, samlCookie, "the-secret", 10*time.Minute, http.SameSiteLaxMode)
	})
	taken := kept(func(w http.ResponseWriter) { forget(w, samlCookie, http.SameSiteLaxMode) })
	for _, cookie := range []*http.Cookie{given, taken} {
		// A browser takes a name with this prefix only from https, for the whole host and for no other.
		assert.Equal(t, "__Host-app-saml", cookie.Name)
		assert.Equal(t, "/", cookie.Path)
		assert.Empty(t, cookie.Domain)
		assert.True(t, cookie.Secure)
		assert.True(t, cookie.HttpOnly)
		assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
	}
	assert.Equal(t, 600, given.MaxAge)
	assert.Negative(t, taken.MaxAge)
	assert.Empty(t, taken.Value)

	r := webAsk(http.MethodGet, apps.SAMLAnswerPath, "")
	assert.Empty(t, remembered(r, samlCookie))
	r.AddCookie(given)
	assert.Equal(t, "the-secret", remembered(r, samlCookie))
	assert.Empty(t, remembered(r, signOutCookie))
}
