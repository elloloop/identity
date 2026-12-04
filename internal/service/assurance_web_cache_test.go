package service

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cachedWeb reports whether the resolver holds a built verifier for the project.
func cachedWeb(r *AssuranceResolver, projectID string) bool {
	_, ok := r.webCache.get(projectID)
	return ok
}

// A project that stops using its own CAPTCHA must not leave its decrypted
// secret in memory: the next request of the project's, whatever it is for,
// drops the verifier.
func TestWebSource_AProjectThatStopsUsingItsOwnCaptchaLeavesNoVerifierBehind(t *testing.T) {
	for name, web := range map[string]ProjectAssuranceWeb{
		"none":         {Source: IntegrationSourceNone},
		"unset":        {},
		"host default": {Source: IntegrationSourceHostDefault},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWebFixture(t)
			own := f.own(t, "project-a", testWebSiteKey, "secret-a")
			require.NoError(t, f.issue(inProjectWeb("project-a", own)))
			require.True(t, cachedWeb(f.resolver, "project-a"))

			_ = f.issue(inProjectWeb("project-a", web))

			assert.False(t, cachedWeb(f.resolver, "project-a"), "the verifier, and the secret in it, is gone")
		})
	}
}

// A refused request of a project with no CAPTCHA drops it too: with none
// chosen, the project's browsers never reach the issuing endpoint again.
func TestNoteAssuranceRefused_DropsTheVerifierOfAProjectThatNoLongerHasItsOwn(t *testing.T) {
	f := newWebFixture(t)
	require.NoError(t, f.issue(inProjectWeb("project-a", f.own(t, "project-a", testWebSiteKey, "secret-a"))))
	require.True(t, cachedWeb(f.resolver, "project-a"))

	f.svc.NoteAssuranceRefused(inProjectWeb("project-a", ProjectAssuranceWeb{Source: IntegrationSourceNone}))

	assert.False(t, cachedWeb(f.resolver, "project-a"))
}

func TestWebSource_AnotherProjectsRequestKeepsAProjectsVerifier(t *testing.T) {
	f := newWebFixture(t)
	require.NoError(t, f.issue(inProjectWeb("project-a", f.own(t, "project-a", testWebSiteKey, "secret-a"))))

	_ = f.issue(inProjectWeb("project-b", ProjectAssuranceWeb{Source: IntegrationSourceNone}))

	assert.True(t, cachedWeb(f.resolver, "project-a"))
}

// A changed secret replaces the verifier, and a config whose build fails
// leaves none: the old secret is not kept in use because the new one is bad.
func TestWebSource_AChangedOrClearedSecretReplacesTheVerifier(t *testing.T) {
	f := newWebFixture(t)
	require.NoError(t, f.issue(inProjectWeb("project-a", f.own(t, "project-a", testWebSiteKey, "secret-a"))))
	require.NoError(t, f.issue(inProjectWeb("project-a", f.own(t, "project-a", testWebSiteKey, "secret-b"))))
	assert.Equal(t, "secret-b", f.provider.secrets[len(f.provider.secrets)-1], "the new secret is the one in use")

	cleared := f.own(t, "project-a", testWebSiteKey, "secret-b")
	cleared.SecretEnc = ""
	require.Error(t, f.issue(inProjectWeb("project-a", cleared)))

	assert.False(t, cachedWeb(f.resolver, "project-a"), "nothing is left of the superseded secret")
}

// The cache is bounded by the same count as the project-resolution cache, so a
// flood of projects cannot grow it without limit, and by age, so an entry
// nothing asks for again is not kept for ever.
func TestWebSource_TheVerifierCacheIsBoundedInSizeAndAge(t *testing.T) {
	const (
		bound = 3
		ttl   = time.Minute
	)
	f := newWebFixture(t)
	f.resolver.WithWebVerifierCache(ttl, bound)
	now := time.Unix(secretsTestSetAtSec, 0)
	f.resolver.webCache.now = func() time.Time { return now }

	for i := range bound + 2 {
		project := fmt.Sprintf("project-%d", i)
		require.NoError(t, f.issue(inProjectWeb(project, f.own(t, project, testWebSiteKey, "secret-"+project))))
	}
	assert.Equal(t, bound, f.resolver.webCache.size(), "the oldest were evicted")
	assert.False(t, cachedWeb(f.resolver, "project-0"))
	assert.True(t, cachedWeb(f.resolver, fmt.Sprintf("project-%d", bound+1)))

	now = now.Add(ttl)
	assert.False(t, cachedWeb(f.resolver, fmt.Sprintf("project-%d", bound+1)), "an entry nothing asked for in ttl is gone")
	assert.Zero(t, f.resolver.webCache.size())

	// The project still verifies: an expired entry is rebuilt, not refused.
	require.NoError(t, f.issue(inProjectWeb("project-0", f.own(t, "project-0", testWebSiteKey, "secret-project-0"))))
}

func TestExpiringCache_ABoundOrTTLOfZeroNeverMakesItUnboundedOrKeepsAnything(t *testing.T) {
	t.Parallel()
	off := newExpiringCache[int](0, 5)
	off.put("a", 1)
	_, ok := off.get("a")
	assert.False(t, ok, "a ttl of zero stores nothing")

	unbounded := newExpiringCache[int](time.Hour, 0)
	assert.Equal(t, defaultProjectResolutionCacheMaxEntries, unbounded.bound, "a missing bound is the resolution cache's")

	c := newExpiringCache[int](time.Hour, 2)
	c.put("a", 1)
	c.put("a", 2)
	assert.Equal(t, 1, c.size(), "a key has one entry")
	got, _ := c.get("a")
	assert.Equal(t, 2, got)
	c.drop("a")
	c.drop("never-stored")
	assert.Zero(t, c.size())
}
