package oauth

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
)

// jwksCache keeps the keys a provider publishes at one address for a time. jwx has a cache that refreshes itself; this
// one holds no goroutine for as long as the server runs, and a test can count how often it asks.
type jwksCache struct {
	mu        sync.Mutex
	url       string
	ttl       time.Duration
	client    *http.Client
	now       func() time.Time
	set       jwk.Set
	fetchedAt time.Time
	// askedAt is when the keys were last read because of a key that was not among them.
	askedAt time.Time
}

// betweenKeyReads is how long a provider is left alone after its keys were read for one that was not among them. A token
// may name any key, so whoever sends made-up ones would else have the provider asked each time, with every sign-in there
// waiting for it.
const betweenKeyReads = time.Minute

func newJWKSCache(url string, ttl time.Duration, client *http.Client) *jwksCache {
	if client == nil {
		client = defaultHTTPClient()
	}
	return &jwksCache{
		url:    url,
		ttl:    ttl,
		client: client,
		now:    time.Now,
	}
}

// Get returns the cached jwk.Set, fetching from the upstream URL if
// no entry exists or the entry is older than ttl.
func (c *jwksCache) Get(ctx context.Context) (jwk.Set, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.get(ctx)
}

// get is Get for a caller that holds the lock.
func (c *jwksCache) get(ctx context.Context) (jwk.Set, error) {
	if c.set != nil && c.now().Sub(c.fetchedAt) < c.ttl {
		return c.set, nil
	}
	set, err := c.read(ctx)
	if err != nil && c.set != nil {
		// A provider whose keys cannot be read just now does not take its sign-ins down.
		return c.set, nil
	}
	return set, err
}

// refresh reads the keys now, however young those are that are kept. Where that fails they stay.
func (c *jwksCache) refresh(ctx context.Context) (jwk.Set, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.read(ctx)
}

// again reads the keys because one was not among them: the provider may have begun to sign with a new one. Within
// betweenKeyReads of the last time it returns what is there: those who came for a new key while it was being read find
// it in that.
func (c *jwksCache) again(ctx context.Context) (jwk.Set, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if now.Sub(c.askedAt) < betweenKeyReads {
		return c.get(ctx)
	}
	set, err := c.read(ctx)
	if ctx.Err() == nil { // A caller who went away before the answer says nothing of the provider.
		c.askedAt = now
	}
	return set, err
}

// read fetches the keys and keeps them, for a caller that holds the lock.
func (c *jwksCache) read(ctx context.Context) (jwk.Set, error) {
	set, err := c.fetch(ctx)
	if err != nil {
		return nil, err
	}
	c.set, c.fetchedAt = set, c.now()
	return set, nil
}

func (c *jwksCache) fetch(ctx context.Context) (jwk.Set, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, fmt.Errorf("jwks request: %w", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwks fetch: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		// Drain body to allow connection reuse.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil, fmt.Errorf("jwks fetch: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("jwks read: %w", err)
	}
	// A key of a kind that is not known here is passed over, as RFC 7517, 5 asks. A provider that adds one would else
	// sign nobody in.
	set, err := jwk.Parse(body, jwk.WithIgnoreParseError(true))
	if err != nil {
		return nil, fmt.Errorf("jwks parse: %w", err)
	}
	return set, nil
}
