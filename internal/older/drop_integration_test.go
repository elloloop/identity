package older_test

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
	"github.com/elloloop/identity/pkg/scim"
)

// droppedCrowd is how many sign in while drop.sql runs.
const droppedCrowd = 50

// droppedWait is how long drop.sql says it waits for a table.
const droppedWait = 10 * time.Second

// droppedOptions is the server after the last stage, with companies and their directories.
func droppedOptions(o *identityserver.Options) {
	o.Config.TenantSelectionEnabled, o.Config.SCIMEnabled, o.Config.ManagedAccountsEnabled = true, true, true
}

func droppedVisits(t *testing.T, server *copyServer, phone signinDevice) *copyVisits {
	t.Helper()
	return &copyVisits{server: server, phone: phone, apps: map[string]identityv1connect.IdentityServiceClient{
		"shop": server.app(t, "shop"), "market": server.app(t, "market"),
	}}
}

// droppedOnce is a try of everybody who is already here, made by one kind of call, and false for one that is left for
// later. An authenticator's code goes once in its half minute, so whoever has a second step comes by the older calls
// here and by the newer ones, with a recovery code, afterwards.
func droppedOnce(try copyTry) (copyTry, bool) {
	switch {
	case try.made || try.second != 0 && try.onlyBy == "newer":
		return try, false
	case try.second != 0:
		try.onlyBy = "older"
	case try.onlyBy == "":
		try.onlyBy = "newer"
	}
	return try, true
}

// TestTheServerAfterTheLastStage copies the data, signs everybody in, takes the older tables away under a crowd that
// is signing in, and starts the server again.
func TestTheServerAfterTheLastStage(t *testing.T) {
	t.Parallel()
	w := newCopyWorld(t)
	w.seedsEverything(t)
	w.putRight(t)
	phone := w.arm(t)
	shop := copyIn(t.Context(), "shop")

	addresses, crowd := make([]string, droppedCrowd), make([]copySeed, droppedCrowd)
	for i := range crowd {
		id := fmt.Sprintf("crowd-%02d", i)
		addresses[i] = id + "@example.com"
		crowd[i] = copySignsIn(t, id, addresses[i], copyProvedSince)
	}
	w.add(shop, t, crowd...)
	// The sessions the seed has get refresh tokens that open them. Dan has ways of a person's own alone, so that session
	// opens what is Dan's. Alice has such ways and one of Acme's, and nobody can say which of them opened Alice's.
	fromBefore := map[string]string{
		"shop-dan-token": "the token Dan's phone had before the copy", "shop-alice-token": "the token Alice's laptop had before the copy",
	}
	for id, token := range fromBefore {
		done, err := w.db.Exec(shop, `
			UPDATE refresh_tokens SET token_hash = $3, session_started_at_ms = $4, auth_time_ms = $4
			WHERE project_id = $1 AND id = $2`, "shop", id, copyDigest(token), identity.NowMs())
		require.NoError(t, err)
		require.EqualValues(t, 1, done.RowsAffected())
	}
	w.copies(t)

	first := newCopyServer(t, w, droppedOptions)
	visits := droppedVisits(t, first, phone)
	t.Run("everybody signs in once", func(t *testing.T) {
		for _, try := range copyTries() {
			if once, now := droppedOnce(try); now {
				t.Run(once.name, func(t *testing.T) { visits.visit(t, once) })
			}
		}
	})
	kept := first.signsIn(t, visits.apps["shop"],
		&identitypb.StartProofRequest{Way: copyByPassword, Address: "alice@acme.example"}, copyPassword("shop-alice"))

	t.Run("drop.sql runs while fifty sign in", func(t *testing.T) {
		app := visits.apps["shop"]
		var (
			signing sync.WaitGroup
			started sync.WaitGroup
			refused = make([]error, droppedCrowd)
			dropped = make(chan struct{})
		)
		started.Add(droppedCrowd)
		for i, address := range addresses {
			signing.Go(func() {
				password := copyPassword(fmt.Sprintf("shop-crowd-%02d", i))
				request := &identitypb.PasswordLoginRequest{Email: address, Password: password}
				started.Done()
				for {
					if _, err := app.PasswordLogin(t.Context(), connect.NewRequest(request)); err != nil {
						refused[i] = err
						return
					}
					select {
					case <-dropped:
						return
					default:
					}
				}
			})
		}
		started.Wait()
		began := time.Now()
		err := dropsWhatIsOld(t, w)
		took := time.Since(began)
		close(dropped)
		signing.Wait()

		require.NoError(t, err)
		assert.Less(t, took, droppedWait, "drop.sql waited longer than it says it does")
		for i, err := range refused {
			assert.NoError(t, err, "%s was refused", addresses[i])
		}
	})
	require.Empty(t, droppedStill(t, w))

	// A day goes by, so that no code waits for the minute after the one before.
	clock := func() time.Time { return time.Now().Add(24 * time.Hour) }
	again := newCopyServer(t, w, droppedOptions, func(o *identityserver.Options) {
		o.Clock, o.Signer = clock, jwttest.NewSigner(t, "copy", jwttest.Options{Now: clock})
	})
	visits = droppedVisits(t, again, phone)
	app := visits.apps["shop"]

	t.Run("a session from before renews", func(t *testing.T) {
		for name, had := range map[string]struct{ token, who string }{
			"from before the copy": {fromBefore["shop-dan-token"], "shop-dan"},
			"from before drop.sql": {kept.in.GetRefreshToken(), "shop-alice"},
		} {
			got, err := app.RefreshToken(t.Context(), connect.NewRequest(&identitypb.RefreshTokenRequest{RefreshToken: had.token}))
			require.NoError(t, err, name)
			assert.Equal(t, had.who, got.Msg.GetUser().GetId(), name)
			assert.NotEmpty(t, got.Msg.GetAccessToken(), name)
		}
	})

	t.Run("a session from before that cannot say what it opens ends", func(t *testing.T) {
		_, err := app.RefreshToken(t.Context(), connect.NewRequest(
			&identitypb.RefreshTokenRequest{RefreshToken: fromBefore["shop-alice-token"]}))
		assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err), "%v", err)
		assert.Equal(t, []string{"way_unknown"}, w.lines(shop, t,
			`SELECT ended_why FROM sessions WHERE project_id = $1 AND sid = 'shop-alice-laptop'`))
	})

	t.Run("everybody signs in by every way they had", func(t *testing.T) {
		for _, try := range copyTries() {
			try.onlyBy = "newer" // The older calls go in the change that brings drop.sql, and with them what they kept.
			t.Run(try.name, func(t *testing.T) { visits.visit(t, try) })
		}
	})

	t.Run("a company's rule holds", func(t *testing.T) {
		// Beta asks for a second step, and Grace has not made one.
		grace := again.signsIn(t, app,
			&identitypb.StartProofRequest{Way: copyByPassword, Address: "grace@example.com"}, copyPassword("shop-grace"))
		require.Equal(t, "shop-grace", grace.in.GetUser().GetId())
		assert.Empty(t, copyOpened("shop", grace.in.GetTenants()))
		_, err := grace.enters(t, "shop-beta")
		assert.NotEmpty(t, copyMissing(t, err))
	})

	t.Run("the directory sends somebody", func(t *testing.T) {
		const address = "newcomer@acme.example"
		token := "dir_" + strings.Repeat("a", 43)
		digest := sha256.Sum256([]byte(token))
		_, err := w.db.Exec(shop, `
			INSERT INTO directory_tokens (project_id, tenant_id, token_sha256, set_by, set_at_ms)
			VALUES ($1, 'shop-acme', $2, 'alice', $3)`, "shop", digest[:], identity.NowMs())
		require.NoError(t, err)
		again.hears(t, http.MethodPost, "/scim/v2/tenants/shop-acme/Users", token, `{"schemas":["`+scim.SchemaUser+
			`"],"userName":"`+address+`","name":{"givenName":"Jo","familyName":"Adams"},"emails":[{"value":"`+address+
			`","type":"work","primary":true}],"active":true}`, http.StatusCreated)
		assert.Len(t, w.lines(shop, t, `
			SELECT user_id FROM identifiers
			WHERE project_id = $1 AND kind = 'email' AND value = $2 AND state <> 'taken_back'`, address), 1)
	})
}
