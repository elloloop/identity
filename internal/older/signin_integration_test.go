package older_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	otp "github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/account"
	identityconnect "github.com/elloloop/identity/internal/connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/older"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/passwords"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

const (
	signinDomain   = "acme.example"
	signinHome     = "alice@acme.example"
	signinPassword = "Correct-Horse-7"
	signinGoogle   = "google"
	signinNumber   = "number-1"
	signinBackTo   = "https://app.acme.example/back"
	signinPage     = "https://login.acme.example"
	signinSecret   = "JBSWY3DPEHPK3PXP"
	signinKey      = "0123456789abcdef0123456789abcdef"

	// signinStart is where the clock of every test begins. A half minute of an authenticator begins there too.
	signinStart = int64(1_800_000_000_000)
	signinDay   = int64(24 * time.Hour / time.Millisecond)
	signinLock  = int64(15 * time.Minute / time.Millisecond)
	signinWrong = 3

	signinSayBad      = "invalid credentials"
	signinSayCode     = "email login code is invalid or expired"
	signinSaySix      = "invalid totp code"
	signinSayClosed   = "account is not active"
	signinSayOtherWay = "Your organization does not allow this way of signing in. Open the product's sign-in page to go on."
)

// signinSetting is what differs between the projects these tests sign in to. Alice's address was proved two days before
// the clock begins, whatever is set.
type signinSetting struct {
	authenticator bool
	digests       bool
	// provedFirst is a project that opens nothing before an address is proved, and closed one that makes no accounts.
	provedFirst bool
	closed      bool
	controller  *identity.Controller
	connections []identity.SignInConnection
}

// signinReal is the older calls over the real proofs, the real accounts and the real ways to prove somebody. The mail,
// the provider and the company are the test's, and so are the sessions, which are kept where the real ones are.
type signinReal struct {
	db     *store.DB
	ctx    context.Context
	nowMs  atomic.Int64
	older  *older.Service
	proofs *proof.Service
	mail   *signinMail
	rest   *signinRest
	hosted *signinHosted
	device signinDevice
	userID string
}

func newSigninReal(t *testing.T, set signinSetting) *signinReal {
	t.Helper()
	db, ctx := storetest.New(t)
	r := &signinReal{
		db: db, mail: &signinMail{codes: map[string][]string{}}, rest: &signinRest{closed: set.closed}, hosted: &signinHosted{},
		userID: identity.NewID(),
	}
	r.ctx = identity.WithProject(ctx, identity.Project{
		ID: identity.ProjectOf(ctx).ID, Ways: signinWays(set), Look: identity.ProjectLook{Name: "Acme"}, // Without a name it sends no code.
	})
	r.nowMs.Store(signinStart)

	now, log := r.nowMs.Load, zap.NewNop()
	company := signinCompany{controller: set.controller}
	accounts := account.New(account.Deps{
		DB: db, Users: store.NewUsers(db), Identifiers: store.NewIdentifiers(db),
		Marks: store.NewCredentialsUnderTenant(db), Passkeys: store.NewPasskeys(db),
		Authenticators: store.NewTotpSecrets(db), RecoveryCodes: store.NewRecoveryCodes(db),
		Events: r.rest, Teller: r.mail, Rules: company, Digests: signinKeys{}, PublicMail: r.rest, Access: r.rest,
		Policies: func(context.Context) (account.Policy, error) {
			return account.Policy{PasswordMinLength: 8, WrongMost: signinWrong, LockMs: signinLock}, nil
		},
		SecretKey: signinKey, Pepper: signinKey, Now: now, Log: log,
	})
	host, provider := signinHost{}, signinProvider{now: now}
	proving := ways.New(ways.Deps{
		DB: db, Challenges: store.NewPasskeyChallenges(db), Accounts: accounts, Rules: company, Teller: r.mail,
		Names: accounts, Credentials: accounts, Returns: host, Mail: host, Providers: provider, Tokens: provider,
		Redemptions: store.NewNativeTokenRedemptions(db), Parties: host,
		SecretKey: []byte(signinKey), Pepper: []byte(signinKey), Now: now, Log: log,
	})
	sessions := &signinSessions{
		rows: store.NewSessions(db), proved: store.NewSessionProofs(db), accounts: accounts, now: now,
	}
	attempts := store.NewProofAttempts(db)
	r.proofs = proof.New(proof.Deps{
		Log: log, DB: db, Attempts: attempts, Provers: proving.Provers(), Accounts: accounts, Names: accounts,
		Sessions: sessions, Reach: sessions, Rules: company, Connections: signinDoors{on: set.connections},
		Attached: signinAttached{}, Invitations: r.rest, Waiting: r.rest, Guardians: r.rest, Offers: r.rest,
		Events: r.rest, Teller: r.mail, Relay: r.rest, PublicMail: r.rest, Codes: proving, Access: r.rest,
		Later:  func(ctx context.Context, do func(context.Context)) bool { do(ctx); return true },
		Limits: signinLimits(set), Now: now,
	})
	r.older = older.New(older.Deps{
		Log: log, DB: db, Proofs: store.NewOlderProofs(db), Attempts: attempts,
		Proving: identityconnect.NewOlderProving(r.proofs), Names: accounts, Hosted: r.hosted, Today: host, Now: now,
	})
	r.addAlice(t, set)
	return r
}

// signinWays is a project that takes every way.
func signinWays(set signinSetting) identity.ProjectWays {
	kept := "all"
	if set.digests {
		kept = "digest_of_work"
	}
	return identity.ProjectWays{
		Allowed: []string{
			identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
			identity.WayCompany, identity.WayAuthenticator, identity.WayRecoveryCode,
		},
		CompanySignIn: true, OwnAddresses: "any", AddressesKept: kept,
		MaxEmails: 5, MaxPhones: 5, MaxProviders: 5, AttachedUnusedDays: 90,
		Times: identity.Times{
			ProofSeconds: 600, OneCallSeconds: 900, ReplaySeconds: 60, ProofKeptSeconds: 3600, RecentSeconds: 900,
			NewAddressDays: 30,
		},
	}
}

func signinLimits(set signinSetting) func(context.Context) (proof.Limits, error) {
	return func(context.Context) (proof.Limits, error) {
		return proof.Limits{
			CodeTries: 5, PhoneCodeTries: 5, NameTries: 10, WindowMs: time.Hour.Milliseconds(),
			EmailAgainMs: time.Minute.Milliseconds(), PhoneAgainMs: 2 * time.Minute.Milliseconds(),
			RecoveryAddresses: true, CodeSignUp: true, ProvedAddress: set.provedFirst,
		}, nil
	}
}

// addAlice makes the account of these tests: an address, a password, an account at a provider and a passkey, and an
// authenticator where the setting has one.
func (r *signinReal) addAlice(t *testing.T, set signinSetting) {
	t.Helper()
	project, madeMs := identity.ProjectOf(r.ctx).ID, signinStart-2*signinDay
	made := time.UnixMilli(madeMs)
	users := store.NewUsers(r.db)
	require.NoError(t, users.Insert(r.ctx, identity.User{
		ID: r.userID, Status: identity.StatusActive, Kind: identity.UserKindHuman, Role: "member",
		CreatedAt: made, UpdatedAt: made,
	}))
	hash, err := passwords.Hash(signinPassword)
	require.NoError(t, err)
	require.NoError(t, users.SetPassword(r.ctx, r.userID, hash, false, madeMs))

	email := identity.Identifier{Kind: identity.KindEmail, Value: signinHome, Address: signinHome, IsMain: true}
	atProvider := identity.Identifier{
		Kind: identity.KindProvider, Value: signinNumber, Source: signinGoogle, Address: signinHome,
	}
	if set.digests {
		email.Value, email.Address, email.ValueKeyVersion = signinDigest(signinHome), "", 1
		atProvider.Address, atProvider.ValueKeyVersion = signinDigest(signinHome), 1
	}
	for _, row := range []identity.Identifier{email, atProvider} {
		row.ID, row.ProjectID, row.UserID = identity.NewID(), project, r.userID
		row.Domain, row.Use, row.State = signinDomain, identity.ForSignIn, identity.IdentifierActive
		row.AddedAtMs, row.ProvedAtMs = madeMs, madeMs
		added, err := store.NewIdentifiers(r.db).Insert(r.ctx, row)
		require.NoError(t, err)
		require.True(t, added)
	}

	r.device = newSigninDevice(t, r.userID)
	added, err := store.NewPasskeys(r.db).Insert(r.ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: project, CredentialID: r.device.credential(), UserID: r.userID,
		PublicKey: r.device.publicKey(t), CreatedAtMs: madeMs, LastUsedAtMs: madeMs,
	})
	require.NoError(t, err)
	require.True(t, added)

	if !set.authenticator {
		return
	}
	encrypted, err := secretcrypto.Encrypt(signinSecret, []byte(signinKey))
	require.NoError(t, err)
	authenticators, id := store.NewTotpSecrets(r.db), identity.NewID()
	require.NoError(t, authenticators.Begin(r.ctx, store.TotpSecret{
		ID: id, ProjectID: project, UserID: r.userID, SecretEncrypted: encrypted, CreatedAtMs: madeMs,
	}))
	finished, err := authenticators.Finish(r.ctx, r.userID, id, madeMs)
	require.NoError(t, err)
	require.True(t, finished)
}

// later moves the clock on by two minutes: another code may go to the same address, and an authenticator shows another.
func (r *signinReal) later() { r.nowMs.Add(2 * time.Minute.Milliseconds()) }

// sixDigits is what Alice's authenticator shows now.
func (r *signinReal) sixDigits(t *testing.T) string {
	t.Helper()
	code, err := otp.GenerateCode(signinSecret, time.UnixMilli(r.nowMs.Load()))
	require.NoError(t, err)
	return code
}

// live is the sessions Alice has.
func (r *signinReal) live(t *testing.T) []store.SessionRow {
	t.Helper()
	rows, err := storetest.LiveSessions(r.ctx, r.db, r.userID)
	require.NoError(t, err)
	return rows
}

// proved is what a session was opened with, without what is another's in every session.
func (r *signinReal) proved(t *testing.T, sid string) []identity.SessionProof {
	t.Helper()
	proofs, err := store.NewSessionProofs(r.db).Of(r.ctx, sid)
	require.NoError(t, err)
	require.NotEmpty(t, proofs)
	for i := range proofs {
		proofs[i].SID, proofs[i].AttemptID, proofs[i].ProvedAtMs = "", "", 0
	}
	return proofs
}

// signedIn checks that a sign-in by an older call opened a session of Alice's, and returns its id.
func (r *signinReal) signedIn(t *testing.T, got older.Signed, err error) string {
	t.Helper()
	require.NoError(t, err)
	require.NotNil(t, got.SignedIn)
	require.NotNil(t, got.User)
	assert.Equal(t, r.userID, got.SignedIn.UserID)
	assert.Equal(t, r.userID, got.User.ID)
	assert.NotEmpty(t, got.SignedIn.AccessToken)
	assert.NotEmpty(t, got.SignedIn.RefreshToken)
	assert.Empty(t, got.ChallengeID)
	return got.SignedIn.SID
}

// signinAsked checks that a first step was right and that a second one is asked for, and returns its challenge.
func signinAsked(t *testing.T, got older.Signed, err error) string {
	t.Helper()
	require.NoError(t, err)
	assert.Nil(t, got.SignedIn)
	assert.Nil(t, got.User)
	require.NotEmpty(t, got.ChallengeID)
	return got.ChallengeID
}

// signinSays checks that an error is a refusal with this code and this sentence, and returns it.
func signinSays(t *testing.T, err error, code connect.Code, say string) identity.Refusal {
	t.Helper()
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	assert.Equal(t, code, no.Code)
	assert.Equal(t, say, no.Say)
	return *no
}

// signinStateIn reads the state a provider sends back out of the address of its page.
func signinStateIn(t *testing.T, address string) string {
	t.Helper()
	page, err := url.Parse(address)
	require.NoError(t, err)
	state := page.Query().Get("state")
	require.NotEmpty(t, state)
	return state
}

// signinWay is one way to sign in, by the older call and by the newer ones.
type signinWay struct {
	name  string
	older func(t *testing.T, r *signinReal) (older.Signed, error)
	newer func(t *testing.T, r *signinReal) (proof.Result, error)
}

func signinEachWay() []signinWay {
	return []signinWay{
		{
			name: "a password",
			older: func(t *testing.T, r *signinReal) (older.Signed, error) {
				t.Helper()
				return r.older.PasswordLogin(r.ctx, signinHome, signinPassword, "")
			},
			newer: func(t *testing.T, r *signinReal) (proof.Result, error) {
				t.Helper()
				return r.proofs.FinishProof(r.ctx, proof.Finish{
					Start:  &identity.Start{Use: identity.ProofSignIn, Way: identity.WayPassword, Address: signinHome},
					Answer: identity.Answer{Password: signinPassword},
				})
			},
		},
		{
			name: "a mailed code",
			older: func(t *testing.T, r *signinReal) (older.Signed, error) {
				t.Helper()
				require.NoError(t, r.older.SendCode(r.ctx, signinHome, ""))
				return r.older.Code(r.ctx, signinHome, r.mail.last(t))
			},
			newer: func(t *testing.T, r *signinReal) (proof.Result, error) {
				t.Helper()
				asked := r.asks(t, identity.Start{Way: identity.WayEmailCode, Address: signinHome})
				return r.answers(asked, identity.Answer{Code: r.mail.last(t)})
			},
		},
		{
			name: "a provider",
			older: func(t *testing.T, r *signinReal) (older.Signed, error) {
				t.Helper()
				away, err := r.older.BeginProvider(r.ctx, signinGoogle, signinBackTo)
				require.NoError(t, err)
				return r.older.Provider(r.ctx, older.Back{
					Provider: signinGoogle, RedirectURI: signinBackTo, ProofID: away.ProofID, State: away.State, Code: "a-code",
				})
			},
			newer: signinByProvider,
		},
		{
			name: "a token of the provider's own kit",
			older: func(t *testing.T, r *signinReal) (older.Signed, error) {
				t.Helper()
				return r.older.Native(r.ctx, signinGoogle, "token-1", "a nonce")
			},
			newer: func(t *testing.T, r *signinReal) (proof.Result, error) {
				t.Helper()
				nonce := "a nonce"
				asked := r.asks(t, identity.Start{Way: identity.WayProvider, Provider: signinGoogle, OwnNonce: &nonce})
				return r.answers(asked, identity.Answer{IDToken: "token-2"})
			},
		},
		{
			name: "the code of a hosted page",
			older: func(t *testing.T, r *signinReal) (older.Signed, error) {
				t.Helper()
				asked := r.asks(t, identity.Start{
					Way: identity.WayProvider, Provider: signinGoogle, RedirectURI: signinBackTo,
				})
				r.hosted.proofID = asked.Attempt.ID
				r.hosted.back = identity.Redirect{Code: "a-code", State: signinStateIn(t, asked.RedirectURL)}
				return r.older.Redeem(r.ctx, "a-hosted-code", "")
			},
			newer: signinByProvider,
		},
		{
			name: "a passkey",
			older: func(t *testing.T, r *signinReal) (older.Signed, error) {
				t.Helper()
				options, challengeID, err := r.older.BeginPasskey(r.ctx, "")
				require.NoError(t, err)
				return r.older.Passkey(r.ctx, challengeID, r.device.answer(t, options))
			},
			newer: func(t *testing.T, r *signinReal) (proof.Result, error) {
				t.Helper()
				asked := r.asks(t, identity.Start{Way: identity.WayPasskey})
				return r.answers(asked, identity.Answer{PasskeyJSON: r.device.answer(t, asked.PasskeyOptionsJSON)})
			},
		},
	}
}

// signinByProvider is a sign-in with a provider by the newer calls.
func signinByProvider(t *testing.T, r *signinReal) (proof.Result, error) {
	t.Helper()
	asked := r.asks(t, identity.Start{Way: identity.WayProvider, Provider: signinGoogle, RedirectURI: signinBackTo})
	return r.answers(asked, identity.Answer{
		Redirect: &identity.Redirect{Code: "a-code", State: signinStateIn(t, asked.RedirectURL)},
	})
}

// asks begins a sign-in by the newer call.
func (r *signinReal) asks(t *testing.T, st identity.Start) identity.Asked {
	t.Helper()
	st.Use = identity.ProofSignIn
	asked, err := r.proofs.StartProof(r.ctx, st)
	require.NoError(t, err)
	return asked
}

// answers finishes a sign-in by the newer call.
func (r *signinReal) answers(asked identity.Asked, answer identity.Answer) (proof.Result, error) {
	return r.proofs.FinishProof(r.ctx, proof.Finish{ProofID: asked.Attempt.ID, Answer: answer})
}

func TestAnOlderAppSignsInByEachWay(t *testing.T) {
	t.Parallel()

	t.Run("a session has the proof a newer call would have written", func(t *testing.T) {
		t.Parallel()
		r := newSigninReal(t, signinSetting{})
		for _, way := range signinEachWay() {
			t.Run(way.name, func(t *testing.T) {
				got, err := way.older(t, r)
				sid := r.signedIn(t, got, err)
				r.later()
				want, err := way.newer(t, r)
				require.NoError(t, err)
				require.NotNil(t, want.SignedIn)
				assert.Equal(t, r.userID, want.SignedIn.UserID)
				assert.NotEqual(t, want.SignedIn.SID, sid)
				assert.ElementsMatch(t, r.proved(t, want.SignedIn.SID), r.proved(t, sid))
				r.later()
			})
		}
	})

	t.Run("an authenticator", func(t *testing.T) {
		t.Parallel()
		r := newSigninReal(t, signinSetting{authenticator: true})
		firsts := map[string]func(t *testing.T) (older.Signed, error){
			"after a password": func(t *testing.T) (older.Signed, error) {
				t.Helper()
				return r.older.PasswordLogin(r.ctx, signinHome, signinPassword, "")
			},
			"after a mailed code": func(t *testing.T) (older.Signed, error) {
				t.Helper()
				require.NoError(t, r.older.SendCode(r.ctx, signinHome, ""))
				return r.older.Code(r.ctx, signinHome, r.mail.last(t))
			},
		}
		for name, first := range firsts {
			t.Run(name, func(t *testing.T) {
				before := len(r.live(t))
				got, err := first(t)
				challengeID := signinAsked(t, got, err)
				assert.Len(t, r.live(t), before, "the first step opens nothing")

				got, err = r.older.SecondStep(r.ctx, challengeID, r.sixDigits(t))
				sid := r.signedIn(t, got, err)
				assert.Len(t, r.proved(t, sid), 2, "a session has the proofs of both steps")

				// The next code of the authenticator, so it is the challenge that is refused and not a code used before.
				r.nowMs.Add(30 * time.Second.Milliseconds())
				_, err = r.older.SecondStep(r.ctx, challengeID, r.sixDigits(t))
				signinSays(t, err, connect.CodeUnauthenticated, signinSaySix)
				assert.Len(t, r.live(t), before+1, "one challenge opens one session")
				r.later()
			})
		}
		t.Run("after a provider", func(t *testing.T) {
			before := len(r.live(t))
			away, err := r.older.BeginProvider(r.ctx, signinGoogle, signinBackTo)
			require.NoError(t, err)
			_, err = r.older.Provider(r.ctx, older.Back{
				Provider: signinGoogle, RedirectURI: signinBackTo, ProofID: away.ProofID, State: away.State, Code: "a-code",
			})
			signinSays(t, err, connect.CodeFailedPrecondition, signinSayOtherWay)
			assert.Len(t, r.live(t), before)
		})
	})

	t.Run("nobody learns who has an account", func(t *testing.T) {
		t.Parallel()
		r := newSigninReal(t, signinSetting{})
		refused := func(name, password string) identity.Refusal {
			_, err := r.older.PasswordLogin(r.ctx, name, password, "")
			said := signinSays(t, err, connect.CodeUnauthenticated, signinSayBad)
			// These two are for the log, and no caller is told of them.
			said.Tried, said.Whom = nil, identity.Whom{}
			return said
		}
		wrong := refused(signinHome, "Not-The-Horse-7")
		assert.Equal(t, wrong, refused("nobody@acme.example", signinPassword), "nobody has the address")
		for range signinWrong - 1 {
			refused(signinHome, "Not-The-Horse-7")
		}
		assert.Equal(t, wrong, refused(signinHome, signinPassword), "the password is right and the account is locked")
		assert.Empty(t, r.live(t))

		r.nowMs.Add(signinLock)
		got, err := r.older.PasswordLogin(r.ctx, signinHome, signinPassword, "")
		r.signedIn(t, got, err)
	})

	t.Run("of two codes the last one works", func(t *testing.T) {
		t.Parallel()
		r := newSigninReal(t, signinSetting{})
		require.NoError(t, r.older.SendCode(r.ctx, signinHome, ""))
		first := r.mail.last(t)
		last := first
		for last == first {
			// Now and then two codes are the same six digits.
			r.later()
			require.NoError(t, r.older.SendCode(r.ctx, signinHome, ""))
			last = r.mail.last(t)
		}
		_, err := r.older.Code(r.ctx, signinHome, first)
		signinSays(t, err, connect.CodeUnauthenticated, signinSayCode)
		assert.Empty(t, r.live(t))
		got, err := r.older.Code(r.ctx, signinHome, last)
		r.signedIn(t, got, err)
	})

	t.Run("a code sent twice at once opens one session", func(t *testing.T) {
		t.Parallel()
		r := newSigninReal(t, signinSetting{})
		require.NoError(t, r.older.SendCode(r.ctx, signinHome, ""))
		code := r.mail.last(t)
		var (
			got   [2]older.Signed
			errs  [2]error
			start = make(chan struct{})
			both  sync.WaitGroup
		)
		for i := range got {
			both.Go(func() {
				<-start
				got[i], errs[i] = r.older.Code(r.ctx, signinHome, code)
			})
		}
		close(start)
		both.Wait()

		sids := map[string]bool{}
		for i := range got {
			if errs[i] != nil {
				signinSays(t, errs[i], connect.CodeUnauthenticated, signinSayCode)
				continue
			}
			sids[r.signedIn(t, got[i], nil)] = true
		}
		assert.Len(t, sids, 1, "one of them signs in, and the other gets the same session or none")
		assert.Len(t, r.live(t), 1)
	})
}

func TestAnOlderSignInMeetsANewerRule(t *testing.T) {
	t.Parallel()

	t.Run("an address from before its company came", func(t *testing.T) {
		t.Parallel()
		acme := &identity.Controller{
			TenantID: "acme", DomainID: "acme-domain", Domain: signinDomain, VerifiedAtMs: signinStart - signinDay,
		}
		r := newSigninReal(t, signinSetting{controller: acme})

		require.NoError(t, r.older.SendCode(r.ctx, signinHome, ""))
		_, err := r.older.Code(r.ctx, signinHome, r.mail.last(t))
		signinSays(t, err, connect.CodePermissionDenied, signinSayClosed)
		assert.Empty(t, r.live(t), "who has the mailbox now may not be who had it")

		// Where the project asks for two steps, the password leads to a code to that very address.
		r.later()
		plain := r.ctx
		project := identity.ProjectOf(r.ctx)
		project.Ways.TwoSteps = true
		r.ctx = identity.WithProject(r.ctx, project)
		mailed := r.mail.sent(signinHome)
		got, err := r.older.PasswordLogin(r.ctx, signinHome, signinPassword, "")
		challengeID := signinAsked(t, got, err)
		assert.Empty(t, r.live(t), "the password alone opens nothing")
		require.Equal(t, mailed+1, r.mail.sent(signinHome))
		assert.Empty(t, r.rest.arrivals())

		got, err = r.older.SecondStep(r.ctx, challengeID, r.mail.last(t))
		r.signedIn(t, got, err)
		assert.Equal(t, []string{acme.TenantID}, r.rest.arrivals(), "the company hears that the address is its person's")
		held, err := store.NewIdentifiers(r.db).Of(r.ctx, r.userID)
		require.NoError(t, err)
		i := slices.IndexFunc(held, func(row identity.Identifier) bool { return row.Kind == identity.KindEmail })
		require.GreaterOrEqual(t, i, 0)
		assert.GreaterOrEqual(t, held[i].ProvedAtMs, acme.VerifiedAtMs)

		// From then on the address is proved after the company came, and a code to it is enough.
		r.later()
		r.ctx = plain
		require.NoError(t, r.older.SendCode(r.ctx, signinHome, ""))
		got, err = r.older.Code(r.ctx, signinHome, r.mail.last(t))
		r.signedIn(t, got, err)
	})

	t.Run("a company with a sign-in of its own", func(t *testing.T) {
		t.Parallel()
		r := newSigninReal(t, signinSetting{
			controller: &identity.Controller{
				TenantID: "acme", DomainID: "acme-domain", Domain: signinDomain, VerifiedAtMs: signinStart - 3*signinDay,
				Rule: identity.TenantRule{AddressWays: []string{identity.WayCompany}},
			},
			connections: []identity.SignInConnection{{ID: "acme-sign-in", TenantID: "acme", State: "on"}},
		})
		err := r.older.SendCode(r.ctx, signinHome, "")
		signinSays(t, err, connect.CodeFailedPrecondition, signinSayOtherWay)
		assert.Zero(t, r.mail.sent(signinHome), "no code goes to somebody who could not use it")
	})

	t.Run("a project that keeps digests of addresses", func(t *testing.T) {
		t.Parallel()
		r := newSigninReal(t, signinSetting{digests: true})
		for _, way := range signinEachWay() {
			t.Run(way.name, func(t *testing.T) {
				got, err := way.older(t, r)
				r.signedIn(t, got, err)
				r.later()
			})
		}
		assert.Equal(t, 1, r.mail.sent(signinHome), "the code goes to the address that was typed")
	})
}

// typedBy makes an account that somebody signed up with an address they never proved, and a password of theirs. It
// returns the account's id.
func (r *signinReal) typedBy(t *testing.T, address, domain string) string {
	t.Helper()
	userID, madeMs := identity.NewID(), signinStart-signinDay
	made := time.UnixMilli(madeMs)
	users := store.NewUsers(r.db)
	require.NoError(t, users.Insert(r.ctx, identity.User{
		ID: userID, Status: identity.StatusActive, Kind: identity.UserKindHuman, Role: "member",
		CreatedAt: made, UpdatedAt: made,
	}))
	hash, err := passwords.Hash(signinPassword)
	require.NoError(t, err)
	require.NoError(t, users.SetPassword(r.ctx, userID, hash, false, madeMs))
	added, err := store.NewIdentifiers(r.db).Insert(r.ctx, identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(r.ctx).ID, UserID: userID,
		Kind: identity.KindEmail, Value: address, Address: address, Domain: domain,
		Use: identity.ForSignIn, State: identity.IdentifierUnproved, IsMain: true, AddedAtMs: madeMs,
	})
	require.NoError(t, err)
	require.True(t, added)
	return userID
}

// An account with somebody else's address and a password of one's own is worth nothing until that address is proved, and
// only its true holder reads the code. So no code they type for themselves may ever finish the other one's sign-in.
func TestACodeNeverOpensTheAccountOfWhoeverTypedTheAddress(t *testing.T) {
	t.Parallel()
	const carols = "carol@beta.example"
	r := newSigninReal(t, signinSetting{provedFirst: true, closed: true})
	bob := r.typedBy(t, carols, "beta.example")
	untouched := func(t *testing.T) {
		t.Helper()
		sessions, err := storetest.LiveSessions(r.ctx, r.db, bob)
		require.NoError(t, err)
		assert.Empty(t, sessions, "nobody is signed in to that account")
		names, err := store.NewIdentifiers(r.db).Of(r.ctx, bob)
		require.NoError(t, err)
		require.Len(t, names, 1)
		assert.Zero(t, names[0].ProvedAtMs)
		assert.Equal(t, identity.IdentifierUnproved, names[0].State)
	}

	got, err := r.older.PasswordLogin(r.ctx, carols, signinPassword, "")
	signinAsked(t, got, err)
	require.Equal(t, 1, r.mail.sent(carols), "the second step mails a code, to whoever has the mailbox")

	_, err = r.older.Code(r.ctx, carols, r.mail.lastTo(t, carols))
	signinSays(t, err, connect.CodeUnauthenticated, signinSayCode)
	untouched(t)

	r.later()
	require.NoError(t, r.older.SendCode(r.ctx, carols, ""))
	own := r.mail.lastTo(t, carols)
	_, err = r.older.PasswordLogin(r.ctx, carols, signinPassword, "")
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	assert.Equal(t, refusal.ProofAskedTooSoon, no.Reason, "the code its holder asked for is not to be had")

	_, err = r.older.Code(r.ctx, carols, own)
	require.ErrorAs(t, err, &no)
	assert.Equal(t, refusal.ProofNoAccountsMade, no.Reason, "the code is right, and would make an account of its holder's own")
	untouched(t)
}

// signinSessions keeps sessions and their proofs in the tables of the real ones, and hands out tokens that say nothing.
// No account asks anything of a session here.
type signinSessions struct {
	identity.Sessions
	proof.Reach

	rows     *store.Sessions
	proved   *store.SessionProofs
	accounts *account.Service
	now      func() int64
}

func (s *signinSessions) Open(ctx context.Context, n identity.NewSession) (identity.SignedIn, error) {
	row := store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: identity.NewID(), UserID: n.UserID,
		CreatedAtMs: s.now(),
	}
	if err := s.rows.Insert(ctx, row); err != nil {
		return identity.SignedIn{}, err
	}
	proved := slices.Clone(n.Proved)
	for i := range proved {
		proved[i].ProjectID, proved[i].SID = row.ProjectID, row.SID
	}
	if err := s.proved.Insert(ctx, proved); err != nil {
		return identity.SignedIn{}, err
	}
	return s.Again(ctx, row.SID)
}

func (s *signinSessions) Again(ctx context.Context, sid string) (identity.SignedIn, error) {
	row, err := s.row(ctx, sid)
	if err != nil {
		return identity.SignedIn{}, err
	}
	return identity.SignedIn{
		UserID: row.UserID, SID: sid, AccessToken: "access-" + sid, RefreshToken: "refresh-" + sid, ExpiresIn: 900,
	}, nil
}

func (s *signinSessions) User(ctx context.Context, sid string) (*identity.User, error) {
	row, err := s.row(ctx, sid)
	if err != nil {
		return nil, err
	}
	return s.accounts.User(ctx, row.UserID)
}

func (s *signinSessions) Would(context.Context, string, []identity.SessionProof, string) (own, company identity.Missing, heldBy string, err error) {
	return nil, nil, "", nil
}

func (s *signinSessions) row(ctx context.Context, sid string) (*store.SessionRow, error) {
	row, err := s.rows.Get(ctx, sid)
	if err == nil && row == nil {
		err = errors.New("there is no such session")
	}
	return row, err
}

// signinMail keeps the codes that were mailed, by the address each went to.
type signinMail struct {
	identity.Teller

	mu    sync.Mutex
	codes map[string][]string
}

func (m *signinMail) Now(_ context.Context, _ string, about identity.Told, secret map[string]string) (identity.Outgoing, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes[about.Typed] = append(m.codes[about.Typed], secret["code"])
	return identity.Outgoing{}, nil
}

// last is the newest code that went to Alice's address.
func (m *signinMail) last(t *testing.T) string {
	t.Helper()
	return m.lastTo(t, signinHome)
}

// lastTo is the newest code that went to an address.
func (m *signinMail) lastTo(t *testing.T, address string) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	codes := m.codes[address]
	require.NotEmpty(t, codes)
	return codes[len(codes)-1]
}

// sent says how many codes went to an address.
func (m *signinMail) sent(address string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.codes[address])
}

// signinCompany is the company that verified the domain of Alice's address, or none.
type signinCompany struct {
	identity.Rules
	controller *identity.Controller
}

func (c signinCompany) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	if c.controller == nil || c.controller.Domain != domain {
		return nil, nil
	}
	return c.controller, nil
}

func (signinCompany) PeopleElsewhere(context.Context, string) (bool, error) { return false, nil }

// signinDoors is the sign-ins companies have of their own.
type signinDoors struct {
	identity.Connections
	on []identity.SignInConnection
}

func (d signinDoors) Of(_ context.Context, tenantID string) ([]identity.SignInConnection, error) {
	return slices.DeleteFunc(slices.Clone(d.on), func(c identity.SignInConnection) bool { return c.TenantID != tenantID }), nil
}

// signinAttached is a project where no company made an account.
type signinAttached struct{ identity.Attaching }

func (signinAttached) Accounts(context.Context, string, string, string) ([]identity.AttachedLogin, error) {
	return nil, nil
}

func (signinAttached) Of(context.Context, ...string) ([]identity.AttachedLogin, error) {
	return nil, nil
}

// signinRest is the parts that have nothing to say of Alice: nobody invited or waits for them, they are no child, their
// mail arrives, and the project keeps nobody out unless it is closed to new people. It keeps which companies were told
// that somebody arrived.
type signinRest struct {
	identity.Invitations
	identity.Waiting
	identity.Guardians
	identity.Offers
	identity.Events
	closed bool

	mu      sync.Mutex
	arrived []string
}

func (*signinRest) Waits(context.Context, identity.Name) (bool, error) { return false, nil }

func (*signinRest) Brings(context.Context, identity.Name) (bool, error) { return false, nil }

func (s *signinRest) Arrived(_ context.Context, tenantID string, _ identity.Name) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.arrived = append(s.arrived, tenantID)
	return nil
}

func (s *signinRest) arrivals() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.arrived)
}

func (*signinRest) HasGuardian(context.Context, string) (bool, error) { return false, nil }

// Steps offers what is asked for, without a name for a page to show.
func (*signinRest) Steps(_ context.Context, _ string, missing identity.Missing) ([]identity.Step, error) {
	steps := make([]identity.Step, len(missing))
	for i, needs := range missing {
		for _, need := range needs {
			steps[i] = append(steps[i], identity.Option{Need: need})
		}
	}
	return steps, nil
}

func (*signinRest) Audit(context.Context, ...identity.AuditEvent) error { return nil }

func (*signinRest) SignIn(context.Context, identity.Name) error { return nil }

func (s *signinRest) SignUp(context.Context, identity.Name, bool) error {
	if s.closed {
		return identity.Refuse(connect.CodePermissionDenied, refusal.ProofNoAccountsMade, "Nobody can sign up here.")
	}
	return nil
}

func (*signinRest) ProvedFirst(context.Context) (bool, error) { return false, nil }

func (*signinRest) Unreachable(context.Context, string) (int64, error) { return 0, nil }

func (*signinRest) Sends(context.Context) (bool, error) { return true, nil }

func (*signinRest) IsPublicEmailDomain(string) bool { return false }

// signinHost is what the project and the server say: where a sign-in may come back to, whose name mail leaves under,
// what passkeys are made for, and that the older calls ask for nothing beside.
type signinHost struct{}

func (signinHost) Allows(_ context.Context, address string) (bool, error) {
	return address == signinBackTo, nil
}

func (signinHost) InUse(context.Context) (address, whose string, err error) {
	return "sign-in@login.acme.example", ways.FromProject, nil
}

func (signinHost) Party(context.Context) (set ways.PartySettings, requestHost string, err error) {
	return ways.PartySettings{
		Source: ways.FromProject, Own: ways.Party{ID: signinDomain, Name: "Acme", Origins: []string{signinPage}},
	}, "", nil
}

func (signinHost) Assured(context.Context, string, string) error { return nil }

func (signinHost) CodeTries(context.Context) (int32, error) { return 5, nil }

func (signinHost) Returns(context.Context, string) error { return nil }

// signinProvider is a provider that knows Alice, on its page and by the kit it gives to apps.
type signinProvider struct{ now func() int64 }

func (p signinProvider) ExchangerFor(context.Context, string, string) (oauth.Exchanger, bool) {
	return p, true
}

func (signinProvider) WithPrompt(ctx context.Context, _ string) context.Context { return ctx }

func (signinProvider) NativeParams(_ context.Context, provider string) (oauth.NativeVerifyParams, error) {
	return oauth.NativeVerifyParams{Provider: provider, Audiences: []string{"acme-app"}}, nil
}

func (signinProvider) AuthorizationURL(_ context.Context, _, state, _ string) (string, error) {
	return "https://provider.example/start?" + url.Values{"state": {state}}.Encode(), nil
}

func (signinProvider) Exchange(context.Context, oauth.ExchangeParams) (*oauth.Identity, error) {
	return signinAtProvider(), nil
}

func (p signinProvider) Verify(_ context.Context, v oauth.NativeVerifyParams) (*oauth.NativeVerification, error) {
	return &oauth.NativeVerification{
		Identity: signinAtProvider(), ReplayKey: "key-" + v.IDToken, ExpiresAtMs: p.now() + time.Hour.Milliseconds(),
	}, nil
}

func signinAtProvider() *oauth.Identity {
	return &oauth.Identity{
		ProviderUserID: signinNumber, Email: signinHome, EmailVerified: true, Name: "Alice", Provider: signinGoogle,
	}
}

// signinHosted is the hosted page after a provider came back to it.
type signinHosted struct {
	older.Hosted
	proofID string
	back    identity.Redirect
}

func (h *signinHosted) Redeem(context.Context, string, string) (proofID string, back identity.Redirect, err error) {
	return h.proofID, h.back, nil
}

// signinKeys is the one key a project digests its work addresses with. What it makes can be read, so that a test that
// fails says of whom.
type signinKeys struct{}

func (signinKeys) Digests(_ context.Context, value string) (forms []string, newest int32, err error) {
	return []string{signinDigest(value)}, 1, nil
}

func (signinKeys) EndingKey(context.Context) (int32, error) { return 0, nil }

func (signinKeys) Hold(ctx context.Context) (context.Context, error) { return ctx, nil }

func signinDigest(value string) string { return "first-key:" + value }

// signinDevice is a phone with one passkey, that keeps no counter.
type signinDevice struct {
	id     []byte
	key    *ecdsa.PrivateKey
	userID string
}

func newSigninDevice(t *testing.T, userID string) signinDevice {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	id := make([]byte, 32)
	_, err = rand.Read(id)
	require.NoError(t, err)
	return signinDevice{id: id, key: key, userID: userID}
}

// credential is the id of the passkey, as it is kept.
func (d signinDevice) credential() string { return base64.RawURLEncoding.EncodeToString(d.id) }

// publicKey is the passkey's public key in COSE, as it is kept: a key on P-256 that signs with ES256.
func (d signinDevice) publicKey(t *testing.T) string {
	t.Helper()
	point, err := d.key.PublicKey.Bytes()
	require.NoError(t, err)
	cose := slices.Concat(
		[]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33],
		[]byte{0x22, 0x58, 0x20}, point[33:],
	)
	return base64.StdEncoding.EncodeToString(cose)
}

// answer signs the challenge in the options a page was given, with the person there and known to the phone.
func (d signinDevice) answer(t *testing.T, optionsJSON string) string {
	t.Helper()
	var options struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	require.NoError(t, json.Unmarshal([]byte(optionsJSON), &options))
	require.NotEmpty(t, options.PublicKey.Challenge)
	client, err := json.Marshal(map[string]any{
		"type": "webauthn.get", "challenge": options.PublicKey.Challenge, "origin": signinPage, "crossOrigin": false,
	})
	require.NoError(t, err)

	const presentAndKnown = 0x01 | 0x04
	site, sent := sha256.Sum256([]byte(signinDomain)), sha256.Sum256(client)
	data := binary.BigEndian.AppendUint32(append(site[:], presentAndKnown), 0)
	signed := sha256.Sum256(slices.Concat(data, sent[:]))
	signature, err := ecdsa.SignASN1(rand.Reader, d.key, signed[:])
	require.NoError(t, err)

	encode := base64.RawURLEncoding.EncodeToString
	credential, err := json.Marshal(map[string]any{
		"id": d.credential(), "rawId": d.credential(), "type": "public-key",
		"response": map[string]string{
			"authenticatorData": encode(data), "clientDataJSON": encode(client), "signature": encode(signature),
			"userHandle": encode([]byte(d.userID)),
		},
	})
	require.NoError(t, err)
	return string(credential)
}
