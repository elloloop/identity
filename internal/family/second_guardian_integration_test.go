package family

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/audit"
	"github.com/elloloop/identity/pkg/emailaddr"
)

const (
	// secondWeek is how long the link of an invitation works, and secondWait how long until the same mailbox may be
	// written to again.
	secondWeek = 7 * guardDay
	secondWait = int64(60_000)
	// secondSam is where the one who is asked in most of these tests reads their mail.
	secondSam = "sam@home.example"
)

// secondCounts counts tries as the server does, and never forgets one. fails is what it answers instead.
type secondCounts struct {
	mu    sync.Mutex
	tries map[string]int
	fails error
}

func (c *secondCounts) Allow(_ context.Context, key string, most int, windowMs int64) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fails != nil {
		return false, c.fails
	}
	if most == 0 || windowMs == 0 {
		return true, nil
	}
	c.tries[key]++
	return c.tries[key] <= most, nil
}

// secondPlaces says what language somebody reads, and which company controls a domain.
type secondPlaces struct {
	reads    map[string]string
	controls map[string]string
}

func (p *secondPlaces) Of(_ context.Context, userID string) (string, error) {
	return p.reads[userID], nil
}

func (p *secondPlaces) Controller(_ context.Context, domain string) (*identity.Controller, error) {
	if company := p.controls[domain]; company != "" {
		return &identity.Controller{TenantID: company}, nil
	}
	return nil, nil //nolint:nilnil // Nobody controls it.
}

// secondBench is a child, Robin, whom Pat looks after, with the accounts as they are when the server runs. Mails and
// events are the test's.
type secondBench struct {
	*childrenWorld
	counts *secondCounts
	places *secondPlaces
	limits InvitationLimits
	pat    string
	robin  string
}

func newSecondBench(t *testing.T, change ...func(*pgxpool.Config)) *secondBench {
	t.Helper()
	b := &secondBench{
		childrenWorld: newChildrenWorld(t, change...), counts: &secondCounts{tries: map[string]int{}},
		places: &secondPlaces{reads: map[string]string{}, controls: map[string]string{}},
		limits: InvitationLimits{WindowMs: guardDay, PerInviter: 20, PerRecipient: 5, AgainMs: secondWait},
	}
	b.Events, b.Limiter, b.Languages, b.Domains = b.audits, b.counts, b.places, b.places
	b.Limits = func(context.Context) (InvitationLimits, error) { return b.limits, nil }
	b.pat, b.robin = b.guardian("pat"), b.child9("robin")
	b.consent(b.pat, b.robin)
	return b
}

// secondTakesNone are the names of a project that takes no address any more.
type secondTakesNone struct{ Names }

func (secondTakesNone) Typed(context.Context, string, string) (identity.Name, error) {
	return identity.Name{}, identity.Refuse(connect.CodeInvalidArgument, refusal.IdentifierInvalid, "No such address is taken.")
}

// child9 adds a child of nine whom nobody looks after yet.
func (b *secondBench) child9(name string) string {
	b.t.Helper()
	return b.account(name, 9, identity.StatusActive)
}

// nothingWritten has every change of a row of the project in table come to nothing, without an error. Other tests share
// the table.
func (b *secondBench) nothingWritten(table string) {
	b.t.Helper()
	name := `"nothing_written_` + b.project + `"`
	for _, statement := range []string{
		`CREATE FUNCTION ` + name + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$`,
		`CREATE TRIGGER ` + name + ` BEFORE UPDATE ON ` + table + `
			FOR EACH ROW WHEN (OLD.project_id = '` + b.project + `') EXECUTE FUNCTION ` + name + `()`,
	} {
		_, err := b.DB.Exec(b.ctx, statement)
		require.NoError(b.t, err)
	}
}

// mailbox gives somebody an address they have proved, unless change says otherwise.
func (b *secondBench) mailbox(userID, address string, change ...func(*identity.Identifier)) {
	b.t.Helper()
	_, domain, _ := strings.Cut(address, "@")
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: b.project, UserID: userID, Kind: identity.KindEmail, Value: emailaddr.Canonicalize(address),
		Address: address, Domain: domain, Use: identity.ForSignIn, State: identity.IdentifierActive, IsMain: true,
		AddedAtMs: guardNow, ProvedAtMs: guardNow,
	}
	for _, c := range change {
		c(&row)
	}
	added, err := store.NewIdentifiers(b.DB).Insert(b.ctx, row)
	require.NoError(b.t, err)
	require.True(b.t, added)
}

// somebody adds an adult who reads their mail at an address.
func (b *secondBench) somebody(name, address string) string {
	b.t.Helper()
	id := b.guardian(name)
	b.mailbox(id, address)
	return id
}

// invites has a guardian ask an address in, and returns the link that went out.
func (b *secondBench) invites(guardianID, childID, address string) (InvitedGuardian, string) {
	b.t.Helper()
	b.mails.took()
	made, err := b.InviteGuardian(b.as(guardianID), childID, address, "", guardRight)
	require.NoError(b.t, err)
	require.True(b.t, made.Sent)
	mails := b.mails.took()
	require.Len(b.t, mails, 1)
	require.NotEmpty(b.t, mails[0].Link)
	return made, mails[0].Link
}

// joins has somebody accept a link.
func (b *secondBench) joins(userID, link string) {
	b.t.Helper()
	_, err := b.AcceptInvitation(b.as(userID), link, "2026-02", guardRight)
	require.NoError(b.t, err)
}

// open returns the addresses that are asked now for a child.
func (b *secondBench) open(childID string) []string {
	b.t.Helper()
	rows, err := b.Invitations.Open(b.ctx, childID, b.clock.Load())
	require.NoError(b.t, err)
	var to []string
	for _, row := range rows {
		to = append(to, row.Email)
	}
	return to
}

// later moves the clock on.
func (b *secondBench) later(ms int64) { b.clock.Add(ms) }

// clear forgets what was written and sent up to now.
func (b *secondBench) clear() {
	b.took()
	b.mails.took()
	b.audits.news.took()
}

// secondLine is the line of something that was done about a child's guardians.
func secondLine(by, childID, what string, details map[string]any) guardLine {
	details["what"] = what
	return guardLine{Event: guardianChanged, By: by, Of: childID, Success: true, Details: details}
}

// secondNo is the line of something that was refused at a step.
func secondNo(a action, by, childID, step string) guardLine {
	details := map[string]any{"step": step}
	if a.what != "" {
		details["what"] = a.what
	}
	return guardLine{Event: a.audit, By: by, Of: childID, Details: details}
}

// secondWaits returns how long a refusal says to wait.
func secondWaits(t *testing.T, err error) int64 {
	t.Helper()
	var no *identity.Refusal
	require.ErrorAs(t, err, &no)
	wait, ok := no.Detail.(*errdetails.RetryInfo)
	require.True(t, ok, "it does not say how long to wait")
	return wait.GetRetryDelay().AsDuration().Milliseconds()
}

func TestInviteGuardian(t *testing.T) {
	t.Parallel()

	t.Run("the link goes to the address and nowhere else", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		made, err := b.InviteGuardian(b.as(b.pat), " "+b.robin+" ", " Sam@Home.example ", " pt-br ", guardRight)
		require.NoError(t, err)
		mails := b.mails.took()
		require.Len(t, mails, 1)
		link := mails[0].Link
		assert.Equal(t, []secondMail{{
			Kind: "guardian_invitation", To: secondSam, Language: "pt-BR", Link: link,
			Fields: map[string]string{"inviter": "pat", "child": "robin", "expires_in": strconv.FormatInt(secondWeek/1000, 10)},
		}}, mails)

		digest, err := base64Digest(link)
		require.NoError(t, err)
		kept, err := b.Invitations.ByToken(b.ctx, digest)
		require.NoError(t, err)
		require.NotNil(t, kept)
		assert.Equal(t, InvitedGuardian{Invitation: *kept, Sent: true}, made)
		assert.Equal(t, identity.GuardianInvitation{
			ID: kept.ID, ProjectID: b.project, ChildUserID: b.robin, Email: secondSam, InvitedByUserID: b.pat, TokenSHA256: digest,
			Status: store.GuardianInvitationOpen, Language: "pt-BR", CreatedAtMs: guardNow, ExpiresAtMs: guardNow + secondWeek,
		}, *kept)

		assert.Equal(t, []guardLine{secondLine(b.pat, b.robin, "invited", map[string]any{"invitation_id": kept.ID})}, b.took())
		for _, entry := range b.logs.All() {
			all := []string{entry.Message}
			for _, field := range entry.Context {
				all = append(all, field.String)
			}
			said := strings.Join(all, " ")
			assert.NotContains(t, said, link, "a log is no place for a link")
			assert.NotContains(t, strings.ToLower(said), secondSam, "nor for whose mailbox was asked")
		}
	})

	t.Run("a second one takes the place of the first", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		_, first := b.invites(b.pat, b.robin, secondSam)
		b.later(secondWait)
		_, second := b.invites(b.pat, b.robin, "SAM@home.example")
		assert.Equal(t, []string{secondSam}, b.open(b.robin))
		_, err := b.Invitation(b.as(sam), first)
		assert.Equal(t, errInvitationUnknown, err)
		_, err = b.Invitation(b.as(sam), second)
		assert.NoError(t, err)
	})

	t.Run("not twice in a moment to one mailbox", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		alex := b.child9("alex")
		b.tie(b.pat, alex)
		made, _ := b.invites(b.pat, b.robin, secondSam)
		require.NoError(t, b.CancelInvitation(b.as(b.pat), b.robin, made.Invitation.ID))
		b.later(secondWait - 1)
		b.clear()
		for _, tt := range []struct{ childID, address string }{
			{b.robin, secondSam}, {b.robin, "sam+kids@home.example"}, {alex, "SAM@home.example"},
		} {
			_, err := b.InviteGuardian(b.as(b.pat), tt.childID, tt.address, "", guardRight)
			guardRefused(t, err, connect.CodeResourceExhausted, refusal.InvitationTooSoon)
			assert.Equal(t, int64(1), secondWaits(t, err))
			assert.Equal(t, []guardLine{secondNo(inviteGuardian, b.pat, tt.childID, string(refusal.InvitationTooSoon))}, b.took())
		}
		assert.Empty(t, b.mails.took())
		b.later(1)
		b.invites(b.pat, b.robin, secondSam)
	})

	t.Run("somebody else may write to the mailbox at once", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		lee := b.guardian("lee")
		b.tie(lee, b.robin)
		_, first := b.invites(b.pat, b.robin, secondSam)
		_, second := b.invites(lee, b.robin, secondSam)
		assert.NotEqual(t, first, second)
		assert.Equal(t, []string{secondSam}, b.open(b.robin), "the newer one stands")
	})

	for name, tt := range map[string]struct {
		limits  InvitationLimits
		address func(i int) string
		by      func(b *secondBench, i int) string
	}{
		"so many from one guardian, for all their children": {
			InvitationLimits{WindowMs: guardDay, PerInviter: 3},
			func(i int) string { return "friend" + strconv.Itoa(i) + "@home.example" },
			func(b *secondBench, _ int) string { return b.pat },
		},
		"so many to one mailbox, whoever sends them": {
			InvitationLimits{WindowMs: guardDay, PerRecipient: 3},
			func(i int) string { return "sam+" + strconv.Itoa(i) + "@home.example" },
			func(b *secondBench, i int) string {
				if i == 0 {
					return b.pat
				}
				return b.guardian("guardian" + strconv.Itoa(i))
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newSecondBench(t)
			b.limits = tt.limits
			for i := range 4 {
				guardianID, childID := tt.by(b, i), b.child9("child"+strconv.Itoa(i))
				b.tie(guardianID, childID)
				_, err := b.InviteGuardian(b.as(guardianID), childID, tt.address(i), "", guardRight)
				if i < 3 {
					require.NoError(t, err)
					b.gone(childID) // What was sent counts, also once the child and the rows are gone.
					continue
				}
				guardRefused(t, err, connect.CodeResourceExhausted, refusal.InvitationTooMany)
				assert.Equal(t, guardDay, secondWaits(t, err))
				assert.Empty(t, b.open(childID))
			}
		})
	}

	t.Run("five at most, with those who were asked", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		b.tie(b.guardian("lee"), b.robin)
		made, _ := b.invites(b.pat, b.robin, "one@home.example")
		b.later(1)
		b.invites(b.pat, b.robin, "two@home.example")
		b.invites(b.pat, b.robin, "three@home.example")
		b.clear()
		_, err := b.InviteGuardian(b.as(b.pat), b.robin, "four@home.example", "", guardRight)
		assert.Equal(t, errTooManyGuardians, err)
		assert.Equal(t, []guardLine{secondNo(inviteGuardian, b.pat, b.robin, refusedAtNumber)}, b.took())
		assert.Empty(t, b.mails.took())

		b.clock.Store(made.Invitation.ExpiresAtMs)
		b.invites(b.pat, b.robin, "four@home.example")
		assert.ElementsMatch(t, []string{"two@home.example", "three@home.example", "four@home.example"}, b.open(b.robin),
			"one that ran out makes room")
	})

	t.Run("one more at an address that was asked takes no more room", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		for _, name := range []string{"one", "two", "three", "four"} {
			b.invites(b.pat, b.robin, name+"@home.example")
		}
		b.later(secondWait)
		b.invites(b.pat, b.robin, "four@home.example")
		assert.Len(t, b.open(b.robin), 4)
	})

	t.Run("nobody is told who has an address", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		b.tie(sam, b.robin)
		_, _ = b.invites(b.pat, b.robin, "nobody@home.example")
		_, _ = b.invites(b.pat, b.robin, secondSam) // Sam is a guardian already, and Pat is answered as for anybody.
	})

	for name, tt := range map[string]struct {
		address, language string
		change            func(b *secondBench)
		code              connect.Code
		reason            refusal.Reason
	}{
		"their own address":       {address: "pat@home.example", code: connect.CodeInvalidArgument, reason: refusal.ChildRequestInvalid},
		"their own, with a tag":   {address: "pat+x@home.example", code: connect.CodeInvalidArgument, reason: refusal.ChildRequestInvalid},
		"no address":              {address: "sam", code: connect.CodeInvalidArgument, reason: refusal.IdentifierInvalid},
		"two addresses":           {address: `"sam@home.example"@else.example`, code: connect.CodeInvalidArgument, reason: refusal.IdentifierInvalid},
		"a language that is none": {address: secondSam, language: "no language", code: connect.CodeInvalidArgument, reason: refusal.LanguageUnknown},
		"a language too long": {
			address: secondSam, language: "en-x-" + strings.Repeat("abcdefgh-", 4) + "x", code: connect.CodeInvalidArgument,
			reason: refusal.LanguageUnknown,
		},
		"an address of a company, of which a digest is kept": {
			address: "sam@acme.example", code: connect.CodeFailedPrecondition, reason: refusal.InvitationAddressUnkept,
			change: func(b *secondBench) {
				b.places.controls["acme.example"] = "acme"
				project := identity.ProjectOf(b.ctx)
				project.Ways.AddressesKept = digestsOfWork
				b.ctx = identity.WithProject(b.ctx, project)
			},
		},
		"a project that can mail nobody": {
			address: secondSam, code: connect.CodeFailedPrecondition, reason: refusal.MailNotSetUp,
			change: func(b *secondBench) {
				b.mails.unready = identity.Refuse(connect.CodeFailedPrecondition, refusal.MailNotSetUp, "no mail goes out here")
			},
		},
	} {
		t.Run("refused before anything is asked of them: "+name, func(t *testing.T) {
			t.Parallel()
			b := newSecondBench(t)
			b.mailbox(b.pat, "pat@home.example")
			if tt.change != nil {
				tt.change(b)
			}
			given := b.answers.ask(b.pat, inviteGuardian, b.robin)
			_, err := b.InviteGuardian(b.as(b.pat), b.robin, tt.address, tt.language, given)
			guardRefused(t, err, tt.code, tt.reason)
			assert.Len(t, b.answers.open, 1, "the passkey's answer was not used up")
			assert.Empty(t, b.open(b.robin))
			assert.Empty(t, b.mails.took())
			assert.Empty(t, b.counts.tries)
		})
	}

	t.Run("who may not", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		_, err := b.InviteGuardian(b.as(sam), b.robin, "lee@home.example", "", guardRight)
		assert.Equal(t, errNotGuardian, err)
		_, err = b.InviteGuardian(b.as(b.pat), b.robin, "lee@home.example", "", StepUp{Password: "a guess"})
		assert.Equal(t, errStepUpFailed, err)
		_, err = b.InviteGuardian(b.as(b.pat), b.robin, "lee@home.example", "", b.answers.ask(b.pat, removeGuardian, b.robin))
		assert.Equal(t, errStepUpFailed, err, "a passkey's answer for something else")
		b.clock.Store(*b.user(b.robin).DateOfBirthMs + 19*366*guardDay)
		_, err = b.InviteGuardian(b.as(b.pat), b.robin, "lee@home.example", "", guardRight)
		assert.Equal(t, errRightsOver, err)
		assert.ElementsMatch(t, []guardLine{
			secondNo(inviteGuardian, sam, b.robin, refusedAtTie), secondNo(inviteGuardian, b.pat, b.robin, refusedAtStepUp),
			secondNo(inviteGuardian, b.pat, b.robin, refusedAtStepUp), secondNo(inviteGuardian, b.pat, b.robin, refusedAtAge),
		}, b.took())
		assert.Empty(t, b.mails.took())
	})

	t.Run("the mail fails, and the invitation is there", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		b.mails.fails = errGuard
		made, err := b.InviteGuardian(b.as(b.pat), b.robin, secondSam, "", guardRight)
		require.NoError(t, err)
		assert.False(t, made.Sent)
		assert.Equal(t, []string{secondSam}, b.open(b.robin))
		warned := b.logs.FilterMessage("guardian_invitation_not_sent").All()
		require.Len(t, warned, 1)
		assert.NotContains(t, warned[0].ContextMap(), "email")
	})

	t.Run("nothing is kept where the count or the audit list fails", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		b.counts.fails = errGuard
		_, err := b.InviteGuardian(b.as(b.pat), b.robin, secondSam, "", guardRight)
		guardFault(t, err)
		require.ErrorIs(t, err, errGuard)
		b.counts.fails, b.audits.fails = nil, errGuard
		_, err = b.InviteGuardian(b.as(b.pat), b.robin, secondSam, "", guardRight)
		require.ErrorIs(t, err, errGuard)
		assert.Empty(t, b.open(b.robin))
		assert.Empty(t, b.mails.took())
	})

	t.Run("the reader's own language goes first", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam, lee := b.somebody("sam", secondSam), b.guardian("lee")
		b.mailbox(lee, "lee@home.example", func(i *identity.Identifier) { i.State, i.ProvedAtMs = identity.IdentifierUnproved, 0 })
		b.places.reads[sam], b.places.reads[lee] = "fr", "it"
		for _, tt := range []struct{ address, want string }{
			{secondSam, "fr"}, {"lee@home.example", "de"}, {"nobody@home.example", "de"},
		} {
			_, err := b.InviteGuardian(b.as(b.pat), b.robin, tt.address, "de", guardRight)
			require.NoError(t, err)
			mails := b.mails.took()
			require.Len(t, mails, 1)
			assert.Equal(t, tt.want, mails[0].Language, tt.address)
		}
	})

	t.Run("two at once are counted one after the other", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t, guardConns)
		lee := b.guardian("lee")
		b.tie(lee, b.robin)
		b.invites(b.pat, b.robin, "one@home.example")
		b.invites(b.pat, b.robin, "two@home.example")
		first, second := b.inOrder(
			func(ctx context.Context) error {
				_, err := b.InviteGuardian(b.by(ctx, b.pat), b.robin, "three@home.example", "", guardRight)
				return err
			},
			func(ctx context.Context) error {
				_, err := b.InviteGuardian(b.by(ctx, lee), b.robin, "four@home.example", "", guardRight)
				return err
			})
		require.NoError(t, first)
		assert.Equal(t, errTooManyGuardians, second)
		assert.Len(t, b.open(b.robin), 3)
	})
}

// base64Digest is the digest an invitation keeps of a link.
func base64Digest(link string) ([]byte, error) {
	secret, err := base64.RawURLEncoding.DecodeString(link)
	if err != nil {
		return nil, err
	}
	if len(secret) != guardianTokenBytes {
		return nil, errors.New("the secret of a link is of another length")
	}
	sum := sha256.Sum256(secret)
	return sum[:], nil
}

func TestSendInvitationOfNobody(t *testing.T) {
	t.Parallel()
	b := newSecondBench(t)
	b.clear()
	child := b.user(b.robin)
	err := b.sendInvitation(b.as(b.pat), child, identity.Name{Kind: identity.KindEmail, Value: secondSam, Address: secondSam},
		identity.GuardianInvitation{ChildUserID: b.robin, InvitedByUserID: "gone", ExpiresAtMs: guardNow + 1}, "a link")
	assert.ErrorIs(t, err, errAccountInactive)
	assert.Empty(t, b.mails.took())
}

func TestInvitation(t *testing.T) {
	t.Parallel()

	t.Run("what the one who was asked reads", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		made, link := b.invites(b.pat, b.robin, secondSam)
		asked, err := b.Invitation(b.as(sam), link)
		require.NoError(t, err)
		assert.Equal(t, AskedToGuard{Child: "robin", InvitedBy: "pat", ExpiresAtMs: made.Invitation.ExpiresAtMs}, asked)
		b.clock.Store(made.Invitation.ExpiresAtMs - 1)
		_, err = b.Invitation(b.as(sam), link)
		assert.NoError(t, err, "until the last moment")
	})

	// Whatever the reason is, the answer is one: a link in other hands says nothing.
	for name, tt := range map[string]struct {
		change func(b *secondBench, sam string, made identity.GuardianInvitation)
		by     func(b *secondBench, sam string) string
	}{
		"somebody else": {by: func(b *secondBench, _ string) string { return b.somebody("lee", "lee@home.example") }},
		"the child":     {by: func(b *secondBench, _ string) string { return b.robin }},
		"whoever sent it": {by: func(b *secondBench, _ string) string {
			b.mailbox(b.pat, "pat@home.example")
			return b.pat
		}},
		"time ran out": {change: func(b *secondBench, _ string, made identity.GuardianInvitation) {
			b.clock.Store(made.ExpiresAtMs)
		}},
		"taken back": {change: func(b *secondBench, _ string, made identity.GuardianInvitation) {
			require.NoError(b.t, b.CancelInvitation(b.as(b.pat), b.robin, made.ID))
		}},
		"the child is gone": {change: func(b *secondBench, _ string, _ identity.GuardianInvitation) { b.gone(b.robin) }},
		"the child is an adult by now": {change: func(b *secondBench, _ string, _ identity.GuardianInvitation) {
			b.settings.rules = AgeRules{Bands: true, Otherwise: Thresholds{ChildMaxAge: 5, AdultAge: 9}}
		}},
		"the child's account is closed for good": {change: func(b *secondBench, _ string, _ identity.GuardianInvitation) {
			b.turn(b.robin, identity.StatusPendingDeletion)
		}},
		"the child's account went into another": {change: func(b *secondBench, _ string, _ identity.GuardianInvitation) {
			_, err := b.DB.Exec(b.ctx, `UPDATE users SET merged_into_user_id = $3 WHERE project_id = $1 AND id = $2`,
				b.project, b.robin, b.account("robin-too", 9, identity.StatusActive))
			require.NoError(b.t, err)
		}},
		"whoever sent it is off": {change: func(b *secondBench, _ string, _ identity.GuardianInvitation) {
			b.turn(b.pat, identity.StatusDeactivated)
		}},
		"the project takes no such address any more": {change: func(b *secondBench, _ string, _ identity.GuardianInvitation) {
			b.Names = secondTakesNone{b.Names}
		}},
		"whoever sent it is no guardian any more": {change: func(b *secondBench, _ string, _ identity.GuardianInvitation) {
			removed, err := b.Guardians.Remove(b.ctx, b.pat, b.robin)
			require.NoError(b.t, err)
			require.True(b.t, removed)
		}},
	} {
		t.Run("nothing for: "+name, func(t *testing.T) {
			t.Parallel()
			b := newSecondBench(t)
			sam := b.somebody("sam", secondSam)
			made, link := b.invites(b.pat, b.robin, secondSam)
			caller := sam
			if tt.by != nil {
				caller = tt.by(b, sam)
			}
			if tt.change != nil {
				tt.change(b, sam, made.Invitation)
			}
			b.clear()
			asked, err := b.Invitation(b.as(caller), link)
			assert.Equal(t, errInvitationUnknown, err)
			assert.Zero(t, asked)
			_, err = b.AcceptInvitation(b.as(caller), link, "2026-02", guardRight)
			assert.Equal(t, errInvitationUnknown, err)
			assert.Equal(t, []guardLine{secondNo(acceptInvitation, caller, "", refusedAtInvitation)}, b.took(),
				"the line names no child: more people read it than may know that there is one")
			assert.Empty(t, b.mails.took())
		})
	}

	t.Run("nothing for the child who reads the mail there", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		b.mailbox(b.robin, "robin@home.example")
		_, link := b.invites(b.pat, b.robin, "robin@home.example")
		asked, err := b.Invitation(b.as(b.robin), link)
		assert.Equal(t, errInvitationUnknown, err)
		assert.Zero(t, asked)
	})

	t.Run("a link that never was one", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		_, link := b.invites(b.pat, b.robin, secondSam)
		for _, wrong := range []string{
			"", "x", link + "=", link[:len(link)-1], link + "A", " " + link, strings.Repeat("A", 43), strings.Repeat("é", 20),
		} {
			_, err := b.Invitation(b.as(sam), wrong)
			assert.Equal(t, errInvitationUnknown, err, "%q", wrong)
		}
	})

	for name, tt := range map[string]struct {
		invited, has string
		change       func(*identity.Identifier)
		controls     string
		opens        bool
	}{
		"the very address":                 {invited: "sam+kids@home.example", has: "sam+kids@home.example", opens: true},
		"the same without the tag":         {invited: "sam+kids@home.example", has: "sam@home.example"},
		"the same with a tag":              {invited: "sam@home.example", has: "sam+kids@home.example"},
		"another tag":                      {invited: "sam+kids@home.example", has: "sam+work@home.example"},
		"an address nobody has proved yet": {invited: secondSam, has: secondSam, change: secondUnproved},
		"one a company gave, on its domain": {
			invited: "sam@acme.example", has: "sam@acme.example", change: secondGiven, controls: "acme", opens: true,
		},
		"one a company gave that lost the domain":   {invited: "sam@acme.example", has: "sam@acme.example", change: secondGiven},
		"one another company has the domain of now": {invited: "sam@acme.example", has: "sam@acme.example", change: secondGiven, controls: "other"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newSecondBench(t)
			b.places.controls["acme.example"] = tt.controls
			sam := b.guardian("sam")
			b.mailbox(sam, tt.has, func(i *identity.Identifier) {
				if tt.change != nil {
					tt.change(i)
				}
			})
			_, link := b.invites(b.pat, b.robin, tt.invited)
			_, err := b.Invitation(b.as(sam), link)
			if tt.opens {
				assert.NoError(t, err)
				return
			}
			assert.Equal(t, errInvitationUnknown, err)
		})
	}
}

// secondUnproved is an address that somebody only typed.
func secondUnproved(i *identity.Identifier) { i.State, i.ProvedAtMs = identity.IdentifierUnproved, 0 }

// secondGiven is an address that the company acme set up for somebody who never read a mail there.
func secondGiven(i *identity.Identifier) { i.ProvedAtMs, i.OfferedByTenantID = 0, "acme" }

func TestAcceptInvitation(t *testing.T) {
	t.Parallel()

	t.Run("a second guardian, with a consent of their own", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		lee := b.guardian("lee")
		b.tie(lee, b.robin)
		made, link := b.invites(b.pat, b.robin, secondSam)
		b.clear()
		got, err := b.AcceptInvitation(b.as(sam), link, " 2026-02 ", guardRight)
		require.NoError(t, err)

		kept := b.kept(b.robin)
		require.Len(t, kept, 2)
		consent := kept[slices.IndexFunc(kept, func(c store.ParentalConsent) bool { return c.ConsentingUserID == sam })]
		assert.Equal(t, consent, got.Consent)
		assert.Equal(t, store.ParentalConsent{
			ID: consent.ID, ProjectID: b.project, ChildUserID: b.robin, ConsentingUserID: sam, PolicyVersion: "2026-02",
			Factors: FactorVerifiedPhone, SteppedUp: true, ConsentIP: "192.0.2.7", ConsentUserAgent: "an app", GrantedAtMs: guardNow,
		}, consent)
		assert.Equal(t, b.robin, got.Child.ID)
		assert.Equal(t, "robin", got.Child.Name)
		assert.True(t, b.guards(sam, b.robin))
		assert.Empty(t, b.open(b.robin))

		assert.ElementsMatch(t, []guardLine{
			{Event: audit.EventParentalConsentGranted, By: sam, Of: b.robin, Success: true, Details: map[string]any{
				"consent_id": consent.ID, "policy_version": "2026-02", "factors": []any{FactorVerifiedPhone}, "stepped_up": true,
			}},
			{Event: audit.EventGuardianEdgeCreated, By: sam, Of: b.robin, Success: true, Details: map[string]any{"consent_id": consent.ID}},
			secondLine(sam, b.robin, "added", map[string]any{"invitation_id": made.Invitation.ID}),
		}, b.took())
		assert.Equal(t, []string{"guardian.added " + sam}, b.audits.news.took(), "no listener learns of the child")
		assert.ElementsMatch(t, []secondMail{
			secondNews(b.pat, "guardian_added", "sam", "robin"), secondNews(lee, "guardian_added", "sam", "robin"),
		}, b.mails.took())

		again, err := b.AcceptInvitation(b.as(sam), link, "2026-03", StepUp{})
		require.NoError(t, err)
		assert.Equal(t, got, again, "the same answer again, and no second consent")
		assert.Len(t, b.kept(b.robin), 2)
		assert.Empty(t, b.took())
		assert.Empty(t, b.mails.took())
	})

	t.Run("a link that somebody has used is of no use to another guardian", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		_, link := b.invites(b.pat, b.robin, secondSam)
		b.joins(sam, link)
		got, err := b.AcceptInvitation(b.as(b.pat), link, "2026-02", guardRight)
		assert.Equal(t, errInvitationUnknown, err)
		assert.Zero(t, got)
	})

	// Between the first look and the transaction anything may happen.
	for name, tt := range map[string]struct {
		change func(b *secondBench, sam string, inv *identity.GuardianInvitation)
		want   error
	}{
		"their account was switched off": {
			change: func(b *secondBench, sam string, _ *identity.GuardianInvitation) {
				b.turn(sam, identity.StatusDeactivated)
			},
			want: errAccountInactive,
		},
		"the invitation is gone": {
			change: func(_ *secondBench, _ string, inv *identity.GuardianInvitation) { inv.ID = "gone" }, want: errInvitationUnknown,
		},
	} {
		t.Run("nobody comes when at the last moment "+name, func(t *testing.T) {
			t.Parallel()
			b := newSecondBench(t)
			sam := b.somebody("sam", secondSam)
			_, link := b.invites(b.pat, b.robin, secondSam)
			inv, err := b.invitationOf(b.as(sam), link)
			require.NoError(t, err)
			tt.change(b, sam, inv)
			err = b.DB.InTx(b.as(sam), func(ctx context.Context) error {
				return b.writeAccepted(ctx, b.settings.rules, inv, "2026-02", []string{FactorVerifiedPhone}, true)
			})
			assert.ErrorIs(t, err, tt.want)
			assert.False(t, b.guards(sam, b.robin))
		})
	}

	t.Run("a passkey answers for this, and names no child", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		_, link := b.invites(b.pat, b.robin, secondSam)
		_, err := b.AcceptInvitation(b.as(sam), link, "2026-02", b.answers.ask(sam, acceptInvitation, b.robin))
		assert.Equal(t, errStepUpFailed, err)
		_, err = b.AcceptInvitation(b.as(sam), link, "2026-02", b.answers.ask(sam, acceptInvitation, ""))
		assert.NoError(t, err)
	})

	for name, tt := range map[string]struct {
		change func(b *secondBench, sam string)
		notice string
		given  StepUp
		code   connect.Code
		reason refusal.Reason
		step   string
	}{
		"nothing was shown to them":  {given: guardRight, code: connect.CodeInvalidArgument, reason: refusal.ChildRequestInvalid},
		"the notice is of two lines": {notice: "a\nb", given: guardRight, code: connect.CodeInvalidArgument, reason: refusal.ChildRequestInvalid},
		"the wrong password": {
			notice: "2026-02", given: StepUp{Password: "a guess"}, code: connect.CodeUnauthenticated,
			reason: refusal.GuardianStepUpFailed, step: refusedAtStepUp,
		},
		"they never showed who they are": {
			notice: "2026-02", given: guardRight, code: connect.CodeFailedPrecondition, reason: refusal.GuardianFactorMissing,
			step: refusedAtFactor, change: func(b *secondBench, sam string) {
				_, err := b.DB.Exec(b.ctx, `DELETE FROM identifiers WHERE project_id = $1 AND user_id = $2 AND kind = 'phone'`, b.project, sam)
				require.NoError(b.t, err)
			},
		},
		"they are no adult": {
			notice: "2026-02", given: guardRight, code: connect.CodePermissionDenied, reason: refusal.GuardianNotAdult,
			step: refusedAtMinor, change: func(b *secondBench, sam string) {
				_, err := b.DB.Exec(b.ctx, `UPDATE users SET date_of_birth_ms = $3 WHERE project_id = $1 AND id = $2`,
					b.project, sam, *guardBorn(16))
				require.NoError(b.t, err)
			},
		},
		"their account is off": {
			notice: "2026-02", given: guardRight, code: connect.CodeFailedPrecondition, reason: refusal.AccountNotActive,
			step: refusedAtStatus, change: func(b *secondBench, sam string) { b.turn(sam, identity.StatusDeactivated) },
		},
	} {
		t.Run("not while "+name, func(t *testing.T) {
			t.Parallel()
			b := newSecondBench(t)
			sam := b.somebody("sam", secondSam)
			_, link := b.invites(b.pat, b.robin, secondSam)
			if tt.change != nil {
				tt.change(b, sam)
			}
			b.clear()
			_, err := b.AcceptInvitation(b.as(sam), link, tt.notice, tt.given)
			guardRefused(t, err, tt.code, tt.reason)
			if tt.step != "" {
				assert.Equal(t, []guardLine{secondNo(acceptInvitation, sam, b.robin, tt.step)}, b.took())
			}
			assert.False(t, b.guards(sam, b.robin))
			assert.Equal(t, []string{secondSam}, b.open(b.robin), "they can try once more")
		})
	}

	t.Run("a child that waits for a consent has one now", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		b.turn(b.robin, identity.StatusPendingParentalConsent)
		_, link := b.invites(b.pat, b.robin, secondSam)
		b.joins(sam, link)
		assert.Equal(t, identity.StatusActive, b.status(b.robin))
	})

	t.Run("a child that a guardian switched off stays off", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		_, link := b.invites(b.pat, b.robin, secondSam)
		b.turn(b.robin, identity.StatusDeactivated)
		b.joins(sam, link)
		assert.Equal(t, identity.StatusDeactivated, b.status(b.robin))
	})

	t.Run("no sixth one, however they came", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		_, link := b.invites(b.pat, b.robin, secondSam)
		for i := range 4 {
			b.tie(b.guardian("guardian"+strconv.Itoa(i)), b.robin)
		}
		_, err := b.AcceptInvitation(b.as(sam), link, "2026-02", guardRight)
		assert.Equal(t, errTooManyGuardians, err)
		assert.False(t, b.guards(sam, b.robin))
	})

	t.Run("nobody comes by an invitation that could not be used up", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		_, link := b.invites(b.pat, b.robin, secondSam)
		b.clear()
		b.nothingWritten("guardian_invitations")
		_, err := b.AcceptInvitation(b.as(sam), link, "2026-02", guardRight)
		assert.Equal(t, errInvitationUnknown, err)
		assert.False(t, b.guards(sam, b.robin))
		assert.Len(t, b.kept(b.robin), 1, "the consent of the first one alone")
		assert.Empty(t, b.audits.news.took())
		assert.Empty(t, b.mails.took())
	})

	t.Run("somebody who is a guardian already", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		b.tie(sam, b.robin)
		made, link := b.invites(b.pat, b.robin, secondSam)
		b.clear()
		b.joins(sam, link)
		assert.Contains(t, b.took(), secondLine(sam, b.robin, "added", map[string]any{"invitation_id": made.Invitation.ID, "unchanged": true}))
		assert.Empty(t, b.audits.news.took())
		assert.Empty(t, b.mails.took())
	})

	t.Run("used up, once they are a guardian no more", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		_, link := b.invites(b.pat, b.robin, secondSam)
		b.joins(sam, link)
		require.NoError(t, b.RemoveGuardian(b.as(b.pat), b.robin, sam, guardRight))
		_, err := b.AcceptInvitation(b.as(sam), link, "2026-02", guardRight)
		assert.Equal(t, errInvitationUnknown, err)
		assert.False(t, b.guards(sam, b.robin))
	})

	for name, meanwhile := range map[string]func(ctx context.Context, b *secondBench, made identity.GuardianInvitation) error{
		"it is taken back": func(ctx context.Context, b *secondBench, made identity.GuardianInvitation) error {
			return b.CancelInvitation(b.by(ctx, b.pat), b.robin, made.ID)
		},
		"whoever sent it goes": func(ctx context.Context, b *secondBench, _ identity.GuardianInvitation) error {
			return b.RemoveGuardian(b.by(ctx, b.pat), b.robin, b.pat, guardRight)
		},
	} {
		t.Run("while "+name, func(t *testing.T) {
			t.Parallel()
			b := newSecondBench(t, guardConns)
			sam := b.somebody("sam", secondSam)
			b.tie(b.guardian("lee"), b.robin)
			made, link := b.invites(b.pat, b.robin, secondSam)
			first, second := b.inOrder(
				func(ctx context.Context) error { return meanwhile(ctx, b, made.Invitation) },
				func(ctx context.Context) error {
					_, err := b.AcceptInvitation(b.by(ctx, sam), link, "2026-02", guardRight)
					return err
				})
			require.NoError(t, first)
			assert.Equal(t, errInvitationUnknown, second)
			assert.False(t, b.guards(sam, b.robin))
		})
	}

	t.Run("the child is an adult by now", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		_, link := b.invites(b.pat, b.robin, secondSam)
		b.joins(sam, link)
		b.settings.rules = AgeRules{Bands: true, Otherwise: Thresholds{ChildMaxAge: 5, AdultAge: 9}}
		_, err := b.AcceptInvitation(b.as(sam), link, "2026-02", guardRight)
		assert.Equal(t, errInvitationUnknown, err, "they learn no more of who they looked after")
	})

	t.Run("pressed twice at once", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t, guardConns)
		sam := b.somebody("sam", secondSam)
		_, link := b.invites(b.pat, b.robin, secondSam)
		accept := func(ctx context.Context) error {
			_, err := b.AcceptInvitation(b.by(ctx, sam), link, "2026-02", guardRight)
			return err
		}
		first, second := b.inOrder(accept, accept)
		require.NoError(t, first)
		require.NoError(t, second)
		assert.Len(t, b.kept(b.robin), 2, "one consent of each guardian")
	})

	t.Run("nothing is left where the last step fails", func(t *testing.T) {
		t.Parallel()
		b := newSecondBench(t)
		sam := b.somebody("sam", secondSam)
		_, link := b.invites(b.pat, b.robin, secondSam)
		b.audits.news.fails = errGuard
		_, err := b.AcceptInvitation(b.as(sam), link, "2026-02", guardRight)
		guardFault(t, err)
		require.ErrorIs(t, err, errGuard)
		assert.False(t, b.guards(sam, b.robin))
		assert.Len(t, b.kept(b.robin), 1)
		assert.Equal(t, []string{secondSam}, b.open(b.robin))
	})
}

func TestCancelInvitation(t *testing.T) {
	t.Parallel()
	b := newSecondBench(t)
	lee, sam := b.guardian("lee"), b.somebody("sam", secondSam)
	b.tie(lee, b.robin)
	made, _ := b.invites(b.pat, b.robin, secondSam)
	alex := b.child9("alex")
	b.tie(b.pat, alex)
	b.clear()

	assert.Equal(t, errNotGuardian, b.CancelInvitation(b.as(sam), b.robin, made.Invitation.ID))
	assert.Equal(t, []guardLine{secondNo(cancelInvitation, sam, b.robin, refusedAtTie)}, b.took())
	for _, wrong := range []string{"", "a\x00b", "a\xffb", strings.Repeat("a", 300)} {
		guardRefused(t, b.CancelInvitation(b.as(b.pat), b.robin, wrong), connect.CodeInvalidArgument, refusal.ChildRequestInvalid)
	}
	require.NoError(t, b.CancelInvitation(b.as(b.pat), alex, made.Invitation.ID), "it is about another child")
	require.NoError(t, b.CancelInvitation(b.as(b.pat), b.robin, "nothing"))
	assert.Empty(t, b.took(), "nothing was taken back")
	assert.Equal(t, []string{secondSam}, b.open(b.robin))

	require.NoError(t, b.CancelInvitation(b.as(lee), b.robin, made.Invitation.ID), "any guardian may, whoever sent it")
	assert.Equal(t, []guardLine{secondLine(lee, b.robin, "invitation_cancelled", map[string]any{"invitation_id": made.Invitation.ID})}, b.took())
	require.NoError(t, b.CancelInvitation(b.as(lee), b.robin, made.Invitation.ID))
	assert.Empty(t, b.took())
	assert.Empty(t, b.open(b.robin))

	b.settings.rules = AgeRules{Bands: true, Otherwise: Thresholds{ChildMaxAge: 5, AdultAge: 9}}
	assert.Equal(t, errRightsOver, b.CancelInvitation(b.as(b.pat), b.robin, made.Invitation.ID))
}

func TestOpenInvitations(t *testing.T) {
	t.Parallel()
	b := newSecondBench(t)
	first, _ := b.invites(b.pat, b.robin, secondSam)
	b.later(1)
	second, _ := b.invites(b.pat, b.robin, "lee@home.example")
	open, err := b.OpenInvitations(b.as(b.pat), b.robin)
	require.NoError(t, err)
	assert.Equal(t, []identity.GuardianInvitation{first.Invitation, second.Invitation}, open)

	open, err = b.OpenInvitations(b.as(b.somebody("sam", secondSam)), b.robin)
	require.NoError(t, err)
	assert.Empty(t, open, "the addresses are of people who have agreed to nothing yet")

	b.clock.Store(first.Invitation.ExpiresAtMs)
	open, err = b.OpenInvitations(b.as(b.pat), b.robin)
	require.NoError(t, err)
	assert.Equal(t, []identity.GuardianInvitation{second.Invitation}, open)
}

func TestSweepInvitations(t *testing.T) {
	t.Parallel()
	b := newSecondBench(t)
	open, _ := b.invites(b.pat, b.robin, secondSam)
	// put writes many invitations at once, in the state the words name, that run out at a moment.
	put := func(many int, status string, expiresAtMs int64) {
		_, err := b.DB.Exec(b.ctx, `
			INSERT INTO guardian_invitations (id, project_id, child_user_id, email, invited_by_user_id, token_sha256, status,
				created_at_ms, expires_at_ms, ended_at_ms, accepted_by_user_id, language)
			SELECT $5 || n, $1, $2, $5 || n || '@home.example', $3, sha256(($5 || n)::bytea), $4, $6::bigint - 2, $6,
				CASE WHEN $4 = 'open' THEN 0 ELSE $6::bigint - 1 END, CASE WHEN $4 = 'accepted' THEN $3 ELSE '' END, ''
			FROM generate_series(1, $7) AS n`,
			b.project, b.robin, b.pat, status, status+strconv.FormatInt(expiresAtMs, 10)+"-", expiresAtMs, many)
		require.NoError(t, err)
	}
	put(sweptInvitations+7, store.GuardianInvitationOpen, guardNow)
	put(5, "cancelled", guardNow)
	put(5, store.GuardianInvitationAccepted, guardNow-guardDay)
	put(3, "cancelled", guardNow+1)

	swept, err := b.SweepInvitations(b.ctx)
	require.NoError(t, err)
	assert.Equal(t, sweptInvitations+17, swept, "all whose time ran out, in as many rounds as it takes")
	var left int
	require.NoError(t, b.DB.QueryRow(b.ctx, `SELECT count(*) FROM guardian_invitations WHERE project_id = $1`, b.project).Scan(&left))
	assert.Equal(t, 4, left)
	assert.Equal(t, []string{open.Invitation.Email}, b.open(b.robin))
	swept, err = b.SweepInvitations(b.ctx)
	require.NoError(t, err)
	assert.Zero(t, swept)

	over, cancel := context.WithCancel(b.ctx)
	cancel()
	_, err = b.SweepInvitations(over)
	assert.ErrorIs(t, err, context.Canceled)
}
