package connect

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/assurance"
)

// What the tests type. Each is found nowhere else, so it is known where it turns up.
const (
	memberCallsLink     = "link-that-was-mailed"
	memberCallsCode     = "ABCD-EFGH-JKLM"
	memberCallsPassword = "correct horse battery staple"
	memberCallsAddress  = "bob@example.com"
	memberCallsAccess   = "the access token"
	memberCallsRefresh  = "the refresh token"
)

// errMemberCallsDown is a fault of the service behind the calls.
var errMemberCallsDown = errors.New("the store is down")

// memberCallsService answers what the test gave it, and keeps what it was asked last.
type memberCallsService struct {
	invited     member.Invited
	accepted    member.Accepted
	shown       member.Shown
	invitations []identity.TenantInvitation
	entered     member.Entered
	welcomed    member.Welcomed
	places      []store.Member
	listed      []store.ListedMember
	next        string
	taken       identity.Taken
	place       identity.Place
	released    member.Released
	reset       member.Reset
	checked     []member.Checked
	companies   []identity.Tenant
	matched     []string
	err         error
	// asked are the arguments of the last call, but for its context and the request itself, and nil while there was none.
	asked []any
	// request is the request the last call was handed to tell a repeat by.
	request proto.Message
}

var _ members = (*memberCallsService)(nil)

func (s *memberCallsService) SendInvitation(_ context.Context, p member.ToInvite) (member.Invited, error) {
	s.request, p.Request = p.Request, nil
	s.asked = []any{p}
	return s.invited, s.err
}

func (s *memberCallsService) AcceptByToken(_ context.Context, token, proofID string) (member.Accepted, error) {
	s.asked = []any{token, proofID}
	return s.accepted, s.err
}

func (s *memberCallsService) ShowInvitation(_ context.Context, token string) (member.Shown, error) {
	s.asked = []any{token}
	return s.shown, s.err
}

func (s *memberCallsService) ListInvitations(_ context.Context, p member.InvitationsAsked) ([]identity.TenantInvitation, string, error) {
	s.asked = []any{p}
	return s.invitations, s.next, s.err
}

func (s *memberCallsService) RevokeInvitation(_ context.Context, tenantID, invitationID string) (identity.TenantInvitation, error) {
	s.asked = []any{tenantID, invitationID}
	if s.err != nil {
		return identity.TenantInvitation{}, s.err
	}
	return s.invitations[0], nil
}

func (s *memberCallsService) SignUp(_ context.Context, p member.ToSignUp) (member.Entered, error) {
	s.asked = []any{p}
	return s.entered, s.err
}

func (s *memberCallsService) AcceptInvitation(_ context.Context, token, password, name string) (member.Entered, error) {
	s.asked = []any{token, password, name}
	return s.entered, s.err
}

func (s *memberCallsService) InviteUser(_ context.Context, p member.ToWelcome) (member.Welcomed, error) {
	s.asked = []any{p}
	return s.welcomed, s.err
}

func (s *memberCallsService) InviteProjectUser(_ context.Context, p member.ToWelcome) (member.Welcomed, error) {
	s.asked = []any{p}
	return s.welcomed, s.err
}

func (s *memberCallsService) ListMembers(_ context.Context, p member.MembersAsked) ([]store.ListedMember, string, error) {
	s.asked = []any{p}
	return s.listed, s.next, s.err
}

func (s *memberCallsService) RemoveMember(_ context.Context, tenantID, userID string) (identity.Taken, error) {
	s.asked = []any{tenantID, userID}
	return s.taken, s.err
}

func (s *memberCallsService) RestoreMember(_ context.Context, tenantID, userID string) (store.Member, error) {
	return s.one(tenantID, userID)
}

func (s *memberCallsService) SuspendMember(_ context.Context, tenantID, userID string) (store.Member, error) {
	return s.one(tenantID, userID)
}

func (s *memberCallsService) SetAddress(_ context.Context, tenantID, identifierID string) (identity.Place, error) {
	s.asked = []any{tenantID, identifierID}
	return s.place, s.err
}

func (s *memberCallsService) SetEnd(_ context.Context, tenantID, userID string, endsAtMs int64) (store.Member, error) {
	return s.one(tenantID, userID, endsAtMs)
}

func (s *memberCallsService) TakeBackAddress(_ context.Context, tenantID, address, requestID string, request proto.Message) (identity.Taken, error) {
	s.asked, s.request = []any{tenantID, address, requestID}, request
	return s.taken, s.err
}

func (s *memberCallsService) ReleaseAccount(_ context.Context, tenantID, userID, identifierID string, request proto.Message) (member.Released, error) {
	s.asked, s.request = []any{tenantID, userID, identifierID}, request
	return s.released, s.err
}

func (s *memberCallsService) ResetAccount(_ context.Context, p member.ToReset) (member.Reset, error) {
	s.asked = []any{p}
	return s.reset, s.err
}

func (s *memberCallsService) CheckAddresses(_ context.Context, tenantID string, wanted []member.Wanted) ([]member.Checked, error) {
	s.asked = []any{tenantID, wanted}
	return s.checked, s.err
}

func (s *memberCallsService) JoinByDomain(_ context.Context, tenantID string) (store.Member, error) {
	return s.one(tenantID)
}

func (s *memberCallsService) Joinable(context.Context) ([]identity.Tenant, error) {
	s.asked = []any{}
	return s.companies, s.err
}

func (s *memberCallsService) MatchPhones(_ context.Context, tenantID string, digests [][]byte) ([]string, error) {
	s.asked = []any{tenantID, digests}
	return s.matched, s.err
}

func (s *memberCallsService) AppointAdmin(_ context.Context, tenantID, userID, role, reason string) (store.Member, error) {
	return s.one(tenantID, userID, role, reason)
}

func (s *memberCallsService) AddMemberByStaff(_ context.Context, tenantID, userID, reason string) (store.Member, error) {
	return s.one(tenantID, userID, reason)
}

// one answers a call about one place with the first there is.
func (s *memberCallsService) one(asked ...any) (store.Member, error) {
	s.asked = asked
	if s.err != nil {
		return store.Member{}, s.err
	}
	return s.places[0], nil
}

// memberCallsLooks is the look of the project, with that of a company where one is named. What may be typed is as the
// real service has it.
type memberCallsLooks struct {
	identity.Looks
	err error
}

func (l memberCallsLooks) Look(_ context.Context, tenantID string) (identity.Look, error) {
	look := identity.Look{Name: "Example"}
	if tenantID != "" {
		look.Tenant = &identity.ShownTenant{TenantID: tenantID, Name: "Acme"}
	}
	return look, l.err
}

func (memberCallsLooks) CheckTyped(field, text string, most int, lines bool) error {
	return words.CheckTyped(field, text, most, lines)
}

// memberCallsBy are the calls in front of a service.
func memberCallsBy(s *memberCallsService) memberCalls {
	return memberCalls{members: s, words: memberCallsLooks{}}
}

// memberCallsAsk makes one call and returns its answer.
func memberCallsAsk[Q, A any](t *testing.T, call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), ask *Q) *connect.Response[A] {
	t.Helper()
	answer, err := call(t.Context(), connect.NewRequest(ask))
	require.NoError(t, err)
	return answer
}

// memberCallsAllAsked checks that every field of a request reaches the service, but for those named, which change
// nothing of what it is asked.
func memberCallsAllAsked[Q any, P interface {
	*Q
	proto.Message
}, A any](t *testing.T, s *memberCallsService, call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), whole P, leftOut ...string) {
	t.Helper()
	tenantCallsAllRead(t, whole, func(ask P) (any, error) {
		s.asked = nil
		_, err := call(t.Context(), connect.NewRequest((*Q)(ask)))
		return s.asked, err
	}, leftOut...)
}

// memberCallsFails makes one call with a service that refuses, and again with one that is down. Both go back as they
// came, and what the caller hears and what is logged, once the edge has made an answer of them, has nothing of what
// was typed.
func memberCallsFails[Q, A any](t *testing.T, s *memberCallsService, call func(context.Context, *connect.Request[Q]) (*connect.Response[A], error), ask *Q, typed ...string) {
	t.Helper()
	before := s.err
	defer func() { s.err = before }()
	for _, failed := range []error{
		identity.Refuse(connect.CodeNotFound, refusal.InvitationNotFound, "There is no such invitation."), errMemberCallsDown,
	} {
		s.err = failed
		answer, err := call(t.Context(), connect.NewRequest(ask))
		assert.Nil(t, answer)
		require.ErrorIs(t, err, failed)

		core, logs := observer.New(zapcore.DebugLevel)
		heard, details := edgeAnswer(t, NewEdge(EdgeDeps{Log: zap.New(core)}).Answer(t.Context(), err))
		all := []string{heard.Error()}
		for _, detail := range details {
			all = append(all, prototext.Format(detail))
		}
		said := strings.Join(all, "\n")
		written := memberCallsWritten(t, logs)
		require.NotEmpty(t, written, "a call that failed is in the log")
		for _, secret := range typed {
			assert.NotContains(t, said, secret)
			assert.NotContains(t, written, secret)
		}
	}
}

// memberCallsWritten is every line of a log as it is written.
func memberCallsWritten(t *testing.T, logs *observer.ObservedLogs) string {
	t.Helper()
	var written bytes.Buffer
	encoder := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	for _, line := range logs.All() {
		entry, err := encoder.EncodeEntry(line.Entry, line.Context)
		require.NoError(t, err)
		written.Write(entry.Bytes())
	}
	return written.String()
}

func TestCreateTenantInvitationCall(t *testing.T) {
	t.Parallel()
	t.Run("every field arrives", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		whole := &identitypb.CreateTenantInvitationRequest{}
		tenantCallsFill(whole)
		callsAllSet(t, whole)
		memberCallsAsk(t, memberCallsBy(s).CreateTenantInvitation, whole)
		require.Len(t, s.asked, 1)
		tenantCallsNoneEmpty(t, s.asked[0], "Request")
		assert.Same(t, whole, s.request)
		memberCallsAllAsked(t, s, memberCallsBy(s).CreateTenantInvitation, whole)
	})
	t.Run("each to its own", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsAsk(t, memberCallsBy(s).CreateTenantInvitation, &identitypb.CreateTenantInvitationRequest{
			TenantId: "acme", Email: memberCallsAddress, Role: identity.RoleGuest, Note: " See you on Monday ",
			EndsAt: &timestamppb.Timestamp{Seconds: 9, Nanos: 1_999_999}, ClientRequestId: "once", Language: "hi",
		})
		assert.Equal(t, []any{member.ToInvite{
			TenantID: "acme", Email: memberCallsAddress, Role: identity.RoleGuest, Note: " See you on Monday ", EndsAtMs: 9001,
			RequestID: "once", Language: "hi",
		}}, s.asked)
		memberCallsAsk(t, memberCallsBy(s).CreateTenantInvitation, &identitypb.CreateTenantInvitationRequest{
			TenantId: "acme", Email: memberCallsAddress, AccountUsername: "bob", AccountDomain: "acme.example", DisplayName: "Bob",
			ManagedChildUserId: "a child",
		})
		assert.Equal(t, []any{member.ToInvite{
			TenantID: "acme", Email: memberCallsAddress, Username: "bob", Domain: "acme.example", DisplayName: "Bob", ChildID: "a child",
		}}, s.asked)
		memberCallsAsk(t, memberCallsBy(s).CreateTenantInvitation, &identitypb.CreateTenantInvitationRequest{
			TenantId: "acme", AccountUsername: "bob", AccountDomain: "acme.example", DisplayName: "Bob", HandOver: true,
		})
		assert.Equal(t, []any{member.ToInvite{
			TenantID: "acme", Username: "bob", Domain: "acme.example", DisplayName: "Bob", HandOver: true,
		}}, s.asked)
	})
	t.Run("a note that is refused", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]struct {
			note   string
			reason refusal.Reason
		}{
			"an address":     {"Write to eve@example.com", refusal.TypedAddress},
			"a page":         {"Go to https://example.com", refusal.TypedAddress},
			"two lines":      {"See you\non Monday", refusal.WordsRefused},
			"281 characters": {strings.Repeat("a", 281), refusal.WordsRefused},
		} {
			s := &memberCallsService{}
			answer, err := memberCallsBy(s).CreateTenantInvitation(t.Context(), connect.NewRequest(&identitypb.CreateTenantInvitationRequest{
				TenantId: "acme", Email: memberCallsAddress, Note: c.note,
			}))
			assert.Nil(t, answer, name)
			requireAsksRefusal(t, err, connect.CodeInvalidArgument, c.reason)
			assert.NotContains(t, err.Error(), c.note, name)
			assert.Nil(t, s.asked, "%s: nobody is invited", name)
		}
	})
	t.Run("a note of 280 characters", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsAsk(t, memberCallsBy(s).CreateTenantInvitation, &identitypb.CreateTenantInvitationRequest{
			Note: strings.Repeat("a", 280),
		})
		assert.NotNil(t, s.asked)
	})
	t.Run("an end that is no time to come", func(t *testing.T) {
		t.Parallel()
		for name, at := range memberCallsNoEnds() {
			s := &memberCallsService{}
			answer, err := memberCallsBy(s).CreateTenantInvitation(t.Context(), connect.NewRequest(&identitypb.CreateTenantInvitationRequest{
				TenantId: "acme", Email: memberCallsAddress, Role: identity.RoleGuest, EndsAt: at,
			}))
			assert.Nil(t, answer, name)
			requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.InvitationEndInvalid)
			assert.Nil(t, s.asked, "%s: nobody is invited", name)
		}
	})
	for name, c := range map[string]struct {
		invited member.Invited
		want    *identitypb.CreateTenantInvitationResponse
	}{
		"a mail went out, so nobody else has the link": {
			member.Invited{Invitation: memberCallsInvitation(), Mail: member.MailSent},
			&identitypb.CreateTenantInvitationResponse{
				Invitation: memberCallsInvitationOut(), EmailSendStatus: identitypb.EmailSendStatus_EMAIL_SEND_STATUS_SENT,
			},
		},
		"the mail failed, which tells no link either": {
			member.Invited{Invitation: memberCallsInvitation(), Mail: member.MailFailed},
			&identitypb.CreateTenantInvitationResponse{
				Invitation: memberCallsInvitationOut(), EmailSendStatus: identitypb.EmailSendStatus_EMAIL_SEND_STATUS_FAILED,
			},
		},
		"no mail goes, so the inviter hands it over": {
			member.Invited{Invitation: memberCallsInvitation(), Token: memberCallsLink, Mail: member.MailNone},
			&identitypb.CreateTenantInvitationResponse{
				Invitation: memberCallsInvitationOut(), RawToken: memberCallsLink,
				EmailSendStatus: identitypb.EmailSendStatus_EMAIL_SEND_STATUS_NOT_CONFIGURED,
			},
		},
		"sent again": {
			member.Invited{Invitation: memberCallsInvitation()},
			&identitypb.CreateTenantInvitationResponse{Invitation: memberCallsInvitationOut()},
		},
		"a code to hand over": {
			member.Invited{Invitation: memberCallsSetUp(), Code: memberCallsCode},
			&identitypb.CreateTenantInvitationResponse{Invitation: memberCallsSetUpOut(), SetupCode: memberCallsCode},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{invited: c.invited}
			answer := memberCallsAsk(t, memberCallsBy(s).CreateTenantInvitation, &identitypb.CreateTenantInvitationRequest{TenantId: "acme"})
			callsSame(t, c.want, answer.Msg)
			proofCallsUnstored(t, answer)
		})
	}
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{invited: member.Invited{Token: memberCallsLink, Code: memberCallsCode}}
		memberCallsFails(t, s, memberCallsBy(s).CreateTenantInvitation, &identitypb.CreateTenantInvitationRequest{
			TenantId: "acme", Email: memberCallsAddress, Note: "See you on Monday",
		}, memberCallsAddress, "See you on Monday", memberCallsLink, memberCallsCode)
	})
}

// memberCallsNoEnds are the moments no place can end at. The first three would read as no end at all.
func memberCallsNoEnds() map[string]*timestamppb.Timestamp {
	return map[string]*timestamppb.Timestamp{
		"1970 itself":                  {},
		"a nanosecond after":           {Nanos: 1},
		"in its first millisecond":     {Nanos: 999_999},
		"before 1970":                  {Seconds: -1},
		"no time of the calendar":      {Seconds: 1 << 50},
		"more nanoseconds than it has": {Seconds: 9, Nanos: 2_000_000_000},
	}
}

func TestAcceptTenantInvitationCall(t *testing.T) {
	t.Parallel()
	place := memberCallsPlace(identity.RoleMember, identity.PlaceActive)
	placeOut := memberCallsPlaceOut(identity.RoleMember, identity.PlaceActive)
	for name, c := range map[string]struct {
		accepted member.Accepted
		ask      *identitypb.AcceptTenantInvitationRequest
		asked    []any
		want     *identitypb.AcceptTenantInvitationResponse
	}{
		"with a token for the company": {
			member.Accepted{Member: place, Token: identity.Token{AccessToken: memberCallsAccess, ExpiresIn: 900, TenantID: "acme"}},
			&identitypb.AcceptTenantInvitationRequest{Token: memberCallsLink},
			[]any{memberCallsLink, ""},
			&identitypb.AcceptTenantInvitationResponse{Membership: placeOut, AccessToken: memberCallsAccess, ExpiresIn: 900},
		},
		"the company asks for more first": {
			member.Accepted{Member: place},
			&identitypb.AcceptTenantInvitationRequest{Token: memberCallsLink},
			[]any{memberCallsLink, ""},
			&identitypb.AcceptTenantInvitationResponse{Membership: placeOut},
		},
		"with a proof of the address": {
			member.Accepted{Member: place, Token: identity.Token{AccessToken: memberCallsAccess, ExpiresIn: 900}},
			&identitypb.AcceptTenantInvitationRequest{Token: memberCallsLink, ProofId: "the proof"},
			[]any{memberCallsLink, "the proof"},
			&identitypb.AcceptTenantInvitationResponse{Membership: placeOut, AccessToken: memberCallsAccess, ExpiresIn: 900},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{accepted: c.accepted}
			answer := memberCallsAsk(t, memberCallsBy(s).AcceptTenantInvitation, c.ask)
			assert.Equal(t, c.asked, s.asked)
			callsSame(t, c.want, answer.Msg)
			proofCallsUnstored(t, answer)
		})
	}
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{accepted: member.Accepted{Token: identity.Token{AccessToken: memberCallsAccess}}}
		memberCallsFails(t, s, memberCallsBy(s).AcceptTenantInvitation,
			&identitypb.AcceptTenantInvitationRequest{Token: memberCallsLink, ProofId: "the proof"},
			memberCallsLink, "the proof", memberCallsAccess)
	})
}

func TestGetTenantInvitationCall(t *testing.T) {
	t.Parallel()
	atAcme := identity.Look{Name: "Example", Tenant: &identity.ShownTenant{TenantID: "acme", Name: "Acme"}}
	for name, shown := range map[string]member.Shown{
		"an invitation": {
			TenantID: "acme", TenantName: "Acme", InviterName: "Alice", InviterAddress: "alice@acme.example", Address: memberCallsAddress,
			Role: identity.RoleMember, Status: identity.InvitationPending, ExpiresAtMs: 9000, Note: "See you on Monday",
		},
		"a set-up link": {
			TenantID: "acme", TenantName: "Acme", Role: identity.RoleMember, Status: identity.InvitationPending, ExpiresAtMs: 9000,
			IsSetUp: true, AccountAddress: "bob@acme.example", DisplayName: "Bob",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{shown: shown}
			answer := memberCallsAsk(t, memberCallsBy(s).GetTenantInvitation, &identitypb.GetTenantInvitationRequest{Token: memberCallsLink})
			assert.Equal(t, []any{memberCallsLink}, s.asked)
			callsSame(t, shownInvitationProto(shown, atAcme), answer.Msg)
			assert.Equal(t, "acme", answer.Msg.GetLook().GetTenant().GetTenantId())
			proofCallsUnstored(t, answer)
		})
	}
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).GetTenantInvitation, &identitypb.GetTenantInvitationRequest{Token: memberCallsLink}, memberCallsLink)
	})
	t.Run("the look cannot be read", func(t *testing.T) {
		t.Parallel()
		calls := memberCalls{members: &memberCallsService{shown: member.Shown{TenantID: "acme"}}, words: memberCallsLooks{err: errMemberCallsDown}}
		answer, err := calls.GetTenantInvitation(t.Context(), connect.NewRequest(&identitypb.GetTenantInvitationRequest{Token: memberCallsLink}))
		assert.Nil(t, answer)
		require.ErrorIs(t, err, errMemberCallsDown)
	})
}

func TestListTenantInvitationsCall(t *testing.T) {
	t.Parallel()
	later := memberCallsInvitation()
	later.ID, later.Status = "an older one", "expired"
	laterOut := memberCallsInvitationOut()
	laterOut.Id, laterOut.Status = "an older one", "expired"

	for name, c := range map[string]struct {
		invitations []identity.TenantInvitation
		want        []*identitypb.TenantInvitation
	}{
		"none": {},
		"three, in the order they came": {
			[]identity.TenantInvitation{memberCallsInvitation(), later, memberCallsSetUp()},
			[]*identitypb.TenantInvitation{memberCallsInvitationOut(), laterOut, memberCallsSetUpOut()},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{invitations: c.invitations}
			answer := memberCallsAsk(t, memberCallsBy(s).ListTenantInvitations, &identitypb.ListTenantInvitationsRequest{TenantId: "acme"})
			assert.Equal(t, []any{member.InvitationsAsked{TenantID: "acme"}}, s.asked)
			callsSame(t, &identitypb.ListTenantInvitationsResponse{Invitations: c.want}, answer.Msg)
			assert.NotContains(t, prototext.Format(answer.Msg), "the digest", "nothing of a link is listed")
		})
	}
	t.Run("a page of them", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{invitations: []identity.TenantInvitation{memberCallsInvitation()}, next: "after it"}
		whole := &identitypb.ListTenantInvitationsRequest{}
		tenantCallsFill(whole)
		callsAllSet(t, whole)
		memberCallsAllAsked(t, s, memberCallsBy(s).ListTenantInvitations, whole)

		answer := memberCallsAsk(t, memberCallsBy(s).ListTenantInvitations, &identitypb.ListTenantInvitationsRequest{
			TenantId: "acme", Query: "bob", Status: identity.InvitationPending, Limit: 1, Cursor: "the one before",
		})
		assert.Equal(t, []any{member.InvitationsAsked{
			TenantID: "acme", Query: "bob", Status: identity.InvitationPending, Limit: 1, Cursor: "the one before",
		}}, s.asked)
		callsSame(t, &identitypb.ListTenantInvitationsResponse{
			Invitations: []*identitypb.TenantInvitation{memberCallsInvitationOut()}, NextCursor: "after it",
		}, answer.Msg)
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).ListTenantInvitations, &identitypb.ListTenantInvitationsRequest{TenantId: "acme"})
	})
}

func TestRevokeTenantInvitationCall(t *testing.T) {
	t.Parallel()
	revoked := memberCallsInvitation()
	revoked.Status = identity.InvitationRevoked
	revokedOut := memberCallsInvitationOut()
	revokedOut.Status = identity.InvitationRevoked
	ask := &identitypb.RevokeTenantInvitationRequest{TenantId: "acme", InvitationId: "the invitation"}

	t.Run("revoked", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{invitations: []identity.TenantInvitation{revoked}}
		answer := memberCallsAsk(t, memberCallsBy(s).RevokeTenantInvitation, ask)
		assert.Equal(t, []any{"acme", "the invitation"}, s.asked)
		callsSame(t, &identitypb.RevokeTenantInvitationResponse{Invitation: revokedOut}, answer.Msg)
	})
	t.Run("one of another company", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{err: identity.Refuse(connect.CodeNotFound, refusal.InvitationNotFound, "There is no such invitation.")}
		answer, err := memberCallsBy(s).RevokeTenantInvitation(t.Context(), connect.NewRequest(ask))
		assert.Nil(t, answer)
		requireAsksRefusal(t, err, connect.CodeNotFound, refusal.InvitationNotFound)
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).RevokeTenantInvitation, ask)
	})
}

// memberCallsBob is an account somebody set up, and memberCallsBobIn the session it opened.
var (
	memberCallsBob   = identity.User{ID: "bob", Email: memberCallsAddress, Name: "Bob", Role: identity.RoleMember, Status: identity.StatusActive}
	memberCallsBobIn = identity.SignedIn{
		UserID: "bob", SID: "the session", AccessToken: memberCallsAccess, RefreshToken: memberCallsRefresh, ExpiresIn: 900,
	}
)

func TestSignUpWithTenantInvitationCall(t *testing.T) {
	t.Parallel()
	byLink := &identitypb.SignUpWithTenantInvitationRequest{Token: memberCallsLink, Name: "Bob", Password: memberCallsPassword}
	for name, c := range map[string]struct {
		entered member.Entered
		ask     *identitypb.SignUpWithTenantInvitationRequest
		assured string
		asked   member.ToSignUp
		want    *identitypb.SignUpWithTenantInvitationResponse
	}{
		"with a session": {
			member.Entered{User: memberCallsBob, Session: memberCallsBobIn},
			byLink, "",
			member.ToSignUp{Token: memberCallsLink, Name: "Bob", Password: memberCallsPassword},
			&identitypb.SignUpWithTenantInvitationResponse{
				User: accountProto(&memberCallsBob, ""), AccessToken: memberCallsAccess, RefreshToken: memberCallsRefresh, ExpiresIn: 900,
			},
		},
		"without a session, as more is asked for": {
			member.Entered{User: memberCallsBob},
			byLink, "",
			member.ToSignUp{Token: memberCallsLink, Name: "Bob", Password: memberCallsPassword},
			&identitypb.SignUpWithTenantInvitationResponse{User: accountProto(&memberCallsBob, "")},
		},
		"a code that was handed over, with the name it is for": {
			member.Entered{User: memberCallsBob, Session: memberCallsBobIn},
			&identitypb.SignUpWithTenantInvitationRequest{Token: "ABCD EFGH JKLM", Password: memberCallsPassword, AccountName: "bob@acme.example"},
			"",
			member.ToSignUp{Token: "ABCD EFGH JKLM", Password: memberCallsPassword, AccountName: "bob@acme.example"},
			&identitypb.SignUpWithTenantInvitationResponse{
				User: accountProto(&memberCallsBob, ""), AccessToken: memberCallsAccess, RefreshToken: memberCallsRefresh, ExpiresIn: 900,
			},
		},
		"a page that showed it is one": {
			member.Entered{User: memberCallsBob},
			byLink, "the assurance",
			member.ToSignUp{Token: memberCallsLink, Name: "Bob", Password: memberCallsPassword, Assured: "the assurance"},
			&identitypb.SignUpWithTenantInvitationResponse{User: accountProto(&memberCallsBob, "")},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{entered: c.entered}
			req := connect.NewRequest(c.ask)
			if c.assured != "" {
				req.Header().Set(assurance.HeaderName, c.assured)
			}
			answer, err := memberCallsBy(s).SignUpWithTenantInvitation(t.Context(), req)
			require.NoError(t, err)
			assert.Equal(t, []any{c.asked}, s.asked)
			callsSame(t, c.want, answer.Msg)
			proofCallsUnstored(t, answer)
		})
	}
	t.Run("every field arrives", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		whole := &identitypb.SignUpWithTenantInvitationRequest{}
		tenantCallsFill(whole)
		memberCallsAsk(t, memberCallsBy(s).SignUpWithTenantInvitation, whole)
		tenantCallsNoneEmpty(t, s.asked[0], "Assured")
		memberCallsAllAsked(t, s, memberCallsBy(s).SignUpWithTenantInvitation, whole)
	})
	t.Run("nothing typed is in the log", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{entered: member.Entered{User: memberCallsBob, Session: memberCallsBobIn}}
		memberCallsFails(t, s, memberCallsBy(s).SignUpWithTenantInvitation, &identitypb.SignUpWithTenantInvitationRequest{
			Token: memberCallsLink, Name: "Robert the Second", Password: memberCallsPassword, AccountName: "bob@acme.example",
		}, memberCallsLink, "Robert the Second", memberCallsPassword, "bob@acme.example", memberCallsAccess, memberCallsRefresh)
	})
}

func TestAcceptInvitationCall(t *testing.T) {
	t.Parallel()
	ask := &identitypb.AcceptInvitationRequest{InvitationToken: memberCallsLink, Password: memberCallsPassword, Name: "Robert the Second"}
	for name, c := range map[string]struct {
		entered member.Entered
		want    *identitypb.AcceptInvitationResponse
	}{
		"with a session": {
			member.Entered{User: memberCallsBob, Session: memberCallsBobIn},
			&identitypb.AcceptInvitationResponse{
				User: accountProto(&memberCallsBob, ""), AccessToken: memberCallsAccess, RefreshToken: memberCallsRefresh, ExpiresIn: 900,
			},
		},
		"an account that was there already signs in as it always does": {
			member.Entered{User: memberCallsBob}, &identitypb.AcceptInvitationResponse{User: accountProto(&memberCallsBob, "")},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{entered: c.entered}
			answer := memberCallsAsk(t, memberCallsBy(s).AcceptInvitation, ask)
			assert.Equal(t, []any{memberCallsLink, memberCallsPassword, "Robert the Second"}, s.asked)
			callsSame(t, c.want, answer.Msg)
			proofCallsUnstored(t, answer)
		})
	}
	t.Run("nothing typed is in the log", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{entered: member.Entered{User: memberCallsBob, Session: memberCallsBobIn}}
		memberCallsFails(t, s, memberCallsBy(s).AcceptInvitation, ask,
			memberCallsLink, memberCallsPassword, "Robert the Second", memberCallsAccess, memberCallsRefresh)
	})
}

func TestInviteUserCall(t *testing.T) {
	t.Parallel()
	waits := memberCallsBob
	waits.Status = identity.StatusInvited
	t.Run("the account, and no way into it", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{welcomed: member.Welcomed{User: waits, Mail: member.MailSent}}
		answer := memberCallsAsk(t, memberCallsBy(s).InviteUser, &identitypb.InviteUserRequest{
			Email: memberCallsAddress, Name: "Bob", Role: identity.RoleMember, QuotaBytes: 1024,
		})
		assert.Equal(t, []any{member.ToWelcome{Email: memberCallsAddress, Name: "Bob", Role: identity.RoleMember, QuotaBytes: 1024}}, s.asked)
		callsSame(t, &identitypb.InviteUserResponse{User: accountProto(&waits, "")}, answer.Msg)
		callsAllSet(t, answer.Msg, "invitation_token", "setup_url", "temporary_password")
	})
	t.Run("every field arrives", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		whole := &identitypb.InviteUserRequest{}
		tenantCallsFill(whole)
		memberCallsAsk(t, memberCallsBy(s).InviteUser, whole)
		tenantCallsNoneEmpty(t, s.asked[0], "Again") // This call sends no invitation a second time.
		memberCallsAllAsked(t, s, memberCallsBy(s).InviteUser, whole)
	})
	t.Run("a password is handed to nobody", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{err: identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationHandsOver, "A password is not handed over.")}
		answer, err := memberCallsBy(s).InviteUser(t.Context(), connect.NewRequest(&identitypb.InviteUserRequest{
			Email: memberCallsAddress, CreateImmediately: true,
		}))
		assert.Nil(t, answer)
		requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.InvitationHandsOver)
		assert.Equal(t, []any{member.ToWelcome{Email: memberCallsAddress, Handed: true}}, s.asked, "that it was asked for is not lost")
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).InviteUser, &identitypb.InviteUserRequest{Email: memberCallsAddress, Name: "Robert the Second"},
			memberCallsAddress, "Robert the Second")
	})
}

func TestInviteProjectUserCall(t *testing.T) {
	t.Parallel()
	waits := memberCallsBob
	waits.Status = identity.StatusInvited
	for name, c := range map[string]struct {
		mail string
		sent bool
	}{
		"sent":                    {member.MailSent, true},
		"the relay refused it":    {member.MailFailed, false},
		"the project sends none":  {member.MailNone, false},
		"nothing is said of mail": {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{welcomed: member.Welcomed{User: waits, Mail: c.mail}}
			answer := memberCallsAsk(t, memberCallsBy(s).InviteProjectUser, &identitypb.InviteProjectUserRequest{
				ProjectId: "shop", Email: memberCallsAddress, Name: "Bob", Role: identity.RoleMember,
			})
			assert.Equal(t, []any{member.ToWelcome{Email: memberCallsAddress, Name: "Bob", Role: identity.RoleMember}}, s.asked)
			// The account and whether a mail went out is all there is in it, so no token is.
			callsSame(t, &identitypb.InviteProjectUserResponse{User: invitedUserProto(waits, memberCallsAddress), EmailSent: c.sent}, answer.Msg)
		})
	}
	t.Run("every field arrives", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		whole := &identitypb.InviteProjectUserRequest{}
		tenantCallsFill(whole)
		// The gate has read which project it is about.
		memberCallsAllAsked(t, s, memberCallsBy(s).InviteProjectUser, whole, "project_id")
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).InviteProjectUser,
			&identitypb.InviteProjectUserRequest{Email: memberCallsAddress, Name: "Robert the Second"}, memberCallsAddress, "Robert the Second")
	})
}

func TestListTenantMembersCall(t *testing.T) {
	t.Parallel()
	guest := memberCallsPlace(identity.RoleGuest, identity.PlaceActive)
	guest.EndsAtMs = 9000
	paused := memberCallsPlace(identity.RoleMember, identity.PlacePaused)
	paused.PausedReason = identity.PausedSwitchedOff
	asks := memberCallsPlace(identity.RoleMember, identity.PlacePaused)
	asks.PausedReason, asks.AskedThrough = identity.PausedTakenBack, "alice@example.com"

	s := &memberCallsService{listed: []store.ListedMember{{Member: guest, LastInAtMs: 7000}, {Member: paused}, {Member: asks}}}
	answer := memberCallsAsk(t, memberCallsBy(s).ListTenantMembers, &identitypb.ListTenantMembersRequest{TenantId: "acme"})
	assert.Equal(t, []any{member.MembersAsked{TenantID: "acme"}}, s.asked)

	guestOut := memberCallsPlaceOut(identity.RoleGuest, identity.PlaceActive)
	guestOut.EndsAt, guestOut.LastEnteredAt = &timestamppb.Timestamp{Seconds: 9}, &timestamppb.Timestamp{Seconds: 7}
	pausedOut := memberCallsPlaceOut(identity.RoleMember, identity.PlacePaused)
	pausedOut.PausedReason = identity.PausedSwitchedOff
	asksOut := memberCallsPlaceOut(identity.RoleMember, identity.PlacePaused)
	asksOut.PausedReason, asksOut.AskedThrough = identity.PausedTakenBack, "alice@example.com"
	callsSame(t, &identitypb.ListTenantMembersResponse{Members: []*identitypb.TenantMembership{guestOut, pausedOut, asksOut}}, answer.Msg)

	t.Run("a page of them", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{listed: []store.ListedMember{{Member: guest}}, next: "after them"}
		whole := &identitypb.ListTenantMembersRequest{}
		tenantCallsFill(whole)
		callsAllSet(t, whole)
		memberCallsAllAsked(t, s, memberCallsBy(s).ListTenantMembers, whole)

		answer := memberCallsAsk(t, memberCallsBy(s).ListTenantMembers, &identitypb.ListTenantMembersRequest{
			TenantId: "acme", Query: "ali", Role: identity.RoleGuest, Status: identity.PlaceActive, Limit: 1, Cursor: "the one before",
		})
		assert.Equal(t, []any{member.MembersAsked{
			TenantID: "acme", Query: "ali", Role: identity.RoleGuest, Status: identity.PlaceActive, Limit: 1, Cursor: "the one before",
		}}, s.asked)
		assert.Equal(t, "after them", answer.Msg.GetNextCursor())
		require.Len(t, answer.Msg.GetMembers(), 1)
		assert.Nil(t, answer.Msg.GetMembers()[0].GetLastEnteredAt(), "who never came in has no time")
	})
	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		answer := memberCallsAsk(t, memberCallsBy(&memberCallsService{}).ListTenantMembers, &identitypb.ListTenantMembersRequest{TenantId: "acme"})
		assert.Empty(t, answer.Msg.GetMembers())
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).ListTenantMembers, &identitypb.ListTenantMembersRequest{TenantId: "acme"})
	})
}

func TestRemoveTenantMemberCall(t *testing.T) {
	t.Parallel()
	ask := &identitypb.RemoveTenantMemberRequest{TenantId: "acme", UserId: "alice"}
	for name, c := range map[string]struct {
		taken identity.Taken
		want  *identitypb.RemoveTenantMemberResponse
	}{
		"the two counts": {
			identity.Taken{Addresses: 2, SessionsEnded: 3}, &identitypb.RemoveTenantMemberResponse{AddressesTakenBack: 2, SessionsEnded: 3},
		},
		"once more":                        {identity.Taken{}, &identitypb.RemoveTenantMemberResponse{}},
		"nothing says of another company":  {identity.Taken{PlacesPaused: 4}, &identitypb.RemoveTenantMemberResponse{}},
		"nor anything else that was taken": {identity.Taken{InvitationsRevoked: 5, AppPasswordsEnded: 6, CredentialsDeleted: 7, KeysRevoked: 8, AccountsClosed: 9}, &identitypb.RemoveTenantMemberResponse{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{taken: c.taken}
			answer := memberCallsAsk(t, memberCallsBy(s).RemoveTenantMember, ask)
			assert.Equal(t, []any{"acme", "alice"}, s.asked)
			callsSame(t, c.want, answer.Msg)
		})
	}
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).RemoveTenantMember, ask)
	})
}

func TestRestoreTenantMemberCall(t *testing.T) {
	t.Parallel()
	ask := &identitypb.RestoreTenantMemberRequest{TenantId: "acme", UserId: "alice"}
	back := memberCallsPlace(identity.RoleMember, identity.PlaceActive)
	// One that was paused came back on the address it asked to belong by.
	moved := back
	moved.Through = "alice@example.com"
	for name, place := range map[string]store.Member{"suspended before": back, "paused before": moved} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{places: []store.Member{place}}
			answer := memberCallsAsk(t, memberCallsBy(s).RestoreTenantMember, ask)
			assert.Equal(t, []any{"acme", "alice"}, s.asked)
			callsSame(t, memberProto(place), answer.Msg.GetMembership())
			assert.Equal(t, identity.PlaceActive, answer.Msg.GetMembership().GetStatus())
			assert.Empty(t, answer.Msg.GetMembership().GetPausedReason())
		})
	}
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).RestoreTenantMember, ask)
	})
}

func TestSuspendTenantMemberCall(t *testing.T) {
	t.Parallel()
	ask := &identitypb.SuspendTenantMemberRequest{TenantId: "acme", UserId: "alice"}
	s := &memberCallsService{places: []store.Member{memberCallsPlace(identity.RoleMember, identity.PlaceSuspended)}}
	want := &identitypb.SuspendTenantMemberResponse{Membership: memberCallsPlaceOut(identity.RoleMember, identity.PlaceSuspended)}
	for _, when := range []string{"suspended", "again"} {
		answer := memberCallsAsk(t, memberCallsBy(s).SuspendTenantMember, ask)
		assert.Equal(t, []any{"acme", "alice"}, s.asked, when)
		callsSame(t, want, answer.Msg)
	}
	memberCallsFails(t, s, memberCallsBy(s).SuspendTenantMember, ask)
}

func TestSetMembershipAddressCall(t *testing.T) {
	t.Parallel()
	ask := &identitypb.SetMembershipAddressRequest{TenantId: "acme", IdentifierId: "another of alice"}
	for name, place := range map[string]identity.Place{
		"moved": {TenantID: "acme", Name: "Acme", Role: identity.RoleMember, Through: "alice@example.com", LastEnteredAtMs: 5000},
		"a paused one is asked for": {
			TenantID: "acme", Name: "Acme", Role: identity.RoleMember, Through: "alice@acme.example", Paused: true,
			PausedReason: identity.PausedTakenBack,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{place: place}
			answer := memberCallsAsk(t, memberCallsBy(s).SetMembershipAddress, ask)
			assert.Equal(t, []any{"acme", "another of alice"}, s.asked)
			callsSame(t, &identitypb.SetMembershipAddressResponse{Tenant: placeProto(place)}, answer.Msg)
			assert.Equal(t, place.Paused, answer.Msg.GetTenant().GetPaused())
		})
	}
	t.Run("an address of somebody else", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{err: identity.Refuse(connect.CodeNotFound, refusal.PlaceAddressNotOwn, "You have no such address.")}
		answer, err := memberCallsBy(s).SetMembershipAddress(t.Context(), connect.NewRequest(ask))
		assert.Nil(t, answer)
		requireAsksRefusal(t, err, connect.CodeNotFound, refusal.PlaceAddressNotOwn)
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).SetMembershipAddress, ask)
	})
}

func TestSetMembershipEndCall(t *testing.T) {
	t.Parallel()
	at := time.Date(2030, time.January, 2, 3, 4, 5, 6_000_000, time.UTC)
	for name, c := range map[string]struct {
		endsAt *timestamppb.Timestamp
		ms     int64
	}{
		"a moment":                      {timestamppb.New(at), at.UnixMilli()},
		"unset, so it does not end":     {nil, 0},
		"with nanoseconds, cut to a ms": {timestamppb.New(at.Add(999_999)), at.UnixMilli()},
		"the first there is":            {&timestamppb.Timestamp{Nanos: 1_000_000}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			changed := memberCallsPlace(identity.RoleGuest, identity.PlaceActive)
			changed.EndsAtMs = c.ms
			s := &memberCallsService{places: []store.Member{changed}}
			answer := memberCallsAsk(t, memberCallsBy(s).SetMembershipEnd, &identitypb.SetMembershipEndRequest{
				TenantId: "acme", UserId: "alice", EndsAt: c.endsAt,
			})
			assert.Equal(t, []any{"acme", "alice", c.ms}, s.asked)
			callsSame(t, &identitypb.SetMembershipEndResponse{Membership: memberProto(changed)}, answer.Msg)
			assert.Equal(t, c.endsAt != nil, answer.Msg.GetMembership().GetEndsAt() != nil)
		})
	}
	t.Run("one that would read as none", func(t *testing.T) {
		t.Parallel()
		for name, endsAt := range memberCallsNoEnds() {
			s := &memberCallsService{}
			answer, err := memberCallsBy(s).SetMembershipEnd(t.Context(), connect.NewRequest(&identitypb.SetMembershipEndRequest{
				TenantId: "acme", UserId: "alice", EndsAt: endsAt,
			}))
			assert.Nil(t, answer, name)
			requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.PlaceEndInvalid)
			assert.Nil(t, s.asked, "%s: the end stays as it was", name)
		}
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).SetMembershipEnd, &identitypb.SetMembershipEndRequest{TenantId: "acme", UserId: "alice"})
	})
}

func TestTakeBackAddressCall(t *testing.T) {
	t.Parallel()
	ask := &identitypb.TakeBackAddressRequest{TenantId: "acme", Address: "alice@acme.example", ClientRequestId: "once"}
	t.Run("the three counts, and no id", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{taken: identity.Taken{
			Addresses: 1, SessionsEnded: 2, InvitationsRevoked: 3, AppPasswordsEnded: 4, CredentialsDeleted: 5, PlacesPaused: 6,
			KeysRevoked: 7, AccountsClosed: 8,
		}}
		answer := memberCallsAsk(t, memberCallsBy(s).TakeBackAddress, ask)
		assert.Equal(t, []any{"acme", "alice@acme.example", "once"}, s.asked)
		assert.Same(t, ask, s.request)
		callsSame(t, &identitypb.TakeBackAddressResponse{SessionsEnded: 2, InvitationsRevoked: 3, AppPasswordsEnded: 4}, answer.Msg)
	})
	t.Run("nobody held it", func(t *testing.T) {
		t.Parallel()
		answer := memberCallsAsk(t, memberCallsBy(&memberCallsService{}).TakeBackAddress, ask)
		callsSame(t, &identitypb.TakeBackAddressResponse{}, answer.Msg)
	})
	t.Run("the address is in no error and in no line", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).TakeBackAddress, ask, "alice@acme.example")
	})
}

func TestReleaseAccountCall(t *testing.T) {
	t.Parallel()
	ask := &identitypb.ReleaseAccountRequest{TenantId: "acme", UserId: "alice", IdentifierId: "the address of alice"}
	place := memberCallsPlace(identity.RoleMember, identity.PlaceActive)
	for name, c := range map[string]struct {
		released member.Released
		want     *identitypb.ReleaseAccountResponse
	}{
		"with a place": {
			member.Released{Member: &place, SessionsEnded: 2},
			&identitypb.ReleaseAccountResponse{Membership: memberCallsPlaceOut(identity.RoleMember, identity.PlaceActive), SessionsEnded: 2},
		},
		"without one": {member.Released{SessionsEnded: 2}, &identitypb.ReleaseAccountResponse{SessionsEnded: 2}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{released: c.released}
			answer := memberCallsAsk(t, memberCallsBy(s).ReleaseAccount, ask)
			assert.Equal(t, []any{"acme", "alice", "the address of alice"}, s.asked)
			assert.Same(t, ask, s.request)
			callsSame(t, c.want, answer.Msg)
			assert.Equal(t, c.released.Member != nil, answer.Msg.GetMembership() != nil)
		})
	}
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).ReleaseAccount, ask)
	})
}

func TestResetManagedAccountCall(t *testing.T) {
	t.Parallel()
	const code = "ABCDEFGHJKMN"
	handed := memberCallsSetUp()
	handed.DeliveryEmail, handed.HandedOver = "", true
	handedOut := memberCallsSetUpOut()
	handedOut.Email = ""
	for name, c := range map[string]struct {
		reset member.Reset
		ask   *identitypb.ResetManagedAccountRequest
		asked member.ToReset
		want  *identitypb.ResetManagedAccountResponse
	}{
		"by mail there is no code": {
			member.Reset{Invitation: memberCallsSetUp(), Mail: member.MailSent},
			&identitypb.ResetManagedAccountRequest{TenantId: "acme", UserId: "bob", DeliveryAddress: memberCallsAddress},
			member.ToReset{TenantID: "acme", UserID: "bob", Delivery: memberCallsAddress},
			&identitypb.ResetManagedAccountResponse{
				Invitation: memberCallsSetUpOut(), EmailSendStatus: identitypb.EmailSendStatus_EMAIL_SEND_STATUS_SENT,
			},
		},
		"by hand there is one, and no mail": {
			member.Reset{Invitation: handed, Code: code},
			&identitypb.ResetManagedAccountRequest{TenantId: "acme", UserId: "bob", HandOver: true},
			member.ToReset{TenantID: "acme", UserID: "bob", HandOver: true},
			&identitypb.ResetManagedAccountResponse{Invitation: handedOut, SetupCode: code},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{reset: c.reset}
			answer := memberCallsAsk(t, memberCallsBy(s).ResetManagedAccount, c.ask)
			assert.Equal(t, []any{c.asked}, s.asked)
			callsSame(t, c.want, answer.Msg)
			proofCallsUnstored(t, answer)
		})
	}
	t.Run("every field arrives", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		whole := &identitypb.ResetManagedAccountRequest{}
		tenantCallsFill(whole)
		memberCallsAsk(t, memberCallsBy(s).ResetManagedAccount, whole)
		tenantCallsNoneEmpty(t, s.asked[0])
		memberCallsAllAsked(t, s, memberCallsBy(s).ResetManagedAccount, whole)
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{reset: member.Reset{Code: code}}
		memberCallsFails(t, s, memberCallsBy(s).ResetManagedAccount,
			&identitypb.ResetManagedAccountRequest{TenantId: "acme", UserId: "bob", DeliveryAddress: memberCallsAddress}, memberCallsAddress, code)
	})
}

func TestCheckManagedAddressesCall(t *testing.T) {
	t.Parallel()
	s := &memberCallsService{checked: []member.Checked{
		{Address: "bob@acme.example", Status: member.NameFree},
		{Address: "alice@acme.example", Status: member.NameOurs},
		{Address: "carol@acme.example", Status: member.NameUnavailable},
		{Address: "dan@beta.example", Status: member.NameUnverified},
		{Status: member.NameInvalid},
	}}
	ask := &identitypb.CheckManagedAddressesRequest{TenantId: "acme", Addresses: []*identitypb.ManagedAddress{
		{Username: "Bob", Domain: "ACME.example"},
		{Username: "alice", Domain: "acme.example"},
		{Username: "carol", Domain: "acme.example"},
		{Username: "dan", Domain: "beta.example"},
		{Username: "no name", Domain: "acme.example"},
	}}
	answer := memberCallsAsk(t, memberCallsBy(s).CheckManagedAddresses, ask)
	assert.Equal(t, []any{"acme", []member.Wanted{
		{Username: "Bob", Domain: "ACME.example"},
		{Username: "alice", Domain: "acme.example"},
		{Username: "carol", Domain: "acme.example"},
		{Username: "dan", Domain: "beta.example"},
		{Username: "no name", Domain: "acme.example"},
	}}, s.asked)
	callsSame(t, &identitypb.CheckManagedAddressesResponse{Results: []*identitypb.ManagedAddressCheck{
		{
			Address: &identitypb.ManagedAddress{Username: "bob", Domain: "acme.example"},
			Status:  identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_FREE,
		},
		{
			Address: &identitypb.ManagedAddress{Username: "alice", Domain: "acme.example"},
			Status:  identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_MANAGED_BY_THIS_TENANT,
		},
		{
			Address: &identitypb.ManagedAddress{Username: "carol", Domain: "acme.example"},
			Status:  identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_ADDRESS_UNAVAILABLE,
		},
		{
			Address: &identitypb.ManagedAddress{Username: "dan", Domain: "beta.example"},
			Status:  identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_DOMAIN_UNVERIFIED,
		},
		{Status: identitypb.ManagedAddressStatus_MANAGED_ADDRESS_STATUS_INVALID},
	}}, answer.Msg)
	assert.Nil(t, answer.Msg.GetResults()[4].GetAddress(), "a name that makes no address has none")

	memberCallsFails(t, s, memberCallsBy(s).CheckManagedAddresses, ask, "no name", "carol")
}

func TestJoinTenantByDomainCall(t *testing.T) {
	t.Parallel()
	joined := memberCallsPlace(identity.RoleMember, identity.PlaceActive)
	joined.Source = identity.ByDomain
	// Whoever is in already keeps the place they have.
	owner := memberCallsPlace(identity.RoleOwner, identity.PlaceActive)
	owner.Source = identity.ByCreating
	for name, place := range map[string]store.Member{"joined": joined, "in already": owner} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{places: []store.Member{place}}
			answer := memberCallsAsk(t, memberCallsBy(s).JoinTenantByDomain, &identitypb.JoinTenantByDomainRequest{TenantId: "acme"})
			assert.Equal(t, []any{"acme"}, s.asked)
			callsSame(t, &identitypb.JoinTenantByDomainResponse{Membership: memberProto(place)}, answer.Msg)
		})
	}
	t.Run("no company named", func(t *testing.T) {
		t.Parallel()
		for _, blank := range []string{"", " ", "\t\n"} {
			s := &memberCallsService{}
			answer, err := memberCallsBy(s).JoinTenantByDomain(t.Context(), connect.NewRequest(&identitypb.JoinTenantByDomainRequest{TenantId: blank}))
			assert.Nil(t, answer, "%q", blank)
			requireAsksRefusal(t, err, connect.CodeInvalidArgument, refusal.DomainJoinNotOffered)
			assert.Nil(t, s.asked, "%q", blank)
		}
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).JoinTenantByDomain, &identitypb.JoinTenantByDomainRequest{TenantId: "acme"})
	})
}

func TestListJoinableTenantsCall(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		companies []identity.Tenant
		want      *identitypb.ListJoinableTenantsResponse
	}{
		"none": {nil, &identitypb.ListJoinableTenantsResponse{}},
		"one, with neither its domain nor who made it": {
			[]identity.Tenant{{
				ID: "acme", ProjectID: "the project", Name: "Acme", PrimaryDomain: "acme.example", Status: "claimed", CreatedBy: "cora",
				CreatorOperatorKind: "project", CreatedAtMs: 1000, UpdatedAtMs: 2000,
			}},
			&identitypb.ListJoinableTenantsResponse{Tenants: []*identitypb.JoinableTenant{{TenantId: "acme", Name: "Acme"}}},
		},
		"two, in the order they came": {
			[]identity.Tenant{{ID: "beta", Name: "Beta"}, {ID: "acme", Name: "Acme"}},
			&identitypb.ListJoinableTenantsResponse{Tenants: []*identitypb.JoinableTenant{
				{TenantId: "beta", Name: "Beta"}, {TenantId: "acme", Name: "Acme"},
			}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := &memberCallsService{companies: c.companies}
			answer := memberCallsAsk(t, memberCallsBy(s).ListJoinableTenants, &identitypb.ListJoinableTenantsRequest{})
			callsSame(t, c.want, answer.Msg)
		})
	}
	t.Run("the contract has no more to say", func(t *testing.T) {
		t.Parallel()
		// A field that is added must be thought about: who is in a company, and by which domain, is not for a stranger.
		assert.Equal(t, 2, (&identitypb.JoinableTenant{}).ProtoReflect().Descriptor().Fields().Len())
		assert.Equal(t, 1, (&identitypb.ListJoinableTenantsResponse{}).ProtoReflect().Descriptor().Fields().Len())
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).ListJoinableTenants, &identitypb.ListJoinableTenantsRequest{})
	})
}

func TestMatchTenantMemberPhonesCall(t *testing.T) {
	t.Parallel()
	digest := bytes.Repeat([]byte("q"), 32)
	ask := &identitypb.MatchTenantMemberPhonesRequest{TenantId: "acme", PhoneNumberHashes: [][]byte{digest, bytes.Repeat([]byte("z"), 32)}}
	t.Run("the ids", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{matched: []string{"alice", "bob"}}
		answer := memberCallsAsk(t, memberCallsBy(s).MatchTenantMemberPhones, ask)
		assert.Equal(t, []any{"acme", [][]byte{digest, bytes.Repeat([]byte("z"), 32)}}, s.asked)
		callsSame(t, &identitypb.MatchTenantMemberPhonesResponse{UserIds: []string{"alice", "bob"}}, answer.Msg)
	})
	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		answer := memberCallsAsk(t, memberCallsBy(&memberCallsService{}).MatchTenantMemberPhones, ask)
		callsSame(t, &identitypb.MatchTenantMemberPhonesResponse{}, answer.Msg)
	})
	t.Run("no digest is in an error or a line", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).MatchTenantMemberPhones, ask, string(digest))
	})
}

func TestAdminAddTenantAdminCall(t *testing.T) {
	t.Parallel()
	for name, role := range map[string]string{
		"an owner":                           identity.RoleOwner,
		"an admin":                           identity.RoleAdmin,
		"no role, which the service decides": "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			given := role
			if given == "" {
				given = identity.RoleOwner
			}
			s := &memberCallsService{places: []store.Member{memberCallsPlace(given, identity.PlaceActive)}}
			answer := memberCallsAsk(t, memberCallsBy(s).AdminAddTenantAdmin, &identitypb.AdminAddTenantAdminRequest{
				ProjectId: "shop", TenantId: "acme", UserId: "alice", Role: role, Reason: "nobody is left who can",
			})
			assert.Equal(t, []any{"acme", "alice", role, "nobody is left who can"}, s.asked)
			callsSame(t, &identitypb.AdminAddTenantAdminResponse{Membership: memberCallsPlaceOut(given, identity.PlaceActive)}, answer.Msg)
		})
	}
	t.Run("every field arrives", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{places: []store.Member{{}}}
		whole := &identitypb.AdminAddTenantAdminRequest{}
		tenantCallsFill(whole)
		// The gate has read which project it is about.
		memberCallsAllAsked(t, s, memberCallsBy(s).AdminAddTenantAdmin, whole, "project_id")
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).AdminAddTenantAdmin, &identitypb.AdminAddTenantAdminRequest{TenantId: "acme", UserId: "alice"})
	})
}

func TestAdminAddTenantMemberCall(t *testing.T) {
	t.Parallel()
	added := memberCallsPlace(identity.RoleMember, identity.PlaceActive)
	added.Source = identity.ByAdding
	t.Run("added", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{places: []store.Member{added}}
		answer := memberCallsAsk(t, memberCallsBy(s).AdminAddTenantMember, &identitypb.AdminAddTenantMemberRequest{
			ProjectId: "shop", TenantId: "acme", UserId: "alice", Reason: "asked for by the company",
		})
		assert.Equal(t, []any{"acme", "alice", "asked for by the company"}, s.asked)
		callsSame(t, &identitypb.AdminAddTenantMemberResponse{Membership: memberProto(added)}, answer.Msg)
	})
	t.Run("every field arrives", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{places: []store.Member{added}}
		whole := &identitypb.AdminAddTenantMemberRequest{}
		tenantCallsFill(whole)
		// The gate has read which project it is about.
		memberCallsAllAsked(t, s, memberCallsBy(s).AdminAddTenantMember, whole, "project_id")
	})
	t.Run("it fails", func(t *testing.T) {
		t.Parallel()
		s := &memberCallsService{}
		memberCallsFails(t, s, memberCallsBy(s).AdminAddTenantMember, &identitypb.AdminAddTenantMemberRequest{TenantId: "acme", UserId: "alice"})
	})
}
