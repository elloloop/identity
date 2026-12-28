package connect

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/proof"
)

// proofCallsNamed puts its own name into every text of a message, so two fields that were mixed up show.
func proofCallsNamed[M proto.Message](m M) M {
	message := m.ProtoReflect()
	fields := message.Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		if field.Kind() == protoreflect.StringKind && !field.IsList() && field.ContainingOneof() == nil {
			message.Set(field, protoreflect.ValueOfString(string(field.Name())))
		}
	}
	return m
}

func proofCallsAt(ms int64) *timestamppb.Timestamp { return timestamppb.New(time.UnixMilli(ms)) }

func TestProofStartOf(t *testing.T) {
	t.Parallel()
	assert.Nil(t, proofStartOf(nil))

	whole := proofCallsNamed(&identitypb.StartProofRequest{
		Use: identitypb.ProofUse_PROOF_USE_SESSION, Way: identitypb.Way_WAY_PHONE_CODE,
	})
	want := &identity.Start{
		Use: identity.ProofSession, Way: identity.WayPhoneCode, Address: "address", IdentifierID: "identifier_id",
		Provider: "provider", ConnectionID: "connection_id", RedirectURI: "redirect_uri", AfterProofID: "after_proof_id",
		TenantID: "tenant_id", InvitationToken: "invitation_token", Language: "language",
	}
	assert.Equal(t, want, proofStartOf(whole))
	fields := reflect.ValueOf(*want)
	for i := range fields.NumField() {
		name := fields.Type().Field(i).Name
		// These three are for whoever serves a call to set, and no request may name them.
		ours := slices.Contains([]string{"UserID", "Page", "OwnPage", "OwnNonce"}, name)
		assert.Equal(t, ours, fields.Field(i).IsZero(), name)
	}

	uses := map[identitypb.ProofUse]string{
		identitypb.ProofUse_PROOF_USE_UNSPECIFIED: "",
		identitypb.ProofUse_PROOF_USE_SIGN_IN:     identity.ProofSignIn,
		identitypb.ProofUse_PROOF_USE_SESSION:     identity.ProofSession,
		identitypb.ProofUse_PROOF_USE_ONE_CALL:    identity.ProofOneCall,
	}
	for number, name := range identitypb.ProofUse_name {
		use := identitypb.ProofUse(number)
		require.Contains(t, uses, use, name)
		assert.Equal(t, uses[use], proofStartOf(&identitypb.StartProofRequest{Use: use}).Use, name)
	}
	ways := map[identitypb.Way]string{
		identitypb.Way_WAY_UNSPECIFIED:   "",
		identitypb.Way_WAY_EMAIL_CODE:    identity.WayEmailCode,
		identitypb.Way_WAY_PHONE_CODE:    identity.WayPhoneCode,
		identitypb.Way_WAY_PASSWORD:      identity.WayPassword,
		identitypb.Way_WAY_PASSKEY:       identity.WayPasskey,
		identitypb.Way_WAY_PROVIDER:      identity.WayProvider,
		identitypb.Way_WAY_COMPANY:       identity.WayCompany,
		identitypb.Way_WAY_AUTHENTICATOR: identity.WayAuthenticator,
		identitypb.Way_WAY_RECOVERY_CODE: identity.WayRecoveryCode,
	}
	for number, name := range identitypb.Way_name {
		way := identitypb.Way(number)
		require.Contains(t, ways, way, name)
		assert.Equal(t, ways[way], proofStartOf(&identitypb.StartProofRequest{Way: way}).Way, name)
	}

	unknown := proofStartOf(&identitypb.StartProofRequest{Use: 99, Way: 99})
	assert.Empty(t, unknown.Use)
	assert.Empty(t, unknown.Way)
}

func TestProofFinishOf(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		in   *identitypb.FinishProofRequest
		want proof.Finish
	}{
		"a code": {
			&identitypb.FinishProofRequest{ProofId: "proof", Answer: &identitypb.FinishProofRequest_Code{Code: "482913"}},
			proof.Finish{ProofID: "proof", Answer: identity.Answer{Code: "482913"}},
		},
		"a password": {
			&identitypb.FinishProofRequest{ProofId: "proof", Answer: &identitypb.FinishProofRequest_Password{Password: "a password"}},
			proof.Finish{ProofID: "proof", Answer: identity.Answer{Password: "a password"}},
		},
		"a passkey": {
			&identitypb.FinishProofRequest{ProofId: "proof", Answer: &identitypb.FinishProofRequest_PasskeyJson{PasskeyJson: "{}"}},
			proof.Finish{ProofID: "proof", Answer: identity.Answer{PasskeyJSON: "{}"}},
		},
		"what came back from a page": {
			&identitypb.FinishProofRequest{
				ProofId: "proof",
				Answer:  &identitypb.FinishProofRequest_Redirect{Redirect: proofCallsNamed(&identitypb.RedirectAnswer{})},
			},
			proof.Finish{ProofID: "proof", Answer: identity.Answer{Redirect: &identity.Redirect{
				Code: "code", State: "state", SAMLResponse: "saml_response", AppleUserJSON: "apple_user_json",
			}}},
		},
		"a provider's token": {
			&identitypb.FinishProofRequest{ProofId: "proof", Answer: &identitypb.FinishProofRequest_IdToken{IdToken: "a token"}},
			proof.Finish{ProofID: "proof", Answer: identity.Answer{IDToken: "a token"}},
		},
		"the secret of a link": {
			&identitypb.FinishProofRequest{ProofId: "proof", Answer: &identitypb.FinishProofRequest_LinkSecret{LinkSecret: "a secret"}},
			proof.Finish{ProofID: "proof", Answer: identity.Answer{LinkSecret: "a secret"}},
		},
		"no answer": {&identitypb.FinishProofRequest{ProofId: "proof"}, proof.Finish{ProofID: "proof"}},
		"an account shall be made": {
			&identitypb.FinishProofRequest{ProofId: "proof", MakeAccount: true},
			proof.Finish{ProofID: "proof", MakeAccount: true},
		},
		"an account is picked": {
			&identitypb.FinishProofRequest{ProofId: "proof", PickUserId: "alice"},
			proof.Finish{ProofID: "proof", PickUserID: "alice"},
		},
		"begun in the same call": {
			&identitypb.FinishProofRequest{
				Start: &identitypb.StartProofRequest{
					Use: identitypb.ProofUse_PROOF_USE_SIGN_IN, Way: identitypb.Way_WAY_PASSWORD, Address: "alice@acme.example",
				},
				Answer: &identitypb.FinishProofRequest_Password{Password: "a password"},
			},
			proof.Finish{
				Start:  &identity.Start{Use: identity.ProofSignIn, Way: identity.WayPassword, Address: "alice@acme.example"},
				Answer: identity.Answer{Password: "a password"},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, proofFinishOf(tt.in))
		})
	}
}

func TestProofAskedProto(t *testing.T) {
	t.Parallel()
	const endsMs, againMs = int64(1_800_000_600_000), int64(1_800_000_060_000)
	secrets := []string{"account-of-alice", "session-of-alice", "alice@acme.example", "a challenge", "the step before", "the digest"}
	attempt := identity.ProofAttempt{
		ID: "proof", ExpiresAtMs: endsMs, UserID: secrets[0], SID: secrets[1], Kind: identity.KindEmail, Value: secrets[2],
		Challenge: json.RawMessage(`{"asked":"` + secrets[3] + `"}`), AfterAttemptID: secrets[4], SecretSHA256: []byte(secrets[5]),
	}
	for name, tt := range map[string]struct {
		asked identity.Asked
		want  *identitypb.StartProofResponse
	}{
		"a code was sent": {
			identity.Asked{Attempt: attempt, Sent: &identity.CodeSent{Shown: "a•••@acme.example", Digits: 6, SendAgainAtMs: againMs, From: "Acme"}},
			&identitypb.StartProofResponse{
				ProofId: "proof", ExpiresAt: proofCallsAt(endsMs),
				Ask: &identitypb.StartProofResponse_CodeSent{CodeSent: &identitypb.CodeSent{
					Shown: "a•••@acme.example", Digits: 6, SendAgainAt: proofCallsAt(againMs), From: "Acme",
				}},
			},
		},
		"no time for the next code": {
			identity.Asked{Attempt: attempt, Sent: &identity.CodeSent{Digits: 6}},
			&identitypb.StartProofResponse{
				ProofId: "proof", ExpiresAt: proofCallsAt(endsMs),
				Ask: &identitypb.StartProofResponse_CodeSent{CodeSent: &identitypb.CodeSent{Digits: 6}},
			},
		},
		"a passkey": {
			identity.Asked{Attempt: attempt, PasskeyOptionsJSON: `{"options":1}`},
			&identitypb.StartProofResponse{
				ProofId: "proof", ExpiresAt: proofCallsAt(endsMs),
				Ask: &identitypb.StartProofResponse_PasskeyOptionsJson{PasskeyOptionsJson: `{"options":1}`},
			},
		},
		"a page to go to": {
			identity.Asked{Attempt: attempt, RedirectURL: "https://example.com/sign-in"},
			&identitypb.StartProofResponse{
				ProofId: "proof", ExpiresAt: proofCallsAt(endsMs),
				Ask: &identitypb.StartProofResponse_RedirectUrl{RedirectUrl: "https://example.com/sign-in"},
			},
		},
		"a provider's own kit": {
			identity.Asked{Attempt: attempt, NativeNonce: "a nonce"},
			&identitypb.StartProofResponse{
				ProofId: "proof", ExpiresAt: proofCallsAt(endsMs),
				Ask: &identitypb.StartProofResponse_NativeNonce{NativeNonce: "a nonce"},
			},
		},
		"nothing but the answer": {
			identity.Asked{Attempt: attempt},
			&identitypb.StartProofResponse{ProofId: "proof", ExpiresAt: proofCallsAt(endsMs)},
		},
		"no end": {
			identity.Asked{Attempt: identity.ProofAttempt{ID: "proof"}},
			&identitypb.StartProofResponse{ProofId: "proof"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := proofAskedProto(tt.asked)
			callsSame(t, tt.want, got)
			for _, secret := range secrets {
				assert.NotContains(t, prototext.Format(got), secret)
			}
		})
	}
}

func TestProofResultProto(t *testing.T) {
	t.Parallel()
	const useMs = int64(1_800_000_900_000)
	alice := &identity.User{ID: "alice", Email: "alice@acme.example"}
	session := identity.SignedIn{AccessToken: "access", RefreshToken: "refresh", ExpiresIn: 900, Opens: identity.OpensAccount, NewAccount: true}
	need := identity.Need{Way: identity.WayAuthenticator}
	step := identity.Step{{Need: need, Name: "Authenticator"}}

	for name, tt := range map[string]struct {
		result proof.Result
		want   *identitypb.FinishProofResponse
	}{
		"signed in, and the proof is used": {
			proof.Result{ProofID: "proof", SignedIn: &session, User: alice},
			&identitypb.FinishProofResponse{Result: &identitypb.FinishProofResponse_SignedIn{SignedIn: signedInProto(session, alice)}},
		},
		"one more step": {
			proof.Result{ProofID: "proof", Next: &proof.Next{AnyOf: step}},
			&identitypb.FinishProofResponse{
				ProofId: "proof",
				Result: &identitypb.FinishProofResponse_Next{Next: &identitypb.ProofStep{
					AnyOf: []*identitypb.WayOption{wayOptionProto(step[0])},
				}},
			},
		},
		"proved for one call": {
			proof.Result{ProofID: "proof", Proved: &proof.Proved{UseBeforeMs: useMs}},
			&identitypb.FinishProofResponse{
				ProofId: "proof", Result: &identitypb.FinishProofResponse_Proved{Proved: &identitypb.Proved{UseBefore: proofCallsAt(useMs)}},
			},
		},
		"proved for the session": {
			proof.Result{ProofID: "proof", Proved: &proof.Proved{Token: identity.Token{AccessToken: "access", ExpiresIn: 900, TenantID: "acme"}}},
			&identitypb.FinishProofResponse{
				ProofId: "proof",
				Result: &identitypb.FinishProofResponse_Proved{Proved: &identitypb.Proved{
					AccessToken: "access", ExpiresIn: 900, TenantId: "acme",
				}},
			},
		},
		"nobody holds it": {
			proof.Result{ProofID: "proof", Unheld: &proof.Unheld{
				ProofID: "proof", UseBeforeMs: useMs, HeldFromBefore: true, OwnSteps: []identity.Step{step}, Invited: true, JoinerWaits: true,
			}},
			&identitypb.FinishProofResponse{
				ProofId: "proof",
				Result: &identitypb.FinishProofResponse_Unheld{Unheld: &identitypb.Unheld{
					UseBefore: proofCallsAt(useMs), HeldFromBefore: true, Invited: true, JoinerWaits: true,
					OwnSteps: []*identitypb.ProofStep{{AnyOf: []*identitypb.WayOption{wayOptionProto(step[0])}}},
				}},
			},
		},
		"nobody holds it, and nothing else is known": {
			proof.Result{ProofID: "proof", Unheld: &proof.Unheld{ProofID: "proof"}},
			&identitypb.FinishProofResponse{
				ProofId: "proof", Result: &identitypb.FinishProofResponse_Unheld{Unheld: &identitypb.Unheld{}},
			},
		},
		"more than one account": {
			proof.Result{ProofID: "proof", Pick: &proof.Pick{ProofID: "proof", UseBeforeMs: useMs, Accounts: []proof.Choice{
				{UserID: "alice", Name: "Alice"},
				{UserID: "alice-at-acme", Name: "Alice", PictureURL: "https://example.com/a.png", TenantID: "acme", TenantName: "Acme", LogoURL: "https://example.com/l.png"},
			}}},
			&identitypb.FinishProofResponse{
				ProofId: "proof",
				Result: &identitypb.FinishProofResponse_Pick{Pick: &identitypb.AccountPick{
					UseBefore: proofCallsAt(useMs),
					Accounts: []*identitypb.AccountChoice{
						{UserId: "alice", Name: "Alice"},
						{
							UserId: "alice-at-acme", Name: "Alice", PictureUrl: "https://example.com/a.png",
							TenantId: "acme", TenantName: "Acme", LogoUrl: "https://example.com/l.png",
						},
					},
				}},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := proofResultProto(tt.result)
			require.NoError(t, err)
			callsSame(t, tt.want, got)
		})
	}

	t.Run("nothing came of it", func(t *testing.T) {
		t.Parallel()
		got, err := proofResultProto(proof.Result{ProofID: "proof"})
		require.Error(t, err)
		assert.Nil(t, got)
		var no *identity.Refusal
		assert.NotErrorAs(t, err, &no, "it is a fault of the service and not the person's")
	})
}

// Whatever the service learns to say later must arrive too, so each of the parts is filled to the last field.
func TestProofResultProtoLeavesNothingOut(t *testing.T) {
	t.Parallel()
	written := func(t *testing.T, r proof.Result) *identitypb.FinishProofResponse {
		t.Helper()
		pb, err := proofResultProto(r)
		require.NoError(t, err)
		return pb
	}

	t.Run("proved", func(t *testing.T) {
		t.Parallel()
		filled := callsFilled[proof.Proved]()
		callsAllSet(t, written(t, proof.Result{Proved: &filled}).GetProved())
		callsAllArrive(t, filled, func(p proof.Proved) proto.Message { return written(t, proof.Result{Proved: &p}) })
	})
	t.Run("unheld", func(t *testing.T) {
		t.Parallel()
		filled := callsFilled[proof.Unheld]()
		callsAllSet(t, written(t, proof.Result{Unheld: &filled}).GetUnheld())
		// The proof is named once, beside the result.
		callsAllArrive(t, filled, func(u proof.Unheld) proto.Message { return written(t, proof.Result{Unheld: &u}) }, "ProofID")
	})
	t.Run("pick", func(t *testing.T) {
		t.Parallel()
		filled := callsFilled[proof.Pick]()
		pick := proofPickProto(filled)
		callsAllSet(t, pick)
		callsAllSet(t, pick.GetAccounts()[0])
		callsAllArrive(t, filled, func(p proof.Pick) proto.Message { return proofPickProto(p) }, "ProofID")
		callsAllArrive(t, filled.Accounts[0], func(c proof.Choice) proto.Message {
			return proofPickProto(proof.Pick{Accounts: []proof.Choice{c}})
		})
	})
}

func TestProofFirstWayOf(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		in   *identitypb.UpgradeAnonymousAccountRequest
		want proof.FirstWay
	}{
		"an address and a password": {
			&identitypb.UpgradeAnonymousAccountRequest{Credential: &identitypb.UpgradeAnonymousAccountRequest_Password{
				Password: proofCallsNamed(&identitypb.PasswordCredential{}),
			}},
			proof.FirstWay{Email: "email", Password: "password", Name: "name"},
		},
		"a provider, where the state of the page wins": {
			&identitypb.UpgradeAnonymousAccountRequest{Credential: &identitypb.UpgradeAnonymousAccountRequest_Oauth{
				Oauth: proofCallsNamed(&identitypb.OAuthCredential{}),
			}},
			proof.FirstWay{Provider: "provider", Redirect: &identity.Redirect{Code: "code", State: "state"}},
		},
		"a provider with the state token alone": {
			&identitypb.UpgradeAnonymousAccountRequest{Credential: &identitypb.UpgradeAnonymousAccountRequest_Oauth{
				Oauth: &identitypb.OAuthCredential{Provider: "google", Code: "code", StateToken: "state token"},
			}},
			proof.FirstWay{Provider: "google", Redirect: &identity.Redirect{Code: "code", State: "state token"}},
		},
		"a proof": {
			&identitypb.UpgradeAnonymousAccountRequest{Credential: &identitypb.UpgradeAnonymousAccountRequest_ProofId{ProofId: "proof"}},
			proof.FirstWay{ProofID: "proof"},
		},
		"none": {&identitypb.UpgradeAnonymousAccountRequest{}, proof.FirstWay{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, proofFirstWayOf(tt.in))
		})
	}
}
