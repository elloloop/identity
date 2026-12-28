package event

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

func onceDigest(t *testing.T, request proto.Message) string {
	t.Helper()
	digest, err := digestOf(request)
	require.NoError(t, err)
	return digest
}

// onceConnection asks for a company's own sign-in: a request with messages, a map and a secret in it.
func onceConnection() *identitypb.SetSignInConnectionRequest {
	return &identitypb.SetSignInConnectionRequest{
		TenantId: "acme", ClientSecret: "of the provider", ClientRequestId: "one", Reason: "a new provider",
		Connection: &identitypb.SignInConnection{
			TenantId: "acme", Name: "Acme",
			Provider: &identitypb.SignInConnection_Oidc{Oidc: &identitypb.OidcConnection{
				Issuer: "https://login.example.com", ClientId: "client",
				MustMatch: map[string]string{"hd": "acme.example", "tid": "1", "aud": "2", "org": "3"},
			}},
		},
	}
}

func TestDigestOf(t *testing.T) {
	t.Parallel()

	t.Run("the same request", func(t *testing.T) {
		t.Parallel()
		digest := onceDigest(t, onceConnection())
		assert.Regexp(t, `^[0-9a-f]{64}$`, digest)
		for range 50 { // A map is walked in another order each time.
			require.Equal(t, digest, onceDigest(t, onceConnection()))
		}
	})

	t.Run("a map filled in another order", func(t *testing.T) {
		t.Parallel()
		request := onceConnection()
		in := request.GetConnection().GetOidc()
		in.MustMatch = map[string]string{}
		for _, key := range []string{"org", "aud", "tid", "hd"} {
			in.MustMatch[key] = onceConnection().GetConnection().GetOidc().GetMustMatch()[key]
		}
		assert.Equal(t, onceDigest(t, onceConnection()), onceDigest(t, request))
	})

	for name, change := range map[string]func(r *identitypb.CreateManagedChildAccountRequest){
		"username":     func(r *identitypb.CreateManagedChildAccountRequest) { r.Username = "alice" },
		"display name": func(r *identitypb.CreateManagedChildAccountRequest) { r.DisplayName = "Alice" },
		"birthday":     func(r *identitypb.CreateManagedChildAccountRequest) { r.DateOfBirthUnixMs = proto.Int64(0) },
		"passkey":      func(r *identitypb.CreateManagedChildAccountRequest) { r.PasskeyEnrolment = true },
		"company":      func(r *identitypb.CreateManagedChildAccountRequest) { r.TenantId = "acme" },
		"a field of a newer contract": func(r *identitypb.CreateManagedChildAccountRequest) {
			r.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 9000, protowire.VarintType), 1))
		},
	} {
		t.Run("another "+name, func(t *testing.T) {
			t.Parallel()
			request := onceChild()
			change(request)
			assert.NotEqual(t, onceDigest(t, onceChild()), onceDigest(t, request))
		})
	}

	t.Run("another password, step-up and id", func(t *testing.T) {
		t.Parallel()
		request := onceChild()
		request.Password, request.StepUpPassword, request.ClientRequestId = "", "another", "two"
		request.StepUpPasskey = &identitypb.PasskeyReauthentication{ChallengeId: "challenge"}
		assert.Equal(t, onceDigest(t, onceChild()), onceDigest(t, request))
	})

	t.Run("another secret of a connection", func(t *testing.T) {
		t.Parallel()
		request := onceConnection()
		request.ClientSecret = "another"
		assert.Equal(t, onceDigest(t, onceConnection()), onceDigest(t, request))
		request.GetConnection().GetOidc().ClientId = "another"
		assert.NotEqual(t, onceDigest(t, onceConnection()), onceDigest(t, request))
	})

	t.Run("the request is not changed", func(t *testing.T) {
		t.Parallel()
		for _, request := range []proto.Message{onceChild(), onceConnection()} {
			before := proto.Clone(request)
			onceDigest(t, request)
			assert.True(t, proto.Equal(before, request))
		}
	})

	t.Run("no request", func(t *testing.T) {
		t.Parallel()
		for _, request := range []proto.Message{nil, (*identitypb.CreateTenantRequest)(nil)} {
			_, err := digestOf(request)
			assert.Error(t, err)
		}
	})
}

// onceDeep is a made-up message that has itself as a field, in a list and in a map.
const onceDeep = `{"name": "deep.proto", "package": "deep", "syntax": "proto3", "messageType": [{
	"name": "Deep",
	"field": [
		{"name": "name", "number": 1, "label": "LABEL_OPTIONAL", "type": "TYPE_STRING"},
		{"name": "secret", "number": 2, "label": "LABEL_OPTIONAL", "type": "TYPE_STRING"},
		{"name": "one", "number": 3, "label": "LABEL_OPTIONAL", "type": "TYPE_MESSAGE", "typeName": ".deep.Deep"},
		{"name": "list", "number": 4, "label": "LABEL_REPEATED", "type": "TYPE_MESSAGE", "typeName": ".deep.Deep"},
		{"name": "by_name", "number": 5, "label": "LABEL_REPEATED", "type": "TYPE_MESSAGE", "typeName": ".deep.Deep.ByNameEntry"},
		{"name": "words", "number": 6, "label": "LABEL_REPEATED", "type": "TYPE_STRING"}
	],
	"nestedType": [{
		"name": "ByNameEntry",
		"field": [
			{"name": "key", "number": 1, "label": "LABEL_OPTIONAL", "type": "TYPE_STRING"},
			{"name": "value", "number": 2, "label": "LABEL_OPTIONAL", "type": "TYPE_MESSAGE", "typeName": ".deep.Deep"}
		],
		"options": {"mapEntry": true}
	}]
}]}`

func TestDigestOfSeesNoSecretHoweverDeep(t *testing.T) {
	t.Parallel()
	file := &descriptorpb.FileDescriptorProto{}
	require.NoError(t, protojson.Unmarshal([]byte(onceDeep), file))
	made, err := protodesc.NewFile(file, nil)
	require.NoError(t, err)
	digest := func(t *testing.T, request string) string {
		t.Helper()
		message := dynamicpb.NewMessage(made.Messages().ByName("Deep"))
		require.NoError(t, protojson.Unmarshal([]byte(request), message))
		return onceDigest(t, message)
	}
	const without = `{"name": "a", "one": {"one": {}}, "list": [{"name": "b"}, {}], "byName": {"k": {"list": [{}]}}, "words": ["c"]}`

	assert.Equal(t, digest(t, without), digest(t, `{"name": "a", "secret": "1", "one": {"one": {"secret": "2"}},
		"list": [{"name": "b", "secret": "3"}, {"secret": "4"}], "byName": {"k": {"list": [{"secret": "5"}]}}, "words": ["c"]}`))
	for name, request := range map[string]string{
		"in a message": `{"name": "a", "one": {"one": {"name": "x"}}, "list": [{"name": "b"}, {}], "byName": {"k": {"list": [{}]}}, "words": ["c"]}`,
		"in a list":    `{"name": "a", "one": {"one": {}}, "list": [{"name": "b"}, {"name": "x"}], "byName": {"k": {"list": [{}]}}, "words": ["c"]}`,
		"in a map":     `{"name": "a", "one": {"one": {}}, "list": [{"name": "b"}, {}], "byName": {"k": {"list": [{"name": "x"}]}}, "words": ["c"]}`,
		"a key":        `{"name": "a", "one": {"one": {}}, "list": [{"name": "b"}, {}], "byName": {"x": {"list": [{}]}}, "words": ["c"]}`,
		"a word":       `{"name": "a", "one": {"one": {}}, "list": [{"name": "b"}, {}], "byName": {"k": {"list": [{}]}}, "words": ["x"]}`,
	} {
		assert.NotEqual(t, digest(t, without), digest(t, request), "another one %s is seen", name)
	}
}

// onceMayBeSeen are the fields whose names look like those of a secret and that are none, each with why.
var onceMayBeSeen = map[protoreflect.Name]string{
	"passkey_enrolment":    "a yes or no: whether the child is to have a passkey",
	"new_secret":           "a yes or no: whether the app is to have a new secret",
	"access_token_seconds": "how long a token of the app lasts",
	"id_token_seconds":     "how long a token of the app lasts",
}

func TestLeftOutIsComplete(t *testing.T) {
	t.Parallel()
	looked := map[protoreflect.Name]bool{}
	for _, request := range onceRequests(t) {
		for path, field := range onceFields(request.Descriptor()) {
			if onceLeftOut(path) {
				continue
			}
			for _, word := range []string{"password", "secret", "code", "token", "passkey", "proof"} {
				if !strings.Contains(string(field.Name()), word) {
					continue
				}
				looked[field.Name()] = true
				assert.Contains(t, onceMayBeSeen, field.Name(),
					"%s of %s is in the digest: add it to leftOut, or here with why it is no secret", path, request.Descriptor().Name())
			}
		}
	}
	for name, why := range onceMayBeSeen {
		assert.True(t, looked[name], "no request has %s any more (%s)", name, why)
	}
}
