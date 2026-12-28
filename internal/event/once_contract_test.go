package event

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
)

// onceMessages are the messages of the contract, those inside others too, but for the entries of its maps.
func onceMessages(in protoreflect.MessageDescriptors) []protoreflect.MessageDescriptor {
	var list []protoreflect.MessageDescriptor
	for i := range in.Len() {
		if message := in.Get(i); !message.IsMapEntry() {
			list = append(append(list, message), onceMessages(message.Messages())...)
		}
	}
	return list
}

// onceRequests are the requests of the contract that may be sent again.
func onceRequests(t *testing.T) []protoreflect.MessageType {
	t.Helper()
	var list []protoreflect.MessageType
	for _, message := range onceMessages(identitypb.File_identity_v1_identity_proto.Messages()) {
		if message.Fields().ByName("client_request_id") == nil {
			continue
		}
		made, err := protoregistry.GlobalTypes.FindMessageByName(message.FullName())
		require.NoError(t, err)
		list = append(list, made)
	}
	require.NotEmpty(t, list)
	return list
}

// onceFields are the fields of a message and of the messages in it, by the way to each, such as "connection.oidc.issuer".
// around are the messages it is in, so that one with itself in it ends.
func onceFields(message protoreflect.MessageDescriptor, around ...protoreflect.FullName) map[string]protoreflect.FieldDescriptor {
	found := map[string]protoreflect.FieldDescriptor{}
	around = append(slices.Clone(around), message.FullName())
	for i := range message.Fields().Len() {
		field := message.Fields().Get(i)
		found[string(field.Name())] = field
		in := field.Message()
		if field.IsMap() {
			in = field.MapValue().Message()
		}
		if in == nil || slices.Contains(around, in.FullName()) {
			continue
		}
		for path, below := range onceFields(in, around...) {
			found[string(field.Name())+"."+path] = below
		}
	}
	return found
}

// onceLeftOut says whether the digest does not see the field that path leads to, or one it is in.
func onceLeftOut(path string) bool {
	return slices.ContainsFunc(strings.Split(path, "."), func(name string) bool { return leftOut[protoreflect.Name(name)] })
}

// onceAsked is a request in which the field that path leads to is set, or only what it is in.
func onceAsked(t *testing.T, request protoreflect.MessageType, path string, itself bool) proto.Message {
	t.Helper()
	asked := request.New()
	in, names := asked, strings.Split(path, ".")
	if !itself {
		names = names[:len(names)-1]
	}
	for _, name := range names {
		field := in.Descriptor().Fields().ByName(protoreflect.Name(name))
		switch {
		case field.IsMap() && field.MapValue().Message() != nil:
			in = in.Mutable(field).Map().Mutable(onceSample(t, field.MapKey()).MapKey()).Message()
		case field.IsMap():
			in.Mutable(field).Map().Set(onceSample(t, field.MapKey()).MapKey(), onceSample(t, field.MapValue()))
		case field.IsList() && field.Message() != nil:
			in = in.Mutable(field).List().AppendMutable().Message()
		case field.IsList():
			in.Mutable(field).List().Append(onceSample(t, field))
		case field.Message() != nil:
			in = in.Mutable(field).Message()
		default:
			in.Set(field, onceSample(t, field))
		}
	}
	return asked.Interface()
}

// onceSample is a value of a field that is not its empty one.
func onceSample(t *testing.T, field protoreflect.FieldDescriptor) protoreflect.Value {
	t.Helper()
	switch field.Kind() {
	case protoreflect.BoolKind:
		return protoreflect.ValueOfBool(true)
	case protoreflect.EnumKind:
		values := field.Enum().Values()
		return protoreflect.ValueOfEnum(values.Get(values.Len() - 1).Number())
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		return protoreflect.ValueOfInt32(1)
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		return protoreflect.ValueOfUint32(1)
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return protoreflect.ValueOfInt64(1)
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return protoreflect.ValueOfUint64(1)
	case protoreflect.FloatKind:
		return protoreflect.ValueOfFloat32(1)
	case protoreflect.DoubleKind:
		return protoreflect.ValueOfFloat64(1)
	case protoreflect.StringKind:
		return protoreflect.ValueOfString("a")
	case protoreflect.BytesKind:
		return protoreflect.ValueOfBytes([]byte("a"))
	default:
		require.Failf(t, "a field of an unknown kind", "%s is a %s", field.FullName(), field.Kind())
		return protoreflect.Value{}
	}
}

// Every request with a client_request_id promises that a repeat is safe. So the digest tells it from any other, and
// some handler hands the id on: a field added later counts until somebody says that it does not.
func TestEveryRequestIdIsUsed(t *testing.T) {
	t.Parallel()
	requests := onceRequests(t)

	for _, request := range requests {
		t.Run(string(request.Descriptor().Name()), func(t *testing.T) {
			t.Parallel()
			for path := range onceFields(request.Descriptor()) {
				without := onceDigest(t, onceAsked(t, request, path, false))
				with := onceDigest(t, onceAsked(t, request, path, true))
				if onceLeftOut(path) {
					assert.Equal(t, without, with, "%s is seen", path)
				} else {
					assert.NotEqual(t, without, with, "%s is not seen", path)
				}
			}
		})
	}

	t.Run("nothing is left out that the contract does not have", func(t *testing.T) {
		t.Parallel()
		has := map[protoreflect.Name]bool{}
		for _, message := range onceMessages(identitypb.File_identity_v1_identity_proto.Messages()) {
			for i := range message.Fields().Len() {
				has[message.Fields().Get(i).Name()] = true
			}
		}
		for name := range leftOut {
			assert.True(t, has[name], "no message has a field %s", name)
		}
	})

	t.Run("a handler hands each on", func(t *testing.T) {
		t.Parallel()
		handed := onceHandedOn(t)
		for _, request := range requests {
			assert.True(t, handed[string(request.Descriptor().Name())],
				"no function of internal/connect takes a %s and uses its client_request_id", request.Descriptor().Name())
		}
	})
}

// onceHandedOn are the names of the messages that a function of internal/connect takes and reads a client_request_id of.
func onceHandedOn(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("../connect/*.go")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	handed := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, declared := range parsed.Decls {
			fn, ok := declared.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !onceReadsID(fn.Body) {
				continue
			}
			for name := range onceSelected(fn.Type.Params) {
				handed[name] = true
			}
		}
	}
	return handed
}

func onceReadsID(body *ast.BlockStmt) bool {
	names := onceSelected(body)
	return names["GetClientRequestId"] || names["ClientRequestId"]
}

// onceSelected are the names after a point in what node says, such as Request in connect.Request.
func onceSelected(node ast.Node) map[string]bool {
	names := map[string]bool{}
	ast.Inspect(node, func(n ast.Node) bool {
		if selected, ok := n.(*ast.SelectorExpr); ok {
			names[selected.Sel.Name] = true
		}
		return true
	})
	return names
}
