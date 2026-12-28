package event

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// leftOut are the fields of a request that its digest does not see, wherever they are in it: the request's own id, each
// proof that the caller is there, which differs in a repeat, and every secret. So a repeat with a new step-up is the
// same request, and no table holds anything a password could be tried against.
var leftOut = map[protoreflect.Name]bool{
	"client_request_id": true,
	"step_up_password":  true,
	"step_up_passkey":   true,
	"password":          true,
	"client_secret":     true,
	"secret":            true,
	"proof_id":          true,
	"enrolment_token":   true,
	"new_password":      true,
	"current_password":  true,
}

// digestOf returns what tells one request from another, and changes nothing of request.
//
// A field this server does not know is part of it, so two requests that differ only there are not taken for one. A new
// version of the library may write the same request another way: a repeat over such an upgrade is refused as another
// request, and runs nothing twice.
func digestOf(request proto.Message) (string, error) {
	if request == nil || !request.ProtoReflect().IsValid() {
		return "", errors.New("event: a call to run once has no request")
	}
	asked := proto.Clone(request)
	leaveOut(asked.ProtoReflect())
	written, err := proto.MarshalOptions{Deterministic: true}.Marshal(asked)
	if err != nil {
		return "", fmt.Errorf("writing the request: %w", err)
	}
	sum := sha256.Sum256(written)
	return hex.EncodeToString(sum[:]), nil
}

// leaveOut clears the fields of leftOut in m and in every message in it.
func leaveOut(m protoreflect.Message) {
	m.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		switch {
		case leftOut[field.Name()]:
			m.Clear(field)
		case field.IsMap():
			if field.MapValue().Message() != nil {
				value.Map().Range(func(_ protoreflect.MapKey, in protoreflect.Value) bool {
					leaveOut(in.Message())
					return true
				})
			}
		case field.Message() == nil:
		case field.IsList():
			for i := range value.List().Len() {
				leaveOut(value.List().Get(i).Message())
			}
		default:
			leaveOut(value.Message())
		}
		return true
	})
}
