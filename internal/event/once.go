package event

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// longestRequestID is how many bytes the id of a request may have, as the contract says.
const longestRequestID = 128

// Once runs do in a transaction, once for each requestID of a caller and a call, and gives a repeat the first result.
//
// The row of the request is the first statement of that transaction. So of two at once the second waits there until the
// first ended, and then finds its row. An error of do undoes the row with everything else, so the same id may be sent
// again: a refusal is no result, and is not kept. The row lives as long as the project keeps requests, and after that
// the id is new.
//
// result points at what do fills in, and is kept for all that time: see keepable for what it may be.
func (s *Service) Once(ctx context.Context, requestID string, request proto.Message, result any, do func(ctx context.Context) error) error {
	if requestID == "" {
		return s.db.InTx(ctx, do)
	}
	if !fitsRequestID(requestID) {
		return identity.Refuse(connect.CodeInvalidArgument, refusal.RequestIDInvalid,
			"client_request_id: at most 128 bytes, and no control character")
	}
	caller := identity.CallerOf(ctx)
	if caller.UserID == "" && caller.Credential == "" { // The rows of everybody without an account would be one person's.
		return errors.New("event: a request id of a caller who is nobody")
	}
	digest, err := digestOf(request)
	if err != nil {
		return err
	}
	row := store.ClientRequest{
		ProjectID: identity.ProjectOf(ctx).ID, UserID: caller.By(), Procedure: caller.Procedure,
		ClientRequestID: requestID, RequestDigest: digest, CreatedAtMs: s.now(),
	}
	repeated := false
	err = s.db.InTx(ctx, func(ctx context.Context) error {
		repeated = false
		for {
			first, err := s.requests.Begin(ctx, row)
			if err != nil {
				return fmt.Errorf("beginning a request: %w", err)
			}
			if first {
				return s.runFirst(ctx, row, result, do)
			}
			kept, err := s.requests.Get(ctx, row.UserID, row.Procedure, requestID)
			if err != nil {
				return fmt.Errorf("reading a request: %w", err)
			}
			if kept == nil { // The sweep took it between the two statements, so the id is new.
				continue
			}
			if kept.RequestDigest != digest {
				return identity.Refuse(connect.CodeAlreadyExists, refusal.RequestIDReused,
					"client_request_id was used for another request")
			}
			repeated = true
			return fill(*kept, result)
		}
	})
	if err == nil && repeated {
		observability.LoggerFor(ctx, s.log).Info("request_repeated",
			zap.String("project_id", row.ProjectID), zap.String("procedure", row.Procedure), zap.String("caller", row.UserID))
	}
	return err
}

// runFirst runs do for a request that was just begun, and keeps its result.
func (s *Service) runFirst(ctx context.Context, row store.ClientRequest, result any, do func(ctx context.Context) error) error {
	if err := do(ctx); err != nil {
		return err
	}
	id, kept, err := keepable(result)
	if err != nil {
		return err
	}
	row.ResultID, row.Result = id, kept
	if err := s.requests.Finish(ctx, row); err != nil {
		return fmt.Errorf("keeping the result of a request: %w", err)
	}
	return nil
}

// fitsRequestID says whether a request id may be kept. It is compared as it was sent: upper and lower case differ.
func fitsRequestID(id string) bool {
	return len(id) <= longestRequestID && utf8.ValidString(id) && !strings.ContainsFunc(id, unicode.IsControl)
}

// noResult is what a row keeps of a result that is an id alone.
const noResult = "{}"

// keepable turns the result of a call into what its row keeps: of a *string the id, and an empty object, and of a
// pointer to anything else its JSON. Nil is a call without a result.
//
// What is kept can be read by whoever reads the table, so a caller puts no secret and no code into its result. A field
// that may hold one, which secretIn finds, is a fault: the first test that runs the call sees it.
func keepable(result any) (id string, kept []byte, err error) {
	if result == nil {
		return "", nil, nil
	}
	to := reflect.ValueOf(result)
	if to.Kind() != reflect.Pointer || to.IsNil() {
		return "", nil, noPointer(result)
	}
	switch result := result.(type) {
	case *string:
		return *result, []byte(noResult), nil
	case proto.Message:
		if field := secretInMessage(result.ProtoReflect().Descriptor(), map[protoreflect.FullName]bool{}); field != "" {
			return "", nil, mayNotKeep(result, field)
		}
		kept, err = protojson.Marshal(result)
	default:
		if field := secretIn(to.Type().Elem(), map[reflect.Type]bool{}); field != "" {
			return "", nil, mayNotKeep(result, field)
		}
		kept, err = json.Marshal(result)
	}
	if err != nil {
		return "", nil, fmt.Errorf("writing the result of a call to run once: %w", err)
	}
	return "", kept, nil
}

func mayNotKeep(result any, field string) error {
	return fmt.Errorf("event: the result %T of a call to run once may hold a secret in %s, and would be kept", result, field)
}

// secretWords are in the name of a field that nothing may keep.
var secretWords = []string{"secret", "password", "token", "link"}

func namesSecret(names ...string) bool {
	for _, name := range names {
		for _, word := range secretWords {
			if strings.Contains(strings.ToLower(name), word) {
				return true
			}
		}
	}
	return false
}

// secretIn returns the name of a field of t, or of a type in it, that may hold a secret, and "" where none does: one
// with such a word in its name, unless it is a number or a yes or no, one of bytes, and one that can hold anything.
// A field that is not in the JSON is not kept, and does not count. seen are the types that were looked at.
func secretIn(t reflect.Type, seen map[reflect.Type]bool) string {
	if seen[t] {
		return ""
	}
	seen[t] = true
	switch t.Kind() {
	case reflect.Interface:
		return t.String()
	case reflect.Slice, reflect.Array, reflect.Pointer, reflect.Map:
		if t.Elem().Kind() == reflect.Uint8 && t.Kind() != reflect.Pointer {
			return t.String()
		}
		return secretIn(t.Elem(), seen)
	case reflect.Struct:
		for field := range t.Fields() {
			tag := field.Tag.Get("json")
			if tag == "-" || !field.IsExported() && !field.Anonymous {
				continue
			}
			name, _, _ := strings.Cut(tag, ",")
			if namesSecret(field.Name, name) && !counts(field.Type) {
				return t.String() + "." + field.Name
			}
			if in := secretIn(field.Type, seen); in != "" {
				return in
			}
		}
	}
	return ""
}

// counts says whether a value of t is a number or a yes or no, or some of them, and so no secret by its name alone.
func counts(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
		t = t.Elem()
	}
	return t.Kind() >= reflect.Bool && t.Kind() <= reflect.Complex128
}

// secretInMessage is secretIn for a message of the contract.
func secretInMessage(m protoreflect.MessageDescriptor, seen map[protoreflect.FullName]bool) string {
	if seen[m.FullName()] {
		return ""
	}
	seen[m.FullName()] = true
	for i := range m.Fields().Len() {
		field := m.Fields().Get(i)
		value := field
		if field.IsMap() {
			value = field.MapValue()
		}
		holdsText := value.Kind() == protoreflect.StringKind || value.Message() != nil
		if value.Kind() == protoreflect.BytesKind || holdsText && namesSecret(string(field.Name())) {
			return string(field.FullName())
		}
		if value.Message() != nil {
			if in := secretInMessage(value.Message(), seen); in != "" {
				return in
			}
		}
	}
	return ""
}

// fill reads a kept result back into result, which has the type it was kept from. A field the row has and the type has
// not is passed over, as a newer server may have written it.
func fill(row store.ClientRequest, result any) error {
	if result == nil {
		return nil
	}
	to := reflect.ValueOf(result)
	if to.Kind() != reflect.Pointer || to.IsNil() {
		return noPointer(result)
	}
	if id, ok := result.(*string); ok {
		if string(row.Result) != noResult {
			return otherKind(result)
		}
		*id = row.ResultID
		return nil
	}
	if row.ResultID != "" {
		return otherKind(result)
	}
	var err error
	if message, ok := result.(proto.Message); ok {
		err = protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(row.Result, message)
	} else {
		fresh := reflect.New(to.Type().Elem()) // what result held before is no part of the answer
		if err = json.Unmarshal(row.Result, fresh.Interface()); err == nil {
			to.Elem().Set(fresh.Elem())
		}
	}
	if err != nil { // Its text may quote what was kept.
		return otherKind(result)
	}
	return nil
}

func noPointer(result any) error {
	return fmt.Errorf("event: the result of a call to run once is a %T, and no pointer to one", result)
}

func otherKind(result any) error {
	return fmt.Errorf("event: the result that was kept of a request is no %T", result)
}
