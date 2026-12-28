package connect

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// Answer turns what a part of the service returned into what the contract answers. ctx says who called, so the steps
// of a refusal are shown to the right person.
func (e *Edge) Answer(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	// Only an error that is an answer itself is one. Another service's, inside an error of ours, says what that service
	// thought of us.
	if made, ok := err.(*connect.Error); ok { //nolint:errorlint // One that is wrapped must not be found.
		cause := made.Unwrap()
		if made.Code() != connect.CodeInternal || cause == nil {
			return made
		}
		// An older part answers what it does not know with the error itself. Its words are for the log.
		err = cause
	}
	var refused *identity.Refusal
	switch {
	case errors.As(err, &refused):
		return e.refuse(ctx, refused)
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, errors.New("the call was given up"))
	case store.Passing(err):
		return e.fault(ctx, connect.CodeUnavailable, "the service cannot do this right now; try again in a moment", err)
	case errors.Is(err, context.DeadlineExceeded):
		return connect.NewError(connect.CodeDeadlineExceeded, errors.New("the call took too long"))
	default:
		return e.fault(ctx, connect.CodeInternal, "internal error", err)
	}
}

// refuse answers a refusal, with the steps that would have it pass, and writes the one line that says who was refused
// what, and why. Where the steps cannot be made, that is the answer: left out, they would leave the person before a
// wall.
func (e *Edge) refuse(ctx context.Context, r *identity.Refusal) error {
	caller := identity.CallerOf(ctx)
	var steps []identity.Step
	if len(r.Missing) > 0 {
		whose := r.OfUserID
		if whose == "" {
			whose = caller.UserID
		}
		var err error
		if steps, err = e.offers.Steps(ctx, whose, r.Missing); err != nil {
			var over *identity.Refusal
			if errors.As(err, &over) { // The session ended while the call ran, and that has no steps.
				return e.refuse(ctx, over.Until(nil))
			}
			return e.Answer(ctx, fmt.Errorf("reading the steps a refusal offers: %w", err))
		}
	}
	answer, err := refusedError(r, steps)
	if err != nil {
		return e.Answer(ctx, err)
	}
	whom := r.Whom
	if whom == (identity.Whom{}) {
		whom = identity.Whom{UserID: caller.UserID, TenantID: caller.Claims.Tenant, SID: caller.SID}
	}
	e.logRefused(ctx, caller.Procedure, whom, r.Reason)
	observability.SetRefusal(ctx, r.Code.String(), string(r.Reason))
	return answer
}

// logRefused writes the one line about a refusal. One for the caller's token has its own already, from whoever looked at
// the token.
func (e *Edge) logRefused(ctx context.Context, procedure string, whom identity.Whom, reason refusal.Reason) {
	message := refusal.Message(reason)
	fields := []zap.Field{
		zap.String("procedure", procedure), refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.TenantID(whom.TenantID),
		refusal.UserID(whom.UserID), refusal.SessionID(whom.SID), zap.String("why", whom.Why),
	}
	if message == refusal.MsgAuth {
		if o := observability.OutcomeFromContext(ctx); o != nil && o.Snapshot().RefusalCode == string(reason) {
			return
		}
		fields = append(fields, refusal.Path("/"+identityv1connect.IdentityServiceName+"/"+procedure))
	}
	refusal.Log(ctx, e.log, message, reason, fields...)
}

// fault answers a call this server could not serve. The cause is one line of the log, and say is all the caller learns.
func (e *Edge) fault(ctx context.Context, code connect.Code, say string, cause error) error {
	observability.LoggerFor(ctx, e.log).Error("request_error", zap.String("procedure", identity.CallerOf(ctx).Procedure),
		zap.String("project_id", identity.ProjectOf(ctx).ID), zap.NamedError("cause", cause))
	observability.MarkFaultLogged(ctx, code.String(), cause)
	return connect.NewError(code, errors.New(say))
}

// refusedError is a refusal as the contract writes it. A detail that cannot be written is a fault of this server.
func refusedError(r *identity.Refusal, steps []identity.Step) (*connect.Error, error) {
	answer := connect.NewError(r.Code, errors.New(r.Say))
	said := r.Detail
	if len(r.Missing) > 0 {
		var err error
		if said, err = withSteps(r.Detail, stepsProto(steps)); err != nil {
			return nil, err
		}
	}
	if said == nil {
		return answer, nil
	}
	detail, err := connect.NewErrorDetail(said)
	if err != nil {
		return nil, fmt.Errorf("writing the detail of a refusal: %w", err)
	}
	answer.AddDetail(detail)
	return answer, nil
}

// withSteps puts steps into the detail that has a field for them, or into MoreProofNeededDetails where there is no
// detail. A step without an option there says that what is missing is something this person has no way to prove. The
// detail given is left as it was, and one that brought its own steps keeps them.
//
// A detail with no room for the steps there are is a fault: one answer has one detail, and a client that reads the
// first would miss the other.
func withSteps(detail proto.Message, steps []*identitypb.ProofStep) (proto.Message, error) {
	if detail == nil {
		return &identitypb.MoreProofNeededDetails{Steps: steps}, nil
	}
	field := stepsField(detail.ProtoReflect().Descriptor())
	switch {
	case field == nil && len(steps) > 0:
		return nil, fmt.Errorf("a refusal has steps to say, and %s has no room for them", detail.ProtoReflect().Descriptor().FullName())
	case field == nil || detail.ProtoReflect().Get(field).List().Len() > 0:
		return detail, nil
	}
	with := proto.Clone(detail)
	list := with.ProtoReflect().Mutable(field).List()
	for _, step := range steps {
		list.Append(protoreflect.ValueOfMessage(step.ProtoReflect()))
	}
	return with, nil
}

// stepsField is the field of a detail that lists steps, or nil.
func stepsField(detail protoreflect.MessageDescriptor) protoreflect.FieldDescriptor {
	field := detail.Fields().ByName("steps")
	if field == nil || !field.IsList() || field.Message() == nil {
		return nil
	}
	if field.Message().FullName() != (&identitypb.ProofStep{}).ProtoReflect().Descriptor().FullName() {
		return nil
	}
	return field
}

// stepsProto is what still has to be proved, as the contract writes it. A step with no option stays, empty: without it
// a page would ask for the others in vain.
func stepsProto(steps []identity.Step) []*identitypb.ProofStep {
	said := make([]*identitypb.ProofStep, len(steps))
	for i, step := range steps {
		said[i] = &identitypb.ProofStep{AnyOf: make([]*identitypb.WayOption, len(step))}
		for j, option := range step {
			said[i].AnyOf[j] = wayOptionProto(option)
		}
	}
	return said
}
