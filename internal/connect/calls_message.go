package connect

import (
	"context"

	"connectrpc.com/connect"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/store"
)

// messages is what the calls about senders, reports and help need. *message.Service serves it.
type messages interface {
	CheckSender(ctx context.Context, projectID string) (message.Sender, error)
	Undelivered(ctx context.Context, projectID, messageID, outcome, detail string) error
	ReportInvitation(ctx context.Context, token string) error
	AskHelp(ctx context.Context, address, reason string) error
	ListHelp(ctx context.Context, status, cursor string, limit int) (message.HelpPage, error)
	CloseHelp(ctx context.Context, id string, reject bool, notes string) (store.HelpRequest, error)
}

var _ messages = (*message.Service)(nil)

// messageCalls serves the calls about a project's sender, about mail that came back, about invitations nobody
// expected, and about help from an admin.
type messageCalls struct {
	messages messages
}

// CheckSender says whether mail may leave under the project's own address, and which records are missing.
func (c messageCalls) CheckSender(ctx context.Context, req *connect.Request[identitypb.CheckSenderRequest]) (*connect.Response[identitypb.CheckSenderResponse], error) {
	sender, err := c.messages.CheckSender(ctx, req.Msg.GetProjectId())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.CheckSenderResponse{Sender: senderToProto(sender)}), nil
}

// ReportDelivery takes the relay's word on what became of a message. The answer is the same for one nobody knows. The
// gate lets nobody in but a credential that reports for this project.
func (c messageCalls) ReportDelivery(ctx context.Context, req *connect.Request[identitypb.ReportDeliveryRequest]) (*connect.Response[identitypb.ReportDeliveryResponse], error) {
	err := c.messages.Undelivered(ctx, req.Msg.GetProjectId(), req.Msg.GetMessageId(), outcomeOf(req.Msg.GetOutcome()), req.Msg.GetDetail())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ReportDeliveryResponse{}), nil
}

// ReportInvitation takes the word of whoever got an invitation that they did not expect it. The answer is the same for a
// token nobody knows.
func (c messageCalls) ReportInvitation(ctx context.Context, req *connect.Request[identitypb.ReportInvitationRequest]) (*connect.Response[identitypb.ReportInvitationResponse], error) {
	if err := c.messages.ReportInvitation(ctx, req.Msg.GetToken()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ReportInvitationResponse{}), nil
}

// RequestAdminHelp takes a request of somebody who cannot sign in. The answer is the same whoever the address belongs to.
func (c messageCalls) RequestAdminHelp(ctx context.Context, req *connect.Request[identitypb.RequestAdminHelpRequest]) (*connect.Response[identitypb.RequestAdminHelpResponse], error) {
	if err := c.messages.AskHelp(ctx, req.Msg.GetEmail(), req.Msg.GetReason()); err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.RequestAdminHelpResponse{}), nil
}

// ListHelpRequests lists the project's requests for help.
func (c messageCalls) ListHelpRequests(ctx context.Context, req *connect.Request[identitypb.ListHelpRequestsRequest]) (*connect.Response[identitypb.ListHelpRequestsResponse], error) {
	page, err := c.messages.ListHelp(ctx, helpStatusOf(req.Msg.GetStatusFilter()), req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, err
	}
	requests := make([]*identitypb.AdminHelpRequest, len(page.Requests))
	for i, request := range page.Requests {
		requests[i] = helpToProto(request)
	}
	return connect.NewResponse(&identitypb.ListHelpRequestsResponse{
		Requests: requests, NextCursor: page.Next, PendingCount: intToProtoInt32(page.Pending),
	}), nil
}

// ResolveHelpRequest ends a request for help.
func (c messageCalls) ResolveHelpRequest(ctx context.Context, req *connect.Request[identitypb.ResolveHelpRequestRequest]) (*connect.Response[identitypb.ResolveHelpRequestResponse], error) {
	request, err := c.messages.CloseHelp(ctx, req.Msg.GetRequestId(), req.Msg.GetReject(), req.Msg.GetResolutionNotes())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&identitypb.ResolveHelpRequestResponse{Request: helpToProto(request)}), nil
}
