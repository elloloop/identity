package refusal

// Reasons a message is not sent, and a call about messages, senders, invitations and help is refused, logged as MsgRPC.
const (
	MailNotSetUp        Reason = "mail_not_set_up"
	TextNotSetUp        Reason = "text_not_set_up"
	AddressUnreachable  Reason = "address_unreachable"
	RelayRefused        Reason = "relay_refused"
	DeliveryReport      Reason = "delivery_report_invalid"
	SenderLookupFailed  Reason = "sender_lookup_failed"
	InvitationTokenNone Reason = "invitation_token_missing"
	InvitationUnwanted  Reason = "invitation_unwanted"
	InvitationsHeld     Reason = "invitations_held"
	HelpAddressInvalid  Reason = "help_address_invalid"
	HelpStatusInvalid   Reason = "help_status_invalid"
	HelpCursorInvalid   Reason = "help_cursor_invalid"
	HelpRequestUnknown  Reason = "help_request_unknown"
	HelpRequestClosed   Reason = "help_request_closed"
)

func init() {
	catalog = append(catalog, []Entry{
		{MailNotSetUp, MsgRPC, "The project has no relay, or no address it may send mail under."},
		{TextNotSetUp, MsgRPC, "The project has no channel that takes texts to a phone."},
		{AddressUnreachable, MsgRPC, "Mail to the address came back, so none is sent there for a while."},
		{RelayRefused, MsgRPC, "The relay, or every channel to a phone, did not take a message somebody waits for."},
		{DeliveryReport, MsgRPC, "A report of the relay names no message, or no outcome."},
		{SenderLookupFailed, MsgRPC, "The records of a sender's domain could not be looked up just now."},
		{InvitationTokenNone, MsgRPC, "A report of an unexpected invitation carries no token."},
		{InvitationUnwanted, MsgRPC, "Whoever reads the address reported an invitation of this company in the last 30 days."},
		{InvitationsHeld, MsgRPC, "So many of the company's invitations were reported that it sends none for now."},
		{HelpAddressInvalid, MsgRPC, "A request for help names no address."},
		{HelpStatusInvalid, MsgRPC, "The state to list requests for help by is not one of theirs."},
		{HelpCursorInvalid, MsgRPC, "The cursor of a list of requests for help is not one this service gave."},
		{HelpRequestUnknown, MsgRPC, "The project has no such request for help."},
		{HelpRequestClosed, MsgRPC, "The request for help was closed already."},
	}...)
}
