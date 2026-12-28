package refusal

// Reasons a session is not opened, renewed, listed, ended or let into a tenant, logged as MsgRPC. An app is told only
// that a session is over, never why; the line in the log says it.
const (
	SessionOver          Reason = "session_over"
	SessionUnknown       Reason = "session_unknown"
	SessionTenantInvalid Reason = "session_tenant_invalid"
	SessionNotNamed      Reason = "session_not_named"
	SessionEndsNeedProof Reason = "session_ends_need_proof"
	SessionNotSigned     Reason = "session_not_signed"
	EntryMoreProof       Reason = "entry_more_proof"
	EntryAddressGone     Reason = "entry_address_gone"
	EntryEnded           Reason = "entry_ended"
	EntryNetwork         Reason = "entry_network"
	EntryPastRule        Reason = "entry_past_rule"
	QRLoginNotNamed      Reason = "qr_login_not_named"
	QRLoginUnknown       Reason = "qr_login_unknown"
	QRLoginExpired       Reason = "qr_login_expired"
	QRLoginNotPending    Reason = "qr_login_not_pending"
	QRLoginNumberWrong   Reason = "qr_login_number_wrong"
	QRLoginNotSetUp      Reason = "qr_login_not_set_up"
	QRLoginInHold        Reason = "qr_login_in_hold"
)

func init() {
	catalog = append(catalog, []Entry{
		{SessionOver, MsgRPC, "The session of the refresh token has ended. The line says for what reason, and the caller is not told."},
		{SessionUnknown, MsgRPC, "The caller has no live session with that id."},
		{SessionTenantInvalid, MsgRPC, "The tenant id a renewal names is not the shape of one, so the refresh token was not read."},
		{SessionNotNamed, MsgRPC, "The call ends one session and named none."},
		{SessionEndsNeedProof, MsgRPC, "Ending every session asks for the password, or for a recent way of the person's own where they have none."},
		{SessionNotSigned, MsgRPC, "The key that signs access tokens could not be reached, so nothing was used or written. The line before it has the cause."},
		{EntryMoreProof, MsgRPC, "The tenant's rule asks for more than the session proved. The refresh token was kept."},
		{EntryAddressGone, MsgRPC, "The address the person belongs to the tenant by was taken back or is suspended. The refresh token was kept."},
		{EntryEnded, MsgRPC, "The place in the tenant had an end, and it passed. The refresh token was kept."},
		{EntryNetwork, MsgRPC, "The tenant's rule takes people only from networks this call did not come from. The refresh token was kept."},
		{EntryPastRule, MsgRPC, "Somebody asked to come in past the tenant's rule whom the rule does not name, who is no active owner, or who has no two steps of their own."},
		{QRLoginNotNamed, MsgRPC, "The call names no QR sign-in."},
		{QRLoginUnknown, MsgRPC, "No QR sign-in of this project has that id."},
		{QRLoginExpired, MsgRPC, "The QR sign-in ran out before it was decided."},
		{QRLoginNotPending, MsgRPC, "The QR sign-in was decided already."},
		{QRLoginNumberWrong, MsgRPC, "The number typed is not the one the new device shows. The QR sign-in is over."},
		{QRLoginNotSetUp, MsgRPC, "The project has no page a QR code could open."},
		{QRLoginInHold, MsgRPC, "A session that got the account back approved a QR sign-in before its hold was over."},
	}...)
}
