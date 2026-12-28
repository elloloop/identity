package refusal

// Reasons a company's own sign-in is not saved or removed for, logged as MsgRPC.
const (
	ConnectionNotAllowed      Reason = "connection_not_allowed"
	ConnectionInvalid         Reason = "connection_invalid"
	ConnectionIssuerShared    Reason = "connection_issuer_shared"
	ConnectionSecretNeeded    Reason = "connection_secret_needed" //nolint:gosec // G101: a reason that names a refusal, not a credential.
	ConnectionDomainInvalid   Reason = "connection_domain_invalid"
	ConnectionTrierInvalid    Reason = "connection_trier_invalid"
	ConnectionUnreachable     Reason = "connection_unreachable"
	ConnectionMetadataInvalid Reason = "connection_metadata_invalid"
	ConnectionVersionStale    Reason = "connection_version_stale"
	ConnectionDraftWaits      Reason = "connection_draft_waits"
	ConnectionNotTried        Reason = "connection_not_tried"
	ConnectionLastWayIn       Reason = "connection_last_way_in"
	ConnectionNotFound        Reason = "connection_not_found"
)

// Reasons a proof through a company's own sign-in is refused for, logged as MsgRPC.
const (
	ConnectionOnlyTried         Reason = "connection_only_tried"
	ConnectionNotTheirAddress   Reason = "connection_not_their_address"
	ConnectionChanged           Reason = "connection_changed"
	ConnectionReturnNotAllowed  Reason = "connection_return_not_allowed"
	ConnectionAnswerMissing     Reason = "connection_answer_missing"
	ConnectionAnswerUnasked     Reason = "connection_answer_unasked"
	ConnectionAnswerInvalid     Reason = "connection_answer_invalid"
	ConnectionAnswerExpired     Reason = "connection_answer_expired"
	ConnectionOtherOrganisation Reason = "connection_other_organisation"
	ConnectionAddressUnusable   Reason = "connection_address_unusable"
	ConnectionOtherDomain       Reason = "connection_other_domain"
	ConnectionDeclined          Reason = "connection_declined"
	ConnectionBroken            Reason = "connection_broken"
)

func init() {
	catalog = append(catalog, []Entry{
		{ConnectionNotAllowed, MsgRPC, "The project does not let companies use a sign-in of their own."},
		{ConnectionInvalid, MsgRPC, "A setting of the company's sign-in is missing, malformed or contradicts another."},
		{ConnectionIssuerShared, MsgRPC, "The issuer serves many organisations and no claim ties the connection to one."},
		{ConnectionSecretNeeded, MsgRPC, "The issuer or the client changed, so the secret kept for the old one is not used."},
		{ConnectionDomainInvalid, MsgRPC, "The domain is not verified, stands for another, or is not the one the connection was made for."},
		{ConnectionTrierInvalid, MsgRPC, "Whoever is named to try the draft is not an active member of the company."},
		{ConnectionUnreachable, MsgRPC, "The provider's own description could not be read at the address given."},
		{ConnectionMetadataInvalid, MsgRPC, "The provider's SAML metadata names no usable provider, page or certificate."},
		{ConnectionVersionStale, MsgRPC, "Somebody changed the connection after the caller read it."},
		{ConnectionDraftWaits, MsgRPC, "The domain already has a draft that was not tried yet."},
		{ConnectionNotTried, MsgRPC, "A draft turns on only when somebody who may try it comes in through it."},
		{ConnectionLastWayIn, MsgRPC, "Somebody could enter the company no other way."},
		{ConnectionNotFound, MsgRPC, "The company has no such connection."},

		{ConnectionOnlyTried, MsgRPC, "The connection is a draft or off, and this is not somebody who may try it from their own session."},
		{ConnectionNotTheirAddress, MsgRPC, "The draft named an address that is not an active one of whoever tried it."},
		{ConnectionChanged, MsgRPC, "The connection was changed, turned off or removed after the sign-in began."},
		{ConnectionReturnNotAllowed, MsgRPC, "The app's address to come back to is not one the project allows."},
		{ConnectionAnswerMissing, MsgRPC, "The answer carries nothing from the company's page."},
		{ConnectionAnswerUnasked, MsgRPC, "The answer belongs to another attempt, another connection, or to none."},
		{ConnectionAnswerInvalid, MsgRPC, "The provider's answer is not signed as it must be, or does not say what it must."},
		{ConnectionAnswerExpired, MsgRPC, "The provider's answer is too old, or not valid yet."},
		{ConnectionOtherOrganisation, MsgRPC, "The answer comes from another organisation at the same issuer."},
		{ConnectionAddressUnusable, MsgRPC, "The provider named no address, more than one, or one it says it has not verified."},
		{ConnectionOtherDomain, MsgRPC, "The provider named an address on a domain the connection does not speak for."},
		{ConnectionDeclined, MsgRPC, "The person or the provider stopped the sign-in at the company's page."},
		{ConnectionBroken, MsgRPC, "The provider cannot be reached, refuses this server's credentials, or its certificate has run out."},
	}...)
}
