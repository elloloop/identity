package refusal

// Reasons a non-human identity is not made, changed, brought into a company or given a key, logged as MsgRPC.
const (
	NonHumanOff             Reason = "non_human_off"
	NonHumanConsoleOff      Reason = "non_human_console_off"
	NonHumanInvalid         Reason = "non_human_invalid"
	NonHumanNetworksInvalid Reason = "non_human_networks_invalid"
	NonHumanAdminsOnly      Reason = "non_human_admins_only"
	NonHumanOwnerUnfit      Reason = "non_human_owner_unfit"
	NonHumanLimit           Reason = "non_human_limit"
	NonHumanRequestReused   Reason = "non_human_request_reused"
	NonHumanReceiptEnded    Reason = "non_human_receipt_ended"
	NonHumanCompanysOwn     Reason = "non_human_companys_own"
	NonHumanNotActive       Reason = "non_human_not_active"
	NonHumanNotSuspended    Reason = "non_human_not_suspended"
	NonHumanSuspendedAbove  Reason = "non_human_suspended_above"
	NonHumanRemoved         Reason = "non_human_removed"
	NonHumanEnrolAgain      Reason = "non_human_enrol_again"
	NonHumanEnrolTwoSteps   Reason = "non_human_enrol_two_steps"
)

// Reasons a key of a non-human identity does not enter a company, logged as MsgRPC. Whoever holds the key is told only
// that it was refused: these are for the company's audit list and the log.
const (
	NonHumanCompanyMissing Reason = "non_human_company_missing"
	NonHumanNetwork        Reason = "non_human_network"
	NonHumanKeyOld         Reason = "non_human_key_old" //nolint:gosec // G101: a reason that names a refusal, not a credential.
	NonHumanAdderOut       Reason = "non_human_adder_out"
	NonHumanOwnerOut       Reason = "non_human_owner_out"
	NonHumanOwnerAway      Reason = "non_human_owner_away"
)

func init() {
	catalog = append(catalog, []Entry{
		{NonHumanOff, MsgRPC, "Non-human identities are switched off on this server."},
		{NonHumanConsoleOff, MsgRPC, "The console may not do this to a project's non-human identities."},
		{NonHumanInvalid, MsgRPC, "A field of the request is missing or cannot be read. The answer names it."},
		{NonHumanNetworksInvalid, MsgRPC, "The list of allowed networks has an entry that is no network, or is too long."},
		{NonHumanAdminsOnly, MsgRPC, "The project lets only its admins make non-human identities, or the caller is a guest."},
		{NonHumanOwnerUnfit, MsgRPC, "The account named as owner is not there, or may not own a non-human identity."},
		{NonHumanLimit, MsgRPC, "The owner has as many non-human identities as the project allows."},
		{NonHumanRequestReused, MsgRPC, "The request id was used before for another non-human identity."},
		{NonHumanReceiptEnded, MsgRPC, "The request was carried out before, and what it made has changed hands, was suspended or is gone."},
		{NonHumanCompanysOwn, MsgRPC, "The identity is a company's own, and this is not done with one."},
		{NonHumanNotActive, MsgRPC, "The non-human identity is not active."},
		{NonHumanNotSuspended, MsgRPC, "The non-human identity is active already."},
		{NonHumanSuspendedAbove, MsgRPC, "Somebody above the caller suspended the non-human identity."},
		{NonHumanRemoved, MsgRPC, "The company removed the identity, and the caller is not one who may let it in again."},
		{NonHumanEnrolAgain, MsgRPC, "The caller signed in too long ago to add a key."},
		{NonHumanEnrolTwoSteps, MsgRPC, "The caller signed in with one step, and adding a key takes two."},

		{NonHumanCompanyMissing, MsgRPC, "The identity is a company's own, and the assertion names no company."},
		{NonHumanNetwork, MsgRPC, "The company does not take non-human identities from the caller's network."},
		{NonHumanKeyOld, MsgRPC, "The key was first added longer ago than the company or the project allows."},
		{NonHumanAdderOut, MsgRPC, "Whoever first added the key does not manage the company's identities now."},
		{NonHumanOwnerOut, MsgRPC, "The identity's owner has a place in the company that is not active."},
		{NonHumanOwnerAway, MsgRPC, "The identity's owner was not in the company lately enough for its rule."},
	}...)
}
