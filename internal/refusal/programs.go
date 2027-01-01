package refusal

// Reasons a request of a program is not taken, shown or answered for, logged as MsgRPC.
const (
	ProgramsOff            Reason = "programs_off"
	ProgramUnknown         Reason = "program_unknown"
	ProgramNotLet          Reason = "program_not_let"
	ProgramNeedsAdmin      Reason = "program_needs_admin"
	ProgramNeedsProof      Reason = "program_needs_proof"
	ProgramRequestUnknown  Reason = "program_request_unknown"
	ProgramRequestChanged  Reason = "program_request_changed"
	ProgramRequestAnswered Reason = "program_request_answered"
	ProgramsWaiting        Reason = "programs_waiting"
	ProgramsAskTooOften    Reason = "programs_ask_too_often"
	ProgramScopesInvalid   Reason = "program_scopes_invalid"
	ProgramActorUnknown    Reason = "program_actor_unknown"
	ProgramEndInvalid      Reason = "program_end_invalid"
	ProgramGrantsTooMany   Reason = "program_grants_too_many"
	ProgramNoteInvalid     Reason = "program_note_invalid"
	ProgramAskNotNeeded    Reason = "program_ask_not_needed"
	ProgramCodeWrong       Reason = "program_code_wrong"
	ProgramCodeTries       Reason = "program_code_tries"
)

// Reasons what a program says of itself is not taken for, logged as MsgRPC.
const (
	ProgramAddressInvalid       Reason = "program_address_invalid"
	ProgramDocumentInvalid      Reason = "program_document_invalid"
	ProgramSilent               Reason = "program_silent"
	ProgramRedirectInvalid      Reason = "program_redirect_invalid"
	ProgramAnswerNotHere        Reason = "program_answer_not_here"
	ProgramRegistrationOff      Reason = "program_registration_off"
	ProgramRegistrationInvalid  Reason = "program_registration_invalid"
	ProgramRegistrationsTooMany Reason = "program_registrations_too_many"
)

// Reasons an address that programs and services call answers with an error for, logged as MsgRPC.
const (
	ProgramAskInvalid     Reason = "program_ask_invalid"
	ProgramAnswerInvalid  Reason = "program_answer_invalid"
	ProgramServiceInvalid Reason = "program_service_invalid"
	ProgramScopeUnknown   Reason = "program_scope_unknown"
	ProgramGrantUnknown   Reason = "program_grant_unknown"
	ProgramProofWrong     Reason = "program_proof_wrong"
	ProgramTradeInvalid   Reason = "program_trade_invalid"
	ProgramCodeDead       Reason = "program_code_dead"
	ProgramCodeReused     Reason = "program_code_reused"
	ProgramRenewalDead    Reason = "program_renewal_dead"
	ProgramRenewalReused  Reason = "program_renewal_reused"
	ProgramCodeWaits      Reason = "program_code_waits"
	ProgramCodeTooSoon    Reason = "program_code_too_soon"
	ProgramCodeDenied     Reason = "program_code_denied"
	ProgramCodeOver       Reason = "program_code_over"
	ProgramGrantTypeOff   Reason = "program_grant_type_off"
	ServiceSecretWrong    Reason = "service_secret_wrong" //nolint:gosec // G101: a reason that names a refusal, not a credential.
)

// Reasons programs, words on them and services are not changed for by the people who look after them, logged as MsgRPC.
const (
	ProgramWhichMissing     Reason = "program_which_missing"
	ProgramReasonMissing    Reason = "program_reason_missing"
	ProgramWordInvalid      Reason = "program_word_invalid"
	ProgramWordNotByName    Reason = "program_word_not_by_name"
	ProgramWordStale        Reason = "program_word_stale"
	ProgramMarkInvalid      Reason = "program_mark_invalid"
	ProgramCursorInvalid    Reason = "program_cursor_invalid"
	ProgramTokenOff         Reason = "program_token_off"          //nolint:gosec // G101: a reason that names a refusal, not a credential.
	ProgramTokenNameInvalid Reason = "program_token_name_invalid" //nolint:gosec // G101: a reason that names a refusal, not a credential.
	ServiceUnknown          Reason = "service_unknown"
	ServiceInvalid          Reason = "service_invalid"
	ServiceTaken            Reason = "service_taken"
	ServicesTooMany         Reason = "services_too_many"
	ServiceRevisionStale    Reason = "service_revision_stale"
	ServiceResourceInvalid  Reason = "service_resource_invalid"
)

func init() {
	catalog = append(catalog, []Entry{
		{ProgramsOff, MsgRPC, "The project lets no program act for its people."},
		{ProgramUnknown, MsgRPC, "No such program. One of another project, and an app that acts for nobody, are answered alike."},
		{ProgramNotLet, MsgRPC, "The program may not act there: the project, the company, its rule or the account says no."},
		{ProgramNeedsAdmin, MsgRPC, "The company takes only programs that its admins allowed, and they have not said so of this one."},
		{ProgramNeedsProof, MsgRPC, "The person has to prove more before a program may act there; the details name the steps."},
		{ProgramRequestUnknown, MsgRPC, "The request is unknown, ran out, or was opened by another account first."},
		{ProgramRequestChanged, MsgRPC, "The request, or what may be allowed there, changed after the page read it."},
		{ProgramRequestAnswered, MsgRPC, "The request was answered already in another way, or its answer was traded."},
		{ProgramsWaiting, MsgRPC, "As many requests from the network wait for an answer as may."},
		{ProgramsAskTooOften, MsgRPC, "The network asked too often within the last minute."},
		{ProgramScopesInvalid, MsgRPC, "The answer names no scope, or one that the request does not offer in that place."},
		{ProgramActorUnknown, MsgRPC, "No such non-human identity of the caller, or it may not act there."},
		{ProgramEndInvalid, MsgRPC, "The moment a grant should end has passed already."},
		{ProgramGrantsTooMany, MsgRPC, "The person has as many live grants as the project lets one have."},
		{ProgramNoteInvalid, MsgRPC, "A note or a reason is too long, or holds characters that cannot be shown."},
		{ProgramAskNotNeeded, MsgRPC, "The company need not be asked: the program may act there already, or no admin could allow it."},
		{ProgramCodeWrong, MsgRPC, "No request waits under the code that was typed."},
		{ProgramCodeTries, MsgRPC, "This account typed too many codes within the last minute, or its network did."},

		{ProgramAddressInvalid, MsgRPC, "The client id is an address that no program can be known by."},
		{ProgramDocumentInvalid, MsgRPC, "The program's address serves no document that says who it is."},
		{ProgramSilent, MsgRPC, "The host of the program's address does not answer, and nothing read before counts any more."},
		{ProgramRedirectInvalid, MsgRPC, "The program never named the address its answer should go to, or named none where it has several."},
		{ProgramAnswerNotHere, MsgRPC, "A program that registered itself asks for its answer at a web address, and the project does not send it there."},
		{ProgramRegistrationOff, MsgRPC, "The project takes no program that registers itself."},
		{ProgramRegistrationInvalid, MsgRPC, "What a program sent to register itself is malformed, too long or names an address no answer goes to."},
		{ProgramRegistrationsTooMany, MsgRPC, "The network registered as many programs as it may within an hour, or the project keeps too many unused ones."},

		{ProgramAskInvalid, MsgRPC, "The request has no S256 challenge, another response type than code, or a state that is too long."},
		{ProgramAnswerInvalid, MsgRPC, "A parameter comes twice, is malformed or is missing."},
		{ProgramServiceInvalid, MsgRPC, "The request names no service of the project, several at once, or none where there are several."},
		{ProgramScopeUnknown, MsgRPC, "None of the scopes asked for is one the service has and the program may ask for."},
		{ProgramGrantUnknown, MsgRPC, "No such live grant of the caller, or of the company or project they look after."},
		{ProgramProofWrong, MsgRPC, "The program did not show who it is: no such program, a wrong secret, or a signed word that proves nothing."},
		{ProgramTradeInvalid, MsgRPC, "The redirect or the verifier is not that of the request the code belongs to."},
		{ProgramCodeDead, MsgRPC, "The code is unknown, ran out, or belongs to another program."},
		{ProgramCodeReused, MsgRPC, "The code was traded before; the grant it made is ended."},
		{ProgramRenewalDead, MsgRPC, "The refresh token is unknown, ran out, belongs to another program, or its grant is over."},
		{ProgramRenewalReused, MsgRPC, "A used refresh token came again and may be a copy, so its grant is ended."},
		{ProgramCodeWaits, MsgRPC, "Nobody answered the request of the program yet."},
		{ProgramCodeTooSoon, MsgRPC, "The program asked again sooner than it was told to."},
		{ProgramCodeDenied, MsgRPC, "The person said no."},
		{ProgramCodeOver, MsgRPC, "The code the program shows ran out."},
		{ProgramGrantTypeOff, MsgRPC, "The kind of grant is none that is taken here, or the project has it turned off."},
		{ServiceSecretWrong, MsgRPC, "No such service, or not its secret."},

		{ProgramWhichMissing, MsgRPC, "The call does not say which grants to end."},
		{ProgramReasonMissing, MsgRPC, "The call needs a reason, as the people it touches are told it."},
		{ProgramWordInvalid, MsgRPC, "The word is none that can be said here, or names a reach, a name or a mark that does not go with it."},
		{ProgramWordNotByName, MsgRPC, "The program registered itself, so its id is a new one each time and nothing said of it would last."},
		{ProgramWordStale, MsgRPC, "Somebody changed the word on the program after the caller read it."},
		{ProgramMarkInvalid, MsgRPC, "The mark is not on a host the project names for marks."},
		{ProgramCursorInvalid, MsgRPC, "The cursor is none of this list."},
		{ProgramTokenOff, MsgRPC, "The project or the company lets nobody make tokens by hand."},
		{ProgramTokenNameInvalid, MsgRPC, "The name of a token is missing, too long, or holds characters that cannot be shown."},
		{ServiceUnknown, MsgRPC, "No such service of the project."},
		{ServiceInvalid, MsgRPC, "What a service says of itself is missing or malformed: its name, its places, a scope, or a label."},
		{ServiceTaken, MsgRPC, "Another service of the project has this resource."},
		{ServicesTooMany, MsgRPC, "The project has as many services as it may."},
		{ServiceRevisionStale, MsgRPC, "Somebody changed the service after the caller read it."},
		{ServiceResourceInvalid, MsgRPC, "The resource of a service is neither an https address nor a urn, or has a fragment or a user."},
	}...)
}
