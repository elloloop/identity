package refusal

// Reasons a call about what people see is refused, or a message is not drawn, logged as MsgRPC.
const (
	MessageKindUnknown  Reason = "message_kind_unknown"
	WordsRefused        Reason = "words_refused"
	WordsChangedSince   Reason = "words_changed_since"
	TypedAddress        Reason = "typed_address"
	LanguageUnknown     Reason = "language_unknown"
	LookInvalid         Reason = "look_invalid"
	LookColour          Reason = "look_colour"
	LookMarkHost        Reason = "look_mark_host"
	LookNameMissing     Reason = "look_name_missing"
	LookChangedSince    Reason = "look_changed_since"
	LookStaffClearsOnly Reason = "look_staff_clears_only"
	LinkBaseMissing     Reason = "link_base_missing"
	TenantNotShown      Reason = "tenant_not_shown"
	TestAddressNotOwn   Reason = "test_address_not_own"
	TestAddressChannel  Reason = "test_address_channel"
	TestAddressNotKept  Reason = "test_address_not_kept"
	TestsTooMany        Reason = "tests_too_many"
)

func init() {
	catalog = append(catalog, []Entry{
		{MessageKindUnknown, MsgRPC, "The kind named is not one of the messages this service sends."},
		{WordsRefused, MsgRPC, "The words leave out a required value, name one their kind has not, hold an address or are too long."},
		{WordsChangedSince, MsgRPC, "Somebody saved these words after the version the call read."},
		{TypedAddress, MsgRPC, "A text shown as a company's or a person's own reads as an address."},
		{LanguageUnknown, MsgRPC, "The language is not a BCP 47 tag in its usual form."},
		{LookInvalid, MsgRPC, "A value of the project's look cannot be shown where it is meant for."},
		{LookColour, MsgRPC, "The project's colour is not of the form #rrggbb."},
		{LookMarkHost, MsgRPC, "The mark is not an https address on a host the project names for marks."},
		{LookNameMissing, MsgRPC, "The project has no name set, so nothing that shows one is sent."},
		{LookChangedSince, MsgRPC, "Somebody saved the company's look after the version the call read."},
		{LookStaffClearsOnly, MsgRPC, "The product's staff tried to write in a company's look, which they may only clear."},
		{LinkBaseMissing, MsgRPC, "The project has no address set for the links in its mail, so a mail with a link is not sent."},
		{TenantNotShown, MsgRPC, "The company a preview names is not one of the project's."},
		{TestAddressNotOwn, MsgRPC, "A test message names an address that is not a proved one of the caller's own."},
		{TestAddressChannel, MsgRPC, "A test of a mail names a number, or one of a text names an address."},
		{TestAddressNotKept, MsgRPC, "The project keeps only a digest of the address, so nothing can be sent there."},
		{TestsTooMany, MsgRPC, "The project sent as many test messages as an hour allows."},
	}...)
}
