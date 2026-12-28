package older

import (
	"errors"
	"slices"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// said is a refusal in the words an older app knows: the code it switches on and the text it may show or compare.
type said struct {
	Code connect.Code
	Say  string
}

// The texts older apps compare with, or show as they are. Some begin with a word an app looks for.
const (
	saySignIn       = "invalid credentials"
	sayCode         = "email login code is invalid or expired"
	sayPhoneCode    = "phone verification code is invalid or expired"
	sayRecoveryCode = "recovery email code is invalid or expired"
	sayChallenge    = "invalid totp code"
	sayHosted       = "oauth one-time code is invalid or already used"
	sayPasskey      = "passkey sign-in failed"
	sayLink         = "invalid token"
	sayLinkOver     = "token expired"
	sayLocked       = "account locked"
	sayNotActive    = "account is not active"
	sayAccess       = "access not allowed for this project"
	// SayVerifyFirst is among them for the console page, which looks for it.
	SayVerifyFirst   = "email verification required"
	sayOtherWay      = "Your organization does not allow this way of signing in. Open the product's sign-in page to go on."
	sayPhoneFirst    = "phone_verification_required: this tenant requires a verified phone number"
	sayPasswordOld   = "password_change_required: choose a new password before sign-in can complete"
	sayHold          = "recovery_hold: a recovery email signed in to this account recently; account security changes are held until the hold ends"
	sayAgain         = "reauthentication_required: sign in again to change your recovery settings"
	sayManaged       = "managed_account: this account is managed by its organization; ask one of its owners or admins"
	sayAnonymous     = "anonymous accounts gain credentials through UpgradeAnonymousAccount"
	sayNoMail        = "email_delivery_disabled: this project does not send email"
	sayPhoneTaken    = "phone_number_taken: that phone number belongs to another account"
	sayPhoneHas      = "phone number is already verified"
	sayPhoneCountry  = "phone_country_not_allowed: phone numbers with that country calling code are not accepted here"
	sayRecoveryTaken = "that address already belongs to an account"
	sayRecoveryMost  = "this account has the most recovery emails it may hold"
	sayHeld          = "already exists"
	sayLast          = "cannot remove the last sign-in credential"
	sayNotFound      = "not found"
	sayProvider      = "this product has no sign-in with that provider"
	sayNoPasskeys    = "passkeys are not available on this host"
	sayNoProvider    = "oauth login is not configured"
	sayNoPhones      = "phone verification is not available"
	saySessionOver   = "session expired"
	sayBeginAgain    = "begin again: the way to the provider was not begun in this session"
	sayBirthday      = "dob_required: date of birth required before sign-in can complete"
	sayConsent       = "account is pending parental consent and cannot be activated by this operation"
	sayIdentityFirst = "identity verification required"
	sayHoldsPlace    = "a place in an organization is held by this address or number, so it cannot be removed"
)

// Some refusals mean the same whichever older call meets them. What a wrong answer is called differs by call and is
// in wrongAnswer.
var oldWords = map[refusal.Reason]said{
	refusal.ProofSessionHeld:        {connect.CodeFailedPrecondition, sayHold},
	refusal.ProofAnonymousFirst:     {connect.CodeFailedPrecondition, sayAnonymous},
	refusal.ProofMailNotSetUp:       {connect.CodeFailedPrecondition, sayNoMail},
	refusal.ProofAccountOfCompany:   {connect.CodePermissionDenied, sayManaged},
	refusal.ProofNameHeld:           {connect.CodeAlreadyExists, sayHeld},
	refusal.ProofWayNotTaken:        {connect.CodeFailedPrecondition, sayOtherWay},
	refusal.ProofAccountNotListed:   {connect.CodeFailedPrecondition, sayOtherWay},
	refusal.ProofAddressNotOwn:      {connect.CodePermissionDenied, sayAccess},
	refusal.ProofNoAccountsMade:     {connect.CodePermissionDenied, sayAccess},
	refusal.ProjectAccessDenied:     {connect.CodePermissionDenied, sayAccess},
	refusal.AccountLocked:           {connect.CodePermissionDenied, sayLocked},
	refusal.AccountNotActive:        {connect.CodePermissionDenied, sayNotActive},
	refusal.EmailNotVerified:        {connect.CodeFailedPrecondition, SayVerifyFirst},
	refusal.TenantLoginPolicy:       {connect.CodeFailedPrecondition, sayOtherWay},
	refusal.TenantPhoneRequired:     {connect.CodeFailedPrecondition, sayPhoneFirst},
	refusal.ProofPasswordToChange:   {connect.CodeFailedPrecondition, sayPasswordOld},
	refusal.ProofIdentifierUnknown:  {connect.CodeNotFound, sayNotFound},
	refusal.ProofAddressOffered:     {connect.CodeFailedPrecondition, sayOtherWay},
	refusal.ProofNoJoiner:           {connect.CodeFailedPrecondition, sayOtherWay},
	refusal.ProofAddressUnreachable: {connect.CodeFailedPrecondition, sayNoMail},
	refusal.ProofNotFound:           {connect.CodeUnauthenticated, saySessionOver}, // of a call that takes no answer

	refusal.ProviderNotOffered:           {connect.CodeInvalidArgument, sayProvider},
	refusal.PasskeysUnavailable:          {connect.CodeFailedPrecondition, sayNoPasskeys},
	refusal.PhoneCountryNotAllowed:       {connect.CodeInvalidArgument, sayPhoneCountry},
	refusal.IdentifierLastWay:            {connect.CodeFailedPrecondition, sayLast},
	refusal.IdentifierHoldsPlace:         {connect.CodeFailedPrecondition, sayHoldsPlace},
	refusal.IdentifierNotOwn:             {connect.CodePermissionDenied, sayAccess},
	refusal.AccountOfCompany:             {connect.CodePermissionDenied, sayManaged},
	refusal.DOBRequired:                  {connect.CodeFailedPrecondition, sayBirthday},
	refusal.ParentalConsentRequired:      {connect.CodeFailedPrecondition, sayConsent},
	refusal.IdentityVerificationRequired: {connect.CodeFailedPrecondition, sayIdentityFirst},
}

// noGood is every reason that says an answer was no good. An older app is told one sentence for all of them, so the
// text says to nobody whether an account is there, or how near a guess was. A name that took too many guesses is among
// them, as these apps never heard of that wait.
var noGood = map[refusal.Reason]bool{
	refusal.ProofAnswerWrong:      true,
	refusal.ProofNotFound:         true,
	refusal.ProofOfAnotherSession: true,
	refusal.ProofOfAnotherAccount: true,
	refusal.ProofExpired:          true,
	refusal.ProofUsed:             true,
	refusal.ProofOutOfTries:       true,
	refusal.ProofOpensNothing:     true,
	refusal.ProofTooManyGuesses:   true,
	refusal.CodeWrong:             true,
	refusal.PasswordAnswerWrong:   true,
	refusal.PasskeyWrong:          true,
	refusal.ProviderAnswerInvalid: true,
	refusal.NativeTokenUsed:       true,
	refusal.OAuthStateInvalid:     true,
	refusal.OAuthProviderMismatch: true,
	refusal.OAuthCodeInvalid:      true,
}

// wrongAnswer is what a call says of an answer that is wrong, over, used, or fits nothing.
var wrongAnswer = map[string]string{
	"PasswordLogin":        saySignIn,
	"OAuthLogin":           saySignIn,
	"NativeOAuthLogin":     saySignIn,
	"RedeemOAuthCode":      sayHosted,
	"VerifyEmailLoginCode": sayCode,
	"VerifyTotp":           sayChallenge,
	"CompletePasskeyLogin": sayPasskey,
	"VerifyEmail":          sayLink,
	"ConfirmEmailChange":   sayLink,
	"RequestEmailChange":   saySignIn,
	"VerifyPhoneCode":      sayPhoneCode,
	"VerifyRecoveryEmail":  sayRecoveryCode,
	"LinkIdentity":         saySignIn,
}

// opensLinks is the calls that a link in a mail leads to. Their apps offer another mail for a link that is over, and
// not for one that is wrong.
var opensLinks = map[string]bool{"VerifyEmail": true, "ConfirmEmailChange": true}

// ofPhones and ofRecovery are the calls about a phone number, and those about an address that gets an account back.
var (
	ofPhones   = map[string]bool{"RequestPhoneVerification": true, "VerifyPhoneCode": true, "RemovePhone": true}
	ofRecovery = map[string]bool{
		"RequestRecoveryEmail": true, "VerifyRecoveryEmail": true,
		"ListRecoveryEmails": true, "RemoveRecoveryEmail": true,
	}
)

// wayOff is what a call says where the project has its way turned off. The rest say sayAccess.
var wayOff = map[string]said{
	"PasswordLogin":            {connect.CodeUnavailable, "local auth disabled"},
	"BeginOAuthLogin":          {connect.CodeUnavailable, sayNoProvider},
	"OAuthLogin":               {connect.CodeUnavailable, sayNoProvider},
	"LinkIdentity":             {connect.CodeUnavailable, sayNoProvider},
	"NativeOAuthLogin":         {connect.CodeFailedPrecondition, "native oauth login is not enabled"},
	"BeginPasskeyLogin":        {connect.CodeFailedPrecondition, sayNoPasskeys},
	"CompletePasskeyLogin":     {connect.CodeFailedPrecondition, sayNoPasskeys},
	"RequestPhoneVerification": {connect.CodeUnavailable, sayNoPhones},
	"VerifyPhoneCode":          {connect.CodeUnavailable, sayNoPhones},
}

// answeredBefore is the codes that older calls answered with and whose sentence an app may show as it is.
var answeredBefore = []connect.Code{
	connect.CodeInvalidArgument, connect.CodeNotFound, connect.CodeAlreadyExists, connect.CodePermissionDenied,
	connect.CodeResourceExhausted, connect.CodeUnauthenticated, connect.CodeUnavailable,
}

// inOldWords turns an error of the newer parts into what an older app knows: a code it had before, with a text it had
// before. Without it an app would show a sentence that asks for something it has no page for, or treat a refusal it
// never saw as a fault and try again. An error that is no refusal goes back as it is, and the edge answers it as a
// fault.
//
// What is lost in translation stays in the log: the reason of the refusal is the newer one.
func inOldWords(call string, err error) error {
	var no *identity.Refusal
	if !errors.As(err, &no) {
		return err
	}
	old := *no
	old.Code, old.Say = wordsFor(call, no)
	old.Missing, old.OfUserID = nil, ""
	old.Detail = detailBefore(no.Detail)
	return &old
}

// wordsFor finds the code and the text of a refusal. The reasons that depend on the call come first. A reason with
// words of its own comes before what is missing: a company that takes other proofs lists them as missing, and signing
// in again the same way would not help.
func wordsFor(call string, no *identity.Refusal) (connect.Code, string) {
	if no.Reason == refusal.ProofExpired && opensLinks[call] {
		return connect.CodeUnauthenticated, sayLinkOver
	}
	if no.Reason == refusal.ProofOfAnotherSession && call == "LinkIdentity" {
		return connect.CodeUnauthenticated, sayBeginAgain
	}
	if say, ok := wrongAnswer[call]; ok && noGood[no.Reason] {
		return connect.CodeUnauthenticated, say
	}
	switch no.Reason {
	case refusal.ProofWayNotAllowed:
		if off, ok := wayOff[call]; ok {
			return off.Code, off.Say
		}
		return connect.CodePermissionDenied, sayAccess
	case refusal.ProofNameHeld, refusal.IdentifierHeld, refusal.UsernameTaken, refusal.SignUpUsernameTaken:
		return connect.CodeAlreadyExists, heldBefore(call)
	case refusal.IdentifierTooMany:
		if ofRecovery[call] {
			return connect.CodeResourceExhausted, sayRecoveryMost
		}
	}
	if w, ok := oldWords[no.Reason]; ok {
		return w.Code, w.Say
	}
	if len(no.Missing) > 0 {
		// These always wanted somebody who had just signed in, and their apps look for the word.
		if ofRecovery[call] || call == "LinkIdentity" {
			return connect.CodeFailedPrecondition, sayAgain
		}
		// Signing in again is the one thing an older app can do that gives a new proof.
		return connect.CodeUnauthenticated, saySessionOver
	}
	if slices.Contains(answeredBefore, no.Code) {
		return no.Code, no.Say
	}
	return connect.CodeFailedPrecondition, sayOtherWay
}

// heldBefore is what a call says of a name that another account has.
func heldBefore(call string) string {
	switch {
	case ofPhones[call]:
		return sayPhoneTaken
	case ofRecovery[call]:
		return sayRecoveryTaken
	default:
		return sayHeld
	}
}

// detailBefore keeps the two messages older apps read beside a refusal: each holds a ticket for the one call that
// finishes the sign-in. No older app reads any other.
func detailBefore(detail proto.Message) proto.Message {
	switch detail.(type) {
	case *identitypb.PasswordChangeRequiredDetails, *identitypb.DOBRequiredDetails:
		return detail
	default:
		return nil
	}
}

// unfit is the refusal of a request that lacks a field, or has one that cannot be right. say names the field.
func unfit(say string) error {
	return identity.Refuse(connect.CodeInvalidArgument, refusal.ProofRequestInvalid, say)
}

// otherWay is the refusal of a sign-in that needs something an older app has no page for.
func otherWay(reason refusal.Reason) error {
	return identity.Refuse(connect.CodeFailedPrecondition, reason, sayOtherWay)
}

// refusedFor says whether an error is a refusal for one of these reasons.
func refusedFor(err error, reasons ...refusal.Reason) bool {
	var no *identity.Refusal
	return errors.As(err, &no) && slices.Contains(reasons, no.Reason)
}
