package older

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// The older calls: those that open a session, and those that are made in one.
var (
	wordsSigningIn = []string{
		"PasswordLogin", "BeginOAuthLogin", "OAuthLogin", "NativeOAuthLogin", "RedeemOAuthCode",
		"RequestEmailLoginCode", "VerifyEmailLoginCode", "VerifyTotp", "BeginPasskeyLogin", "CompletePasskeyLogin",
	}
	wordsInSession = []string{
		"SendEmailVerification", "VerifyEmail", "RequestEmailChange", "ConfirmEmailChange",
		"RequestPhoneVerification", "VerifyPhoneCode", "RemovePhone",
		"RequestRecoveryEmail", "VerifyRecoveryEmail", "ListRecoveryEmails", "RemoveRecoveryEmail",
		"LinkIdentity", "ListLinkedIdentities", "UnlinkIdentity",
	}
	wordsAll = slices.Concat(wordsSigningIn, wordsInSession)
)

func TestInOldWords(t *testing.T) {
	t.Parallel()

	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, inOldWords("PasswordLogin", nil))
	})
	t.Run("a fault goes back as it is", func(t *testing.T) {
		t.Parallel()
		assert.Same(t, errSigninDown, inOldWords("PasswordLogin", errSigninDown))
	})
	t.Run("a refusal inside another error is found", func(t *testing.T) {
		t.Parallel()
		err := inOldWords("PasswordLogin", fmt.Errorf("finishing: %w", signinNo(connect.CodeUnauthenticated, refusal.ProofUsed)))
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed, saySignIn)
	})
	t.Run("the refusal itself stays as it was", func(t *testing.T) {
		t.Parallel()
		no := signinNo(connect.CodeAborted, refusal.ProofNameHeld).
			UntilFor("bob", identity.Missing{{{Way: identity.WayPassword}}}).
			With(&identitypb.IdentifierHeldDetails{ProofId: "proof"}).OnAccounts("alice").
			Of(identity.Whom{UserID: "alice"})
		before := *no
		var old *identity.Refusal
		require.ErrorAs(t, inOldWords("VerifyEmail", no), &old)
		assert.Equal(t, before, *no)
		assert.Equal(t, identity.Refusal{
			Code: connect.CodeAlreadyExists, Reason: refusal.ProofNameHeld, Say: sayHeld,
			Tried: []string{"alice"}, Whom: identity.Whom{UserID: "alice"},
		}, *old, "the log still learns whom it was about")
	})

	t.Run("an answer that was no good is one text for each call", func(t *testing.T) {
		t.Parallel()
		for call, say := range wrongAnswer {
			for reason := range noGood {
				if reason == refusal.ProofExpired && opensLinks[call] ||
					reason == refusal.ProofOfAnotherSession && call == "LinkIdentity" {
					continue
				}
				for _, code := range []connect.Code{connect.CodeUnauthenticated, connect.CodePermissionDenied, connect.CodeNotFound} {
					signinRefused(t, inOldWords(call, signinNo(code, reason)), connect.CodeUnauthenticated, reason, say)
				}
			}
		}
	})
	t.Run("over", func(t *testing.T) {
		t.Parallel()
		over := signinNo(connect.CodeUnauthenticated, refusal.ProofExpired)
		for call, say := range map[string]string{
			"VerifyEmail": sayLinkOver, "ConfirmEmailChange": sayLinkOver, "VerifyEmailLoginCode": sayCode,
			"VerifyPhoneCode": sayPhoneCode, "VerifyRecoveryEmail": sayRecoveryCode, "VerifyTotp": sayChallenge,
		} {
			signinRefused(t, inOldWords(call, over), connect.CodeUnauthenticated, refusal.ProofExpired, say)
		}
	})
	t.Run("a link that another session began", func(t *testing.T) {
		t.Parallel()
		no := signinNo(connect.CodePermissionDenied, refusal.ProofOfAnotherSession)
		signinRefused(t, inOldWords("LinkIdentity", no), connect.CodeUnauthenticated, no.Reason, sayBeginAgain)
	})
	t.Run("a way that is off", func(t *testing.T) {
		t.Parallel()
		off := map[string]said{
			"PasswordLogin":            {connect.CodeUnavailable, "local auth disabled"},
			"BeginOAuthLogin":          {connect.CodeUnavailable, "oauth login is not configured"},
			"OAuthLogin":               {connect.CodeUnavailable, "oauth login is not configured"},
			"LinkIdentity":             {connect.CodeUnavailable, "oauth login is not configured"},
			"NativeOAuthLogin":         {connect.CodeFailedPrecondition, "native oauth login is not enabled"},
			"BeginPasskeyLogin":        {connect.CodeFailedPrecondition, "passkeys are not available on this host"},
			"CompletePasskeyLogin":     {connect.CodeFailedPrecondition, "passkeys are not available on this host"},
			"RequestPhoneVerification": {connect.CodeUnavailable, "phone verification is not available"},
			"VerifyPhoneCode":          {connect.CodeUnavailable, "phone verification is not available"},
		}
		for _, call := range wordsAll {
			want, ok := off[call]
			if !ok {
				want = said{connect.CodePermissionDenied, "access not allowed for this project"}
			}
			err := inOldWords(call, signinNo(connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed))
			signinRefused(t, err, want.Code, refusal.ProofWayNotAllowed, want.Say)
		}
	})
	t.Run("another account has it", func(t *testing.T) {
		t.Parallel()
		for call, say := range map[string]string{
			"VerifyPhoneCode": sayPhoneTaken, "VerifyRecoveryEmail": sayRecoveryTaken,
			"ConfirmEmailChange": sayHeld, "LinkIdentity": sayHeld,
		} {
			for _, reason := range []refusal.Reason{refusal.ProofNameHeld, refusal.IdentifierHeld, refusal.UsernameTaken} {
				err := inOldWords(call, signinNo(connect.CodeAborted, reason))
				signinRefused(t, err, connect.CodeAlreadyExists, reason, say)
			}
		}
	})
	t.Run("a proof is missing", func(t *testing.T) {
		t.Parallel()
		no := signinNo(connect.CodeFailedPrecondition, "a_reason_without_words").
			Until(identity.Missing{{{Way: identity.WayPassword}}})
		signinRefused(t, inOldWords("RemoveRecoveryEmail", no), connect.CodeFailedPrecondition, no.Reason, sayAgain)
		signinRefused(t, inOldWords("RemovePhone", no), connect.CodeUnauthenticated, no.Reason, "session expired")
	})
	t.Run("a company that takes other proofs is no missing one", func(t *testing.T) {
		t.Parallel()
		no := signinNo(connect.CodeFailedPrecondition, refusal.ProofWayNotTaken).
			Until(identity.Missing{{{Way: identity.WayCompany, Source: "connection"}}})
		signinRefused(t, inOldWords("PasswordLogin", no), connect.CodeFailedPrecondition, refusal.ProofWayNotTaken, sayOtherWay)
	})
	t.Run("too many", func(t *testing.T) {
		t.Parallel()
		no := signinNo(connect.CodeResourceExhausted, refusal.IdentifierTooMany)
		signinRefused(t, inOldWords("VerifyRecoveryEmail", no), connect.CodeResourceExhausted, no.Reason, sayRecoveryMost)
		signinRefused(t, inOldWords("VerifyPhoneCode", no), connect.CodeResourceExhausted, no.Reason, no.Say)
	})

	t.Run("the tickets that older apps read are kept", func(t *testing.T) {
		t.Parallel()
		password := &identitypb.PasswordChangeRequiredDetails{CompletionToken: "ticket", SecondFactorRequired: true}
		birthday := &identitypb.DOBRequiredDetails{CompletionToken: "ticket"}
		var old *identity.Refusal
		require.ErrorAs(t, inOldWords("PasswordLogin",
			signinNo(connect.CodeFailedPrecondition, refusal.ProofPasswordToChange).With(password)), &old)
		assert.Equal(t, sayPasswordOld, old.Say)
		assert.Same(t, password, old.Detail)
		require.ErrorAs(t, inOldWords("VerifyEmailLoginCode",
			signinNo(connect.CodeFailedPrecondition, refusal.DOBRequired).With(birthday)), &old)
		assert.Equal(t, sayBirthday, old.Say)
		assert.Same(t, birthday, old.Detail)
	})
	t.Run("a code no older call had", func(t *testing.T) {
		t.Parallel()
		for _, code := range []connect.Code{connect.CodeAborted, connect.CodeInternal, connect.CodeOutOfRange, connect.CodeFailedPrecondition} {
			err := inOldWords("PasswordLogin", signinNo(code, "a_reason_without_words"))
			signinRefused(t, err, connect.CodeFailedPrecondition, "a_reason_without_words", sayOtherWay)
		}
	})
	t.Run("a code they had keeps its own sentence", func(t *testing.T) {
		t.Parallel()
		for _, code := range answeredBefore {
			err := inOldWords("PasswordLogin", signinNo(code, "a_reason_without_words"))
			signinRefused(t, err, code, "a_reason_without_words", "a sentence of the newer calls")
		}
	})
}

// wordsMet is where a reason is met: the codes the newer parts refuse with it, and the older calls that can end in it.
// None of them does where by is nil.
type wordsMet struct {
	codes []connect.Code
	by    []string
}

// wordsReasons is every reason of a proof, of a way, and of an identifier or a username. A new one is written here with
// the calls that can meet it, once its old words are in oldWords or are not needed.
var wordsReasons = map[refusal.Reason]wordsMet{
	refusal.ProofRequestInvalid:     {[]connect.Code{connect.CodeInvalidArgument}, wordsAll},
	refusal.ProofWayNotAllowed:      {[]connect.Code{connect.CodeFailedPrecondition}, wordsAll},
	refusal.ProofWayNotTaken:        {[]connect.Code{connect.CodeFailedPrecondition}, wordsAll},
	refusal.ProofNeedsSession:       {[]connect.Code{connect.CodeUnauthenticated}, wordsInSession},
	refusal.ProofSessionHeld:        {[]connect.Code{connect.CodeFailedPrecondition}, wordsInSession},
	refusal.ProofAnonymousFirst:     {[]connect.Code{connect.CodeFailedPrecondition}, wordsInSession},
	refusal.ProofPhoneOfChild:       {[]connect.Code{connect.CodePermissionDenied}, wordsAll},
	refusal.ProofIdentifierUnknown:  {[]connect.Code{connect.CodeNotFound}, wordsInSession},
	refusal.ProofNotYours:           {[]connect.Code{connect.CodeFailedPrecondition}, wordsInSession},
	refusal.ProofAddressNotOwn:      {[]connect.Code{connect.CodeFailedPrecondition}, wordsAll},
	refusal.ProofAddressOffered:     {[]connect.Code{connect.CodeFailedPrecondition}, wordsAll},
	refusal.ProofAddressUnreachable: {[]connect.Code{connect.CodeFailedPrecondition}, wordsAll},
	refusal.ProofMailNotSetUp:       {[]connect.Code{connect.CodeUnavailable}, wordsAll},
	refusal.ProofAskedTooSoon:       {[]connect.Code{connect.CodeResourceExhausted}, wordsAll},
	refusal.ProofTooManyGuesses:     {[]connect.Code{connect.CodeResourceExhausted}, wordsAll},
	refusal.ProofOutOfTries:         {[]connect.Code{connect.CodeUnauthenticated}, wordsAll},
	refusal.ProofAnswerWrong:        {[]connect.Code{connect.CodeUnauthenticated}, wordsAll},
	refusal.ProofNotFound:           {[]connect.Code{connect.CodeUnauthenticated, connect.CodeNotFound}, wordsAll},
	refusal.ProofOfAnotherSession:   {[]connect.Code{connect.CodeUnauthenticated, connect.CodePermissionDenied}, wordsAll},
	refusal.ProofExpired:            {[]connect.Code{connect.CodeUnauthenticated, connect.CodeFailedPrecondition}, wordsAll},
	refusal.ProofUsed:               {[]connect.Code{connect.CodeUnauthenticated, connect.CodeFailedPrecondition}, wordsAll},
	refusal.ProofOpensNothing:       {[]connect.Code{connect.CodeUnauthenticated, connect.CodePermissionDenied}, wordsAll},
	refusal.ProofOfAnotherAccount:   {[]connect.Code{connect.CodeUnauthenticated}, wordsAll},
	refusal.ProofAccountNotListed:   {[]connect.Code{connect.CodePermissionDenied}, wordsSigningIn},
	refusal.ProofNameHeld:           {[]connect.Code{connect.CodeAborted, connect.CodeAlreadyExists}, wordsAll},
	refusal.ProofAccountOfCompany:   {[]connect.Code{connect.CodePermissionDenied}, wordsInSession},
	refusal.ProofNoAccountsMade:     {[]connect.Code{connect.CodePermissionDenied}, wordsSigningIn},
	refusal.ProofNotAssured:         {}, // An older call asks for that word itself, before it begins a proof.
	refusal.SignUpByCodeOff:         {[]connect.Code{connect.CodePermissionDenied}, wordsSigningIn},
	refusal.ProofNoJoiner:           {[]connect.Code{connect.CodeFailedPrecondition}, wordsSigningIn},
	refusal.ProofPasswordToChange:   {[]connect.Code{connect.CodeFailedPrecondition}, wordsAll},

	// Making an account, naming one and approving an action are calls of their own.
	refusal.SignUpByPasswordOff:          {},
	refusal.SignUpByUsernameOff:          {},
	refusal.SignUpByPasskeyOff:           {},
	refusal.SignUpChild:                  {},
	refusal.SignUpUsernameTaken:          {},
	refusal.UpgradeNotAnonymous:          {},
	refusal.ReauthenticationNotForCaller: {},
	refusal.ReauthenticationKeyMissing:   {},
	refusal.ReauthenticationFailed:       {},

	refusal.CodeWrong:              {[]connect.Code{connect.CodeUnauthenticated}, wordsAll},
	refusal.PasswordAnswerWrong:    {[]connect.Code{connect.CodeUnauthenticated}, wordsAll},
	refusal.PasskeyWrong:           {[]connect.Code{connect.CodeUnauthenticated}, wordsAll},
	refusal.PasskeyExists:          {}, // Adding and removing a passkey are calls of their own.
	refusal.PasskeyNotFound:        {},
	refusal.PasskeysUnavailable:    {[]connect.Code{connect.CodeUnavailable}, wordsSigningIn},
	refusal.SecondStepAlone:        {[]connect.Code{connect.CodeFailedPrecondition}, wordsAll},
	refusal.WayNotSetUp:            {[]connect.Code{connect.CodeFailedPrecondition}, wordsAll},
	refusal.WayUnavailable:         {[]connect.Code{connect.CodeUnavailable}, wordsAll},
	refusal.PhoneCountryNotAllowed: {[]connect.Code{connect.CodeFailedPrecondition}, wordsAll},
	refusal.ReturnNotAllowed:       {[]connect.Code{connect.CodeInvalidArgument}, wordsAll},
	refusal.ProviderNotOffered:     {[]connect.Code{connect.CodeFailedPrecondition}, wordsAll},
	refusal.ProviderAnswerInvalid:  {[]connect.Code{connect.CodeUnauthenticated}, wordsAll},
	refusal.ProviderUnreachable:    {[]connect.Code{connect.CodeUnavailable}, wordsAll},
	refusal.ProviderSetUpWrong:     {[]connect.Code{connect.CodeUnavailable}, wordsAll},
	refusal.NativeTokenUsed:        {[]connect.Code{connect.CodeUnauthenticated}, wordsSigningIn},

	refusal.IdentifierInvalid:           {[]connect.Code{connect.CodeInvalidArgument}, wordsAll},
	refusal.IdentifierUnknown:           {[]connect.Code{connect.CodeNotFound}, wordsInSession},
	refusal.IdentifierHeld:              {[]connect.Code{connect.CodeAlreadyExists}, wordsAll},
	refusal.IdentifierNotProved:         {[]connect.Code{connect.CodeInvalidArgument}, wordsInSession},
	refusal.IdentifierTooMany:           {[]connect.Code{connect.CodeResourceExhausted}, wordsInSession},
	refusal.IdentifierNotOwn:            {[]connect.Code{connect.CodeFailedPrecondition}, wordsInSession},
	refusal.IdentifierLastWay:           {[]connect.Code{connect.CodeFailedPrecondition}, wordsInSession},
	refusal.IdentifierHoldsPlace:        {[]connect.Code{connect.CodeFailedPrecondition}, wordsInSession},
	refusal.IdentifierNotOffered:        {[]connect.Code{connect.CodeFailedPrecondition}, wordsInSession},
	refusal.IdentifierChangeInvalid:     {}, // Changing how one is used, and freeing one from its holder, are newer calls.
	refusal.IdentifierReleaseNotAskable: {},
	refusal.IdentifierReleaseUnproved:   {},
	refusal.UsernameInvalid:             {}, // An older app sets a username where it makes the account.
	refusal.UsernameTaken:               {},
	refusal.UsernameOff:                 {},
}

// wordsAnswered is the codes a call answered with before there were proofs. Only one made in a session ever said that
// something is not found.
func wordsAnswered(call string) []connect.Code {
	codes := []connect.Code{
		connect.CodeInvalidArgument, connect.CodeUnauthenticated, connect.CodePermissionDenied,
		connect.CodeFailedPrecondition, connect.CodeResourceExhausted, connect.CodeUnavailable, connect.CodeAlreadyExists,
	}
	if slices.Contains(wordsInSession, call) {
		codes = append(codes, connect.CodeNotFound)
	}
	return codes
}

// wordsIn returns the reasons a file of the refusal package has.
func wordsIn(t *testing.T, file string) []refusal.Reason {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), "../refusal/"+file, nil, 0)
	require.NoError(t, err)
	reasons := []refusal.Reason{}
	ast.Inspect(parsed, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Values) != 1 {
			return true
		}
		if of, ok := spec.Type.(*ast.Ident); !ok || of.Name != "Reason" {
			return true
		}
		value, ok := spec.Values[0].(*ast.BasicLit)
		require.True(t, ok)
		text, err := strconv.Unquote(value.Value)
		require.NoError(t, err)
		reasons = append(reasons, refusal.Reason(text))
		return true
	})
	require.NotEmpty(t, reasons)
	return reasons
}

func TestInOldWordsKnowsEveryReason(t *testing.T) {
	t.Parallel()
	require.Len(t, wordsAll, 24)

	known := slices.Concat(wordsIn(t, "proof.go"), wordsIn(t, "ways.go"))
	for _, reason := range wordsIn(t, "account.go") {
		if strings.HasPrefix(string(reason), "identifier_") || strings.HasPrefix(string(reason), "username_") {
			known = append(known, reason)
		}
	}
	listed := []refusal.Reason{}
	for _, entry := range refusal.Catalog() {
		if slices.Contains(known, entry.Reason) {
			listed = append(listed, entry.Reason)
		}
	}
	assert.ElementsMatch(t, known, listed, "every one is in the catalogue")
	for _, reason := range known {
		assert.Contains(t, wordsReasons, reason, "say in wordsReasons which older calls can end in it")
	}

	for reason, met := range wordsReasons {
		assert.Contains(t, known, reason)
		for _, call := range met.by {
			for _, code := range met.codes {
				var old *identity.Refusal
				require.ErrorAs(t, inOldWords(call, signinNo(code, reason)), &old)
				assert.Contains(t, wordsAnswered(call), old.Code, "%s refused for %s", call, reason)
				assert.NotEmpty(t, old.Say)
				assert.Equal(t, reason, old.Reason)
			}
		}
	}
}

// TestRefusedFor holds the small helpers that make and read refusals.
func TestRefusedFor(t *testing.T) {
	t.Parallel()
	no := signinNo(connect.CodeUnauthenticated, refusal.ProofUsed)
	assert.True(t, refusedFor(no, refusal.ProofExpired, refusal.ProofUsed))
	assert.True(t, refusedFor(fmt.Errorf("finishing: %w", no), refusal.ProofUsed))
	assert.False(t, refusedFor(no, refusal.ProofExpired))
	assert.False(t, refusedFor(no))
	assert.False(t, refusedFor(errSigninDown, refusal.ProofUsed))
	assert.False(t, refusedFor(nil, refusal.ProofUsed))
	signinRefused(t, unfit("code is required"), connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "code is required")
	signinRefused(t, otherWay(refusal.TenantLoginPolicy), connect.CodeFailedPrecondition, refusal.TenantLoginPolicy, sayOtherWay)
}
