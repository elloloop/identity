package service

import (
	"strconv"

	"github.com/elloloop/identity/internal/config"
)

// policyDescriptions says what each policy value is. Its bounds, default and
// kind come from config.PolicyValues, the one place that knows them.
var policyDescriptions = map[string]string{
	config.PolicyRequireVerifiedEmail:       "on or off: whether an account whose email address is unproven gets no session. Unset follows login.source.",
	config.PolicyPasswordSignup:             "on or off: whether people may create a password account themselves (password, username, invitation and anonymous-upgrade sign-up, and the hosted page's form). Admin-created accounts are unaffected. Unset follows login.source.",
	config.PolicyPasskeySignup:              "on or off: whether people may sign up with a passkey. Unset follows login.source.",
	config.PolicyPasswordlessSignup:         "on or off: whether a verified emailed code or link creates an account for an address the project does not know. Unset follows login.source.",
	config.PolicyPasswordReset:              "on or off: whether people may reset their own password. Unset follows login.source.",
	config.PolicyPasswordMinLength:          "The shortest password the project accepts, in characters. 0 selects the default. A tenant's own policy can only raise it. The character-class and common-password rules always apply.",
	config.PolicyLockoutMaxFailedAttempts:   "How many consecutive failed password sign-ins lock an account. 0 follows login.source.",
	config.PolicyLockoutSeconds:             "How long, in seconds, a locked account stays locked. 0 follows login.source.",
	config.PolicyAccessTokenSeconds:         "How long, in seconds, an access token lasts. 0 follows sessions.source. The server's revocation mode may cap it.",
	config.PolicyRefreshTokenSeconds:        "How long, in seconds, a refresh token lasts. 0 follows sessions.source.",
	config.PolicyManagedAccessTokenSeconds:  "How long, in seconds, an access token issued to an account a tenant manages lasts. It is never longer than access_token_seconds. 0 follows sessions.source.",
	config.PolicyEmailTokenSeconds:          "How long, in seconds, an email-verification or password-reset link lasts. 0 follows lifetimes.source.",
	config.PolicyPasswordResetSeconds:       "How long, in seconds, a password-reset link an operator or owner sends lasts. 0 follows lifetimes.source.",
	config.PolicyMagicLinkSeconds:           "How long, in seconds, an emailed sign-in link lasts. 0 follows lifetimes.source.",
	config.PolicyEmailCodeSeconds:           "How long, in seconds, an emailed sign-in code lasts. 0 follows lifetimes.source.",
	config.PolicyPhoneCodeSeconds:           "How long, in seconds, a phone-verification code lasts. 0 follows lifetimes.source.",
	config.PolicyQRLoginSeconds:             "How long, in seconds, a QR sign-in lasts. 0 follows lifetimes.source.",
	config.PolicyTenantInvitationSeconds:    "How long, in seconds, a tenant invitation stays valid. 0 follows lifetimes.source.",
	config.PolicyEmailCodeMaxAttempts:       "How many wrong guesses an emailed sign-in code takes before it is dead. 0 follows lifetimes.source.",
	config.PolicyPhoneCodeMaxAttempts:       "How many wrong guesses a phone-verification code takes before it is dead. 0 follows lifetimes.source.",
	config.PolicyCodeGuessBudget:            "How many wrong guesses, in an hour, an address takes at the emailed or texted codes sent to it in this project, whatever the codes, before further verification for that address is refused until the hour ends. Sending a new code does not reset it. 0 follows lifetimes.source.",
	config.PolicyEmailSendCooldownSeconds:   "The wait, in seconds, between transactional emails to one address. 0 follows cooldowns.source.",
	config.PolicySignupEmailCooldownSeconds: "The wait, in seconds, between sign-ups for one address. 0 follows cooldowns.source.",
	config.PolicyPhoneCodeCooldownSeconds:   "The wait, in seconds, between phone codes to one account. 0 follows cooldowns.source.",
}

// policySourceDescription says what a policy section's source does.
const policySourceDescription = "Where a value of this section the project leaves unset comes from. none (or project): the compiled default. host_default: the server's own value for it (its GATEWAY_* setting); the operator assigns it, and the project's owners can choose it only where the server sets GATEWAY_PROJECT_POLICY_OWNERS_MAY_CHOOSE_HOST_DEFAULT. What the project sets itself holds, within the bounds the server puts on every project (GATEWAY_PROJECT_POLICY_BOUNDS), and a write outside them is refused."

// policySectionNames are the config sections whose policy values have a source.
var policySectionNames = []string{"login", "sessions", "lifetimes", "cooldowns"}

// addPolicySettings describes the policy values and the sources of their
// sections.
func addPolicySettings(meta map[string]projectSettingMeta) {
	for _, section := range policySectionNames {
		meta[section+".source"] = projectSettingMeta{
			description:   policySourceDescription,
			allowedValues: integrationSources,
			defaultJSON:   strconv.Quote(IntegrationSourceNone),
		}
	}
	for _, v := range config.PolicyValues() {
		m := projectSettingMeta{description: policyDescriptions[v.Path]}
		if v.Kind == config.PolicySwitch {
			m.allowedValues = policySwitches
			m.defaultJSON = strconv.Quote(policySwitchName(v.Default))
		} else {
			m.minimum, m.maximum = bound(v.Floor), bound(v.Ceiling)
			m.defaultJSON = strconv.FormatInt(v.Default, 10)
		}
		meta[v.Path] = m
	}
}

func policySwitchName(value int64) string {
	if value == 1 {
		return PolicySwitchOn
	}
	return PolicySwitchOff
}
