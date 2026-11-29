package config

import "errors"

// NonHumanIdentityAccessSeconds is the lifetime of a non-human identity token.
const NonHumanIdentityAccessSeconds = 300

func (c *Config) ValidateNonHumanIdentityKeys() error {
	if !c.NonHumanIdentityKeysEnabled {
		return nil
	}
	if c.JWTAudience == "" {
		return errors.New("config: " + EnvNonHumanIdentityKeysEnabled + " needs " + EnvJwtAudience + ", the audience of every non-human identity token")
	}
	if err := c.validateNonHumanIdentityTokenIssuance(EnvNonHumanIdentityKeysEnabled); err != nil {
		return err
	}
	if c.NonHumanIdentityOAuthProtocolPerIP == 0 {
		c.NonHumanIdentityOAuthProtocolPerIP = DefaultNonHumanIdentityOAuthProtocolPerIP
	}
	if c.NonHumanIdentityMachineChallengePerIP == 0 {
		c.NonHumanIdentityMachineChallengePerIP = DefaultNonHumanIdentityMachineChallengePerIP
	}
	if c.NonHumanIdentityOAuthProtocolPerIP < 0 || c.NonHumanIdentityMachineChallengePerIP < 0 {
		return errors.New("config: " + EnvNonHumanIdentityKeysEnabled + " cannot disable GATEWAY_NON_HUMAN_IDENTITY_OAUTH_PROTOCOL_PER_IP or GATEWAY_NON_HUMAN_IDENTITY_MACHINE_CHALLENGE_PER_IP")
	}
	return nil
}
