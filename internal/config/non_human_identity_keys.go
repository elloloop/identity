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
	if err := c.validateAgentTokenIssuance(EnvNonHumanIdentityKeysEnabled); err != nil {
		return err
	}
	if c.AgentOAuthProtocolPerIP == 0 {
		c.AgentOAuthProtocolPerIP = DefaultAgentOAuthProtocolPerIP
	}
	if c.AgentMachineChallengePerIP == 0 {
		c.AgentMachineChallengePerIP = DefaultAgentMachineChallengePerIP
	}
	if c.AgentOAuthProtocolPerIP < 0 || c.AgentMachineChallengePerIP < 0 {
		return errors.New("config: " + EnvNonHumanIdentityKeysEnabled + " cannot disable GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP or GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP")
	}
	return nil
}
