package config

import "errors"

// TeammateAccessSeconds is the lifetime of a teammate access token.
const TeammateAccessSeconds = 300

func (c *Config) ValidateTeammateKeys() error {
	if !c.TeammateKeysEnabled {
		return nil
	}
	if c.JWTAudience == "" {
		return errors.New("config: " + EnvTeammateKeysEnabled + " needs " + EnvJwtAudience + ", the audience of every teammate token")
	}
	if err := c.validateAgentTokenIssuance(EnvTeammateKeysEnabled); err != nil {
		return err
	}
	if c.AgentOAuthProtocolPerIP == 0 {
		c.AgentOAuthProtocolPerIP = DefaultAgentOAuthProtocolPerIP
	}
	if c.AgentMachineChallengePerIP == 0 {
		c.AgentMachineChallengePerIP = DefaultAgentMachineChallengePerIP
	}
	if c.AgentOAuthProtocolPerIP < 0 || c.AgentMachineChallengePerIP < 0 {
		return errors.New("config: " + EnvTeammateKeysEnabled + " cannot disable GATEWAY_AGENT_OAUTH_PROTOCOL_PER_IP or GATEWAY_AGENT_MACHINE_CHALLENGE_PER_IP")
	}
	return nil
}
