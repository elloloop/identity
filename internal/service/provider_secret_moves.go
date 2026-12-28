package service

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"connectrpc.com/connect"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	oauthSection         = "oauth"
	oauthHostsKey        = "hosts"
	oauthClientIDKey     = "client_id"
	oauthClientSecretKey = "client_secret_enc" //nolint:gosec // G101: the name of a setting, not a credential.
)

// secretSentBy lists, for each sign-in provider, the settings beside the client id that say where its client secret is
// sent. Apple is not among them: its key only signs, and no server is given it.
var secretSentBy = map[string][]string{
	oauthProviderGitHub:    {"authorization_url", "token_url", "user_url", "user_mail_url"},
	oauthProviderGoogle:    {"issuer", "authorization_url", "token_url", "jwks_url"},
	oauthProviderMicrosoft: {"tenant_id", "issuer_format"},
	oauthProviderOIDC:      {"issuer", "discovery_url"},
	oauthProviderX:         nil,
}

// configChange is a project's config as it is stored and as a write would leave it.
type configChange struct{ current, next map[string]json.RawMessage }

// refuseMovedProviderSecrets refuses a write that keeps the client secret of a sign-in provider and changes where it is
// sent: whoever may write the settings could else have it sent to themselves. The clients of single callback hosts send
// theirs to the provider's addresses, so those bind them too.
func refuseMovedProviderSecrets(change configChange) error {
	for _, provider := range slices.Sorted(maps.Keys(secretSentBy)) {
		address, err := change.movedAddress(provider)
		if err != nil {
			return err
		}
		if err := change.refuseKeptSecret(address, oauthSection, provider); err != nil {
			return err
		}
		hosts, err := change.callbackHosts()
		if err != nil {
			return err
		}
		for _, host := range hosts {
			if err := change.refuseKeptSecret(address, oauthSection, oauthHostsKey, host, provider); err != nil {
				return err
			}
		}
	}
	return nil
}

// refuseKeptSecret refuses the write where it keeps the secret of the client at path and gives that client another id, or
// where address, the setting of its provider that the write changes, is not empty.
func (c configChange) refuseKeptSecret(address string, path ...string) error {
	kept, err := configValueAt(c.next, append(slices.Clone(path), oauthClientSecretKey))
	if err != nil {
		return err
	}
	stored, err := configValueAt(c.current, append(slices.Clone(path), oauthClientSecretKey))
	if err != nil {
		return err
	}
	if kept == "" || kept != stored {
		return nil
	}
	renamed, err := c.moved(append(slices.Clone(path), oauthClientIDKey))
	if err != nil {
		return err
	}
	client := strings.Join(path, settingPathSeparator)
	if path[1] == oauthHostsKey {
		client = fmt.Sprintf("%s.%s[%q].%s", oauthSection, oauthHostsKey, path[2], path[3]) //nolint:gosec // G602: below the hosts stand a host and a provider.
	}
	switch {
	case renamed:
		return secretNeeded("The client secret stored for " + client + " was given for another client_id: send it with this change.")
	case address == "":
		return nil
	case path[1] == oauthHostsKey:
		return secretNeeded("The client secret stored for " + client + " was given for another " + address +
			": remove that client, change the provider, and add the client again.")
	default:
		return secretNeeded("The client secret stored for " + client + " was given for another " + address + ": send it with this change.")
	}
}

// movedAddress names the first setting that says where a provider's secrets are sent and that the write changes. A
// provider that the write leaves out sends nothing, and one that was not stored had every setting empty.
func (c configChange) movedAddress(provider string) (string, error) {
	_, there, err := lookupAcross([]map[string]json.RawMessage{c.next}, []string{oauthSection, provider})
	if err != nil || !there {
		return "", err
	}
	for _, setting := range secretSentBy[provider] {
		moved, err := c.moved([]string{oauthSection, provider, setting})
		if err != nil {
			return "", err
		}
		if moved {
			return strings.Join([]string{oauthSection, provider, setting}, settingPathSeparator), nil
		}
	}
	return "", nil
}

// moved reports whether the write changes the setting at path.
func (c configChange) moved(path []string) (bool, error) {
	was, err := configValueAt(c.current, path)
	if err != nil {
		return false, err
	}
	now, err := configValueAt(c.next, path)
	if err != nil {
		return false, err
	}
	return was != now, nil
}

// callbackHosts lists the callback hosts that have clients of their own after the write.
func (c configChange) callbackHosts() ([]string, error) {
	raw, _, err := lookupAcross([]map[string]json.RawMessage{c.next}, []string{oauthSection, oauthHostsKey})
	if err != nil {
		return nil, err
	}
	hosts, _, err := childObject(raw)
	if err != nil {
		return nil, fmt.Errorf("oauth.hosts: %w", err)
	}
	return slices.Sorted(maps.Keys(hosts)), nil
}

// configValueAt returns the one text that a setting's value takes, whatever it was written as, and "" where it is unset.
func configValueAt(config map[string]json.RawMessage, path []string) (string, error) {
	raw, found, err := lookupAcross([]map[string]json.RawMessage{config}, path)
	if err != nil {
		return "", err
	}
	return canonicalBoundValue(raw, found, ""), nil
}

// secretNeeded is the refusal of a write that would send a stored secret where it was not given for.
func secretNeeded(say string) error {
	return fmt.Errorf("%w: %w", ErrInvalidArgument, identity.Refuse(connect.CodeInvalidArgument, refusal.ProviderSecretNeeded, say))
}
