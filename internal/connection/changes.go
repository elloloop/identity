package connection

import (
	"cmp"

	"github.com/elloloop/identity/internal/identity"
)

// The settings whose values stand in no list. Only that they changed does.
const (
	settingSecret   = "client_secret"
	settingMetadata = "saml.metadata_xml"
)

// columnValues are the settings of a connection that the table keeps in columns of their own, by the names of the
// contract. One that is empty is not among them.
func columnValues(row identity.SignInConnection) map[string]any {
	values := map[string]any{"name": row.Name, "state": row.State, "makes_accounts": row.MakesAccounts}
	if row.DomainID != "" {
		values["domain_id"] = row.DomainID
	}
	if row.TrierUserID != "" {
		values["trier_user_id"] = row.TrierUserID
	}
	return values
}

// valuesOf is every setting of a connection that its company set, by the names of the contract. Metadata is one only
// where it was pasted: what is read from an address changes by itself.
func (s *Service) valuesOf(row identity.SignInConnection) (map[string]any, error) {
	have, err := s.open(row)
	if err != nil {
		return nil, err
	}
	values := columnValues(row)
	if have.secret != "" {
		values[settingSecret] = have.secret
	}
	if o := have.settings.OIDC; o != nil {
		values["oidc.issuer"], values["oidc.client_id"] = o.Issuer, o.ClientID
		values["oidc.address_claim"] = cmp.Or(o.AddressClaim, "email")
		if len(o.MustMatch) > 0 {
			values["oidc.must_match"] = o.MustMatch
		}
		return values, nil
	}
	if at := have.settings.SAML.MetadataURL; at != "" {
		values["saml.metadata_url"] = at
	} else {
		values[settingMetadata] = have.settings.SAML.MetadataXML
	}
	return values, nil
}

// changesFrom says what is another setting in a connection than it was, or in a draft than in the one it stands
// beside. was is nil where there was none. A new draft has a state for the first time, whatever that one's is.
func (s *Service) changesFrom(was *identity.SignInConnection, now identity.SignInConnection, what string) ([]identity.AuditChange, error) {
	before := map[string]any{}
	if was != nil {
		var err error
		if before, err = s.valuesOf(*was); err != nil {
			return nil, err
		}
		if what == whatDraftMade {
			delete(before, "state")
		}
	}
	after, err := s.valuesOf(now)
	if err != nil {
		return nil, err
	}
	return identity.ChangesBetween(before, after, settingSecret, settingMetadata)
}
