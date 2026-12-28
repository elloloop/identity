package app

import (
	"context"

	"github.com/elloloop/identity/internal/apps"
	"github.com/elloloop/identity/internal/service"
)

// samlKeys gives the apps the SAML key of a project, which the older settings of projects hold sealed.
type samlKeys struct {
	keys *service.SAMLSigningKeys
}

var _ apps.SAMLKeys = samlKeys{}

func (k samlKeys) Open(ctx context.Context) (*apps.SAMLKey, error) {
	key, err := k.keys.Open(ctx)
	return (*apps.SAMLKey)(key), err
}

func (k samlKeys) Replace(ctx context.Context, next func(current *apps.SAMLKey) (apps.SAMLKey, error)) error {
	return k.keys.Replace(ctx, func(current *service.SAMLSigningKey) (service.SAMLSigningKey, error) {
		key, err := next((*apps.SAMLKey)(current))
		return service.SAMLSigningKey(key), err
	})
}
