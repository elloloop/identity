package app

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/pkg/scim"
)

// A name an identity provider provisions greets the user in the mails the
// service sends, so one with a control character is refused as an invalid
// value on every write that sets it, and nothing is written.
func TestRepoSCIMStore_RefusesANameWithControlCharacters(t *testing.T) {
	ctx := context.Background()
	const email = "ann@example.test"
	bad := "Lee\r\nBcc: victim@example.test"

	for path, write := range map[string]func(*repoSCIMStore) error{
		"POST": func(s *repoSCIMStore) error {
			_, err := s.CreateUser(ctx, scim.User{Email: email, GivenName: "Ann", FamilyName: bad, Active: true})
			return err
		},
		"PUT": func(s *repoSCIMStore) error {
			_, err := s.ReplaceUser(ctx, "u1", scim.User{Email: email, GivenName: "Ann", FamilyName: bad, Active: true})
			return err
		},
		"PATCH familyName": func(s *repoSCIMStore) error {
			_, err := s.PatchUser(ctx, "u1", scim.UserPatch{FamilyName: &bad})
			return err
		},
		"PATCH givenName": func(s *repoSCIMStore) error {
			_, err := s.PatchUser(ctx, "u1", scim.UserPatch{GivenName: &bad})
			return err
		},
	} {
		fr := &scimFakeRepo{user: &service.User{ID: "u1", Email: email, Name: "Ann Lee", Status: service.StatusActive}}
		s := &repoSCIMStore{repo: fr, logger: zap.NewNop()}
		if err := write(s); !errors.Is(err, scim.ErrInvalidValue) {
			t.Errorf("%s with a control character in the name = %v, want ErrInvalidValue", path, err)
		}
		if fr.updateCalled {
			t.Errorf("%s wrote a name with a control character", path)
		}
	}
}
