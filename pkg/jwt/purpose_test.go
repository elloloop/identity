package jwt

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signedToken is an access token or a ticket with these claims, signed by s.
func signedToken(t *testing.T, s *memSigner, claims Claims, lasts time.Duration) string {
	t.Helper()
	signed, err := s.SignAccessToken(context.Background(), claims, lasts)
	require.NoError(t, err)
	return signed
}

// purposeName is how the constants that name a purpose are called.
var purposeName = regexp.MustCompile(`(?i)purpose|^ticket`)

// purposesInSource are the purposes this server signs tickets with, read from its source: the constants named after a
// purpose or a ticket, and whatever is written straight into a claim. A purpose somebody adds is so in every test
// here on the day it is added.
func purposesInSource(t *testing.T) map[string]bool {
	t.Helper()
	found := map[string]bool{}
	add := func(e ast.Expr) {
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return
		}
		if purpose, err := strconv.Unquote(lit.Value); err == nil && purpose != "" {
			found[purpose] = true
		}
	}
	for _, root := range []string{"../../internal", "../../pkg"} {
		require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.ValueSpec:
					for i, name := range n.Names {
						if i < len(n.Values) && purposeName.MatchString(name.Name) {
							add(n.Values[i])
						}
					}
				case *ast.KeyValueExpr:
					if key, ok := n.Key.(*ast.Ident); ok && key.Name == "Purpose" {
						add(n.Value)
					}
				}
				return true
			})
			return nil
		}))
	}
	for _, purpose := range []string{PurposePickTenant, IDTokenPurpose, "dob_completion", "passkey_enrolment", "password_change"} {
		require.True(t, found[purpose], "%s was not found in the source, so another one may be missed as well", purpose)
	}
	return found
}

func TestATicketIsNoAccessToken(t *testing.T) {
	t.Parallel()
	s := newMemSigner(t, "server-key")

	for purpose := range purposesInSource(t) {
		t.Run(purpose, func(t *testing.T) {
			t.Parallel()
			// The one who signs it asks for everything a session can open. None of it is in the ticket.
			ticket := signedToken(t, s, Claims{
				Sub: "user-1", Purpose: purpose, Opens: OpensAccount, TenantRole: "owner", TenantDuties: []string{"people"},
				BreakGlass: true, Child: true,
			}, time.Minute)
			_, err := VerifyAccessToken(ticket, s, "", "", false)
			require.ErrorIs(t, err, ErrTokenPurpose)

			_, err = VerifyPurposeToken(ticket, s, "", "", false, "another_"+purpose)
			require.Error(t, err, "a ticket for another purpose")

			if purpose == IDTokenPurpose {
				_, err = VerifyPurposeToken(ticket, s, "", "", false, purpose)
				require.Error(t, err, "an ID token is a relying party's, and no ticket of this server's")
				return
			}
			got, err := VerifyPurposeToken(ticket, s, "", "", false, purpose)
			require.NoError(t, err)
			assert.False(t, got.ServesOwn())
			assert.Empty(t, got.Opens)
			assert.Empty(t, got.TenantRole)
			assert.Empty(t, got.TenantDuties)
			assert.False(t, got.BreakGlass)
			assert.False(t, got.Child)

			_, err = VerifyPurposeToken(signedToken(t, s, Claims{Sub: "user-1", Opens: OpensAccount}, time.Minute), s, "", "", false, purpose)
			require.Error(t, err, "an access token is no ticket")
		})
	}

	t.Run("what a service may serve of the subject's own", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]struct {
			claims  Claims
			serves  bool
			subject string
		}{
			"a person's own space":       {Claims{Opens: OpensAccount, Kind: "human"}, true, SubjectHuman},
			"a session of tenants only":  {Claims{Opens: OpensTenants, Kind: "human", Tenant: "acme", TenantRole: "member"}, false, SubjectHuman},
			"an owner past the rule":     {Claims{Opens: OpensAccount, Kind: "human", Tenant: "acme", TenantRole: "owner", BreakGlass: true}, false, SubjectHuman},
			"a non-human identity's own": {Claims{Opens: OpensAccount, Kind: "non_human"}, true, SubjectNonHuman},
		} {
			c.claims.Sub = "user-1"
			got, err := VerifyAccessToken(signedToken(t, s, c.claims, time.Minute), s, "", "", false)
			require.NoError(t, err, name)
			assert.Equal(t, c.serves, got.ServesOwn(), name)
			subject, ok := got.Subject()
			assert.True(t, ok, name)
			assert.Equal(t, c.subject, subject, name)
		}
	})
}
