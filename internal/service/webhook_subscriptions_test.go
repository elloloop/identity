package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	webhookProjectA = "project-acme"
)

// The secret registry and record bindings cannot collide: a record binding
// always carries a separator no project secret name has.
func TestProjectSecretNamesNeverLookLikeARecordBinding(t *testing.T) {
	for _, def := range projectSecretDefs {
		assert.NotContains(t, def.Name, recordSecretBindingSeparator, def.Name)
	}
	_, err := testSecretVault().SealRecordSecret(webhookProjectA, "no-separator", "v", time.Now())
	require.Error(t, err, "a binding without the separator is refused")
}
