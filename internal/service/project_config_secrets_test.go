package service

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// A stored config with a secret at every kind of secret path: a provider's
// client secret, Apple's private key, a host client's secret under two
// free keys, and the assurance service-account key.
const storedWithSecrets = `{
	"oauth": {
		"google": {"client_id": "google-id", "client_secret_enc": "ct-google"},
		"apple": {"client_id": "apple-id", "team_id": "TEAM", "key_id": "KEY", "private_key_enc": "ct-apple"},
		"hosts": {"auth.acme.example": {"google": {"client_id": "host-id", "client_secret_enc": "ct-host"}}}
	},
	"assurance": {"android": {"package_name": "com.acme.app", "cert_sha256_digests": ["AA:BB"], "service_account_key_enc": "ct-play"}},
	"access": {"mode": "open"}
}`

func TestRedactConfigSecrets_RemovesEverySecretAndNothingElse(t *testing.T) {
	got, err := redactConfigSecrets(storedWithSecrets)
	if err != nil {
		t.Fatalf("redactConfigSecrets: %v", err)
	}
	for _, ciphertext := range []string{"ct-google", "ct-apple", "ct-host", "ct-play"} {
		if strings.Contains(got, ciphertext) {
			t.Errorf("redacted config still holds %q: %s", ciphertext, got)
		}
	}
	want := map[string]any{
		"oauth": map[string]any{
			"google": map[string]any{"client_id": "google-id"},
			"apple":  map[string]any{"client_id": "apple-id", "team_id": "TEAM", "key_id": "KEY"},
			"hosts":  map[string]any{"auth.acme.example": map[string]any{"google": map[string]any{"client_id": "host-id"}}},
		},
		"assurance": map[string]any{"android": map[string]any{"package_name": "com.acme.app", "cert_sha256_digests": []any{"AA:BB"}}},
		"access":    map[string]any{"mode": "open"},
	}
	if !reflect.DeepEqual(decodeForTest(t, got), want) {
		t.Fatalf("redacted = %s, want %v", got, want)
	}
}

// The parser reads keys without regard to case, so every spelling of a
// secret is withheld.
func TestRedactConfigSecrets_AnySpelling(t *testing.T) {
	got, err := redactConfigSecrets(`{"OAuth": {"Google": {"client_id": "id", "Client_Secret_Enc": "ct"}}}`)
	if err != nil {
		t.Fatalf("redactConfigSecrets: %v", err)
	}
	if strings.Contains(got, `"ct"`) {
		t.Fatalf("a differently spelled secret was returned: %s", got)
	}
}

func TestKeepConfigSecrets(t *testing.T) {
	redacted, err := redactConfigSecrets(storedWithSecrets)
	if err != nil {
		t.Fatal(err)
	}

	// Writing back what was read keeps every secret.
	kept, err := keepConfigSecrets(storedWithSecrets, redacted)
	if err != nil {
		t.Fatalf("keepConfigSecrets: %v", err)
	}
	if !reflect.DeepEqual(decodeForTest(t, kept), decodeForTest(t, storedWithSecrets)) {
		t.Fatalf("written back = %s, want the stored config", kept)
	}

	// A secret the caller gives is theirs.
	next := strings.Replace(redacted, `"client_id":"google-id"`, `"client_id":"google-id","client_secret_enc":"ct-new"`, 1)
	kept, err = keepConfigSecrets(storedWithSecrets, next)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(kept, "ct-new") || strings.Contains(kept, "ct-google") {
		t.Fatalf("a given secret was not the one stored: %s", kept)
	}

	// Removing the object a secret sits in removes the secret.
	kept, err = keepConfigSecrets(storedWithSecrets, `{"oauth": {"google": {"client_id": "google-id"}}, "access": {"mode": "open"}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"ct-apple", "ct-host", "ct-play"} {
		if strings.Contains(kept, gone) {
			t.Errorf("%q survived the removal of its object: %s", gone, kept)
		}
	}
	if !strings.Contains(kept, "ct-google") {
		t.Errorf("the google secret, whose object stayed, was dropped: %s", kept)
	}
}

// The operator RPCs read without secrets and write back with them kept.
func TestProjectConfig_SecretsAreWriteOnly(t *testing.T) {
	f := newAdminFixture(testAdminSecret)
	ctx := context.Background()
	secret := OperatorCredentials{AdminSecret: testAdminSecret}
	const projectID = "proj-secrets"
	f.projects.projects[projectID] = &AdminProject{ID: projectID}
	f.projects.configs[projectID] = storedWithSecrets

	read, version, err := f.svc.GetProjectConfig(ctx, secret, projectID)
	if err != nil {
		t.Fatalf("GetProjectConfig: %v", err)
	}
	if strings.Contains(read, "ct-") {
		t.Fatalf("GetProjectConfig returned a secret: %s", read)
	}

	written, _, err := f.svc.UpsertProjectConfig(ctx, secret, projectID, read, &version)
	if err != nil {
		t.Fatalf("writing back the read config: %v", err)
	}
	if strings.Contains(written, "ct-") {
		t.Fatalf("UpsertProjectConfig returned a secret: %s", written)
	}
	if !reflect.DeepEqual(decodeForTest(t, f.projects.configs[projectID]), decodeForTest(t, storedWithSecrets)) {
		t.Fatalf("stored after writing back = %s, want the secrets kept", f.projects.configs[projectID])
	}
}
