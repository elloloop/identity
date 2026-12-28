package passkeys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	flagBackupEligible byte = 0x08
	flagBackupState    byte = 0x10

	assertOtherChallenge = "b3RoZXItY2hhbGxlbmdlLWJiYmJiYmJiYmJiYmJiYg"
)

// assertDevice is a passkey that signs whatever a test wants it to say.
type assertDevice struct {
	key *ecdsa.PrivateKey
	id  []byte
}

// assertAnswer is what one answer says.
type assertAnswer struct {
	challenge string
	site      string
	origin    string
	handle    string
	flags     byte
	counter   uint32
}

func newAssertDevice(t *testing.T) assertDevice {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return assertDevice{key: key, id: []byte("assert-device-0123456789")}
}

// kept is the device's passkey as a server keeps it.
func (d assertDevice) kept(t *testing.T) Kept {
	t.Helper()
	return Kept{
		CredentialID: base64.RawURLEncoding.EncodeToString(d.id),
		PublicKey:    base64.StdEncoding.EncodeToString(coseES256PublicKey(t, &d.key.PublicKey)),
		UserID:       testAssertionUserID,
	}
}

func (d assertDevice) answer(t *testing.T, a assertAnswer) string {
	t.Helper()
	site := sha256.Sum256([]byte(a.site))
	data := binary.BigEndian.AppendUint32(append(site[:], a.flags), a.counter)
	client, err := json.Marshal(map[string]any{
		"type": "webauthn.get", "challenge": a.challenge, "origin": a.origin, "crossOrigin": false,
	})
	require.NoError(t, err)
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, data...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, d.key, digest[:])
	require.NoError(t, err)
	return buildAssertionCredentialJSON(t, data, client, signature, d.id, []byte(a.handle))
}

// rightAnswer is an answer that holds for newTestService and the kept passkey of a new device.
func rightAnswer() assertAnswer {
	return assertAnswer{
		challenge: testAssertionChallenge,
		site:      "localhost",
		origin:    "http://localhost:9002",
		handle:    testAssertionUserID,
		flags:     flagUserPresent | flagUserVerified,
		counter:   7,
	}
}

func TestAssert(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		answer   func(*assertAnswer)
		kept     func(*Kept)
		verified bool
		want     Asserted
		wantErr  string // empty where the answer holds
	}{
		{name: "holds", want: Asserted{SignCount: 7, Verified: true}},
		{name: "holds where the holder must be checked", verified: true, want: Asserted{SignCount: 7, Verified: true}},
		{
			name:   "holds without a check of the holder where none is asked for",
			answer: func(a *assertAnswer) { a.flags = flagUserPresent },
			want:   Asserted{SignCount: 7},
		},
		{
			name:    "another challenge",
			answer:  func(a *assertAnswer) { a.challenge = assertOtherChallenge },
			wantErr: "passkeys: verifying authentication: ",
		},
		{
			name:    "another site's page",
			answer:  func(a *assertAnswer) { a.origin = "https://other.example" },
			wantErr: "passkeys: verifying authentication: ",
		},
		{
			name:    "a passkey of another site",
			answer:  func(a *assertAnswer) { a.site = "other.example" },
			wantErr: "passkeys: verifying authentication: ",
		},
		{
			name:    "another account's handle",
			answer:  func(a *assertAnswer) { a.handle = "somebody-else" },
			wantErr: "passkeys: verifying authentication: ",
		},
		{
			name:    "the holder not checked where it is asked for",
			answer:  func(a *assertAnswer) { a.flags = flagUserPresent },
			wantErr: "passkeys: verifying authentication: ", verified: true,
		},
		{
			name:   "a synced passkey that is in a backup now",
			answer: func(a *assertAnswer) { a.flags |= flagBackupEligible | flagBackupState },
			kept:   func(k *Kept) { k.BackupEligible = true },
			want:   Asserted{SignCount: 7, BackupState: true, Verified: true},
		},
		{
			name:   "a synced passkey that is in no backup any more",
			answer: func(a *assertAnswer) { a.flags |= flagBackupEligible },
			kept:   func(k *Kept) { k.BackupEligible, k.BackupState = true, true },
			want:   Asserted{SignCount: 7, Verified: true},
		},
		{
			name:    "a synced passkey kept without its flags",
			answer:  func(a *assertAnswer) { a.flags |= flagBackupEligible | flagBackupState },
			wantErr: "passkeys: verifying authentication: ",
		},
		{
			name:   "a device that always says 0",
			answer: func(a *assertAnswer) { a.counter = 0 },
			want:   Asserted{Verified: true},
		},
		{
			name:    "a kept id that is none",
			kept:    func(k *Kept) { k.CredentialID = "!" },
			wantErr: "passkeys: decoding stored credential ID: ",
		},
		{
			name:    "a kept key that is none",
			kept:    func(k *Kept) { k.PublicKey = "!" },
			wantErr: "passkeys: decoding stored public key: ",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			device, answer := newAssertDevice(t), rightAnswer()
			kept := device.kept(t)
			if tc.answer != nil {
				tc.answer(&answer)
			}
			if tc.kept != nil {
				tc.kept(&kept)
			}
			got, err := newTestService(t).Assert(device.answer(t, answer), testAssertionChallenge, kept, tc.verified)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.NotErrorIs(t, err, ErrCopied)
				require.Zero(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}

	t.Run("signed by another key", func(t *testing.T) {
		t.Parallel()
		_, err := newTestService(t).Assert(newAssertDevice(t).answer(t, rightAnswer()), testAssertionChallenge, newAssertDevice(t).kept(t), false)
		require.ErrorContains(t, err, "passkeys: verifying authentication: ")
	})

	t.Run("a counter that went back", func(t *testing.T) {
		t.Parallel()
		device := newAssertDevice(t)
		for _, counter := range []uint32{0, 6, 7} {
			kept, answer := device.kept(t), rightAnswer()
			kept.SignCount, answer.counter = 7, counter
			got, err := newTestService(t).Assert(device.answer(t, answer), testAssertionChallenge, kept, false)
			require.ErrorIs(t, err, ErrCopied, "counter %d after 7", counter)
			require.Zero(t, got)
		}
	})

	t.Run("not JSON", func(t *testing.T) {
		t.Parallel()
		for _, answer := range []string{"", "{", "[]", "{}"} {
			_, err := newTestService(t).Assert(answer, testAssertionChallenge, newAssertDevice(t).kept(t), false)
			require.ErrorContains(t, err, "passkeys: parsing credential request response: ", "answer %q", answer)
		}
	})
}
