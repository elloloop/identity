package jwttest

import (
	"context"
	"testing"
	"time"

	"github.com/elloloop/identity/pkg/jwt"
)

// AssertNonHumanIdentityProfile applies the non-human identity token-profile
// contract to each signer backend.
func AssertNonHumanIdentityProfile(t *testing.T, signer jwt.NonHumanIdentitySigner) {
	t.Helper()
	now := time.Now().Unix()
	claims := jwt.NonHumanIdentityAccessClaims{Sub: "agent", Kind: "agent", Actor: jwt.DelegatedActor{Sub: "approver"}, Issuer: "https://auth.example.test", Project: "project", Audience: []string{"https://api.example.test"}, EnrollmentID: "enrollment", DeviceID: "device", Reference: "reference", IssuedAt: now, ExpiresAt: now + 300, JWTID: "token-id"}
	token, err := signer.SignNonHumanIdentityAccessToken(context.Background(), claims)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := jwt.VerifyNonHumanIdentityAccessToken(token, signer, claims.Issuer, claims.Project, claims.Audience[0])
	if err != nil || actual == nil || actual.Sub != claims.Sub || actual.EnrollmentID != claims.EnrollmentID || actual.DeviceID != claims.DeviceID || actual.Reference != claims.Reference {
		t.Fatalf("non-human identity profile roundtrip: claims=%+v err=%v", actual, err)
	}
	if _, err = jwt.VerifyAccessToken(token, signer, "", "", false); err == nil {
		t.Fatal("non-human identity token accepted as human access")
	}
	if _, err = jwt.VerifyDelegatedAccessToken(token, signer, claims.Issuer, claims.Project, claims.Audience[0]); err == nil {
		t.Fatal("non-human identity token accepted as delegated access")
	}
	claims.Reference = ""
	if _, err = signer.SignNonHumanIdentityAccessToken(context.Background(), claims); err == nil {
		t.Fatal("incomplete profile signed")
	}
}
