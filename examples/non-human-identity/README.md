# A non-human identity that signs in by itself

This program is a non-human identity's runtime: a service, a job or an
automation that holds its own key and signs in to Identity with it
(ADR-0025). It shows the four things such a runtime does:

1. generate a key and print its public half and fingerprint;
2. sign in with a signed assertion, and get an access token and a session;
3. renew the session with a new assertion (there is no refresh token);
4. rotate to a new key, signed by the current one.

The private key never leaves the program. Identity stores only the public
half.

## Operator prerequisites

Run Identity with `GATEWAY_NON_HUMAN_IDENTITIES_ENABLED=true`,
`GATEWAY_REVOCATION_MODE=session` and `GATEWAY_JWT_ISSUER` set. The project's
`non_human_identities` settings apply (`access_token_seconds`,
`self_rotation`, `key_max_lifetime_days` and the rest).

## Steps

Generate a key:

```sh
go run ./examples/non-human-identity keygen -alg eddsa -out key.pem
```

It prints the algorithm, the public key (base64 of its DER
SubjectPublicKeyInfo) and its SHA-256 fingerprint.

A human with authority over the identity (its owner or a project admin,
signed in within the project's `enrollment_reauth_max_age_seconds` and with
a second factor), or the operator, enrolls that public key once with
`AddNonHumanIdentityKey` (or `AdminAddNonHumanIdentityKey`). The response
names the key's `key_id`; compare its fingerprint with the one printed above.

Then run the identity:

```sh
DEMO_IDENTITY_URL=https://id.example.test \
DEMO_IDENTITY_ISSUER=https://id.example.test \
DEMO_PROJECT_ID=acme \
DEMO_PROJECT_KEY=pk_example \
DEMO_NON_HUMAN_IDENTITY_ID=<the identity's id> \
DEMO_KEY_ID=<the enrolled key's id> \
DEMO_KEY_FILE=key.pem \
DEMO_NEXT_KEY_FILE=next.pem \
go run ./examples/non-human-identity run
```

It signs in, renews the session and rotates to a new key, which it writes to
`DEMO_NEXT_KEY_FILE`. Its owner is emailed about the rotation. Use the new
key, with the key id the program printed, from then on: the old one keeps
working for the project's `rotation_overlap_hours`.

Every assertion is good for one minute and once only. Identity judges its
time on its own clock and allows ten seconds of clock skew.
