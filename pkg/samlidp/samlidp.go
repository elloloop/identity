// Package samlidp holds what the SAML 2.0 identity provider (IdP) of a project
// signs with: a key and its self-signed certificate, which service providers
// import from the provider's metadata.
//
// No two projects sign with, or publish, the same key. A project generates its
// own (GenerateKeyPair), and the host's serves the projects that opted in to it.
package samlidp

// MetadataPath is where a provider serves its metadata, relative to its origin.
const MetadataPath = "/saml/metadata"
