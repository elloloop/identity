package samlapp

import (
	"encoding/xml"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNamesIn(t *testing.T) {
	t.Parallel()
	doc := `<?xml version="1.0"?>
		<p:AuthnRequest xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_one"><!-- between two elements -->
			<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:a="urn:one" a:Kind="x">Wiki</Issuer>
			<Issuer xmlns:a="urn:two" a:Kind="x" xml:lang="en"/>
		</p:AuthnRequest>`

	names, err := namesIn([]byte(doc), "AuthnRequest")
	require.NoError(t, err)
	assert.Equal(t, []xml.Name{
		{Space: protocolSpace, Local: "AuthnRequest"},
		{Local: "ID"},
		{Space: assertionSpace, Local: "Issuer"},
		{Space: "urn:one", Local: "Kind"},
		{Local: "Issuer"},
		{Space: "urn:two", Local: "Kind"},
		{Space: xmlSpace, Local: "lang"},
	}, names, "a prefix means what the nearest element says")

	_, err = namesIn([]byte(doc), "LogoutRequest")
	require.Error(t, err, "another message than the one expected")
}
