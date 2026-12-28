package sms

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testAzureKey = "c2VjcmV0LWtleQ==" // base64 "secret-key"
	// Written in pieces so no source line reads as a live account identifier.
	testTwilioAccount = "AC" + "0123456789abcdef" + "0123456789abcdef"
)

func TestValidateAzureConnectionString(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr string
	}{
		{"resource endpoint", "endpoint=https://acme.communication.azure.com/;accesskey=" + testAzureKey, ""},
		{"no trailing slash", "endpoint=https://acme.communication.azure.com;accesskey=" + testAzureKey, ""},
		{"upper-case host", "endpoint=https://ACME.Communication.Azure.com/;accesskey=" + testAzureKey, ""},
		{"missing accesskey", "endpoint=https://acme.communication.azure.com/", "endpoint= and accesskey="},
		{"missing endpoint", "accesskey=" + testAzureKey, "endpoint= and accesskey="},
		{"key not base64", "endpoint=https://acme.communication.azure.com/;accesskey=%%%", "accesskey must be base64"},
		{"plain http", "endpoint=http://acme.communication.azure.com/;accesskey=" + testAzureKey, "https"},
		{"other host", "endpoint=https://metadata.example.test/;accesskey=" + testAzureKey, AzureEndpointHostSuffix},
		{"loopback", "endpoint=https://127.0.0.1/;accesskey=" + testAzureKey, AzureEndpointHostSuffix},
		{"suffix as a label of another host", "endpoint=https://acme.communication.azure.com.example.test/;accesskey=" + testAzureKey, AzureEndpointHostSuffix},
		{"the bare suffix", "endpoint=https://communication.azure.com/;accesskey=" + testAzureKey, AzureEndpointHostSuffix},
		{"credentials in the url", "endpoint=https://user:pw@acme.communication.azure.com/;accesskey=" + testAzureKey, "credentials"},
		{"port", "endpoint=https://acme.communication.azure.com:8443/;accesskey=" + testAzureKey, "no port"},
		{"path", "endpoint=https://acme.communication.azure.com/internal;accesskey=" + testAzureKey, "no port, path or query"},
		{"query", "endpoint=https://acme.communication.azure.com/?x=1;accesskey=" + testAzureKey, "no port, path or query"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateAzureConnectionString(tt.input)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
			assert.NotContains(t, err.Error(), testAzureKey, "a refusal never quotes the credential")
			assert.NotContains(t, err.Error(), "pw@")
		})
	}
}

func TestValidateProviderIdentifiers(t *testing.T) {
	tests := []struct {
		name  string
		check func(string) error
		ok    []string
		bad   []string
	}{
		{
			"twilio account sid", ValidateTwilioAccountSID,
			[]string{testTwilioAccount},
			[]string{"", "AC123", testTwilioAccount + "/../x", "XX0123456789abcdef0123456789abcdef", testTwilioAccount + "0"},
		},
		{
			"aws region", ValidateAWSRegion,
			[]string{"us-east-1", "eu-central-1", "ap-southeast-2", "us-gov-west-1"},
			[]string{"", "us-east-1.evil.example.test", "US-EAST-1", "us east 1", "us-east-1/", "localhost"},
		},
		{
			"aws access key id", ValidateAWSAccessKeyID,
			[]string{"AKIA0123456789ABCDEF"},
			[]string{"", "akia0123456789abcdef", "AKIA 123", "short"},
		},
		{
			"sns sender id", ValidateSNSSenderID,
			[]string{"Acme", "Acme-1", "A"},
			[]string{"", "TwelveChars1", "has space", "no_underscore"},
		},
		{
			"sender", ValidateSender,
			[]string{"+14155550123", "MG" + strings.Repeat("0a", 16), "Acme.Co"},
			[]string{"", "has space", "a/b", "a?b=c", strings.Repeat("a", MaxSenderLen+1)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, v := range tt.ok {
				assert.NoError(t, tt.check(v), "accepts %q", v)
			}
			for _, v := range tt.bad {
				assert.Error(t, tt.check(v), "refuses %q", v)
			}
		})
	}
}
