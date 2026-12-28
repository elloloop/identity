package sms

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/elloloop/identity/pkg/netguard"
)

// A project names its own provider account, so each value it supplies that
// ends up in a URL, a signed request or a sender field is checked against
// the shape the provider gives it. The errors say what is wrong and never
// repeat a value, which may be a credential.

// AzureEndpointHostSuffix is what the host of a project's own Azure
// Communication Services endpoint must end in. A resource's endpoint is
// always a name under it, so a connection string naming any other host is
// an attempt to make the server call somewhere else with the project's
// signed requests.
const AzureEndpointHostSuffix = ".communication.azure.com"

// MaxSenderLen bounds a sender id or number. The longest is the SID of a
// Twilio messaging service: "MG" and 32 hex digits. An E.164 number is at most
// 16 characters with its '+', and an alphanumeric sender id at most 11.
const MaxSenderLen = 34

var (
	// twilioAccountSID is the shape of a Twilio account SID: "AC" and 32
	// hex digits. It goes into the request path, so nothing else may pass.
	twilioAccountSID = regexp.MustCompile(`^AC[0-9a-fA-F]{32}$`)
	// awsRegion is the shape of an AWS region name such as us-east-1. It
	// forms the host of the SNS endpoint, so nothing else may pass.
	awsRegion = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)
	// awsAccessKeyID is the shape of an IAM access key id.
	awsAccessKeyID = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	// snsSenderID is an SNS alphanumeric sender id: 1 to 11 letters, digits
	// and hyphens.
	snsSenderID = regexp.MustCompile(`^[A-Za-z0-9-]{1,11}$`)
	// senderField is a sender number or id a provider takes in its From
	// field: a '+' number, a messaging service SID or an alphanumeric id.
	senderField = regexp.MustCompile(`^[A-Za-z0-9+._-]+$`)
)

// ValidateTwilioAccountSID checks a Twilio account SID.
func ValidateTwilioAccountSID(sid string) error {
	if !twilioAccountSID.MatchString(sid) {
		return errors.New("must be a Twilio account SID: AC followed by 32 hexadecimal digits")
	}
	return nil
}

// ValidateAWSRegion checks an AWS region name for the SNS sender.
func ValidateAWSRegion(region string) error {
	if !awsRegion.MatchString(region) {
		return errors.New("must be an AWS region name such as us-east-1")
	}
	return nil
}

// ValidateAWSAccessKeyID checks an IAM access key id.
func ValidateAWSAccessKeyID(id string) error {
	if !awsAccessKeyID.MatchString(id) {
		return errors.New("must be an AWS access key id: upper-case letters and digits")
	}
	return nil
}

// ValidateSNSSenderID checks an SNS alphanumeric sender id.
func ValidateSNSSenderID(id string) error {
	if !snsSenderID.MatchString(id) {
		return errors.New("must be 1 to 11 letters, digits or hyphens")
	}
	return nil
}

// ValidateSender checks the From of a Twilio or Azure sender: a '+' number, a
// messaging service SID or an alphanumeric sender id.
func ValidateSender(from string) error {
	if len(from) > MaxSenderLen || !senderField.MatchString(from) {
		return fmt.Errorf("must be a phone number or sender id of at most %d letters, digits, '+', '.', '_' or '-'", MaxSenderLen)
	}
	return nil
}

// ValidateAzureConnectionString checks a project's Azure Communication
// Services connection string: both parts present, the access key base64, and
// the endpoint an https URL on a host under AzureEndpointHostSuffix with no
// credentials, port, path or query. The connection string is a credential,
// so the error never quotes any part of it.
func ValidateAzureConnectionString(connectionString string) error {
	endpoint, accessKey, err := ParseAzureConnectionString(connectionString)
	if err != nil {
		return errors.New("must contain endpoint= and accesskey=")
	}
	if _, err := NewAzure(AzureConfig{Endpoint: endpoint, AccessKey: accessKey, From: "x"}); err != nil {
		return errors.New("accesskey must be base64")
	}
	return validateAzureEndpoint(endpoint)
}

func validateAzureEndpoint(endpoint string) error {
	if err := netguard.ValidateHTTPSURL(endpoint, "endpoint"); err != nil {
		return errors.New("endpoint must be an absolute https:// URL without credentials")
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return errors.New("endpoint must be an absolute https:// URL")
	}
	host := strings.ToLower(u.Hostname())
	if !strings.HasSuffix(host, AzureEndpointHostSuffix) {
		return fmt.Errorf("endpoint must be a host under %s", AzureEndpointHostSuffix)
	}
	if u.Port() != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("endpoint must be the resource's address alone, with no port, path or query")
	}
	return nil
}
