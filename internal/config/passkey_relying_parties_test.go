package config

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidatePasskeyRelyingParties_Unset(t *testing.T) {
	t.Parallel()
	c := &Config{}
	require.NoError(t, c.ValidatePasskeyRelyingParties())
	assert.False(t, c.PasskeyRelyingPartiesConfigured())
}

func TestValidatePasskeyRelyingParties_ParsesEntries(t *testing.T) {
	t.Parallel()
	c := &Config{PasskeyRelyingPartiesJSON: `[
		{"host": "auth.acme.example", "rp_id": "acme.example", "rp_name": "Acme", "origins": ["https://acme.example", "https://accounts.acme.example"]},
		{"host": "acme.example", "rp_id": "acme.example", "origins": ["https://acme.example:8443"]},
		{"host": "localhost", "rp_id": "localhost", "origins": ["http://localhost:3000"]}
	]`}
	require.NoError(t, c.ValidatePasskeyRelyingParties())
	assert.True(t, c.PasskeyRelyingPartiesConfigured())

	party, ok := c.PasskeyRelyingPartyForHost("auth.acme.example")
	require.True(t, ok)
	assert.Equal(t, "acme.example", party.RPID)
	assert.Equal(t, "Acme", party.RPName)
	assert.Equal(t, []string{"https://acme.example", "https://accounts.acme.example"}, party.Origins)

	_, ok = c.PasskeyRelyingPartyForHost("auth.other.example")
	assert.False(t, ok)
}

func TestValidatePasskeyRelyingParties_Refuses(t *testing.T) {
	t.Parallel()
	tests := map[string]struct{ raw, want string }{
		"not json":             {`nope`, "JSON array"},
		"an object":            {`{"host":"auth.acme.example"}`, "JSON array"},
		"unknown field":        {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example"],"rpid":"x"}]`, "JSON array"},
		"data after the array": {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example"]}] []`, "nothing after"},
		"empty list":           {`[]`, "at least one host"},
		"no host":              {`[{"rp_id":"acme.example","origins":["https://acme.example"]}]`, "DNS name"},
		"upper-case host":      {`[{"host":"Auth.acme.example","rp_id":"acme.example","origins":["https://acme.example"]}]`, "lower-case DNS"},
		"host with a port":     {`[{"host":"auth.acme.example:443","rp_id":"acme.example","origins":["https://acme.example"]}]`, "DNS name"},
		"host with a scheme":   {`[{"host":"https://auth.acme.example","rp_id":"acme.example","origins":["https://acme.example"]}]`, "DNS name"},
		"duplicate host":       {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example"]},{"host":"auth.acme.example","rp_id":"auth.acme.example","origins":["https://auth.acme.example"]}]`, "listed twice"},
		"no rp id":             {`[{"host":"auth.acme.example","origins":["https://acme.example"]}]`, "registrable suffix of host"},
		"rp id of another":     {`[{"host":"auth.acme.example","rp_id":"widgets.example","origins":["https://widgets.example"]}]`, "registrable suffix of host"},
		"rp id look-alike":     {`[{"host":"auth.notacme.example","rp_id":"acme.example","origins":["https://acme.example"]}]`, "registrable suffix of host"},
		"rp id public suffix":  {`[{"host":"auth.acme.co.uk","rp_id":"co.uk","origins":["https://acme.co.uk"]}]`, "registrable suffix of host"},
		"rp id below the host": {`[{"host":"acme.example","rp_id":"auth.acme.example","origins":["https://auth.acme.example"]}]`, "registrable suffix of host"},
		"rp id an ip":          {`[{"host":"127.0.0.1","rp_id":"127.0.0.1","origins":["http://127.0.0.1"]}]`, "registrable suffix of host"},
		"no origins":           {`[{"host":"auth.acme.example","rp_id":"acme.example"}]`, "at least one origin"},
		"origin elsewhere":     {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://widgets.example"]}]`, "registrable suffix of origin"},
		"http origin":          {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["http://acme.example"]}]`, "must be https"},
		"origin with a path":   {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example/"]}]`, "nothing after"},
		"upper-case origin":    {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://ACME.example"]}]`, "lower-case"},
		"origin with userinfo": {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://u@acme.example"]}]`, "nothing after"},
		"wildcard host":        {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://*.acme.example"]}]`, "wildcard"},
		"unicode host":         {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://bücher.acme.example"]}]`, "punycode"},
		"empty label":          {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://..acme.example"]}]`, "DNS name"},
		"unparsable origin":    {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example/%zz"]}]`, "origin"},
		"default https port":   {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example:443"]}]`, "port"},
		"default http port":    {`[{"host":"localhost","rp_id":"localhost","origins":["http://localhost:80"]}]`, "port"},
		"empty port":           {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example:"]}]`, "port"},
		"padded port":          {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example:0443"]}]`, "port"},
		"port out of range":    {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example:99999"]}]`, "port"},
		"android origin":       {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["android:apk-key-hash:abc"]}]`, "must be https"},
		"bare origin":          {`[{"host":"auth.acme.example","rp_id":"acme.example","origins":["acme.example"]}]`, "must be https"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := &Config{PasskeyRelyingPartiesJSON: tc.raw}
			err := c.ValidatePasskeyRelyingParties()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "GATEWAY_PASSKEY_RELYING_PARTIES")
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestValidate_RefusesABadPasskeyRelyingParty(t *testing.T) {
	t.Parallel()
	c := &Config{PasskeyRelyingPartiesJSON: `[{"host":"auth.acme.example","rp_id":"widgets.example","origins":["https://widgets.example"]}]`}
	require.ErrorContains(t, c.Validate(), "GATEWAY_PASSKEY_RELYING_PARTIES")
}

func TestPasskeyRelyingPartyHosts_Sorted(t *testing.T) {
	t.Parallel()
	c := &Config{PasskeyRelyingPartiesJSON: `[
		{"host":"auth.widgets.example","rp_id":"widgets.example","origins":["https://widgets.example"]},
		{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://acme.example"]}
	]`}
	if err := c.ValidatePasskeyRelyingParties(); err != nil {
		t.Fatal(err)
	}
	got := c.PasskeyRelyingPartyHosts()
	want := []string{"auth.acme.example", "auth.widgets.example"}
	if !slices.Equal(got, want) {
		t.Errorf("hosts = %v, want %v", got, want)
	}
}

// The relying parties the host may serve are GATEWAY_PASSKEY_RP_ID and the
// table's entries together: a project's own relying party is held away from
// whichever the operator uses now or switches to.
func TestPasskeyHostRPIDs(t *testing.T) {
	t.Parallel()
	var none *Config
	assert.Empty(t, none.PasskeyHostRPIDs())
	assert.Empty(t, (&Config{}).PasskeyHostRPIDs())
	assert.Equal(t, []string{"acme.example"}, (&Config{PasskeyRPID: "acme.example"}).PasskeyHostRPIDs())

	table := &Config{
		PasskeyRPID: "acme.example",
		PasskeyRelyingPartiesJSON: `[` +
			`{"host":"id.globex.example","rp_id":"globex.example","origins":["https://id.globex.example"]},` +
			`{"host":"id.acme.example","rp_id":"acme.example","origins":["https://id.acme.example"]},` +
			`{"host":"app.acme.example","rp_id":"acme.example","origins":["https://app.acme.example"]}]`,
	}
	require.NoError(t, table.ValidatePasskeyRelyingParties())
	assert.Equal(t, []string{"acme.example", "globex.example"}, table.PasskeyHostRPIDs(), "both sources, sorted, once each")
}

// GATEWAY_PASSKEY_RP_ID is held to the one canonical spelling at boot, as an
// entry of GATEWAY_PASSKEY_RELYING_PARTIES already is, so the guard that keeps a
// project's rp_id away from the host's cannot be walked around by case.
func TestValidate_RefusesAPasskeyRPIDThatIsNotALowerCaseDNSName(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		rpID string
		ok   bool
	}{
		"lower case":        {"acme.example", true},
		"the development":   {DefaultPasskeyRPID, true},
		"unset":             {"", true},
		"mixed case":        {"Acme.Example", false},
		"upper case":        {"ACME.EXAMPLE", false},
		"with a scheme":     {"https://acme.example", false},
		"with a port":       {"acme.example:443", false},
		"with a path":       {"acme.example/app", false},
		"a trailing dot":    {"acme.example.", false},
		"an empty label":    {"acme..example", false},
		"with a wildcard":   {"*.acme.example", false},
		"with whitespace":   {"acme.example ", false},
		"a leading hyphen":  {"-acme.example", false},
		"an underscore":     {"acme_example.test", false},
		"a non-ASCII label": {"ac\u00e9me.example", false},
	} {
		err := (&Config{PasskeyRPID: tc.rpID}).ValidatePasskeyRPID()
		if tc.ok {
			require.NoError(t, err, name)
			continue
		}
		require.ErrorContains(t, err, "GATEWAY_PASSKEY_RP_ID", name)
		require.ErrorContains(t, (&Config{PasskeyRPID: tc.rpID}).Validate(), "GATEWAY_PASSKEY_RP_ID", name+" through Validate")
	}
}

func TestValidatePasskeyRelyingParties_RefusesAMixedCaseRPID(t *testing.T) {
	t.Parallel()
	for name, entry := range map[string]string{
		"rp_id":  `{"host":"auth.acme.example","rp_id":"Acme.Example","origins":["https://auth.acme.example"]}`,
		"host":   `{"host":"Auth.Acme.Example","rp_id":"acme.example","origins":["https://auth.acme.example"]}`,
		"origin": `{"host":"auth.acme.example","rp_id":"acme.example","origins":["https://Auth.Acme.Example"]}`,
	} {
		c := &Config{PasskeyRelyingPartiesJSON: "[" + entry + "]"}
		require.Error(t, c.ValidatePasskeyRelyingParties(), name)
	}
}

// A Config that skipped boot still compares case-insensitively.
func TestPasskeyHostRPIDs_AreLowerCased(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"acme.example"}, (&Config{PasskeyRPID: "Acme.Example"}).PasskeyHostRPIDs())
}
