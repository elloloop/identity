package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateHTTPSOrLoopbackURL(t *testing.T) {
	for _, raw := range []string{
		"https://app.example/back",
		"https://app.example:8443",
		"http://localhost:3000/back",
		"http://LocalHost",
		"http://127.0.0.1",
		"http://127.8.9.10:80",
		"http://[::1]:3000",
	} {
		assert.NoError(t, ValidateHTTPSOrLoopbackURL(raw), raw)
	}
	for _, raw := range []string{
		"",
		"app.example/back",
		"/back",
		"https://",
		"https://:443",
		"https://app.example:0",
		"https://app.example:65536",
		"http://app.example",
		"http://localhost.example",
		"http://127.0.0.1.example",
		"http://10.0.0.1",
		"http://[::2]",
		"ftp://localhost",
		"com.acme.app://back",
		"https://app.example/%zz",
	} {
		assert.Error(t, ValidateHTTPSOrLoopbackURL(raw), raw)
	}
}

func TestValidateHTTPSOrLoopbackURLDoesNotRepeatAPassword(t *testing.T) {
	for _, raw := range []string{
		"http://sam:hunter2@app.example",
		"ftp://sam:hunter2@app.example",
		"https://sam:hunter2@app.example:99999",
	} {
		err := ValidateHTTPSOrLoopbackURL(raw)
		require.Error(t, err, raw)
		assert.NotContains(t, err.Error(), "hunter2", raw)
	}
}
