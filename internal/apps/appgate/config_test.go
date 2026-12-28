package appgate

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gateConfig returns the settings of a gate with two tools: one whose proxy hands redirects on, and one whose does not.
func gateConfig() Config {
	return Config{
		Listen: "127.0.0.1:9091", Issuer: "https://login.example.com/oidc", API: "https://login.example.com",
		KeyFile: "key", NetworkHeader: "X-Real-Ip",
		Tools: []Tool{
			{
				Name: "reports", Origin: "https://reports.example.com", ClientID: "oidc_reports", SecretFile: "reports", Redirects: true,
				Headers: Headers{User: "X-User", Name: "X-Name", Address: "X-Email", Role: "X-Role"},
			},
			{
				Name: "wiki", Origin: "https://wiki.example.com", ClientID: "oidc_wiki", SecretFile: "wiki",
				Headers: Headers{Address: "Remote-Email"},
			},
		},
	}
}

// gateFiles writes the settings and the files they name into a directory, and returns the path of the settings.
func gateFiles(t *testing.T, c Config, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	c.KeyFile = filepath.Join(dir, c.KeyFile)
	for i := range c.Tools {
		c.Tools[i].SecretFile = filepath.Join(dir, c.Tools[i].SecretFile)
	}
	for name, text := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600))
	}
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	path := filepath.Join(dir, "gate.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return path
}

// gateSecrets are the files that the settings of gateConfig name.
func gateSecrets() map[string]string {
	return map[string]string{
		"key":     base64.StdEncoding.EncodeToString(gateKey(7)) + "\n",
		"reports": "the secret of reports \r\n",
		"wiki":    "the secret of the wiki",
	}
}

func TestReadConfig(t *testing.T) {
	t.Parallel()

	t.Run("two tools", func(t *testing.T) {
		t.Parallel()
		c, key, err := ReadConfig(gateFiles(t, gateConfig(), gateSecrets()))
		require.NoError(t, err)
		assert.Equal(t, gateKey(7), key)
		require.Len(t, c.Tools, 2)
		assert.Equal(t, "the secret of reports", c.Tools[0].secret)
		assert.Equal(t, "the secret of the wiki", c.Tools[1].secret)
		assert.Equal(t, gateConfig().Tools[0].Headers, c.Tools[0].Headers)
		assert.Equal(t, "X-Real-Ip", c.NetworkHeader)
		assert.True(t, c.Tools[0].Redirects)
		assert.False(t, c.Tools[1].Redirects)
	})

	for name, tt := range map[string]struct {
		change func(files map[string]string)
		says   string
	}{
		"no key":              {func(files map[string]string) { delete(files, "key") }, "key_file"},
		"a short key":         {func(files map[string]string) { files["key"] = "a2VwdC1zZWNyZXQ=" }, "key_file"},
		"a key in no base64":  {func(files map[string]string) { files["key"] = "kept-secret!" }, "key_file"},
		"an empty key":        {func(files map[string]string) { files["key"] = "\n" }, "key_file"},
		"no secret of a tool": {func(files map[string]string) { delete(files, "wiki") }, "tool wiki: secret_file"},
		"an empty secret":     {func(files map[string]string) { files["reports"] = " \n" }, "tool reports: secret_file"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := gateSecrets()
			tt.change(files)
			_, key, err := ReadConfig(gateFiles(t, gateConfig(), files))
			require.ErrorContains(t, err, tt.says)
			assert.Nil(t, key)
			for _, text := range files {
				if text = strings.TrimSpace(text); text != "" {
					assert.NotContains(t, err.Error(), text)
				}
			}
		})
	}

	t.Run("settings with a fault", func(t *testing.T) {
		t.Parallel()
		c := gateConfig()
		c.Tools[1].Origin = "http://wiki.example.com"
		_, _, err := ReadConfig(gateFiles(t, c, gateSecrets()))
		require.ErrorContains(t, err, "tool wiki: origin")
	})

	for name, tt := range map[string]struct{ text, says string }{
		"an unknown field":           {`{"listen": ":1", "colour": "blue"}`, "colour"},
		"an unknown field of a tool": {`{"tools": [{"name": "wiki", "secret": "kept-secret"}]}`, "secret"},
		"no JSON":                    {`listen = :1`, "reading the settings"},
		"two of them":                {`{} {}`, "something comes after them"},
		"empty":                      {``, "reading the settings"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "gate.json")
			require.NoError(t, os.WriteFile(path, []byte(tt.text), 0o600))
			_, _, err := ReadConfig(path)
			require.ErrorContains(t, err, tt.says)
			assert.NotContains(t, err.Error(), "kept-secret")
		})
	}

	t.Run("a missing file", func(t *testing.T) {
		t.Parallel()
		_, _, err := ReadConfig(filepath.Join(t.TempDir(), "gate.json"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}

func TestCheckConfig(t *testing.T) {
	t.Parallel()
	require.NoError(t, check(gateConfig()))

	headers := func(change func(h *Headers)) func(c *Config) {
		return func(c *Config) { change(&c.Tools[0].Headers) }
	}
	for name, tt := range map[string]struct {
		change func(c *Config)
		says   string
	}{
		"no listen":               {func(c *Config) { c.Listen = "" }, "listen"},
		"no issuer":               {func(c *Config) { c.Issuer = "" }, "issuer"},
		"an issuer over http":     {func(c *Config) { c.Issuer = "http://login.example.com" }, "issuer"},
		"an issuer with a query":  {func(c *Config) { c.Issuer += "?a=b" }, "issuer"},
		"an issuer with an end":   {func(c *Config) { c.Issuer += "#a" }, "issuer"},
		"an issuer with a user":   {func(c *Config) { c.Issuer = "https://alice@login.example.com" }, "issuer"},
		"no API":                  {func(c *Config) { c.API = "" }, "api"},
		"an API over http":        {func(c *Config) { c.API = "http://10.0.0.1" }, "api"},
		"an API with a query":     {func(c *Config) { c.API += "?" }, "api"},
		"no network header":       {func(c *Config) { c.NetworkHeader = "" }, "network_header"},
		"a bad network header":    {func(c *Config) { c.NetworkHeader = "X Real Ip" }, "network_header"},
		"no tool":                 {func(c *Config) { c.Tools = nil }, "tools"},
		"no name":                 {func(c *Config) { c.Tools[1].Name = "" }, "tool 2: name"},
		"a name in capitals":      {func(c *Config) { c.Tools[0].Name = "Reports" }, "tool 1: name"},
		"a name with a slash":     {func(c *Config) { c.Tools[0].Name = "a/b" }, "tool 1: name"},
		"a name that is too long": {func(c *Config) { c.Tools[0].Name = strings.Repeat("a", 64) }, "tool 1: name"},
		"two of one name":         {func(c *Config) { c.Tools[1].Name = "reports" }, "tool reports: name"},
		"no origin":               {func(c *Config) { c.Tools[0].Origin = "" }, "tool reports: origin"},
		"an origin over http":     {func(c *Config) { c.Tools[0].Origin = "http://reports.example.com" }, "tool reports: origin"},
		"an origin with a path":   {func(c *Config) { c.Tools[0].Origin += "/" }, "tool reports: origin"},
		"an origin with a user":   {func(c *Config) { c.Tools[0].Origin = "https://alice@reports.example.com" }, "tool reports: origin"},
		"an origin with no host":  {func(c *Config) { c.Tools[0].Origin = "https://:443" }, "tool reports: origin"},
		"two on one host":         {func(c *Config) { c.Tools[1].Origin = "https://Reports.example.com:8443" }, "tool wiki: origin"},
		"no client":               {func(c *Config) { c.Tools[1].ClientID = "" }, "tool wiki: client_id"},
		"nothing says who":        {headers(func(h *Headers) { h.User, h.Address = "", "" }), "user or address"},
		"a header with a space":   {headers(func(h *Headers) { h.Name = "X Name" }), "name"},
		"two headers alike":       {headers(func(h *Headers) { h.Role = "x-user" }), "role"},
		"the host":                {headers(func(h *Headers) { h.User = "Host" }), "user"},
		"cookies":                 {headers(func(h *Headers) { h.User = "Cookie" }), "user"},
		"a cookie to be set":      {headers(func(h *Headers) { h.User = "Set-Cookie" }), "user"},
		"a credential":            {headers(func(h *Headers) { h.Address = "authorization" }), "address"},
		"the connection":          {headers(func(h *Headers) { h.Name = "Connection" }), "name"},
		"where to go next":        {headers(func(h *Headers) { h.Name = "Location" }), "name"},
		"the length":              {headers(func(h *Headers) { h.Name = "Content-Length" }), "name"},
		"a word of the browser":   {headers(func(h *Headers) { h.Role = "Sec-Fetch-Site" }), "role"},
		"a word of the proxy":     {headers(func(h *Headers) { h.Role = "PROXY-USER" }), "role"},
	} {
		c := gateConfig()
		tt.change(&c)
		assert.ErrorContains(t, check(c), tt.says, name)
	}

	for name, change := range map[string]func(c *Config){
		"both on this machine": func(c *Config) { c.Issuer, c.API = "http://localhost:8080/oidc", "http://127.0.0.1:8080" },
		"the newer address":    func(c *Config) { c.API = "http://[::1]:8080" },
		"a port of its own":    func(c *Config) { c.Tools[0].Origin = "https://reports.example.com:8443" },
		"only the user":        func(c *Config) { c.Tools[0].Headers = Headers{User: "X-User"} },
	} {
		c := gateConfig()
		change(&c)
		assert.NoError(t, check(c), name)
	}
}
