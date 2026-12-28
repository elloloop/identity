// Package appgate stands in front of tools that sign nobody in, or whose own sessions nobody can end. A proxy asks it
// about every request. It signs a person in as any app does, asks the identity service about their app session, a
// minute apart at most, and gives back who they are and as what.
//
// It is a program of its own: it holds the credentials of its tools' apps, keeps nothing on disk, and speaks to the
// identity service only by its public addresses. One serves every tool, and several of them serve the same tools
// without knowing of each other: what a browser carries is sealed with a key they share.
package appgate

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/chacha20poly1305"
)

// Config is how one gate is set, read from a JSON file.
type Config struct {
	// Listen is where it answers, on a network that only the proxy reaches.
	Listen string `json:"listen"`
	// Issuer is the identity service's issuer for the project, and API where its calls are.
	Issuer string `json:"issuer"`
	API    string `json:"api"`
	// KeyFile holds the 32 bytes that seal what browsers carry, in base64. A new one signs everybody out of the tools.
	KeyFile string `json:"key_file"`
	// NetworkHeader is the header in which the proxy says where a request came from. The proxy sets it over whatever a
	// browser sent.
	NetworkHeader string `json:"network_header"`
	Tools         []Tool `json:"tools"`
}

// Tool is one tool behind the gate.
type Tool struct {
	// Name is what the proxy calls it: small letters, digits and dashes.
	Name string `json:"name"`
	// Origin is where people reach it, https and a host.
	Origin string `json:"origin"`
	// ClientID and SecretFile are its app's, of kind gate.
	ClientID   string  `json:"client_id"`
	SecretFile string  `json:"secret_file"`
	Headers    Headers `json:"headers"`
	// Redirects says that the proxy hands a redirect on to the browser. One that does not is answered 401, with the
	// address in Location for the proxy to use.
	Redirects bool `json:"redirects"`

	secret string
}

// Headers are the names under which a tool reads who is there. One that is left empty is not sent.
type Headers struct {
	User    string `json:"user"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Role    string `json:"role"`
}

// The times of a gate.
const (
	// askWaits is how long one request waits for the identity service.
	askWaits = 2 * time.Second
	// askPause is how long the gate goes without asking after the service did not answer, so that an outage does not
	// make every request wait.
	askPause = 5 * time.Second
	// signInLasts is how long somebody may take to sign in.
	signInLasts = 15 * time.Minute
)

// The shapes of what a gate is set with.
var (
	toolName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	headerName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)
)

// ReadConfig reads a gate's settings and the secrets they name. An error names the tool and the field, and never what a
// secret file held.
func ReadConfig(path string) (Config, []byte, error) {
	var c Config
	raw, err := os.ReadFile(path) //nolint:gosec // Whoever starts the gate names its file.
	if err != nil {
		return Config{}, nil, fmt.Errorf("reading the settings of the gate: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c); err != nil {
		return Config{}, nil, fmt.Errorf("reading the settings of the gate: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Config{}, nil, errors.New("reading the settings of the gate: something comes after them")
	}
	if err := check(c); err != nil {
		return Config{}, nil, fmt.Errorf("the settings of the gate: %w", err)
	}
	key, err := readKey(c.KeyFile)
	if err != nil {
		return Config{}, nil, fmt.Errorf("key_file: %w", err)
	}
	for i, tool := range c.Tools {
		if c.Tools[i].secret, err = readSecret(tool.SecretFile); err != nil {
			return Config{}, nil, fmt.Errorf("tool %s: secret_file: %w", tool.Name, err)
		}
	}
	return c, key, nil
}

// readKey reads the 32 bytes that seal what browsers carry.
func readKey(path string) ([]byte, error) {
	text, err := readSecret(path)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(key) != chacha20poly1305.KeySize {
		return nil, errors.New("it does not hold 32 bytes in base64")
	}
	return key, nil
}

// readSecret reads a file that holds one secret. An editor leaves a line break at its end, which is none of the secret.
func readSecret(path string) (string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // The settings name it, and whoever starts the gate writes those.
	if err != nil {
		return "", fmt.Errorf("reading a secret: %w", err)
	}
	secret := strings.TrimRightFunc(string(raw), unicode.IsSpace)
	if secret == "" {
		return "", errors.New("the file is empty")
	}
	return secret, nil
}

// check says what is wrong with a gate's settings.
func check(c Config) error {
	const address = "an https address, or http on this machine, with nothing after its path"
	switch {
	case c.Listen == "":
		return errors.New("listen: it is not set")
	case !goodAddress(c.Issuer):
		return errors.New("issuer: " + address)
	case !goodAddress(c.API):
		return errors.New("api: " + address)
	case !headerName.MatchString(c.NetworkHeader):
		return errors.New("network_header: the name of the header in which the proxy says where a request came from")
	case len(c.Tools) == 0:
		return errors.New("tools: there is none")
	}
	names, hosts := map[string]bool{}, map[string]bool{}
	for i, tool := range c.Tools {
		if !toolName.MatchString(tool.Name) {
			return errors.New("tool " + strconv.Itoa(i+1) + ": name: small letters, digits and dashes, 63 at most")
		}
		if names[tool.Name] {
			return fmt.Errorf("tool %s: name: another tool has it", tool.Name)
		}
		names[tool.Name] = true
		host := originHost(tool.Origin)
		if host == "" {
			return fmt.Errorf("tool %s: origin: https and a host, with nothing after it", tool.Name)
		}
		if hosts[host] {
			return fmt.Errorf("tool %s: origin: another tool is on this host, and the two would share their cookies", tool.Name)
		}
		hosts[host] = true
		if tool.ClientID == "" {
			return fmt.Errorf("tool %s: client_id: it is not set", tool.Name)
		}
		if err := checkHeaders(tool.Headers); err != nil {
			return fmt.Errorf("tool %s: headers: %w", tool.Name, err)
		}
	}
	return nil
}

// checkHeaders says what is wrong with the names under which a tool reads who is there.
func checkHeaders(h Headers) error {
	if h.User == "" && h.Address == "" {
		return errors.New("user or address: the tool would not know who is there")
	}
	seen := map[string]bool{}
	for _, header := range []struct{ field, name string }{
		{"user", h.User}, {"name", h.Name}, {"address", h.Address}, {"role", h.Role},
	} {
		if header.name == "" {
			continue
		}
		name := strings.ToLower(header.name)
		switch {
		case !headerName.MatchString(name):
			return errors.New(header.field + ": letters, digits, dashes and underscores, 100 at most")
		case hasMeaning(name):
			return errors.New(header.field + ": this header has a meaning of its own")
		case seen[name]:
			return errors.New(header.field + ": another one has this name")
		}
		seen[name] = true
	}
	return nil
}

// hasMeaning says whether a proxy or a browser gives a header, in small letters, a meaning of its own.
func hasMeaning(name string) bool {
	switch name {
	case "host", "cookie", "set-cookie", "authorization", "location",
		"connection", "upgrade", "transfer-encoding", "content-length":
		return true
	default:
		return strings.HasPrefix(name, "sec-") || strings.HasPrefix(name, "proxy-")
	}
}

// goodAddress says whether an address is https, or http on this machine, and ends with its path.
func goodAddress(address string) bool {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(address, "?#") {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && onThisMachine(u.Hostname())
}

// onThisMachine says whether a host is the machine the gate runs on.
func onThisMachine(host string) bool {
	if host == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.IsLoopback()
}

// originHost returns the host of an address that is https and a host alone, in small letters, and nothing for any other.
// Two ports of one host share their cookies, so it leaves the port out.
func originHost(origin string) string {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || origin != "https://"+u.Host {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
