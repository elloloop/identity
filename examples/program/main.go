// Command program is a program that acts for somebody at a service, and the service it acts at. Both are as small as
// they can be and still right: what they leave out, no real one may either, but storing the refresh token where the
// system keeps secrets.
//
//	go run ./examples/program -mode service
//	go run ./examples/program -mode program
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"
)

// settings are what the environment says. No secret of a person is among them.
type settings struct {
	// Service is the address of the service, which is its resource too.
	Service string
	// Address is the program's own https address, where its document is served. Empty: it registers itself.
	Address string
	// ID and Secret are those the project gave the service, for asking about tokens. Only the service has them.
	ID, Secret string
	// Issuer is the project's own origin. Only the service has it: the program is told by the service.
	Issuer string
	// Listen is the address this computer serves the service at.
	Listen string
}

// answersWithin is how long one call to another server may take.
const answersWithin = 10 * time.Second

// main runs one of the two until it is stopped.
// -mode says which of the two. An error is one line, which holds no secret.
func main() {
	mode := flag.String("mode", "program", "program or service")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	s, err := settingsOf(*mode, os.Getenv)
	if err == nil {
		client := &http.Client{
			Timeout:       answersWithin,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		err = run(ctx, *mode, s, client)
	}
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// settingsOf reads what a mode needs, and names every one that is missing at once.
// Every setting that is missing is named at once. An address is https, or http on this computer.
func settingsOf(mode string, get func(string) string) (settings, error) {
	var s settings
	needs := map[string]*string{"DEMO_SERVICE": &s.Service}
	addresses := []string{"DEMO_SERVICE"}
	switch mode {
	case "program":
		s.Address = get("DEMO_PROGRAM_ADDRESS") // Without one the program registers itself.
		if s.Address != "" && !strings.HasPrefix(s.Address, "https://") {
			return settings{}, errors.New("DEMO_PROGRAM_ADDRESS must be an https address")
		}
	case "service":
		needs["DEMO_ISSUER"], needs["DEMO_SERVICE_ID"] = &s.Issuer, &s.ID
		needs["DEMO_SERVICE_SECRET"], needs["DEMO_LISTEN"] = &s.Secret, &s.Listen
		addresses = append(addresses, "DEMO_ISSUER")
	default:
		return settings{}, errors.New("-mode is program or service")
	}
	var missing []string
	for _, name := range []string{"DEMO_SERVICE", "DEMO_ISSUER", "DEMO_SERVICE_ID", "DEMO_SERVICE_SECRET", "DEMO_LISTEN"} {
		into, needed := needs[name]
		if !needed {
			continue
		}
		if *into = get(name); *into == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return settings{}, fmt.Errorf("set %s", strings.Join(missing, ", "))
	}
	for _, name := range addresses {
		if !isSafeAddress(*needs[name]) {
			return settings{}, fmt.Errorf("%s must be https, or http on this computer", name)
		}
	}
	return s, nil
}

// run is what main does, with everything handed in.
// The service serves until ctx ends and then finishes what it began. The program acts once.
func run(ctx context.Context, mode string, s settings, client *http.Client) error {
	if mode == "program" {
		return (&program{settings: s, http: client, show: os.Stdout}).acts(ctx)
	}
	server := &http.Server{Addr: s.Listen, Handler: newService(s, client, time.Now), ReadHeaderTimeout: answersWithin}
	ended := make(chan error, 1)
	go func() { ended <- server.ListenAndServe() }()
	select {
	case err := <-ended:
		return err
	case <-ctx.Done():
	}
	finishing, cancel := context.WithTimeout(context.WithoutCancel(ctx), answersWithin)
	defer cancel()
	return server.Shutdown(finishing)
}

// isSafeAddress says whether what is sent to an address cannot be read on the way.
func isSafeAddress(address string) bool {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())
}
