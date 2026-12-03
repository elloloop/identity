package email

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
)

// refusingDialer records what it was asked to dial and refuses.
type refusingDialer struct {
	host string
	port int
	tls  bool
}

func (d *refusingDialer) DialSMTP(_ context.Context, host string, port int, tlsConfig *tls.Config) (net.Conn, error) {
	d.host, d.port, d.tls = host, port, tlsConfig != nil
	return nil, errors.New("address refused")
}

// Every connection goes through the injected Dialer, so a guard on it sees
// the host, the port and whether TLS is implicit before anything is dialed.
func TestSMTP_DialsThroughTheInjectedDialer(t *testing.T) {
	for name, implicit := range map[string]bool{"starttls": false, "implicit tls": true} {
		t.Run(name, func(t *testing.T) {
			dialer := &refusingDialer{}
			tr, err := NewSMTP(SMTPConfig{
				Host: "smtp.example.com", Port: 465, TLS: implicit, StartTLS: !implicit,
				From: "no-reply@example.com", Dialer: dialer,
			})
			if err != nil {
				t.Fatal(err)
			}
			err = tr.Send(context.Background(), Message{To: "user@example.com", Subject: "Hi", Text: "Hello"})
			if !errors.Is(err, ErrTransport) {
				t.Fatalf("err = %v, want ErrTransport", err)
			}
			if dialer.host != "smtp.example.com" || dialer.port != 465 || dialer.tls != implicit {
				t.Errorf("dialed %s:%d tls=%v, want smtp.example.com:465 tls=%v", dialer.host, dialer.port, dialer.tls, implicit)
			}
		})
	}
}
