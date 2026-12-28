package tenant

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
)

// domainsRecords is the name server of the tests: what each name publishes. A name it does not have is one there is
// not. With err set for a name it gives no answer, and with silent it lets the caller wait until they give up.
type domainsRecords struct {
	mu        sync.Mutex
	published map[string][]string
	err       map[string]error
	silent    bool
	asked     int
}

func newDomainsRecords() *domainsRecords {
	return &domainsRecords{published: map[string][]string{}, err: map[string]error{}}
}

func (r *domainsRecords) LookupTXT(ctx context.Context, name string) ([]string, error) {
	r.mu.Lock()
	r.asked++
	texts, there := r.published[name]
	err, silent := r.err[name], r.silent
	r.mu.Unlock()
	switch {
	case silent:
		<-ctx.Done()
		return nil, ctx.Err()
	case err != nil:
		return nil, err
	case !there:
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return texts, nil
}

// publish puts records at a name in place of those there, and withdraw takes all of them away.
func (r *domainsRecords) publish(name string, texts ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.published[name] = texts
}

func (r *domainsRecords) withdraw(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.published, name)
}

// fails makes the server give no answer for a name, or answer again where err is nil.
func (r *domainsRecords) fails(name string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err[name] = err
}

// questions says how often the server was asked since this was last called.
func (r *domainsRecords) questions() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	asked := r.asked
	r.asked = 0
	return asked
}

func TestRecordOf(t *testing.T) {
	t.Parallel()
	name, value := recordOf("project-1", "tenant-1", "acme.example")
	assert.Equal(t, "acme.example", name)
	assert.Equal(t, "identity-domain-verify=8636a298eca132d08472aef79b19b83996e27906e245457dac37d5295fa4ef72", value,
		"what companies published stays what they are asked for")

	_, again := recordOf("project-1", "tenant-1", "ACME.example")
	assert.Equal(t, value, again, "however the domain is written")

	for name, other := range map[string][3]string{
		"another company": {"project-1", "tenant-2", "acme.example"},
		"another project": {"project-2", "tenant-1", "acme.example"},
		"another domain":  {"project-1", "tenant-1", "beta.example"},
		"a subdomain":     {"project-1", "tenant-1", "mail.acme.example"},
	} {
		t.Run(name, func(t *testing.T) {
			_, theirs := recordOf(other[0], other[1], other[2])
			assert.NotEqual(t, value, theirs)
		})
	}
	t.Run("ids that read the same one after the other", func(t *testing.T) {
		_, one := recordOf("a:1", "b", "acme.example")
		_, two := recordOf("a", "1:b", "acme.example")
		assert.NotEqual(t, one, two)
	})
}

func TestRecordBefore(t *testing.T) {
	t.Parallel()
	value := recordBefore("project-1", "acme.example")
	assert.Equal(t, "identity-domain-verify=b0bacab7b22de18ba5a9ecab622708070ec9b723ff699fe87cfc602ae2d03bc6", value,
		"what was published for a domain that was added then still proves it")
	assert.Equal(t, value, recordBefore("project-1", "Acme.Example"))
	assert.NotEqual(t, value, recordBefore("project-2", "acme.example"))
	_, now := recordOf("project-1", "tenant-1", "acme.example")
	assert.NotEqual(t, value, now)
}

func TestFoundString(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"unknown", "there", "absent"},
		[]string{recordUnknown.String(), recordThere.String(), recordAbsent.String()})
	assert.Equal(t, recordUnknown, found(0), "where nobody asked, nothing is known")
}

func TestServiceLookUp(t *testing.T) {
	t.Parallel()
	domain := identity.Domain{ID: "domain-1", ProjectID: "project-1", TenantID: "tenant-1", Domain: "acme.example"}
	_, ours := recordOf("project-1", "tenant-1", "acme.example")
	_, theirs := recordOf("project-1", "tenant-2", "acme.example")
	older := recordBefore("project-1", "acme.example")

	for name, test := range map[string]struct {
		published []string
		err       error
		legacy    bool
		want      found
		cause     string
	}{
		"there":                               {published: []string{ours}, want: recordThere},
		"among others":                        {published: []string{"v=spf1 -all", theirs, ours}, want: recordThere},
		"with space around it":                {published: []string{" " + ours + "\t"}, want: recordThere},
		"another company's":                   {published: []string{theirs}, want: recordAbsent},
		"inside another text":                 {published: []string{ours + "0", "x" + ours}, want: recordAbsent},
		"no records":                          {published: []string{}, want: recordAbsent},
		"an older one of an older domain":     {published: []string{older}, legacy: true, want: recordThere},
		"an older one of a newer domain":      {published: []string{older}, want: recordAbsent},
		"a newer one of an older domain":      {published: []string{ours}, legacy: true, want: recordThere},
		"no such name":                        {err: &net.DNSError{Err: "no such host", IsNotFound: true}, want: recordAbsent},
		"the server fails":                    {err: &net.DNSError{Err: "server misbehaving"}, want: recordUnknown, cause: "server misbehaving"},
		"the server is slow":                  {err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}, want: recordUnknown, cause: "timeout"},
		"what went wrong is not the server's": {err: errors.New("acme.example went wrong"), want: recordUnknown, cause: "*errors.errorString"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			records := newDomainsRecords()
			if test.published != nil {
				records.publish("acme.example", test.published...)
			}
			records.fails("acme.example", test.err)
			core, logs := observer.New(zapcore.InfoLevel)
			s := New(Deps{Records: records, Limits: waitsFor(60_000), Log: zap.New(core)})
			asked := domain
			asked.LegacyTxtChallenge = test.legacy

			assert.Equal(t, test.want, s.lookUp(t.Context(), asked))

			lines := logs.TakeAll()
			require.Len(t, lines, 1)
			assert.Equal(t, "domain_record_looked_up", lines[0].Message)
			want := map[string]any{"tenant_id": "tenant-1", "domain_id": "domain-1", "found": test.want.String()}
			if test.cause != "" {
				want["cause"] = test.cause
			}
			assert.Equal(t, want, lines[0].ContextMap(), "and neither the name nor the record")
		})
	}

	t.Run("no answer within the time the host allows", func(t *testing.T) {
		t.Parallel()
		records := newDomainsRecords()
		records.silent = true
		core, logs := observer.New(zapcore.InfoLevel)
		s := New(Deps{Records: records, Limits: waitsFor(1), Log: zap.New(core)})
		began := time.Now()
		assert.Equal(t, recordUnknown, s.lookUp(t.Context(), domain))
		assert.Less(t, time.Since(began), time.Minute)
		assert.Equal(t, "timeout", logs.TakeAll()[0].ContextMap()["cause"])
	})
	t.Run("how long the host allows cannot be read", func(t *testing.T) {
		t.Parallel()
		core, logs := observer.New(zapcore.InfoLevel)
		s := New(Deps{
			Records: newDomainsRecords(), Log: zap.New(core),
			Limits: func(context.Context) (Limits, error) { return Limits{}, errDomainsFault },
		})
		assert.Equal(t, recordUnknown, s.lookUp(t.Context(), domain), "which nobody takes for a record that is not there")
		assert.NotEmpty(t, logs.TakeAll()[0].ContextMap()["cause"])
	})
}

// waitsFor is the limits of a host that waits so long for a name server.
func waitsFor(ms int64) func(context.Context) (Limits, error) {
	return func(context.Context) (Limits, error) { return Limits{LookupMs: ms}, nil }
}

func TestNoSuchName(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		err  error
		want bool
	}{
		"there is none":           {&net.DNSError{IsNotFound: true}, true},
		"said through others":     {fmt.Errorf("asking: %w", &net.DNSError{IsNotFound: true}), true},
		"the server did not say":  {&net.DNSError{IsTemporary: true}, false},
		"something else happened": {errors.New("no such host"), false},
	} {
		t.Run(name, func(t *testing.T) { assert.Equal(t, test.want, noSuchName(test.err)) })
	}
}

func TestUnanswered(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		err  error
		want string
	}{
		"slow":                  {&net.DNSError{Err: "i/o timeout", Name: "acme.example", IsTimeout: true}, "timeout"},
		"given up":              {fmt.Errorf("asking: %w", context.DeadlineExceeded), "timeout"},
		"the server failed":     {&net.DNSError{Err: "server misbehaving", Name: "acme.example"}, "server misbehaving"},
		"nothing of the server": {&net.OpError{Op: "dial", Err: errors.New("acme.example")}, "*net.OpError"},
	} {
		t.Run(name, func(t *testing.T) {
			got := unanswered(test.err)
			assert.Equal(t, test.want, got)
			assert.NotContains(t, got, "acme.example")
		})
	}
}

func TestTakeable(t *testing.T) {
	t.Parallel()
	by := func(method string) *identity.Domain { return &identity.Domain{VerificationMethod: method} }
	for name, test := range map[string]struct {
		holder *identity.Domain
		theirs found
		want   bool
	}{
		"nobody has it":                        {nil, recordUnknown, true},
		"their record is there":                {by(byDNS), recordThere, false},
		"their record is gone":                 {by(byDNS), recordAbsent, true},
		"no answer about their record":         {by(byDNS), recordUnknown, false},
		"staff vouched for them":               {by(byStaff), recordAbsent, false},
		"the product gave it to them":          {by(byProduct), recordAbsent, false},
		"proved by email, and no record of it": {by(byEmail), recordAbsent, true},
	} {
		t.Run(name, func(t *testing.T) { assert.Equal(t, test.want, takeable(test.holder, test.theirs)) })
	}
}
