package message

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/elloloop/identity/internal/identity"
)

// tellingMeters returns Meters and a function that reads one of their numbers. The number of each set of labels is
// under the labels as they encode, such as "outcome=bounced,project=one".
func tellingMeters(t *testing.T) (*Meters, func(name string) map[string]int64) {
	t.Helper()
	ctx := context.WithoutCancel(t.Context())
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(ctx) })
	meters, err := NewMeters(provider)
	require.NoError(t, err)

	return meters, func(name string) map[string]int64 {
		t.Helper()
		var read metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(ctx, &read))
		numbers := map[string]int64{}
		for _, scope := range read.ScopeMetrics {
			for _, m := range scope.Metrics {
				if m.Name != name {
					continue
				}
				var points []metricdata.DataPoint[int64]
				switch data := m.Data.(type) {
				case metricdata.Sum[int64]:
					points = data.DataPoints
				case metricdata.Gauge[int64]:
					points = data.DataPoints
				default:
					require.Failf(t, "a number of another kind", "%s is a %T", name, data)
				}
				for _, p := range points {
					numbers[p.Attributes.Encoded(attribute.DefaultEncoder())] = p.Value
				}
			}
		}
		return numbers
	}
}

// tellingNoMeter is a provider whose meters cannot make the number of one name.
type tellingNoMeter struct {
	metricnoop.MeterProvider
	name string
}

func (p tellingNoMeter) Meter(string, ...metric.MeterOption) metric.Meter {
	return tellingNoNumber{name: p.name}
}

type tellingNoNumber struct {
	metricnoop.Meter
	name string
}

var errTellingNoNumber = errors.New("no such number")

func (m tellingNoNumber) Int64Counter(name string, _ ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	if name == m.name {
		return nil, errTellingNoNumber
	}
	return metricnoop.Int64Counter{}, nil
}

func (m tellingNoNumber) Int64Gauge(name string, _ ...metric.Int64GaugeOption) (metric.Int64Gauge, error) {
	if name == m.name {
		return nil, errTellingNoNumber
	}
	return metricnoop.Int64Gauge{}, nil
}

func TestNewMeters(t *testing.T) {
	t.Parallel()
	t.Run("each is there under its name", func(t *testing.T) {
		t.Parallel()
		meters, read := tellingMeters(t)
		one := metric.WithAttributes(attribute.String("project", "one"))
		meters.messages.Add(t.Context(), 1, one)
		meters.reports.Add(t.Context(), 1, one)
		meters.unwanted.Add(t.Context(), 1, one)
		meters.help.Add(t.Context(), 1, one)
		meters.oldest.Record(t.Context(), 1, one)
		for _, name := range tellingNumbers {
			assert.Equal(t, map[string]int64{"project=one": 1}, read(name), name)
		}
	})
	t.Run("the process's own provider", func(t *testing.T) {
		t.Parallel()
		meters, err := NewMeters(nil)
		require.NoError(t, err)
		meters.sent(t.Context(), identity.Project{ID: "one"}, "way_added", FromProject)
	})
	for _, name := range tellingNumbers {
		t.Run("no "+name, func(t *testing.T) {
			t.Parallel()
			_, err := NewMeters(tellingNoMeter{name: name})
			require.ErrorIs(t, err, errTellingNoNumber)
			assert.ErrorContains(t, err, "message metrics")
		})
	}
}

var tellingNumbers = []string{
	"identity_messages_total", "identity_message_reports_total", "identity_invitation_reports_total",
	"identity_help_requests_total", "identity_messages_oldest_waiting_seconds",
}

func TestCountsWhatWasSent(t *testing.T) {
	t.Parallel()
	named := identity.Project{ID: "one", Look: identity.ProjectLook{SenderAddress: "news@acme.example"}}
	unnamed := identity.Project{ID: "one"}
	for name, c := range map[string]struct {
		project identity.Project
		kind    string
		whose   string
		want    string
	}{
		"under its own address": {
			project: named, kind: "way_added", whose: FromProject, want: "kind=way_added,project=one,result=sent,whose=project",
		},
		"under the host's by choice": {
			project: unnamed, kind: "way_added", whose: FromHost, want: "kind=way_added,project=one,result=sent,whose=host",
		},
		"under the host's in place of its own": {
			project: named, kind: "way_added", whose: FromHost, want: "kind=way_added,project=one,result=sent,whose=host_instead",
		},
		"a text the host pays for leaves under no address": {
			project: named, kind: "sign_in_code_text", whose: FromHost, want: "kind=sign_in_code_text,project=one,result=sent,whose=host",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			meters, read := tellingMeters(t)
			meters.sent(t.Context(), c.project, c.kind, c.whose)
			meters.sent(t.Context(), c.project, c.kind, c.whose)
			assert.Equal(t, map[string]int64{c.want: 2}, read("identity_messages_total"))
		})
	}
	t.Run("what did not go is counted apart", func(t *testing.T) {
		t.Parallel()
		meters, read := tellingMeters(t)
		meters.dropped(t.Context(), unnamed, "place_ended", FromHost)
		meters.lost(t.Context(), unnamed, "place_ended", FromNone)
		meters.unkept(t.Context(), named, "invitation", FromHost)
		assert.Equal(t, map[string]int64{
			"kind=place_ended,project=one,result=dropped,whose=host":       1,
			"kind=place_ended,project=one,result=lost,whose=none":          1,
			"kind=invitation,project=one,result=unkept,whose=host_instead": 1,
		}, read("identity_messages_total"))
	})
}

func TestReportsTheOldestWaiting(t *testing.T) {
	t.Parallel()
	now := time.UnixMilli(1_700_000_000_000)
	for name, c := range map[string]struct {
		oldest int64
		want   int64
	}{
		"none waits":         {},
		"five minutes":       {oldest: now.Add(-5 * time.Minute).UnixMilli(), want: 300},
		"less than a second": {oldest: now.UnixMilli() - 999},
		"written by a server whose clock is ahead": {oldest: now.Add(time.Minute).UnixMilli()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			meters, read := tellingMeters(t)
			meters.waiting(t.Context(), "one", now.Add(-time.Hour).UnixMilli(), now)
			meters.waiting(t.Context(), "one", c.oldest, now)
			assert.Equal(t, map[string]int64{"project=one": c.want}, read("identity_messages_oldest_waiting_seconds"))
		})
	}
}
