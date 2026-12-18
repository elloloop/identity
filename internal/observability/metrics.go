package observability

import (
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

// MeterFor returns an OpenTelemetry Meter scoped to this service from mp,
// falling back to the global MeterProvider when mp is nil.
func MeterFor(mp metric.MeterProvider) metric.Meter {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	return mp.Meter(InstrumentationName)
}
