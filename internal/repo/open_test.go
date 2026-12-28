package repo

import (
	"context"
	"math"
	"strings"
	"testing"
)

func TestBuildRejectsInvalidConfig(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		cfg  Config
		want string
	}{
		{"no address", Config{ProjectID: "tenant"}, "set GATEWAY_POSTGRES_DSN to its address"},
		{"no project", Config{PostgresDSN: "postgres://example"}, "no ProjectID"},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			built, err := Build(context.Background(), tt.cfg, nil)
			if err == nil || built != nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Build(%#v) = %#v, %v; want nil and an error that says %q", tt.cfg, built, err, tt.want)
			}
		})
	}
}

func TestBuild_PostgresMaxConnsExceedsInt32(t *testing.T) {
	t.Parallel()

	cfg := Config{
		PostgresDSN:      "postgres://example",
		ProjectID:        "tenant",
		PostgresMaxConns: math.MaxInt32 + 1,
	}
	_, err := Build(context.Background(), cfg, nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds int32") {
		t.Fatalf("Build with oversized max connections: err = %v, want int32 overflow", err)
	}
}
