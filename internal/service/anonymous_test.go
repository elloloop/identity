package service

import (
	"testing"
)

func TestProjectAnonymousConfig_Validate(t *testing.T) {
	// The block carries a single boolean; both states are valid. There is
	// deliberately no per-project retention override — the sweeper runs
	// against the default-project repo, so one would be config the server
	// silently ignores.
	if err := (ProjectAnonymousConfig{Enabled: true}).validate(); err != nil {
		t.Errorf("enabled config rejected: %v", err)
	}
	if err := (ProjectAnonymousConfig{}).validate(); err != nil {
		t.Errorf("zero config rejected: %v", err)
	}
}

func TestParseProjectConfig_AnonymousBlock(t *testing.T) {
	cfg, err := ParseProjectConfig(`{"anonymous":{"enabled":true}}`)
	if err != nil {
		t.Fatalf("ParseProjectConfig: %v", err)
	}
	if !cfg.Anonymous.Enabled {
		t.Fatalf("anonymous block = %#v", cfg.Anonymous)
	}

	// Absent block leaves the feature off.
	cfg, err = ParseProjectConfig(`{"access":{"mode":"open"}}`)
	if err != nil {
		t.Fatalf("ParseProjectConfig: %v", err)
	}
	if cfg.Anonymous.Enabled {
		t.Error("anonymous defaulted to enabled")
	}
}
