package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"

	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/observability/otlplogtest"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/sms"
)

const runMainEnv = "IDENTITY_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if args, ok := os.LookupEnv(runMainEnv); ok {
		os.Args = append([]string{"identity"}, strings.Fields(args)...)
		main()
		os.Exit(0)
	}
	storetest.Main(m, os.Getenv("GATEWAY_TEST_POSTGRES_DSN"))
}

func runIdentity(t *testing.T, args string, env ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$") //nolint:gosec // G204: re-runs this test binary itself
	cmd.Env = append(os.Environ(), append([]string{runMainEnv + "=" + args}, env...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0, stdout.String(), stderr.String()
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	default:
		t.Fatalf("run identity %s: %v", args, err)
		return 0, "", ""
	}
}

func clearLoggerOTELEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		observability.EnvSDKDisabled, observability.EnvEndpoint,
		observability.EnvTracesEndpoint, observability.EnvMetricsEndpoint, observability.EnvLogsEndpoint,
		observability.EnvProtocol, observability.EnvTracesProtocol, observability.EnvMetricsProtocol, observability.EnvLogsProtocol,
		observability.EnvTracesExporter, observability.EnvMetricsExporter, observability.EnvLogsExporter,
		observability.EnvTracesSampler, observability.EnvTracesSamplerArg, observability.EnvServiceName,
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
}

func bodies(c *otlplogtest.Collector) map[string]bool {
	got := map[string]bool{}
	for _, rec := range c.Records() {
		got[rec.Body] = true
	}
	return got
}

func TestMain_EveryExitPathFlushesTheExport(t *testing.T) {
	cases := []struct {
		name     string
		args     string
		env      []string
		wantCode int
		wantLogs []string
	}{
		{
			name:     "migrate job",
			args:     "migrate",
			env:      []string{"GATEWAY_POSTGRES_DSN="},
			wantCode: 1,
			wantLogs: []string{"log_export_enabled", "identity_migrate_starting", "identity_migrate_failed"},
		},
		{
			name:     "migrate with bad arguments",
			args:     "migrate bogus",
			wantCode: 2,
			wantLogs: []string{"identity_migrate_bad_arguments"},
		},
		{
			name:     "unknown subcommand",
			args:     "bogus",
			wantCode: 2,
			wantLogs: []string{"identity_unknown_subcommand"},
		},
		{
			name:     "fatal at boot",
			args:     "",
			env:      []string{"GATEWAY_REVOCATION_MODE=bogus"},
			wantCode: 1,
			wantLogs: []string{"identity_service_starting", "identity_server_init_failed"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearLoggerOTELEnv(t)
			collector := otlplogtest.New(t)
			env := append([]string{observability.EnvEndpoint + "=" + collector.URL}, tc.env...)
			code, stdout, stderr := runIdentity(t, tc.args, env...)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d; stdout:\n%s\nstderr:\n%s", code, tc.wantCode, stdout, stderr)
			}
			got := bodies(collector)
			for _, want := range tc.wantLogs {
				if !got[want] {
					t.Errorf("collector did not receive %q (got %v)", want, got)
				}
				if !strings.Contains(stdout, `"msg":"`+want+`"`) {
					t.Errorf("stdout lacks %q; stdout:\n%s", want, stdout)
				}
			}
		})
	}
}

func TestMain_DefaultsToStdoutJSONWithoutOTel(t *testing.T) {
	clearLoggerOTELEnv(t)
	collector := otlplogtest.New(t)
	code, stdout, stderr := runIdentity(t, "bogus")
	if code != 2 {
		t.Fatalf("exit code = %d, want 2; stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, `"level":"error"`) || !strings.Contains(stdout, `"msg":"identity_unknown_subcommand"`) {
		t.Fatalf("stdout lacks production JSON line:\n%s", stdout)
	}
	if strings.Contains(stdout, "log_export_enabled") {
		t.Fatalf("export enabled unexpectedly:\n%s", stdout)
	}
	if n := len(collector.Records()); n != 0 {
		t.Fatalf("collector received %d records when disabled", n)
	}
}

func TestMain_BadOTelEndpointStopsBootNamingSetting(t *testing.T) {
	for _, tc := range []struct {
		env string
		val string
	}{
		{observability.EnvEndpoint, "collector.example.test:4318"},
		{observability.EnvLogsEndpoint, "https://user:s3cret@collector.example.test:4318"},
		{observability.EnvTracesEndpoint, "ftp://collector.example.test:4318"},
	} {
		t.Run(tc.env, func(t *testing.T) {
			clearLoggerOTELEnv(t)
			code, stdout, stderr := runIdentity(t, "", tc.env+"="+tc.val)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1; stderr:\n%s", code, stderr)
			}
			if !strings.Contains(stderr, "identity: build the logger") || !strings.Contains(stderr, tc.env) {
				t.Fatalf("stderr does not name bad setting %s:\n%s", tc.env, stderr)
			}
			if strings.Contains(stderr, "s3cret") {
				t.Fatalf("boot error leaked credential:\n%s", stderr)
			}
			if strings.Contains(stdout, "identity_service_starting") {
				t.Fatalf("service started despite invalid OTel setting:\n%s", stdout)
			}
		})
	}
}

func TestNewLogger_ExportsTheLinesTheLoggerKeeps(t *testing.T) {
	clearLoggerOTELEnv(t)
	prev := otel.GetErrorHandler()
	t.Cleanup(func() { otel.SetErrorHandler(prev) })
	collector := otlplogtest.New(t)
	t.Setenv(observability.EnvEndpoint, collector.URL)

	logger, _, closeLogger, err := newLogger(context.Background())
	if err != nil {
		t.Fatalf("newLogger: %v", err)
	}
	logger.Debug("below_production_level")
	logger.Info("kept_line")
	const repeats = 300
	for range repeats {
		logger.Info("repeated_line")
	}
	closeLogger()

	var kept, repeated int
	for _, rec := range collector.Records() {
		switch rec.Body {
		case "kept_line":
			kept++
		case "repeated_line":
			repeated++
		case "below_production_level":
			t.Errorf("debug line exported unexpectedly")
		}
	}
	if kept != 1 {
		t.Errorf("kept_line exported %d times, want 1", kept)
	}
	if repeated == 0 || repeated >= repeats {
		t.Errorf("repeated_line exported %d of %d times, want burst sampler to thin it", repeated, repeats)
	}
}

func TestNewLogger_ADroppedSignInMessageNeverExportsItsCredential(t *testing.T) {
	clearLoggerOTELEnv(t)
	prev := otel.GetErrorHandler()
	t.Cleanup(func() { otel.SetErrorHandler(prev) })
	collector := otlplogtest.New(t)
	t.Setenv(observability.EnvLogsEndpoint, collector.URL+"/v1/logs")

	logger, _, closeLogger, err := newLogger(context.Background())
	if err != nil {
		t.Fatalf("newLogger: %v", err)
	}
	const (
		address = "alice@example.com"
		number  = "+14155550123"
		code    = "731904"
		token   = "s3cr3t-reset-token"
	)
	ctx := context.Background()
	if err := email.NewLogOnly(logger).Send(ctx, email.Message{To: address, Subject: "Your sign-in code", Text: "Your code is " + code}); err != nil {
		t.Fatalf("email Send: %v", err)
	}
	if err := email.NewLogOnly(logger).Send(ctx, email.Message{To: address, Subject: "Reset your password", HTML: `<a href="https://auth.example.test/reset?token=` + token + `">Reset</a>`}); err != nil {
		t.Fatalf("email Send: %v", err)
	}
	if err := sms.NewLogOnly(logger).Send(ctx, sms.Message{To: number, Body: "Your verification code is " + code}); err != nil {
		t.Fatalf("sms Send: %v", err)
	}
	closeLogger()

	got := collector.Records()
	dropped := 0
	for _, rec := range got {
		if rec.Body == "email_disabled_no_transport" || rec.Body == "sms_disabled_no_sender" {
			dropped++
		}
		values := []string{rec.Body}
		for _, v := range rec.Attributes {
			values = append(values, v)
		}
		for _, v := range values {
			for _, secret := range []string{code, token, address, number} {
				if strings.Contains(v, secret) {
					t.Errorf("record %q exported %q", rec.Body, secret)
				}
			}
		}
	}
	if dropped != 3 {
		t.Fatalf("collector received %d dropped-message lines (records %+v), want 3", dropped, got)
	}
}

func TestFlushThenExit_FlushesBeforeExiting(t *testing.T) {
	var calls []string
	hook := flushThenExit{
		flush: func() { calls = append(calls, "flush") },
		exit:  func(code int) { calls = append(calls, fmt.Sprintf("exit %d", code)) },
	}
	hook.OnWrite(nil, nil)
	if len(calls) != 2 || calls[0] != "flush" || calls[1] != "exit 1" {
		t.Fatalf("calls = %v, want flush then exit 1", calls)
	}
}
