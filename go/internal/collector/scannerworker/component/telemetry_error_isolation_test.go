// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package component

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkcollector "github.com/eshu-hq/eshu-sdk/collector"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/eshu-hq/eshu-scanner-worker/go/internal/collector/scannerworker"
)

func buildOSRuntimeBinary(t *testing.T) string {
	t.Helper()

	bin := filepath.Join(t.TempDir(), "scanner-component-osruntime")
	cmd := exec.Command("go", "build", "-o", bin, "github.com/eshu-hq/eshu-scanner-worker/go/cmd/scanner-component-osruntime")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build error = %v\n%s", err, out)
	}
	return bin
}

func filteredBaseEnv(overrides ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "OTEL_") || strings.HasPrefix(kv, "TRACEPARENT=") || strings.HasPrefix(kv, "TRACESTATE=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, overrides...)
}

// TestTelemetrySubprocessUnreachableOTLPKeepsStderrCanonicalJSON proves a real
// scanner binary configured with an unreachable OTLP endpoint (both http(s)://
// and bare host:port, gRPC and HTTP/protobuf) exits 0, writes one valid JSON
// Result to stdout, and writes strictly one canonical JSON log line to stderr
// with zero plain-text OTEL error-handler or internal-logger lines.
func TestTelemetrySubprocessUnreachableOTLPKeepsStderrCanonicalJSON(t *testing.T) {
	t.Parallel()

	bin := buildOSRuntimeBinary(t)
	root := parityRootFS(t, 1)
	req := requestWithTraceContext(
		t,
		testClaim(IDOSRuntime, testImageScopeID, "gen-unreachable-otlp"),
		osruntimeConfig(root, 0),
		&sdkcollector.TraceContext{Traceparent: testTraceparent},
	)

	cases := []struct {
		name string
		env  []string
	}{
		{
			name: "http_grpc_unreachable",
			env:  []string{"OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:1"},
		},
		{
			name: "bare_host_port_unreachable",
			env:  []string{"OTEL_EXPORTER_OTLP_ENDPOINT=127.0.0.1:1", "OTEL_EXPORTER_OTLP_INSECURE=true"},
		},
		{
			name: "http_protobuf_unreachable",
			env: []string{
				"OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:1",
				"OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			cmd := exec.CommandContext(ctx, bin)
			cmd.Env = filteredBaseEnv(tc.env...)
			cmd.Stdin = bytes.NewReader(req)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr

			if err := cmd.Run(); err != nil {
				t.Fatalf("binary exit = %v\nstderr = %q", err, stderr.String())
			}

			if got := strings.Count(strings.TrimSpace(stdout.String()), "\n"); got != 0 {
				t.Fatalf("stdout has %d extra newlines, want one JSON document:\n%s", got, stdout.String())
			}
			page := decodePage(t, stdout.Bytes())
			if page.State != sdkcollector.ResultComplete || page.Telemetry == nil {
				t.Fatalf("page state=%q telemetry=%+v, want complete with telemetry", page.State, page.Telemetry)
			}
			if err := page.Telemetry.Validate(); err != nil {
				t.Fatalf("Telemetry.Validate() = %v", err)
			}

			trimmed := strings.TrimSpace(stderr.String())
			if trimmed == "" {
				t.Fatal("stderr empty, want one canonical JSON log line")
			}
			lines := strings.Split(trimmed, "\n")
			if len(lines) != 1 {
				t.Fatalf("stderr line count = %d, want 1 canonical JSON line (no plain-text OTEL lines):\n%s", len(lines), stderr.String())
			}
			var logRecord map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &logRecord); err != nil {
				t.Fatalf("stderr line is not valid JSON: %v\nline = %q", err, lines[0])
			}
			if logRecord["event_name"] != eventScannerRun ||
				logRecord["service_name"] != componentServiceNames[IDOSRuntime] ||
				logRecord["component"] != IDOSRuntime ||
				logRecord["trace_id"] != testTraceID {
				t.Fatalf("stderr canonical JSON mismatch: %+v", logRecord)
			}
		})
	}
}

// TestTelemetrySubprocessMalformedOTLPURLEndpointRedactsCredentials proves a
// malformed OTEL_EXPORTER_OTLP_ENDPOINT containing userinfo and internal host
// fails closed without writing stdout and never leaks credentials or URLs onto
// stderr.
func TestTelemetrySubprocessMalformedOTLPURLEndpointRedactsCredentials(t *testing.T) {
	t.Parallel()

	bin := buildOSRuntimeBinary(t)
	root := parityRootFS(t, 1)
	req := testRequest(t, testClaim(IDOSRuntime, testImageScopeID, "gen-bad-url"), osruntimeConfig(root, 0))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = filteredBaseEnv("OTEL_EXPORTER_OTLP_ENDPOINT=https://user:pass@collector.internal:4317/%zz")
	cmd.Stdin = bytes.NewReader(req)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err == nil {
		t.Fatalf("binary exit = 0, want non-zero on malformed OTLP endpoint\nstderr = %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty on bootstrap failure", stdout.String())
	}
	if !strings.Contains(stderr.String(), "bootstrap collector telemetry: invalid telemetry configuration") {
		t.Fatalf("stderr = %q, want bounded static bootstrap error", stderr.String())
	}
	for _, sentinel := range []string{"user:pass", "collector.internal", "%zz"} {
		if strings.Contains(stderr.String(), sentinel) {
			t.Fatalf("stderr leaked %q: %q", sentinel, stderr.String())
		}
	}
}

// TestTelemetryCollectFailureSetsBoundedSignalWithoutErrorText proves a failed
// CollectTelemetry call sets telemetry_collect_failed=true on both the
// scanner.run span and the canonical stderr JSON log line without leaking any
// raw SDK error text.
func TestTelemetryCollectFailureSetsBoundedSignalWithoutErrorText(t *testing.T) {
	t.Parallel()

	rec := tracetest.NewSpanRecorder()
	var stderr bytes.Buffer
	req := sdkcollector.Request{
		ProtocolVersion: protocolVersion,
		TraceContext:    &sdkcollector.TraceContext{Traceparent: testTraceparent},
	}
	tracedCtx, tel, err := newRunTelemetry(context.Background(), IDOSRuntime, scannerworker.AnalyzerOSPackageExtraction, &stderr, req, rec)
	if err != nil {
		t.Fatalf("newRunTelemetry() error = %v", err)
	}
	runCtx, runSpan := tel.startRunSpan(tracedCtx, false)

	// Shutting down the ManualReader before collection forces CollectTelemetry
	// to fail with sdkmetric.ErrReaderShutdown without mutating production code.
	if err := tel.rt.ManualReader.Shutdown(context.Background()); err != nil {
		t.Fatalf("ManualReader.Shutdown() error = %v", err)
	}

	outcome := runOutcome{
		state:      sdkcollector.ResultComplete,
		observedAt: testClock(),
		at:         testClock(),
		page:       0,
		facts:      1,
		total:      1,
		duration:   10 * time.Millisecond,
	}
	metrics := tel.recordAndCollect(runCtx, runSpan, &outcome)
	runSpan.End()
	tel.logOutcome(runCtx, outcome)
	// Capture the canonical run log emitted by logOutcome before shutdown; the
	// synthetic ManualReader.Shutdown above intentionally makes mp.Shutdown log
	// a separate non-fatal shutdown warning inside eshu-sdk/otel.
	runLogOut := stderr.String()
	tel.shutdown(tracedCtx)

	if metrics != nil {
		t.Fatalf("metrics = %+v, want nil when CollectTelemetry fails", metrics)
	}
	if !outcome.telemetryCollectFailed {
		t.Fatal("outcome.telemetryCollectFailed = false, want true")
	}

	runEnded := findSpan(t, rec.Ended(), spanScannerRun)
	foundAttr := false
	for _, attr := range runEnded.Attributes() {
		if attr.Key == "eshu.scanner.telemetry_collect_failed" && attr.Value.AsBool() {
			foundAttr = true
		}
		if strings.Contains(strings.ToLower(attr.Value.String()), "shutdown") || strings.Contains(strings.ToLower(attr.Value.String()), "reader") {
			t.Fatalf("span attribute %s leaked raw error text: %q", attr.Key, attr.Value.String())
		}
	}
	if !foundAttr {
		t.Fatalf("scanner.run span missing eshu.scanner.telemetry_collect_failed=true: %+v", runEnded.Attributes())
	}

	var logRecord map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(runLogOut)), &logRecord); err != nil {
		t.Fatalf("stderr not JSON: %v\n%s", err, runLogOut)
	}
	if got, ok := logRecord["telemetry_collect_failed"].(bool); !ok || !got {
		t.Fatalf("stderr telemetry_collect_failed = %#v, want true", logRecord["telemetry_collect_failed"])
	}
	for _, leak := range []string{"shutdown", "reader", "collect manual"} {
		if strings.Contains(strings.ToLower(runLogOut), leak) {
			t.Fatalf("stderr leaked raw error text %q: %s", leak, runLogOut)
		}
	}
}

// TestTelemetryCanceledContextStillCollectsAndShutsDown proves a canceled run
// context still collects metrics and shuts down telemetry cleanly via
// context.WithoutCancel while preserving trace correlation.
func TestTelemetryCanceledContextStillCollectsAndShutsDown(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	rec := tracetest.NewSpanRecorder()
	var stderr bytes.Buffer
	req := sdkcollector.Request{
		ProtocolVersion: protocolVersion,
		TraceContext:    &sdkcollector.TraceContext{Traceparent: testTraceparent},
	}
	tracedCtx, tel, err := newRunTelemetry(ctx, IDOSRuntime, scannerworker.AnalyzerOSPackageExtraction, &stderr, req, rec)
	if err != nil {
		t.Fatalf("newRunTelemetry() error = %v", err)
	}
	runCtx, runSpan := tel.startRunSpan(tracedCtx, false)
	cancel()

	outcome := runOutcome{
		state:      sdkcollector.ResultRetryable,
		observedAt: testClock(),
		at:         testClock(),
		class:      string(scannerworker.FailureClassTimeout),
		duration:   5 * time.Millisecond,
	}
	metrics := tel.recordAndCollect(runCtx, runSpan, &outcome)
	runSpan.End()
	tel.logOutcome(runCtx, outcome)
	tel.shutdown(tracedCtx)

	if outcome.telemetryCollectFailed {
		t.Fatal("outcome.telemetryCollectFailed = true on canceled context, want false")
	}
	if metrics == nil {
		t.Fatal("metrics = nil on canceled context, want collected telemetry")
	}
	if err := metrics.Validate(); err != nil {
		t.Fatalf("metrics.Validate() = %v", err)
	}
	runEnded := findSpan(t, rec.Ended(), spanScannerRun)
	if runEnded.SpanContext().TraceID().String() != testTraceID {
		t.Fatalf("run span trace_id = %s, want %s", runEnded.SpanContext().TraceID(), testTraceID)
	}
	var logRecord map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(stderr.String())), &logRecord); err != nil {
		t.Fatalf("stderr not JSON: %v\n%s", err, stderr.String())
	}
	if _, exists := logRecord["telemetry_collect_failed"]; exists {
		t.Fatalf("stderr unexpectedly carries telemetry_collect_failed: %+v", logRecord)
	}
	if logRecord["trace_id"] != testTraceID {
		t.Fatalf("stderr trace_id = %v, want %s", logRecord["trace_id"], testTraceID)
	}
}
