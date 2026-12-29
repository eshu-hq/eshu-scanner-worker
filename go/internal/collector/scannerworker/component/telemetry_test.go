// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package component

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	sdkcollector "github.com/eshu-hq/eshu-sdk/collector"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/eshu-hq/eshu-scanner-worker/go/internal/collector/scannerworker"
	"github.com/eshu-hq/eshu-scanner-worker/go/internal/collector/scannerworker/goreachability"
	"github.com/eshu-hq/eshu-scanner-worker/go/internal/facts"
	"github.com/eshu-hq/eshu-scanner-worker/go/internal/facts/supply/chain"
)

const (
	testTraceID      = "4bf92f3577b34da6a3ce929d0e0e4736"
	testParentSpanID = "00f067aa0ba902b7"
	testTraceparent  = "00-" + testTraceID + "-" + testParentSpanID + "-01"
	envTraceID       = "11111111111111111111111111111111"
	envParentSpanID  = "2222222222222222"
	envTraceparent   = "00-" + envTraceID + "-" + envParentSpanID + "-01"
)

func requestWithTraceContext(t *testing.T, claim sdkcollector.Claim, config map[string]any, tc *sdkcollector.TraceContext) []byte {
	t.Helper()
	raw, err := json.Marshal(sdkcollector.Request{
		ProtocolVersion: sdkcollector.ProtocolVersionV1Alpha3,
		Claim:           claim,
		Contract:        sdkcollector.Contract{ProtocolVersion: sdkcollector.ProtocolVersionV1Alpha3},
		Config:          config,
		TraceContext:    tc,
	})
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return raw
}

func findCounter(t *testing.T, tel *sdkcollector.Telemetry, name string) sdkcollector.CounterDelta {
	t.Helper()
	for _, c := range tel.Counters {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("counter %q not found in %+v", name, tel.Counters)
	return sdkcollector.CounterDelta{}
}

func findHistogram(t *testing.T, tel *sdkcollector.Telemetry, name string) sdkcollector.HistogramDelta {
	t.Helper()
	for _, h := range tel.Histograms {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("histogram %q not found in %+v", name, tel.Histograms)
	return sdkcollector.HistogramDelta{}
}

func findSpan(t *testing.T, spans []sdktrace.ReadOnlySpan, name string) sdktrace.ReadOnlySpan {
	t.Helper()
	for _, s := range spans {
		if s.Name() == name {
			return s
		}
	}
	t.Fatalf("span %q not recorded in %d spans", name, len(spans))
	return nil
}

// TestTelemetryPropagatesTraceContextAndMetricsAllComponents proves all four
// scanner components extract W3C trace context from req.TraceContext, emit
// bounded scanner.run + scanner.analyze spans, populate validated
// Result.Telemetry counters and duration histograms, write exactly one pure
// JSON document to stdout, and emit one canonical JSON log line to stderr.
func TestTelemetryPropagatesTraceContextAndMetricsAllComponents(t *testing.T) {
	t.Parallel()

	root := parityRootFS(t, 2)
	cloneURL, sha := goReachabilityRepo(t, goModFile("module example.test/tel\n"))

	cases := []struct {
		componentID  string
		analyzer     scannerworker.AnalyzerKind
		wantState    sdkcollector.ResultState
		wantSeverity string
		request      func(t *testing.T) []byte
		configure    func(t *testing.T, r *Runner)
	}{
		{
			componentID: IDImage, analyzer: scannerworker.AnalyzerImageUnpacking,
			wantState: sdkcollector.ResultComplete, wantSeverity: "INFO",
			request: func(t *testing.T) []byte {
				cfg := osruntimeConfig(root, 0)
				target := cfg["targets"].([]any)[0].(map[string]any)
				target["image_reference"] = parityImageReference
				target["image_digest"] = parityImageDigest
				return requestWithTraceContext(t, testClaim(IDImage, testImageScopeID, "gen-tel-image"), cfg, &sdkcollector.TraceContext{
					Traceparent: testTraceparent, Tracestate: "eshu=image",
				})
			},
		},
		{
			componentID: IDSBOM, analyzer: scannerworker.AnalyzerSBOMGeneration,
			wantState: sdkcollector.ResultComplete, wantSeverity: "INFO",
			request: func(t *testing.T) []byte {
				cfg := map[string]any{
					"targets":            []any{map[string]any{"scope_id": paritySBOMScopeID, "root_path": t.TempDir()}},
					"acceptance_unit_id": paritySBOMAcceptanceUnitID,
				}
				return requestWithTraceContext(t, paritySBOMClaim(), cfg, &sdkcollector.TraceContext{Traceparent: testTraceparent})
			},
			configure: func(_ *testing.T, r *Runner) { r.inventory = paritySBOMSource{} },
		},
		{
			componentID: IDOSRuntime, analyzer: scannerworker.AnalyzerOSPackageExtraction,
			wantState: sdkcollector.ResultComplete, wantSeverity: "INFO",
			request: func(t *testing.T) []byte {
				return requestWithTraceContext(t, testClaim(IDOSRuntime, testImageScopeID, "gen-tel-osruntime"), osruntimeConfig(root, 0), &sdkcollector.TraceContext{Traceparent: testTraceparent})
			},
		},
		{
			componentID: IDGoReachability, analyzer: scannerworker.AnalyzerGoReachability,
			wantState: sdkcollector.ResultPartial, wantSeverity: "WARN",
			request: func(t *testing.T) []byte {
				return requestWithTraceContext(t, goReachabilityClaim(), goReachabilityConfig(cloneURL, sha, goReachabilityTokenStanza()), &sdkcollector.TraceContext{Traceparent: testTraceparent})
			},
			configure: func(t *testing.T, r *Runner) {
				r.goReachability = goreachability.Options{AllowedSchemes: []string{"http"}, TempRoot: t.TempDir(), StageAOnly: true}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.componentID, func(t *testing.T) {
			t.Parallel()

			rec := tracetest.NewSpanRecorder()
			var stdout, stderr bytes.Buffer
			runner := Runner{
				ComponentID: tc.componentID, Stdin: bytes.NewReader(tc.request(t)), Stdout: &stdout, Stderr: &stderr,
				Clock: testClock, spanProcessor: rec,
			}
			if tc.configure != nil {
				tc.configure(t, &runner)
			}
			if err := runner.Run(context.Background()); err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			// stdout must be exactly one pure JSON Result document.
			if got := strings.Count(strings.TrimSpace(stdout.String()), "\n"); got != 0 {
				t.Fatalf("stdout has %d extra newlines, want one JSON document", got)
			}
			page := decodePage(t, stdout.Bytes())
			if page.State != tc.wantState {
				t.Fatalf("state = %q, want %q", page.State, tc.wantState)
			}
			if page.Telemetry == nil {
				t.Fatal("Result.Telemetry = nil, want populated metrics")
			}
			if err := page.Telemetry.Validate(); err != nil {
				t.Fatalf("Result.Telemetry.Validate() = %v", err)
			}

			runs := findCounter(t, page.Telemetry, metricScannerRunsTotal)
			if runs.Value != 1 || runs.Labels["component"] != tc.componentID || runs.Labels["analyzer"] != string(tc.analyzer) || runs.Labels["state"] != string(tc.wantState) {
				t.Fatalf("runs counter = %+v", runs)
			}
			emitted := findCounter(t, page.Telemetry, metricScannerFactsEmittedTotal)
			if emitted.Value != float64(len(page.Facts)) {
				t.Fatalf("facts counter = %v, want %d", emitted.Value, len(page.Facts))
			}
			dur := findHistogram(t, page.Telemetry, metricScannerRunDurationSeconds)
			if dur.Count != 1 || len(dur.Bounds) != len(scannerDurationBuckets) || len(dur.BucketCounts) != len(scannerDurationBuckets)+1 {
				t.Fatalf("duration histogram = %+v", dur)
			}

			// Captured spans must inherit testTraceID and nest cleanly.
			ended := rec.Ended()
			runSpan := findSpan(t, ended, spanScannerRun)
			analyzeSpan := findSpan(t, ended, spanScannerAnalyze)
			if runSpan.SpanContext().TraceID().String() != testTraceID {
				t.Fatalf("run span trace_id = %s, want %s", runSpan.SpanContext().TraceID(), testTraceID)
			}
			if runSpan.Parent().SpanID().String() != testParentSpanID {
				t.Fatalf("run span parent = %s, want %s", runSpan.Parent().SpanID(), testParentSpanID)
			}
			if analyzeSpan.SpanContext().TraceID().String() != testTraceID || analyzeSpan.Parent().SpanID() != runSpan.SpanContext().SpanID() {
				t.Fatalf("analyze span not parented to run span: analyze=%+v run=%+v", analyzeSpan.Parent(), runSpan.SpanContext())
			}
			if runSpan.Status().Code != codes.Ok || analyzeSpan.Status().Code != codes.Ok {
				t.Fatalf("span statuses = (%v, %v), want Ok", runSpan.Status(), analyzeSpan.Status())
			}

			// stderr must be exactly one canonical JSON log line correlated to runSpan.
			lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
			if len(lines) != 1 {
				t.Fatalf("stderr lines = %d, want 1:\n%s", len(lines), stderr.String())
			}
			var logRecord map[string]any
			if err := json.Unmarshal([]byte(lines[0]), &logRecord); err != nil {
				t.Fatalf("stderr not JSON: %v\n%s", err, stderr.String())
			}
			if logRecord["trace_id"] != testTraceID || logRecord["span_id"] != runSpan.SpanContext().SpanID().String() {
				t.Fatalf("stderr trace correlation = (%v, %v), want (%s, %s)", logRecord["trace_id"], logRecord["span_id"], testTraceID, runSpan.SpanContext().SpanID())
			}
			if logRecord["service_name"] != componentServiceNames[tc.componentID] || logRecord["service_namespace"] != "eshu" ||
				logRecord["component"] != tc.componentID || logRecord["runtime_role"] != runtimeRoleScannerWorker ||
				logRecord["event_name"] != eventScannerRun || logRecord["severity_text"] != tc.wantSeverity {
				t.Fatalf("stderr canonical envelope mismatch: %+v", logRecord)
			}
		})
	}
}

// TestTelemetryFallsBackToEnvTraceparent proves TRACEPARENT/TRACESTATE env vars
// propagate when req.TraceContext is absent, while req.TraceContext wins when
// both are present.
func TestTelemetryFallsBackToEnvTraceparent(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("TRACEPARENT", envTraceparent)
	t.Setenv("TRACESTATE", "vendor=env")

	root := parityRootFS(t, 2)
	claim := testClaim(IDOSRuntime, testImageScopeID, "gen-env-trace")

	// Fallback to env TRACEPARENT when req.TraceContext is nil.
	recEnv := tracetest.NewSpanRecorder()
	var stdout, stderr bytes.Buffer
	err := (Runner{
		ComponentID:   IDOSRuntime,
		Stdin:         bytes.NewReader(requestWithTraceContext(t, claim, osruntimeConfig(root, 0), nil)),
		Stdout:        &stdout,
		Stderr:        &stderr,
		Clock:         testClock,
		spanProcessor: recEnv,
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run(env fallback) error = %v", err)
	}
	runSpan := findSpan(t, recEnv.Ended(), spanScannerRun)
	if runSpan.SpanContext().TraceID().String() != envTraceID {
		t.Fatalf("env fallback trace_id = %s, want %s", runSpan.SpanContext().TraceID(), envTraceID)
	}
	if !strings.Contains(stderr.String(), `"trace_id":"`+envTraceID+`"`) {
		t.Fatalf("stderr missing env trace_id: %s", stderr.String())
	}

	// req.TraceContext overrides TRACEPARENT env var when present.
	recReq := tracetest.NewSpanRecorder()
	stdout.Reset()
	stderr.Reset()
	err = (Runner{
		ComponentID: IDOSRuntime,
		Stdin: bytes.NewReader(requestWithTraceContext(t, claim, osruntimeConfig(root, 0), &sdkcollector.TraceContext{
			Traceparent: testTraceparent,
		})),
		Stdout:        &stdout,
		Stderr:        &stderr,
		Clock:         testClock,
		spanProcessor: recReq,
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run(req override) error = %v", err)
	}
	reqSpan := findSpan(t, recReq.Ended(), spanScannerRun)
	if reqSpan.SpanContext().TraceID().String() != testTraceID {
		t.Fatalf("req trace_id = %s, want %s", reqSpan.SpanContext().TraceID(), testTraceID)
	}
}

type warningAnalyzer struct{}

func (warningAnalyzer) Analyze(_ context.Context, input scannerworker.ClaimInput) (scannerworker.AnalyzerResult, error) {
	return scannerworker.AnalyzerResult{
		Output: scannerworker.FactOutput{
			TargetCount: 1,
			ResultCount: 1,
			Facts: []facts.Envelope{{
				FactID:           "fact-warning-1",
				ScopeID:          input.Target.ScopeID,
				GenerationID:     input.GenerationID,
				FactKind:         chain.VulnerabilityWarningFactKind,
				StableFactKey:    "warning:test:1",
				SchemaVersion:    chain.VulnerabilityIntelligenceSchemaVersionV1,
				CollectorKind:    "scanner_worker",
				FencingToken:     input.FencingToken,
				SourceConfidence: facts.SourceConfidenceReported,
				ObservedAt:       input.ObservedAt,
				SourceRef: facts.Ref{
					SourceSystem:   "scanner_worker",
					ScopeID:        input.Target.ScopeID,
					GenerationID:   input.GenerationID,
					FactKey:        "warning:test:1",
					SourceURI:      "oci://registry.example/app@sha256:deadbeef",
					SourceRecordID: "sha256:deadbeef",
				},
				Payload: map[string]any{"reason": "partial_scan"},
			}},
		},
		Completion: &scannerworker.Completion{
			Partial:       true,
			FreshnessHint: "snapshot",
			WarningCount:  2,
			FailureClass:  scannerworker.FailureClassAnalysisFailed,
		},
	}, nil
}

// TestTelemetryRecordsWarningsAndRedactsFailures proves:
// 1) partial runs with warnings emit eshu_dp_scanner_warnings_total and WARN stderr logs;
// 2) failed runs never leak filesystem paths, container layer paths, target URIs,
// credentials, scope IDs, or raw error text into stderr logs, OTEL spans, or Result.Telemetry.
func TestTelemetryRecordsWarningsAndRedactsFailures(t *testing.T) {
	t.Parallel()

	t.Run("partial_warnings", func(t *testing.T) {
		t.Parallel()

		claim := testClaim(IDImage, testImageScopeID, "gen-warn")
		rec := tracetest.NewSpanRecorder()
		var stdout, stderr bytes.Buffer
		err := (Runner{
			ComponentID:   IDImage,
			Stdin:         bytes.NewReader(testRequest(t, claim, osruntimeConfig("/unused", 0))),
			Stdout:        &stdout,
			Stderr:        &stderr,
			Clock:         testClock,
			analyzer:      warningAnalyzer{},
			spanProcessor: rec,
		}).Run(context.Background())
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
		page := decodePage(t, stdout.Bytes())
		if page.Telemetry == nil {
			t.Fatal("Telemetry = nil, want warnings counter")
		}
		warnings := findCounter(t, page.Telemetry, metricScannerWarningsTotal)
		if warnings.Value != 2 {
			t.Fatalf("warnings counter = %v, want 2", warnings.Value)
		}
		if !strings.Contains(stderr.String(), `"severity_text":"WARN"`) {
			t.Fatalf("stderr = %s, want WARN severity", stderr.String())
		}
	})

	t.Run("zero_path_and_zero_error_text_redaction", func(t *testing.T) {
		t.Parallel()

		const (
			secretRootFS = "/secret/rootfs/layer-42/etc/shadow"
			secretLayer  = "/var/lib/containers/overlay/secret-layer.tar.gz"
			secretURI    = "oci://registry.internal/secret/app@sha256:deadbeef"
			secretToken  = "ghs_SECRETTOKEN0123456789abcdef"
			secretErrMsg = "open /secret/rootfs/layer-42/etc/shadow: permission denied on /var/lib/containers/overlay/secret-layer.tar.gz"
		)
		claim := testClaim(IDImage, "image://registry.internal/secret/app@sha256:deadbeef", "gen-redact")
		cfg := osruntimeConfig(secretRootFS, 0)
		cfg["targets"].([]any)[0].(map[string]any)["source_uri"] = secretURI
		cause := errors.New(secretErrMsg + " token=" + secretToken)
		failure := scannerworker.NewRetryableAnalyzerFailure(scannerworker.FailureClassTargetUnavailable, scannerworker.ResourceUsage{}, cause)

		rec := tracetest.NewSpanRecorder()
		var stdout, stderr bytes.Buffer
		err := (Runner{
			ComponentID:   IDImage,
			Stdin:         bytes.NewReader(requestWithTraceContext(t, claim, cfg, &sdkcollector.TraceContext{Traceparent: testTraceparent})),
			Stdout:        &stdout,
			Stderr:        &stderr,
			Clock:         testClock,
			analyzer:      failingAnalyzer{err: failure},
			spanProcessor: rec,
		}).Run(context.Background())
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}

		page := decodePage(t, stdout.Bytes())
		if page.State != sdkcollector.ResultRetryable || page.Telemetry == nil {
			t.Fatalf("page state=%q telemetry=%+v, want retryable with telemetry", page.State, page.Telemetry)
		}
		if err := page.Telemetry.Validate(); err != nil {
			t.Fatalf("Telemetry.Validate() = %v", err)
		}
		runs := findCounter(t, page.Telemetry, metricScannerRunsTotal)
		if runs.Labels["failure_class"] != string(scannerworker.FailureClassTargetUnavailable) {
			t.Fatalf("runs failure_class = %q, want target_unavailable", runs.Labels["failure_class"])
		}

		telRaw, err := json.Marshal(page.Telemetry)
		if err != nil {
			t.Fatalf("marshal telemetry: %v", err)
		}

		ended := rec.Ended()
		runSpan := findSpan(t, ended, spanScannerRun)
		analyzeSpan := findSpan(t, ended, spanScannerAnalyze)
		if runSpan.Status().Code != codes.Error || runSpan.Status().Description != string(scannerworker.FailureClassTargetUnavailable) {
			t.Fatalf("runSpan status = %+v, want Error/target_unavailable", runSpan.Status())
		}
		if analyzeSpan.Status().Code != codes.Error || analyzeSpan.Status().Description != string(scannerworker.FailureClassTargetUnavailable) {
			t.Fatalf("analyzeSpan status = %+v, want Error/target_unavailable", analyzeSpan.Status())
		}

		var spanDump strings.Builder
		for _, s := range ended {
			spanDump.WriteString(s.Name())
			spanDump.WriteString(" ")
			spanDump.WriteString(s.Status().Description)
			spanDump.WriteString(" ")
			for _, attr := range s.Attributes() {
				spanDump.WriteString(string(attr.Key))
				spanDump.WriteString("=")
				spanDump.WriteString(attr.Value.String())
				spanDump.WriteString(" ")
			}
			for _, ev := range s.Events() {
				spanDump.WriteString(ev.Name)
				for _, attr := range ev.Attributes {
					spanDump.WriteString(attr.Value.String())
				}
			}
		}

		sentinels := []string{
			secretRootFS, secretLayer, secretURI, secretToken,
			"permission denied", "layer-42", "registry.internal", "etc/shadow",
		}
		for _, sentinel := range sentinels {
			if strings.Contains(stderr.String(), sentinel) {
				t.Fatalf("stderr leaked %q: %s", sentinel, stderr.String())
			}
			if strings.Contains(spanDump.String(), sentinel) {
				t.Fatalf("OTEL spans leaked %q: %s", sentinel, spanDump.String())
			}
			if strings.Contains(string(telRaw), sentinel) {
				t.Fatalf("Result.Telemetry leaked %q: %s", sentinel, string(telRaw))
			}
		}
		for _, errSentinel := range []string{secretRootFS, secretLayer, secretToken, "permission denied"} {
			if strings.Contains(stdout.String(), errSentinel) {
				t.Fatalf("stdout leaked %q: %s", errSentinel, stdout.String())
			}
		}
		if err := (Runner{
			ComponentID: IDImage,
			Stdin:       bytes.NewReader(requestWithTraceContext(t, claim, cfg, nil)),
			Stdout:      failingWriter{},
			Clock:       testClock,
			analyzer:    failingAnalyzer{err: failure},
		}).Run(context.Background()); err == nil {
			t.Fatal("Run(failing stdout on analyzer failure) error = nil, want transport error")
		}
	})
}

// TestTelemetryBootstrapErrorRejectsInvalidOTLPProtocol proves malformed OTLP
// environment configuration fails closed before writing stdout.
func TestTelemetryBootstrapErrorRejectsInvalidOTLPProtocol(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "127.0.0.1:4317")
	t.Setenv("OTEL_EXPORTER_OTLP_PROTOCOL", "bogus")

	claim := testClaim(IDOSRuntime, testImageScopeID, "gen-bad-otlp")
	var stdout, stderr bytes.Buffer
	err := (Runner{
		ComponentID: IDOSRuntime,
		Stdin:       bytes.NewReader(testRequest(t, claim, osruntimeConfig(parityRootFS(t, 2), 0))),
		Stdout:      &stdout,
		Stderr:      &stderr,
		Clock:       testClock,
	}).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "bootstrap collector telemetry") {
		t.Fatalf("Run(invalid OTLP protocol) error = %v, want bootstrap error", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty on bootstrap failure", stdout.String())
	}
}
