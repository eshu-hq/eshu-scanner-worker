// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package component

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sort"
	"sync"
	"time"

	sdkcollector "github.com/eshu-hq/eshu-sdk/collector"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"github.com/eshu-hq/eshu-scanner-worker/go/internal/buildinfo"
	"github.com/eshu-hq/eshu-scanner-worker/go/internal/collector/scannerworker"
)

const (
	// runtimeRoleScannerWorker identifies scanner binaries in canonical JSON logs.
	runtimeRoleScannerWorker = "scanner_worker"
	// eventScannerRun is the canonical structured log event_name for one call.
	eventScannerRun = "scanner.run"
	// spanScannerRun wraps one stdio invocation of a scanner component.
	spanScannerRun = "scanner.run"
	// spanScannerAnalyze wraps the analyzer execution phase inside a run.
	spanScannerAnalyze = "scanner.analyze"
	// failureClassNone is the bounded failure_class label for non-failure runs.
	failureClassNone = "none"

	// Closed-vocabulary OTEL metric names recorded into Result.Telemetry.
	metricScannerRunsTotal          = "eshu_dp_scanner_runs_total"
	metricScannerFactsEmittedTotal  = "eshu_dp_scanner_facts_emitted_total"
	metricScannerWarningsTotal      = "eshu_dp_scanner_warnings_total"
	metricScannerRunDurationSeconds = "eshu_dp_scanner_run_duration_seconds"
)

var (
	// componentServiceNames maps each validated component ID to its canonical
	// OpenTelemetry service.name resource attribute.
	componentServiceNames = map[string]string{
		IDImage:          "eshu-scanner-component-image",
		IDSBOM:           "eshu-scanner-component-sbom",
		IDOSRuntime:      "eshu-scanner-component-osruntime",
		IDGoReachability: "eshu-scanner-component-go-reachability",
	}

	// scannerDurationBuckets defines explicit upper bounds (seconds) for
	// eshu_dp_scanner_run_duration_seconds within collector.MaxTelemetryHistogramBuckets.
	scannerDurationBuckets = []float64{
		0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300,
	}

	// otelQuietOnce silences OpenTelemetry's default stderr error handler and
	// internal logr logger so background OTLP export or env parsing issues never
	// emit plain-text lines onto canonical JSON stderr.
	otelQuietOnce sync.Once
)

func silenceOTELGlobals() {
	otelQuietOnce.Do(func() {
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) {}))
		otel.SetLogger(logr.Discard())
	})
}

// runTelemetry holds the per-invocation OTEL runtime, bounded metric
// instruments, and canonical stderr logger created by sdkotel.BootstrapCollector.
type runTelemetry struct {
	rt          *sdkotel.CollectorRuntime
	componentID string
	analyzer    scannerworker.AnalyzerKind
	runs        metric.Int64Counter
	facts       metric.Int64Counter
	warnings    metric.Int64Counter
	duration    metric.Float64Histogram
}

// runOutcome carries strictly bounded, typed metadata for one scanner call.
// No claim scope IDs, filesystem paths, URLs, credentials, or raw error text
// may enter this struct.
type runOutcome struct {
	state                  sdkcollector.ResultState
	observedAt             time.Time
	at                     time.Time
	page                   int
	facts                  int
	total                  int
	warnings               int
	class                  string
	reason                 string
	duration               time.Duration
	figures                map[string]int64
	labels                 map[string]string
	telemetryCollectFailed bool
}

func newRunTelemetry(
	ctx context.Context,
	componentID string,
	analyzer scannerworker.AnalyzerKind,
	stderr io.Writer,
	req sdkcollector.Request,
	spanProcessor sdktrace.SpanProcessor,
) (context.Context, *runTelemetry, error) {
	silenceOTELGlobals()
	logWriter := stderr
	if logWriter == nil {
		logWriter = io.Discard
	}
	tracedCtx, rt, err := sdkotel.BootstrapCollector(ctx, sdkotel.CollectorConfig{
		ServiceName:            componentServiceNames[componentID],
		ServiceVersion:         buildinfo.AppVersion(),
		Component:              componentID,
		RuntimeRole:            runtimeRoleScannerWorker,
		LogWriter:              logWriter,
		DisableGlobalProviders: true,
	}, req)
	if err != nil {
		return ctx, nil, errors.New("bootstrap collector telemetry: invalid telemetry configuration")
	}
	if spanProcessor != nil {
		rt.TracerProvider.RegisterSpanProcessor(spanProcessor)
	}
	meter := rt.Meter("")
	runs, errRuns := meter.Int64Counter(metricScannerRunsTotal, metric.WithUnit("{run}"))
	facts, errFacts := meter.Int64Counter(metricScannerFactsEmittedTotal, metric.WithUnit("{fact}"))
	warnings, errWarnings := meter.Int64Counter(metricScannerWarningsTotal, metric.WithUnit("{warning}"))
	duration, errDuration := meter.Float64Histogram(
		metricScannerRunDurationSeconds,
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(scannerDurationBuckets...),
	)
	if err := errors.Join(errRuns, errFacts, errWarnings, errDuration); err != nil {
		_ = rt.Shutdown(context.WithoutCancel(tracedCtx))
		return ctx, nil, errors.New("bootstrap collector telemetry: register instruments failed")
	}
	return tracedCtx, &runTelemetry{
		rt:          rt,
		componentID: componentID,
		analyzer:    analyzer,
		runs:        runs,
		facts:       facts,
		warnings:    warnings,
		duration:    duration,
	}, nil
}

func (t *runTelemetry) startRunSpan(ctx context.Context, resumed bool) (context.Context, trace.Span) {
	return t.rt.Tracer("").Start(ctx, spanScannerRun, trace.WithAttributes(
		attribute.String("eshu.component_id", t.componentID),
		attribute.String("eshu.scanner.analyzer", string(t.analyzer)),
		attribute.Bool("eshu.scanner.resumed", resumed),
	))
}

func (t *runTelemetry) startAnalyzeSpan(ctx context.Context) (context.Context, trace.Span) {
	return t.rt.Tracer("").Start(ctx, spanScannerAnalyze, trace.WithAttributes(
		attribute.String("eshu.component_id", t.componentID),
		attribute.String("eshu.scanner.analyzer", string(t.analyzer)),
	))
}

func (t *runTelemetry) endAnalyzeSpan(span trace.Span, latencyMS int, err error) {
	span.SetAttributes(attribute.Int("eshu.scanner.latency_ms", latencyMS))
	if err != nil {
		// Record only the closed-vocabulary failure class; never raw err.Error().
		class := failureClass(err)
		span.SetAttributes(attribute.String("eshu.scanner.failure_class", class))
		span.SetStatus(codes.Error, class)
	} else {
		span.SetStatus(codes.Ok, "")
	}
	span.End()
}

func (t *runTelemetry) recordAndCollect(ctx context.Context, span trace.Span, outcome *runOutcome) *sdkcollector.Telemetry {
	metricCtx := context.WithoutCancel(ctx)
	classLabel := outcome.class
	if classLabel == "" {
		classLabel = failureClassNone
	}
	stateVal := string(outcome.state)
	baseAttrs := []attribute.KeyValue{
		attribute.String("component", t.componentID),
		attribute.String("analyzer", string(t.analyzer)),
		attribute.String("state", stateVal),
	}
	runAttrs := append(append([]attribute.KeyValue(nil), baseAttrs...), attribute.String("failure_class", classLabel))
	t.runs.Add(metricCtx, 1, metric.WithAttributes(runAttrs...))
	t.duration.Record(metricCtx, max(outcome.duration.Seconds(), 0), metric.WithAttributes(baseAttrs...))
	if outcome.facts > 0 {
		t.facts.Add(metricCtx, int64(outcome.facts), metric.WithAttributes(baseAttrs...))
	}
	if outcome.warnings > 0 {
		t.warnings.Add(metricCtx, int64(outcome.warnings), metric.WithAttributes(
			attribute.String("component", t.componentID),
			attribute.String("analyzer", string(t.analyzer)),
		))
	}

	tel, err := t.rt.CollectTelemetry(metricCtx)
	if err != nil {
		outcome.telemetryCollectFailed = true
	}

	spanAttrs := []attribute.KeyValue{
		attribute.String("eshu.scanner.state", stateVal),
		attribute.Int("eshu.scanner.page_index", outcome.page),
		attribute.Int("eshu.scanner.page_facts", outcome.facts),
		attribute.Int("eshu.scanner.total_facts", outcome.total),
	}
	if outcome.class != "" {
		spanAttrs = append(spanAttrs, attribute.String("eshu.scanner.failure_class", outcome.class))
	}
	if outcome.reason != "" {
		spanAttrs = append(spanAttrs, attribute.String("eshu.scanner.failure_reason", outcome.reason))
	}
	if outcome.telemetryCollectFailed {
		spanAttrs = append(spanAttrs, attribute.Bool("eshu.scanner.telemetry_collect_failed", true))
	}
	span.SetAttributes(spanAttrs...)
	if outcome.state == sdkcollector.ResultTerminal || outcome.state == sdkcollector.ResultRetryable {
		span.SetStatus(codes.Error, classLabel)
	} else {
		span.SetStatus(codes.Ok, "")
	}

	return tel
}

func (t *runTelemetry) logOutcome(ctx context.Context, outcome runOutcome) {
	level := slog.LevelInfo
	switch outcome.state {
	case sdkcollector.ResultPartial:
		level = slog.LevelWarn
	case sdkcollector.ResultRetryable, sdkcollector.ResultTerminal:
		level = slog.LevelError
	}
	attrs := make([]slog.Attr, 0, 11+len(outcome.figures)+len(outcome.labels))
	attrs = append(attrs,
		telemetrycontract.EventAttr(eventScannerRun),
		slog.String("analyzer", string(t.analyzer)),
		slog.String("state", string(outcome.state)),
		slog.Int("page", outcome.page),
		slog.Int("facts", outcome.facts),
		slog.Int("total", outcome.total),
		slog.String("at", outcome.at.UTC().Format(time.RFC3339Nano)),
		slog.String("observed_at", outcome.observedAt.UTC().Format(time.RFC3339Nano)),
	)
	if outcome.class != "" {
		attrs = append(attrs, telemetrycontract.FailureClassAttr(outcome.class))
	}
	if outcome.reason != "" {
		attrs = append(attrs, slog.String("failure_reason", outcome.reason))
	}
	if outcome.telemetryCollectFailed {
		attrs = append(attrs, slog.Bool("telemetry_collect_failed", true))
	}
	if len(outcome.figures) > 0 {
		keys := make([]string, 0, len(outcome.figures))
		for k := range outcome.figures {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			attrs = append(attrs, slog.Int64(k, outcome.figures[k]))
		}
	}
	if len(outcome.labels) > 0 {
		keys := make([]string, 0, len(outcome.labels))
		for k := range outcome.labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			attrs = append(attrs, slog.String(k, outcome.labels[k]))
		}
	}
	t.rt.Logger.LogAttrs(ctx, level, "scanner_run_completed", attrs...)
}

func (t *runTelemetry) shutdown(ctx context.Context) {
	_ = t.rt.Shutdown(context.WithoutCancel(ctx))
}
