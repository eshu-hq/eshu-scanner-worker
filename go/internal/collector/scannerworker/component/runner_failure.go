// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package component

import (
	"context"
	"errors"
	"time"

	sdkcollector "github.com/eshu-hq/eshu-sdk/collector"
	"go.opentelemetry.io/otel/trace"

	"github.com/eshu-hq/eshu-scanner-worker/go/internal/collector/scannerworker"
	"github.com/eshu-hq/eshu-scanner-worker/go/internal/collector/scannerworker/goreachability"
)

// defaultRetryAfterSeconds paces retries after a retryable analyzer
// failure that carries no delay of its own. The SDK contract rejects a
// retryable failure status with a zero delay, so the runner must request
// one; the host applies max(poll-interval, this) per attempt while the
// claim's attempt budget lasts, and clamps the request to one hour, so a
// minute paces transient source outages without retry-storming.
const defaultRetryAfterSeconds = 60

// failureClass maps an analysis error to a bounded failure class for the
// status record. Analyzer failures carry the vocabulary class; anything else
// is an undifferentiated component failure. Values are never interpolated:
// raw causes can carry repository paths, image names, or scope IDs.
func failureClass(err error) string {
	var failure scannerworker.AnalyzerFailure
	if errors.As(err, &failure) {
		return string(failure.FailureClass())
	}
	return "component_failed"
}

// failureState maps an analysis error to the claimed result state:
// retryable analyzer failures release the claim for a bounded retry,
// everything else fails terminal.
func failureState(err error) sdkcollector.ResultState {
	var failure scannerworker.AnalyzerFailure
	if errors.As(err, &failure) && failure.Disposition() == scannerworker.FailureRetryable {
		return sdkcollector.ResultRetryable
	}
	return sdkcollector.ResultTerminal
}

// retryAfterSecondsFor names the delay a failure status asks the host for: a
// retryable analyzer failure may carry its class's delay (the go_reachability
// scan classes do); a retryable failure with none gets the default, because
// the SDK rejects a retryable failure status with a zero delay. A
// terminal failure carries no delay.
func retryAfterSecondsFor(err error) int {
	if failureState(err) != sdkcollector.ResultRetryable {
		return 0
	}
	var failure scannerworker.AnalyzerFailure
	if errors.As(err, &failure) && failure.RetryAfterSeconds() > 0 {
		return failure.RetryAfterSeconds()
	}
	return defaultRetryAfterSeconds
}

// finishFailure records telemetry, emits a single-shot failure result for an
// analysis error, and logs the canonical stderr record. No page envelope; see
// finishTerminal for why resumed calls omit it.
func (r Runner) finishFailure(ctx context.Context, span trace.Span, tel *runTelemetry, claim sdkcollector.Claim, observedAt, callStart time.Time, err error, latencyMS int) error {
	state := failureState(err)
	class := failureClass(err)
	reason, figures := failureDetails(tel.analyzer, err, latencyMS, claim.Attempt)
	outcome := runOutcome{
		state:      state,
		observedAt: observedAt,
		at:         r.clock(),
		class:      class,
		reason:     reason,
		duration:   time.Since(callStart),
		figures:    figures,
	}
	metrics := tel.recordAndCollect(ctx, span, &outcome)
	if emitErr := r.emit(claim, observedAt, state, nil, []sdkcollector.Status{{
		Class:             sdkcollector.StatusFailure,
		FailureClass:      class,
		RetryAfterSeconds: retryAfterSecondsFor(err),
	}}, nil, metrics); emitErr != nil {
		return emitErr
	}
	tel.logOutcome(ctx, outcome)
	return nil
}

// failureDetails extracts typed, bounded metadata from an analysis error:
// input-limit byte figures when present, or go_reachability retry inputs
// (latency_ms, attempt, and bounded reason). No error text enters the record.
func failureDetails(analyzer scannerworker.AnalyzerKind, err error, latencyMS, attempt int) (string, map[string]int64) {
	var figures map[string]int64
	reason := ""
	var failure scannerworker.AnalyzerFailure
	if errors.As(err, &failure) {
		reason = failure.Reason()
		if detail, ok := failure.InputLimit(); ok {
			figures = map[string]int64{
				"inflated_bytes":   detail.InflatedBytes,
				"budget_bytes":     detail.BudgetBytes,
				"compressed_bytes": detail.CompressedBytes,
			}
		}
	}
	if analyzer == scannerworker.AnalyzerGoReachability {
		figures = map[string]int64{"latency_ms": int64(latencyMS), "attempt": int64(attempt)}
	}
	return reason, figures
}

// buildFailureReason narrows a go_reachability build failure on the stderr record.
// Both reasons are bad seeds or activations an operator repairs, and neither
// claim can show which from its class alone.
func buildFailureReason(err error) string {
	switch {
	case errors.Is(err, goreachability.ErrToolchainMissing):
		return "toolchain_missing"
	case errors.Is(err, goreachability.ErrEnvRefused):
		return "env_refused"
	default:
		return ""
	}
}
