# Telemetry reference

All four scanner binaries (`eshu-scanner-component-image`,
`eshu-scanner-component-sbom`, `eshu-scanner-component-osruntime`, and
`eshu-scanner-component-go-reachability`) bootstrap OpenTelemetry and
canonical JSON logging through `github.com/eshu-hq/eshu-sdk/otel` (`v0.2.0`,
`BootstrapCollector`) and
`github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract` (`v0.8.0`)
inside `go/internal/collector/scannerworker/component`.

There is no daemon and no `/metrics` HTTP listener. Each short-lived
`collector-sdk/v1alpha3` invocation records bounded in-process metrics into
`collector.Result.Telemetry` on `stdout`, writes one canonical JSON log line
per emitted result to `stderr`, records panic-free spans
(`WithoutPanicRecording`), and optionally flushes spans over OTLP with a
bounded non-fatal shutdown timeout (`500ms` default). Process-wide OTel
internal `logr` noise and background SDK errors are silenced through
`sdkotel.SilenceOTELGlobals(nil)` while `BootstrapCollector` keeps
`DisableGlobalProviders: true` for race-free per-invocation isolation.

## Service identity

| Binary | Component ID | `service.name` | `runtime_role` |
|---|---|---|---|
| `scanner-component-image` | `eshu.scanner.image` | `eshu-scanner-component-image` | `scanner_worker` |
| `scanner-component-sbom` | `eshu.scanner.sbom` | `eshu-scanner-component-sbom` | `scanner_worker` |
| `scanner-component-osruntime` | `eshu.scanner.osruntime` | `eshu-scanner-component-osruntime` | `scanner_worker` |
| `scanner-component-go-reachability` | `eshu.scanner.go-reachability` | `eshu-scanner-component-go-reachability` | `scanner_worker` |

`service.namespace` defaults to `eshu`, and `service.version` is populated
from `buildinfo.AppVersion()`.

## W3C Trace Context propagation

`BootstrapCollector` extracts W3C Trace Context in this precedence order:

1. `request.trace_context` (`traceparent` and optional `tracestate`) carried
   on the `collector-sdk/v1alpha3` stdin JSON request.
2. `TRACEPARENT` and optional `TRACESTATE` process environment variables when
   `request.trace_context` is absent or empty.

When neither is present, the binary starts a new root trace for the
invocation.

## Spans

Each invocation records up to two bounded spans:

| Span | Parent | Attributes (closed vocabulary) | Status |
|---|---|---|---|
| `scanner.run` | Extracted host span (or root) | `eshu.component_id`, `eshu.scanner.analyzer`, `eshu.scanner.resumed`, `eshu.scanner.state`, `eshu.scanner.page_index`, `eshu.scanner.page_facts`, `eshu.scanner.total_facts`, optional `eshu.scanner.failure_class`, optional `eshu.scanner.failure_reason`, optional `eshu.scanner.telemetry_collect_failed` | `Ok` on `complete`/`partial`; `Error` with bounded `failure_class` on `retryable`/`terminal` |
| `scanner.analyze` | `scanner.run` | `eshu.component_id`, `eshu.scanner.analyzer`, `eshu.scanner.latency_ms`, optional `eshu.scanner.failure_class` | `Ok` on success; `Error` with bounded `failure_class` on error |

When `OTEL_EXPORTER_OTLP_ENDPOINT` is unset, spans stay in-process for trace
correlation in `stderr` logs with zero network export overhead. When set,
OTLP trace export runs with `DefaultCollectorShutdownTimeout` (`500ms`) and
non-fatal shutdown so an unreachable collector never fails or stalls a scan.

## Metrics (`Result.Telemetry`)

Metrics are recorded via an in-process OpenTelemetry `ManualReader` and
serialized into `collector.Result.Telemetry` for host-side cumulative replay.
Every series is validated against `collector.Telemetry.Validate()` limits.

| Metric | Instrument | Unit | Labels (closed vocabulary) |
|---|---|---|---|
| `eshu_dp_scanner_runs_total` | `Int64Counter` | `{run}` | `component`, `analyzer`, `state`, `failure_class` (`none` on non-failures) |
| `eshu_dp_scanner_facts_emitted_total` | `Int64Counter` | `{fact}` | `component`, `analyzer`, `state` (recorded when emitted page facts > 0) |
| `eshu_dp_scanner_warnings_total` | `Int64Counter` | `{warning}` | `component`, `analyzer` (recorded when warning count > 0) |
| `eshu_dp_scanner_run_duration_seconds` | `Float64Histogram` | `s` | `component`, `analyzer`, `state`; explicit bounds `[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300]` |

## Canonical `stderr` JSON logs and `stdout` purity

- **`stdout`** carries strictly one single-line JSON `collector.Result`
  document (the wire contract). Logs never write to `stdout`.
- **`stderr`** carries one canonical JSON log record per emitted result
  through `telemetrycontract.NewLogger` (`rt.Logger`):
  - Unified logging envelope: `timestamp` (RFC 3339 UTC), `severity_text`
    (`INFO` for `complete`, `WARN` for `partial`, `ERROR` for
    `retryable`/`terminal`), `severity_number` (`9`, `13`, `17`), `message`
    (`scanner_run_completed`), `trace_id`, `span_id`, `service_name`,
    `service_namespace`, `component`, `runtime_role`, `event_name`
    (`scanner.run`).
  - Bounded scanner fields: `analyzer`, `state`, `page`, `facts`, `total`,
    `at`, `observed_at`, optional `failure_class`, optional `failure_reason`,
    optional `telemetry_collect_failed`, bounded numeric figures (for example
    `inflated_bytes`, `budget_bytes`, `compressed_bytes`, `latency_ms`,
    `attempt`, module/finding counters), and bounded metadata labels (for
    example `scanner_version`, `toolchain`, `vulndb_last_modified`).

## Optional environment variables

All telemetry environment variables are optional and default to zero-overhead
in-process operation when unset:

| Variable | Purpose | Default |
|---|---|---|
| `TRACEPARENT` | W3C traceparent fallback when `request.trace_context` is absent | unset |
| `TRACESTATE` | W3C tracestate fallback paired with `TRACEPARENT` | unset |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | Trace-specific OTLP endpoint override (takes precedence over `OTEL_EXPORTER_OTLP_ENDPOINT`) | unset (falls back to `OTEL_EXPORTER_OTLP_ENDPOINT`) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Enables optional OTLP trace export (`http(s)://...` preferred; bare `host:port` supported) | unset (disabled) |
| `OTEL_EXPORTER_OTLP_TRACES_PROTOCOL` | Trace-specific OTLP transport protocol override (`grpc` or `http/protobuf`) | unset (falls back to `OTEL_EXPORTER_OTLP_PROTOCOL`) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | OTLP transport protocol: `grpc` or `http/protobuf` | `grpc` |
| `OTEL_EXPORTER_OTLP_TRACES_INSECURE` | Trace-specific TLS override for bare `host:port` endpoints when `true` | unset (falls back to `OTEL_EXPORTER_OTLP_INSECURE`) |
| `OTEL_EXPORTER_OTLP_INSECURE` | Disables TLS for bare `host:port` OTLP endpoints when `true` | `false` |

## Zero-path and zero-error-text redaction invariants

Scanner binaries inspect untrusted container filesystems, layer archives,
lockfiles, and private repositories. To prevent data leakage into telemetry
backends:

- Raw Go `error` strings (`err.Error()`) are **never** emitted into `stderr`
  logs, span status descriptions, span attributes, or metric labels. Failures
  report only closed-vocabulary `failure_class` and `failure_reason` tokens.
- Filesystem paths, container layer paths, target URIs, repository names,
  claim scope IDs, commit SHAs, and credentials (`host_github_app_token`) are
  **never** emitted into `stderr` logs, OTEL spans, or `Result.Telemetry`.
- `go/internal/collector/scannerworker/component/telemetry_test.go`,
  `telemetry_error_isolation_test.go`, `telemetry_boundary_test.go`,
  `runner_input_limit_test.go`, `go_reachability_stage_test.go`, and the
  per-binary subprocess tests under `go/cmd/scanner-component-*/main_test.go`
  enforce these invariants with negative sentinel assertions on every CI run.

## OpenTelemetry SDK boundary

All OpenTelemetry exporter wiring, provider construction, and global `logr`
error silencing stay behind `github.com/eshu-hq/eshu-sdk/otel`.
`go/internal/collector/scannerworker/component/telemetry_boundary_test.go`
scans every non-test Go source file in the repository and fails if any package
directly imports `go.opentelemetry.io/otel/exporters/...` or
`github.com/go-logr/logr`, or constructs `sdktrace.NewTracerProvider` or
`sdkmetric.NewMeterProvider` outside `eshu-sdk/otel`.
