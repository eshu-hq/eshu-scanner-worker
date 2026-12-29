# Agent Rules for eshu-scanner-worker

`eshu-scanner-worker` builds four short-lived `collector-sdk/v1alpha3` stdio
scanner binaries (`scanner-component-image`, `scanner-component-sbom`,
`scanner-component-osruntime`, `scanner-component-go-reachability`) invoked per
claim by Eshu core's built-in extension host. There is no daemon, no HTTP
server, and no claim loop in this repository.

## Hard invariants

- **Standalone module boundary**: never add `replace` directives to `go.mod`
  and never import `github.com/eshu-hq/eshu/` (`go/boundary_test.go` enforces
  both). Only published `github.com/eshu-hq/eshu-sdk/*` modules are allowed.
- **Zero-path and zero-error-text redaction**: never emit raw `err.Error()`,
  filesystem paths, container layer paths, target URIs, claim scope IDs,
  repository names, or credentials into `stderr` logs, OTEL spans, or
  `Result.Telemetry`. Use closed-vocabulary `failure_class` and
  `failure_reason` values only.
- **Stdio wire purity**: `stdout` must carry strictly one single-line JSON
  `collector.Result` document per invocation; canonical JSON logs go to
  `stderr` via `telemetrycontract.NewLogger` (`eshu-sdk/otel`
  `BootstrapCollector`).
- **Security and release guards**: never weaken redaction, hostile-input,
  toolchain-isolation, `ci_workflow_test.go`, `release_guard_test.go`, or
  `release_workflow_test.go` assertions.
- **License and package docs**: every `.go` file carries the two-line header
  `// SPDX-License-Identifier: MIT` and `// Copyright (c) 2025-2026 eshu-hq`.
  Every non-test Go package keeps a `doc.go`.
- **Line cap and coverage floor**: no `.go` file may exceed 500 lines. Never
  lower `COVERAGE_FLOOR` in `Makefile` or `coverage-floor: 96.8` in
  `.github/workflows/ci.yml` (keep both in sync).

## Verification

- Run `make ci` after every final edit (runs `go vet`, `golangci-lint`,
  `go mod tidy` zero-diff check, 500-line cap check, `go build`, `go test`,
  and `go test -race` with coverage floor enforcement).
- Use `rg` and `rg --files` for searching the tree; never use `git stash` or
  bypass hooks with `--no-verify`.
