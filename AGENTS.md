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

## Shared Dependencies & Anti-Duplication (eshu-sdk & eshu-parser)

- **Current shared modules in `go.mod`:** `github.com/eshu-hq/eshu-sdk/collector`, `github.com/eshu-hq/eshu-sdk/factschema`, `github.com/eshu-hq/eshu-sdk/otel`, `github.com/eshu-hq/eshu-sdk/runtimecontract`.
- **Pull as needed — never add unused deps, never reinvent:** only add a module to `go.mod` when this repository actually needs that capability, and consume the canonical module instead of writing local substitutes:
  - OpenTelemetry, Prometheus, W3C trace propagation, canonical stderr JSON logs (sanitized OTEL SDK errors): `github.com/eshu-hq/eshu-sdk/otel` (`BootstrapService`, `BootstrapCollector`)
  - Collector stdio protocol, `cli`, `result`, paging, streaming, scope cursors, SSRF HTTP transport, URL/value redaction, conformance: `github.com/eshu-hq/eshu-sdk/collector` (and `eshu-sdk/collectorpack` for declarative HTTP packs)
  - Typed fact payloads, JSON Schemas, `StableID`, `docfacts`, fixtures: `github.com/eshu-hq/eshu-sdk/factschema`
  - Shared runtime/auth, truth, scope, query contracts, telemetry constants, `redact`, `exactdeadcode`: `github.com/eshu-hq/eshu-sdk/runtimecontract`
  - `{data, truth, error}` wire envelopes, `httpwire.EnvelopeMIME`, `resultshape`, `codegraph` DTOs: `github.com/eshu-hq/eshu-sdk/wirecontract` (never deprecated `eshu-sdk/apicontract`)
  - Pure-Go analysis engines (`cfg`, `taint`, `summary`, `valueflow`), fingerprints, TOML/manifest/Terraform classifiers & provider schemas: `github.com/eshu-hq/eshu-sdk/parsercontract`, `github.com/eshu-hq/eshu-sdk/terraformschema`
  - Full tree-sitter/HCL/IaC/Dockerfile/lockfile/SCIP parsing (requires CGO): `github.com/eshu-hq/eshu-parser`
  - Rule packs, extension registry index, alpha reducer plugins, `workflow.v1` protocol: `eshu-sdk/rulepack`, `eshu-sdk/registry`, `eshu-sdk/reducer`, `eshu-sdk/workflowv1`
- **Repo boundaries & enforcement:** Pure-Go (`CGO_ENABLED=0`) boundary: never import CGO `github.com/eshu-hq/eshu-parser`, `github.com/tree-sitter/*`, or `go-sitter-forest` directly; use pure-Go `eshu-sdk/parsercontract` / `eshu-sdk/terraformschema` when parser contracts or provider schemas are needed. Pulling any unlisted `eshu-sdk/*` module also requires updating this repo's existing import allowlist test where present; `github.com/eshu-hq/eshu-mcp/localmcp` is outside standalone collector/service boundaries. Enforced mechanically by `go/shared_deps_boundary_test.go` (non-test Go files only; stdlib AST check banning deprecated `eshu-sdk/apicontract`, direct `go.opentelemetry.io/otel/exporters/*` or `sdk{metric,trace}.New*Provider` setup outside `eshu-sdk/otel`, direct `tree-sitter` / `go-sitter-forest` imports, and CGO `github.com/eshu-hq/eshu-parser` imports).
