# Architecture

## Place in Eshu

These scanners are short-lived workers in Eshu. Core's
built-in extension host starts one per job; the scanner reads
one request, scans one target, writes one result page, and
exits; the host sends the result to core, which commits the
facts. Nothing here stays running between jobs. All four
scanners — image, SBOM, OS package, and Go call-reachability —
are admitted and wired by Eshu core and deployed via `eshu-deploy`.

## Protocol boundary

All four programs speak **paginated
`collector-sdk/v1alpha3`** over stdin/stdout and are invoked
by **Eshu core's built-in extension host**. The standalone
`eshu-extension-host` currently speaks **single-call
`collector-sdk/v1alpha1`** and rejects `v1alpha3` payloads,
so these binaries are **not** run under the standalone
`eshu-extension-host` today.

Diagrams live in [diagrams](../diagrams/README.md). The
[top-level README](../../README.md) keeps one overview
diagram.

## Per-binary map

All four live under `go/cmd/` and share one entry point,
`component.Main`, speaking `collector-sdk/v1alpha3`:

| Program (source) | Image binary | Component id | Scans |
|---|---|---|---|
| `go/cmd/scanner-component-image` | `eshu-scanner-component-image` | `eshu.scanner.image` | Container images: unpacks layers and finds OS packages |
| `go/cmd/scanner-component-sbom` | `eshu-scanner-component-sbom` | `eshu.scanner.sbom` | Repositories: builds an SBOM from lockfiles |
| `go/cmd/scanner-component-osruntime` | `eshu-scanner-component-osruntime` | `eshu.scanner.osruntime` | An unpacked OS file system: lists installed OS packages |
| `go/cmd/scanner-component-go-reachability` | `eshu-scanner-component-go-reachability` | `eshu.scanner.go-reachability` | One Go repository at one commit: module evidence and call reachability |

What each emits is listed in
[contracts](../concepts/contracts.md). How each gets
installed is in the [seed guide](../guides/seed.md).

## Related repos

- [eshu](https://github.com/eshu-hq/eshu): core. Its host
  starts these programs and commits their facts.
- [eshu-sdk](https://github.com/eshu-hq/eshu-sdk): the
  collector contract (`collector-sdk/v1alpha3`).
- [eshu-extension-host](https://github.com/eshu-hq/eshu-extension-host):
  the standalone host (single-call `collector-sdk/v1alpha1`).
  It does not run these `v1alpha3` binaries today; core's
  built-in host does.
- [Go reachability analyzer](../../go/internal/collector/scannerworker/goreachability/README.md):
  generations, retry rules, measured budgets, and limits for
  the go-reachability scanner.
