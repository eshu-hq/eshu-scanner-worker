# eshu-scanner-worker

`eshu-scanner-worker` builds four short-lived stdio scanner binaries for
[Eshu](https://github.com/eshu-hq/eshu): container **image**, **SBOM**, **OS
package**, and **Go call-reachability (`govulncheck`)** analysis. There is no
daemon, nothing listens on a port, and nothing polls for work. Eshu's host
starts one binary per job, writes one JSON request to standard input, reads
one JSON result page from standard output, and the process exits.

All four binaries are admitted and digest-pinned by Eshu core
(`go/internal/collector/scannercomponent/manifest.go`) and wired in
[`eshu-deploy`](https://github.com/eshu-hq/eshu-deploy)
(`compose/fragments/docker-compose.scanner-go-reachability.yaml`,
`helm/eshu/ci/scanner-activations.values.yaml`).

```mermaid
flowchart LR
  H[Eshu host] -->|start once per job<br/>one JSON request on stdin| S[Scanner program<br/>this repo, one of four]
  S -->|one JSON result page<br/>on stdout, then exit| H
  H --> E[Eshu core<br/>commits the facts]
```

In words: the host starts one scanner per job and feeds it one
request. The scanner writes one result page and exits. The host
sends the result to core. Nothing here stays running between jobs.

## How the platform services fit together

```mermaid
flowchart LR
    PROV["External Providers<br/>(GitHub, GitLab, AWS, GCP,<br/>Jira, PagerDuty, Bitbucket)"] -->|"signed webhooks"| WH["eshu-webhook<br/>(HTTP service)<br/>verifies & normalizes triggers"]
    WH -->|"POST /api/v1/webhook/intake/*"| CORE["Eshu core<br/>(intake API, reducer,<br/>graph & built-in host)"]
    WF["eshu-workflow<br/>(coordinator + claim-plane)<br/>plans runs & leases work claims"] -->|"leased claims"| EH["eshu-extension-host<br/>(standalone host)<br/>runs single-call collector-sdk/v1alpha1"]
    EH -->|"commit results & complete claim"| WF
    WF -.->|"claim & run coordination"| CORE
    CORE -->|"paginated collector-sdk/v1alpha3<br/>(via core extension host)"| SW["eshu-scanner-worker<br/>(CLI binaries)<br/>4 short-lived scanner programs"]
    SW -->|"stdout result pages"| CORE
```

## Which protocol these binaries speak

The four programs in this repo speak **paginated
`collector-sdk/v1alpha3`** over stdin/stdout. They are invoked by
**Eshu core's built-in extension host**, which sends one request,
reads one result page, and re-invokes with a cursor while more
pages remain.

The standalone `eshu-extension-host` speaks **single-call
`collector-sdk/v1alpha1`** and rejects `v1alpha3` payloads. Run these
four binaries through Eshu core's built-in extension host.

## When you'd use it, and when you wouldn't

You'd use these when Eshu's host needs an image scan, an SBOM build,
an OS package listing, or a Go reachability check, installed from
the matching image. The four programs are listed in the
[per-binary map](docs/architecture/README.md).

Don't come here for a long-running service to deploy, for stored or
queryable results (the host and core handle that), or for a scanner
kind that isn't one of the four. Unknown component ids and unknown
config keys fail closed.

## How Eshu runs it

It goes like this: a seed step installs each program from its
digest-pinned image into a runtime directory, writing `collector`
plus a `manifest.yaml` with the image reference stamped in. Core
checks that reference against its own pins before admitting work.
Then, per claim, the host runs the seeded program with no arguments,
writes one request to stdin, and reads one result page from stdout,
re-invoking with a cursor if more pages remain.

The same shape works locally:

```bash
go run ./go/cmd/scanner-component-osruntime --version   # probe only
go run ./go/cmd/scanner-component-osruntime < request.json > result.json
```

Minimal `request.json` shape (`collector-sdk/v1alpha3`) for
`scanner-component-osruntime` (set `rootfs_path` to a local unpacked rootfs
directory):

```json
{
  "protocol_version": "collector-sdk/v1alpha3",
  "claim": {
    "component_id": "eshu.scanner.osruntime",
    "instance_id": "local",
    "collector_kind": "scanner_worker",
    "source_system": "scanner_worker",
    "scope": {
      "id": "image://registry.example/app@sha256:deadbeef",
      "kind": "image"
    },
    "source_run_id": "run-1",
    "generation_id": "gen-1",
    "work_item_id": "work-1",
    "fencing_token": "1",
    "attempt": 1,
    "deadline": "2030-01-01T00:00:00Z",
    "config_handle": "cfg-local"
  },
  "config": {
    "acceptance_unit_id": "image:sha256:deadbeef",
    "targets": [
      {
        "scope_id": "image://registry.example/app@sha256:deadbeef",
        "rootfs_path": "/path/to/unpacked/rootfs",
        "source_uri": "oci://registry.example/app@sha256:deadbeef",
        "source_record_id": "sha256:deadbeef"
      }
    ]
  }
}
```

See [docs/reference/configuration.md](docs/reference/configuration.md) and the
component tests under `go/internal/collector/scannerworker/component/` for full
per-scanner target shapes.

## Documentation

| Doc | What's in it |
|---|---|
| [docs/README.md](docs/README.md) | Documentation index: start here |
| [docs/getting-started/README.md](docs/getting-started/README.md) | Probe a binary and drive one stdio call by hand |
| [docs/guides/](docs/guides/README.md) | Operate, troubleshoot, seed, and release |
| [docs/concepts/](docs/concepts/README.md) | The per-job contract and boundaries |
| [docs/reference/configuration.md](docs/reference/configuration.md) | The request config keys and the command line surface |
| [docs/reference/telemetry.md](docs/reference/telemetry.md) | OpenTelemetry spans, `Result.Telemetry` metrics, canonical `stderr` logs, W3C propagation, and redaction invariants |
| [docs/architecture/README.md](docs/architecture/README.md) | Place in Eshu, with the per-binary map |
| [docs/diagrams/README.md](docs/diagrams/README.md) | Every diagram, with captions and text versions |
| [docs/decisions/README.md](docs/decisions/README.md) | Architecture decision records |
| [docs/contributing/README.md](docs/contributing/README.md) | Local checks before a pull request |
| [Go reachability analyzer](go/internal/collector/scannerworker/goreachability/README.md) | How the Go reachability scanner works: generations, retry rules, measured budgets, and limits |
| [SECURITY.md](SECURITY.md) | Supported versions, token rules, and input budgets |
| [CONTRIBUTING.md](CONTRIBUTING.md) | CI lanes and local checks |

Quick glossary: a claim is one unit of work Eshu hands out (the host
holds it, these programs only see the request built from it), a fact
is one stored observation, an SBOM is a list of the components in a
build, and a rootfs is a container image's file system after
unpacking.

## Related repos

- [eshu](https://github.com/eshu-hq/eshu): core. Its host starts
  these programs and commits their facts.
- [eshu-sdk](https://github.com/eshu-hq/eshu-sdk): the collector
  contract. These programs speak `collector-sdk/v1alpha3`.
- [eshu-extension-host](https://github.com/eshu-hq/eshu-extension-host):
  the standalone host. It speaks single-call
  `collector-sdk/v1alpha1` today and does not run these
  `v1alpha3` scanner binaries; core's built-in host does.
- [eshu-deploy](https://github.com/eshu-hq/eshu-deploy): Helm charts and
  Compose files for running the stack.
- [Collector and Reducer Readiness](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/collector-reducer-readiness.md) and the
  [Repository Map](https://github.com/eshu-hq/eshu/blob/main/REPOSITORIES.md).

## Development

Go `1.26.12` (pinned in `go.mod`). Run `make ci` for the same lint,
test, and race lanes CI runs.

## Contributing, security, license

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull
request. Report security problems as described in
[SECURITY.md](SECURITY.md), not as a public issue. The license is MIT; see [LICENSE](LICENSE). Source files also
carry `SPDX-License-Identifier: MIT`.
