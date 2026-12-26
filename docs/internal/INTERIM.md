# INTERIM — staged migration state (Refs eshu-hq/eshu#8878)

Execution sources were removed from eshu in eshu-hq/eshu#9741; the pinned
images were built from eshu commit `a371d1e21f`; the destination port into
eshu-hq/eshu-scanner-worker is in progress (eshu-hq/eshu#8878 box 10).

The port source of truth is eshu commit `a4df1d2c9f^` (the parent of the
#9741 removal merge). No piece is carried via `replace` directive, and
`go/boundary_test.go` fails the build on any `github.com/eshu-hq/eshu/`
import or any `replace` line. Core-internal imports are replaced by the
published eshu-sdk modules or by small satellite-local copies, listed below.

## Landed

Byte-identical relocations (zero semantic delta):

- `go/internal/collector/scannerworker/`: `doc.go`, `analyzer.go`
  (analyzer kinds + scanner-vs-reducer lane map) + `analyzer_test.go`.
- `go/internal/collector/ospackagevulnerability/`: `doc.go`, `distro.go`,
  `types.go`, `apk_parser.go`, `dpkg_parser.go`, `rpm_parser.go`, parser
  tests, text fixtures. `rpm_database.go` has since gained the RPM header
  guards (#23, #26) and is ahead of the eshu copy. `envelope.go` and
  `types.go` are ahead of it too (#33): `EnvelopeContext.ObservedAt` is the
  claim observation time and a zero value is an error, not a `time.Now`
  stamp.

Component lane, first slice (os_package_extraction):

- `ospackagevulnerability/envelope.go` + envelope and credential-canary
  tests (replaces the interim `warning.go` copy), RPM fixtures.
- `ospackagevulnerability/osruntime/` (analyzer, local rootfs provider,
  types, errors) + analyzer and RPM tests.
- `scannerworker/`: `types.go`, `claim.go`, `defaults.go`, `failure.go`,
  `analyzer_failure.go`, `output.go`. The workflow-coupled pieces
  (`NewClaimInput*`, `TargetScopeFromWorkItem`, `TargetScope.validateFor`)
  are not ported: the component lane derives input from the SDK claim
  through `TargetScopeForComponent`.
- `scannerworker/component/`: `paging.go`, `config.go`, `runner.go`, `runner_build.go`,
  `runner_failure.go`, `ids.go`. Paging, the request continuation, and the
  result page envelope now use eshu-sdk/collector `v0.2.0-rc.3` types.
- `scannerworker/imageanalyzer/` (second slice): analyzer, layer and rootfs
  snapshots, analysis and warning facts. `AnalyzerConfig.Provider` is new
  (default `osruntime.LocalRootFSProvider`, the provider the in-tree code
  hard-coded); it is now the failure-injection seam for tests, not a clock
  pin (see "Fact clock" below).
- `scannerworker/sbomgenerator/` (third slice): analyzer, repository
  source, lockfile parsers, envelopes, warning aggregation; wired into the
  runner as sbom_generation.
- Package identity: imports `github.com/eshu-hq/eshu-sdk/factschema/packageidentity`
  directly (the earlier local copy was deleted once `factschema v0.2.0`
  published the shared package).
- Parity proof: `component/parity_{osruntime,image,sbom}_test.go` reproduce
  the core goldens `testdata/scanner-parity/{osruntime,image,sbom}.json`
  byte for byte, and the runner's v1alpha3 pages equal the pages built from
  each golden.
- Commands (fourth slice): `go/cmd/scanner-component-{image,sbom,osruntime}`
  as thin mains over `component.Main` (version probe, `seed`, one stdio
  call); `component/manifest.go` and `seed.go` on the eshu-sdk
  `collector/conformance.Manifest` type; `go/internal/buildinfo` verbatim.
  `ManifestFor` carries no digest pin (a binary cannot embed its own image
  digest); Seed stamps the digest-pinned `--image-ref`, and eshu core keeps
  the admission pins and `VerifySeededArtifact`. `reconcile.go` and
  `RequiredGrants` stay core-side for that reason.
  `component/testdata/manifests` pins byte equality with core's manifests.
- Build and release (fifth slice): `Dockerfile` with stages
  `scanner-image`, `scanner-sbom`, `scanner-osruntime` (static pure-Go
  binaries on distroless, at the path the chart's seed init container
  executes); `.github/workflows/release.yml` publishes
  `ghcr.io/eshu-hq/scanner-{image,sbom,osruntime}` by digest for amd64 and
  arm64 with SLSA provenance, cosign signature, and SBOM attestation, all
  verified in the job against the exact `release.yml@<ref>` identity and
  source commit; a tag must be on `main`, strictly newer than every other
  release, and not a rollback (`scripts/release-tag-guard.sh`).
  `SECURITY.md` has the version-pair table and the applied repository
  settings: the `release-tags` ruleset (only admins create, update, or
  delete `v*` tags), the `release` environment (maintainer approval; `main`
  and `v*` only), and the `main-ci-complete` ruleset (pull request,
  `ci-complete`, no force-push or deletion). Every publish, including each
  main push, waits for the environment approval before its digests exist.
  Re-pin eshu core only from an approved main-push run (`sha-<commit>` tag),
  never a tag run (SECURITY.md, "Version Pairs"). Update: the initial
  satellite publish and core re-pin landed in `eshu-hq/eshu`
  (`go/internal/collector/scannercomponent/manifest.go`,
  `Scanner-Publish-SHA: b18339cc438e39d6f387f724f94f6896070fadbd`, plus
  `v0.1.0` digest `sha256:8e4059a2acbd020a761862a8196e25567b7119bb97ef42a228432c59f5e39284`
  for `scanner-go-reachability`, mirrored in `eshu-deploy`
  `compose/fragments/docker-compose.scanner-go-reachability.yaml` and
  `helm/eshu/ci/scanner-activations.values.yaml`).
- Go reachability, stage A (#47, part of eshu-hq/eshu#10002): new work, not a
  port, so it has no core parity golden. `scannerworker/goreachability` fetches
  the claimed commit, reads each `go.mod`, and emits
  `vulnerability.go_module_evidence`; `go/cmd/scanner-component-go-reachability`
  and the `scanner-go-reachability` image follow the other components. Every
  module-bearing result stays partial until stage B (#48) wires the
  `Stage` seam. It takes the repository id, commit, and clone URL from the host's
  `host_derived_target` request key and the token from `host_github_app_token`,
  and refuses static targets. The token reaches only `github.com` unless the
  activation sets `allowed_clone_hosts`. Stage A writes no worktree: it reads each
  `go.mod` from the object store after holding the whole tree to the budgets. The
  chart's `tmp` volume still needs a `sizeLimit` above the 2 GiB input budget, 8 GiB
  by ruling, as the last line of defense. Core admission landed in `eshu-hq/eshu`
  (`go/internal/collector/scannercomponent/manifest.go` and
  `go/internal/coordinator/reachability/planner.go`, pinning `v0.1.0` digest
  `sha256:8e4059a2acbd020a761862a8196e25567b7119bb97ef42a228432c59f5e39284`); a
  future main-push publish will re-anchor all four pins together under a single
  `sha-<publish-sha>` tag. The
  binary runs in the Eshu worker container after the seed copy, so it uses that
  image's git.
- Go reachability, stage B (#48): `goreachability.ScanStage` runs the seeded
  govulncheck per module and emits `vulnerability.go_call_reachability`. The image
  carries a trimmed GOROOT and a govulncheck pinned by go.sum, and `Seed` copies both
  to `<dest>/toolchain`. Failures are `scanner_worker.warning` with `reason`,
  `repository_id`, and `relative_path`, which factschema `v0.1.0-rc.17` types, along with
  the provenance keys on the reachability fact. Every committed generation is a full snapshot of one commit and attests
  deletion; a unit it could not observe is named by a warning in that generation.
  Retry is per class: a transient gap fails the whole claim with no generation on
  every attempt until the host's budget ends it, a proxy 404/410 is terminal for its
  module at once, and a timeout retries once. See
  `goreachability/README.md` for the rule and the measured budgets.
- Hostile-input proof: `component/hostile_test.go` (the #9380 full-range
  run for all three analyzers: 50,000 facts each at the 4,128,768-byte
  bound, reassembled byte-identical to one direct analysis); repository_url
  sanitization, opaque-credential differential, and FIFO/symlink rootfs
  rejection tests in `ospackagevulnerability`, `osruntime`, and
  `imageanalyzer`.
- SBOM repository manifests (eshu-hq/eshu-scanner-worker#37, fixed here, a
  deliberate delta from the eshu source): `sbomgenerator` opens each manifest
  non-blocking and tests the opened handle for a regular file, so a file
  swapped for a FIFO, device, socket, or directory after the walk fails
  closed as terminal `unsupported_target` instead of blocking the claim. On
  unix builds the open also does not follow a final symlink, so a swapped-in
  symlink fails the same way; non-unix builds have no no-follow open and
  read a manifest swapped for a symlink to a regular file. The guard covers
  the final path component only; a parent directory swapped for a symlink
  after the walk is still followed. Reads stop one byte past the byte budget.
- Fact clock (eshu-hq/eshu-scanner-worker#33, fixed here, a deliberate
  contract delta from the eshu source): every fact of one claim carries
  `ClaimInput.ObservedAt`, the claim observation time minted on page 0 and
  carried in the page cursor. The rootfs `Snapshot` carries no clock
  (`osruntime.Snapshot.ObservedAt` and `imageanalyzer.Snapshot.ObservedAt`
  are removed, along with `AnalyzerConfig.Now` in both analyzers), and
  `ospackagevulnerability.BuildEnvelopes` rejects a zero `ObservedAt`
  instead of stamping `time.Now`. The runner's stderr record gains
  `observed_at` next to the call clock `at`. Before this, each stateless
  page call re-read the rootfs with a fresh wall-clock stamp whose
  RFC 3339 trailing zeros changed fact sizes and moved page boundaries
  (measured: 50,000 osruntime facts reassembled as 50,120, 960 lost and
  1,080 duplicated; image rootfs 49,890, 1,100 lost and 990 duplicated).
  Consequence: `vulnerability.os_package` `observed_at` moves from the
  rootfs read time to the claim observation time, so the readiness scan
  tier's `latest_observed_at` agrees with `scanner_worker.analysis`. The
  `osruntime.json` and `image.json` parity goldens changed only in that
  field (`testdata/scanner-parity/PROVENANCE.md`).
- Image layer reader (eshu-hq/eshu-scanner-worker#34, #35, and #36, fixed
  here, a deliberate delta from the eshu source): `imageanalyzer` charges
  every tar entry, and every 512-byte PAX or GNU long-name record block,
  against `MaxFiles`; caps entry names at 4096 bytes; bounds the decompressed
  bytes of gzip layers at 8x `MaxInputBytes` per target and checks the
  context on every read; applies OCI whiteout, opaque-marker, and replacement
  semantics to lower layers only; and rejects sparse entries as
  `unsupported_target` (the OCI image-spec says sparse files SHOULD NOT be
  used in a layer), so any sparse entry makes the whole image report
  unsupported evidence with no package facts. A decompressed-byte overrun
  fails terminal `input_limit_exceeded`, and only that failure carries
  `inflated_bytes`, `budget_bytes`, and `compressed_bytes` on the component
  stderr line.

Core-import replacements:

| Core package | Replacement | Why |
| --- | --- | --- |
| `internal/facts` (`Envelope`, `Ref`, confidence, scanner_worker kinds, `StableID`) | satellite-local `go/internal/facts`; `StableID` forwards to eshu-sdk `factschema/identity.StableID` | the SDK `factschema.Envelope` is a different shape; the golden needs the core field set |
| `internal/facts/supply/chain` (SBOM + vulnerability kinds, versions) | satellite-local `go/internal/facts/supply/chain`, kinds bound to eshu-sdk `factschema.FactKind*` | the SDK has kind constants but no schema-version tables or `vulnerability.warning` |
| `internal/scope` (`CollectorScannerWorker`) | satellite-local `go/internal/scope` | the SDK has no scope package |
| `internal/factenvelope` (`SDKFactFromInternal`) | satellite-local `go/internal/factenvelope` | projection of the local envelope |
| `internal/urlredact` (`CarriesUserinfo`) | direct import of eshu-sdk `collector/urlredact` (`v0.3.0`) | unified on the published SDK authority and userinfo helpers (local wrapper deleted) |
| `internal/packageidentity` | direct import of eshu-sdk `factschema/packageidentity` (`v0.2.0`) | unified on the published SDK package-identity normalizer (local copy deleted) |

## Not yet ported

| Piece | Blocker | Owning work |
| --- | --- | --- |
| `go/cmd/scanner-worker/` + the `scannerworker` claim loop | `internal/app`, `runtime.OpenPostgres`, postgres claim + ingest stores, `workflow`, `telemetry` | eshu-hq/eshu#8877 + eshu-hq/eshu#9376 |

Historical note: the initial satellite publish, core admission of all four
scanners (including Go reachability), and digest pinning in `eshu-hq/eshu`
`go/internal/collector/scannercomponent/manifest.go` (`Scanner-Publish-SHA:
b18339cc438e39d6f387f724f94f6896070fadbd` and `v0.1.0` Go reachability pin)
have landed. The standalone `scanner-worker` claim loop stays core-side (last
table row).
