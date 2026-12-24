# Contributing

Thanks for helping. Read [CONTRIBUTING.md](../../CONTRIBUTING.md)
before opening a pull request; this is the short version.

Go version is pinned in `go.mod` (`go 1.26.12`, module
`github.com/eshu-hq/eshu-scanner-worker`). Current SDK pins in
`go.mod` are `eshu-sdk/collector v0.2.0-rc.4` and
`eshu-sdk/factschema v0.1.0-rc.24` (eshu core `go/go.mod` pins
`v0.2.0-rc.5` and `v0.1.0-rc.28`; treat `go.mod` as the source of
truth when pins advance); `govulncheck` is pinned by the `tool`
directive.

```bash
make ci       # lint + test + race, same commands CI runs
make ci-lint  # vet, golangci-lint, tidy check, 500-line cap
make ci-test  # build + full test suite
make ci-race  # race suite + coverage floor (96.8)
make help     # list targets
```

One local extra: `scripts/scanner-worker-seed-matrix.sh`
proves each lint and test lane catches a planted defect.
It's a checker for the checks, not a CI gate.

Report security problems as described in
[SECURITY.md](../../SECURITY.md), not as a public issue.
The license is MIT; see [LICENSE](../../LICENSE). Source files also
carry `SPDX-License-Identifier: MIT`.
