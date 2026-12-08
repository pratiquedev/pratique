# Contributing

Thanks for taking the time to contribute. This repository is the server and the
developer setup tool: one Go binary with no required external services. Please
read this before opening a pull request.

By contributing you agree to the [Code of Conduct](CODE_OF_CONDUCT.md) and to
license your contribution under [FSL-1.1-ALv2](LICENSE.md).

## Sign your work (DCO)

Every commit must carry a `Signed-off-by` line. It certifies the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): that
you wrote the change, or have the right to submit it, under this project's
licence.

```sh
git commit -s -m "fix: refuse a vendored Go module with no sumdb entry"
```

If you forgot, `git commit --amend -s` on the last commit, or
`git rebase --signoff HEAD~n` for several.

## Set up

```sh
go build ./cmd/pratique          # the server
go build ./cmd/pratique-connect  # the developer setup tool
go test ./...                    # unit tests, against fake registries and feeds
```

The Go version comes from `go.mod`. Run `gofmt -w` and `go vet ./...`; CI runs
both, plus the race detector and `govulncheck`.

End-to-end tests need real clients and services:

```sh
scripts/e2e.sh           # real npm, pip, uv and twine against live registries
scripts/e2e-keycloak.sh  # OIDC and SAML sign-in through Keycloak (needs Java 21)
scripts/e2e-cluster.sh   # two replicas on Postgres and MinIO (needs Docker)
```

To run the unit tests on real backends, set `PRATIQUE_TEST_DATABASE_URL`, or
`PRATIQUE_TEST_S3_ENDPOINT` with `PRATIQUE_TEST_S3_BUCKET`,
`PRATIQUE_TEST_S3_ACCESS_KEY` and `PRATIQUE_TEST_S3_SECRET_KEY`.

## The shape of the code

- `internal/policy/` makes the decision: held, refused or cleared, and why. It
  touches no network and no database, so it is pure and easy to test.
- `internal/server/` is the proxy, the web UI and the API, one file per area
  (`npm.go`, `composer.go`, `ui_*.go`). `world_test.go` starts a server against
  fake registries and feeds.
- `internal/database/` is SQLite and Postgres behind one interface, plus the
  migrations. `internal/blobstore/` is package files on disk or in S3.
- `internal/archive/` reads package archives in memory, under hard limits, and
  never runs or unpacks them.
- `internal/lockfile/` answers where a lockfile's packages come from.

Keep the principle the code is built on: **fail closed**. A missing publish time,
a missing hash, unavailable threat data or an unknown file all mean a package is
not served.

## Commits and releases

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
They are not decoration: the release workflow reads them to pick the next
version.

| Prefix | Effect |
|---|---|
| `feat:` | new feature, minor version |
| `feat!:` or a `BREAKING CHANGE:` line | breaking change, minor version (major once at 1.0) |
| `fix:`, `perf:`, `build(deps):` | patch version |
| `docs:`, `ci:`, `test:`, `chore:` | no release on their own |

Every merge to `main` is released once CI passes on it. Do not push tags; the
release workflow creates them.

If your change adds a database migration, also raise `releasedMigrations` and
`releasedHash` in `internal/database/migrations_test.go`; the test prints the
values to use.

## Pull requests

- One logical change per pull request, with a test that fails before the fix and
  passes after it.
- Update the docs and `pratique.example.yaml` when you add or change a setting.
- Describe the problem and the approach. Say what you did not solve.
- Security bugs go through [SECURITY.md](SECURITY.md), not a public pull request.

## Reporting bugs

Use the issue templates. For anything that is not a bug or a feature request,
open a discussion. Detection quality (a missed malicious package, a false
positive) is a normal issue, not a security report.
