# Contributing to `doris-es-proxy`

Thank you for contributing to `doris-es-proxy`!

## Development Environment

This repository uses a Nix flake (`flake.nix`) for reproducible tooling (`go`, `golangci-lint`, `lefthook`, `govulncheck`, `gosec`, `gitleaks`).

```bash
# Run offline unit & race tests inside the Nix dev shell
CONFORMANCE_CACHE_DIR=/nonexistent nix develop -c go test -p 1 -race -count=1 -timeout 20m -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./...

# Run linters
GOFLAGS="-gcflags=github.com/es2doris/doris-es-proxy/pkg/proxy=-l" nix develop -c golangci-lint run --concurrency=2 ./...
nix develop -c actionlint

# Run verification suite (gofmt, vet, golangci-lint, race tests) and security scans (SAST/secrets/vuln)
nix develop -c make check security

# Run live Apache Doris 4.x E2E test suite (requires Docker + DORIS_E2E_DSN / DORIS_E2E_HTTP)
DORIS_E2E_DSN="root:@tcp(127.0.0.1:9030)/?interpolateParams=true" DORIS_E2E_HTTP="http://127.0.0.1:8030" \
  nix develop -c go test -v -race ./e2e/...
```

## Commit & License Conventions

1. **Conventional Commits:** Commit messages must follow Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `ci:`, `chore:`).
2. **DCO Sign-Off:** Sign off commits with `git commit -s` (`Signed-off-by:`) and keep the Apache-2.0 license header on all `.go` files.
3. **Pre-Commit Hooks:** Never bypass git hooks (`--no-verify`).
