# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

# The nix dev shell (flake.nix) provides go, golangci-lint, and security scanners.
export GOWORK := off
VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)

DORIS_E2E_DSN ?= root:@tcp(127.0.0.1:9030)/?interpolateParams=true&timeout=5s&readTimeout=30s&writeTimeout=30s
DORIS_E2E_HTTP ?= http://127.0.0.1:8030

.PHONY: build fmt test test-e2e conformance-fetch test-sdk-conformance test-conformance bench fuzz coverage helm-lint demo lint check security scan-vuln scan-sast scan-secrets docker-build compose-up compose-down clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/doris-es-proxy ./cmd/doris-es-proxy

demo:
	bash examples/quickstart.sh

test:
	NON_PROXY_PKGS=$$(go list ./... | grep -v '/pkg/proxy$$'); \
	CONFORMANCE_CACHE_DIR=/nonexistent GOMEMLIMIT=4GiB GOGC=50 go test -race -count=1 -timeout 20m $$NON_PROXY_PKGS && \
	CONFORMANCE_CACHE_DIR=/nonexistent GOMEMLIMIT=4GiB GOGC=50 go test -p 1 -race -count=1 -timeout 20m -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy

bench:
	GOMEMLIMIT=4GiB GOGC=50 go test -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' -bench=. -benchmem -run=^$$ ./pkg/...

FUZZTIME ?= 5s

fuzz:
	@for pkg in ./cmd/doris-es-proxy ./pkg/analysis ./pkg/compliance ./pkg/spatial ./pkg/saferegex ./pkg/painless ./pkg/schema ./pkg/esast ./pkg/transpiler ./pkg/proxy; do \
		targets=$$(GOMEMLIMIT=4GiB GOGC=50 go test -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' -list='^Fuzz' "$$pkg" | grep '^Fuzz' | LC_ALL=C sort || true); \
		pflag=""; \
		if [ "$$pkg" = "./pkg/proxy" ]; then pflag="-parallel=2"; fi; \
		for t in $$targets; do \
			echo "=== Running $$t in $$pkg ($(FUZZTIME)) ==="; \
			CONFORMANCE_CACHE_DIR=/nonexistent GOMEMLIMIT=4GiB GOGC=50 go test $$pflag -run='^$$' -fuzz="^$${t}$$" -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' "$$pkg" || exit 1; \
		done; \
	done

COVERAGE_MIN ?= 98.5

coverage:
	COVDIR=$$(mktemp -d); trap 'rm -rf "$$COVDIR"' EXIT; \
	NON_PROXY_PKGS=$$(go list ./... | grep -v '/pkg/proxy$$'); \
	CONFORMANCE_CACHE_DIR=/nonexistent GOMEMLIMIT=4GiB GOGC=50 go test -cover -coverpkg=./... -count=1 -timeout 20m $$NON_PROXY_PKGS -args -test.gocoverdir="$$COVDIR" && \
	CONFORMANCE_CACHE_DIR=/nonexistent GOMEMLIMIT=4GiB GOGC=50 go test -p 1 -cover -coverpkg=./... -count=1 -timeout 20m -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy -args -test.gocoverdir="$$COVDIR" && \
	go tool covdata textfmt -i="$$COVDIR" -o=coverage.out && \
	TOTAL_LINE=$$(go tool cover -func=coverage.out | tail -1) && \
	echo "$$TOTAL_LINE" && \
	PCT=$$(echo "$$TOTAL_LINE" | awk '{gsub("%","",$$3); print $$3}') && \
	awk -v pct="$$PCT" -v min="$(COVERAGE_MIN)" 'BEGIN { if (pct + 0 < min + 0) { printf "Coverage %.1f%% is below %.1f%% threshold\n", pct, min; exit 1 } }'

helm-lint:
	bash scripts/check-helm.sh

test-e2e:
	DORIS_E2E_DSN="$(DORIS_E2E_DSN)" DORIS_E2E_HTTP="$(DORIS_E2E_HTTP)" GOMEMLIMIT=4GiB GOGC=50 go test -p 1 -race -count=1 -timeout 20m -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' -v ./e2e -run '^TestLiveApacheDoris_'

conformance-fetch:
	bash scripts/fetch-conformance-specs.sh

test-sdk-conformance:
	GOMEMLIMIT=4GiB GOGC=50 go -C e2e/sdkconformance test -race -count=1 -v ./...

test-conformance:
	bash scripts/fetch-conformance-specs.sh
	CONFORMANCE_REQUIRE_UPSTREAM=1 CONFORMANCE_MIN_V7_PASSED=1995 CONFORMANCE_MIN_V8_PASSED=6013 GOMEMLIMIT=4GiB GOGC=50 go test -p 1 -race -count=1 -timeout 20m -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' -v ./pkg/compliance -run 'TestUpstream|TestSpecSchemaValidatorLiveUpstreamSchema'
	GOMEMLIMIT=4GiB GOGC=50 go -C e2e/sdkconformance test -race -count=1 -v ./...

fmt:
	gofmt -s -w .

lint:
	@GOFMT_OUTPUT=$$(gofmt -s -l .); \
	if [ -n "$$GOFMT_OUTPUT" ]; then \
		echo "The following files are not formatted with gofmt -s:"; \
		echo "$$GOFMT_OUTPUT"; \
		exit 1; \
	fi
	go vet -p 1 -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./...
	go mod tidy -diff
	go -C e2e/sdkconformance mod tidy -diff
	actionlint
	bash scripts/check-asf-headers.sh
	bash scripts/check-version-parity.sh
	bash scripts/check-helm.sh
	shellcheck scripts/*.sh examples/quickstart.sh
	GOFLAGS="-gcflags=github.com/es2doris/doris-es-proxy/pkg/proxy=-l" golangci-lint run --concurrency=2 --timeout=10m ./...
	cd e2e/sdkconformance && GOFLAGS="-gcflags=github.com/es2doris/doris-es-proxy/pkg/proxy=-l" golangci-lint run --config=../../.golangci.yml --concurrency=2 --timeout=10m ./...
	go -C e2e/sdkconformance vet ./...

check: lint test

GOVULNCHECK_TOOLCHAIN ?= local

security: scan-vuln scan-sast scan-secrets

scan-vuln:
	GOTOOLCHAIN=$(GOVULNCHECK_TOOLCHAIN) govulncheck ./...
	cd e2e/sdkconformance && GOTOOLCHAIN=$(GOVULNCHECK_TOOLCHAIN) govulncheck ./...

scan-sast:
	gosec -quiet ./...
	cd e2e/sdkconformance && gosec -quiet ./...

scan-secrets:
	gitleaks detect --source . --no-git -v

docker-build:
	docker build -t es2doris/doris-es-proxy:latest .

compose-up:
	docker compose up -d --build

compose-down:
	docker compose down -v

clean:
	rm -rf bin dist coverage.out doris-es-proxy *.test
