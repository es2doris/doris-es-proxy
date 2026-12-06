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

.PHONY: build test test-e2e conformance-fetch test-sdk-conformance test-conformance bench fuzz coverage helm-lint demo lint check security scan-vuln scan-sast scan-secrets docker-build compose-up compose-down clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/doris-es-proxy ./cmd/doris-es-proxy

demo:
	bash examples/quickstart.sh

test:
	CONFORMANCE_CACHE_DIR=/nonexistent go test -race -count=1 -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./...

bench:
	go test -bench=. -benchmem -run=^$$ ./pkg/...

FUZZTIME ?= 5s

fuzz:
	go test -run='^$$' -fuzz='^FuzzAnalyze$$' -fuzztime=$(FUZZTIME) ./pkg/analysis
	go test -run='^$$' -fuzz='^FuzzSpatialH3PolyfillAndGridDisk$$' -fuzztime=$(FUZZTIME) ./pkg/spatial
	go test -run='^$$' -fuzz='^FuzzSafeRegexCompileAndMatch$$' -fuzztime=$(FUZZTIME) ./pkg/saferegex
	go test -run='^$$' -fuzz='^FuzzSafeRegexUnicodeNFABounds$$' -fuzztime=$(FUZZTIME) ./pkg/saferegex
	go test -run='^$$' -fuzz='^FuzzEvalPainless$$' -fuzztime=$(FUZZTIME) ./pkg/painless
	go test -run='^$$' -fuzz='^FuzzPainlessEval$$' -fuzztime=$(FUZZTIME) ./pkg/painless
	go test -run='^$$' -fuzz='^FuzzPainlessBuiltinsAndRegexBombs$$' -fuzztime=$(FUZZTIME) ./pkg/painless
	go test -run='^$$' -fuzz='^FuzzParseESDateMath$$' -fuzztime=$(FUZZTIME) ./pkg/schema
	go test -run='^$$' -fuzz='^FuzzInferAndShredDocument$$' -fuzztime=$(FUZZTIME) ./pkg/schema
	go test -run='^$$' -fuzz='^FuzzValidateTSDBSettingsAndMappings$$' -fuzztime=$(FUZZTIME) ./pkg/schema
	go test -run='^$$' -fuzz='^FuzzShredVariantAndHistogram$$' -fuzztime=$(FUZZTIME) ./pkg/schema
	go test -run='^$$' -fuzz='^FuzzShredDocument$$' -fuzztime=$(FUZZTIME) ./pkg/schema
	go test -run='^$$' -fuzz='^FuzzVectorAndFlattenedShredder$$' -fuzztime=$(FUZZTIME) ./pkg/schema
	go test -run='^$$' -fuzz='^FuzzBulkNDJSONInvariants$$' -fuzztime=$(FUZZTIME) ./pkg/esast
	go test -run='^$$' -fuzz='^FuzzUnmarshalSearchRequest$$' -fuzztime=$(FUZZTIME) ./pkg/esast
	go test -run='^$$' -fuzz='^FuzzParseBulkNDJSON$$' -fuzztime=$(FUZZTIME) ./pkg/esast
	go test -run='^$$' -fuzz='^FuzzLuceneQueryStringBalancedSQL$$' -fuzztime=$(FUZZTIME) ./pkg/transpiler
	go test -run='^$$' -fuzz='^FuzzBuildSearchPlanBalancedSQL$$' -fuzztime=$(FUZZTIME) ./pkg/transpiler
	go test -run='^$$' -fuzz='^FuzzParseLuceneQueryString$$' -fuzztime=$(FUZZTIME) ./pkg/transpiler
	go test -run='^$$' -fuzz='^FuzzBuildSearchPlan$$' -fuzztime=$(FUZZTIME) ./pkg/transpiler
	go test -run='^$$' -fuzz='^FuzzNormalizeDorisSQL$$' -fuzztime=$(FUZZTIME) ./pkg/transpiler
	go test -run='^$$' -fuzz='^FuzzJSONPathAndNestedSQLSafety$$' -fuzztime=$(FUZZTIME) ./pkg/transpiler
	go test -run='^$$' -fuzz='^FuzzDeepESASTTranspileDepthAndSQLCap$$' -fuzztime=$(FUZZTIME) ./pkg/transpiler
	go test -run='^$$' -fuzz='^FuzzAutoPartitionAndANNTranspilerSQLSafetyR71$$' -fuzztime=$(FUZZTIME) ./pkg/transpiler
	go test -run='^$$' -fuzz='^FuzzCompileGrokAndDissect$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRenderMustacheTemplate$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzDecompressRequestBody$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzNormalizeDorisSQL$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzStreamLoadRedirect$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzExtractIngestAttachment$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzESQLAndEQL$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzSpatialWKTGeoJSONAndGrid$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzTermsEnumDLSFLS$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzWireMiddlewareYAMLHead$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRepositoryURLValidator$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzExpandIngestTemplate$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzStrictNereidsSQLGuards$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzHistogramBoundsAndSQL$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzMonitoringBulkNDJSON$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzAutoscalingByteSize$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzSQLAndFullESQLEQLEval$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzHistogramGapFillAndTimeZones$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzQueryAndShardCacheKeyIsolation$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzStreamLoadChunkingHeadersAndErrorURL$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRound66SecurityConnectorInferenceHandlers$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzFilterPathGlobAndSourceQueryParam$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzDynamicAuthRBACDLSFLSAndPBKDF2$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzInternalClusterRoutesParsers$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRemoteReindexSSRFDialerAndWhitelist$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzBM25WhereExtractorAndCacheKey$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzCatalogSyncerDeltaParser$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzObservabilityPromAndSQLCommentSanitizers$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzDDLAndSQLBackendRewriters$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzWildcardPatternSubsumptionAndAPIKeyScope$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRouterVsRBACPathEquivalence$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzFLSNestedArraysExceptAndAggRedaction$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzCrossEndpointRBACDLSFLSMatrix$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzEntSearchConnectorsAndAPIKeyRestrictions$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzCoalescerAndScrollRaceSafety$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzWatcherMustacheAndSecretRestoreR70$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzDynamicRBACMultiTargetAndFLSDLSR70$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzSemanticTextChunkingAndInferenceBoundsR70$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzTextSimilarityRerankerAndRetrieverBoundsR71$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRound72FrequentItemSetsAndLTRDepthBounds$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRound72SQLTranslateAndMSearchRBAC$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzDLSTemplateAndAliasRoleIsolationR71$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzSecondaryEndpointsRBACDLSFLSAndRerouteR71$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzWatcherInProcessPathAndAuthIsolationR71$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRound73ESQLParamsParserAndMLResultsIndex$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRound73HybridLinearDepthAndPPLCommands$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRound74DecompressionZstdDeflate$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRound74SQLAndESQLParserDepth$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy
	go test -run='^$$' -fuzz='^FuzzRound74PPLSourceAndStageBounds$$' -fuzztime=$(FUZZTIME) -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./pkg/proxy

coverage:
	COVDIR=$$(mktemp -d); trap 'rm -rf "$$COVDIR"' EXIT; \
	CONFORMANCE_CACHE_DIR=/nonexistent go test -p 1 -cover -coverpkg=./... -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./... -args -test.gocoverdir="$$COVDIR" && \
	go tool covdata textfmt -i="$$COVDIR" -o=coverage.out && \
	go tool cover -func=coverage.out | tail -1

helm-lint:
	helm lint deploy/helm/doris-es-proxy && helm template test deploy/helm/doris-es-proxy >/dev/null

test-e2e:
	DORIS_E2E_DSN="$(DORIS_E2E_DSN)" DORIS_E2E_HTTP="$(DORIS_E2E_HTTP)" go test -race -count=1 -timeout 20m -v ./e2e -run TestLiveApacheDoris_E2E

conformance-fetch:
	bash scripts/fetch-conformance-specs.sh

test-sdk-conformance:
	go -C e2e/sdkconformance test -race -count=1 -v ./...

test-conformance:
	bash scripts/fetch-conformance-specs.sh
	CONFORMANCE_REQUIRE_UPSTREAM=1 CONFORMANCE_MIN_V7_PASSED=1995 CONFORMANCE_MIN_V8_PASSED=6013 go test -race -count=1 -v ./pkg/compliance -run 'TestUpstream|TestSpecSchemaValidatorLiveUpstreamSchema'
	go -C e2e/sdkconformance test -race -count=1 -v ./...

lint:
	gofmt -s -w .
	go vet -p 1 -gcflags='github.com/es2doris/doris-es-proxy/pkg/proxy=-N -l' ./...
	GOFLAGS="-gcflags=github.com/es2doris/doris-es-proxy/pkg/proxy=-l" golangci-lint run --concurrency=2 --timeout=5m ./...

check: lint test

GOVULNCHECK_TOOLCHAIN ?= local

security: scan-vuln scan-sast scan-secrets

scan-vuln:
	GOTOOLCHAIN=$(GOVULNCHECK_TOOLCHAIN) govulncheck ./...

scan-sast:
	gosec -quiet ./...

scan-secrets:
	gitleaks detect --source . --no-git -v

docker-build:
	docker build -t es2doris/doris-es-proxy:latest .

compose-up:
	docker compose up -d --build

compose-down:
	docker compose down -v

clean:
	rm -rf bin dist coverage.out doris-es-proxy
