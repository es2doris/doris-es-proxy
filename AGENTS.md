# `doris-es-proxy` Agent Guide

## Overview
`doris-es-proxy` is a stateless Elasticsearch / OpenSearch HTTP REST & Query DSL wire-compatible proxy backed by Apache Doris (2.1 / 3.x / 4.x+).

## Package Structure
- `cmd/doris-es-proxy`: CLI entrypoint wiring MySQL connection pooling (`:9030`) and HTTP Stream Load (`:8030` -> `:8040`).
- `pkg/esast`: Elasticsearch Query DSL, Aggregation, Mapping, and `/_bulk` NDJSON AST parsers.
- `pkg/schema`: Index mapping compiler, Doris `UNIQUE KEY` Merge-on-Write + `USING INVERTED` DDL generator, and `_source` document shredder.
- `pkg/analysis`: Elasticsearch / OpenSearch tokenizer, token filter, char filter, and ML analyzer pipeline engine.
- `pkg/saferegex`: ReDoS-safe and bounded UTF-16 Lucene/Painless regex compiler and matcher cache.
- `pkg/spatial`: GeoJSON / WKT geometry, Geohash, Geotile, and H3 grid utilities.
- `pkg/transpiler`: Query DSL + multi-faceted sidebar aggregation AST-to-Doris SQL transpiler.
- `pkg/painless`: Embedded Painless script interpreter and partial `doc` merger for `_update` and `_update_by_query`.
- `pkg/proxy`: HTTP REST router, RBAC/DLS/FLS security (`security_rbac.go`), search/agg execution, ML parity, and `DorisSQLBackend` / `StreamLoadClient`.
- `pkg/compliance`: Upstream Elasticsearch YAML REST spec & wire-schema conformance harness.
- `e2e`: End-to-end OpenMetadata, DataHub, and live Apache Doris 4.x E2E suites.
- `e2e/sdkconformance`: Official Go Elasticsearch SDK (`elastic/go-elasticsearch/v8`) conformance suite.

## Development Rules
- Always prefix terminal commands with `nix develop -c` (e.g., `nix develop -c go test -race ./...`).
- Never use `git commit --no-verify`.
