# doris-es-proxy

[![CI](https://github.com/es2doris/doris-es-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/es2doris/doris-es-proxy/actions/workflows/ci.yml)
[![Live Apache Doris E2E](https://github.com/es2doris/doris-es-proxy/actions/workflows/e2e-live-doris.yml/badge.svg)](https://github.com/es2doris/doris-es-proxy/actions/workflows/e2e-live-doris.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/es2doris/doris-es-proxy)](https://goreportcard.com/report/github.com/es2doris/doris-es-proxy)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

**`doris-es-proxy`** is a stateless, wire-compatible **Elasticsearch / OpenSearch HTTP REST & Query DSL adapter** backed 100% by **Apache Doris** (3.x / 4.x+).

Think **"FerretDB, but for the Elasticsearch HTTP REST API on top of Apache Doris"**: run metadata catalogs like **OpenMetadata** and **DataHub**—as well as legacy ELK search clients—directly against Apache Doris's native `VARIANT` columns, Lucene Inverted Indexes, BM25 scoring, and `UNIQUE KEY` Merge-on-Write tables with **zero Elasticsearch or OpenSearch containers**.

---

## Architecture

```mermaid
flowchart LR
    subgraph Clients["Search & Metadata Clients"]
        OM["OpenMetadata Server\n& SearchIndexing"]
        DH["DataHub GMS / MAE"]
        SDK["Elasticsearch / OpenSearch\nHTTP REST Clients"]
    end

    subgraph Proxy["doris-es-proxy (Go)"]
        Router["ES HTTP REST Router (:9200)\n(/_search, /_bulk, /_mapping, /_doc)"]
        Schema["Schema & Mapping Compiler\n(Promoted f__*, Nested n__*, _doc VARIANT)"]
        Transpiler["Query DSL + Multi-Facet Aggs\n→ Doris SQL Transpiler"]
        Painless["Embedded Painless\nScript Evaluator"]
        Shredder["Zero-Copy _source Shredder\n& Stream Load Client"]
    end

    subgraph Doris["Apache Doris 3.x / 4.x+ Cluster"]
        FE["Doris FE (:9030 MySQL / :8030 HTTP)\nNereids Multi-Cast CTE + Point Query"]
        BE["Doris BE Nodes (:8040 HTTP)\nMoW Unique Key + Lucene Inverted Index + VARIANT"]
    end

    OM & DH & SDK -->|"HTTP REST + Query DSL"| Router
    Router --> Transpiler
    Transpiler <--> Schema
    Transpiler -->|"MySQL Protocol (:9030)\nHits + Multi-Cast CTE Aggs"| FE
    Router --> Painless
    Router --> Shredder
    Shredder -->|"HTTP Stream Load (:8040)\nmerge_type=MERGE + group_commit"| BE
    FE --> BE
```

## Why `doris-es-proxy`? (TCO & Operational Footprint)

Data platform teams running **OpenMetadata** or **DataHub** on top of Apache Doris are traditionally forced to operate a dedicated 3-node JVM Elasticsearch/OpenSearch cluster just to index metadata entities. `doris-es-proxy` eliminates the second cluster entirely:

| Metric / Component | Traditional Stack (Doris + Elasticsearch Cluster) | Unified Stack (Doris + `doris-es-proxy`) |
| :--- | :--- | :--- |
| **Search JVM Heap / RAM** | **8 GB – 32+ GB RAM** (3x ES/OpenSearch JVM nodes) | **~25 MB RAM** (single stateless Go binary) |
| **Storage Engine & Compaction** | Duplicate Lucene segments + JVM GC pauses | Native Doris MoW `UNIQUE KEY` + Inverted Index + ZSTD `_source` |
| **Catalog & Alias State** | Dedicated ES Master quorum | Stored natively in Doris (`_es_catalog` MoW table) |
| **Nested Array Correlation** | Hidden Lucene child documents (`_nested` join overhead) | Two-stage Doris Inverted Index `array_contains` + `array_exists` lambda |
| **Multi-Facet Sidebar Aggs** | Per-shard global ordinals heap pressure | Single-scan Nereids Multi-Cast CTE (`WITH base_matched AS (...)`) |

---

## Side-by-Side: Elasticsearch Query DSL $\rightarrow$ Apache Doris SQL

Given an OpenMetadata `/_search` request combining full-text `multi_match`, correlated `nested` column predicates (`columns.name = "user_id" AND columns.dataType = "INT"`), `function_score` tier/popularity boosting, and multi-faceted sidebar `aggs`, `doris-es-proxy` compiles:

<table>
<tr>
<th>Elasticsearch HTTP Request (<code>POST /table_search_index/_search</code>)</th>
<th>Transpiled Apache Doris SQL (Nereids)</th>
</tr>
<tr>
<td>

```json
{
  "size": 10,
  "query": {
    "function_score": {
      "query": {
        "bool": {
          "must": [
            {
              "multi_match": {
                "query": "orders",
                "fields": ["name^10", "description^2"]
              }
            },
            {
              "nested": {
                "path": "columns",
                "query": {
                  "bool": {
                    "must": [
                      {"term": {"columns.name": "user_id"}},
                      {"term": {"columns.dataType": "INT"}}
                    ]
                  }
                }
              }
            }
          ],
          "filter": [{"term": {"deleted": false}}]
        }
      },
      "functions": [
        {
          "filter": {"term": {"tier.tagFQN": "Tier.Tier1"}},
          "weight": 3.0
        }
      ]
    }
  },
  "aggs": {
    "serviceType": {"terms": {"field": "serviceType"}},
    "tags": {"terms": {"field": "tags.tagFQN"}}
  }
}
```

</td>
<td>

```sql
-- 1. HitsSQL (Stage-1 Inverted Index + Stage-2 Correlated Lambda)
SELECT `_id`, `_version`, `_source`,
       CAST(((CASE WHEN LOWER(CAST(`f__name` AS STRING)) LIKE LOWER('%orders%')
                   THEN 10 ELSE 0 END) + ...)
            * (CASE WHEN `f__tier__tagFQN` = 'Tier.Tier1' THEN 3 ELSE 1 END)
            AS DOUBLE) AS `_score`,
       COUNT(*) OVER() AS `_total_hits`
FROM `es_compat`.`table_search_index`
WHERE `__DORIS_DELETE_SIGN__` = 0
  AND ((`f__name` MATCH_ANY 'orders' OR `f__description` MATCH_ANY 'orders')
   AND (`n__columns` IS NOT NULL
        AND array_contains(`n__columns__name`, 'user_id')
        AND array_contains(`n__columns__dataType`, 'INT')
        AND array_exists(_el -> (
              json_extract_string(_el, '$.name') = 'user_id'
              AND json_extract_string(_el, '$.dataType') = 'INT'
            ), `n__columns`))
   AND (`f__deleted` = FALSE))
ORDER BY `_score` DESC
LIMIT 10 OFFSET 0;

-- 2. AggsSQL (Single-Scan Nereids Multi-Cast CTE)
WITH `base_matched` AS (
  SELECT * FROM `es_compat`.`table_search_index`
  WHERE `__DORIS_DELETE_SIGN__` = 0 AND (...)
)
SELECT '__meta_total' AS `_agg_name`, '_count' AS `_bucket_key`,
       CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched`
UNION ALL
SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (
  SELECT 'serviceType' AS `_agg_name`, CAST(`f__serviceType` AS STRING) AS `_bucket_key`,
         CAST(COUNT(*) AS DOUBLE) AS `_doc_count`
  FROM `base_matched` WHERE `f__serviceType` IS NOT NULL
  GROUP BY `f__serviceType` ORDER BY `_doc_count` DESC LIMIT 10
) `_agg_sub_1`
UNION ALL
SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (
  SELECT 'tags' AS `_agg_name`, CAST(`_elem` AS STRING) AS `_bucket_key`,
         CAST(COUNT(*) AS DOUBLE) AS `_doc_count`
  FROM `base_matched` LATERAL VIEW EXPLODE(`f__tags__tagFQN`) `_t` AS `_elem`
  WHERE `_elem` IS NOT NULL
  GROUP BY `_elem` ORDER BY `_doc_count` DESC LIMIT 10
) `_agg_sub_2`;
```

</td>
</tr>
</table>

---

## Key Capabilities

1. **Hybrid Storage & Exact `_source` Fidelity (`pkg/schema`)**
   - Maps each Elasticsearch index to an Apache Doris `UNIQUE KEY(_id)` Merge-on-Write (`enable_unique_key_merge_on_write = "true"`, `store_row_column = "true"`) table, with full support for `copy_to` (single or multiple target fields, transitive `A -> B -> C` chains, alias targets, target `normalizer`/`ignore_above`/type coercion, and `.keyword` `ARRAY<STRING>` promotion), `type: "alias"` (multi-hop `path` chains, `<alias>.keyword`, and dynamic targets), exact 64-bit `unsigned_long` (`LARGEINT` / `uint64`), SemVer 2.0.0 `version` fields, `_source.mode: "synthetic"` & `_source` `enabled: false` / `includes` / `excludes`, `dynamic: "runtime"` & `dynamic_templates`, Doris 4.1.3 `_ignored` inverted index (`USING INVERTED`) & online Light Schema Change dynamic evolution, pre-truncation `ignore_above`, and `null_value` substitution across scalar and array fields (including `fields`, `docvalue_fields`, `sort`, and `collapse`).
   - Persists index mappings, settings (`default_pipeline`, `final_pipeline`, index mapping budget limits), lifecycle state (`_close`/`_open`/`_freeze`/`_unfreeze`/`_block`), aliases (with `is_write_index`, `filter`, and `routing`), data streams, ingest/enrich policies, stored scripts, and composable/legacy index templates in `es_compat._es_catalog` so multiple `doris-es-proxy` replicas remain **100% stateless across restarts** with zero external Redis/etcd dependencies.
   - Preserves verbatim JSON in `_source` (`STRING` with ZSTD compression, or reconstructs `_source` dynamically when `_source.mode: "synthetic"` is configured) alongside auto-shredded `_doc` (`VARIANT`) for dynamic fields and promoted `f__*` columns with dedicated `USING INVERTED` indexes (`parser = standard | unicode | ngram`, `support_phrase = true`, `lower_case = true`).
   - Preserves cross-field element correlation on Elasticsearch `nested` arrays of objects (`columns: [{"name": "id", "tags": ["PII"]}]`) via **Stage-1 Inverted-Index Bitmap Pre-Filters** (`array_contains(n__columns__name, ...)`) + **Stage-2 Vectorized Correlated Lambdas** (`array_exists(_el -> ..., n__columns)`).

2. **Query DSL, Deep Pagination, Pipeline Aggregations & Multi-Faceted Aggregation Transpiler (`pkg/transpiler`, `pkg/proxy`)**
   - Compiles `bool` (`must`, `filter`, `should`, `must_not`, `minimum_should_match`), `term`, `terms` (including cross-index **Terms Lookup** `{"index", "id", "path"}`), `terms_set` (`minimum_should_match_field` & `minimum_should_match_script`), `ids`, `range` (with ES date math `now-7d/d`), `exists`, `prefix`, `wildcard`, `regexp` (`MATCH_REGEXP` + Lucene `<min-max>`/`&`/`~`/`@` automaton translation), `fuzzy`, `match`, `match_phrase` (with `~slop` token-distance evaluation), `match_phrase_prefix` (single- and multi-token), `match_bool_prefix`, `multi_match`, `combined_fields`, `query_string` / `simple_query_string` (field groups, `/regex/`, `~N` slop/fuzziness, `[min TO max]`, `_exists_:field`, plus Apache Doris 4.0 `SEARCH()` pushdown), `percolate` & NDJSON `/_mpercolate`, `join` (`has_child`, `has_parent`, `parent_id`), `more_like_this`, `rule_query`, `wrapper`, `geo_distance` (`ST_Distance_Sphere` pushdown), `geo_bounding_box` & WKT/GeoJSON `geo_shape`, `nested`, `constant_score`, `function_score`, `script_score`, `indices_boost` per-index/alias/wildcard score multipliers, `collapse` (field collapsing via `ROW_NUMBER() OVER (PARTITION BY ...)`), `search_after` keyset pagination, stateless `POST /_search/scroll` cursors, and SQL (`/_sql`), ES|QL (`/_query`), & EQL (`/{index}/_eql/search`) analytical endpoints.
   - Compiles multi-faceted `aggs` (`terms` & `rare_terms`; `significant_terms` & `significant_text`; `nested` & `reverse_nested` aggregations via `LATERAL VIEW EXPLODE`; UTC/IANA DST-aware `date_histogram` & `auto_date_histogram`; `histogram`; `range`, `date_range`, & `ip_range` CIDR masks; `filter`; named & anonymous `filters` with `other_bucket`; `missing`; `global`; `sampler`, `random_sampler`, & `diversified_sampler`; `composite` with multi-source keyset `after` cursor, `missing_bucket: true`, & `missing_order`; `top_hits`; `top_metrics`; `cardinality`; `value_count`; `stats`; `extended_stats`; `string_stats`; `matrix_stats`; `t_test`; exact `AVLTreeDigest` & `HdrHistogram` `percentiles` & `percentile_ranks`; `boxplot`; `rate` with `unit` scaling; `avg`; `sum`; `min`; `max`) and 2nd-level multi-bucket sub-aggregations into a single-scan **Nereids Multi-Cast CTE (`WITH base_matched AS (...)`)** query, plus **Sibling & Child Pipeline Aggregations** (`avg_bucket`, `sum_bucket`, `min_bucket`, `max_bucket`, `stats_bucket`, `extended_stats_bucket`, `percentiles_bucket`, `derivative`, `cumulative_sum`, `cumulative_cardinality`, `moving_avg`, `moving_fn` with `shift`, `model`, & `MovingFunctions.*`, `serial_diff`, `normalize`, `bucket_script`, `bucket_selector`, `bucket_sort`).
   - Supports index-mapping & search-time **`runtime` fields** (`field()` & `emit()`), async `/_tasks` tracking, 16-section `/_stats` & `/{index}/_stats` reporting, `track_total_hits: false` window-function skip (`CAST(-1 AS BIGINT) AS _total_hits`) and integer thresholds (`relation: "gte"`), `terminate_after` early-termination across `/_search`, `/_msearch`, and `/_count` (`terminated_early: true`), plus global wire-level `?filter_path=...` (wildcards `*`, `**`, and `-` exclusions), `?pretty=true`, and `?error_trace=true`.

3. **High-Throughput `/_bulk` Stream Load, Group-Commit Coalescing & Embedded Painless Mutations (`pkg/painless`, `pkg/proxy`)**
   - Streams `/_bulk` NDJSON (`index`, `create`, `update`, `delete` via `__DORIS_DELETE_SIGN__ = 1`, `doc_as_upsert`, `upsert`, `scripted_upsert`) into Doris HTTP Stream Load (`merge_type: MERGE`, `function_column.sequence_col: _version`) while preserving auth headers across FE `:8030` $\rightarrow$ BE `:8040` `307` redirects, with optional **group-commit micro-batch coalescing (`--bulk-coalesce-ms`, `--bulk-coalesce-bytes`)** across concurrent writers, automatic transient retry backoff (`502`/`503`/`504`, `TOO_MANY_VERSIONS`, `MEM_LIMIT_EXCEEDED`), transparent `Content-Encoding: gzip, zstd, deflate` request decompression, and `Accept-Encoding: gzip, deflate` response compression.
   - Optional **bounded TTL Query Result Cache (`--query-cache-ttl`)** accelerates repeated dashboard queries with automatic write/DDL cache invalidation for strict read-your-writes consistency (and automatic bypass on relative `now` date-math queries).
   - Executes `POST /{index}/_update/{id}`, `POST /{index}/_update_by_query`, `POST /_reindex`, `POST /_scripts/painless/_execute`, and runtime field scripts using an embedded, bounded Painless script evaluator supporting ES 8 `field('...')` & `emit(...)` APIs, `ctx._source` property assignments, multi-dimensional arrays & negative index mutations (`ctx._source.items[0].price = 42`, `ctx._source.tags[-1] = 'last'`), dynamic bracket indexing (`ctx._source[params.field]`), compound & bitwise operators (`+=`, `-=`, `*=`, `<<=`, `>>=`, `>>>=`), `Stream` pipelines & `Collectors`, `Pattern`/`Matcher`, `BigInteger`/`BigDecimal`, `java.time.*` & `TemporalAdjusters`, `Comparator` combinators, user-defined functions & classes, null-safe navigation (`?.`), Elvis (`?:`), regex operators (`=~`, `==~`), `Math.*`, `try/catch/finally`, literal & dynamic `ctx.op = "noop" | "delete" | "drop" | "create"`, and bounded loop/recursion/allocation safety guards.

4. **Enterprise Security, TLS, FinOps, End-to-End Trace Correlation, Shadow Verification & Auto-Indexing Advisor (`pkg/proxy`)**
   - **Native HTTPS / TLS Server (`--tls-cert`, `--tls-key`)**: Serves TLS 1.2+ with modern AEAD cipher suites when certificate and private key PEM files are configured.
   - **Inbound HTTP Basic Auth & Elasticsearch `ApiKey` / `Bearer` Token Authentication (`--basic-auth-user`, `--basic-auth-pass`, `--api-key`)**: Enforces constant-time (`crypto/subtle.ConstantTimeCompare`) credential verification across all Elasticsearch REST endpoints while exempting Kubernetes liveness/readiness probes (`/healthz`, `/readyz`, `/livez`) and reflecting the authenticated username on `GET /_security/_authenticate`.
   - **Auto-Indexing Advisor (`GET /_doris/slowlog`)**: Tracks query execution latency, **normalized SQL query fingerprints (`hits_sql_normalized`, `aggs_sql_normalized`)**, and unindexed `_doc['...']` `VARIANT` sub-column scans, automatically emitting ready-to-run `ALTER TABLE ... ADD COLUMN ... ADD INDEX ... USING INVERTED` DDL recommendations.
   - **W3C `traceparent` & `X-Opaque-Id` SQL Audit Correlation**: Echoes `traceparent`, `X-Opaque-Id`, and `X-Request-ID` HTTP headers and prepends sanitized `/* traceparent=..., opaque_id=..., request_id=... */` comments to every Doris SQL statement so slow queries in Doris FE `fe.audit.log` correlate directly back to Kibana, Grafana, or application spans.
   - **Dual-Read Shadow Verification (`--shadow-es-url`, `GET /_doris/shadow_stats`)**: Replays `/_search` requests against an existing Elasticsearch/OpenSearch cluster and computes hit-count parity (`doris_total == es_total`), Top-K `_id` Jaccard overlap, and latency speedup factor.
   - **Embedded Interactive Playground (`GET /_doris/ui`)**: Zero-dependency browser UI for side-by-side Elasticsearch Query DSL $\rightarrow$ Apache Doris SQL transpilation, live execution, and DDL inspection.

---

## Elasticsearch REST & Query DSL Compatibility Matrix

| Category | Supported Endpoints & Features | Status |
| :--- | :--- | :--- |
| **Cluster, Auth, Cat & GUI Admin** | `GET /`, `/_cluster/health`, `/_cluster/settings`, `/_cluster/state`, `/_cluster/stats`, `/_nodes`, 16-section `/_stats` & `/{index}/_stats`, async `/_tasks`, `/_resolve/index/{name}`, `/{index}/_search_shards`, `/_cat/indices`, `/_cat/aliases`, `/_cat/nodes`, `/_cat/shards`, `/_cat/count`, `/_cat/health`, `/_ilm/*`, `/_slm/*`, `/_watcher/*`, `/_transform/*`, `/_rollup/*`, `/_dangling/*`, `/_autoscaling/*`, `/_synonyms/*`, `/_query_rules/*`, `/_application/*`, `/_connector/*`, `/_data_stream` (`_modify`, `_promote`), `/_snapshot/*`, `/_security/_authenticate` & profiles/API keys/privileges, `/_xpack`, `PUT/GET/HEAD/DELETE /{index}`, `/{index}/_close`, `/{index}/_open`, `/{index}/_freeze`, `/{index}/_unfreeze`, `/{index}/_block/{block}`, `/{index}/_downsample`, `/_mapping` (`_source.mode: "synthetic"`, `dynamic: "runtime"`), `GET /{index}/_mapping/field/{fields}`, `/_settings`, `/_aliases`, `/{alias}/_rollover`, `/_index_template`, `/_template`, `/_component_template`, `/_scripts/{id}`, `POST /_scripts/painless/_execute`, `/_ingest/pipeline/{id}`, `POST /_ingest/pipeline/_simulate`, `/_enrich/policy/{name}` (`geo_match`), `GET/POST /_field_caps`, `POST /{index}/_terms_enum`, `GET/POST /{index}/_explain/{id}`, `/_validate/query`, `/_analyze`, `/_refresh`, `/_flush`, `/_forcemerge`, `/healthz`, `/readyz`, `/livez`, `/metrics`, `/?filter_path=...`, `/?pretty=true`, `/?error_trace=true`, CORS (`OPTIONS` preflight), `Content-Encoding: gzip, zstd, deflate`, `Accept-Encoding: gzip, deflate`, `vnd.elasticsearch+json; compatible-with=7\|8\|9` | ✅ Supported |
| **Ingestion & Mutations** | `POST /_bulk` (`index`, `create`, `update`, `delete` with `doc_as_upsert`, `upsert`, `scripted_upsert`, `detect_noop`, `_source` retrieval, `if_seq_no`/`if_primary_term` & `version`/`version_type` optimistic concurrency control, `?require_alias=true`, per-item failure isolation, batched lookups, monotonic same-`_id` batch `_version` tracking, `?pipeline=<id>` execution, group-commit Stream Load coalescing `--bulk-coalesce-ms`, transient retry backoff, **Dynamic Mapping Inference** & **Zero-Downtime Scalar-to-Array Promotion** including intermediate arrays of objects), `PUT/POST/GET/HEAD/DELETE /{index}/_doc/{id}` (with `_seq_no`/`_primary_term`, `version`/`version_type`, & `?require_alias=true`), `PUT/POST /{index}/_create/{id}`, `GET/HEAD /{index}/_source/{id}`, `POST /_mget` (with `_seq_no`/`_primary_term`, `version`/`version_type`, & per-doc missing-index error isolation), `POST /{index}/_update/{id}` (`detect_noop`, `_source`, `if_seq_no`/`if_primary_term`, `retry_on_conflict`, `?require_alias=true`, & scalar-to-array promotion), `POST /{index}/_update_by_query` (with scalar-to-array promotion), `POST /{index}/_delete_by_query`, `POST /_reindex` (`?pipeline=<id>`, `size`, `?scroll_size=`, `source._source`, `ctx._id`/`ctx._index` routing, `dest.op_type: "create"`, `conflicts: "proceed"`, `requests_per_second`, cross-tenant write-alias conflict guard), Ingest Pipelines (`set`, `set_security_user`, `remove`, `rename`, `copy`, `lowercase`, `uppercase`, `trim`, `split`, `join`, `append`, `convert`, `gsub`, `json`, `kv`, `dot_expander`, `urldecode`, `bytes`, `html_strip`, `dissect`, `grok`, `csv` with custom `quote`, `user_agent`, `uri_parts`, `registered_domain`, `sort`, `compact`, `fingerprint`, `redact`, `pipeline`, `foreach`, `fail`, `default`, `script`, `drop` with `"result": "noop"` write suppression, `date`, `date_index_name`, `ignore_failure`, `ignore_missing`, processor & pipeline `on_failure`, `GET/POST /_ingest/pipeline/_simulate?verbose=true`, Mustache `{{...}}` templates & `"if"` conditionals) | ✅ Supported |
| **Full-Text & Term DSL** | `bool` (+ `boost`), `dis_max`, `boosting`, `match` (+ `ip` CIDR masks, `normalizer: lowercase`, & boolean query values), `match_phrase` (+ `slop`, `ip` CIDR masks, & `normalizer: lowercase`), `match_phrase_prefix` (single- & multi-token), `match_bool_prefix`, `multi_match` (with `best_fields` `GREATEST` default scoring, `tie_breaker`, & boolean query values), `combined_fields`, `query_string` (+ `minimum_should_match`, `&&`/`\|\|`/`\|`/`!` & standalone `+`/`-`/`!` operators, wildcard field patterns `title*:...`, field groups, `/regex/`, `~N`, `[min TO max]`, CIDR & IPv4 ranges, `_exists_:field`), `simple_query_string`, `term` (+ `case_insensitive` & `ip` CIDR masks across scalar, array, & `nested` subfields), `terms` (+ CIDR masks & cross-index **Terms Lookup** `{"index","id","path"}`), `terms_set` (`minimum_should_match_field` & `minimum_should_match_script`), `ids`, `range` (+ wildcard field patterns, date math, `date_nanos`, & `ip` numeric IPv4 bounds), `exists`, `prefix` (+ wildcard field patterns), `wildcard`, `regexp` (+ wildcard field patterns & inline `(?i)` case-insensitive), `fuzzy`, `geo_distance` (`ST_Distance_Sphere`), `geo_bounding_box` (`top_left`/`bottom_right`, `top_right`/`bottom_left`, `wkt`, explicit bounds), `script` query filter | ✅ Supported |
| **Advanced Search & Scoring** | Vector / kNN search (`dense_vector`, `knn_vector` $\rightarrow$ Doris `ARRAY<STRING>` / `ARRAY<FLOAT>` + `COSINE_DISTANCE` / `L2_DISTANCE` / `INNER_PRODUCT`, top-level `knn`, `query.knn`, hybrid `query` + `knn`), correlated `nested` queries (with per-hit `inner_hits` including multiple custom-named `inner_hits` on the same path, per-element BM25 scoring, `_nested` offset metadata, relative & prefixed field resolution, `script_fields`, `highlight`, and runtime `script` queries), top-level `indices_boost` (per-index, alias, or wildcard pattern score multipliers), top-level `rescore` (single object or array of rescorers with `window_size`, `query_weight`, `rescore_query_weight`, and `score_mode: total\|multiply\|avg\|max\|min`), top-level `min_score` (SQL pushdown & runtime `script_score` / `function_score` filtering across hits, totals, & aggs), `track_scores: true` on non-`_score` sorts (top-level, `inner_hits`, & `top_hits`), `function_score` (`field_value_factor`, `weight`, `script_score`, `score_mode`, `boost_mode`, `max_boost`, `min_score`), `script_score` (`boost`, `min_score`), `constant_score`, `post_filter` (SQL & runtime `script` query isolation from aggregations across single & multi-index searches), `_source` filtering (`includes`/`excludes` with wildcards & `RawSource` preservation), `fields`, `docvalue_fields` (`epoch_millis`, `epoch_second`, ISO-8601, per-hit index schema resolution), `script_fields`, `highlight` (including `"*"` wildcard, `tag_schema: "styled"`, per-field overrides, `matched_fields`, `number_of_fragments`, `fragment_size`, `no_match_size`, `encoder: "html"`, & `require_field_match`), `collapse` (on scalar, `StoragePromotedArray`, & `StorageNestedSubfield`, with `fields`, null preservation, `search_after` outer pagination across single & multi-index searches, runtime `script` query & `_script`/`_geo_distance` sort ordering, & single/multi `inner_hits` with `highlight` & alias runtime script filtering), `sort` (including `_doc` tie-breaker, `_script` sort with SQL pushdown & custom `missing` `COALESCE`, `_geo_distance` Haversine sort, `unmapped_type`/`numeric_type` casts, `nested.path` + `nested.filter` correlated element sorting, numeric `array_min`/`array_max`/`array_avg`/`array_sum`/`array_median` (`mode: "median"`) array sorting, custom `missing` fallback with `COALESCE`, `"_first"`/`"_last"` `NULLS FIRST`/`NULLS LAST`, & numeric IPv4 ordering), `search_after` (null-safe, `"_first"`/`"_last"`, custom `missing`, SQL-pushed & runtime `_script`/`_geo_distance` cursor alignment, unmutated `hits.total.value`, & numeric IPv4 keyset pagination), `track_total_hits` (`false`, `true`, integer threshold), `terminate_after` (with `terminated_early` & pre-offset runtime windowing across `/_search`, `/_msearch`, & `/_count`), Point-in-Time (`POST /{index}/_pit`, `DELETE /_pit` with automatic `_id: asc` tiebreaker), stateless `/_search/scroll`, `/_msearch`, `/_count` | ✅ Supported |
| **Aggregations, Sub-Aggs & Pipeline Aggs** | `terms` (scalar, deduplicated multi-valued array `COUNT(DISTINCT _id)`, SQL & runtime `script` including `.toLowerCase()`/`.toUpperCase()`/`.trim()`/`CONCAT` pushdown with sub-aggregations, multi-criterion & multi-hop `order`, fractional percentile `order` `lat_pct.99.9`, `include`, `exclude`, `min_doc_count`, & `missing` bucket), `significant_terms` & `significant_text` (JLH mutual-information scoring), `nested` & `reverse_nested` (preserving root doc context across intermediate `filter`/`terms` sub-aggs), `date_histogram` & `histogram` (with SQL & runtime `script`, `time_zone`, `offset`, `extended_bounds`, `hard_bounds`, `min_doc_count`, `order`, `format`, `keyed`, & deduplicated array sub-aggregations), `range`, `date_range` (+ SQL & runtime `script`, `date_nanos`, `format: "epoch_second"`, `time_zone`, `missing`, & date math), `ip_range` (IPv4 range & CIDR `mask`), `filter` & `filters` (named & anonymous multi-bucket + `other_bucket` + runtime `script` filter & sub-agg evaluation), `missing`, `global` (alias-filter-aware, including runtime `script` sub-aggregations without empty-shard metric dilution), `sampler` & `diversified_sampler`, `composite` (multi-column keyset pagination with `after` cursor, `order: "desc"`, `missing_bucket`, `missing_order`, SQL & runtime `script` sources, `date_nanos` sources, multi-valued array source `EXPLODE`, & metric/pipeline sub-aggregations), `top_hits` (with `fields`, `docvalue_fields`, `script_fields`, `highlight`, and `_score`/`_script`/`_geo_distance` sort), `top_metrics` (with SQL & runtime `_script` sort), `cardinality` & `value_count` (polymorphic string/numeric SQL & runtime `script`), `stats`, `extended_stats` (`sigma`, `sum_of_squares`, `std_deviation_bounds`, `missing` fallback, SQL & runtime `script`), `string_stats`, `percentiles`, `percentile_ranks`, `boxplot` (with SQL & runtime `script`), `rate` (with `script` & `unit` scaling), `avg`, `sum`, `min`, `max` (null-safe on empty sets & empty shards, `missing` substitution before `_value` `script`, multi-valued array `LATERAL VIEW EXPLODE` + `script`, `_value`/`params._value` & runtime Painless `script`), **Multi-level Sub-Aggregations** (including 2nd-level `date_histogram`, `histogram`, `range`, `ip_range`, `filters`, `nested`), plus **Pipeline Aggregations** (topologically sorted `avg_bucket`, `sum_bucket`, `min_bucket`, `max_bucket`, `stats_bucket`, `extended_stats_bucket`, `percentiles_bucket`, `derivative`, `cumulative_sum`, `cumulative_cardinality`, `moving_avg`, `moving_fn`, `serial_diff`, `normalize`, `bucket_script` inside multi-bucket & single-bucket aggs with `script.params` & dotted keyed range keys, `bucket_selector` with `script.params`, `bucket_sort` with `gap_policy: "skip"\|"insert_zeros"`) | ✅ Supported |
| **Doris Introspection & FinOps** | `GET /_doris/ui` (Interactive Workbench + 1-Click Demo Seed + 1-Click Auto-Promote), `POST /{index}/_doris/explain`, `GET /{index}/_doris/ddl`, `GET /_doris/slowlog` (Auto-Indexing Advisor + Normalized SQL Fingerprints), `POST /{index}/_doris/promote` (Live Column + Inverted Index Promotion + existing document backfill + `--auto-promote`), `GET /_doris/shadow_stats` (`--shadow-es-url`), bounded TTL query cache (`--query-cache-ttl`), `?doris_explain=true`, `doris-es-proxy transpile`, `doris-es-proxy ddl`, `doris-es-proxy doctor`, `doris-es-proxy migrate-schema` | ✅ Supported |

---

## Upstream Elastic Conformance & Official Go SDK Scorecard

`doris-es-proxy` continuously verifies wire-protocol, REST semantics, response JSON schemas, and strongly-typed client deserialization against unmodified upstream Elastic specifications using a **3-tier conformance pyramid**:

| Conformance Tier | Upstream Source & Scope | Verification Target | Baseline / Gate Status |
| :--- | :--- | :--- | :--- |
| **1. Upstream `rest-api-spec` YAML Corpus** | `elastic/elasticsearch` `rest-api-spec` (`1,856` YAML files: `593` `v7.10.2` Apache-2.0 + `1,263` out-of-tree `v8.15.5` core, QA security, ML, & module/plugin suites incl. `V7Compat`, `autoscaling`, `inference`, `profiling`, `ccr`, `watcher`, `apm-data`, & 17 x-pack/ml/ent-search/fleet/stack suites) + embedded `pkg/compliance/specs/*.yml` + **`1,254`-file 4-shard Live Doris `4.1.3` YAML suite** (`TestLiveDorisUpstreamYAMLConformance_E2E`, `DORIS_LIVE_YAML_SHARD=1..4/4`) | Multi-step setup/teardown, YAML 1.2 scalars & anchors, `$body.<path>` RHS lookups, `not_exists`, `stash_in_path`, `catch` status/error taxonomy, regex & structural assertions across both `MemoryBackend` and live Apache Doris `4.1.3` | <!-- CONFORMANCE_SCORECARD_REST_SPEC --> Embedded suite: **100% pass**; Live Doris `1,254`-file 4-shard suite: **ratcheted at `DORIS_LIVE_YAML_MIN_PASSED=1480`/shard** (`1,254`-file `MemoryBackend` precheck: **`6,018 / 6,018` active (`100.00%`, `0` failed)** across shards `314/314/313/313`, section weights `1518/1518/1517/1517`, balance ratio `1.0007`); YAML 1.2 parse: **1,856 / 1,856 (100%, 0 errors)**; Upstream `v7.10.2`: **2,002 / 2,002 (100.00%, 43 skipped)** & `v8.15.5`: **6,018 / 6,018 active (100.00%, 96 skipped)** sections passed (CI ratcheted at `CONFORMANCE_MIN_V7_PASSED=1995`, `CONFORMANCE_MIN_V8_PASSED=6013`) |
| **2. `elasticsearch-specification` Wire-Schema AST** | `elastic/elasticsearch-specification` (`8.15` compiled `output/schema/schema.json`: **`518` endpoints** / **`3,025` types** via unified `compliance.SpecSchemaValidator`) | Recursive response & `4xx`/`409` exception (`ErrorResponse`/`ErrorCause`) AST validation across all **`518 / 518` `schema.json` endpoints** (`512 / 512` `TypedClient` + 6 `_internal.*` cluster endpoints), required properties, interface inheritance, tagged/untagged unions, enums, `X-Elastic-Product: Elasticsearch`, `X-Opaque-Id` single-header echo, `gzip`/`deflate` negotiation, & `compatible-with=7\|8\|9` / OpenSearch v2–v3 media types | <!-- CONFORMANCE_SCORECARD_SCHEMA --> **100% pass** across all **`518` validated endpoints** (`1,737` HTTP responses across CRUD, bulk, search, kNN, async search, SQL/ES\|QL/EQL + async, `_mvt`, `/_mpercolate`, `_terms_enum`, data streams/lifecycle, ILM/SLM/ISM, snapshots & searchable snapshots, transform, rollup, watcher, downsample, autoscaling, inference, profiling, graph, text structure, search applications/pipelines, enrich, synonyms, query rules, **ML, Security, Connectors**, CCR, SSL/dangling/shutdown/license, `_internal.*`, templates, scripts, ingest GeoIP, tasks, nodes, cat, & cluster APIs) |
| **3. Official `elastic/go-elasticsearch/v8` SDK** | `github.com/elastic/go-elasticsearch/v8` (**`104` named `t.Run` subtests + core lifecycle suites**: `100.00%` `512 / 512` `TypedClient` `typedapi` + `Client` `esapi` + `esutil.NewBulkIndexer` in `e2e/sdkconformance`) | End-to-end `Info`/`Ping`/`Cluster.*`, `Nodes.*`, typed `Indices.*`/templates/data streams/lifecycle/blocks/downsample, CRUD & `if_seq_no` `409` CAS, `CompressRequestBody: true`, `DiscoverNodesOnStart: true`, `/_mpercolate`, `SearchMvt`, `AsyncSearch`, `SQL`/`ES\|QL`/`EQL`, `Synonyms`, `QueryRules`, `Enrich`, `Slm`, `Transform`, `Rollup`, `Watcher`, `SearchableSnapshots`, `Inference`, `SearchApplication`, `Autoscaling`, `Profiling`, `Graph`, `TextStructure`, `Ml`, `Security`, `Connector`, `Ccr`, `Features`, `License`, `Shutdown`, `SSL`, `_internal.*`, PIT, Scroll, Stored Scripts, `Explain`, `Reindex`, `Cat`, `Ilm`, `Snapshot`, mixed multi-error bulk, ecosystem wire workflows, ES 9 / OpenSearch 2–3 header parity, & live Doris 4.1.3 telemetry | <!-- CONFORMANCE_SCORECARD_GO_SDK --> **100% pass** across all **`104` named `t.Run` subtests + core lifecycle suites** (**`518`** `schema.json` endpoints, **`512 / 512` `TypedClient`**, **`1,737`** HTTP responses, ratcheted `>= 518`) on both `MemoryBackend` (`ci.yml`) and Live Apache Doris 4.1.3 (`e2e-live-doris.yml`) |

Reproduce the full out-of-tree upstream conformance and official Go SDK v8 suites locally:

```bash
# 1. Sparse-fetch pinned upstream Elastic rest-api-spec (v7.10.2 + v8.15.5) & elasticsearch-specification (8.15) into .cache/
nix develop -c make conformance-fetch

# 2. Run only the official elastic/go-elasticsearch/v8 SDK conformance suite (in-memory or against DORIS_ES_PROXY_URL)
nix develop -c make test-sdk-conformance

# 3. Run the full 3-tier upstream rest-api-spec + schema.json + Go SDK v8 conformance suite
nix develop -c make test-conformance
```

---

## Transpiler & Shredder Micro-Benchmarks

Run `nix develop -c make bench` (`go test -bench=. -benchmem ./...`) to reproduce:

| Benchmark | Latency (`ns/op`) | Throughput | Memory (`B/op`) | Allocations (`allocs/op`) |
| :--- | :--- | :--- | :--- | :--- |
| `BenchmarkTranspiler_OpenMetadataTableSearch` (Full-Text + Correlated `nested` + `function_score` + 3 Multi-Facet CTE `aggs`) | **~20.5 µs** | **~48,700 plans/sec/core** | 19.6 KB | 290 |
| `BenchmarkShredDocument_OpenMetadataTable` (Promoted scalars + `ARRAY<STRING>` + correlated `nested` arrays + `_doc` `VARIANT`) | **~9.7 µs** | **~103,000 docs/sec/core** | 11.4 KB | 124 |

## CLI Reference (Flags, Environment Variables & Subcommands)

### Subcommands
| Subcommand | Description | Example |
| :--- | :--- | :--- |
| `doris-es-proxy transpile` | Offline ES Query DSL $\rightarrow$ Apache Doris `HitsSQL` + `AggsSQL` transpiler | `doris-es-proxy transpile --index logs --mapping mapping.json --query query.json` |
| `doris-es-proxy ddl` | Offline ES `_mapping` $\rightarrow$ Apache Doris `CREATE TABLE` DDL compiler | `doris-es-proxy ddl --index logs --db es_compat --mapping mapping.json` |
| `doris-es-proxy doctor` | Live Apache Doris FE/BE connectivity, version, & inverted-index readiness checker | `doris-es-proxy doctor --doris-dsn "..." --doris-http "http://127.0.0.1:8030"` |
| `doris-es-proxy migrate-schema` | Live Elasticsearch cluster $\rightarrow$ Apache Doris `CREATE TABLE` DDL & template exporter | `doris-es-proxy migrate-schema --es-url "http://es:9200" --db es_compat --out-dir ./ddl` |
| `doris-es-proxy probe` | HTTP health probe (`/healthz` or `/readyz`) for container checks | `doris-es-proxy probe http://127.0.0.1:9200/readyz` |
| `doris-es-proxy sleep` | Sleep for a given duration (container `preStop` helper) | `doris-es-proxy sleep 5s` |
| `doris-es-proxy version` | Print `doris-es-proxy` version | `doris-es-proxy version` |

### Server Flags & Environment Variables
| Flag | Env Var | Default | Description |
| :--- | :--- | :--- | :--- |
| `--listen` | `LISTEN_ADDR` | `:9200` | Elasticsearch HTTP/HTTPS REST listen address |
| `--doris-dsn` | `DORIS_DSN` | `root:@tcp(127.0.0.1:9030)/...` | Apache Doris FE MySQL wire protocol DSN |
| `--doris-http` | `DORIS_HTTP` | `http://127.0.0.1:8030` | Apache Doris FE HTTP endpoint for Stream Load |
| `--doris-user` | `DORIS_USER` | `root` | Apache Doris username |
| `--doris-password` | `DORIS_PASSWORD` | `""` | Apache Doris password |
| `--doris-db` | `DORIS_DB` | `es_compat` | Target Apache Doris database name |
| `--shadow-es-url` | `SHADOW_ES_URL` | `""` | Optional legacy Elasticsearch URL for dual-read shadow parity verification |
| `--doris4-search-fn` | `DORIS4_SEARCH_FN` | `false` | Push `query_string` down to Apache Doris 4.0 `SEARCH()` SQL function |
| `--auto-promote` | `AUTO_PROMOTE` | `false` | Auto-promote hot unindexed `_doc[...]` `VARIANT` fields to `f__*` inverted index columns |
| `--bulk-coalesce-ms` | `BULK_COALESCE_MS` | `0` | Group-commit Stream Load micro-batch window in milliseconds (`0` disables) |
| `--bulk-coalesce-bytes` | `BULK_COALESCE_BYTES` | `8388608` | Maximum byte size of a coalesced Stream Load batch before immediate flush |
| `--query-cache-ttl` | `QUERY_CACHE_TTL` | `0s` | Bounded TTL search response cache with automatic write invalidation (`0s` disables) |
| `--basic-auth-user` | `BASIC_AUTH_USER` | `""` | Optional inbound HTTP Basic Auth username |
| `--basic-auth-pass` | `BASIC_AUTH_PASS` | `""` | Optional inbound HTTP Basic Auth password |
| `--api-key` | `API_KEY` | `""` | Optional inbound Elasticsearch `ApiKey` / `Bearer` token |
| `--tls-cert` | `TLS_CERT_FILE` | `""` | Optional TLS server certificate PEM file for native HTTPS |
| `--tls-key` | `TLS_KEY_FILE` | `""` | Optional TLS private key PEM file for native HTTPS |
| `--reindex-remote-whitelist` | `DORIS_ES_REINDEX_REMOTE_WHITELIST` | `""` | Static comma-separated `host:port` whitelist for remote `_reindex` |
| `--reindex-remote-allow-private` | `DORIS_ES_REINDEX_REMOTE_ALLOW_PRIVATE` | `false` | Allow private, loopback, link-local, and CGNAT IPs for remote `_reindex` |
| `--path-repo` | `DORIS_ES_PATH_REPO` | `""` | Static comma-separated root directories for snapshot `path.repo` |
| `--repositories-url-allowed-urls` | `DORIS_ES_REPOSITORIES_URL_ALLOWED_URLS` | `""` | Static comma-separated URL patterns for snapshot `repositories.url.allowed_urls` |
| `--es-version` | `ES_TARGET_VERSION` | `""` | Optional explicit Elasticsearch compatibility version (e.g. `8.15.5` or `7.10.2`) |
| `--es-distribution` | `ES_DISTRIBUTION` | `elasticsearch` | Root wire distribution identity (`elasticsearch\|opensearch`) |
| `--bm25-mode` | `BM25_MODE` | `auto` | BM25 corpus stats mode (`auto\|doris-score\|exact-corpus-scan\|approx`) |
| `--bm25-max-rows` | `BM25_MAX_ROWS` | `50000` | Row-count threshold above which `--bm25-mode=auto` skips full-table BM25 scans |
| `--doris-replication-num` | `DORIS_REPLICATION_NUM` | `1` | Default Apache Doris table `replication_num` property |
| `--doris-replication-allocation` | `DORIS_REPLICATION_ALLOCATION` | `""` | Optional Apache Doris table `replication_allocation` property |
| `--doris-cloud` | `DORIS_CLOUD` | `false` | Omit replication properties for Apache Doris Cloud / storage-compute separation |
| `--doris-buckets-auto` | `DORIS_BUCKETS_AUTO` | `false` | Emit `DISTRIBUTED BY HASH(\`_id\`) BUCKETS AUTO` when explicit shards/buckets are unset |
| `--doris-store-row-column` | `DORIS_STORE_ROW_COLUMN` | `true` | Set Apache Doris `store_row_column` table property for point lookups |
| `--doris-be-scheme` | `DORIS_BE_SCHEME` | `""` | Optional Apache Doris BE HTTP scheme override (`http\|https`, defaults to FE scheme) |
| `--doris-table-key-model` | `DORIS_TABLE_KEY_MODEL` | `""` | Apache Doris table key model (`unique\|duplicate`) |
| `--doris-auto-partition-interval` | `DORIS_AUTO_PARTITION_INTERVAL` | `""` | Apache Doris `AUTO PARTITION` interval (`hour\|day\|month\|year`) |
| `--doris-auto-partition-column` | `DORIS_AUTO_PARTITION_COLUMN` | `""` | Apache Doris `AUTO PARTITION` target field/column |
| `--doris-vector-ann` | `DORIS_VECTOR_ANN` | `off` | Vector ANN index/pushdown mode (`off\|auto\|hnsw\|ivf`) |
| `--doris-vector-ann-ivf-nlist` | `DORIS_VECTOR_ANN_IVF_NLIST` | `128` | Default Apache Doris IVF ANN index `nlist` count (`> 0`) |
| `--catalog-sync-interval` | `CATALOG_SYNC_INTERVAL` | `5s` | Periodic `_es_catalog` sync interval across proxy replicas (`0s` disables) |
| `--seq-flush-interval` | `SEQ_FLUSH_INTERVAL` | `2s` | Debounce interval for flushing index sequence state to `_es_catalog` (`0s` flushes synchronously) |
| `--doris-max-open-conns` | `DORIS_MAX_OPEN_CONNS` | `50` | Maximum open Doris MySQL connections in pool (`> 0`) |
| `--doris-max-idle-conns` | `DORIS_MAX_IDLE_CONNS` | `10` | Maximum idle Doris MySQL connections in pool |
| `--doris-conn-max-lifetime` | `DORIS_CONN_MAX_LIFETIME` | `5m0s` | Maximum lifetime of a pooled Doris MySQL connection |
| `--doris-stream-load-timeout` | `DORIS_STREAM_LOAD_TIMEOUT` | `60s` | HTTP client timeout for Apache Doris Stream Load requests (`> 0`) |
| `--http-read-timeout` | `HTTP_READ_TIMEOUT` | `60s` | HTTP server read timeout (`> 0`) |
| `--http-write-timeout` | `HTTP_WRITE_TIMEOUT` | `120s` | HTTP server write timeout (`> 0`) |
| `--http-idle-timeout` | `HTTP_IDLE_TIMEOUT` | `120s` | HTTP server idle timeout (`> 0`) |
| `--shutdown-timeout` | `SHUTDOWN_TIMEOUT` | `15s` | Graceful shutdown timeout (`> 0`) |
| `--shutdown-drain-grace` | `SHUTDOWN_DRAIN_GRACE` | `2s` | Pre-shutdown `/readyz` draining grace period (`>= 0`) |
| `--log-format` | `LOG_FORMAT` | `json` | Structured log format (`json\|text`) |
| `--log-level` | `LOG_LEVEL` | `info` | Structured log level (`debug\|info\|warn\|error`) |
| `--in-memory` | `IN_MEMORY` | `false` | Run with in-memory shredded Doris emulator (zero external dependencies) |
| `--log-sql` | `LOG_SQL` | `false` | Log transpiled Apache Doris DDL, Stream Load, `HitsSQL`, and `AggsSQL` |

## Architectural Scope & Known Trade-offs

| Area | `doris-es-proxy` + Apache Doris Behavior | When to Keep Dedicated Elasticsearch |
| :--- | :--- | :--- |
| **Primary Workload Fit** | Metadata catalogs (**OpenMetadata**, **DataHub**), observability/log search, and hybrid analytical + full-text + vector workloads already running Apache Doris. | Applications relying on custom Java Elasticsearch plugins or custom TokenFilters. |
| **Relevance Scoring** | Combines Doris Inverted Index predicates (`MATCH_ANY` / `MATCH_ALL` / `MATCH_PHRASE`) with deterministic field-weighted SQL scoring, `function_score`, and vector distance (`COSINE_DISTANCE` / `L2_DISTANCE` / `INNER_PRODUCT`). | Workloads requiring custom Lucene `Similarity` classes or custom `script_score` Java plugins. |
| **Aggregation Depth** | Supports top-level, 1-level, and nested multi-level sub-aggregations (`date_histogram` / `terms` / `range` / `filters` / `nested` $\rightarrow$ `terms` $\rightarrow$ metrics, `boxplot`, `percentile_ranks`, `string_stats`, `top_hits`, `top_metrics`, and pipeline aggregations) in a single Nereids Multi-Cast CTE scan. | Arbitrary unbounded $N$-level deep recursive bucket trees or Holt-Winters seasonal forecasting. |
| **Painless Scripting** | Embedded bounded AST interpreter supporting document mutations (`ctx._source.*`, `if/else`, `for`, `?.` null-safe chaining, `=~` / `==~` regex matching, `putAll`, `addAll`, `removeIf`, `ctx.op`) and `java.time.*` types (`ZonedDateTime`, `LocalDate`, `LocalDateTime`, `Instant`, `Period`, `Duration`, `ChronoField`, `ChronoUnit`, `TemporalAdjusters`, `Year`, `MonthDay`) for `_update`, `_update_by_query`, `_reindex`, and `script_fields`. | Full JVM Painless bytecode compilation or arbitrary third-party JVM class reflection. |

---

## Quick Start

### 1. Instant Interactive Demo (Zero Docker Required)

Run the end-to-end OpenMetadata search, correlated `nested` column filter, sidebar `aggs`, Painless mutation, and `/_doris/explain` walkthrough in 2 seconds using the built-in `--in-memory --log-sql` mode:

```bash
nix develop -c make demo
# or directly:
bash examples/quickstart.sh
```

### 2. Inspect Transpiled Doris SQL Offline (`transpile` & `ddl` CLI or `?doris_explain=true`)

You can transpile any Elasticsearch `/_search` or mapping JSON directly from your terminal with zero server startup:

```bash
# Compile an Elasticsearch _search payload to Apache Doris HitsSQL + AggsSQL:
echo '{"query":{"match":{"name":"orders"}},"aggs":{"by_svc":{"terms":{"field":"serviceType"}}}}' \
  | ./bin/doris-es-proxy transpile --index table_search_index

# Generate the Apache Doris UNIQUE KEY Merge-on-Write CREATE TABLE DDL from an ES mapping:
echo '{"mappings":{"properties":{"name":{"type":"text"},"serviceType":{"type":"keyword"}}}}' \
  | ./bin/doris-es-proxy ddl --index table_search_index
```

Or pass `?doris_explain=true` on any live `POST /{index}/_search` request (or call `POST /{index}/_doris/explain`) to inspect the compiled `hits_sql`, `aggs_sql`, `create_table_ddl`, and `field_bindings` directly in the JSON response.

### 3. Run with a Live Apache Doris Cluster (Docker Compose)

```bash
docker compose up -d --build
ES_URL=http://127.0.0.1:9200 bash examples/quickstart.sh
```

### 4. Build, Benchmark, Fuzz & Run Conformance Suites

`pkg/compliance` ships both an embedded **`rest-api-spec` YAML 1.2 Compliance Suite** (`pkg/compliance/specs/*.yml`) and an out-of-tree **Upstream Elastic Conformance & `schema.json` Wire-Schema Runner**, paired with the standalone **`e2e/sdkconformance` Official `elastic/go-elasticsearch/v8` Go SDK Suite**. Conformance tests run both against `MemoryBackend` in unit CI (`make check` / `make test-conformance`) and against live Apache Doris 4.1.3 containers in E2E CI (`e2e/live_doris_test.go`, `e2e/live_doris_yaml_conformance_test.go` `TestLiveDorisUpstreamYAMLConformance_E2E`, & `e2e/sdkconformance`).

```bash
nix develop -c make check
nix develop -c make test-sdk-conformance
nix develop -c make test-conformance
nix develop -c make security
nix develop -c make bench
nix develop -c make fuzz
nix develop -c make build
./bin/doris-es-proxy --listen :9200 --doris-http http://127.0.0.1:8030 --doris-db es_compat --log-sql
```

### 5. Deploy on Kubernetes with Helm

```bash
helm upgrade --install doris-es-proxy ./deploy/helm/doris-es-proxy \
  --namespace doris-search --create-namespace \
  --set doris.feHost="doris-fe.doris.svc" \
  --set doris.database="es_compat" \
  --set doris.bulkCoalesceMs=50 \
  --set doris.queryCacheTTL="5s" \
  --set auth.basicAuthUser="elastic" \
  --set auth.basicAuthPass="changeme"
```

### 6. Kubernetes, Helm Chart, Observability & Apache Doris DSIP

- **Helm Chart (HPA, PDB, Secret DSN, Prometheus `ServiceMonitor`)**: [`deploy/helm/doris-es-proxy`](deploy/helm/doris-es-proxy)
- **Grafana Dashboard & Prometheus `PrometheusRule` Alerts**: [`deploy/grafana/doris-es-proxy-dashboard.json`](deploy/grafana/doris-es-proxy-dashboard.json) & [`deploy/grafana/prometheus-alerts.yaml`](deploy/grafana/prometheus-alerts.yaml)
- **Kubernetes Standalone Manifests**: [`deploy/kubernetes/doris-es-proxy.yaml`](deploy/kubernetes/doris-es-proxy.yaml)
- **Apache Doris Improvement Proposal (DSIP)**: [`docs/dsip-doris-es-proxy.md`](docs/dsip-doris-es-proxy.md)
- **OpenMetadata & DataHub Configurations**: [`examples/README.md`](examples/README.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
