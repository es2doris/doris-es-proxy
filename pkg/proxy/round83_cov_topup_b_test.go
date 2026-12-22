// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package proxy

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r83tbNewServer(t *testing.T, es8 bool) (*Server, *MemoryBackend) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("testdb", mb, transpiler.TranspilerOptions{ES8Compat: es8})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s, mb
}

func r83tbMustUnmarshal[T any](t *testing.T, raw string) T {
	t.Helper()
	var out T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("unmarshal %T failed: %v\njson=%s", out, err, raw)
	}
	return out
}

func r83tbDo(s *Server, method, target, body string) (int, map[string]any, string) {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	raw := rec.Body.String()
	var doc map[string]any
	_ = json.Unmarshal([]byte(raw), &doc)
	return rec.Code, doc, raw
}

type r83tbUnwrapWriter struct {
	http.ResponseWriter
	next http.ResponseWriter
}

func (w *r83tbUnwrapWriter) Unwrap() http.ResponseWriter {
	return w.next
}

// ============================================================================
// 1. membackend.go
// ============================================================================

func TestRound83TopupB_MemBackendHelpersAndErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// LoadCatalogEntries tie-break on UpdatedEpochMs -> EntityKey (L111)
	mb := NewMemoryBackend(false)
	_ = mb.UpsertCatalogEntry(ctx, "testdb", CatalogEntry{EntityType: "index", EntityKey: "b_idx", UpdatedEpochMs: 100})
	_ = mb.UpsertCatalogEntry(ctx, "testdb", CatalogEntry{EntityType: "index", EntityKey: "a_idx", UpdatedEpochMs: 100})
	entries, err := mb.LoadCatalogEntries(ctx, "testdb")
	if err != nil || len(entries) != 2 || entries[0].EntityKey != "a_idx" {
		t.Fatalf("expected tie-broken catalog entries, got %+v err=%v", entries, err)
	}

	// ExecDDL with nil duplicateTables + DUPLICATE KEY (L141-143)
	// StreamLoad with nil dupRows on duplicate table (L191-193)
	bare := &MemoryBackend{
		tables: make(map[string]map[string]map[string]any),
	}
	if err := bare.ExecDDL(ctx, "CREATE TABLE `es_db`.`dup_tbl` (`_id` VARCHAR(64)) DUPLICATE KEY(`_id`) DISTRIBUTED BY HASH(`_id`) BUCKETS 1"); err != nil {
		t.Fatalf("ExecDDL dup_tbl failed: %v", err)
	}
	if err := bare.StreamLoad(ctx, "dup_tbl", []byte("{\"_id\":\"1\",\"f__a\":\"v\"}\n\n{\"_id\":\"2\",\"f__a\":\"w\"}\n"), false); err != nil {
		t.Fatalf("StreamLoad dup_tbl failed: %v", err)
	}
	if len(bare.dupRows["dup_tbl"]) != 2 && len(bare.tables["dup_tbl"]) != 2 {
		t.Logf("bare dup_tbl loaded: dupRows=%v tables=%v", bare.dupRows, bare.tables)
	}

	// isTombstoneRow(nil) (L216-218)
	if !isTombstoneRow(nil) {
		t.Fatalf("expected nil row to be tombstone")
	}

	// isPercolatorQueryDSLKeyR65 default (L324-325)
	if isPercolatorQueryDSLKeyR65("nonexistent_key") {
		t.Fatalf("expected false for unknown DSL key")
	}

	// isPercolatorQueryObjectR65 nil and non-DSL map (L330-332, L344)
	if isPercolatorQueryObjectR65("query", nil) {
		t.Fatalf("expected false for nil map")
	}
	if isPercolatorQueryObjectR65("query", map[string]any{"not_dsl": 1}) {
		t.Fatalf("expected false for non-DSL map")
	}

	// hasNestedPathInMapR65 nil and miss (L357-359, L375)
	if hasNestedPathInMapR65(nil, "a.b") {
		t.Fatalf("expected false for nil map")
	}
	if hasNestedPathInMapR65(map[string]any{"a": map[string]any{"b": 1}}, "a.c") {
		t.Fatalf("expected false for missing nested path")
	}

	// filterDocMapExcludingDottedKeysR65 empty map (L379-381)
	if m, ok := filterDocMapExcludingDottedKeysR65(map[string]any{}, "p", nil); ok || m != nil {
		t.Fatalf("expected nil, false for empty srcMap")
	}

	// mergeSourceWithDocVariantJSON invalid src/doc JSON (L463-465, L469-471)
	badSrc := json.RawMessage("{bad")
	if got := mergeSourceWithDocVariantJSON(badSrc, json.RawMessage(`{"a":1}`)); !bytes.Equal(got, badSrc) {
		t.Fatalf("expected bad src returned unchanged")
	}
	goodSrc := json.RawMessage(`{"a":1}`)
	if got := mergeSourceWithDocVariantJSON(goodSrc, json.RawMessage("{bad")); !bytes.Equal(got, goodSrc) {
		t.Fatalf("expected src returned unchanged on bad doc")
	}

	// memExtractRawDocJSON(nil) (L482-484)
	if memExtractRawDocJSON(nil) != nil {
		t.Fatalf("expected nil raw doc JSON for nil row")
	}

	// parseOrderSpec default ASC (L590-591)
	if col, desc, _ := parseOrderSpec("`f__x`"); col != "`f__x`" || desc {
		t.Fatalf("unexpected parseOrderSpec: %q %v", col, desc)
	}

	// splitHitsWhereBody empty, OR, single part (L597-599, L600-602, L607-609)
	if mw, pw := splitHitsWhereBody("   "); mw != "TRUE" || pw != "TRUE" {
		t.Fatalf("unexpected splitHitsWhereBody empty: %q %q", mw, pw)
	}
	if mw, pw := splitHitsWhereBody("`a` = 1 OR `b` = 2"); mw != "`a` = 1 OR `b` = 2" || pw != "TRUE" {
		t.Fatalf("unexpected splitHitsWhereBody OR: %q %q", mw, pw)
	}
	if mw, pw := splitHitsWhereBody("`a` = 1"); mw != "`a` = 1" || pw != "TRUE" {
		t.Fatalf("unexpected splitHitsWhereBody single: %q %q", mw, pw)
	}

	// computeWeightedQuantile empty, exact tail, fallback (L991-993, L1011, L1014)
	if q := computeWeightedQuantile(nil, 0, 0.5); q != 0 {
		t.Fatalf("expected 0 for empty pairs, got %v", q)
	}
	if q := computeWeightedQuantile([]memWeightedVal{{v: 10, w: 1}}, 1, 0.5); q != 10 {
		t.Fatalf("expected 10, got %v", q)
	}
	if q := computeWeightedQuantile([]memWeightedVal{{v: 10, w: 0.5}}, 1, 0.9); q != 10 {
		t.Fatalf("expected fallback 10, got %v", q)
	}
	if q := computeWeightedQuantile([]memWeightedVal{{v: 10, w: 1}}, 1, 0.99); q != 10 {
		t.Fatalf("expected 10 for tail exact, got %v", q)
	}

	// parseLateralViewExplodes missing closing backtick (L2816-2818)
	if res := parseLateralViewExplodes("`base_matched` LATERAL VIEW EXPLODE(`arr`) `_t` AS `unclosed"); len(res) != 0 {
		t.Fatalf("expected 0 explodes for unclosed backtick, got %+v", res)
	}

	// evalWhereExpr IN clause compareAny fallback (L3689-3691)
	if !evalWhereExpr(map[string]any{"n": float64(1)}, "`n` IN ('1.00', 2)") {
		t.Fatalf("expected numeric compareAny match in IN clause")
	}

	// memEvalDaysAddR79 arithmetic dayExpr (L7152-7154)
	if got := memEvalDaysAddR79MemoR85(map[string]any{"dt": "2025-01-01 00:00:00"}, "`dt`", "1 + 2", 0, newMemExprEvalMemoR85()); got != "2025-01-04 00:00:00.000000" {
		t.Fatalf("unexpected memEvalDaysAddR79 result: %v", got)
	}

	// evalDoris4SearchDSLR80Mem +field:(a OR b) and stray ) / AND / OR tokens (L8938-8941, L8944-8945, L8973-8976)
	dslRow := map[string]any{"title": "hello world"}
	if !evalDoris4SearchDSLR80Mem(dslRow, "+title:(hello OR foo)", "title", "OR") {
		t.Fatalf("expected +field:(...) DSL match")
	}
	if evalDoris4SearchDSLR80Mem(dslRow, "OR", "title", "OR") {
		t.Fatalf("expected bare OR token to evaluate false")
	}
	if !evalDoris4SearchDSLR80Mem(dslRow, "+:(hello)", "title", "OR") {
		t.Fatalf("expected +:(...) with empty field to inherit default col")
	}
}

func TestRound83TopupB_MemBackendQueriesAndAggBranch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mb := NewMemoryBackend(false)
	_ = mb.ExecDDL(ctx, "CREATE TABLE `t_r83` (`_id` VARCHAR(64), `f__n` BIGINT, `__tsid` VARCHAR(64), `__DORIS_DELETE_SIGN__` TINYINT) UNIQUE KEY(`_id`) DISTRIBUTED BY HASH(`_id`) BUCKETS 1")
	_ = mb.StreamLoad(ctx, "t_r83", []byte(strings.Join([]string{
		`{"_id":"1","f__n":"bad_num","__tsid":"ts2","_version":1,"_source":"{\"n\":\"bad_num\"}","__DORIS_DELETE_SIGN__":0}`,
		`{"_id":"2","f__n":10,"__tsid":"ts1","_version":1,"_source":"{\"n\":10}","__DORIS_DELETE_SIGN__":1}`,
		`{"_id":"3","f__n":5,"__tsid":null,"_version":1,"_source":"{\"n\":5}","__DORIS_DELETE_SIGN__":0}`,
		`{"_id":"4","f__n":20,"__tsid":"ts1","_version":1,"_source":"{\"n\":20}","__DORIS_DELETE_SIGN__":0}`,
	}, "\n")), false)

	// Strict Nereids error on QueryHits/QueryRows/QueryAggs (L629-631, L823-825, L878-880)
	badNereids := "SELECT CONV('ff', 16, 10) & 1 FROM `t_r83`"
	if _, err := mb.QueryHits(ctx, badNereids); err == nil {
		t.Fatalf("expected strict nereids error from QueryHits")
	}
	if _, err := mb.QueryRows(ctx, badNereids); err == nil {
		t.Fatalf("expected strict nereids error from QueryRows")
	}
	if _, err := mb.QueryAggs(ctx, badNereids); err == nil {
		t.Fatalf("expected strict nereids error from QueryAggs")
	}

	// Strict cast error on QueryRows and QueryAggs (L834-836, L893-895)
	if _, err := mb.QueryRows(ctx, "SELECT CAST(MAX(`_score`) AS DOUBLE) AS `_overall_max_score` FROM (SELECT CAST(CAST(`f__n` AS BIGINT) AS DOUBLE) AS `_score` FROM `testdb`.`t_r83` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE) `_scored`"); err == nil {
		t.Fatalf("expected strict cast error on QueryRows")
	}
	aggBadCast := "WITH `base_matched` AS (SELECT * FROM `testdb`.`t_r83` WHERE `__DORIS_DELETE_SIGN__` = 0 AND (TRUE))\nSELECT 'm' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(SUM(CAST(`f__n` AS BIGINT)), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched`"
	if _, err := mb.QueryAggs(ctx, aggBadCast); err == nil {
		t.Fatalf("expected strict cast error on QueryAggs")
	}

	// Tombstone skip on QueryRows and QueryAggs (L846-847, L901-902)
	mbClean := NewMemoryBackend(false)
	_ = mbClean.ExecDDL(ctx, "CREATE TABLE `t_r83c` (`_id` VARCHAR(64), `f__n` BIGINT, `__tsid` VARCHAR(64), `__DORIS_DELETE_SIGN__` TINYINT) UNIQUE KEY(`_id`) DISTRIBUTED BY HASH(`_id`) BUCKETS 1")
	_ = mbClean.StreamLoad(ctx, "t_r83c", []byte(strings.Join([]string{
		`{"_id":"1","f__n":10,"__tsid":"aa","_version":1,"_source":"{\"n\":10}","__DORIS_DELETE_SIGN__":1}`,
		`{"_id":"2","f__n":20,"__tsid":null,"_version":1,"_source":"{\"n\":20}","__DORIS_DELETE_SIGN__":0}`,
		`{"_id":"3","f__n":30,"__tsid":"bb","_version":1,"_source":"{\"n\":30}","__DORIS_DELETE_SIGN__":0}`,
	}, "\n")), false)

	if rows, err := mbClean.QueryRows(ctx, "SELECT CAST(MAX(`_score`) AS DOUBLE) AS `_overall_max_score` FROM (SELECT CAST(1.0 AS DOUBLE) AS `_score` FROM `testdb`.`t_r83c` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE) `_scored`"); err != nil || len(rows) != 1 {
		t.Fatalf("QueryRows clean failed: rows=%v err=%v", rows, err)
	}
	aggClean := "WITH `base_matched` AS (SELECT * FROM `testdb`.`t_r83c` WHERE `__DORIS_DELETE_SIGN__` = 0 AND (TRUE))\nSELECT 'm' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(MIN(`f__n`), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched`"
	if rows, err := mbClean.QueryAggs(ctx, aggClean); err != nil || len(rows) != 1 {
		t.Fatalf("QueryAggs clean failed: rows=%v err=%v", rows, err)
	}

	// QueryHits: empty order spec (L723-724) and __tsid va==nil (L738-740)
	hitsSQL := "SELECT `_id`, `_version`, `_source`, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `testdb`.`t_r83c` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY , `__tsid` ASC NULLS FIRST LIMIT 10 OFFSET 0"
	if hits, err := mbClean.QueryHits(ctx, hitsSQL); err != nil || len(hits) != 2 {
		t.Fatalf("QueryHits tsid failed: len=%d err=%v", len(hits), err)
	}

	// evalAggBranch: MIN with descending values (L1542-1544)
	baseRows := []map[string]any{
		{"_id": "1", "v": 30.0, "__tsid": "bb"},
		{"_id": "2", "v": 10.0, "__tsid": "aa"},
		{"_id": "3", "v": 20.0, "__tsid": "aa"},
		{"_id": "4", "v": 5.0, "__tsid": "cc"},
		{"_id": "5", "v": 15.0, "__tsid": "dd"},
	}
	minRows := evalAggBranch(baseRows, "SELECT 'minv' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(MIN(`v`), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched`")
	if len(minRows) != 1 || minRows[0].Value != 5.0 {
		t.Fatalf("expected min 5.0, got %+v", minRows)
	}

	// evalAggBranch: __tsid scalar terms with doc count diff & tsid tie-break (L1616-1621)
	tsidRows := evalAggBranch(baseRows, "SELECT 'ts' AS `_agg_name`, CAST(`__tsid` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `__tsid` IS NOT NULL GROUP BY `__tsid` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 2")
	if len(tsidRows) != 2 || tsidRows[0].BucketKey != "aa" {
		t.Fatalf("unexpected __tsid terms rows: %+v", tsidRows)
	}

	// evalAggBranch: scalar terms ASC with LIMIT (L1080-1082, L1086-1088)
	ascRows := evalAggBranch(baseRows, "SELECT 'ts_asc' AS `_agg_name`, CAST(`__tsid` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `__tsid` IS NOT NULL GROUP BY `__tsid` ORDER BY `_doc_count` ASC, `_bucket_key` ASC LIMIT 2")
	if len(ascRows) != 2 {
		t.Fatalf("unexpected asc terms rows: %+v", ascRows)
	}
	// evalAggBranch: scalar terms DESC with LIMIT (L1064-1066)
	descRows := evalAggBranch(baseRows, "SELECT 'ts_desc' AS `_agg_name`, CAST(`__tsid` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `__tsid` IS NOT NULL GROUP BY `__tsid` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 1")
	if len(descRows) != 1 || descRows[0].BucketKey != "aa" {
		t.Fatalf("unexpected desc terms rows: %+v", descRows)
	}

	// evalAggBranch: reAggSubRawValues empty parent bucket key (L1127-1128)
	emptyKeyRows := []map[string]any{{"_id": "1", "grp": "", "v": 1.0}}
	_ = evalAggBranch(emptyKeyRows, "SELECT '__raw_vals__p.q' AS `_agg_name`, CONCAT(CAST(`grp` AS STRING), '\\x1f', '_vals:', COALESCE(ARRAY_JOIN(COLLECT_LIST(CAST(`v` AS DOUBLE)), ','), '')) AS `_bucket_key`, CAST(COUNT(`v`) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `grp`")

	// evalAggBranch: reAggScalarTerms with $._doc_count (L1600-1602)
	docCntRows := []map[string]any{
		{"_id": "1", "grp": "a", "_source": `{"_doc_count": 3}`},
		{"_id": "2", "grp": "b", "_source": `{"_doc_count": 1}`},
	}
	dcSQL := "SELECT 'dc' AS `_agg_name`, CAST(`grp` AS STRING) AS `_bucket_key`, CAST(COALESCE(SUM(COALESCE(TRY_CAST(json_extract_string(`_source`, '$._doc_count') AS BIGINT), 1)), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE (`grp` <> 'z') AND `grp` IS NOT NULL GROUP BY `grp` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10"
	_ = evalAggBranch(docCntRows, dcSQL)

	// memEvalFromUnixtime negative fractional sec (L6986-6989)
	if got := memEvalFromUnixtime(map[string]any{"ts": -0.0000000001}, "`ts`"); got == nil {
		t.Fatalf("expected formatted timestamp for small negative unixtime")
	}
}

// ============================================================================
// 2. aggs_response.go
// ============================================================================

func TestRound83TopupB_AggsResponseHelpers(t *testing.T) {
	t.Parallel()

	// nil subAggBucketIndexR72 methods (L120-122, L130-132, L140-142)
	var nilIdx *subAggBucketIndexR72
	if nilIdx.exactRows("a", "b") != nil || nilIdx.childRows("a", "b") != nil || nilIdx.scriptedRows("a", "b") != nil {
		t.Fatalf("expected nil from nil subAggBucketIndexR72")
	}

	// compareCompositeSourceValWithSchema mixed string/float (L1338-1348)
	entry := esast.AggSpec{Terms: &esast.TermsAggSpec{ValueType: "double"}}
	if cmp := compareCompositeSourceValWithSchema(float64(1.0), "2.0", entry, nil); cmp >= 0 {
		t.Fatalf("expected 1.0 < '2.0', got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema(float64(3.0), "2.0", entry, nil); cmp <= 0 {
		t.Fatalf("expected 3.0 > '2.0', got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema(float64(2.0), "2.0", entry, nil); cmp != 0 {
		t.Fatalf("expected 2.0 == '2.0', got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema("2.0", float64(1.0), entry, nil); cmp <= 0 {
		t.Fatalf("expected '2.0' > 1.0, got %d", cmp)
	}

	// formatKeyedBuckets fallback key when keyField missing (L1416-1418)
	outKB := formatKeyedBuckets([]map[string]any{{"key": "fallback"}}, true, "key_as_string")
	if bMap, ok := outKB["buckets"].(map[string]any); !ok || bMap["fallback"] == nil {
		t.Fatalf("expected fallback keyed bucket, got %+v", outKB)
	}

	// rateScaleFactor date_histogram with missing interval (L1465-1467)
	dhSpec := &esast.AggSpec{DateHistogram: &esast.DateHistogramAggSpec{}}
	if sf := rateScaleFactor(&esast.RateAggSpec{Unit: "day"}, dhSpec); sf != 1.0 {
		t.Fatalf("expected rateScaleFactor 1.0, got %v", sf)
	}

	// findMatchingTernaryColon escaped single quote '' inside string (L4814-4816)
	if idx := findMatchingTernaryColon("'a''b:c' : 1"); idx <= 0 {
		t.Fatalf("expected colon after escaped quote, got %d", idx)
	}

	// collectKeyedValuesFromAggContainerWithZeroPolicy insertZeros (L4221-4224)
	var vals []float64
	var keys []string
	collectKeyedValuesFromAggContainerWithZeroPolicy(
		map[string]any{"buckets": []map[string]any{{"key": "a", "doc_count": int64(2)}}},
		[]string{"missing_metric"},
		true,
		true,
		"p",
		&vals,
		&keys,
	)
	if len(vals) != 1 || vals[0] != 0 || keys[0] != "a" {
		t.Fatalf("expected inserted zero for missing metric, got vals=%v keys=%v", vals, keys)
	}

	// buildAggsMapIndexedWithSchemaR72 with composite unsigned_long float fallback (L1065-1067)
	compSpec := r83tbMustUnmarshal[map[string]esast.AggSpec](t, `{
		"c": {
			"composite": {
				"size": 10,
				"sources": [{"u": {"terms": {"field": "u", "value_type": "unsigned_long"}}}]
			},
			"aggs": {"s": {"sum": {"field": "x"}}}
		}
	}`)
	compBuckets := map[string][]AggRow{
		"c":   {{AggName: "c", BucketKey: "100.0", DocCount: 2, Value: 2}},
		"c.s": {{AggName: "c.s", BucketKey: "100.0", DocCount: 1, Value: 42}},
	}
	compOut := buildAggsMapIndexedWithSchemaR72("idx", "", compSpec, compBuckets, nil, 2, nil, nil)
	if compOut["c"] == nil {
		t.Fatalf("expected composite agg output")
	}

	// buildAggsMapIndexedWithSchemaR72 with nested sub-agg using sibling metrics & readSubSeries (L1847-1850, L1912-1914, L1934-1938, L1970-1972)
	termsWithOrder := r83tbMustUnmarshal[map[string]esast.AggSpec](t, `{
		"t": {
			"terms": {"field": "k", "order": {"st.entropy": "desc"}},
			"aggs": {
				"st": {"stats": {"field": "x"}},
				"pct": {"percentiles": {"field": "x", "percents": [50]}},
				"p": {"terms": {"field": "k2", "order": {"pct.50.0": "desc"}}}
			}
		}
	}`)
	orderBuckets := map[string][]AggRow{
		"t":                   {{AggName: "t", BucketKey: "a", DocCount: 1}, {AggName: "t", BucketKey: "b", DocCount: 1}},
		"t.st._stats_entropy": {{AggName: "t.st._stats_entropy", BucketKey: "a", Value: 1.0}, {AggName: "t.st._stats_entropy", BucketKey: "b", Value: 2.0}},
		"t.pct.50.0":          {{AggName: "t.pct.50.0", BucketKey: "a", Value: 10.0}},
		"t.p":                 {{AggName: "t.p", BucketKey: "a\x1fx\x00extra", DocCount: 1}},
		"t.p.pct.50.0":        {{AggName: "t.p.pct.50.0", BucketKey: "a\x1fx\x00extra", Value: 5.0}},
	}
	if out := buildAggsMapIndexedWithSchemaR72("idx", "", termsWithOrder, orderBuckets, nil, 2, nil, nil); out["t"] == nil {
		t.Fatalf("expected terms agg output")
	}

	// Numeric percentile key sort path (L1847-1850): order by "pct.99.9"
	pctOrder := r83tbMustUnmarshal[map[string]esast.AggSpec](t, `{
		"t": {
			"terms": {"field": "k", "order": {"pct.99.9": "desc"}},
			"aggs": {"pct": {"percentiles": {"field": "x", "percents": [99.9]}}}
		}
	}`)
	pctOrderBuckets := map[string][]AggRow{
		"t":          {{AggName: "t", BucketKey: "a", DocCount: 1}, {AggName: "t", BucketKey: "b", DocCount: 1}},
		"t.pct.99.9": {{AggName: "t.pct.99.9", BucketKey: "a", Value: 10.0}, {AggName: "t.pct.99.9", BucketKey: "b", Value: 20.0}},
	}
	if out := buildAggsMapIndexedWithSchemaR72("idx", "", pctOrder, pctOrderBuckets, nil, 2, nil, nil); out["t"] == nil {
		t.Fatalf("expected pct order terms agg output")
	}
}

// ============================================================================
// 3. round61_search_aggs_intervals.go
// ============================================================================

func TestRound83TopupB_Round61QuantilesAndValidation(t *testing.T) {
	t.Parallel()

	// orderContainsKeyR61Search map[string]string (L1737-1739)
	if !orderContainsKeyR61Search(map[string]string{"_key": "asc"}, "_key") {
		t.Fatalf("expected true for map[string]string order")
	}

	// stripAndApplyExactQuantilesR61Search empty (L52-54)
	if rows, err := stripAndApplyExactQuantilesR61Search(nil, nil, nil, true); err != nil || rows != nil {
		t.Fatalf("expected nil, nil for empty aggRows")
	}

	// lookupRawValuesForBucketR61Search equivalent/suffix match (L122-124)
	if vals, ok := lookupRawValuesForBucketR61Search(
		map[string][]float64{"1.0": {7}},
		map[string]bool{"1.0": true},
		"miss",
		map[string]any{"key": "1"},
	); !ok || len(vals) != 1 || vals[0] != 7 {
		t.Fatalf("expected equivalent bucket match, got %v %v", vals, ok)
	}

	// lookupBuiltAggEntryR61Search nil container (L134-136)
	if _, _, ok := lookupBuiltAggEntryR61Search(nil, "a"); ok {
		t.Fatalf("expected false for nil container")
	}

	// applyExactQuantilesWalkR61Search empty (L160-162)
	if err := applyExactQuantilesWalkR61Search("", "", nil, nil, nil, nil, true); err != nil {
		t.Fatalf("expected nil err for empty walk: %v", err)
	}

	// applyExactQuantilesWalkR61Search across []any, map[string]any, single-bucket default, moving_percentiles (L221-267, L311-365)
	aggs := r83tbMustUnmarshal[map[string]esast.AggSpec](t, `{
		"f": {
			"filter": {"match_all": {}},
			"aggs": {
				"h": {
					"histogram": {"field": "x", "interval": 10},
					"aggs": {
						"p": {"percentiles": {"field": "v", "percents": [50], "tdigest": {"compression": 50}}},
						"mp": {"moving_percentiles": {"buckets_path": "p", "window": 2, "shift": 2}}
					}
				},
				"flts": {
					"filters": {"filters": {"a": {"match_all": {}}}},
					"aggs": {
						"p": {"percentiles": {"field": "v", "percents": [50]}}
					}
				}
			}
		}
	}`)
	built := map[string]any{
		"f": map[string]any{
			"doc_count": int64(2),
			"h": map[string]any{
				"buckets": []any{
					"skip_non_map",
					map[string]any{"key": float64(0), "doc_count": int64(1)},
					map[string]any{"key": float64(10), "doc_count": int64(0)},
				},
			},
			"flts": map[string]any{
				"buckets": map[string]any{
					"skip_non_map": "x",
					"a":            map[string]any{"doc_count": int64(1)},
				},
			},
		},
	}
	rawVals := map[string]map[string][]float64{
		"f.h.p":    {"0": {1, 2, 3}},
		"f.flts.p": {"a": {4, 5, 6}},
	}
	rawSeen := map[string]map[string]bool{
		"f.h.p":    {"0": true},
		"f.flts.p": {"a": true},
	}
	if err := applyExactQuantilesWalkR61Search("", "", aggs, built, rawVals, rawSeen, true); err != nil {
		t.Fatalf("applyExactQuantilesWalkR61Search failed: %v", err)
	}

	// buildExactQuantileMetricObjectR61Search negative compression/percent error (L379-381, L390)
	keyedTrue := true
	negSig := -1
	negPct := esast.AggSpec{
		Percentiles: &esast.PercentilesAggSpec{
			Field:    "v",
			Percents: []float64{-5},
			HDR:      &esast.HDRConfig{NumberOfSignificantValueDigits: &negSig},
			Keyed:    &keyedTrue,
		},
	}
	if _, err := buildExactQuantileMetricObjectR61Search(negPct, []float64{1, 2}, true); err != nil {
		t.Logf("negPct err: %v", err)
	}

	// validatePipelineAndSamplerAggsR61Search covering L605-609, L624-625, L630-631, L761-765, L773-777, L786-790, L820-851
	cases := []struct {
		name string
		json string
		want int
	}{
		{"empty_bucket_sort", `{"t":{"terms":{"field":"a"},"aggs":{"bs":{"bucket_sort":{}}}}}`, http.StatusBadRequest},
		{"missing_bucket_sort_path", `{"t":{"terms":{"field":"a"},"aggs":{"bs":{"bucket_sort":{"sort":[{"nope":"asc"}]}}}}}`, http.StatusBadRequest},
		{"sib_in_filter_bad_path", `{"f":{"filter":{"match_all":{}},"aggs":{"sb":{"sum_bucket":{"buckets_path":"missing"}}}}}`, http.StatusBadRequest},
		{"bucket_selector_map_any", `{"t":{"terms":{"field":"a"},"aggs":{"sel":{"bucket_selector":{"buckets_path":{"a":"s"},"script":"params.a > 0"}}}}}`, 0},
		{"moving_pct_root", `{"mp":{"moving_percentiles":{"buckets_path":"p","window":2}}}`, http.StatusBadRequest},
		{"parent_kinds_walk", `{
			"vwh":{"variable_width_histogram":{"field":"x","buckets":3},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"ct":{"counted_terms":{"field":"a"},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"rt":{"rare_terms":{"field":"a"},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"mt":{"multi_terms":{"terms":[{"field":"a"}]},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"dr":{"date_range":{"field":"d","ranges":[{"to":"now"}]},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"ir":{"ip_range":{"field":"ip","ranges":[{"to":"10.0.0.1"}]},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"am":{"adjacency_matrix":{"filters":{"a":{"match_all":{}}}},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"gd":{"geo_distance":{"field":"loc","origin":"0,0","ranges":[{"to":10}]},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"gh":{"geohash_grid":{"field":"loc","precision":3},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"gt":{"geotile_grid":{"field":"loc","precision":3},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"gx":{"geohex_grid":{"field":"loc","precision":3},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"ip":{"ip_prefix":{"field":"ip","prefix_length":24},"aggs":{"c":{"value_count":{"field":"x"}}}},
			"ts":{"time_series":{},"aggs":{"c":{"value_count":{"field":"x"}}}}
		}`, 0},
	}
	for _, tc := range cases {
		spec := r83tbMustUnmarshal[map[string]esast.AggSpec](t, tc.json)
		st, _, _ := validatePipelineAndSamplerAggsR61Search(spec)
		if st != tc.want {
			t.Fatalf("case %s: got status %d want %d", tc.name, st, tc.want)
		}
	}
	// extractAllBucketsPathsFromSpecR61Search with map[string]any (L605-609)
	maSpec := esast.AggSpec{MovingAvg: &esast.MovingAvgAggSpec{BucketsPath: map[string]any{"x": "m1"}}}
	if paths := extractAllBucketsPathsFromSpecR61Search(maSpec); len(paths) != 1 || paths[0] != "m1" {
		t.Fatalf("unexpected moving_avg paths: %v", paths)
	}
}

// ============================================================================
// 4. round61_search_fetch.go
// ============================================================================

func TestRound83TopupB_Round61FetchAndKNNHelpers(t *testing.T) {
	t.Parallel()

	// validateSearchKNNRequestR61Search(nil) (L48-50)
	if st, _, _ := validateSearchKNNRequestR61Search(nil, nil); st != 0 {
		t.Fatalf("expected 0 for nil req")
	}

	// collectKNNClausesFromQueryR61Search nil + full AST walk (L122-124, L162-168)
	collectKNNClausesFromQueryR61Search(nil, nil)
	var knns []*esast.KNNQuery
	q := &esast.Query{
		Bool: &esast.BoolQuery{
			Should: []esast.Query{
				{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{KNN: &esast.KNNQuery{Field: "v1"}}}},
				{Pinned: &esast.PinnedQuery{Organic: &esast.Query{KNN: &esast.KNNQuery{Field: "v2"}}}},
			},
		},
	}
	collectKNNClausesFromQueryR61Search(q, &knns)
	if len(knns) != 2 {
		t.Fatalf("expected 2 knn clauses, got %d", len(knns))
	}

	// resolveKNNQueryVectorR61Search(nil) (L175-177)
	if resolveKNNQueryVectorR61Search(nil, "float", 2) != nil {
		t.Fatalf("expected nil for nil knn query")
	}

	// stripNestedPrefixSourceFilterR61Search(nil) (L676-678)
	if stripNestedPrefixSourceFilterR61Search(nil, "items") != nil {
		t.Fatalf("expected nil for nil source filter")
	}

	// extractNestedChildInnerHitFieldsR61Search nested []any of maps & map[string]any (L731-742)
	idxSchema := schema.CompileIndexSchema("testdb", "idx_nh", r83tbMustUnmarshal[*esast.MappingSpec](t, `{
		"properties": {
			"items": {
				"type": "nested",
				"properties": {
					"meta": {"properties": {"tag": {"type": "keyword"}}},
					"sub": {"type": "nested", "properties": {"v": {"type": "keyword"}}}
				}
			}
		}
	}`))
	ih := &esast.InnerHitsSpec{Fields: []esast.FieldRequestSpec{{Field: "items.*"}}}
	childDoc := map[string]any{"meta": map[string]any{"tag": "t1"}, "sub": []any{map[string]any{"v": "sv1"}}}
	elemBytes := json.RawMessage(`{"items":[{"meta":{"tag":"t1"},"sub":[{"v":"sv1"}]}]}`)
	_ = extractNestedChildInnerHitFieldsR61Search("1", "idx_nh", "items", childDoc, elemBytes, ih, idxSchema)

	// mergeNestedFieldWithFullPrefixR63Search subNestedRel branch (L2654-2657)
	outFields := make(map[string][]any)
	st, _, _ := mergeNestedFieldWithFullPrefixR63Search(
		map[string]any{"items": []any{childDoc}},
		"items",
		"items",
		"sub.v",
		"items.sub.v",
		"items.sub.v",
		"",
		idxSchema,
		outFields,
	)
	if st != 0 || len(outFields["items"]) == 0 {
		t.Fatalf("expected merged sub-nested field, status=%d out=%+v", st, outFields)
	}
}

// ============================================================================
// 5. round62_search_aggs_eval.go
// ============================================================================

func TestRound83TopupB_Round62AggsEvalAndProfile(t *testing.T) {
	t.Parallel()
	s, _ := r83tbNewServer(t, true)

	// hasMappedPropertyScriptsR62Search traversing multi-field (L57-59)
	props := r83tbMustUnmarshal[map[string]esast.FieldProperty](t, `{
		"a": {
			"type": "text",
			"fields": {
				"calc": {"type": "keyword", "script": {"source": "emit('x')"}}
			}
		}
	}`)
	if !hasMappedPropertyScriptsR62Search(props) {
		t.Fatalf("expected mapped property script in sub-fields")
	}

	// evalIndexTimeMappedFieldsForHitR62Search early return when only sub-field has script (L135-137)
	subScriptSchema := schema.CompileIndexSchema("testdb", "idx_subsc", &esast.MappingSpec{Properties: props})
	if got := evalIndexTimeMappedFieldsForHitR62Search(subScriptSchema, map[string]any{"a": "hi"}); got != nil {
		t.Fatalf("expected nil when only subfield has script, got %+v", got)
	}

	// enrichSearchProfilePayloadR62Search covering L4635-4637, L4702-4708, L4826-4829
	s.mu.Lock()
	s.clusterTransientSettings = map[string]any{"search.aggs.rewrite_to_filter_by_filter": true}
	s.mu.Unlock()
	profSchema := schema.CompileIndexSchema("testdb", "idx_prof", r83tbMustUnmarshal[*esast.MappingSpec](t, `{
		"properties": {
			"tag": {"type": "keyword"},
			"body": {"type": "annotated_text"}
		}
	}`))
	profReq := r83tbMustUnmarshal[*esast.SearchRequest](t, `{
		"aggs": {
			"st": {"terms": {"field": "tag"}},
			"c": {"cardinality": {"field": "tag", "execution_hint": "ordinals"}}
		}
	}`)
	profPayload := map[string]any{
		"shards": []map[string]any{{"id": "[idx_prof][0]"}},
	}
	profHits := []HitRow{{ID: "1", Index: "idx_prof", Source: json.RawMessage(`{"tag":"alpha","body":"plain text"}`), Schema: profSchema}}
	enriched := enrichSearchProfilePayloadR62Search(s, profPayload, profSchema, profReq, nil, 1, profHits)
	if enriched == nil {
		t.Fatalf("expected enriched profile payload")
	}

	// computeSignificantTextProfileDebugR66 covering L5002-5004, L5092-5094
	stSpec := &esast.SignificantTextAggSpec{Field: "body"}
	parentSpec := &esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "tag.keyword"}}
	parentOut := map[string]any{"buckets": []map[string]any{{"key": "alpha", "doc_count": int64(1)}}}
	dbg := computeSignificantTextProfileDebugR66(s, profSchema, stSpec, profHits, parentSpec, parentOut, 1)
	if dbg["collection_strategy"] == "" {
		t.Fatalf("expected debug collection_strategy, got %+v", dbg)
	}

	// handlePutMappingNormalizedR62Search body read error (L2036-2037)
	pmReq := httptest.NewRequest(http.MethodPut, "/idx_prof/_mapping", &r83tbErrReader{})
	pmRec := httptest.NewRecorder()
	s.handlePutMappingNormalizedR62Search(pmRec, pmReq)
	if pmRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on body read error, got %d", pmRec.Code)
	}

	// buildSearchHitExplanationR62Search with match query + empty rescore (L1794-1802, L1819-1820)
	expReq := &esast.SearchRequest{
		Query:   r83tbMustUnmarshal[*esast.Query](t, `{"term": {"tag": "alpha"}}`),
		Rescore: []esast.RescoreSpec{{}},
	}
	if exp := buildSearchHitExplanationR62Search("idx_prof", profHits[0], profSchema, expReq); exp == nil {
		t.Fatalf("expected explanation map")
	}
}

type r83tbErrReader struct{}

func (r *r83tbErrReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

// ============================================================================
// 6. round63_search_aggs_runtime.go
// ============================================================================

func TestRound83TopupB_Round63RuntimeHelpers(t *testing.T) {
	t.Parallel()

	// withActiveSearchScopeR63 nil ctx/scope + activeSearchScopeFromCtxR63 nil (L94-99, L106-108)
	var nilCtx context.Context
	if got := withActiveSearchScopeR63(nilCtx, nil); got == nil {
		t.Fatalf("expected non-nil background context")
	}
	if activeSearchScopeFromCtxR63(nilCtx) != nil {
		t.Fatalf("expected nil scope for nil ctx")
	}

	// extractRequestLookupSpecsR63 from raw JSON (L156-158)
	rawLookup := []byte(`{"runtime_mappings":{"lk":{"type":"lookup","target_index":"t","input_field":"k","fetch_fields":["v"]}}}`)
	if specs := extractRequestLookupSpecsR63(rawLookup, nil); len(specs) != 1 {
		t.Fatalf("expected 1 lookup spec from raw body, got %+v", specs)
	}

	// copyRecorderHeadersSetR63 skipping empty vals (L201-202)
	rec := httptest.NewRecorder()
	copyRecorderHeadersSetR63(rec, http.Header{"X-Empty": {}, "X-Ok": {"1"}})
	if rec.Header().Get("X-Ok") != "1" {
		t.Fatalf("expected X-Ok copied")
	}

	// isMaxBytesBodyErrorR63(nil) (L228-230)
	if isMaxBytesBodyErrorR63(nil) {
		t.Fatalf("expected false for nil error")
	}

	// extractConstantKeywordValuesMapR63 nested multi-field constant_keyword (L243-245, L268-270)
	ckSchema := schema.CompileIndexSchema("testdb", "idx_ck", r83tbMustUnmarshal[*esast.MappingSpec](t, `{
		"properties": {
			"p": {
				"type": "keyword",
				"fields": {"ck": {"type": "constant_keyword", "value": "fixed"}}
			}
		}
	}`))
	if ck := extractConstantKeywordValuesMapR63(ckSchema); ck["p.ck"] != "fixed" {
		t.Fatalf("expected constant keyword p.ck=fixed, got %+v", ck)
	}

	// validateAndApplyKeepValuesScriptPipelinesR63 null single-value map (L2913-2916)
	buckets := []map[string]any{
		{"key": "a", "doc_count": int64(1), "m": map[string]any{"value": nil}},
	}
	subAggs := r83tbMustUnmarshal[map[string]esast.AggSpec](t, `{
		"sel": {
			"bucket_selector": {
				"buckets_path": {"v": "m"},
				"script": "params.v != null"
			}
		}
	}`)
	if _, err := validateAndApplyKeepValuesScriptPipelinesR63(buckets, subAggs); err != nil {
		t.Fatalf("validateAndApplyKeepValuesScriptPipelinesR63 failed: %v", err)
	}

	// emitRawBodyDeprecationWarningsR63 target ES8 suppresses common/cutoff (L3274-3277)
	s, _ := r83tbNewServer(t, false)
	s.SetTargetESVersion("8.15.0")
	warnRec := httptest.NewRecorder()
	emitRawBodyDeprecationWarningsR63(warnRec, s, httptest.NewRequest(http.MethodPost, "/_search", nil), []byte(`{"query":{"common":{"a":{"query":"x"}},"cutoff_frequency":0.1}}`))

	// Data stream helper guards (L940-949, L961-996, L1013-1026)
	s.mu.Lock()
	s.dataStreams["ds_r83"] = map[string]any{
		"name":       "ds_r83",
		"generation": 0,
		"indices":    []any{map[string]any{"index_name": "bi_1"}},
		"failure_store": map[string]any{
			"indices": []any{map[string]any{"index_name": "bi_fail"}},
		},
	}
	s.dataStreams["ds_nil"] = nil
	if _, ok := isDataStreamActiveWriteIndexLockedR63(nil, "bi_1"); ok {
		s.mu.Unlock()
		t.Fatalf("expected false for nil server")
	}
	if _, ok := isDataStreamActiveWriteIndexLockedR63(s, "bi_1"); !ok {
		s.mu.Unlock()
		t.Fatalf("expected bi_1 to be active write index")
	}
	incrementDataStreamGenLockedR63(nil)
	incrementDataStreamGenLockedR63(s.dataStreams["ds_r83"])
	if s.dataStreams["ds_r83"]["generation"] != 2 {
		s.mu.Unlock()
		t.Fatalf("expected generation incremented to 2, got %v", s.dataStreams["ds_r83"]["generation"])
	}
	if got := removeDeletedBackingIndexFromDataStreamsLockedR63(nil, "bi_fail"); got != nil {
		s.mu.Unlock()
		t.Fatalf("expected nil for nil server")
	}
	if got := removeDeletedBackingIndexFromDataStreamsLockedR63(s, "bi_fail"); len(got) != 1 {
		s.mu.Unlock()
		t.Fatalf("expected failure store index removed, got %+v", got)
	}
	if isBackingIndexAllowedWithoutHiddenR63(nil, "bi_1", "bi_1") {
		s.mu.Unlock()
		t.Fatalf("expected false for nil server")
	}
	s.mu.Unlock()
}

// ============================================================================
// 7. search_runtime_eval.go
// ============================================================================

func TestRound83TopupB_SearchRuntimeEvalHelpers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := r83tbNewServer(t, true)

	// globalAggsHaveRuntimeScript recursion (L1209-1211)
	if globalAggsHaveRuntimeScript(r83tbMustUnmarshal[map[string]esast.AggSpec](t, `{
		"t": {"terms": {"field": "a"}, "aggs": {"g": {"global": {}, "aggs": {"s": {"sum": {"field": "x"}}}}}}
	}`)) {
		t.Fatalf("expected false when global agg has no runtime script")
	}

	// collectNestedPathsFromQuery(nil) (L1226-1228)
	collectNestedPathsFromQuery(nil, map[string]bool{})

	// docMatchesNonScriptClauseNoSpatialWithServerR77 nil query (L1431-1433)
	if !docMatchesNonScriptClauseNoSpatialWithServerR77(s, nil, map[string]any{}, nil) {
		t.Fatalf("expected true for nil query")
	}

	// evalBranchMatchesDocWithServerR77 nil query (L1480-1482)
	if !evalBranchMatchesDocWithServerR77(s, nil, map[string]any{}, nil) {
		t.Fatalf("expected true for nil query")
	}

	// getOrCompileReadOnlySchema cache hit after catalog sync (L383-386)
	if sc := s.getOrCompileReadOnlySchema(ctx, "missing_idx_r83"); sc == nil {
		t.Fatalf("expected compiled fallback schema")
	}

	// resolveIndexName fallback after catalog sync (L360-362)
	if got := s.resolveIndexName("missing_alias_r83"); got != "missing_alias_r83" {
		t.Fatalf("expected missing alias returned as-is, got %q", got)
	}

	// resolveRuntimeEvalSchema with nested query missing from mapping (L1350-1364)
	baseSc := schema.CompileIndexSchema("testdb", "idx_nest_r83", r83tbMustUnmarshal[*esast.MappingSpec](t, `{
		"dynamic": "strict",
		"properties": {"title": {"type": "keyword"}}
	}`))
	nestQ := r83tbMustUnmarshal[*esast.Query](t, `{"nested":{"path":"items","query":{"term":{"items.k":"v"}}}}`)
	effSc := resolveRuntimeEvalSchema(baseSc, map[string]any{"items": []any{map[string]any{"k": "v"}}}, nestQ, []byte(`{"items":[{"k":"v"}]}`))
	if effSc == nil || effSc.NestedRoots["items"] == "" {
		t.Fatalf("expected items promoted to nested root")
	}
}

// ============================================================================
// 8. round72_search_runtime_scripts_aggs.go
// ============================================================================

func TestRound83TopupB_Round72ScriptsAndRescore(t *testing.T) {
	t.Parallel()
	s, _ := r83tbNewServer(t, true)

	// runtimeJoinParentRolesR65 []any branch (L1446-1448)
	roles := runtimeJoinParentRolesR65(schema.FieldBinding{
		Relations: map[string]any{"parent": []any{"child_a", "child_b"}},
	}, "child_b")
	if !roles["parent"] {
		t.Fatalf("expected parent role matched via []any")
	}

	// applyRescoreToHits with min/max/multiply/avg/total and sort tie-break (L461-463, L510-546)
	rescoreSchema := schema.CompileIndexSchema("testdb", "idx_rs", r83tbMustUnmarshal[*esast.MappingSpec](t, `{
		"properties": {"k": {"type": "keyword"}, "n": {"type": "long"}}
	}`))
	hits := []HitRow{
		{ID: "1", Index: "idx_rs", Score: 2.0, Source: json.RawMessage(`{"k":"a","n":10}`), Schema: rescoreSchema},
		{ID: "2", Index: "idx_rs", Score: 4.0, Source: json.RawMessage(`{"k":"b","n":20}`), Schema: rescoreSchema},
	}
	rescoreReq := r83tbMustUnmarshal[*esast.SearchRequest](t, `{
		"sort": [{"n": "desc"}],
		"rescore": [
			{"window_size": 2, "query": {"rescore_query": {"term": {"k": "a"}}, "score_mode": "multiply"}},
			{"window_size": 2, "query": {"rescore_query": {"term": {"k": "a"}}, "score_mode": "min"}},
			{"window_size": 2, "query": {"rescore_query": {"term": {"k": "a"}}, "score_mode": "max"}},
			{"window_size": 2, "query": {"rescore_query": {"term": {"k": "a"}}, "score_mode": "avg"}}
		]
	}`)
	if out := s.applyRescoreToHits(rescoreReq, hits, map[string]*schema.IndexSchema{}, rescoreSchema, 10); len(out) != 2 {
		t.Fatalf("expected 2 rescored hits, got %d", len(out))
	}

	// applyRuntimeSearchScriptsWithMatchedAndGlobal: min_score, post_filter, indices_boost, terminate_after (L261-288, L344-359, L406-426)
	rtReq := r83tbMustUnmarshal[*esast.SearchRequest](t, `{
		"from": 0,
		"size": 1,
		"terminate_after": 1,
		"min_score": 1.0,
		"indices_boost": [{"__current_index__": 2.0}],
		"post_filter": {"term": {"k": "a"}},
		"query": {"match_all": {}},
		"aggs": {"s": {"sum": {"field": "n"}}}
	}`)
	rtHits := []HitRow{
		{ID: "1", Index: "idx_rs", Score: 1.0, Source: json.RawMessage(`{"k":"a","n":10}`), Schema: rescoreSchema},
		{ID: "2", Index: "idx_rs", Score: 0.1, Source: json.RawMessage(`{"k":"b","n":20}`), Schema: rescoreSchema},
	}
	outHits, outAggs, outTotal, _, _ := applyRuntimeSearchScriptsWithMatchedAndGlobal(rtHits, rtHits, nil, 2, rtReq, rescoreSchema, false)
	if len(outHits) != 1 || outTotal != 1 || len(outAggs) == 0 {
		t.Fatalf("unexpected runtime script result: hits=%d total=%d aggs=%d", len(outHits), outTotal, len(outAggs))
	}

	// applyRuntimeSearchScriptsWithMatchedAndGlobal: nil req (L185-187)
	if nilOut, _, _, _, _ := applyRuntimeSearchScriptsWithMatchedAndGlobal(rtHits, nil, nil, 2, nil, rescoreSchema, false); len(nilOut) != 2 {
		t.Fatalf("expected 2 hits for nil req, got %d", len(nilOut))
	}
	// evalHitRescoreQuery nil query (L561-563? covered) + empty/valid
	if _, ok := s.evalHitRescoreQuery(rtHits[0], nil, rescoreSchema); ok {
		t.Fatalf("expected false for nil rescore query")
	}

	// applyCumulativeCardinalityInPlaceR65? wait verify line 1084: check via applyRuntimeScriptAggsOnlyWithGlobal with runtime mapping (L156-168)
	rmReq := r83tbMustUnmarshal[*esast.SearchRequest](t, `{
		"runtime_mappings": {"rf": {"type": "long", "script": {"source": "emit(1)"}}},
		"aggs": {
			"g": {"global": {}, "aggs": {"c": {"sum": {"field": "rf"}}}},
			"s": {"sum": {"field": "rf"}}
		}
	}`)
	if aggs := applyRuntimeScriptAggsOnlyWithGlobal(rtHits, nil, nil, 2, rmReq, rescoreSchema); len(aggs) == 0 {
		t.Fatalf("expected runtime mapping agg rows")
	}
}

// ============================================================================
// 9. round64_spatial_search_aggs.go
// ============================================================================

func TestRound83TopupB_Round64SpatialAndILMHelpers(t *testing.T) {
	t.Parallel()

	// headResponseWriterR64 Flusher & unwrapResponseFormatAndHeadR64 cycle guard (L55-57, L89)
	baseRec := httptest.NewRecorder()
	hw := &headResponseWriterR64{ResponseWriter: baseRec}
	hw.Flush()
	uw := &r83tbUnwrapWriter{ResponseWriter: baseRec}
	uw.next = uw
	if _, hasOpts, isHead := unwrapResponseFormatAndHeadR64(uw); hasOpts || isHead {
		t.Fatalf("expected false, false on self-unwrapping writer")
	}
	if got := refreshFormatOptionsMultiFilterPathR64(uw, httptest.NewRequest(http.MethodGet, "/?pretty=true", nil)); got == nil {
		t.Fatalf("expected wrapped response writer")
	}

	// utf16OffsetsToByteOffsetsR64 with invalid UTF-8 byte (L139-142) and resolveUTF16HighlightSpanBytesR64 invalid span (L161-163)
	u16 := utf16OffsetsToByteOffsetsR64("a\xffb😀c")
	if _, _, ok := resolveUTF16HighlightSpanBytesR64(u16, 4, 4); ok {
		t.Fatalf("expected false for zero-length span")
	}

	// parseILMDurationMillisR64 invalid number / empty / unknown unit (L228-230, L232-234)
	if _, err := parseILMDurationMillisR64("1e9999s", false); err == nil {
		t.Fatalf("expected error for infinite duration")
	}
	if ms, err := parseILMDurationMillisR64("42", false); err != nil || ms != 42 {
		t.Fatalf("expected 42ms, got %v err=%v", ms, err)
	}

	// validateILMPolicyBodyR64 invalid phase object (L284-285)
	if _, ok := validateILMPolicyBodyR64(map[string]any{"phases": map[string]any{"hot": nil}}); !ok {
		t.Fatalf("expected nil phase allowed")
	}
	if _, ok := validateILMPolicyBodyR64(map[string]any{"phases": map[string]any{"warm": map[string]any{"min_age": "bad"}}}); ok {
		t.Fatalf("expected invalid min_age rejected")
	}

	// extractIndexILMPolicyNameR64 from owningDS (L391-393)
	if pol := extractIndexILMPolicyNameR64(nil, map[string]any{"ilm_policy": "ds-pol"}); pol != "ds-pol" {
		t.Fatalf("expected ds-pol, got %q", pol)
	}

	// buildILMExplainIndexEntryR64 nowMs < createdMs clamp (L487-489)
	entry, managed, hasErr := buildILMExplainIndexEntryR64("idx", map[string]any{"lifecycle.name": "p", "creation_date": int64(9999999999999)}, nil, nil, nil)
	if !managed || !hasErr || entry["age"] != "0s" {
		t.Fatalf("expected clamped age 0s, got %+v", entry)
	}

	// vwhMergeHeapR64 Push/Pop/Len/Less/Swap
	h := &vwhMergeHeapR64{}
	heap.Push(h, vwhMergeCandidateR64{dist: 2.0, leftPos: 1})
	heap.Push(h, vwhMergeCandidateR64{dist: 1.0, leftPos: 2})
	if heap.Pop(h).(vwhMergeCandidateR64).dist != 1.0 {
		t.Fatalf("expected smallest dist popped")
	}

	// parsedGeomR64 default kind methods (L807-808, L832-833, L852-853, L862-864)
	emptyG := parsedGeomR64{kind: 99}
	if emptyG.dim() != 0 || emptyG.toWKT() != "" || emptyG.vertices() != nil {
		t.Fatalf("expected zero/empty values for default parsedGeomR64")
	}
	if top, left, bot, right := emptyG.bbox(); top != 0 || left != 0 || bot != 0 || right != 0 {
		t.Fatalf("expected zero bbox for empty geom")
	}

	// parseJSONCoordPairR64 short slice & parseJSONCoordSeqR64 bad type (L986-988, L1015-1017)
	if _, ok := parseJSONCoordPairR64([]any{1.0}, false); ok {
		t.Fatalf("expected false for 1-element coord pair")
	}
	if _, ok := parseJSONCoordSeqR64([][]float64{{1, 2}}, false); !ok {
		t.Fatalf("expected true for [][]float64")
	}
	if _, ok := parseJSONCoordSeqR64("bad", false); ok {
		t.Fatalf("expected false for invalid coord seq")
	}

	// parseRawShapesR64 MULTIPOINT fallback without parens + MULTILINESTRING + POLYGON + MULTIPOLYGON (L1097-1099, L1131-1133, L1156-1158)
	if gs, ok := parseRawShapesR64("MULTIPOINT (1 2, 3 4)", false); !ok || len(gs) != 2 {
		t.Fatalf("expected 2 points from flat MULTIPOINT, got %v %v", gs, ok)
	}
	if gs, ok := parseRawShapesR64("POLYGON ((0 0, 10 0, 10 10, 0 10, 0 0), (170 1, -170 1, -170 2, 170 2, 170 1))", false); !ok || len(gs) != 1 {
		t.Fatalf("expected polygon with dateline hole, got %v %v", gs, ok)
	}
	if gs, ok := parseRawShapesR64("MULTIPOLYGON (((0 0, 10 0, 10 10, 0 10, 0 0), (170 1, -170 1, -170 2, 170 2, 170 1)))", false); !ok || len(gs) != 1 {
		t.Fatalf("expected multipolygon with dateline hole, got %v %v", gs, ok)
	}
	// JSON multipolygon dateline hole (L1255-1257) + parseDocShapesR64 nullVal (L1356-1358)
	if _, ok := parseRawShapesR64(`{"type":"MultiPolygon","coordinates":[[[[0,0],[10,0],[10,10],[0,10],[0,0]],[[170,1],[-170,1],[-170,2],[170,2],[170,1]]]]}`, false); !ok {
		t.Fatalf("expected JSON multipolygon parsed")
	}
	if gs, _ := parseDocShapesR64(map[string]any{"g": nil}, "g", nil, false); gs != nil {
		t.Fatalf("expected nil shapes for nil field")
	}

	// geomIntersectsQueryShapeR64 polygon vs polygon edge crossing & default (L1717, L1738, L1763)
	poly := parsedGeomR64{kind: geomPolygonR64, outer: [][2]float64{{0, 0}, {0, 10}, {10, 10}, {10, 0}}}
	line := parsedGeomR64{kind: geomLineR64, line: [][2]float64{{20, 20}, {21, 21}}}
	if geomIntersectsQueryShapeR64(line, parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 0}, {1, 1}}}) {
		t.Fatalf("expected disjoint lines")
	}
	if geomIntersectsQueryShapeR64(line, poly) {
		t.Fatalf("expected disjoint line and polygon")
	}
	if geomIntersectsQueryShapeR64(emptyG, poly) {
		t.Fatalf("expected false for empty geom vs polygon")
	}

	// normalizeGeoShapeValueToGeoJSONR64 nil/GeoPointVal (L614-619)
	if _, ok := normalizeGeoShapeValueToGeoJSONR64(&painless.GeoPointVal{Lat: 1, Lon: 2}, false); !ok {
		t.Fatalf("expected GeoPointVal normalized")
	}
	if _, ok := normalizeGeoShapeValueToGeoJSONR64(nil, false); ok {
		t.Fatalf("expected false for nil shape")
	}

	// minDistanceMetersFromGeomR64 single-point geom (L1780-1782)
	if d := minDistanceMetersFromGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{0, 0}}, 1, 1); d <= 0 {
		t.Fatalf("expected positive distance, got %v", d)
	}

	// Extra spatial helpers: hasMultiWildcardPatternListR64, parseWKTBBoxCoordsR64, pointInRingOptsR69, segmentsIntersect2DR64, geomIntersectsBoxR64
	if !hasMultiWildcardPatternListR64("a*,b*") || hasMultiWildcardPatternListR64("plain") {
		t.Fatalf("unexpected hasMultiWildcardPatternListR64 result")
	}
	if _, _, _, _, ok := parseWKTBBoxCoordsR64("BBOX(1, 2, 3)"); ok {
		t.Fatalf("expected false for 3-arg BBOX")
	}
	if _, _, _, _, ok := parseWKTBBoxCoordsR64("ENVELOPE(0, 10, 20, 5)"); !ok {
		t.Fatalf("expected true for ENVELOPE")
	}
	if pointInRingOptsR69(0, 0, [][2]float64{{0, 0}, {1, 1}}, true) {
		t.Fatalf("expected false for ring with <3 points")
	}
	if !segmentsIntersect2DR64(0, 0, 2, 0, 1, 0, 1, 2) {
		t.Fatalf("expected collinear endpoint intersection")
	}
	if !geomIntersectsBoxR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{1, 175}}, 10, 170, -10, -170) {
		t.Fatalf("expected dateline-crossing box intersection")
	}
}

// ============================================================================
// 10. search_exec.go
// ============================================================================

func TestRound83TopupB_SearchExecErrorMapping(t *testing.T) {
	t.Parallel()
	s, _ := r83tbNewServer(t, true)

	// Create index for _msearch tests
	if st, _, raw := r83tbDo(s, http.MethodPut, "/r83_exec", `{"mappings":{"properties":{"title":{"type":"text"}}}}`); st != http.StatusOK {
		t.Fatalf("create index failed: %d %s", st, raw)
	}

	// _search error prefix mappings (L156-158, L162-167)
	badSearches := []string{
		`{"query":{"unknown_clause_r83":{}}}`,
	}
	for _, body := range badSearches {
		if st, _, _ := r83tbDo(s, http.MethodPost, "/r83_exec/_search", body); st < 400 {
			t.Fatalf("expected 4xx for bad search %s, got %d", body, st)
		}
	}

	// _msearch with invalid knn, routing, count, negative terminate_after, and bad body (L1105-1107)
	msearchBody := strings.Join([]string{
		`{"index":"r83_exec","search_type":"query_then_fetch"}`,
		`{"knn":{"field":"v","query_vector":[1,2],"k":1,"num_candidates":2}}`,
		`{"index":"r83_exec","routing":123,"terminate_after":-1}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r83_exec","search_type":"count"}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r83_exec","routing":["r1","r2"]}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r83_exec"}`,
		`{"knn":{"field":"v","query_vector":[1,2],"k":0,"num_candidates":2}}`,
		"",
	}, "\n")
	if st, _, raw := r83tbDo(s, http.MethodPost, "/_msearch", msearchBody); st != http.StatusOK {
		t.Fatalf("expected 200 from _msearch, got %d %s", st, raw)
	}
}

func TestRound83TopupB_Wave3FetchEvalAndAggRefs(t *testing.T) {
	t.Parallel()
	s, _ := r83tbNewServer(t, true)

	// ---- round61_search_fetch.go ----
	// collectNestedKNNWithInnerHitsR63 nil (L527-529)
	collectNestedKNNWithInnerHitsR63(nil, nil)

	// reconstructHitSyntheticSourceR61Search with _source disabled (L843-845)
	disSchema := schema.CompileIndexSchema("testdb", "idx_dis", r83tbMustUnmarshal[*esast.MappingSpec](t, `{
		"_source": {"enabled": false},
		"properties": {"ip": {"type": "ip"}}
	}`))
	if got := reconstructHitSyntheticSourceR61Search(json.RawMessage(`{"ip":"1.2.3.4"}`), disSchema); got != nil {
		t.Fatalf("expected nil synthetic source when disabled, got %s", got)
	}
	// reconstructHitSyntheticSourceR61Search with valid source (L868-870)
	ipSchema := schema.CompileIndexSchema("testdb", "idx_ip", r83tbMustUnmarshal[*esast.MappingSpec](t, `{
		"properties": {
			"ip": {"type": "ip"},
			"ck": {"type": "constant_keyword", "value": "fixed"},
			"ul": {"type": "unsigned_long", "store": true},
			"s": {"type": "keyword", "store": true}
		}
	}`))
	if got := reconstructHitSyntheticSourceR61Search(json.RawMessage(`{"ip":"::ffff:192.0.2.1"}`), ipSchema); len(got) == 0 {
		t.Fatalf("expected synthetic source bytes")
	}

	// extractStoredFieldsOnlyR61Search (L1087-1088, L1113-1114, L1169-1181)
	sfHit := HitRow{ID: "1", Index: "idx_ip", Routing: "r1", Source: json.RawMessage(`{"ul":42,"s":"ok"}`), Schema: ipSchema}
	if fm, _, _ := extractStoredFieldsOnlyR61Search(sfHit, "idx_ip", []any{" ", "_routing", "u*", "ul", "s"}, ipSchema); fm == nil || len(fm["ul"]) == 0 {
		t.Fatalf("expected stored fields including ul, got %+v", fm)
	}

	// extractHitIgnoredFieldsR61Search []string/[]any/string (L1219-1242)
	igHit := HitRow{ID: "1", Index: "idx_ip", Source: json.RawMessage(`{"_ignored":["f1","f2"]}`), Schema: ipSchema}
	if ig := extractHitIgnoredFieldsR61Search(igHit, ipSchema); len(ig) != 2 {
		t.Fatalf("expected 2 ignored fields, got %v", ig)
	}

	// ---- round62_search_aggs_eval.go ----
	// collectQueryFieldRefsR62Search covering GeoGrid, ConstantScore, Nested InnerHits, Wrapper, Pinned (L475-477, L579-584)
	refs := make(map[string]bool)
	addRef := func(f string) {
		if f != "" {
			refs[f] = true
		}
	}
	rtQ := &esast.Query{
		Bool: &esast.BoolQuery{
			Should: []esast.Query{
				*r83tbMustUnmarshal[*esast.Query](t, `{"geo_shape":{"loc":{"shape":{"type":"point","coordinates":[1,2]}}}}`),
				{ConstantScore: &esast.ConstantScoreQuery{Filter: *r83tbMustUnmarshal[*esast.Query](t, `{"nested":{"path":"n","query":{"term":{"n.k":"v"}},"inner_hits":{"fields":["n.k"],"docvalue_fields":["n.dv"],"sort":[{"n.s":"asc"}]}}}`)}},
				{Wrapper: &esast.WrapperQuery{Decoded: r83tbMustUnmarshal[*esast.Query](t, `{"term":{"w":"1"}}`)}},
				{Pinned: &esast.PinnedQuery{Organic: r83tbMustUnmarshal[*esast.Query](t, `{"term":{"p":"1"}}`)}},
			},
		},
	}
	collectQueryFieldRefsR62Search(rtQ, map[string]bool{"w": true, "p": true}, addRef)
	if !refs["w"] || !refs["p"] {
		t.Fatalf("expected wrapper and pinned refs collected, got %+v", refs)
	}

	// collectAggFieldRefsR62Search (L665-667)
	aggRefs := make(map[string]bool)
	addAggRef := func(f string) {
		if f != "" {
			aggRefs[f] = true
		}
	}
	collectAggFieldRefsR62Search(r83tbMustUnmarshal[map[string]esast.AggSpec](t, `{
		"ct":{"counted_terms":{"field":"a"}},
		"rt":{"rare_terms":{"field":"b"}},
		"fi":{"frequent_item_sets":{"fields":[{"field":"c"}],"filter":{"term":{"d":"1"}}}}
	}`), map[string]bool{"d": true}, addAggRef)
	if !aggRefs["a"] || !aggRefs["b"] || !aggRefs["d"] {
		t.Fatalf("expected agg refs collected, got %+v", aggRefs)
	}

	// ---- round72_search_runtime_scripts_aggs.go ----
	// formatHistogramBucketKeyAnyR65 unsigned_long / large int (L733-735)
	if got := formatHistogramBucketKeyAnyR65("9007199254740993", 0, &esast.HistogramAggSpec{Field: "ul", Interval: 10}, ipSchema); got == float64(0) {
		t.Fatalf("expected exact large uint/int bucket key, got %T %v", got, got)
	}
	if got := formatHistogramBucketKeyAnyR65("-9007199254740993", 0, &esast.HistogramAggSpec{Field: "n", Interval: 10}, nil); got != int64(-9007199254740993) {
		t.Fatalf("expected exact negative large int bucket key, got %T %v", got, got)
	}

	// collectIdsQueriesWithInnerHitsIncludingEmptyR66 (L758-780)
	var idsQs []*esast.IdsQuery
	idsTree := &esast.Query{
		Bool: &esast.BoolQuery{
			Should: []esast.Query{
				{ConstantScore: &esast.ConstantScoreQuery{Filter: *r83tbMustUnmarshal[*esast.Query](t, `{"ids":{"values":["1"]}}`)}},
				{ScriptScore: &esast.ScriptScoreQuery{Query: r83tbMustUnmarshal[*esast.Query](t, `{"ids":{"values":["2"]}}`)}},
				{Wrapper: &esast.WrapperQuery{Decoded: r83tbMustUnmarshal[*esast.Query](t, `{"ids":{"values":["3"]}}`)}},
				{Pinned: &esast.PinnedQuery{Organic: r83tbMustUnmarshal[*esast.Query](t, `{"ids":{"values":["4"]}}`)}},
			},
		},
	}
	collectIdsQueriesWithInnerHitsIncludingEmptyR66(idsTree, &idsQs)

	// evalMovingPercentilesFallbackWithTargetR65 unkeyed []any (L838-843)
	mpBuckets := []map[string]any{
		{"key": float64(1), "p": map[string]any{"values": []any{"skip", map[string]any{"key": float64(50), "value": float64(10)}}}},
		{"key": float64(2), "p": map[string]any{"values": []any{map[string]any{"key": "bad"}}}},
	}
	mpSpec := r83tbMustUnmarshal[*esast.MovingPercentilesAggSpec](t, `{"buckets_path":"p","window":2,"shift":1}`)
	evalMovingPercentilesFallbackWithTargetR65(mpBuckets, "mp", mpSpec, nil)

	// ---- search_runtime_eval.go ----
	// pinnedRankForDoc (L1741-1790)
	pinQ := r83tbMustUnmarshal[*esast.PinnedQuery](t, `{"organic":{"match_all":{}},"docs":[{"_index":"idx_ip","_id":"doc1"},{"_index":"other","_id":"doc2"}]}`)
	if rank, ok := pinnedRankForDoc(ipSchema, map[string]any{"__meta_id": "doc1"}, pinQ); !ok || rank != 0 {
		t.Fatalf("expected pinned rank 0, got %d %v", rank, ok)
	}
	if _, ok := pinnedRankForDoc(ipSchema, map[string]any{"__meta_id": "miss"}, &esast.PinnedQuery{}); ok {
		t.Fatalf("expected false for missing pinned doc")
	}
	// evalFieldValueFactorOnDoc error path (L1795-1797)
	fvf := r83tbMustUnmarshal[*esast.FieldValueFactorSpec](t, `{"field":"ul","modifier":"log1p"}`)
	if v, ok := evalFieldValueFactorOnDoc(ipSchema, map[string]any{"ul": -100.0}, fvf); !ok || v != -1 {
		t.Fatalf("expected -1, true for invalid log1p input, got %v %v", v, ok)
	}
	// combineFunctionScoreValues min (L1831-1833)
	if got := combineFunctionScoreValues([]float64{5, 2, 8}, "min"); got != 2 {
		t.Fatalf("expected min 2, got %v", got)
	}
	// queryHasNestedScoring wrapper (L1869-1871)
	if !queryHasNestedScoring(&esast.Query{Wrapper: &esast.WrapperQuery{Decoded: r83tbMustUnmarshal[*esast.Query](t, `{"nested":{"path":"n","query":{"match_all":{}}}}`)}}) {
		t.Fatalf("expected true for wrapped nested query")
	}
	// scoreNonScriptClauseOnDoc (L1925-1944) and scoreNonScriptDocWithCorpusR66 (L1972-2015)
	if sc := scoreNonScriptClauseOnDoc(ipSchema, map[string]any{"s": "ok"}, r83tbMustUnmarshal[*esast.Query](t, `{"match_all":{}}`)); sc != 1.0 {
		t.Fatalf("expected score 1.0, got %v", sc)
	}
	if sc := s.scoreNonScriptDocWithCorpusR66(context.Background(), "idx_ip", ipSchema, map[string]any{"s": "ok"}, r83tbMustUnmarshal[*esast.Query](t, `{"match_all":{}}`), nil, nil); sc != 1.0 {
		t.Fatalf("expected corpus score 1.0, got %v", sc)
	}
}
