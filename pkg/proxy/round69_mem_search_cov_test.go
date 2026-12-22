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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newServerCov2MemR69(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("es_cov2_mem_r69", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doHTTPCov2MemR69(t *testing.T, h http.Handler, method, target, body string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, parsed, raw
}

func TestRound69Cov2MemSearch_EvalAggBranchAndColumnFuncs(t *testing.T) {
	t.Parallel()
	rows := []map[string]any{
		{
			"_id":      "1",
			"__tsid":   "01",
			"cat":      "a",
			"num":      10.0,
			"w":        2.0,
			"tags":     []any{"t1", "t2", ""},
			"nums":     []any{1.0, 2.0, 3.0},
			"f64s":     []float64{4.0, 8.0},
			"strs":     []string{"x", "y"},
			"jsons":    []string{`{"k":"v1","n":10}`, `{"k":"v2","n":20}`},
			"hex32s":   []string{"0000000000000000000000000000000A", "00000000000000000000000000000014"},
			"hex32odd": []string{"0000000000000000000000000000000A"},
			"_doc":     `{"a":{"b":"deepVal"},"_doc_count":2}`,
			"_source":  `{"a":{"b":"deepVal"},"_doc_count":2}`,
			"_el1":     `{"_nested_id":"1.0"}`,
			"nested":   []string{`{"_parent_id":"1.0","v":"ok"}`, `{"_parent_id":"9.9","v":"skip"}`},
			"helem":    []string{"10,2", "20,4"},
			"arr_b":    []string{"t2", "t3"},
		},
		{
			"_id":     "2",
			"__tsid":  "02",
			"cat":     "b",
			"num":     nil,
			"w":       0.0,
			"tags":    []any{},
			"helem":   []string{},
			"_doc":    `{"_doc_count":1}`,
			"_source": `{"_doc_count":1}`,
		},
	}

	// evalAggBranch: HAVING clauses, sub raw values, raw values, weighted avg, weighted percentiles, nested metric, card/value_count, __tsid
	branches := []string{
		"SELECT '__meta_query_total' AS `_agg_name`, '_count' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` = 'a'",
		"SELECT 't1' AS `_agg_name`, CAST(`cat` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5 HAVING `doc_count` > 0",
		"SELECT 'ts' AS `_agg_name`, CAST(`__tsid` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `__tsid` IS NOT NULL GROUP BY `__tsid` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 1",
		"SELECT 'tm' AS `_agg_name`, COALESCE(CAST(`cat` AS STRING), 'miss') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5",
		"SELECT '__raw_vals__sub' AS `_agg_name`, CONCAT(CAST(`cat` AS STRING), '\\x1f', '_vals:', COALESCE(ARRAY_JOIN(COLLECT_LIST(TRY_CAST(`num` AS DOUBLE)), ','), '')) AS `_bucket_key`, CAST(COUNT(`num`) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `cat` HAVING COUNT(*) > 0",
		"SELECT '__raw_vals__top' AS `_agg_name`, CONCAT('_vals:', COALESCE(ARRAY_JOIN(COLLECT_LIST(TRY_CAST(`num` AS DOUBLE)), ','), '')) AS `_bucket_key`, CAST(COUNT(`num`) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` = 'none' HAVING SUM(`num`) > 0",
		"SELECT 'wa' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(SUM((`num`) * (`w`)) / NULLIF(SUM(`w`), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem`",
		"SELECT 'wa0' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(SUM((`num`) * (`w`)) / NULLIF(SUM(`w`), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` WHERE `cat` = 'none'",
		"SELECT 'ehp' AS `_agg_name`, '50.0' AS `_bucket_key`, CAST(COALESCE(MIN(CASE WHEN `_cum_w` + 0.000000001 >= 0.5 * `_tot_w` THEN `_hv` END), 0) AS DOUBLE) AS `_doc_count` FROM (SELECT `num` AS `_hv`, SUM(`w`) AS `_hw` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` GROUP BY `_hv`) `_hwcum`",
		"SELECT 'ehp0' AS `_agg_name`, '50.0' AS `_bucket_key`, CAST(COALESCE(MIN(CASE WHEN `_cum_w` + 0.000000001 >= 0.5 * `_tot_w` THEN `_hv` END), 0) AS DOUBLE) AS `_doc_count` FROM (SELECT `num` AS `_hv`, SUM(`w`) AS `_hw` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` WHERE `cat` = 'none' GROUP BY `_hv`) `_hwcum` HAVING COUNT(*) > 0",
		"SELECT 'pw' AS `_agg_name`, '50.0' AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX_WEIGHTED(`num`, `w`, 0.5), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem`",
		"SELECT 'pw0' AS `_agg_name`, '50.0' AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX_WEIGHTED(`num`, `w`, 0.5), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` WHERE `cat` = 'none'",
		"SELECT 'prw' AS `_agg_name`, '15.0' AS `_bucket_key`, CAST(COALESCE(100.0 * SUM(CASE WHEN `num` <= 15.0 THEN `w` ELSE 0.0 END) / NULLIF(SUM(`w`), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem`",
		"SELECT 'prw0' AS `_agg_name`, '15.0' AS `_bucket_key`, CAST(COALESCE(100.0 * SUM(CASE WHEN `num` <= 15.0 THEN `w` ELSE 0.0 END) / NULLIF(SUM(`w`), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` WHERE `cat` = 'none'",
		"SELECT 'nm_cnt' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `num`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem`",
		"SELECT 'nm_std' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(STDDEV_POP(`num`), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem`",
		"SELECT 'nm_empty' AS `_agg_name`, '_stats_avg' AS `_bucket_key`, CAST(COALESCE(AVG(`num`), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` WHERE `cat` = 'none'",
		"SELECT 'ca' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `_elem` IS NOT NULL",
		"SELECT 'cs' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `cat`) AS DOUBLE) AS `_doc_count` FROM `base_matched`",
		"SELECT 'vca' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(`_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `_elem` IS NOT NULL",
		"SELECT 'vcs' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(`cat`) AS DOUBLE) AS `_doc_count` FROM `base_matched`",
		"SELECT 'flt' AS `_agg_name`, '_filter' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` = 'a'",
		"SELECT 'miss' AS `_agg_name`, '_missing' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE NOT (`num` IS NOT NULL)",
	}
	for _, b := range branches {
		_ = evalAggBranch(rows, b)
	}

	// resolveColumnValue & evalColumnFuncR62Mem
	row := rows[0]
	colExprs := []string{
		"GREATEST(`missing_col`, 1)",
		"LEAST(`num`, 5)",
		"CONCAT_WS('-', `tags`)",
		"`n__missing`",
		"element_at(`tags`, 1)",
		"element_at(`missing_col`, 1)",
		"array_map(_x -> TRY_CAST(_x AS DOUBLE), `nums`)",
		"array_map(_el -> json_extract_string(_el, '$.k'), `jsons`)",
		"array_map(_el -> json_extract_string(_el, '$.none'), `jsons`)",
		"ARRAY_RANGE(1, 5)",
		"ARRAY_RANGE(5, 1)",
		"ARRAY_RANGE(NaN, 5)",
		"array_filter(_el -> json_extract_string(_el, '$.k') = 'v1', `jsons`)",
		"array_map(_x -> IPV4_STRING_TO_NUM_OR_NULL(_x), `tags`)",
		"array_map((_a, _b) -> _a, `f64s`, `strs`)",
		"array_map(_a -> _a, `missing_col`)",
		"array_median(`hex32s`)",
		"array_median(`hex32odd`)",
		"array_median(`missing_col`)",
		"array_median(`nums`)",
		"array_median(`strs`)",
		"array_max(`f64s`)",
		"array_min(`nums`)",
		"array_avg(`nums`)",
		"array_sum(`nums`)",
		"array_min(array_map(_x -> CAST(_x AS BIGINT), `nums`))",
		"array_max(array_map(_x -> CAST(_x AS DOUBLE), `nums`))",
		"COALESCE(NULL, `missing_col`, 7, 'fallback')",
		"COALESCE(`missing_col`, 3.5)",
		"COALESCE(`missing_col`, TRUE)",
		"COALESCE(`missing_col`, `num` + 1)",
		"CAST(`num` + 1 AS BIGINT)",
		"CAST(`missing_col` + 1 AS BIGINT)",
		"CAST(`num` + 2 AS INT)",
		"CAST(`nums` AS INT)",
		"CAST(`nums` AS STRING)",
		"TRY_CAST(`base_matched`.`_doc` AS STRING)",
		"`_doc`['a']['b']",
		"[NULL]",
		"[`tags`]",
		"[`missing_col`]",
		"RIGHT(`cat`, 2)",
		"RIGHT(`missing_col`, 2)",
		"RPAD(`cat`, 4, '0')",
		"RPAD(`missing_col`, 4, '0')",
		"RPAD(`cat`, 4, '')",
		"REPLACE(`cat`, 'a', 'z')",
		"REPLACE(`missing_col`, 'a', 'z')",
		"CONV('ff', 16, 10)",
		"CONV('bad', 99, 10)",
		"CONV('zzz', 10, 16)",
		"UNHEX('4142')",
		"UNHEX('zz')",
		"UNHEX(`missing_col`)",
		"FROM_BASE64('QUI=')",
		"FROM_BASE64('***')",
		"FROM_BASE64(`missing_col`)",
		"IPV4_NUM_TO_STRING(2130706433)",
		"IPV4_NUM_TO_STRING(-1)",
	}
	for _, ce := range colExprs {
		_ = resolveColumnValue(row, ce)
	}

	// evalWhereExpr paths
	whereExprs := []string{
		"array_exists(_el2 -> json_extract_string(_el2, '$.v') = 'ok', `nested`)",
		"arrays_overlap(`tags`, `arr_b`)",
		"`num` IN (10, 20)",
		"`missing_col` IN (10, 20)",
		"(`num` + 1) >= (`w` + 1)",
		"(`missing_col` + 1) >= 2",
		"`num` = (`w` + 8)",
		"`num` = `missing_col`",
	}
	for _, we := range whereExprs {
		_ = evalWhereExpr(row, we)
	}

	// QueryHits with ORDER BY `__tsid` + COLLAPSE on []any and []string
	mb := NewMemoryBackend(false)
	_ = mb.StreamLoad(context.Background(), "t_cov2", []byte(strings.Join([]string{
		`{"_id":"1","_version":1,"_deleted":false,"__tsid":"02","_source":"{\"g\":[\"b\",\"a\"],\"s\":[\"s1\"]}"}`,
		`{"_id":"2","_version":1,"_deleted":false,"__tsid":null,"_source":"{\"g\":[\"a\",\"c\"],\"s\":[\"s1\"]}"}`,
		`{"_id":"3","_version":1,"_deleted":false,"__tsid":"01","_source":"{\"g\":[\"d\"],\"s\":[\"s2\"]}"}`,
	}, "\n")+"\n"), true)
	mb.tables["t_cov2"]["1"]["g"] = []any{nil, "b", "a"}
	mb.tables["t_cov2"]["2"]["g"] = []any{"a", "c"}
	mb.tables["t_cov2"]["3"]["g"] = []any{"d"}
	mb.tables["t_cov2"]["1"]["s"] = []string{"s1"}
	mb.tables["t_cov2"]["2"]["s"] = []string{"s1"}
	mb.tables["t_cov2"]["3"]["s"] = []string{"s2"}
	_, _ = mb.QueryHits(context.Background(), "SELECT * FROM `t_cov2` WHERE 1=1 ORDER BY `__tsid` ASC NULLS FIRST /* COLLAPSE:`g` */ LIMIT 10")
	_, _ = mb.QueryHits(context.Background(), "SELECT * FROM `t_cov2` WHERE 1=1 ORDER BY `__tsid` DESC NULLS LAST /* COLLAPSE:`s` */ LIMIT 10")
}

func TestRound69Cov2MemSearch_EmitFieldsCollapseInnerHitsAndTopHits(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2MemR69(t)

	// Index with alias to _id, flattened, constant_keyword, geo_point, geo_shape, long_range, aggregate_metric_double, nested
	_, _, raw := doHTTPCov2MemR69(t, h, http.MethodPut, "/emit_cov2", `{
		"mappings":{
			"properties":{
				"id_alias":{"type":"alias","path":"_id"},
				"flat":{"type":"flattened"},
				"ck":{"type":"constant_keyword","value":"const_val"},
				"txt":{"type":"text"},
				"num":{"type":"long"},
				"rng":{"type":"long_range"},
				"am":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"],"default_metric":"sum"},
				"gp":{"type":"geo_point"},
				"gs":{"type":"geo_shape"},
				"items":{
					"type":"nested",
					"properties":{"k":{"type":"keyword"},"v":{"type":"long"}}
				}
			}
		}
	}`)
	if !strings.Contains(raw, "acknowledged") {
		t.Fatalf("create emit_cov2 failed: %s", raw)
	}
	doHTTPCov2MemR69(t, h, http.MethodPut, "/emit_cov2/_doc/1?routing=r1&refresh=true", `{
		"flat":{"a":"x","b":{"c":"y"}},
		"txt":"hello world",
		"num":10,
		"rng":{"gte":1,"lte":10},
		"am":{"min":1,"max":5,"sum":6,"value_count":2},
		"gp":{"lat":10.0,"lon":20.0},
		"gs":{"type":"Point","coordinates":[20.0,10.0]},
		"items":[{"k":"k1","v":1},{"k":"k2","v":2}]
	}`)

	s.mu.RLock()
	sc := s.indices["emit_cov2"]
	s.mu.RUnlock()

	doc := map[string]any{
		"flat":  map[string]any{"a": "x", "b": map[string]any{"c": "y"}},
		"txt":   "hello world",
		"num":   json.Number("10"),
		"rng":   map[string]any{"gte": 1, "lte": 10},
		"am":    map[string]any{"min": json.Number("1"), "max": 5.0, "sum": 6.0, "value_count": json.Number("2"), "extra_ignored": 99},
		"gp":    map[string]any{"lat": 10.0, "lon": 20.0},
		"gs":    map[string]any{"type": "Point", "coordinates": []any{20.0, 10.0}},
		"items": []any{map[string]any{"k": "k1", "v": 1}},
	}
	rtDoc := map[string]any{
		"rt_gp":    map[string]any{"lat": 1.0, "lon": 2.0},
		"rt_gs":    []any{map[string]any{"type": "Point", "coordinates": []any{2.0, 1.0}}},
		"rt_unmap": 42,
	}
	rtDefs := map[string]esast.FieldProperty{
		"rt_gp":  {Type: "geo_point"},
		"rt_gs":  {Type: "geo_shape"},
		"rt_lkp": {Type: "lookup"},
		"rt_l":   {Type: "long", Script: map[string]any{"source": "emit(1)"}},
	}
	hr := HitRow{
		ID:          "1",
		Index:       "emit_cov2",
		Version:     2,
		Routing:     "r1",
		Source:      []byte(`{"num":10,"txt":"hello"}`),
		SearchScope: &activeSearchScope{srv: s, ctx: context.Background()},
	}

	out := make(map[string][]any)
	// Valid paths
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "id_alias", "id_alias", "", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "flat", "flat", "", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "flat", "flat", "", true, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "flat.a", "flat.a", "", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "flat.a*", "flat.a*", "", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "ck", "ck", "", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "rng", "rng", "", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "am", "am", "", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "rt_gp", "rt_gp", "wkt", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "rt_gp", "rt_gp", "geojson", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "rt_gs", "rt_gs", "wkt", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "rt_gs", "rt_gs", "geojson", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "rt_unmap", "rt_unmap", "", false, sc, out)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "rt_lkp", "rt_lkp", "", false, sc, out)
	// Error paths in emitSingleMatchedFieldIntoOutR61Search
	st, _, _ := emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "flat.a", "flat.a", "yyyy", false, sc, out)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for flattened subkey format, got %d", st)
	}
	st, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "txt", "txt", "", true, sc, out)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for docvalue_fields on text, got %d", st)
	}
	st, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "am", "am", "", true, sc, out)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for docvalue_fields on aggregate_metric_double, got %d", st)
	}
	st, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "rt_lkp", "rt_lkp", "", true, sc, out)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for docvalue_fields on lookup, got %d", st)
	}
	st, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "rt_gp", "rt_gp", "bad_fmt", false, sc, out)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad geo_point runtime format, got %d", st)
	}
	st, _, _ = emitSingleMatchedFieldIntoOutR61Search(hr, "emit_cov2", doc, rtDoc, rtDefs, "rt_gs", "rt_gs", "bad_fmt", false, sc, out)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad geo_shape runtime format, got %d", st)
	}

	// expandCollapseInnerHitsAndSecondLevelR61Search: second-level collapse + Version + SeqNoPrimaryTerm + Fields + DocvalueFields + StoredFields + ScriptFields + Highlight
	sz1 := 2
	colRes := expandCollapseInnerHitsAndSecondLevelR61Search(
		HitRow{ID: "p1", Index: "emit_cov2", Score: 1.0},
		[]HitRow{
			{ID: "h1", Index: "emit_cov2", Score: 2.0, Version: 2, HasSeqNo: true, SeqNo: 5, Routing: "r1", Source: []byte(`{"num":10,"txt":"hello world"}`)},
			{ID: "h2", Index: "emit_cov2", Score: 1.5, Version: 0, HasSeqNo: false, Source: []byte(`{"num":10,"txt":"hello again"}`)},
			{ID: "h3", Index: "", Score: 1.2, Version: 3, HasSeqNo: false, Source: []byte(`{"num":20,"txt":"hello three"}`)},
		},
		&esast.CollapseSpec{
			Field: "txt.keyword",
			InnerHits: []esast.InnerHitsSpec{
				{
					Name:             "",
					From:             0,
					Size:             &sz1,
					Version:          true,
					SeqNoPrimaryTerm: true,
					Sort:             esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "num", Order: "asc"}}},
					Fields:           []esast.FieldRequestSpec{{Field: "num"}},
					DocvalueFields:   []esast.FieldRequestSpec{{Field: "num"}},
					StoredFields:     []string{"_id"},
					ScriptFields:     map[string]any{"sf": map[string]any{"script": map[string]any{"source": "doc['num'].value + 1"}}},
					Highlight:        &esast.HighlightSpec{Fields: map[string]any{"txt": map[string]any{}}},
					Collapse:         &esast.CollapseSpec{Field: "num"},
				},
			},
		},
		sc,
		s,
	)
	if len(colRes) == 0 {
		t.Fatalf("expected non-empty collapse inner_hits result")
	}

	// evaluateNestedTopHitsAggR61Search: routing, version, seq_no_primary_term, source includes, sort, fields/docvalue_fields/stored_fields
	trFlag := true
	topHitsRes := evaluateNestedTopHitsAggR61Search(
		"items",
		[]HitRow{
			{
				ID:          "1",
				Index:       "emit_cov2",
				Routing:     "r1",
				Version:     2,
				HasSeqNo:    false,
				Score:       2.5,
				Source:      []byte(`{"items":[{"k":"k1","v":1},{"k":"k2","v":5}]}`),
				SearchScope: &activeSearchScope{rawBody: []byte(`{"aggs":{"n":{"nested":{"path":"items"},"aggs":{"th":{"top_hits":{"version":true,"seq_no_primary_term":true}}}}}}`)},
			},
			{
				ID:     "2",
				Index:  "",
				Score:  1.0,
				Source: []byte(`{"items":[{"k":"k3","v":3}]}`),
			},
		},
		nil,
		&esast.TopHitsAggSpec{
			Size:           &sz1,
			TrackScores:    &trFlag,
			Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "items.v", Order: "desc"}}},
			Source:         &esast.SourceFilter{Includes: []string{"items.k"}},
			Fields:         []esast.FieldRequestSpec{{Field: "items.k"}},
			DocvalueFields: []esast.FieldRequestSpec{{Field: "items.v"}},
		},
		sc,
	)
	if topHitsRes["hits"] == nil {
		t.Fatalf("expected hits in evaluateNestedTopHitsAggR61Search")
	}
}

func TestRound69Cov2MemSearch_FieldCapsEdgeCases(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2MemR69(t)

	// TSDB + nested + object + search_as_you_type + alias + meta + dynamic fields
	_, _, tsRaw := doHTTPCov2MemR69(t, h, http.MethodPut, "/fc_tsdb_r69", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{
			"runtime":{"rt_comp":{"type":"composite","fields":{"s":{"type":"keyword"}}}},
			"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword","time_series_dimension":true,"meta":{"unit":"name"}},
				"cpu":{"type":"double","time_series_metric":"gauge"}
			}
		}
	}`)
	if !strings.Contains(tsRaw, "acknowledged") {
		t.Fatalf("create fc_tsdb_r69 failed: %s", tsRaw)
	}
	_, _, dynRaw := doHTTPCov2MemR69(t, h, http.MethodPut, "/fc_dyn_r69", `{
		"mappings":{
			"properties":{
				"dt":{"type":"date"},
				"sayt":{"type":"search_as_you_type"},
				"al":{"type":"alias","path":"dt"},
				"obj":{"type":"object","properties":{"sub":{"type":"long"}}},
				"nst":{"type":"nested","properties":{"nk":{"type":"keyword"}}}
			}
		}
	}`)
	if !strings.Contains(dynRaw, "acknowledged") {
		t.Fatalf("create fc_dyn_r69 failed: %s", dynRaw)
	}
	doHTTPCov2MemR69(t, h, http.MethodPut, "/fc_dyn_r69/_doc/1?refresh=true", `{
		"dt":"2026-01-01T00:00:00Z",
		"dyn_str":"hello",
		"dyn_bool":true,
		"dyn_long":42,
		"dyn_flt":3.14,
		"dyn_obj":{"nested_k":"v"}
	}`)

	// HEAD, negative-only index pattern, invalid include_empty_fields, malformed JSON
	st, _, _ := doHTTPCov2MemR69(t, h, http.MethodHead, "/_field_caps", ``)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on HEAD _field_caps, got %d", st)
	}
	st, _, _ = doHTTPCov2MemR69(t, h, http.MethodGet, "/-fc_tsdb_r69/_field_caps", ``)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on negative-only _field_caps, got %d", st)
	}
	st, _, _ = doHTTPCov2MemR69(t, h, http.MethodGet, "/_field_caps?include_empty_fields=notbool", ``)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid include_empty_fields, got %d", st)
	}
	st, _, _ = doHTTPCov2MemR69(t, h, http.MethodPost, "/_field_caps", `{bad-json`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed JSON body, got %d", st)
	}

	// Runtime mappings errors in _field_caps: unsupported lang, compile error, cyclic runtime deps
	st, _, _ = doHTTPCov2MemR69(t, h, http.MethodPost, "/fc_dyn_r69/_field_caps", `{"runtime_mappings":{"r1":{"type":"keyword","script":{"lang":"js","source":"1"}}}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on unsupported script lang, got %d", st)
	}
	st, _, _ = doHTTPCov2MemR69(t, h, http.MethodPost, "/fc_dyn_r69/_field_caps", `{"runtime_mappings":{"r1":{"type":"keyword","script":{"source":"bad((("}}}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on runtime compile error, got %d", st)
	}
	st, _, _ = doHTTPCov2MemR69(t, h, http.MethodPost, "/fc_dyn_r69/_field_caps", `{
		"runtime_mappings":{
			"a":{"type":"keyword","script":{"source":"emit(doc['b'].value)"}},
			"b":{"type":"keyword","script":{"source":"emit(doc['a'].value)"}}
		}
	}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on cyclic runtime mappings, got %d", st)
	}

	// Invalid types & invalid filters
	st, _, _ = doHTTPCov2MemR69(t, h, http.MethodGet, "/fc_dyn_r69/_field_caps?types=bogus_type", ``)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bogus type, got %d", st)
	}
	st, _, _ = doHTTPCov2MemR69(t, h, http.MethodGet, "/fc_dyn_r69/_field_caps?filters=%2Bbogus_filter", ``)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bogus filter, got %d", st)
	}

	// include_empty_fields=false with index_filter + types/filters + include_unmapped=true + target ES version set
	s.mu.Lock()
	s.SetTargetESVersion("8.15.0")
	s.mu.Unlock()
	st, fcRes, fcRaw := doHTTPCov2MemR69(t, h, http.MethodPost, "/fc_dyn_r69,fc_tsdb_r69/_field_caps?include_empty_fields=false&include_unmapped=true&types=text,keyword,long,double,float,boolean,date", `{
		"fields":["*"],
		"filters":["+metadata","-parent"],
		"index_filter":{"range":{"dt":{"gte":0}}}
	}`)
	if st != http.StatusOK || fcRes["fields"] == nil {
		t.Fatalf("expected 200 for _field_caps complex query, got %d: %s", st, fcRaw)
	}

	// Also call with include_empty_fields=true on TSDB + nested + object + sayt + meta + runtime
	st, _, _ = doHTTPCov2MemR69(t, h, http.MethodPost, "/fc_tsdb_r69/_field_caps?fields=*", `{
		"include_empty_fields":true,
		"include_unmapped":true
	}`)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for TSDB _field_caps, got %d", st)
	}
}

func TestRound69Cov2MemSearch_MonitoringAuthSynonymsStatsAndHealth(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2MemR69(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpw"
	s.authMu.Unlock()

	doAuthReq := func(method, target, body, authHdr string) int {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// authorizeMonitoringBulkRequestR66 branches
	if code := doAuthReq(http.MethodPost, "/_monitoring/bulk", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 missing auth, got %d", code)
	}
	if code := doAuthReq(http.MethodPost, "/_monitoring/bulk", "", "Malformed"); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 malformed auth, got %d", code)
	}
	if code := doAuthReq(http.MethodPost, "/_monitoring/bulk", "", "Basic !!!notb64!!!"); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 bad b64, got %d", code)
	}
	if code := doAuthReq(http.MethodPost, "/_monitoring/bulk", "", "Basic dXNlcjE="); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 missing colon, got %d", code)
	}
	if code := doAuthReq(http.MethodPost, "/_monitoring/bulk", "", "Basic ZWxhc3RpYzp3cm9uZw=="); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 wrong elastic pass, got %d", code)
	}
	if code := doAuthReq(http.MethodPost, "/_monitoring/bulk", "", "ApiKey !!!bad!!!"); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 bad apikey b64, got %d", code)
	}
	if code := doAuthReq(http.MethodPost, "/_monitoring/bulk", "", "ApiKey bm9jb2xvbg=="); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 apikey no colon, got %d", code)
	}

	// Admin creates disabled user, reader user, and API key
	adminBasic := "Basic ZWxhc3RpYzphZG1pbnB3"
	doAuthReq(http.MethodPut, "/_security/role/mon_denied_role", `{"cluster":["monitor"]}`, adminBasic)
	doAuthReq(http.MethodPut, "/_security/user/mon_denied", `{"password":"pw","roles":["mon_denied_role"]}`, adminBasic)
	doAuthReq(http.MethodPut, "/_security/user/mon_disabled", `{"password":"pw","enabled":false,"roles":["superuser"]}`, adminBasic)

	if code := doAuthReq(http.MethodPost, "/_monitoring/bulk", "", "Basic bW9uX2Rpc2FibGVkOnB3"); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 disabled user, got %d", code)
	}
	if code := doAuthReq(http.MethodPost, "/_monitoring/bulk", "", "Basic bW9uX2RlbmllZDp3cm9uZw=="); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 wrong user password, got %d", code)
	}
	if code := doAuthReq(http.MethodPost, "/_monitoring/bulk", "", "Basic bW9uX2RlbmllZDpwdw=="); code != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized role on monitoring bulk, got %d", code)
	}

	// Create API key and test valid/invalid API key auth
	akReq := httptest.NewRequest(http.MethodPost, "/_security/api_key", strings.NewReader(`{"name":"mon_ak","role_descriptors":{"r":{"cluster":["manage"]}}}`))
	akReq.Header.Set("Content-Type", "application/json")
	akReq.Header.Set("Authorization", adminBasic)
	akRec := httptest.NewRecorder()
	h.ServeHTTP(akRec, akReq)
	var akResp map[string]any
	_ = json.Unmarshal(akRec.Body.Bytes(), &akResp)
	if enc, _ := akResp["encoded"].(string); enc != "" {
		_ = doAuthReq(http.MethodPost, "/_monitoring/bulk", `{"index":{"_index":".monitoring-es-7"}}`+"\n"+`{}`+"\n", "ApiKey "+enc)
	}

	// expandSearchBodySynonymsRound61 + recordSearchFieldUsageRound61 + cluster info/health/stats
	if code := doAuthReq(http.MethodPut, "/syn_cov2", `{
		"settings":{
			"analysis":{
				"filter":{"my_syn":{"type":"synonym","synonyms":["quick, fast","laptop => notebook, computer"]}},
				"analyzer":{"syn_an":{"type":"custom","tokenizer":"standard","filter":["lowercase","my_syn"]}}
			}
		},
		"mappings":{"properties":{"title":{"type":"text","analyzer":"syn_an","search_analyzer":"syn_an"},"k":{"type":"keyword"},"n":{"type":"long"}}}
	}`, adminBasic); code >= 400 {
		t.Fatalf("create syn_cov2 failed: %d", code)
	}
	doAuthReq(http.MethodPut, "/syn_cov2/_doc/1?refresh=true", `{"title":"fast notebook","k":"a","n":1}`, adminBasic)

	for _, sBody := range []string{
		`{"query":{"match":{"title":"quick laptop"}},"sort":"_score","stats":["g1","g2"]}`,
		`{"query":{"match_phrase":{"title":"quick laptop"}},"sort":"k"}`,
		`{"query":{"range":{"n":{"gte":0}}},"sort":["_score",{"n":"desc"},"_doc"]}`,
		`{"query":{"match_all":{}},"sort":{"n":"asc"}}`,
	} {
		_ = doAuthReq(http.MethodPost, "/syn_cov2/_search", sBody, adminBasic)
	}
	_ = doAuthReq(http.MethodGet, "/", "", adminBasic)
	_ = doAuthReq(http.MethodGet, "/_health_report", "", adminBasic)
	_ = doAuthReq(http.MethodGet, "/_nodes/stats", "", adminBasic)
	_ = doAuthReq(http.MethodGet, "/_stats", "", adminBasic)
	_ = doAuthReq(http.MethodGet, "/_cat/indices?v", "", adminBasic)
}

func TestRound69Cov2MemSearch_MovingFunctionsAndDirectHelpers(t *testing.T) {
	t.Parallel()
	vals := []float64{10, 20, 30, 40}
	for _, fn := range []string{"sum", "min", "max", "unweightedAvg", "linearWeightedAvg"} {
		if _, err := evalSingleMovingFunctionsBuiltinR61Search(fn, []string{"values"}, vals, nil); err != nil {
			t.Fatalf("moving fn %s failed: %v", fn, err)
		}
		_, _ = evalSingleMovingFunctionsBuiltinR61Search(fn, []string{"values"}, nil, nil)
	}
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"values", "25"}, vals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"values"}, vals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"values", "25"}, nil, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("ewma", []string{"values", "0.5"}, vals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("ewma", []string{"values", "2.0"}, vals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("ewma", []string{"values"}, vals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("ewma", []string{"values", "0.5"}, nil, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"values", "0.5", "0.5"}, vals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"values", "2.0", "0.5"}, vals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"values"}, vals, nil)
	_, _ = evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"values", "0.5", "0.5"}, nil, nil)
}

func TestRound69Cov2MemSearch_ESQLSQLGeoSecurityStatsAndMovingWindow(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2MemR69(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpw"
	s.authMu.Unlock()
	adminBasic := "Basic ZWxhc3RpYzphZG1pbnB3"

	doAuth := func(method, target, body, auth string) (int, map[string]any, string) {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		raw := rec.Body.String()
		var parsed map[string]any
		if strings.TrimSpace(raw) != "" {
			_ = json.Unmarshal([]byte(raw), &parsed)
		}
		return rec.Code, parsed, raw
	}

	// ES|QL multi-field & dynamic index + _ignored + _source
	doAuth(http.MethodPut, "/esql_mf_r69", `{
		"mappings":{"properties":{"foo":{"type":"text","fields":{"raw":{"type":"keyword"}}},"n":{"type":"long"}}}
	}`, adminBasic)
	doAuth(http.MethodPut, "/esql_mf_r69/_doc/1?refresh=true", `{"foo":"hello","n":5}`, adminBasic)
	doAuth(http.MethodPut, "/esql_dyn_r69/_doc/1?refresh=true", `{"dyn_a":"abc","dyn_n":[10]}`, adminBasic)
	doAuth(http.MethodPost, "/_query", `{"query":"FROM esql_mf_r69 | KEEP foo, foo.raw, _id, _source, _ignored | LIMIT 5"}`, adminBasic)
	doAuth(http.MethodPost, "/_query", `{"query":"FROM esql_dyn_r69 | EVAL x = dyn_n + 1 | LIMIT 5"}`, adminBasic)

	// _sql/translate
	if st, _, _ := doAuth(http.MethodDelete, "/_sql/translate", `{}`, adminBasic); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE _sql/translate, got %d", st)
	}
	if st, _, _ := doAuth(http.MethodPost, "/_sql/translate", `{"query":""}`, adminBasic); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty _sql/translate, got %d", st)
	}
	if st, _, _ := doAuth(http.MethodPost, "/_sql/translate", `{"query":"SELECT * FROM idx WHERE"}`, adminBasic); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid _sql/translate, got %d", st)
	}
	if st, _, raw := doAuth(http.MethodPost, "/_sql/translate", `{"query":"SELECT TOP 5 foo FROM esql_mf_r69 WHERE n BETWEEN 1 AND ? AND foo LIKE 'he%'","params":[10],"fetch_size":2}`, adminBasic); st != http.StatusOK {
		t.Fatalf("expected 200 on valid _sql/translate, got %d: %s", st, raw)
	}

	// _snapshot/{repo}/_analyze
	doAuth(http.MethodPut, "/_snapshot/repo_r69", `{"type":"fs","settings":{"location":"/tmp/repo_r69"}}`, adminBasic)
	doAuth(http.MethodPost, "/_snapshot/repo_r69/_analyze?max_blob_size=10kb&max_total_data_size=1mb&rare_action_probability=0.1&detailed=true&human=false", ``, adminBasic)

	// _security/_query/api_key as admin and non-admin
	doAuth(http.MethodPost, "/_security/api_key", `{"name":"ak_q1"}`, adminBasic)
	doAuth(http.MethodPut, "/_security/role/ak_user_role", `{"cluster":["monitor"]}`, adminBasic)
	doAuth(http.MethodPut, "/_security/user/ak_user", `{"password":"pw","roles":["ak_user_role"]}`, adminBasic)
	doAuth(http.MethodPost, "/_security/api_key", `{"name":"ak_q2"}`, "Basic YWtfdXNlcjpwdw==")
	doAuth(http.MethodGet, "/_security/_query/api_key", ``, adminBasic)
	doAuth(http.MethodGet, "/_security/_query/api_key", ``, "Basic YWtfdXNlcjpwdw==")

	// _nodes/stats/http
	doAuth(http.MethodGet, "/_nodes/stats/http", ``, adminBasic)

	// geo_shape polygon-vs-polygon search (geomIntersectsQueryShapeR64)
	doAuth(http.MethodPut, "/geo_poly_r69", `{"mappings":{"properties":{"area":{"type":"geo_shape"}}}}`, adminBasic)
	doAuth(http.MethodPut, "/geo_poly_r69/_doc/p_in?refresh=true", `{"area":{"type":"Polygon","coordinates":[[[1,1],[1,2],[2,2],[2,1],[1,1]]]}}`, adminBasic)
	doAuth(http.MethodPut, "/geo_poly_r69/_doc/p_wrap?refresh=true", `{"area":{"type":"Polygon","coordinates":[[[-5,-5],[-5,10],[10,10],[10,-5],[-5,-5]]]}}`, adminBasic)
	doAuth(http.MethodPut, "/geo_poly_r69/_doc/p_edge?refresh=true", `{"area":{"type":"Polygon","coordinates":[[[-1,1.5],[-1,2.5],[4,2.5],[4,1.5],[-1,1.5]]]}}`, adminBasic)
	doAuth(http.MethodPut, "/geo_poly_r69/_doc/p_out?refresh=true", `{"area":{"type":"Polygon","coordinates":[[[50,50],[50,51],[51,51],[51,50],[50,50]]]}}`, adminBasic)
	doAuth(http.MethodPost, "/geo_poly_r69/_search", `{"query":{"geo_shape":{"area":{"shape":{"type":"Polygon","coordinates":[[[0,0],[0,3],[3,3],[3,0],[0,0]]]},"relation":"intersects"}}}}`, adminBasic)

	// evalMovingFnWindowR61Search direct unit tests
	_, _ = evalMovingFnWindowR61Search(nil, nil)
	_, _ = evalMovingFnWindowR61Search(nil, &esast.MovingAvgAggSpec{Script: ""})
	_, _ = evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "MovingFunctions.ewma(values, 2.0)"})
	_, _ = evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "Double.NaN"})
	_, _ = evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "3.5"})
	_, _ = evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "if (values.length > 0) { MovingFunctions.sum(values) }"})
	_, _ = evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "if (values.length > 99) { return 1; }"})
	_, _ = evalMovingFnWindowR61Search([]float64{1, 2}, &esast.MovingAvgAggSpec{Script: "return 7;"})

	// populateNestedKNNInnerHitsR61Search via nested dense_vector + knn inner_hits
	doAuth(http.MethodPut, "/nknn_r69", `{
		"mappings":{
			"properties":{
				"vecs":{
					"type":"nested",
					"properties":{"v":{"type":"dense_vector","dims":2,"similarity":"l2_norm"}}
				}
			}
		}
	}`, adminBasic)
	doAuth(http.MethodPut, "/nknn_r69/_doc/1?refresh=true", `{"vecs":[{"v":[1.0,0.0]},{"v":[0.0,1.0]}]}`, adminBasic)
	doAuth(http.MethodPost, "/nknn_r69/_search", `{"knn":[{"field":"vecs.v","query_vector":[1.0,0.0],"k":2,"num_candidates":5,"boost":1.5,"inner_hits":{"name":"ih_v","size":1}}]}`, adminBasic)

	// handleFieldCapsRound61: data stream backing index NOT in s.indices with docs in backend + include_empty_fields=false
	s.mu.Lock()
	s.dataStreams["ds_unmapped_r69"] = map[string]any{
		"name":    "ds_unmapped_r69",
		"indices": []any{map[string]any{"index_name": ".ds-ds_unmapped_r69-000001"}},
	}
	s.mu.Unlock()
	_ = s.backend.StreamLoad(context.Background(), "es_cov2_mem_r69__ds-ds_unmapped_r69-000001", []byte(`{"_id":"1","_version":1,"_deleted":false,"_source":"{\"s\":\"v\",\"b\":true,\"i\":1,\"f\":1.5}"}`+"\n"), true)
	doAuth(http.MethodGet, "/.ds-ds_unmapped_r69-000001/_field_caps?include_empty_fields=false", ``, adminBasic)
}

func TestRound69Cov2MemSearch_SQLSynonymsEQLSecurityAndRollup(t *testing.T) {
	t.Parallel()
	_, h := newServerCov2MemR69(t)

	// Index for SQL & EQL
	doHTTPCov2MemR69(t, h, http.MethodPut, "/evt_r69", `{
		"mappings":{
			"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword"},
				"pid":{"type":"long"},
				"sz":{"type":"long"},
				"name":{"type":"keyword"},
				"event":{"properties":{"category":{"type":"keyword"}}},
				"process":{"properties":{"name":{"type":"keyword"},"pid":{"type":"long"}}},
				"file":{"properties":{"size":{"type":"long"}}}
			}
		}
	}`)
	doHTTPCov2MemR69(t, h, http.MethodPut, "/evt_r69/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","pid":10,"sz":100,"name":"bash","event":{"category":"process"},"process":{"name":"bash","pid":10},"file":{"size":100}}`)
	doHTTPCov2MemR69(t, h, http.MethodPut, "/evt_r69/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:01:00Z","host":"h1","pid":11,"sz":200,"name":"cp","event":{"category":"file"},"process":{"name":"cp","pid":11},"file":{"size":200}}`)

	// handleSQLQueryRound57 + evalSQLExprOnRow across formats (csv, tsv, txt, yaml, json)
	for _, fmtName := range []string{"json", "csv", "tsv", "txt", "yaml"} {
		st, _, raw := doHTTPCov2MemR69(t, h, http.MethodPost, "/_sql?format="+fmtName, `{
			"query":"SELECT host, COUNT(DISTINCT name) AS cname, SUM(sz) AS tot_sz FROM evt_r69 WHERE name IN ('bash','cp') AND host IS NOT NULL GROUP BY host LIMIT 5"
		}`)
		if st != http.StatusOK {
			t.Fatalf("_sql format=%s failed (%d): %s", fmtName, st, raw)
		}
	}
	doHTTPCov2MemR69(t, h, http.MethodPost, "/_sql", `{"query":"SELECT pid + 1 AS p1, sz - 10 AS s1, pid * 2 AS p2, sz / 10 AS s2, pid % 3 AS p3 FROM evt_r69 WHERE (pid >= 10 OR pid < 5) AND name LIKE 'ba%' ORDER BY p1 DESC"}`)
	doHTTPCov2MemR69(t, h, http.MethodPost, "/_sql", `{"query":"SHOW TABLES LIKE 'evt%'"}`)
	doHTTPCov2MemR69(t, h, http.MethodPost, "/_sql", `{"query":"SHOW COLUMNS IN evt_r69"}`)

	// handleEQLSearchAPIRound57 + evalEQLExpr
	doHTTPCov2MemR69(t, h, http.MethodPost, "/evt_r69/_eql/search", `{
		"query":"any where event.category == \"process\" and (process.name in [\"bash\", \"zsh\"] or not (process.pid == 0))"
	}`)
	doHTTPCov2MemR69(t, h, http.MethodPost, "/evt_r69/_eql/search", `{
		"query":"sequence by host [process where true] [file where file.size > 0]"
	}`)

	// handleSynonyms: PUT set, PUT rule, GET/HEAD rule, DELETE rule, 404s
	doHTTPCov2MemR69(t, h, http.MethodPut, "/_synonyms/syn_set_r69", `{"synonyms_set":[{"id":"r0","synonyms":"a, b"}]}`)
	doHTTPCov2MemR69(t, h, http.MethodPut, "/_synonyms/syn_set_r69/r1", `{"synonyms":"c, d"}`)
	doHTTPCov2MemR69(t, h, http.MethodPut, "/_synonyms/syn_set_r69/r1", `{"synonyms":"c, d, e"}`)
	doHTTPCov2MemR69(t, h, http.MethodGet, "/_synonyms/syn_set_r69/r1", ``)
	doHTTPCov2MemR69(t, h, http.MethodHead, "/_synonyms/syn_set_r69/r1", ``)
	doHTTPCov2MemR69(t, h, http.MethodDelete, "/_synonyms/syn_set_r69/r1", ``)
	doHTTPCov2MemR69(t, h, http.MethodGet, "/_synonyms/syn_set_r69/missing_rule", ``)
	doHTTPCov2MemR69(t, h, http.MethodHead, "/_synonyms/syn_set_r69/missing_rule", ``)
	doHTTPCov2MemR69(t, h, http.MethodGet, "/_synonyms/missing_set_r69/r1", ``)
	doHTTPCov2MemR69(t, h, http.MethodHead, "/_synonyms/missing_set_r69/r1", ``)
	doHTTPCov2MemR69(t, h, http.MethodDelete, "/_synonyms/syn_set_r69/missing_rule", ``)
	doHTTPCov2MemR69(t, h, http.MethodDelete, "/_synonyms/missing_set_r69/r1", ``)

	// handleSecurityAPI + handleSecurityRound56
	doHTTPCov2MemR69(t, h, http.MethodPut, "/_security/user/sec_u_r69", `{"password":"pw1","roles":["superuser"]}`)
	doHTTPCov2MemR69(t, h, http.MethodPut, "/_security/user/sec_u_r69/_password", `{"password":"pw2"}`)
	doHTTPCov2MemR69(t, h, http.MethodPut, "/_security/user/sec_u_r69/_disable", ``)
	doHTTPCov2MemR69(t, h, http.MethodPut, "/_security/user/sec_u_r69/_enable", ``)
	doHTTPCov2MemR69(t, h, http.MethodPut, "/_security/role_mapping/rm_r69", `{"roles":["superuser"],"enabled":true,"rules":{"field":{"username":"sec_u_r69"}}}`)
	doHTTPCov2MemR69(t, h, http.MethodGet, "/_security/role_mapping", ``)
	doHTTPCov2MemR69(t, h, http.MethodDelete, "/_security/role_mapping/rm_r69", ``)
	doHTTPCov2MemR69(t, h, http.MethodGet, "/_security/privilege", ``)
	doHTTPCov2MemR69(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`)
	doHTTPCov2MemR69(t, h, http.MethodGet, "/_security/_authenticate", ``)
	doHTTPCov2MemR69(t, h, http.MethodPost, "/_security/_clear_api_key_cache", ``)

	// handleRollup
	doHTTPCov2MemR69(t, h, http.MethodPut, "/_rollup/job/rj_r69", `{
		"index_pattern":"evt_r69",
		"rollup_index":"evt_rollup_r69",
		"cron":"0 * * * * ?",
		"page_size":100,
		"groups":{"date_histogram":{"field":"@timestamp","fixed_interval":"1h"}}
	}`)
	doHTTPCov2MemR69(t, h, http.MethodPost, "/_rollup/job/rj_r69/_start", ``)
	doHTTPCov2MemR69(t, h, http.MethodGet, "/_rollup/job/rj_r69", ``)
	doHTTPCov2MemR69(t, h, http.MethodPost, "/_rollup/job/rj_r69/_stop", ``)
	doHTTPCov2MemR69(t, h, http.MethodDelete, "/_rollup/job/rj_r69", ``)
}

func TestRound69Cov2MemSearch_IntervalsMetaFieldsAndMemTimeFuncs(t *testing.T) {
	t.Parallel()
	// membackend.go time & IPv6 helpers
	row := map[string]any{
		"unix_s": 1700000000.5,
		"dt":     "2026-01-01T00:00:00Z",
		"sec":    int64(60),
		"bad":    "not_a_num",
		"ip6b":   []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		"ip6s":   "2001:db8::1",
	}
	_ = memEvalFromUnixtime(row, "`unix_s`")
	_ = memEvalFromUnixtime(row, "`bad`")
	_ = memEvalFromUnixtime(row, "`missing`")
	_ = memEvalFromUnixtime(row, "1700000000 + 1")
	_ = memEvalConvertTZMemoR85(row, "`dt`", "'UTC'", "'America/New_York'", 0, newMemExprEvalMemoR85())
	_ = memEvalConvertTZMemoR85(row, "`missing`", "'UTC'", "'UTC'", 0, newMemExprEvalMemoR85())
	for _, u := range []string{"'second'", "'minute'", "'hour'", "'day'", "'week'", "'month'", "'quarter'", "'year'", "'bad'"} {
		_ = memEvalDateTruncMemoR85(row, "`dt`", u, 0, newMemExprEvalMemoR85())
	}
	_ = memEvalMicrosecondMemoR85(row, "`dt`", 0, newMemExprEvalMemoR85())
	_ = memEvalUnixTimestampMemoR85(row, "`dt`", 0, newMemExprEvalMemoR85())
	_ = memEvalSecondsAddMemoR85(row, "`dt`", "`sec`", 0, newMemExprEvalMemoR85())
	_ = memEvalSecondsAddMemoR85(row, "`dt`", "10 + 5", 0, newMemExprEvalMemoR85())
	_ = memEvalSecondsAddMemoR85(row, "`dt`", "`bad`", 0, newMemExprEvalMemoR85())
	_ = memEvalSecondsAddMemoR85(row, "`missing`", "10", 0, newMemExprEvalMemoR85())
	_ = memEvalTimestampDiffMemoR85(row, "'SECOND'", "`dt`", "`dt`", 0, newMemExprEvalMemoR85())
	_, _ = evalColumnFuncR62Mem(row, "IPV6_NUM_TO_STRING(`ip6b`)")
	_, _ = evalColumnFuncR62Mem(row, "IPV6_NUM_TO_STRING(`missing`)")
	_ = resolveColumnValue(row, "HEX(IPV6_STRING_TO_NUM_OR_NULL(`ip6s`))")

	// extractMetadataFieldR61Search
	s, h := newServerCov2MemR69(t)
	s.mu.Lock()
	s.SetTargetESVersion("8.15.0")
	s.mu.Unlock()
	tsSc := schema.CompileIndexSchema("es_cov2_mem_r69", "ts_meta_r69", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}, "host": {Type: "keyword"}},
	})
	tsSc.IndexMode = "time_series"
	tsSc.RoutingPath = []string{"host"}
	bTrue := true
	tsSc.Fields["host"] = schema.FieldBinding{ESFieldPath: "host", ESType: "keyword", TimeSeriesDimension: &bTrue}
	hrMeta := HitRow{
		ID:          "m1",
		Index:       "ts_meta_r69",
		Routing:     "rt1",
		Version:     2,
		Source:      []byte(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1"}`),
		SearchScope: &activeSearchScope{srv: s},
	}
	for _, mf := range []string{"_id", "_index", "_routing", "_version", "_seq_no", "_primary_term", "_tsid", "_ts_routing_hash", "_ignored"} {
		_, _, _, _, _ = extractMetadataFieldR61Search(hrMeta, "ts_meta_r69", mf, "", false, tsSc)
		_, _, _, _, _ = extractMetadataFieldR61Search(hrMeta, "ts_meta_r69", mf, "badfmt", false, tsSc)
		_, _, _, _, _ = extractMetadataFieldR61Search(hrMeta, "ts_meta_r69", mf, "", true, tsSc)
	}

	// evalIntervalsCompoundQueryR61Search + script_score + script_fields
	doHTTPCov2MemR69(t, h, http.MethodPut, "/itv_r69", `{
		"mappings":{"properties":{"msg":{"type":"text"},"kw":{"type":"keyword"},"kw_al":{"type":"alias","path":"kw"}}}
	}`)
	doHTTPCov2MemR69(t, h, http.MethodPut, "/itv_r69/_doc/1?refresh=true", `{"msg":"quick brown fox jumps over lazy dog","kw":"K1"}`)
	doHTTPCov2MemR69(t, h, http.MethodPost, "/itv_r69/_search", `{
		"query":{
			"bool":{
				"must":[{"intervals":{"msg":{"all_of":{"max_gaps":0,"ordered":true,"intervals":[{"match":{"query":"quick"}},{"match":{"query":"fox"}}]},"filter":{"script":{"source":"interval.start >= 0"}},"boost":2.0}}}],
				"filter":[{"intervals":{"kw_al":{"match":{"query":"K1"}}}}],
				"must_not":[{"intervals":{"msg":{"match":{"query":"elephant"}}}}]
			}
		},
		"script_fields":{"len":{"script":{"source":"doc['kw'].value.length()"}}}
	}`)
	// script_score compile error & validation
	st, _, _ := doHTTPCov2MemR69(t, h, http.MethodPost, "/itv_r69/_search", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"bad((("}}}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid script_score, got %d", st)
	}
}

func TestRound69Cov2MemSearch_SigTextRuntimeSimulatePreResolveAndESQL(t *testing.T) {
	t.Parallel()
	_, h := newServerCov2MemR69(t)

	mustPut := func(target, body string) {
		st, _, raw := doHTTPCov2MemR69(t, h, http.MethodPut, target, body)
		if st >= 400 {
			t.Fatalf("PUT %s failed (%d): %s", target, st, raw)
		}
	}
	mustPost := func(target, body string) {
		st, _, raw := doHTTPCov2MemR69(t, h, http.MethodPost, target, body)
		if st >= 400 {
			t.Fatalf("POST %s failed (%d): %s", target, st, raw)
		}
	}

	mustPut("/sig_cov2", `{
		"mappings":{
			"properties":{
				"cat":{"type":"keyword"},
				"body":{"type":"text","fielddata":true},
				"n":{"type":"long"},
				"shape":{"type":"geo_shape"},
				"meta":{"properties":{"declared":{"type":"keyword"}}}
			}
		}
	}`)
	mustPut("/sig_cov2/_doc/1?refresh=true", `{"cat":"a","body":"doris search proxy fast","n":10,"shape":{"type":"Polygon","coordinates":[[[0,0],[0,5],[5,5],[5,0],[0,0]]]}}`)
	mustPut("/sig_cov2/_doc/2?refresh=true", `{"cat":"a","body":"doris search engine","n":20}`)
	mustPut("/sig_cov2/_doc/3?refresh=true", `{"cat":"b","body":"unrelated document text","n":30}`)

	// emitRuntimeSignificantTextAggRowsR62Search + evalRuntimeMappingsOrderedOnDocWithOutR62Search
	mustPost("/sig_cov2/_search", `{
		"size":0,
		"runtime_mappings":{
			"rt_n":{"type":"long","script":{"source":"emit(doc['n'].value * 2)"}},
			"rt_txt":{"type":"text","script":{"source":"emit(doc['body'].value)"}}
		},
		"aggs":{
			"by_cat":{
				"terms":{"field":"cat"},
				"aggs":{
					"st_rt":{
						"significant_text":{
							"field":"rt_txt",
							"min_doc_count":1,
							"filter_duplicate_text":true,
							"source_fields":["body"],
							"background_filter":{"match_all":{}}
						}
					},
					"avg_rt":{"avg":{"field":"rt_n"}}
				}
			}
		}
	}`)

	// inferSimulateMappingAdditions via _ingest/pipeline/_simulate?verbose=true (round57_features.go)
	mustPost("/_ingest/pipeline/_simulate?verbose=true", `{
		"pipeline":{"processors":[{"set":{"field":"meta.new_sub","value":"hello"}},{"set":{"field":"dyn_num","value":42}}]},
		"docs":[{"_index":"sig_cov2","_id":"1","_source":{"meta":{"declared":"x"}}}]
	}`)

	// preResolveSpecialQueriesInQuery: indexed_shape + terms lookup
	mustPost("/sig_cov2/_search", `{
		"query":{
			"geo_shape":{
				"shape":{
					"indexed_shape":{"index":"sig_cov2","id":"1","path":"shape"},
					"relation":"intersects"
				}
			}
		}
	}`)

	// ES|QL extra stages: STATS ... BY, RENAME, DROP, SORT, EVAL, MV_EXPAND, DISSECT, GROK
	for _, eq := range []string{
		`FROM sig_cov2 | STATS cnt = COUNT(*), avg_n = AVG(n) BY cat | RENAME cnt AS total | SORT total DESC | LIMIT 5`,
		`FROM sig_cov2 | EVAL doubled = n * 2 | DROP body | LIMIT 5`,
		`FROM sig_cov2 | GROK body "%{WORD:first_word} %{GREEDYDATA:rest}" | KEEP first_word, rest | LIMIT 5`,
		`FROM sig_cov2 | DISSECT body "%{w1} %{w2}" | KEEP w1, w2 | LIMIT 5`,
	} {
		st, _, raw := doHTTPCov2MemR69(t, h, http.MethodPost, "/_query", `{"query":`+mustJSONStrCov2MemR69(eq)+`}`)
		if st >= 500 {
			t.Fatalf("ES|QL %q 5xx (%d): %s", eq, st, raw)
		}
	}
}

func mustJSONStrCov2MemR69(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestRound69Cov2MemSearch_FinalTargetedBranches(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2MemR69(t)

	// Create index for _ingest/_simulate & ES|QL multi-field paths
	mustPut := func(path, body string) {
		t.Helper()
		st, _, raw := doHTTPCov2MemR69(t, h, http.MethodPut, path, body)
		if st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("PUT %s status=%d body=%s", path, st, raw)
		}
	}
	mustPost := func(path, body string) map[string]any {
		t.Helper()
		st, out, raw := doHTTPCov2MemR69(t, h, http.MethodPost, path, body)
		if st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("POST %s status=%d body=%s", path, st, raw)
		}
		return out
	}

	mustPut("/sim_idx_cov2", `{
		"mappings":{
			"properties":{
				"declared_obj":{"type":"object","properties":{"fixed":{"type":"keyword"}}},
				"foo":{"type":"text","fields":{"raw":{"type":"keyword"}}},
				"bar":{"type":"integer"},
				"shape":{"type":"geo_shape"}
			}
		}
	}`)
	mustPost("/sim_idx_cov2/_doc/1?refresh=true", `{"declared_obj":{"fixed":"v1"},"foo":"hello world","bar":7,"shape":{"type":"polygon","coordinates":[[[0,0],[0,4],[4,4],[4,0],[0,0]]]}}`)
	mustPost("/sim_idx_cov2/_doc/2?refresh=true", `{"declared_obj":{"fixed":"v2"},"foo":"alpha beta","bar":12,"shape":{"type":"point","coordinates":[2,2]}}`)

	// handleSimulateIndexIngestRound57 + inferSimulateMappingAdditions + inferDynamicESFieldMapping (round57_features.go L9043-9418)
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodDelete, "/_ingest/_simulate", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_ingest/_simulate", `{}`, http.StatusBadRequest},
		{http.MethodPost, "/_ingest/_simulate", `{"docs":[{"_source":{"a":1}}]}`, http.StatusBadRequest},
		{http.MethodPost, "/_ingest/_simulate", `{"index":"sim_idx_cov2","docs":["not-an-object"]}`, http.StatusBadRequest},
		{http.MethodPost, "/_ingest/_simulate", `{"index":"sim_idx_cov2","pipeline_substitutions":{"bad":"x"},"docs":[{"_source":{"a":1}}]}`, http.StatusBadRequest},
		{http.MethodPost, "/_ingest/_simulate", `{"index":"sim_idx_cov2","pipeline_substitutions":{"bad":{"processors":"nope"}},"docs":[{"_source":{"a":1}}]}`, http.StatusInternalServerError},
	} {
		st, _, raw := doHTTPCov2MemR69(t, h, tc.method, tc.path, tc.body)
		if st != tc.want {
			t.Fatalf("%s %s expected %d got %d: %s", tc.method, tc.path, tc.want, st, raw)
		}
	}

	mustPost("/_ingest/_simulate?verbose=true", `{
		"index":"sim_idx_cov2",
		"pipeline":"sub_add",
		"pipeline_substitutions":{
			"sub_add":{"processors":[{"set":{"field":"declared_obj.new_leaf","value":"added"}}]},
			"sub_drop":{"processors":[{"drop":{}}]},
			"sub_fail":{"processors":[{"fail":{"message":"boom"}}]}
		},
		"docs":[
			{
				"_id":"raw-1",
				"declared_obj":{"fixed":"x","nested_dyn":{"b":true}},
				"dyn_bool":true,
				"dyn_int":5,
				"dyn_float":3.25,
				"dyn_date":"2026-01-01T00:00:00Z",
				"dyn_text":"hello",
				"dyn_arr":[1,2],
				"dyn_empty":[]
			},
			{"_source":{"x":1},"_pipeline":"sub_drop","_routing":"r1"},
			{"_source":{"x":2},"_pipeline":"sub_fail"}
		]
	}`)

	// executeESQLQueryEngine L4838-4866 & inspectESQLFromTargetSchemasRound63 L2914-2927
	mustPost("/_query", `{"query":"FROM sim_idx_cov2 | EVAL y = bar + 1 | KEEP y, foo.raw | LIMIT 5"}`)
	mustPost("/_query", `{"query":"FROM sim_idx_cov2 | EVAL y = bar * 2 | LIMIT 5"}`)

	mustPost("/esql_raw_nil_cov2/_doc/r1?refresh=true", `{"k":"kv1","n":9}`)
	mustPost("/esql_no_cols_cov2/_doc/d1?refresh=true", `{"dyn_str":"abc","dyn_num":42,"dyn_arr":["only1"]}`)
	s.mu.Lock()
	if sc := s.indices["esql_raw_nil_cov2"]; sc != nil {
		sc.RawMapping = nil
		sc.Fields = map[string]schema.FieldBinding{
			"k":         {ESFieldPath: "k", ESType: "keyword"},
			"k.keyword": {ESFieldPath: "k.keyword", ESType: "keyword"},
			"n":         {ESFieldPath: "n", ESType: "long"},
		}
	}
	if sc2 := s.indices["esql_no_cols_cov2"]; sc2 != nil {
		sc2.RawMapping = nil
		sc2.Fields = nil
	}
	s.mu.Unlock()
	mustPost("/_query", `{"query":"FROM esql_raw_nil_cov2 | LIMIT 5"}`)
	mustPost("/_query", `{"query":"FROM esql_no_cols_cov2 | LIMIT 5"}`)

	// Geo shapes geometry variants (round64_spatial_search_aggs.go)
	for _, gq := range []string{
		`{"query":{"geo_shape":{"shape":{"shape":{"type":"envelope","coordinates":[[1,1],[3,3]]},"relation":"intersects"}}}}`,
		`{"query":{"geo_shape":{"shape":{"shape":{"type":"multipoint","coordinates":[[2,2],[9,9]]},"relation":"intersects"}}}}`,
		`{"query":{"geo_shape":{"shape":{"shape":{"type":"multilinestring","coordinates":[[[1,1],[3,3]],[[5,5],[6,6]]]},"relation":"intersects"}}}}`,
		`{"query":{"geo_shape":{"shape":{"shape":{"type":"multipolygon","coordinates":[[[[1,1],[1,3],[3,3],[3,1],[1,1]]]]},"relation":"intersects"}}}}`,
		`{"query":{"geo_shape":{"shape":{"shape":{"type":"geometrycollection","geometries":[{"type":"point","coordinates":[2,2]}]},"relation":"intersects"}}}}`,
	} {
		mustPost("/sim_idx_cov2/_search", gq)
	}

	// _cat/tasks & _termvectors (round48_features.go)
	if st, _, raw := doHTTPCov2MemR69(t, h, http.MethodGet, "/_cat/tasks?detailed=true&format=json", ``); st != http.StatusOK {
		t.Fatalf("_cat/tasks status=%d body=%s", st, raw)
	}
	mustPost("/sim_idx_cov2/_termvectors/1", `{"fields":["foo"]}`)
	mustPost("/sim_idx_cov2/_mtermvectors", `{"docs":[{"_index":"sim_idx_cov2","_id":"1","fields":["foo"]}]}`)

	// Script context metadata endpoint (round57_features.go L9421+)
	if st, _, raw := doHTTPCov2MemR69(t, h, http.MethodGet, "/_scripts/_context", ``); st != http.StatusOK {
		t.Fatalf("GET /_scripts/_context status=%d body=%s", st, raw)
	}

	// handleSecurityAPI: _query/api_key, _clear_api_key_cache, DELETE api_key by name & username (round49_features.go L10444-10506)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpw"
	s.authMu.Unlock()
	adminBasic := "Basic ZWxhc3RpYzphZG1pbnB3"
	doSec := func(method, path, body string) map[string]any {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", adminBasic)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code >= 400 {
			t.Fatalf("%s %s status=%d body=%s", method, path, rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	k1 := doSec(http.MethodPost, "/_security/api_key", `{"name":"inv_name_cov2"}`)
	_ = doSec(http.MethodPost, "/_security/api_key", `{"name":"inv_user_cov2"}`)
	k1ID, _ := k1["id"].(string)
	doSec(http.MethodPost, "/_security/_query/api_key", `{}`)
	doSec(http.MethodPost, "/_security/_clear_api_key_cache", `{}`)
	doSec(http.MethodDelete, "/_security/api_key", `{"ids":["`+k1ID+`"]}`)
	doSec(http.MethodDelete, "/_security/api_key", `{"name":"inv_user_cov2"}`)
	doSec(http.MethodDelete, "/_security/api_key", `{"username":"elastic"}`)
}

func TestRound69Cov2MemSearch_FinalPush(t *testing.T) {
	t.Parallel()
	_, h := newServerCov2MemR69(t)

	// membackend.go: evalAggBranch cardinality & value_count array/scalar branches (L1551-1596)
	rows := []map[string]any{
		{"k": "a", "n": int64(5), "tags": []any{"x", "y"}},
		{"k": "b", "n": int64(0), "tags": []any{"y", "z"}},
		{"k": nil, "n": int64(2), "tags": []any{}},
	}
	_ = evalAggBranch(rows, "SELECT 'ca' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE (`n` > 0) AND `_elem` IS NOT NULL")
	_ = evalAggBranch(rows, "SELECT 'cs' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `k`) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `n` > 0")
	_ = evalAggBranch(rows, "SELECT 'va' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(`_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE (`n` > 0) AND `_elem` IS NOT NULL")

	// EQL functions & comparisons (round57_features.go L4745-4905)
	if st, _, raw := doHTTPCov2MemR69(t, h, http.MethodPut, "/eql_fn_cov2", `{
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"event":{"properties":{"category":{"type":"keyword"}}},
			"host":{"type":"keyword"},
			"ip":{"type":"ip"},
			"tags":{"type":"keyword"},
			"pid":{"type":"long"},
			"n":{"type":"long"},
			"nested_items":{"type":"nested","properties":{"k":{"type":"keyword"}}}
		}}
	}`); st != http.StatusOK {
		t.Fatalf("create eql_fn_cov2 failed %d: %s", st, raw)
	}
	if st, _, raw := doHTTPCov2MemR69(t, h, http.MethodPost, "/eql_fn_cov2/_doc/1?refresh=true", `{
		"@timestamp":"2026-01-01T00:00:00Z",
		"event":{"category":"process"},
		"host":"web-1",
		"ip":"10.1.2.3",
		"tags":["alpha","beta"],
		"pid":5,
		"n":10,
		"nested_items":[{"k":"v1"}]
	}`); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index eql doc failed %d: %s", st, raw)
	}

	for _, eqlQ := range []string{
		`process where length(host) == 5 and length(tags) == 2 and startsWith(host, "web") and endsWith(host, "-1") and stringContains(host, "eb") and cidrMatch(ip, "10.0.0.0/8", null) and regex(host, "^web.*") and pid <= 10 and pid >= 1 and pid < 99 and host like "web*"`,
		`process where tags != "z" and tags == "alpha" and startsWith(tags, "al") and endsWith(tags, "ta") and stringContains(tags, "ph") and cidrMatch(tags, "192.168.0.0/16") == false and regex(tags, "^al.*") and length(missing) == null`,
		`process where startsWith(host, null) == false and endsWith(host, null) == false and stringContains(host, null) == false and cidrMatch(null, "10.0.0.0/8") == false and regex(host, null) == false`,
		`process where cidrMatch(ip, "bad-cidr")`,
		`process where regex(host, "[")`,
		`process where noSuchFn(host)`,
	} {
		_, _, _ = doHTTPCov2MemR69(t, h, http.MethodPost, "/eql_fn_cov2/_eql/search", `{"query":`+mustJSONStrCov2MemR69(eqlQ)+`}`)
	}

	// queryContainsScriptScoreR61Search & compileValidateQueryScriptScoreR61Search (round61_server_search.go L9288-9421)
	deepValid := `{
		"query": {
			"bool": {
				"must": [
					{
						"bool": {
							"should": [
								{
									"dis_max": {
										"queries": [
											{
												"constant_score": {
													"filter": {
														"boosting": {
															"positive": {
																"nested": {
																	"path": "nested_items",
																	"query": {
																		"script_score": {
																			"query": {"match_all": {}},
																			"script": {"source": "1.0"}
																		}
																	}
																}
															},
															"negative": {
																"function_score": {
																	"query": {"match_all": {}},
																	"functions": [{"script_score": {"script": {"source": "2.0"}}}]
																}
															},
															"negative_boost": 0.2
														}
													}
												}
											}
										]
									}
								}
							]
						}
					}
				],
				"filter": [{"match_all": {}}],
				"must_not": [{"match": {"host": "none"}}]
			}
		}
	}`
	if st, _, raw := doHTTPCov2MemR69(t, h, http.MethodPost, "/eql_fn_cov2/_search", deepValid); st != http.StatusOK {
		t.Fatalf("deepValid script_score failed %d: %s", st, raw)
	}
	for _, invalidWrap := range []string{
		`{"query":{"bool":{"must":[{"script_score":{"query":{"match_all":{}},"script":{"source":"(((bad"}}}]}}}`,
		`{"query":{"bool":{"filter":[{"script_score":{"query":{"match_all":{}},"script":{"source":"(((bad"}}}]}}}`,
		`{"query":{"bool":{"should":[{"script_score":{"query":{"match_all":{}},"script":{"source":"(((bad"}}}]}}}`,
		`{"query":{"bool":{"must_not":[{"script_score":{"query":{"match_all":{}},"script":{"source":"(((bad"}}}]}}}`,
		`{"query":{"constant_score":{"filter":{"script_score":{"query":{"match_all":{}},"script":{"source":"(((bad"}}}}}}`,
		`{"query":{"dis_max":{"queries":[{"script_score":{"query":{"match_all":{}},"script":{"source":"(((bad"}}}]}}}`,
		`{"query":{"boosting":{"positive":{"script_score":{"query":{"match_all":{}},"script":{"source":"(((bad"}}},"negative":{"match_all":{}},"negative_boost":0.2}}}`,
		`{"query":{"boosting":{"positive":{"match_all":{}},"negative":{"script_score":{"query":{"match_all":{}},"script":{"source":"(((bad"}}},"negative_boost":0.2}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"functions":[{"script_score":{"script":{"source":"(((bad"}}}]}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"script_score":{"script":{"source":"(((bad"}}}}}`,
	} {
		_, _, _ = doHTTPCov2MemR69(t, h, http.MethodPost, "/eql_fn_cov2/_validate/query", invalidWrap)
	}

	// evalSecurityDocQueryDSL & handleSecurityOIDC (round57_features.go L8512-8664)
	secDoc := map[string]any{"score": int64(10), "env": "prod", "tags": []any{"a", "b"}}
	for _, q := range []map[string]any{
		{"range": "bad"},
		{"range": map[string]any{"score": "bad"}},
		{"range": map[string]any{"score": map[string]any{"gt": 5, "gte": 10, "lt": 20, "lte": 10}}},
		{"range": map[string]any{"score": map[string]any{"gt": 99}}},
		{"bool": "bad"},
		{"bool": map[string]any{"must": "bad"}},
		{"bool": map[string]any{"must": []any{"bad"}}},
		{"bool": map[string]any{"must": map[string]any{"term": map[string]any{"env": "prod"}}, "filter": []any{map[string]any{"range": map[string]any{"score": map[string]any{"gte": 1}}}}, "must_not": []any{map[string]any{"term": map[string]any{"env": "dev"}}}, "should": []any{map[string]any{"term": map[string]any{"tags": "a"}}}, "minimum_should_match": 1}},
		{"bool": map[string]any{"should": []any{map[string]any{"term": map[string]any{"env": "dev"}}}, "minimum_should_match": 1}},
		{"unknown_dsl": map[string]any{}},
	} {
		_, _ = evalSecurityDocQueryDSL(secDoc, q)
	}
	_, _, _ = doHTTPCov2MemR69(t, h, http.MethodPost, "/_security/oidc/prepare", `{"realm":"oidc_r69","state":"st_r69","nonce":"nc_r69"}`)
	_, _, _ = doHTTPCov2MemR69(t, h, http.MethodGet, "/_security/oidc/prepare", ``)

	// features.go: handleExplainDoc L18500-18583 (script_score/function_score/min_score/post_filter/boost) & EOF search parsing (round61_tasks_ingest.go L869-918)
	for _, expBody := range []string{
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"0.5"},"min_score":5.0}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"functions":[{"weight":2.0}],"min_score":5.0}}}`,
		`{"min_score":99.0,"query":{"match_all":{}}}`,
		`{"query":{"match_all":{}},"post_filter":{"term":{"host":"missing"}}}`,
		`{"query":{"term":{"host":{"value":"web-1","boost":2.5}}}}`,
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0 / 0"}}}}`,
	} {
		_, _, _ = doHTTPCov2MemR69(t, h, http.MethodPost, "/eql_fn_cov2/_explain/1", expBody)
	}
	for _, badJSON := range []string{
		`{"query":{"totally_unknown_q":{}}}`,
		`{"query":{"match":`,
		`{"query":`,
		`{"a":1`,
	} {
		_, _, _ = doHTTPCov2MemR69(t, h, http.MethodPost, "/eql_fn_cov2/_search", badJSON)
	}

	// validateGeoGridQueryFieldsR64 recursion & field checks (round64_spatial_search_aggs.go L3392-3500)
	geoSchema := &schema.IndexSchema{
		IndexName: "geo_grid_val_r69",
		Fields: map[string]schema.FieldBinding{
			"ni":    {ESFieldPath: "ni", ESType: "keyword", NotIndexed: true},
			"ni_dv": {ESFieldPath: "ni_dv", ESType: "keyword", NotIndexed: true, DocValuesFalse: true},
			"txt":   {ESFieldPath: "txt", ESType: "text"},
			"loc":   {ESFieldPath: "loc", ESType: "geo_point"},
		},
	}
	for _, rawQ := range []string{
		`{"geo_grid":{"geohash":"u"}}`,
		`{"geo_grid":{"field":"loc"}}`,
		`{"geo_grid":{"field":"ni_dv","geohash":"u"}}`,
		`{"geo_grid":{"field":"txt","geohash":"u"}}`,
		`{"geo_shape":{"ni_dv":{"shape":{"type":"point","coordinates":[0,0]}}}}`,
		`{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}}`,
		`{"geo_shape":{"txt":{"shape":{"type":"point","coordinates":[0,0]}}}}`,
		`{"bool":{"must":[{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}}]}}`,
		`{"bool":{"filter":[{"geo_shape":{"txt":{"shape":{"type":"point","coordinates":[0,0]}}}}]}}`,
		`{"bool":{"should":[{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}}]}}`,
		`{"bool":{"must_not":[{"geo_shape":{"txt":{"shape":{"type":"point","coordinates":[0,0]}}}}]}}`,
		`{"constant_score":{"filter":{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}}}}`,
		`{"boosting":{"positive":{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}},"negative":{"geo_shape":{"loc":{"shape":{"type":"point","coordinates":[0,0]}}}},"negative_boost":0.2}}`,
		`{"boosting":{"positive":{"geo_shape":{"loc":{"shape":{"type":"point","coordinates":[0,0]}}}},"negative":{"geo_shape":{"txt":{"shape":{"type":"point","coordinates":[0,0]}}}},"negative_boost":0.2}}`,
		`{"dis_max":{"queries":[{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}}]}}`,
		`{"function_score":{"query":{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}}}}`,
		`{"function_score":{"query":{"geo_shape":{"loc":{"shape":{"type":"point","coordinates":[0,0]}}}},"functions":[{"filter":{"geo_shape":{"txt":{"shape":{"type":"point","coordinates":[0,0]}}}},"weight":1}]}}`,
		`{"nested":{"path":"p","query":{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}}}}`,
		`{"has_child":{"type":"c","query":{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}}}}`,
		`{"has_parent":{"parent_type":"p","query":{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}}}}`,
		`{"pinned":{"ids":["1"],"organic":{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}}}}`,
		`{"rule":{"organic":{"geo_shape":{"ni":{"shape":{"type":"point","coordinates":[0,0]}}}}}}`,
	} {
		var q esast.Query
		if err := json.Unmarshal([]byte(rawQ), &q); err == nil {
			_, _, _ = validateGeoGridQueryFieldsR64(geoSchema, &q)
		}
	}

	// sqlExprHasAggregate + evalSQLExprOnRow (round57_features.go L951-1031)
	colA := &sqlColExpr{name: "n"}
	sumEx := &sqlFuncExpr{name: "SUM", args: []sqlExpr{colA}}
	wrapFn := &sqlFuncExpr{name: "COALESCE", args: []sqlExpr{sumEx, &sqlLitExpr{val: 0}}}
	_ = sqlExprHasAggregate(nil)
	_ = sqlExprHasAggregate(wrapFn)
	_ = sqlExprHasAggregate(&sqlUnaryExpr{op: "-", sub: sumEx})
	_ = sqlExprHasAggregate(&sqlBinaryExpr{left: colA, op: "+", right: sumEx})
	_ = sqlExprHasAggregate(&sqlIsNullExpr{sub: sumEx})
	_ = sqlExprHasAggregate(&sqlInExpr{left: sumEx})
	_ = sqlExprHasAggregate(&sqlInExpr{left: colA, list: []sqlExpr{sumEx}})
	_ = sqlExprHasAggregate(&sqlBetweenExpr{val: colA, low: colA, high: sumEx})
	_ = sqlExprHasAggregate(&sqlLikeExpr{left: colA, pattern: sumEx})

	sqlRow := map[string]any{"n": int64(5), "f": float64(2.5), "b": true, "s": "abc"}
	_ = evalSQLExprOnRow(nil, sqlRow, nil)
	_ = evalSQLExprOnRow(&sqlUnaryExpr{op: "NOT", sub: &sqlLitExpr{val: nil}}, sqlRow, nil)
	_ = evalSQLExprOnRow(&sqlUnaryExpr{op: "NOT", sub: &sqlLitExpr{val: "notbool"}}, sqlRow, nil)
	_ = evalSQLExprOnRow(&sqlUnaryExpr{op: "NOT", sub: &sqlColExpr{name: "b"}}, sqlRow, nil)
	_ = evalSQLExprOnRow(&sqlUnaryExpr{op: "-", sub: &sqlColExpr{name: "n"}}, sqlRow, nil)
	_ = evalSQLExprOnRow(&sqlUnaryExpr{op: "-", sub: &sqlColExpr{name: "f"}}, sqlRow, nil)
	_ = evalSQLExprOnRow(&sqlUnaryExpr{op: "-", sub: &sqlColExpr{name: "s"}}, sqlRow, nil)
	_ = evalSQLExprOnRow(&sqlUnaryExpr{op: "+", sub: &sqlColExpr{name: "n"}}, sqlRow, nil)
	_ = evalSQLExprOnRow(&sqlIsNullExpr{sub: &sqlColExpr{name: "n"}, negate: true}, sqlRow, nil)
	_ = evalSQLExprOnRow(&sqlIsNullExpr{sub: &sqlColExpr{name: "missing"}, negate: false}, sqlRow, nil)
	_ = evalSQLExprOnRow(&sqlInExpr{left: &sqlColExpr{name: "missing"}}, sqlRow, nil)
}
