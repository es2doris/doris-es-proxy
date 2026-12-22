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
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r89CovCErrReader struct{}

func (r89CovCErrReader) Read([]byte) (int, error) {
	return 0, errors.New("simulated read error")
}

func (r89CovCErrReader) Close() error {
	return nil
}

func TestRound89CovC_AggsResponse(t *testing.T) {
	t.Parallel()

	t.Run("terms_order_signed_numeric_percentile_prop", func(t *testing.T) {
		t.Parallel()

		spec := &esast.TermsAggSpec{
			Field: "grp",
			Order: map[string]any{
				"pct.99.0": "asc",
			},
		}
		rows := []AggRow{
			{AggName: "g", BucketKey: "a", DocCount: 2},
			{AggName: "g", BucketKey: "b", DocCount: 2},
		}
		bucketsByAgg := map[string][]AggRow{
			"g": {
				{AggName: "g", BucketKey: "a", DocCount: 2},
				{AggName: "g", BucketKey: "b", DocCount: 2},
			},
			"g.pct.99.0": {
				{AggName: "g.pct.99.0", BucketKey: "a", DocCount: 1, Value: 50},
				{AggName: "g.pct.99.0", BucketKey: "b", DocCount: 1, Value: 10},
			},
		}
		out, _ := filterAndSortTermsRowsWithSubAggsIndexedR72(
			rows, spec, "g", "", bucketsByAgg, nil, nil, "idx", nil, nil,
		)
		if len(out) != 2 || out[0].BucketKey != "b" || out[1].BucketKey != "a" {
			t.Fatalf("expected ascending pct.99.0 order [b a], got %#v", out)
		}

		// Also exercise signed negative integer segment (e.g. "pct.-5.0").
		specNeg := &esast.TermsAggSpec{
			Field: "grp",
			Order: map[string]any{
				"pct.-5.0": "desc",
			},
		}
		outNeg, _ := filterAndSortTermsRowsWithSubAggsIndexedR72(
			rows, specNeg, "g", "", map[string][]AggRow{"g": rows}, nil, nil, "idx", nil, nil,
		)
		if len(outNeg) != 2 {
			t.Fatalf("expected 2 buckets for pct.-5.0 order, got %#v", outNeg)
		}
	})
}

func TestRound89CovC_Round63SearchAggsRuntime(t *testing.T) {
	t.Parallel()

	t.Run("index_open_closes_extra_ds_backing_index", func(t *testing.T) {
		t.Parallel()

		srv := NewServer("es_r89c_open", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })

		sc := &schema.IndexSchema{
			IndexName:  ".ds-r89c-open-000002",
			DorisDB:    "es_r89c_open",
			DorisTable: "ds_r89c_open_000002",
			Fields:     map[string]schema.FieldBinding{},
		}
		srv.mu.Lock()
		srv.indices[sc.IndexName] = sc
		srv.closedIndices[sc.IndexName] = true
		srv.dataStreams["r89c-open"] = map[string]any{
			"name": "r89c-open",
			"indices": []any{
				map[string]any{"index_name": ".ds-r89c-open-000001"},
				map[string]any{"index_name": sc.IndexName},
			},
		}
		srv.mu.Unlock()

		req := httptest.NewRequest(http.MethodPost, "/r89c-open/_open", nil)
		req.SetPathValue("index", "r89c-open")
		rec := httptest.NewRecorder()
		srv.handleIndexOpenR63(rec, req)

		srv.mu.RLock()
		stillClosed := srv.closedIndices[sc.IndexName]
		srv.mu.RUnlock()
		if stillClosed {
			t.Fatalf("expected extra backing index %q to be opened", sc.IndexName)
		}
	})

	t.Run("reindex_read_error_and_data_stream_non_create", func(t *testing.T) {
		t.Parallel()

		srv := NewServer("es_r89c_reindex", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })

		// Case 1: body read error.
		reqErr := httptest.NewRequest(http.MethodPost, "/_reindex", r89CovCErrReader{})
		recErr := httptest.NewRecorder()
		srv.handleReindexR63(recErr, reqErr)
		if recErr.Code < 400 {
			t.Fatalf("expected 4xx on reindex body read error, got %d %s", recErr.Code, recErr.Body.String())
		}

		// Case 2: destination is a data stream without op_type=create.
		srv.mu.Lock()
		srv.dataStreams["r89c-ds-dest"] = map[string]any{
			"name": "r89c-ds-dest",
			"indices": []any{
				map[string]any{"index_name": ".ds-r89c-ds-dest-000001"},
			},
		}
		srv.mu.Unlock()

		payload := `{"source":{"index":"r89c-src"},"dest":{"index":"r89c-ds-dest","op_type":"index"}}`
		reqDS := httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(payload))
		recDS := httptest.NewRecorder()
		srv.handleReindexR63(recDS, reqDS)
		if recDS.Code != http.StatusBadRequest || !strings.Contains(recDS.Body.String(), "op_type of create") {
			t.Fatalf("expected 400 op_type=create error for data stream reindex, got %d %s", recDS.Code, recDS.Body.String())
		}
	})

	t.Run("backfill_preserve_version_prune_error", func(t *testing.T) {
		t.Parallel()

		fb := &faultBackendR81CovCore{MemoryBackend: NewMemoryBackend(false)}
		srv := NewServer("es_r89c_bf", fb, transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		h := srv.Handler()

		putReq := httptest.NewRequest(http.MethodPut, "/r89c_bf", strings.NewReader(`{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`))
		putReq.Header.Set("Content-Type", "application/json")
		putRec := httptest.NewRecorder()
		h.ServeHTTP(putRec, putReq)
		if putRec.Code != http.StatusOK {
			t.Fatalf("create r89c_bf failed: %d %s", putRec.Code, putRec.Body.String())
		}

		srv.mu.Lock()
		sc := srv.indices["r89c_bf"]
		sc.TableKeyModel = "duplicate"
		srv.mu.Unlock()

		docReq := httptest.NewRequest(http.MethodPost, "/r89c_bf/_doc/1?refresh=true", strings.NewReader(`{"msg":"hello"}`))
		docReq.Header.Set("Content-Type", "application/json")
		docRec := httptest.NewRecorder()
		h.ServeHTTP(docRec, docReq)
		if docRec.Code != http.StatusCreated && docRec.Code != http.StatusOK {
			t.Fatalf("index doc failed: %d %s", docRec.Code, docRec.Body.String())
		}

		fb.mu.Lock()
		fb.failDeleteBefore = true
		fb.mu.Unlock()

		err := srv.backfillIndexSchemaPreserveVersionR63(t.Context(), "r89c_bf", sc)
		if err == nil {
			t.Fatalf("expected prune error from backfillIndexSchemaPreserveVersionR63")
		}
	})

	t.Run("keep_values_bucket_selector_null_single_value_map", func(t *testing.T) {
		t.Parallel()

		buckets := []map[string]any{
			{
				"key":       "k1",
				"doc_count": int64(2),
				"avg_x":     map[string]any{"value": nil},
			},
			{
				"key":       "k2",
				"doc_count": int64(3),
				"avg_x":     map[string]any{"value": float64(5)},
			},
		}
		subAggs := map[string]esast.AggSpec{
			"sel": {
				BucketSelector: &esast.BucketSelectorAggSpec{
					BucketsPath: map[string]string{"a": "avg_x"},
					GapPolicy:   "keep_values",
					Script:      "params.a == null || params.a > 2",
				},
			},
		}
		kept, err := validateAndApplyKeepValuesScriptPipelinesR63(buckets, subAggs)
		if err != nil {
			t.Fatalf("validateAndApplyKeepValuesScriptPipelinesR63 failed: %v", err)
		}
		if len(kept) != 2 {
			t.Fatalf("expected both buckets kept, got %d (%#v)", len(kept), kept)
		}
	})

	t.Run("highlight_trailing_punctuation_outside_tag", func(t *testing.T) {
		t.Parallel()

		re := regexp.MustCompile(`(?i)life`)
		frags := buildHighlightedSnippetsModeAwareWithFieldTypeR63(
			[]string{"good life."},
			re,
			"<em>", "</em>",
			false,
			100, 1, 0, -1,
			"unified",
			false,
		)
		if len(frags) != 1 || frags[0] != "good <em>life</em>." {
			t.Fatalf("expected trailing punctuation moved outside tag, got %#v", frags)
		}
	})

	t.Run("raw_body_deprecation_warnings_es7_client_es8_target", func(t *testing.T) {
		t.Parallel()

		srv := NewServer("es_r89c_dep", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: false})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		srv.SetTargetESVersion("8.15.0")

		req := httptest.NewRequest(http.MethodPost, "/idx/_search", nil)
		req.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=7")
		rec := httptest.NewRecorder()
		body := []byte(`{"query":{"common":{"msg":{"query":"hi"}}},"cutoff_frequency":0.1}`)
		emitRawBodyDeprecationWarningsR63(rec, srv, req, body)
		if warnings := rec.Header().Values("Warning"); len(warnings) != 0 {
			t.Fatalf("expected no ES7 common/cutoff warnings when target is 8.x, got %v", warnings)
		}
	})

	t.Run("extract_include_unmapped_and_top_hits_invalid_json", func(t *testing.T) {
		t.Parallel()

		if got := extractIncludeUnmappedPatternsR63([]byte(`{"include_unmapped":`)); got != nil {
			t.Fatalf("expected nil on malformed include_unmapped json, got %#v", got)
		}
		if got := extractIncludeUnmappedPatternsR63([]byte(`{"include_unmapped":true,"fields":"not_a_list"}`)); got != nil {
			t.Fatalf("expected nil on non-array fields, got %#v", got)
		}
		flags := extractTopHitsFlagsFromScopeR63(&activeSearchScope{rawBody: []byte(`{"top_hits":`)})
		if flags.version || flags.seqNoPrimaryTerm || flags.explain {
			t.Fatalf("expected zero flags on malformed top_hits json, got %+v", flags)
		}
	})

	t.Run("pre_normalize_nested_aggs_negative_sigma", func(t *testing.T) {
		t.Parallel()

		body := []byte(`{"aggs":{"outer":{"terms":{"field":"k"},"aggs":{"bad":{"extended_stats":{"field":"v","sigma":-1}}}}}}`)
		_, st, et, er := preNormalizeSearchBodyR63(body, true)
		if st != http.StatusBadRequest || et != "illegal_argument_exception" || !strings.Contains(er, "sigma") {
			t.Fatalf("expected 400 negative sigma error, got (%d, %q, %q)", st, et, er)
		}
	})

	t.Run("collect_percolate_nil_and_empty_slots", func(t *testing.T) {
		t.Parallel()

		q := &esast.Query{
			Percolate: &esast.PercolateQuery{
				Field:     "query",
				Documents: []map[string]any{{"msg": "hello"}},
			},
		}
		if got := collectPercolateMultiDocMatchedQueriesMapR63(nil, map[string]any{"msg": "hello"}, q); got != nil {
			t.Fatalf("expected nil matched queries without indexed percolator rules, got %#v", got)
		}
	})

	t.Run("weighted_avg_multi_weight_fallback_schema", func(t *testing.T) {
		t.Parallel()

		aggs := map[string]esast.AggSpec{
			"wa": {
				WeightedAvg: &esast.WeightedAvgAggSpec{
					Value:  esast.WeightedAvgFieldSpec{Field: "v"},
					Weight: esast.WeightedAvgFieldSpec{Field: "w"},
				},
			},
		}
		hits := []HitRow{
			{Index: "unmapped_idx", ID: "1", Source: json.RawMessage(`{"v":10,"w":[1,2]}`)},
		}
		fallback := &schema.IndexSchema{
			IndexName: "fallback_idx",
			Fields: map[string]schema.FieldBinding{
				"w": {ESFieldPath: "w", SourceJSONPath: []string{"w"}, ESType: "double"},
			},
		}
		err := checkWeightedAvgMultiWeightOnDocsR63(aggs, hits, map[string]*schema.IndexSchema{}, fallback)
		if err == nil || !strings.Contains(err.Error(), "multiple weights") {
			t.Fatalf("expected multiple weights error via fallback schema, got %v", err)
		}
	})

	t.Run("restore_random_sampler_prob_one_in_aggregations", func(t *testing.T) {
		t.Parallel()

		sentinel := randomSamplerProbOneSentinelR63
		aggs := map[string]esast.AggSpec{
			"outer": {
				Aggregations: map[string]esast.AggSpec{
					"rs": {
						RandomSampler: &esast.RandomSamplerAggSpec{Probability: &sentinel},
					},
				},
			},
		}
		restoreRandomSamplerProbOneR63(aggs)
		got := aggs["outer"].Aggregations["rs"].RandomSampler.Probability
		if got == nil || *got != 1.0 {
			t.Fatalf("expected restored probability 1.0, got %v", got)
		}
	})

	t.Run("extract_top_hits_source_metric_non_source_tail", func(t *testing.T) {
		t.Parallel()

		subMap := map[string]any{
			"hits": map[string]any{
				"hits": []map[string]any{
					{"_source": map[string]any{"x": float64(7)}},
				},
			},
		}
		if _, ok := extractTopHitsSourceMetricR63(subMap, []string{"other", "x"}); ok {
			t.Fatalf("expected false for tail not starting with _source")
		}
	})

	t.Run("eval_multi_index_script_fields_all_failing_dedups_index", func(t *testing.T) {
		t.Parallel()

		srv := NewServer("es_r89c_sf", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })

		sc := &schema.IndexSchema{
			IndexName: "idx_bad",
			Fields:    map[string]schema.FieldBinding{},
		}
		req := &esast.SearchRequest{
			ScriptFields: map[string]any{
				"boom": map[string]any{
					"script": map[string]any{"source": "throw new Exception('boom');"},
				},
			},
		}
		hits := []HitRow{
			{Index: "idx_bad", ID: "1", Source: json.RawMessage(`{"a":1}`)},
			{Index: "idx_bad", ID: "2", Source: json.RawMessage(`{"a":2}`)},
		}
		httpReq := httptest.NewRequest(http.MethodPost, "/idx_bad,idx_other/_search", nil)
		_, _, _, _, fatalSt, _ := evalMultiIndexScriptFieldsWithPartialFailuresR63(
			srv, httpReq, []string{"idx_bad", "idx_other"}, "idx_bad", hits,
			map[string]*schema.IndexSchema{"idx_bad": sc}, req,
		)
		if fatalSt == 0 {
			t.Fatalf("expected fatal status when all hits fail script field eval")
		}
	})
}

func TestRound89CovC_Round62SearchAggsEval(t *testing.T) {
	t.Parallel()

	t.Run("significant_text_annotated_text_empty_segments", func(t *testing.T) {
		t.Parallel()

		sc := &schema.IndexSchema{
			IndexName: "r89c_ann",
			Fields: map[string]schema.FieldBinding{
				"note": {ESFieldPath: "note", SourceJSONPath: []string{"note"}, ESType: "annotated_text"},
			},
		}
		docs := []runtimeMatchedDoc{
			{
				hit: HitRow{ID: "1", Schema: sc},
				doc: map[string]any{"note": ""},
			},
		}
		var out []AggRow
		spec := esast.AggSpec{
			SignificantText: &esast.SignificantTextAggSpec{Field: "note"},
		}
		emitRuntimeSignificantTextAggRowsR62Search("st", "", spec, docs, docs, &out, sc)
		for _, r := range out {
			if r.BucketKey != "__SIG_BG_COUNT__" {
				t.Fatalf("expected no term buckets for empty annotated_text, got %#v", out)
			}
		}
	})

	t.Run("detect_lookup_query_kind_nested_clause", func(t *testing.T) {
		t.Parallel()

		q := &esast.Query{
			Bool: &esast.BoolQuery{
				Must: []esast.Query{
					{Exists: &esast.ExistsQuery{Field: "lookup_f"}},
				},
			},
		}
		f, kind := detectLookupQueryKindR62Search(q, map[string]bool{"lookup_f": true})
		if f != "lookup_f" || kind != "match" {
			t.Fatalf("expected (lookup_f, match), got (%q, %q)", f, kind)
		}
	})

	t.Run("validate_search_limits_composite_and_sig_text", func(t *testing.T) {
		t.Parallel()

		srv := NewServer("es_r89c_val", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })

		reqComp := &esast.SearchRequest{
			Aggs: map[string]esast.AggSpec{
				"c": {
					Composite: &esast.CompositeAggSpec{
						Sources: []map[string]esast.AggSpec{
							{"t": {Terms: &esast.TermsAggSpec{Field: "f", MissingOrder: "first", MissingBucket: false}}},
						},
					},
				},
			},
		}
		st, et, er := srv.validateSearchLimitsAndParamsR62Search(t.Context(), nil, reqComp, nil, nil, false)
		if st != http.StatusBadRequest || et != "illegal_argument_exception" || !strings.Contains(er, "missingOrder") {
			t.Fatalf("expected composite missingOrder error, got (%d, %q, %q)", st, et, er)
		}

		srv.SetTargetESVersion("8.15.0")
		reqST := &esast.SearchRequest{
			Aggs: map[string]esast.AggSpec{
				"st": {SignificantText: &esast.SignificantTextAggSpec{Field: ""}},
			},
		}
		st, et, _ = srv.validateSearchLimitsAndParamsR62Search(t.Context(), nil, reqST, nil, nil, false)
		if st != http.StatusBadRequest || et != "parsing_exception" {
			t.Fatalf("expected significant_text empty field error, got (%d, %q)", st, et)
		}
	})

	t.Run("validate_removed_es8_constructs_nested_and_extract_int_string", func(t *testing.T) {
		t.Parallel()

		commonQ := esast.Query{Common: map[string]esast.CommonTermsEntry{"body": {}}}

		for name, req := range map[string]*esast.SearchRequest{
			"boosting_positive": {
				Query: &esast.Query{
					Boosting: &esast.BoostingQuery{Positive: commonQ},
				},
			},
			"function_score_query": {
				Query: &esast.Query{
					FunctionScore: &esast.FunctionScoreQuery{Query: &commonQ},
				},
			},
			"agg_filter": {
				Aggs: map[string]esast.AggSpec{
					"f": {Filter: &commonQ},
				},
			},
		} {
			st, et, _ := validateRemovedES8SearchConstructsR65(req)
			if st != http.StatusBadRequest || et != "parsing_exception" {
				t.Fatalf("%s: expected 400 parsing_exception, got (%d, %q)", name, st, et)
			}
		}

		if n, ok := extractIntSettingR62Search(map[string]any{"k": "42"}, "k"); !ok || n != 42 {
			t.Fatalf("extractIntSettingR62Search string int = (%d, %v), want (42, true)", n, ok)
		}
	})

	t.Run("enrich_search_profile_and_profile_agg_class", func(t *testing.T) {
		t.Parallel()

		srv := NewServer("es_r89c_prof", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		srv.SetTargetESVersion("8.15.0")
		srv.mu.Lock()
		srv.clusterTransientSettings = map[string]any{
			"search.aggs.rewrite_to_filter_by_filter": true,
		}
		srv.mu.Unlock()

		sc := &schema.IndexSchema{
			IndexName: "r89c_prof",
			Fields: map[string]schema.FieldBinding{
				"str_col": {ESFieldPath: "str_col", DorisType: schema.DorisVarchar},
				"num_col": {ESFieldPath: "num_col", DorisType: schema.DorisBigInt},
			},
		}
		zero := 0
		req := &esast.SearchRequest{
			Size: &zero,
			Aggs: map[string]esast.AggSpec{
				"by_tag":   {Terms: &esast.TermsAggSpec{Field: "tag"}},
				"card_str": {Cardinality: &esast.MetricAggSpec{Field: "str_col", ExecutionHint: "segment_ordinals"}},
			},
		}
		hits := []HitRow{
			{ID: "1", Source: json.RawMessage(`{"tag":"alpha"}`)},
			{ID: "2", Source: json.RawMessage(`{"tag":"beta"}`)},
		}
		payload := map[string]any{
			"shards": []map[string]any{
				{"id": "[r89c_prof][0]", "aggregations": []map[string]any{}},
			},
		}
		enriched := enrichSearchProfilePayloadR62Search(srv, payload, sc, req, map[string]any{}, 2, hits)
		shards, _ := enriched["shards"].([]map[string]any)
		if len(shards) != 1 {
			t.Fatalf("expected 1 shard profile, got %#v", enriched)
		}
		if got := profileAggClassR62Search(esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "num_col"}}, nil, sc, true, true, false); got != "NumericTermsAggregator" {
			t.Fatalf("expected NumericTermsAggregator for DorisBigInt, got %q", got)
		}
	})

	t.Run("significant_text_profile_debug_annotated_and_parent_keyword", func(t *testing.T) {
		t.Parallel()

		// Case 1: annotated_text empty + parent cat.keyword with base SourceJSONPath.
		scWithPath := &schema.IndexSchema{
			IndexName: "r89c_st1",
			Fields: map[string]schema.FieldBinding{
				"note": {ESFieldPath: "note", SourceJSONPath: []string{"note"}, ESType: "annotated_text"},
				"cat":  {ESFieldPath: "cat", SourceJSONPath: []string{"nested", "cat"}, ESType: "keyword"},
			},
		}
		parentSpec := &esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "cat.keyword"}}
		parentOut := map[string]any{
			"buckets": []map[string]any{{"key": "a", "doc_count": int64(1)}},
		}
		dbg1 := computeSignificantTextProfileDebugR66(
			nil, scWithPath,
			&esast.SignificantTextAggSpec{Field: "note"},
			[]HitRow{{ID: "1", Schema: scWithPath, Source: json.RawMessage(`{"note":"","nested":{"cat":"a"}}`)}},
			parentSpec, parentOut, 0,
		)
		if dbg1["extract_ns"].(int64) < 1 || dbg1["collect_analyzed_ns"].(int64) < 1 {
			t.Fatalf("expected positive ns floors, got %#v", dbg1)
		}

		// Case 2: parent cat.keyword without SourceJSONPath on base binding.
		scNoPath := &schema.IndexSchema{
			IndexName: "r89c_st2",
			Fields: map[string]schema.FieldBinding{
				"note": {ESFieldPath: "note", ESType: "text"},
				"cat":  {ESFieldPath: "cat", ESType: "keyword"},
			},
		}
		dbg2 := computeSignificantTextProfileDebugR66(
			nil, scNoPath,
			&esast.SignificantTextAggSpec{Field: "note"},
			[]HitRow{{ID: "1", Schema: scNoPath, Source: json.RawMessage(`{"note":"hello","cat":"a"}`)}},
			parentSpec, parentOut, 0,
		)
		if got := dbg2["total_buckets"].(int); got != 1 {
			t.Fatalf("expected total_buckets=1 for cat.keyword parent, got %d (%#v)", got, dbg2)
		}
	})
}

func TestRound89CovC_Round64SpatialSearchAggs(t *testing.T) {
	t.Parallel()

	t.Run("nil_guards_and_empty_inputs", func(t *testing.T) {
		t.Parallel()

		var out []AggRow
		emitRuntimeTimeSeriesAggRowsR64("ts", "", esast.AggSpec{}, nil, &out, nil)
		if len(out) != 0 {
			t.Fatalf("expected no rows for nil TimeSeries agg, got %#v", out)
		}
		if evalDocGeoBoundingBoxQueryR64(nil, nil, nil) {
			t.Fatalf("expected false for nil geo_bounding_box")
		}
		if evalDocGeoBoundingBoxQueryR64(nil, map[string]any{}, &esast.GeoBoundingBoxQuery{Field: "loc"}) {
			t.Fatalf("expected false for missing geo_bounding_box field")
		}
		if queryNeedsRuntimeSpatialEvalR64(&esast.Query{GeoBoundingBox: &esast.GeoBoundingBoxQuery{Field: "loc"}}, nil) {
			t.Fatalf("expected false for geo_bounding_box with nil schema")
		}
		if !isPureMatchAllQueryR64(nil) {
			t.Fatalf("expected true for isPureMatchAllQueryR64(nil)")
		}
		if searchReqNeedsSpatialEvalR64(nil, nil, nil, nil) {
			t.Fatalf("expected false for nil SearchRequest")
		}
		if got := recomputeMultiIndexSpatialAggsR64(nil, nil, nil, nil, []AggRow{{AggName: "keep"}}); len(got) != 1 {
			t.Fatalf("expected unchanged aggRows for empty aggs, got %#v", got)
		}
		if isFieldUnindexedInSchemasR64("", nil, nil) {
			t.Fatalf("expected false for empty field name")
		}
		if isFieldUnindexedInSchemasR64("x", map[string]*schema.IndexSchema{"a": nil}, nil) {
			t.Fatalf("expected false for nil schema entry")
		}
	})

	t.Run("geo_shape_within_outside_polygon", func(t *testing.T) {
		t.Parallel()

		gs := &esast.GeoShapeQuery{
			Field:    "loc",
			Relation: "WITHIN",
			Shape: map[string]any{
				"type": "polygon",
				"coordinates": []any{
					[]any{
						[]any{0.0, 0.0},
						[]any{1.0, 0.0},
						[]any{1.0, 1.0},
						[]any{0.0, 1.0},
						[]any{0.0, 0.0},
					},
				},
			},
		}
		doc := map[string]any{"loc": map[string]any{"type": "point", "coordinates": []any{5.0, 5.0}}}
		if evalDocGeoShapeQueryR64(nil, doc, gs) {
			t.Fatalf("expected point outside polygon to fail WITHIN")
		}
	})

	t.Run("spatial_fallback_exists_filter_and_should", func(t *testing.T) {
		t.Parallel()

		sc := &schema.IndexSchema{
			IndexName: "r89c_sp",
			Fields: map[string]schema.FieldBinding{
				"shape": {ESFieldPath: "shape", SourceJSONPath: []string{"shape"}, ESType: "geo_shape"},
			},
		}
		if evalDocWithSpatialFallbackWithServerR77(nil, sc, map[string]any{}, &esast.Query{Exists: &esast.ExistsQuery{Field: "shape"}}) {
			t.Fatalf("expected false for missing geo_shape exists")
		}
		bboxMiss := esast.Query{
			GeoBoundingBox: &esast.GeoBoundingBoxQuery{Field: "shape", Top: 1, Left: 0, Bottom: 0, Right: 1},
		}
		doc := map[string]any{"shape": map[string]any{"type": "point", "coordinates": []any{10.0, 10.0}}}
		if evalDocWithSpatialFallbackWithServerR77(nil, sc, doc, &esast.Query{Bool: &esast.BoolQuery{Filter: []esast.Query{bboxMiss}}}) {
			t.Fatalf("expected false for failing bool.filter spatial clause")
		}
		if evalDocWithSpatialFallbackWithServerR77(nil, sc, doc, &esast.Query{Bool: &esast.BoolQuery{Should: []esast.Query{bboxMiss}}}) {
			t.Fatalf("expected false for failing bool.should spatial clause")
		}
	})

	t.Run("validate_geo_grid_rule_organic_and_counted_terms_subaggs", func(t *testing.T) {
		t.Parallel()

		st, et, _ := validateGeoGridQueryFieldsR64(nil, &esast.Query{
			Rule: &esast.RuleQuerySpec{
				Organic: &esast.Query{
					GeoGrid: &esast.GeoGridQuery{Field: "", Geohash: "u4p"},
				},
			},
		})
		if st != http.StatusBadRequest || et != "parsing_exception" {
			t.Fatalf("expected 400 parsing_exception for rule.organic invalid geo_grid, got (%d, %q)", st, et)
		}

		var outNil []AggRow
		emitRuntimeCountedTermsAggRowsR64("ct", "", esast.AggSpec{}, nil, &outNil, nil)
		if len(outNil) != 0 {
			t.Fatalf("expected no rows for nil CountedTerms")
		}

		sc := &schema.IndexSchema{
			IndexName: "r89c_ct",
			Fields: map[string]schema.FieldBinding{
				"k": {ESFieldPath: "k", SourceJSONPath: []string{"k"}, ESType: "keyword"},
				"v": {ESFieldPath: "v", SourceJSONPath: []string{"v"}, ESType: "double"},
			},
		}
		docs := []runtimeMatchedDoc{
			{hit: HitRow{ID: "1", Schema: sc}, doc: map[string]any{"k": "a", "v": float64(3)}},
		}
		var outSub []AggRow
		emitRuntimeCountedTermsAggRowsR64("ct", "", esast.AggSpec{
			CountedTerms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"s": {Sum: &esast.MetricAggSpec{Field: "v"}},
			},
		}, docs, &outSub, sc)
		if len(outSub) < 2 {
			t.Fatalf("expected bucket + sub-agg rows for counted_terms, got %#v", outSub)
		}
	})

	t.Run("spatial_subtree_and_zero_index_terms_helpers", func(t *testing.T) {
		t.Parallel()

		if !aggSpecHasSpatialSubtreeR64(esast.AggSpec{
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs:  map[string]esast.AggSpec{"gb": {GeoBounds: &esast.GeoBoundsAggSpec{}}},
		}) {
			t.Fatalf("expected aggSpecHasSpatialSubtreeR64=true for nested geo_bounds")
		}

		zero := 0
		if !aggsHaveIndexTermsMinDocCountZeroR64(map[string]esast.AggSpec{
			"outer": {
				Terms: &esast.TermsAggSpec{Field: "k"},
				Aggs: map[string]esast.AggSpec{
					"by_idx": {Terms: &esast.TermsAggSpec{Field: "_index", MinDocCount: &zero}},
				},
			},
		}) {
			t.Fatalf("expected aggsHaveIndexTermsMinDocCountZeroR64=true for nested _index terms")
		}

		got := injectZeroIndexTermsAggRowsR64(
			"parent",
			map[string]esast.AggSpec{
				"by_idx": {Terms: &esast.TermsAggSpec{Field: "_index", MinDocCount: &zero}},
			},
			[]string{"i1"},
			map[string]bool{"i1": true},
			nil,
		)
		if len(got) != 0 {
			t.Fatalf("expected no zero _index injection when prefix != \"\", got %#v", got)
		}
	})
}
