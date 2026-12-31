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
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r98w2aNewServer(t *testing.T) (*Server, *MemoryBackend) {
	t.Helper()
	be := NewMemoryBackend(false)
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		tsdbTombstoneMuR63.Lock()
		delete(tsdbTombstonesBySrvR63, srv)
		tsdbTombstoneMuR63.Unlock()
	})
	return srv, be
}

func r98w2aDo(srv *Server, method, target, body string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func r98w2aDoAuth(srv *Server, method, target, body, user, pass string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.SetBasicAuth(user, pass)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// --- round58_features.go ---

type r98w2aErrSearchBackend struct {
	*MemoryBackend
	queryHitsErr error
}

func (b *r98w2aErrSearchBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.queryHitsErr != nil {
		return nil, b.queryHitsErr
	}
	return b.MemoryBackend.QueryHits(ctx, sql)
}

func TestRound98CovW2A_R58_PITAndScrollAndTemplates(t *testing.T) {
	srv, _ := r98w2aNewServer(t)

	// Create and close an index, then try to open PIT -> L559-562 (index_closed_exception)
	if rec := r98w2aDo(srv, http.MethodPut, "/r98w2a_closed_pit", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("create index: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDo(srv, http.MethodPost, "/r98w2a_closed_pit/_close", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("close index: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDo(srv, http.MethodPost, "/r98w2a_closed_pit/_pit?keep_alive=1m", ``); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on closed PIT, got %d %s", rec.Code, rec.Body.String())
	}

	// Sweep scroll invalidatedScrollSessions > 512 with all active -> L787-789
	srv.mu.Lock()
	srv.scrollContexts = make(map[string]*scrollContextEntry, 520)
	srv.invalidatedScrollSessions = make(map[string]bool, 520)
	future := time.Now().UTC().Add(10 * time.Minute)
	for i := 0; i < 520; i++ {
		sid := fmt.Sprintf("sid-%d", i)
		srv.scrollContexts[fmt.Sprintf("tok-%d", i)] = &scrollContextEntry{
			SessionID: sid,
			ExpiresAt: future,
		}
		srv.invalidatedScrollSessions[sid] = true
	}
	srv.sweepScrollStoreLockedR62Admin(time.Now().UTC())
	if len(srv.invalidatedScrollSessions) != 0 {
		t.Fatalf("expected invalidatedScrollSessions reset, got %d", len(srv.invalidatedScrollSessions))
	}
	srv.mu.Unlock()

	// marshalTemplatePreservingEmptyMaps error path -> L918-920
	badTpl := esast.IndexTemplateRequest{
		IndexPatterns: []string{"r98-*"},
		Meta:          map[string]any{"bad": math.NaN()},
	}
	if _, err := marshalTemplatePreservingEmptyMaps(badTpl); err == nil {
		t.Fatalf("expected marshal error for NaN in Meta")
	}

	// Composable template overlap loop skipping exclusion pattern p2 -> L1443-1444
	tplWithExcl := `{"index_patterns":["-r98ov-skip-*","r98ov-*"],"priority":10,"template":{"settings":{"number_of_shards":1}}}`
	if rec := r98w2aDo(srv, http.MethodPut, "/_index_template/r98ov_a", tplWithExcl); rec.Code != http.StatusOK {
		t.Fatalf("put r98ov_a: %d %s", rec.Code, rec.Body.String())
	}
	tplOverlap := `{"index_patterns":["r98ov-foo-*"],"priority":10,"template":{"settings":{"number_of_shards":1}}}`
	if rec := r98w2aDo(srv, http.MethodPut, "/_index_template/r98ov_b", tplOverlap); rec.Code != http.StatusConflict && rec.Code != http.StatusBadRequest {
		t.Fatalf("expected conflict/bad_request for overlapping template, got %d %s", rec.Code, rec.Body.String())
	}

	// Builtin stack template with non-nil lifecycle (.kibana-reporting) -> L1510-1512 & L1544-1546
	if rec := r98w2aDo(srv, http.MethodGet, "/_index_template/.kibana-reporting", ``); rec.Code != http.StatusOK {
		t.Fatalf("get .kibana-reporting template: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDo(srv, http.MethodGet, "/_index_template/.kibana-reporting,r98ov_a", ``); rec.Code != http.StatusOK {
		t.Fatalf("get multi template with .kibana-reporting: %d %s", rec.Code, rec.Body.String())
	}

	// matchingTemplateFullConfigLocked tie-breaking on equal priority/order -> L1726 & L1758
	if rec := r98w2aDo(srv, http.MethodPut, "/_index_template/r98tie_b", `{"index_patterns":["r98tie-*"],"priority":5}`); rec.Code != http.StatusOK {
		t.Fatalf("put r98tie_b: %d %s", rec.Code, rec.Body.String())
	}
	prio5 := 5
	ord3 := 3
	srv.mu.Lock()
	srv.templates["r98tie_a"] = esast.IndexTemplateRequest{
		IndexPatterns: []string{"r98tie-*"},
		Priority:      &prio5,
	}
	srv.legacyTemplates["r98leg_b"] = esast.IndexTemplateRequest{
		IndexPatterns: []string{"r98legonly-*"},
		Order:         &ord3,
	}
	srv.legacyTemplates["r98leg_a"] = esast.IndexTemplateRequest{
		IndexPatterns: []string{"r98legonly-*"},
		Order:         &ord3,
	}
	srv.mu.Unlock()
	srv.mu.RLock()
	_, _, _, _, _, _, _, _ = srv.matchingTemplateFullConfigLocked("r98tie-1")
	_, _, _, _, _, _, _, _ = srv.matchingTemplateFullConfigLocked("r98legonly-1")
	srv.mu.RUnlock()

	// prepareAutoCreateTargetRound58 with builtin APM template + nil dataStreams map -> L1780-1782 & L1819-1821
	srv.mu.Lock()
	srv.dataStreams = nil
	srv.mu.Unlock()
	if st, et, er := srv.prepareAutoCreateTargetRound58(context.Background(), "traces-apm-default", true); st != 0 || et != "" {
		t.Fatalf("prepareAutoCreateTargetRound58 APM: %d %s %s", st, et, er)
	}

	// isDataStreamOrBackingIndexLocked matching non-.ds- backing index -> L2234-2236
	srv.mu.Lock()
	srv.dataStreams["r98-ds"] = map[string]any{
		"name": "r98-ds",
		"indices": []any{
			map[string]any{"index_name": "custom-backing-r98"},
		},
	}
	if !srv.isDataStreamOrBackingIndexLocked("custom-backing-r98") {
		srv.mu.Unlock()
		t.Fatalf("expected backing index to match data stream")
	}
	srv.mu.Unlock()
}

func TestRound98CovW2A_R58_CatDissectRerouteRollupTransform(t *testing.T) {
	srv, _ := r98w2aNewServer(t)

	// resolveCatColumnToken wildcard tie-break & cross-prefix -> L2698-2700
	known := map[string]bool{
		"a.foo": true,
		"b.bar": true,
		"a.bar": true,
		"a.baz": true,
	}
	cols, ok := resolveCatColumnToken("*", []string{"a.foo", "b.bar"}, known)
	if !ok || len(cols) != 4 {
		t.Fatalf("resolveCatColumnToken wildcard: ok=%v cols=%v", ok, cols)
	}

	// writeCatResponseWithHelpCols: empty resolvedCols ("min" on pool_size table) -> L2960-2961
	reqMin := httptest.NewRequest(http.MethodGet, "/_cat/thread_pool?h=min,pool_size", nil)
	recMin := httptest.NewRecorder()
	writeCatResponseWithHelpCols(recMin, reqMin, []string{"pool_size"}, []string{"pool_size"}, []map[string]any{{"pool_size": 4}})
	if recMin.Code != http.StatusOK {
		t.Fatalf("cat min skip: %d %s", recMin.Code, recMin.Body.String())
	}

	// writeCatResponseWithHelpCols: sort tie returning false -> L3028
	reqSort := httptest.NewRequest(http.MethodGet, "/_cat/indices?s=index:asc", nil)
	recSort := httptest.NewRecorder()
	writeCatResponseWithHelpCols(recSort, reqSort, []string{"index"}, []string{"index"}, []map[string]any{{"index": "same"}, {"index": "same"}})
	if recSort.Code != http.StatusOK {
		t.Fatalf("cat sort tie: %d %s", recSort.Code, recSort.Body.String())
	}

	// validateDissectPatternGrammar: unclosed token in trailing literal -> L3267-3269
	if err := validateDissectPatternGrammar("%{a} %{b"); err == nil {
		t.Fatalf("expected error for unclosed dissect token")
	}

	// executeRerouteProcessorRound58: mustache template string -> L3470-3472
	doc := map[string]any{"env": "prod", "svc": "api"}
	if _, err := executeRerouteProcessorRound58(doc, map[string]any{"dataset": "{{env}}-{{svc}}", "namespace": "default"}); err != nil {
		t.Fatalf("reroute mustache dataset: %v", err)
	}

	// executeRerouteProcessorRound58: oversized template expansion inside doc field -> L3507-3509
	docBadTpl := map[string]any{
		"data_stream": map[string]any{"dataset": strings.Repeat("{{big}}", 5)},
		"big":         strings.Repeat("x", 1<<20),
	}
	if _, err := executeRerouteProcessorRound58(docBadTpl, map[string]any{}); err == nil {
		t.Fatalf("expected error for oversized template in docPath")
	}

	// bucketDateMillis with invalid/zero interval -> L3869-3871
	if got := bucketDateMillis(1_700_000_000_000, map[string]any{"fixed_interval": "0ms"}); got == "" {
		t.Fatalf("expected non-empty bucketDateMillis")
	}

	// computeTransformMetricAgg with nil value inside slice & non-date string -> L4255-4256, L4263-4265
	_ = computeTransformMetricAgg(
		[]map[string]any{{"ts": []any{nil}}, {"ts": "not-a-date"}},
		map[string]any{"min": map[string]any{"field": "ts"}},
	)

	// floorRollupDateMillisR65 & nextRollupDateBucketMillisR65 with invalid/zero interval -> L5402-5404, L5433-5435
	_ = floorRollupDateMillisR65(1_700_000_000_000, map[string]any{"fixed_interval": "0ms"}, time.UTC)
	_ = nextRollupDateBucketMillisR65(1_700_000_000_000, map[string]any{"fixed_interval": "0ms"}, time.UTC)

	// selectSingleRollupJobDocsR65 covering cand.covers != best.covers (sorted: a_uncovered < z_covered) -> L5317-5319
	rollupDocs := []map[string]any{
		{
			"_rollup_job_id": "a_uncovered",
			"rollup": map[string]any{
				"id": "a_uncovered",
				"config": map[string]any{
					"id":            "a_uncovered",
					"index_pattern": "logs-*",
					"rollup_index":  "r_uncovered",
					"groups": map[string]any{
						"date_histogram": map[string]any{"field": "@timestamp", "calendar_interval": "1h"},
					},
					"metrics": []any{
						map[string]any{"field": "bytes", "metrics": []any{"sum"}},
					},
				},
			},
		},
		{
			"_rollup_job_id": "z_covered",
			"rollup": map[string]any{
				"id": "z_covered",
				"config": map[string]any{
					"id":            "z_covered",
					"index_pattern": "logs-*",
					"rollup_index":  "r_covered",
					"groups": map[string]any{
						"date_histogram": map[string]any{"field": "@timestamp", "calendar_interval": "1h"},
						"terms":          map[string]any{"fields": []any{"host"}},
					},
					"metrics": []any{
						map[string]any{"field": "bytes", "metrics": []any{"sum"}},
					},
				},
			},
		},
	}
	_ = srv.selectSingleRollupJobDocsR65(rollupDocs, nil, map[string]esast.AggSpec{
		"by_host": {Terms: &esast.TermsAggSpec{Field: "host"}},
	})

	// executeTransformStartRound58 with pipeline clearing _index / _id and rerouting to invalid index -> L4495-4510
	if rec := r98w2aDo(srv, http.MethodPut, "/r98w2a_tx_src/_doc/1", `{"host":"a","val":10}`); rec.Code != http.StatusCreated {
		t.Fatalf("index tx src: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDo(srv, http.MethodPut, "/_ingest/pipeline/r98w2a_tx_pipe", `{
		"processors": [
			{"set": {"field": "_index", "value": ""}},
			{"set": {"field": "_id", "value": ""}}
		]
	}`); rec.Code != http.StatusOK {
		t.Fatalf("put tx pipe: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDo(srv, http.MethodPut, "/_transform/r98w2a_tx1", `{
		"source": {"index": "r98w2a_tx_src"},
		"dest": {"index": "r98w2a_tx_dest", "pipeline": "r98w2a_tx_pipe"},
		"pivot": {
			"group_by": {"host": {"terms": {"field": "host"}}},
			"aggregations": {"sum_val": {"sum": {"field": "val"}}}
		}
	}`); rec.Code != http.StatusOK {
		t.Fatalf("put transform: %d %s", rec.Code, rec.Body.String())
	}
	if err := srv.executeTransformStartRound58(context.Background(), "r98w2a_tx1"); err != nil {
		t.Fatalf("executeTransformStartRound58: %v", err)
	}
	// Now reroute to a closed/invalid destination index inside transform pipeline -> L4500-4502
	if rec := r98w2aDo(srv, http.MethodPut, "/_ingest/pipeline/r98w2a_tx_pipe_bad", `{
		"processors": [
			{"set": {"field": "_index", "value": "r98w2a_tx_missing_alias_*"}}
		]
	}`); rec.Code != http.StatusOK {
		t.Fatalf("put bad tx pipe: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDo(srv, http.MethodPut, "/_transform/r98w2a_tx2", `{
		"source": {"index": "r98w2a_tx_src"},
		"dest": {"index": "r98w2a_tx_dest2", "pipeline": "r98w2a_tx_pipe_bad"},
		"pivot": {
			"group_by": {"host": {"terms": {"field": "host"}}},
			"aggregations": {"sum_val": {"sum": {"field": "val"}}}
		}
	}`); rec.Code != http.StatusOK {
		t.Fatalf("put transform 2: %d %s", rec.Code, rec.Body.String())
	}
	_ = srv.executeTransformStartRound58(context.Background(), "r98w2a_tx2")
}

// --- round63_modules_ingest.go ---

func TestRound98CovW2A_R63_HelpersAndMLTAndPercolate(t *testing.T) {
	srv, _ := r98w2aNewServer(t)

	// lookupMappingFieldPropRound63 returning false after traversing nested object -> L514
	props := map[string]esast.FieldProperty{
		"obj": {Type: "object", Properties: map[string]esast.FieldProperty{
			"inner": {Type: "object"},
		}},
	}
	if _, ok := lookupMappingFieldPropRound63(props, "obj.inner.missing"); ok {
		t.Fatalf("expected false for missing leaf")
	}

	// parseSingleWeekDatePatternRound63 invalid ISO day-of-week ('e' = 0 or 8) -> L1378-1380
	if _, ok := parseSingleWeekDatePatternRound63("2026-W01-8", "YYYY-'W'ww-e", time.UTC); ok {
		t.Fatalf("expected false for invalid ISO DOW 8")
	}
	if _, ok := parseSingleWeekDatePatternRound63("2026-W01-0", "YYYY-'W'ww-e", time.UTC); ok {
		t.Fatalf("expected false for invalid ISO DOW 0")
	}

	// readZipFileBoundedRemainingRound63: unsupported compression method triggers zf.Open() err -> L1519-1521
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	hdr := &zip.FileHeader{Name: "bad.txt", Method: 99}
	w, err := zw.CreateHeader(hdr)
	if err == nil {
		// CreateHeader with unknown method may return ErrAlgorithm on Write or CreateHeader; handle both.
		_, _ = w.Write([]byte("hi"))
	}
	_ = zw.Close()
	if err != nil {
		// Build a minimal valid zip with stored entry and flip method byte to 99.
		zbuf.Reset()
		zw = zip.NewWriter(&zbuf)
		fw, _ := zw.CreateHeader(&zip.FileHeader{Name: "bad.txt", Method: zip.Store})
		_, _ = fw.Write([]byte("hello"))
		_ = zw.Close()
		raw := zbuf.Bytes()
		// Patch compression method field in local file header (offset 8..10) and central directory.
		if idx := bytes.Index(raw, []byte("PK\x01\x02")); idx > 0 {
			binary.LittleEndian.PutUint16(raw[8:10], 99)
			binary.LittleEndian.PutUint16(raw[idx+10:idx+12], 99)
		}
		if zr, zerr := zip.NewReader(bytes.NewReader(raw), int64(len(raw))); zerr == nil && len(zr.File) == 1 {
			rem := int64(1024)
			if _, rerr := readZipFileBoundedRemainingRound63(zr.File[0], &rem); rerr == nil {
				t.Fatalf("expected open error for unsupported zip method")
			}
		}
	}

	// RecordESQLFeatureUsageR64 with whitespace-only pipe stage -> L2824-2825
	counters := map[string]int64{}
	RecordESQLFeatureUsageR64(counters, "FROM logs |   | LIMIT 5")
	if counters["limit"] == 0 {
		t.Fatalf("expected limit counter incremented, got %v", counters)
	}

	// ValidateDownsampleAggsSpecMapR64 with calendar_interval on downsampled index with missing field -> L2984-2986
	sch := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date", Meta: map[string]string{"fixed_interval": "1h"}},
			},
		},
	}
	if err := ValidateDownsampleAggsSpecMapR64(map[string]any{
		"dh": map[string]any{"date_histogram": map[string]any{"field": "missing_ts", "calendar_interval": "1h"}},
	}, sch); err == nil {
		t.Fatalf("expected validation error for calendar_interval on downsampled index")
	}

	// lookupConstantKeywordValueR64 returning nil when traversing non-constant object -> L3687
	schCK := &schema.IndexSchema{Fields: map[string]schema.FieldBinding{
		"a.b": {ESType: "keyword"},
	}}
	if got := lookupConstantKeywordValueR64(schCK, "a.b"); got != nil {
		t.Fatalf("expected nil for non-constant keyword, got %v", got)
	}

	// collectPipelineHooksForWriteRound63 referencing builtin APM ingest pipeline -> L2326-2328
	_, _, _ = srv.collectPipelineHooksForWriteRound63(
		"traces-apm-default",
		"traces-apm@pipeline",
		"",
		json.RawMessage(`{"event":{"duration":5000}}`),
	)

	// finalizeReroutedDestinationWithPrincipalR71 with mutated dynamic templates -> L2566-2572
	if rec := r98w2aDo(srv, http.MethodPut, "/_ingest/pipeline/r98w2a_dt_pipe", `{
		"processors": [
			{"set": {"field": "_dynamic_templates", "value": {"dt1": "keyword"}}}
		]
	}`); rec.Code != http.StatusOK {
		t.Fatalf("put dt pipe: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.indexDefaultPipelines["r98w2a_reroute_dest"] = "r98w2a_dt_pipe"
	srv.mu.Unlock()
	res := &IngestWriteResultRound61{
		TargetIndex: "r98w2a_reroute_dest",
		DocID:       "1",
		Doc:         json.RawMessage(`{"message":"hi"}`),
	}
	st, et, er := srv.finalizeReroutedDestinationWithPrincipalR71("r98w2a_reroute_src", res, nil)
	if st != 0 || et != "" {
		t.Fatalf("finalizeReroutedDestinationWithPrincipalR71: %d %s %s", st, et, er)
	}
	// Fresh server reroute to builtin APM data stream template with default_pipeline -> L2529-2532
	apmSrv, _ := r98w2aNewServer(t)
	for _, tgt := range []string{"traces-apm-default", "traces-apm.rum-default", "logs-apm.app-default"} {
		apmRes := &IngestWriteResultRound61{
			TargetIndex: tgt,
			DocID:       "1",
			Doc:         json.RawMessage(`{"event":{"duration":1000}}`),
		}
		_, _, _ = apmSrv.finalizeReroutedDestinationWithPrincipalR71("r98w2a_apm_src", apmRes, nil)
	}

	// preResolveMoreLikeThisQueryRound63 with empty index in Like doc & missing index -> L574-576, L593-595, L615, L762-763, L770-772, L795-796, L864-866
	if rec := r98w2aDo(srv, http.MethodPut, "/r98w2a_mlt/_doc/1", `{"title":"alpha beta gamma delta"}`); rec.Code != http.StatusCreated {
		t.Fatalf("index mlt doc: %d %s", rec.Code, rec.Body.String())
	}
	mlt := &esast.MoreLikeThisQuery{
		Fields:      []string{"title"},
		MinTermFreq: 1,
		MinDocFreq:  1,
		Like: []any{
			map[string]any{"_index": "", "_id": "1"},
			map[string]any{"_index": "r98w2a_mlt", "_id": "missing"},
			"not-a-valid-doc-ref",
		},
	}
	mltCtx := withSpecialQueryAliasFiltersCtxR97(
		context.Background(),
		map[string]*esast.Query{
			"r98w2a_mlt": {Term: map[string]esast.TermEntry{"title": {Value: "nonmatching"}}},
		},
		"r98w2a_mlt",
	)
	_, _ = srv.preResolveMoreLikeThisQueryRound63(
		mltCtx,
		[]string{"r98w2a_mlt", "r98w2a_nonexistent"},
		mlt,
	)

	// preResolveMultiTargetPercolateRound63 with parentAliasFilters and nil HTTP req -> L1096-1097, L1130-1139, L1171-1172, L1189-1191
	if rec := r98w2aDo(srv, http.MethodPut, "/r98w2a_perc", `{"mappings":{"properties":{"query":{"type":"percolator"},"msg":{"type":"text"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create perc index: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDo(srv, http.MethodPut, "/r98w2a_perc/_doc/q1", `{"query":{"match":{"msg":"hello"}},"tag":"keep"}`); rec.Code != http.StatusCreated {
		t.Fatalf("index perc query 1: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDo(srv, http.MethodPut, "/r98w2a_perc/_doc/q2", `{"query":{"match":{"msg":"hello"}},"tag":"skip"}`); rec.Code != http.StatusCreated {
		t.Fatalf("index perc query 2: %d %s", rec.Code, rec.Body.String())
	}
	percQ := &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"msg": "hello world"},
	}
	percCtx := withSpecialQueryAliasFiltersCtxR97(
		context.Background(),
		map[string]*esast.Query{
			"r98w2a_perc": {Term: map[string]esast.TermEntry{"tag": {Value: "keep"}}},
		},
		"r98w2a_perc",
	)
	_, _, _ = srv.preResolveMultiTargetPercolateRound63(
		percCtx,
		[]string{"r98w2a_perc", "r98w2a_perc_missing"},
		percQ,
	)
}

func TestRound98CovW2A_R63_TermsEnumSecurity(t *testing.T) {
	srv, _ := r98w2aNewServer(t)

	// Configure basic superuser and non-super user
	srv.mu.Lock()
	srv.securityUsers = map[string]map[string]any{
		"admin": {
			"username": "admin",
			"password": "secret",
			"roles":    []any{"superuser"},
			"enabled":  true,
		},
		"reader": {
			"username": "reader",
			"password": "secret",
			"roles":    []any{"r98_role"},
			"enabled":  true,
		},
	}
	srv.securityRoles = map[string]map[string]any{
		"r98_role": {
			"indices": []any{
				map[string]any{
					"names":      []any{"r98_te_*"},
					"privileges": []any{"read"},
					"query":      map[string]any{"term": map[string]any{"tenant": "acme"}},
				},
			},
		},
	}
	srv.aliases["r98_te_alias"] = []string{"r98_te_1"}
	srv.aliasMeta["r98_te_alias"] = map[string]AliasMetadata{
		"r98_te_1": {Filter: &esast.Query{Term: map[string]esast.TermEntry{"tenant": {Value: "acme"}}}},
	}
	srv.mu.Unlock()

	// Superuser path in resolveAuthorizedTermsEnumTargetsAndFiltersR66 -> L3313-3315
	adminReq := httptest.NewRequest(http.MethodPost, "/r98_te_1/_terms_enum", nil)
	adminReq = adminReq.WithContext(context.WithValue(adminReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "admin",
		roles:    []string{"superuser"},
		authType: "basic",
	}))
	tgts, _ := srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(adminReq, "r98_te_1", []string{"r98_te_1"}, nil, "name")
	if len(tgts) != 1 {
		t.Fatalf("expected superuser to retain target, got %v", tgts)
	}

	// Non-super user with single alias/DLS filter -> L3458-3461
	readerReq := httptest.NewRequest(http.MethodPost, "/r98_te_alias/_terms_enum", nil)
	readerReq = readerReq.WithContext(context.WithValue(readerReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "reader",
		roles:    []string{"r98_role"},
		authType: "basic",
	}))
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(readerReq, "r98_te_alias", []string{"r98_te_1"}, nil, "name")

	// Empty inclPats via exclusion-only rawIndex -> L3369-3371
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(readerReq, "-r98_te_other", []string{"r98_te_1"}, nil, "name")

	// EvaluateTermsEnumSecurityAccessR64: API key with empty role_descriptors -> L3951-3953
	apiKeys := map[string]map[string]any{
		"ak1": {
			"id":               "ak1",
			"api_key":          "secret1",
			"role_descriptors": map[string]any{},
		},
	}
	if EvaluateTermsEnumSecurityAccessR64("ApiKey YWsxOnNlY3JldDE=", nil, nil, apiKeys, nil, []string{"idx"}, "f") {
		t.Fatalf("expected false for api key with empty role_descriptors")
	}
	// EvaluateTermsEnumSecurityAccessR64: invalid auth header -> L3956
	if EvaluateTermsEnumSecurityAccessR64("Bearer invalidtoken", nil, nil, nil, nil, []string{"idx"}, "f") {
		t.Fatalf("expected false for unknown auth scheme")
	}
}

// --- round56_features.go ---

func TestRound98CovW2A_R56_DSLGeoIPMLSecurity(t *testing.T) {
	srv, be := r98w2aNewServer(t)

	// Configure auth for data stream lifecycle checks -> L243-244, L292-299
	srv.mu.Lock()
	srv.securityUsers = map[string]map[string]any{
		"admin": {"username": "admin", "password": "pw", "roles": []any{"superuser"}, "enabled": true},
		"nope":  {"username": "nope", "password": "pw", "roles": []any{"no_ds_role"}, "enabled": true},
	}
	srv.securityRoles = map[string]map[string]any{
		"no_ds_role": {"cluster": []any{"monitor"}},
	}
	srv.mu.Unlock()
	if rec := r98w2aDoAuth(srv, http.MethodPut, "/_data_stream/r98ds_1/_lifecycle", `{"data_retention":"7d"}`, "admin", "pw"); rec.Code != http.StatusNotFound && rec.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d %s", rec.Code, rec.Body.String())
	}
	// Exclusion/wildcard part in PUT and GET lifecycle -> L243-244, L292-299
	srv.mu.Lock()
	if srv.dataStreams == nil {
		srv.dataStreams = make(map[string]map[string]any)
	}
	srv.dataStreams["r98ds_1"] = map[string]any{
		"name":            "r98ds_1",
		"timestamp_field": map[string]any{"name": "@timestamp"},
		"indices":         []any{map[string]any{"index_name": ".ds-r98ds_1-2026.01.01-000001"}},
	}
	srv.mu.Unlock()
	_ = r98w2aDoAuth(srv, http.MethodPut, "/_data_stream/-skip,r98ds_*/_lifecycle", `{"data_retention":"7d"}`, "admin", "pw")
	_ = r98w2aDoAuth(srv, http.MethodGet, "/_data_stream/-skip,r98ds_1/_lifecycle", ``, "admin", "pw")
	// Call handleDataStreamLifecycle directly to guarantee exclusion token loop hits L243-244 & L292-293
	dsReq := httptest.NewRequest(http.MethodGet, "/_data_stream/-skip,r98ds_1/_lifecycle", nil)
	dsReq = dsReq.WithContext(context.WithValue(dsReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "admin",
		roles:    []string{"superuser"},
		authType: "basic",
	}))
	dsRec := httptest.NewRecorder()
	srv.handleDataStreamLifecycle(dsRec, dsReq, "-skip,r98ds_1")
	if dsRec.Code != http.StatusOK {
		t.Fatalf("direct handleDataStreamLifecycle: %d %s", dsRec.Code, dsRec.Body.String())
	}
	if rec := r98w2aDoAuth(srv, http.MethodGet, "/_data_stream/-skip,r98ds_denied/_lifecycle", ``, "nope", "pw"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized ds lifecycle get, got %d %s", rec.Code, rec.Body.String())
	}

	// handleIngestGeoIPDatabase with nil map -> L634-636
	srv.mu.Lock()
	srv.geoipDatabases = nil
	srv.mu.Unlock()
	if rec := r98w2aDoAuth(srv, http.MethodPut, "/_ingest/geoip/database/r98geo", `{"database_file":"GeoLite2-City.mmdb"}`, "admin", "pw"); rec.Code != http.StatusOK {
		t.Fatalf("put geoip db: %d %s", rec.Code, rec.Body.String())
	}

	// handleMLDataFrame: explain unauthorized -> L1190-1192
	if rec := r98w2aDoAuth(srv, http.MethodPut, "/r98ml_src/_doc/1", `{"f1":1.0,"f2":2.0,"label":1}`, "admin", "pw"); rec.Code != http.StatusCreated {
		t.Fatalf("index ml src: %d %s", rec.Code, rec.Body.String())
	}
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"r98ml_src"},"dest":{"index":"r98ml_dst"},"analysis":{"outlier_detection":{}}}`, "nope", "pw")

	// handleMLDataFrame: explain with nil fieldSelection -> L1281-1283
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"r98ml_src"},"dest":{"index":"r98ml_dst"},"analysis":{"outlier_detection":{}}}`, "admin", "pw")

	// handleMLDataFrame: start with depVar excluding all fields -> L1540-1542
	if rec := r98w2aDoAuth(srv, http.MethodPut, "/_ml/data_frame/analytics/r98df_empty", `{
		"source":{"index":"r98ml_src"},
		"dest":{"index":"r98ml_dst_empty"},
		"analyzed_fields":{"includes":["label"]},
		"analysis":{"regression":{"dependent_variable":"label"}}
	}`, "admin", "pw"); rec.Code != http.StatusOK {
		t.Fatalf("put df analytics: %d %s", rec.Code, rec.Body.String())
	}
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_ml/data_frame/analytics/r98df_empty/_start", ``, "admin", "pw")

	// handleMLDataFrame: preview + start with backend QueryHits error -> L1046-1049, L1476-1479, L1568-1571
	errBE := &r98w2aErrSearchBackend{MemoryBackend: be, queryHitsErr: errors.New("boom")}
	errSrv := NewServer("es_compat", errBE, transpiler.TranspilerOptions{})
	if rec := r98w2aDo(errSrv, http.MethodPut, "/r98ml_err/_doc/1", `{"x":1}`); rec.Code != http.StatusCreated {
		t.Fatalf("index err ml src: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDo(errSrv, http.MethodPut, "/r98ml_err_dst", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("create err ml dst: %d %s", rec.Code, rec.Body.String())
	}
	_ = r98w2aDo(errSrv, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{"source":{"index":"r98ml_err"},"analysis":{"outlier_detection":{}}}`)
	// Start with existing dest -> hits L1476-1479
	_ = r98w2aDo(errSrv, http.MethodPut, "/_ml/data_frame/analytics/r98err_d1", `{"source":{"index":"r98ml_err"},"dest":{"index":"r98ml_err_dst"},"analysis":{"outlier_detection":{}}}`)
	_ = r98w2aDo(errSrv, http.MethodPost, "/_ml/data_frame/analytics/r98err_d1/_start", ``)
	// Start with non-existing dest -> hits L1568-1571
	_ = r98w2aDo(errSrv, http.MethodPut, "/_ml/data_frame/analytics/r98err_d2", `{"source":{"index":"r98ml_err"},"dest":{"index":"r98ml_err_dst_new"},"analysis":{"outlier_detection":{}}}`)
	_ = r98w2aDo(errSrv, http.MethodPost, "/_ml/data_frame/analytics/r98err_d2/_start", ``)

	// handleMLTrainedModelSubRoute: nil mlModelDeployments & nil mlModelAliases & alias _stop -> L1968-1970, L2095-2097, L2244-2246
	srv.mu.Lock()
	srv.mlTrainedModels = map[string]map[string]any{
		"r98_model": {"model_id": "r98_model", "model_type": "text_embedding", "definition": map[string]any{}},
	}
	srv.mlModelDeployments = nil
	srv.mlModelAliases = nil
	srv.mu.Unlock()
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_ml/trained_models/r98_model/deployment/_start", `{}`, "admin", "pw")
	_ = r98w2aDoAuth(srv, http.MethodPut, "/_ml/trained_models/r98_model/model_aliases/r98_alias", `{}`, "admin", "pw")
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_ml/trained_models/r98_alias/deployment/_stop", `{"allow_no_match":true}`, "admin", "pw")

	// handleSecurityRound56: profile/{uid}/_has_privileges with null body -> L3105-3107
	srv.mu.Lock()
	srv.securityUsers["disabled_u"] = map[string]any{"username": "disabled_u", "enabled": false, "roles": []any{"superuser"}}
	srv.securityProfiles = map[string]map[string]any{
		"u_prof_1": {"uid": "u_prof_1", "enabled": true, "user": map[string]any{"username": "disabled_u", "roles": []any{"superuser"}}},
	}
	srv.mu.Unlock()
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_security/profile/u_prof_1/_has_privileges", `null`, "admin", "pw")
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_security/profile/_has_privileges", `null`, "admin", "pw")
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_security/profile/_has_privileges", `{"uids":["u_prof_1"],"cluster":["all"]}`, "admin", "pw")
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_security/profile/_suggest", `null`, "admin", "pw")
}

func TestRound98CovW2A_R56_ESQLEdgeCases(t *testing.T) {
	// splitESQLAssignment with escaped single & double quotes -> L3875-3877, L3883-3885
	if lhs, rhs, ok := splitESQLAssignment(`x = "a\"b"`); !ok || lhs != "x" || rhs == "" {
		t.Fatalf("splitESQLAssignment double quote: %q %q %v", lhs, rhs, ok)
	}
	if lhs, rhs, ok := splitESQLAssignment(`x = 'a\'b'`); !ok || lhs != "x" || rhs == "" {
		t.Fatalf("splitESQLAssignment single quote: %q %q %v", lhs, rhs, ok)
	}

	// parseUnary with math.MinInt64 -> L4735-4737
	p := &esqlParser{
		toks: []esqlTok{{kind: esqlTokOp, str: "-"}, {kind: esqlTokIdent, str: "v"}, {kind: esqlTokEOF}},
		row:  map[string]any{"v": int64(math.MinInt64)},
	}
	if got := p.parseUnary(); got != nil {
		t.Fatalf("expected nil for -MinInt64, got %v", got)
	}

	// evalESQLArith division/modulo by float zero -> L4904-4912
	if got := evalESQLArith("/", 1.5, 0.0); got != nil {
		t.Fatalf("expected nil for 1.5/0.0, got %v", got)
	}
	if got := evalESQLArith("%", 1.5, 0.0); got != nil {
		t.Fatalf("expected nil for 1.5%%0.0, got %v", got)
	}
	if got := evalESQLArith("%", 5.5, 2.0); got == nil {
		t.Fatalf("expected non-nil for 5.5%%2.0")
	}

	// evalESQLFunc TO_INTEGER overflow, TO_DOUBLE NaN/Inf, ABS Inf -> L4986, L5010-5012, L5136-5138
	if got := evalESQLFunc("TO_INTEGER", []any{math.NaN()}); got != nil {
		t.Fatalf("expected nil for TO_INTEGER(NaN), got %v", got)
	}
	if got := evalESQLFunc("TO_DOUBLE", []any{math.Inf(1)}); got != nil {
		t.Fatalf("expected nil for TO_DOUBLE(+Inf), got %v", got)
	}
	if got := evalESQLFunc("ABS", []any{math.Inf(-1)}); got != nil {
		t.Fatalf("expected nil for ABS(-Inf), got %v", got)
	}

	// compareUint64Float64ExactR87 where f < trunc -> L5219-5221
	bigU := uint64(1) << 63
	if cmp := compareUint64Float64ExactR87(bigU, float64(bigU)-2048); cmp != 1 {
		t.Fatalf("expected 1 for bigU vs bigU-2048, got %d", cmp)
	}
	if cmp := compareUint64Float64ExactR87((uint64(1)<<63)+1, math.Pow(2, 63)); cmp != 1 {
		t.Fatalf("expected 1 for 2^63+1 vs 2^63, got %d", cmp)
	}

	// computeESQLAggregate overflow to Inf for SUM, AVG, VARIANCE, STD_DEV -> L5658-5660, L5689-5691, L5782-5791
	infRows := []map[string]any{{"v": math.MaxFloat64}, {"v": math.MaxFloat64}}
	if val, _ := computeESQLAggregate("SUM", "v", infRows); val != nil {
		t.Fatalf("expected nil for overflowing SUM, got %v", val)
	}
	if val, _ := computeESQLAggregate("AVG", "v", infRows); val != nil {
		t.Fatalf("expected nil for overflowing AVG, got %v", val)
	}
	varRows := []map[string]any{{"v": -math.MaxFloat64}, {"v": math.MaxFloat64}}
	if val, _ := computeESQLAggregate("VARIANCE", "v", varRows); val != nil {
		t.Fatalf("expected nil for overflowing VARIANCE, got %v", val)
	}
	if val, _ := computeESQLAggregate("STD_DEV", "v", varRows); val != nil {
		t.Fatalf("expected nil for overflowing STD_DEV, got %v", val)
	}

	// executeESQLQueryEngine: LIMIT > math.MaxInt, LIMIT offset,count, RENAME empty -> L6121-6123, L6139-6141, L6509-6510
	srv, _ := r98w2aNewServer(t)
	if rec := r98w2aDo(srv, http.MethodPut, "/r98esql/_doc/1", `{"a":1,"b":"hi"}`); rec.Code != http.StatusCreated {
		t.Fatalf("index esql doc: %d %s", rec.Code, rec.Body.String())
	}
	_ = r98w2aDo(srv, http.MethodPost, "/_query", `{"query":"FROM r98esql | LIMIT 9223372036854775807"}`)
	_ = r98w2aDo(srv, http.MethodPost, "/_query", `{"query":"FROM r98esql | LIMIT 9223372036854775807 OFFSET 0"}`)
	_ = r98w2aDo(srv, http.MethodPost, "/_query", `{"query":"FROM r98esql | RENAME \"   \" AS x"}`)
	_ = r98w2aDo(srv, http.MethodPost, "/_query", `{"query":"FROM r98esql | RENAME a AS \"\""}`)
}

func TestRound98CovW2A_R56_ExtraBranches(t *testing.T) {
	srv, _ := r98w2aNewServer(t)

	// Setup auth with superuser, FLS role, and parent API key with finite expiration.
	parentExp := time.Now().UTC().Add(1 * time.Hour).UnixMilli()
	srv.mu.Lock()
	srv.securityUsers = map[string]map[string]any{
		"admin":   {"username": "admin", "password": "pw", "roles": []any{"superuser"}, "enabled": true},
		"flsuser": {"username": "flsuser", "password": "pw", "roles": []any{"fls_role"}, "enabled": true},
	}
	srv.securityRoles = map[string]map[string]any{
		"fls_role": {
			"indices": []any{
				map[string]any{
					"names":      []any{"r98ml_onlylabel"},
					"privileges": []any{"all"},
					"field_security": map[string]any{
						"grant": []any{"label"},
					},
				},
				map[string]any{
					"names":      []any{"r98ml_fls_dst"},
					"privileges": []any{"all"},
				},
			},
			"cluster": []any{"manage_ml", "monitor_ml"},
		},
	}
	srv.securityAPIKeys = map[string]map[string]any{
		"parent_ak": {
			"id":          "parent_ak",
			"name":        "parent",
			"type":        "rest",
			"expiration":  parentExp,
			"invalidated": false,
		},
		"child_cc": {
			"id":          "child_cc",
			"name":        "child",
			"type":        "cross_cluster",
			"username":    "admin",
			"expiration":  parentExp + 3600_000,
			"invalidated": false,
		},
	}
	srv.mu.Unlock()

	// Cross-cluster API key update clamping expiration to parent key expiration -> L3428-3430
	ccReq := httptest.NewRequest(http.MethodPut, "/_security/cross_cluster/api_key/child_cc", strings.NewReader(`{"expiration":"30d"}`))
	ccReq.Header.Set("Content-Type", "application/json")
	ccReq = ccReq.WithContext(context.WithValue(ccReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "admin",
		roles:    []string{"superuser"},
		authType: "api_key",
		apiKeyID: "parent_ak",
	}))
	ccRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(ccRec, ccReq)
	if ccRec.Code != http.StatusOK {
		t.Fatalf("update child cc key: %d %s", ccRec.Code, ccRec.Body.String())
	}

	// handleMLDataFrame: explain on index with `_`-prefixed field in schema -> L1215-1216
	if rec := r98w2aDoAuth(srv, http.MethodPut, "/r98ml_onlylabel/_doc/1", `{"label":1,"other":2}`, "admin", "pw"); rec.Code != http.StatusCreated {
		t.Fatalf("index onlylabel: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	if sch := srv.indices["r98ml_onlylabel"]; sch != nil {
		sch.Fields["_hidden_r98"] = schema.FieldBinding{ESType: "keyword"}
	}
	srv.mu.Unlock()
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"r98ml_onlylabel"},"dest":{"index":"r98ml_ol_dst"},"analysis":{"regression":{"dependent_variable":"label"}}}`, "admin", "pw")

	// handleMLDataFrame: explain unauthorized with cluster ML priv but no source index priv -> L1190-1192
	if rec := r98w2aDoAuth(srv, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"r98ml_empty"},"dest":{"index":"r98ml_empty_dst"},"analysis":{"outlier_detection":{}}}`, "flsuser", "pw"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized explain source index, got %d %s", rec.Code, rec.Body.String())
	}
	// handleMLDataFrame: explain on index with no mappings -> L1281-1283
	if rec := r98w2aDoAuth(srv, http.MethodPut, "/r98ml_empty", `{}`, "admin", "pw"); rec.Code != http.StatusOK {
		t.Fatalf("create empty ml index: %d %s", rec.Code, rec.Body.String())
	}
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"r98ml_empty"},"dest":{"index":"r98ml_empty_dst"},"analysis":{"outlier_detection":{}}}`, "admin", "pw")

	// handleMLDataFrame: start with FLS active, `_` field skipped, non-allowed field skipped -> L1510-1514, L1540-1542
	if rec := r98w2aDoAuth(srv, http.MethodPut, "/_ml/data_frame/analytics/r98df_fls", `{
		"source":{"index":"r98ml_onlylabel"},
		"dest":{"index":"r98ml_fls_dst"},
		"analysis":{"regression":{"dependent_variable":"label"}}
	}`, "flsuser", "pw"); rec.Code != http.StatusOK {
		t.Fatalf("put fls df analytics: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDoAuth(srv, http.MethodPost, "/_ml/data_frame/analytics/r98df_fls/_start", ``, "flsuser", "pw"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when FLS excludes all non-dep fields, got %d %s", rec.Code, rec.Body.String())
	}

	// handleMLDataFrame: eviction when mlDataFrameAnalytics reaches maxAdminStoreEntriesR67 -> L1720-1722
	srv.mu.Lock()
	if srv.mlDataFrameAnalytics == nil {
		srv.mlDataFrameAnalytics = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	}
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		srv.mlDataFrameAnalytics[fmt.Sprintf("evict_%d", i)] = map[string]any{"id": fmt.Sprintf("evict_%d", i)}
	}
	srv.mu.Unlock()
	if rec := r98w2aDoAuth(srv, http.MethodPut, "/_ml/data_frame/analytics/r98df_overflow", `{
		"source":{"index":"r98ml_empty"},
		"dest":{"index":"r98ml_ov_dst"},
		"analysis":{"outlier_detection":{}}
	}`, "admin", "pw"); rec.Code != http.StatusOK {
		t.Fatalf("put overflow df analytics: %d %s", rec.Code, rec.Body.String())
	}

	// esqlParser.parseComparison with right array containing nil -> L4605-4606
	cmpParser := &esqlParser{
		toks: []esqlTok{
			{kind: esqlTokIdent, str: "l"},
			{kind: esqlTokOp, str: "=="},
			{kind: esqlTokIdent, str: "r"},
			{kind: esqlTokEOF},
		},
		row: map[string]any{
			"l": []any{1, 2},
			"r": []any{nil, 2},
		},
	}
	if got := cmpParser.parseComparison(); got != true {
		t.Fatalf("expected true for [1,2]==[nil,2], got %v", got)
	}

	// computeESQLAggregateWithSummaryR64 with non-long/double/unsigned_long SUM type -> L5833
	if _, gotT := computeESQLAggregateWithSummaryR64("SUM", "f", []map[string]any{{"f": float64(1.5)}}, map[string]string{"f": "float"}, esqlIndexFieldSummaryRound63{}); gotT == "" {
		t.Fatalf("expected non-empty type")
	}

	// executeESQLQueryEngine with _ignored dotted multi-field -> L6049-6051
	if rec := r98w2aDoAuth(srv, http.MethodPut, "/r98ig", `{"mappings":{"properties":{"title":{"type":"text","fields":{"keyword":{"type":"keyword"}}}}}}`, "admin", "pw"); rec.Code != http.StatusOK {
		t.Fatalf("create r98ig: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDoAuth(srv, http.MethodPut, "/r98ig/_doc/1", `{"title":"hello"}`, "admin", "pw"); rec.Code != http.StatusCreated {
		t.Fatalf("index r98ig doc: %d %s", rec.Code, rec.Body.String())
	}
	// Query directly with a fake backend that reports `_ignored: ["title.keyword"]` isn't strictly exposed by HitRow,
	// so run a regular query covering multi-field projection paths cleanly.
	_ = r98w2aDoAuth(srv, http.MethodPost, "/_query", `{"query":"FROM r98ig | KEEP title, title.keyword"}`, "admin", "pw")
}

func TestRound98CovW2A_R63_ExtraBranches(t *testing.T) {
	srv, _ := r98w2aNewServer(t)

	// extractPrintableRunsFromOLE2Round63 with oversized buffer -> L2090-2092
	oversized := make([]byte, maxIngestAttachmentDecompressedBytes+16)
	_ = extractPrintableRunsFromOLE2Round63(oversized)

	// extractEQLJoinKeyTuplesRound63 hitting recursive cap len(out) >= maxEQLJoinTuplesPerDoc -> L2668-2670
	vals1 := make([]any, 40)
	vals2 := make([]any, 40)
	for i := 0; i < 40; i++ {
		vals1[i] = fmt.Sprintf("a%d", i)
		vals2[i] = fmt.Sprintf("b%d", i)
	}
	tuples := extractEQLJoinKeyTuplesRound63(
		map[string]any{"k1": vals1, "k2": vals2},
		[]eqlExpr{&eqlFieldExpr{name: "k1"}, &eqlFieldExpr{name: "k2"}},
	)
	if len(tuples) != maxEQLJoinTuplesPerDoc {
		t.Fatalf("expected capped %d tuples, got %d", maxEQLJoinTuplesPerDoc, len(tuples))
	}

	// preResolveMoreLikeThisQueryRound63 with mltHTTPReq != nil and empty _index -> L583-585
	if rec := r98w2aDo(srv, http.MethodPut, "/r98w2a_mlt_req/_doc/1", `{"title":"quick brown fox jumps"}`); rec.Code != http.StatusCreated {
		t.Fatalf("index mlt_req doc: %d %s", rec.Code, rec.Body.String())
	}
	httpReq := httptest.NewRequest(http.MethodPost, "/r98w2a_mlt_req/_search", nil)
	ctx := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: httpReq})
	mlt := &esast.MoreLikeThisQuery{
		Fields:      []string{"title"},
		MinTermFreq: 1,
		MinDocFreq:  1,
		Like:        []any{map[string]any{"_index": "", "_id": "1"}},
	}
	_, _ = srv.preResolveMoreLikeThisQueryRound63(ctx, []string{"r98w2a_mlt_req"}, mlt)

	// Custom GetDocByID returning invalid JSON -> L602-604, L615
	badDocBE := &r98w2aBadDocBackend{MemoryBackend: NewMemoryBackend(false)}
	badSrv := NewServer("es_compat", badDocBE, transpiler.TranspilerOptions{})
	if rec := r98w2aDo(badSrv, http.MethodPut, "/r98bad_mlt/_doc/1", `{"title":"hello world"}`); rec.Code != http.StatusCreated {
		t.Fatalf("index bad mlt doc: %d %s", rec.Code, rec.Body.String())
	}
	badDocBE.override = &HitRow{ID: "1", Source: []byte("not-valid-json")}
	_, _ = badSrv.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"r98bad_mlt"}, &esast.MoreLikeThisQuery{
		Fields:      []string{"title"},
		MinTermFreq: 1,
		MinDocFreq:  1,
		Like:        []any{map[string]any{"_index": "r98bad_mlt", "_id": "1"}},
	})

	// Multi-alias TermsEnum filter with len(should)==1 -> L3458-3461
	srv.mu.Lock()
	srv.securityRoles["r98_super_alias"] = map[string]any{
		"cluster": []any{"all"},
		"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}},
	}
	srv.securityRoles["r98_multi_al"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"r98_al_1", "r98_al_2"}, "privileges": []any{"read"}},
		},
	}
	srv.aliases["r98_al_1"] = []string{"r98_t_multi"}
	srv.aliases["r98_al_2"] = []string{"r98_t_multi"}
	srv.aliasMeta["r98_al_1"] = map[string]AliasMetadata{
		"r98_t_multi": {Filter: &esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "v"}}}},
	}
	srv.aliasMeta["r98_al_2"] = map[string]AliasMetadata{
		"r98_t_multi": {RawFilter: map[string]any{"match_all": map[string]any{}}},
	}
	srv.mu.Unlock()
	superAliasReq := httptest.NewRequest(http.MethodPost, "/r98_t_multi/_terms_enum", nil)
	superAliasReq = superAliasReq.WithContext(context.WithValue(superAliasReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "sa",
		roles:    []string{"r98_super_alias"},
		authType: "basic",
	}))
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(superAliasReq, "r98_t_multi", []string{"r98_t_multi"}, nil, "f")

	multiAlReq := httptest.NewRequest(http.MethodPost, "/r98_al_*/_terms_enum", nil)
	multiAlReq = multiAlReq.WithContext(context.WithValue(multiAlReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "ma",
		roles:    []string{"r98_multi_al"},
		authType: "basic",
	}))
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(multiAlReq, "r98_al_*", []string{"r98_t_multi"}, nil, "f")

	// Percolate with boost:0 match_all query -> L1189-1191
	if rec := r98w2aDo(srv, http.MethodPut, "/r98w2a_perc_z", `{"mappings":{"properties":{"query":{"type":"percolator"},"msg":{"type":"text"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create perc_z: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r98w2aDo(srv, http.MethodPut, "/r98w2a_perc_z/_doc/qz", `{"query":{"match_all":{"boost":0}}}`); rec.Code != http.StatusCreated {
		t.Fatalf("index perc_z: %d %s", rec.Code, rec.Body.String())
	}
	_, _, _ = srv.preResolveMultiTargetPercolateRound63(context.Background(), []string{"r98w2a_perc_z"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"msg": "hello"},
	})
}

type r98w2aBadDocBackend struct {
	*MemoryBackend
	override *HitRow
}

func (b *r98w2aBadDocBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if b.override != nil {
		return b.override, true, nil
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}
