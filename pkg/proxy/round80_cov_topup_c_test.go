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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r80TopCHookBackend struct {
	mem            *MemoryBackend
	onQueryHits    func(ctx context.Context, sql string) ([]HitRow, error)
	onQueryAggs    func(ctx context.Context, sql string) ([]AggRow, error)
	onQueryRows    func(ctx context.Context, sql string) ([]map[string]any, error)
	onGetDocByID   func(ctx context.Context, db, table, id string) (*HitRow, bool, error)
	onGetDocsByIDs func(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error)
	onStreamLoad   func(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error
}

func (b *r80TopCHookBackend) Ping(ctx context.Context) error { return b.mem.Ping(ctx) }
func (b *r80TopCHookBackend) ExecDDL(ctx context.Context, ddl string) error {
	return b.mem.ExecDDL(ctx, ddl)
}
func (b *r80TopCHookBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.onQueryHits != nil {
		return b.onQueryHits(ctx, sql)
	}
	return b.mem.QueryHits(ctx, sql)
}
func (b *r80TopCHookBackend) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	if b.onQueryAggs != nil {
		return b.onQueryAggs(ctx, sql)
	}
	return b.mem.QueryAggs(ctx, sql)
}
func (b *r80TopCHookBackend) QueryRows(ctx context.Context, sql string) ([]map[string]any, error) {
	if b.onQueryRows != nil {
		return b.onQueryRows(ctx, sql)
	}
	return b.mem.QueryRows(ctx, sql)
}
func (b *r80TopCHookBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if b.onGetDocByID != nil {
		return b.onGetDocByID(ctx, db, table, id)
	}
	return b.mem.GetDocByID(ctx, db, table, id)
}
func (b *r80TopCHookBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	if b.onGetDocsByIDs != nil {
		return b.onGetDocsByIDs(ctx, db, table, ids)
	}
	return b.mem.GetDocsByIDs(ctx, db, table, ids)
}
func (b *r80TopCHookBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if b.onStreamLoad != nil {
		return b.onStreamLoad(ctx, table, ndjson, syncRefresh)
	}
	return b.mem.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func r80TopCNewServer(t *testing.T, db string, backend DorisBackend) *Server {
	t.Helper()
	if backend == nil {
		backend = NewMemoryBackend(false)
	}
	s := NewServer(db, backend, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

func r80TopCReq(t *testing.T, s *Server, method, path, body string, headers map[string]string, p *securityPrincipalR67) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, path, bodyReader)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	if p != nil {
		r = r.WithContext(reqWithSecurityPrincipalR72(r.Context(), p))
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, r)
	return rec
}

func r80TopCMustOK(t *testing.T, s *Server, method, path, body string) {
	t.Helper()
	rec := r80TopCReq(t, s, method, path, body, nil, nil)
	if rec.Code >= 300 {
		t.Fatalf("%s %s failed (%d): %s", method, path, rec.Code, rec.Body.String())
	}
}

func r80TopCAdminPrincipal() *securityPrincipalR67 {
	return &securityPrincipalR67{
		username:      "r80tc_admin",
		roles:         []string{"superuser"},
		isStaticAdmin: true,
	}
}

func r80TopCLimitedPrincipal(name, idxPattern string, privs []string, fls map[string]any, dls string) *securityPrincipalR67 {
	idxEntry := map[string]any{
		"names":      []any{idxPattern},
		"privileges": []any{},
	}
	pAny := make([]any, 0, len(privs))
	for _, pr := range privs {
		pAny = append(pAny, pr)
	}
	idxEntry["privileges"] = pAny
	if fls != nil {
		idxEntry["field_security"] = fls
	}
	if dls != "" {
		idxEntry["query"] = dls
	}
	return &securityPrincipalR67{
		username:           name,
		roles:              []string{name + "_role"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			name + "_role": map[string]any{
				"indices": []any{idxEntry},
			},
		},
	}
}

func r80TopCBoolPtr(v bool) *bool { return &v }
func r80TopCIntPtr(v int) *int    { return &v }

func TestRound80TopC_FusedCollapseAndSourceFilter(t *testing.T) {
	t.Parallel()
	s := r80TopCNewServer(t, "es_r80tc_fused", nil)
	ctx := context.Background()

	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_c1", `{"mappings":{"properties":{"grp":{"type":"keyword"},"title":{"type":"text"}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_c1/_doc/1?refresh=true", `{"grp":"g1","title":"alpha"}`)

	req := &esast.SearchRequest{
		TrackScores: r80TopCBoolPtr(true),
		Collapse: &esast.CollapseSpec{
			Field: "grp",
			InnerHits: esast.CollapseInnerHits{
				{Name: "top_grp", Size: r80TopCIntPtr(2)},
			},
		},
	}
	hits := []map[string]any{
		nil,
		{
			"_index":  "r80tc_c1",
			"_id":     "1",
			"_score":  1.5,
			"_source": map[string]any{"grp": "g1", "title": "alpha"},
			"fields":  map[string]any{"other": []any{"x"}},
		},
		{
			"_index":  "r80tc_unknown",
			"_id":     "2",
			"_score":  1.2,
			"_source": map[string]any{"grp": "g2", "title": "beta"},
			"fields":  map[string][]any{"other": {"y"}},
		},
	}
	deduped := s.applyFusedCollapseOnHitsR75(ctx, []string{"r80tc_c1"}, req, hits)
	if len(deduped) != 2 {
		t.Fatalf("expected 2 collapsed hits, got %d", len(deduped))
	}

	// applyFusedSourceFilterR80 edge cases
	s.applyFusedSourceFilterR80(ctx, deduped, &esast.SourceFilter{})
	srcHits := []map[string]any{
		nil,
		{"_index": "r80tc_c1", "_id": "1", "_source": json.RawMessage{}},
		{"_index": "r80tc_c1", "_id": "2", "_source": json.RawMessage(`{bad_json`)},
		{"_index": "r80tc_c1", "_id": "3", "_source": `{"grp":"g1","title":"t"}`},
	}
	s.applyFusedSourceFilterR80(ctx, srcHits, &esast.SourceFilter{Includes: []string{"grp"}})
	if _, exists := srcHits[3]["_source"]; !exists {
		t.Fatalf("expected valid JSON _source to be kept")
	}
}

func TestRound80TopC_NestedChildInnerHitFields(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_r80tc", "idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"note": {Type: "keyword", Store: r80TopCBoolPtr(true)},
					"sub": {
						Type: "object",
						Properties: map[string]esast.FieldProperty{
							"k": {Type: "keyword"},
						},
					},
					"arr": {
						Type: "object",
						Properties: map[string]esast.FieldProperty{
							"x": {Type: "long"},
						},
					},
				},
			},
		},
	})

	if got := extractNestedChildInnerHitFieldsR61Search("1", "idx", "items", nil, nil, nil, sc); got != nil {
		t.Fatalf("expected nil for nil InnerHitsSpec")
	}
	if got := extractNestedChildInnerHitFieldsR61Search("1", "idx", "items", nil, nil, &esast.InnerHitsSpec{StoredFields: "_none_"}, sc); got != nil {
		t.Fatalf("expected nil for _none_ stored_fields")
	}

	childDoc := map[string]any{
		"note": "n1",
		"sub":  map[string]any{"k": "v1"},
		"arr":  []any{map[string]any{"x": 42}},
	}
	elemBytes := json.RawMessage(`{"items":{"note":"n1","sub":{"k":"v1"},"arr":[{"x":42}]}}`)
	ih := &esast.InnerHitsSpec{
		Fields: []esast.FieldRequestSpec{
			{Field: "items"},
			{Field: "note"},
		},
		StoredFields: []any{"items.note"},
	}
	out := extractNestedChildInnerHitFieldsR61Search("1", "idx", "items", childDoc, elemBytes, ih, sc)
	if len(out) == 0 {
		t.Fatalf("expected extracted nested child inner hit fields, got empty")
	}
}

func TestRound80TopC_ReEvaluatePipelineAggsTree(t *testing.T) {
	t.Parallel()

	if err := reEvaluatePipelineAggsTreeInnerR61Search(nil, nil, false); err != nil {
		t.Fatalf("empty call failed: %v", err)
	}

	badMovingAggs := map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"p": {Percentiles: &esast.PercentilesAggSpec{Field: "v"}},
				"m": {MovingFn: &esast.MovingAvgAggSpec{BucketsPath: "p.50", Window: 3, Script: ""}},
			},
		},
	}
	if err := reEvaluatePipelineAggsTreeInnerR61Search(badMovingAggs, map[string]any{
		"outer": map[string]any{"buckets": []map[string]any{{"key": "a", "p": map[string]any{"50": 1.0}}}},
	}, false); err == nil {
		t.Fatalf("expected moving_fn error on []map[string]any buckets")
	}
	if err := reEvaluatePipelineAggsTreeInnerR61Search(badMovingAggs, map[string]any{
		"outer": map[string]any{"buckets": []any{map[string]any{"key": "a", "p": map[string]any{"50": 1.0}}}},
	}, false); err == nil {
		t.Fatalf("expected moving_fn error on []any buckets")
	}

	badKVAggs := map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"p": {Percentiles: &esast.PercentilesAggSpec{Field: "v"}},
				"bs": {BucketSelector: &esast.BucketSelectorAggSpec{
					BucketsPath: map[string]string{"x": "missing_metric"},
					Script:      "params.x > 0",
					GapPolicy:   "keep_values",
				}},
			},
		},
	}
	if err := reEvaluatePipelineAggsTreeInnerR61Search(badKVAggs, map[string]any{
		"outer": map[string]any{"buckets": []map[string]any{{"key": "a"}}},
	}, false); err == nil {
		t.Fatalf("expected keep_values error on []map[string]any buckets")
	}
	if err := reEvaluatePipelineAggsTreeInnerR61Search(badKVAggs, map[string]any{
		"outer": map[string]any{"buckets": []any{map[string]any{"key": "a"}}},
	}, false); err == nil {
		t.Fatalf("expected keep_values error on []any buckets")
	}

	nestedErrAggs := map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs:  badKVAggs,
		},
	}
	if err := reEvaluatePipelineAggsTreeInnerR61Search(nestedErrAggs, map[string]any{
		"outer": map[string]any{"buckets": []map[string]any{{"outer": map[string]any{"buckets": []map[string]any{{"key": "a"}}}}}},
	}, false); err == nil {
		t.Fatalf("expected nested recursive error on []map[string]any")
	}
	if err := reEvaluatePipelineAggsTreeInnerR61Search(nestedErrAggs, map[string]any{
		"outer": map[string]any{"buckets": []any{map[string]any{"outer": map[string]any{"buckets": []map[string]any{{"key": "a"}}}}}},
	}, false); err == nil {
		t.Fatalf("expected nested recursive error on []any")
	}
	if err := reEvaluatePipelineAggsTreeInnerR61Search(nestedErrAggs, map[string]any{
		"outer": map[string]any{"buckets": map[string]any{"k1": map[string]any{"outer": map[string]any{"buckets": []map[string]any{{"key": "a"}}}}}},
	}, false); err == nil {
		t.Fatalf("expected nested recursive error on map[string]any")
	}
	singleErrAggs := map[string]esast.AggSpec{
		"flt": {
			Filter: &esast.Query{MatchAll: map[string]any{}},
			Aggs:   badKVAggs,
		},
	}
	if err := reEvaluatePipelineAggsTreeInnerR61Search(singleErrAggs, map[string]any{
		"flt": map[string]any{"outer": map[string]any{"buckets": []map[string]any{{"key": "a"}}}},
	}, false); err == nil {
		t.Fatalf("expected nested recursive error on single-bucket default branch")
	}
}

func TestRound80TopC_IngestDateParse(t *testing.T) {
	t.Parallel()

	// Non-string / empty format entries before valid format
	if _, err := parseIngestDateValueWithRawLocaleRound60("2024-01-02T03:04:05Z", []any{123, "", "ISO8601"}, "UTC", ""); err != nil {
		t.Fatalf("expected ISO8601 parse after skipping invalid format entries: %v", err)
	}
	// Week-year format
	if _, err := parseIngestDateValueWithRawLocaleRound60("2024-W05-3", []any{"weekyear_week_day"}, "UTC", ""); err != nil {
		t.Fatalf("expected weekyear_week_day parse: %v", err)
	}
	// TAI64N pre-1970 (hi < taiEpoch)
	if tm, err := parseIngestDateValueWithRawLocaleRound60("@3ffffffffffffff000000000", []any{"TAI64N"}, "UTC", ""); err != nil || tm.Year() >= 1970 {
		t.Fatalf("expected pre-1970 TAI64N parse, got tm=%v err=%v", tm, err)
	}
	// Single-digit hour padding (both mid-string and start-of-string)
	if _, err := parseIngestDateValueWithRawLocaleRound60("2024-01-02 5:04:05", []any{"yyyy-MM-dd H:mm:ss"}, "UTC", ""); err != nil {
		t.Fatalf("expected single-digit hour padding in datetime: %v", err)
	}
	if _, err := parseIngestDateValueWithRawLocaleRound60("5:04:05", []any{"H:mm:ss"}, "UTC", ""); err != nil {
		t.Fatalf("expected single-digit hour padding at start of string: %v", err)
	}
}

func TestRound80TopC_PutMappingValidationBranches(t *testing.T) {
	t.Parallel()
	s := r80TopCNewServer(t, "es_r80tc_putmap", nil)

	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_m1", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_tsdb", `{"settings":{"index":{"mode":"time_series","routing_path":["host"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_synth", `{"settings":{"index":{"mapping":{"source":{"mode":"synthetic"}}}},"mappings":{"properties":{"k":{"type":"keyword"}}}}`)

	if rec := r80TopCReq(t, s, http.MethodPut, "/r80tc_missing/_mapping?ignore_unavailable=true", `{"properties":{"a":{"type":"keyword"}}}`, nil, nil); rec.Code != 404 {
		t.Fatalf("expected 404 for missing concrete index with ignore_unavailable=true, got %d %s", rec.Code, rec.Body.String())
	}

	noWrite := r80TopCLimitedPrincipal("nowrite", "r80tc_m1", []string{"read"}, nil, "")
	if rec := r80TopCReq(t, s, http.MethodPut, "/r80tc_m1/_mapping", `{"properties":{"a":{"type":"keyword"}}}`, nil, noWrite); rec.Code != 403 {
		t.Fatalf("expected 403 for unauthorized put mapping, got %d %s", rec.Code, rec.Body.String())
	}

	if rec := r80TopCReq(t, s, http.MethodPut, "/r80tc_m1/_mapping", `{"properties":{"sem":{"type":"semantic_text"}}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 for semantic_text missing inference_id, got %d %s", rec.Code, rec.Body.String())
	}

	if rec := r80TopCReq(t, s, http.MethodPut, "/r80tc_tsdb/_mapping", `{"runtime":{"cpu":{"type":"double","script":{"source":"emit(1.0)"}}}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 for TSDB runtime shadowing, got %d %s", rec.Code, rec.Body.String())
	}

	if rec := r80TopCReq(t, s, http.MethodPut, "/r80tc_m1/_mapping", `{"properties":{"al":{"type":"alias"}}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 for alias field missing path, got %d %s", rec.Code, rec.Body.String())
	}

	if rec := r80TopCReq(t, s, http.MethodPut, "/r80tc_synth/_mapping", `{"properties":{"src_txt":{"type":"text","copy_to":"dst"},"dst":{"type":"text"}}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("expected 200 for synthetic source with copy_to, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound80TopC_StatefulScrollEdgeBranches(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	var failScrollSearch atomic.Bool
	hb := &r80TopCHookBackend{
		mem: mem,
		onQueryHits: func(ctx context.Context, sql string) ([]HitRow, error) {
			if failScrollSearch.Load() {
				return nil, errors.New("injected scroll query failure")
			}
			return mem.QueryHits(ctx, sql)
		},
	}
	s := r80TopCNewServer(t, "es_r80tc_scroll", hb)

	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_sc", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_sc/_doc/1?refresh=true", `{"k":"a"}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_sc/_doc/2?refresh=true", `{"k":"b"}`)

	// Start scroll with size=1
	rec := r80TopCReq(t, s, http.MethodPost, "/r80tc_sc/_search?scroll=1m", `{"size":1,"sort":["_doc"]}`, nil, nil)
	if rec.Code != 200 {
		t.Fatalf("scroll init failed: %d %s", rec.Code, rec.Body.String())
	}
	var initResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &initResp)
	scrollID, _ := initResp["_scroll_id"].(string)
	if scrollID == "" {
		t.Fatalf("missing _scroll_id")
	}

	// Update doc 2 AFTER scroll snapshot so its seq_no > maxSeqNo, then scroll next page -> 0 snapshot-visible hits
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_sc/_doc/2?refresh=true", `{"k":"b_updated"}`)
	rec2 := r80TopCReq(t, s, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+scrollID+`"}`, nil, nil)
	if rec2.Code != 200 {
		t.Fatalf("scroll page 2 failed: %d %s", rec2.Code, rec2.Body.String())
	}

	// Start another scroll and trigger executeSearchRequest error during scroll
	rec3 := r80TopCReq(t, s, http.MethodPost, "/r80tc_sc/_search?scroll=1m", `{"size":1,"sort":["_doc"]}`, nil, nil)
	var init3 map[string]any
	_ = json.Unmarshal(rec3.Body.Bytes(), &init3)
	sid3, _ := init3["_scroll_id"].(string)
	failScrollSearch.Store(true)
	if recErr := r80TopCReq(t, s, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+sid3+`"}`, nil, nil); recErr.Code < 400 {
		t.Fatalf("expected error during scroll search failure, got %d %s", recErr.Code, recErr.Body.String())
	}
	failScrollSearch.Store(false)

	// Mark session expired and verify 404 cleanup
	st := getOrCreateServerStateR61CRUD(s)
	st.mu.Lock()
	for _, sess := range st.scrollSessions {
		if sess != nil {
			sess.mu.Lock()
			sess.ExpiresAtMs = time.Now().Add(-time.Second).UnixMilli()
			sess.mu.Unlock()
		}
	}
	st.mu.Unlock()
	if recExp := r80TopCReq(t, s, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+sid3+`"}`, nil, nil); recExp.Code != 404 && recExp.Code != 200 {
		t.Fatalf("unexpected scroll expired response, got %d %s", recExp.Code, recExp.Body.String())
	}
}

func TestRound80TopC_ApplyUpdateDocWithFieldsAPI(t *testing.T) {
	t.Parallel()

	// Unmarshalable Upsert on non-scripted insert
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(nil, &painless.UpdateRequest{
		Script: &painless.ScriptSpec{Source: "ctx._source.a = 1"},
		Upsert: map[string]any{"bad": make(chan int)},
	}, false, false, false, true); err == nil {
		t.Fatalf("expected marshal error on unmarshalable upsert")
	}

	// Nil Upsert on non-scripted insert
	_, _, _ = applyUpdateDocWithFieldsAPIR61CRUD(nil, &painless.UpdateRequest{
		Script: &painless.ScriptSpec{Source: "ctx._source.a = 1"},
	}, false, false, false, true)

	// Invalid JSON baseSource when found=true
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{bad`), &painless.UpdateRequest{
		Script: &painless.ScriptSpec{Source: "ctx._source.a = 1"},
	}, true, false, false, true); err == nil {
		t.Fatalf("expected decode error for invalid baseSource")
	}

	// JSON "null" baseSource when found=true -> initializes empty docMap
	if out, res, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`null`), &painless.UpdateRequest{
		MetaID:    "1",
		MetaIndex: "idx",
		MetaOp:    "index",
		Script:    &painless.ScriptSpec{Source: "ctx._source.a = 1"},
	}, true, false, false, true); err != nil || res != "updated" || len(out) == 0 {
		t.Fatalf("expected updated doc on null baseSource, got res=%s err=%v", res, err)
	}

	// ScriptedUpsert with routingRequired=true and empty routing -> error from CheckUpsertRoutingGuardRound61
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(nil, &painless.UpdateRequest{
		MetaID:         "1",
		MetaIndex:      "idx",
		ScriptedUpsert: true,
		Script:         &painless.ScriptSpec{Source: "ctx._source.a = 1"},
	}, false, true, false, true); err == nil {
		t.Fatalf("expected routing error on scripted_upsert without routing")
	}

	// Found=true with ctx.op = 'create' -> illegal_argument_exception on update; ctx.op = 'index' -> updated
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{
		MetaID:    "1",
		MetaIndex: "idx",
		Script:    &painless.ScriptSpec{Source: "ctx.op = 'create'"},
	}, true, false, false, true); err == nil {
		t.Fatalf("expected error on ctx.op='create'")
	}

	// Found=true with unmarshalable value placed into _source -> json.Marshal error
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{
		MetaID:    "1",
		MetaIndex: "idx",
		Script: &painless.ScriptSpec{
			Source: "ctx._source.bad = params.bad",
			Params: map[string]any{"bad": make(chan int)},
		},
	}, true, false, false, true); err == nil {
		t.Fatalf("expected marshal error when docMap contains unmarshalable param")
	}
}

func TestRound80TopC_ReindexValidationAndBranches(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	hb := &r80TopCHookBackend{mem: mem}
	s := r80TopCNewServer(t, "es_r80tc_reidx", hb)

	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_rsrc", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_rsrc/_doc/1?refresh=true", `{"k":"v1","n":10}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_rsrc/_doc/2?refresh=true", `{"k":"v2","n":10}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_rblk", `{"settings":{"index":{"blocks":{"read":true}}},"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_rclosed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r80TopCMustOK(t, s, http.MethodPost, "/r80tc_rclosed/_close", "")
	r80TopCMustOK(t, s, http.MethodPut, "/_index_template/r80tc_ds_t", `{"index_patterns":["r80tc_ds*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/_data_stream/r80tc_ds", "")
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_rdst", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_rdst/_doc/1?refresh=true", `{"k":"existing","n":1}`)

	noWrite := r80TopCLimitedPrincipal("nowrite", "r80tc_r*", []string{"read"}, nil, "")
	flsReader := r80TopCLimitedPrincipal("flsr", "r80tc_*", []string{"read", "write", "index", "create_doc"}, map[string]any{"grant": []any{"k"}}, "")

	for _, tc := range []struct {
		path string
		body string
		p    *securityPrincipalR67
		want int
	}{
		{"/_reindex", `{"source":{"index":"r80tc_rsrc"},"dest":{"index":"r80tc_rdst"},"conflicts":"bad"}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80tc_rsrc"},"dest":{"index":"r80tc_rdst","op_type":"bad"}}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80tc_rsrc"},"dest":{"index":"r80tc_rdst","version_type":"bad"}}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80tc_rsrc"},"dest":{"index":""}}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80tc_rclosed"},"dest":{"index":"r80tc_rdst"}}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80tc_rblk"},"dest":{"index":"r80tc_rdst"}}`, nil, 403},
		{"/_reindex?max_docs=1", `{"source":{"index":"r80tc_rsrc","slices":2},"dest":{"index":"r80tc_rdst"}}`, nil, 400},
		{"/_reindex?size=1", `{"source":{"index":"r80tc_rsrc"},"dest":{"index":"r80tc_rdst"},"slices":2}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80tc_rsrc"},"dest":{"index":"r80tc_rdst"},"max_docs":1,"slices":2}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80tc_rsrc"},"dest":{"index":"r80tc_rdst"},"size":1,"slices":2}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80tc_rsrc"},"dest":{"index":"r80tc_ds","op_type":"index"}}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80tc_rsrc"},"dest":{"index":"r80tc_new_forbidden"}}`, noWrite, 403},
		// FLS rejected on _reindex; then query + sort tie-breaker + _source filter + conflicts:proceed with op_type:create
		{"/_reindex?refresh=true", `{"conflicts":"proceed","source":{"index":"r80tc_rsrc","query":{"term":{"k":"v1"}},"sort":[{"n":"asc"}],"_source":{"includes":["nonexistent"]}},"dest":{"index":"r80tc_rdst","op_type":"create"}}`, flsReader, 403},
		{"/_reindex?refresh=true", `{"conflicts":"proceed","source":{"index":"r80tc_rsrc","query":{"term":{"k":"v1"}},"sort":[{"n":"asc"}],"_source":{"includes":["nonexistent"]}},"dest":{"index":"r80tc_rdst","op_type":"create"}}`, nil, 200},
		// script_score without inner query + sort tie-breaker on same n=10
		{"/_reindex?refresh=true", `{"source":{"index":"r80tc_rsrc","query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"}}},"sort":[{"n":"asc"}]},"dest":{"index":"r80tc_rdst2"}}`, nil, 200},
	} {
		rec := r80TopCReq(t, s, http.MethodPost, tc.path, tc.body, nil, tc.p)
		if rec.Code != tc.want {
			t.Fatalf("POST %s body=%s: got %d (%s), want %d", tc.path, tc.body, rec.Code, rec.Body.String(), tc.want)
		}
	}

	// Auto-create blocked destination check
	r80TopCMustOK(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":false}}`)
	if rec := r80TopCReq(t, s, http.MethodPost, "/_reindex", `{"source":{"index":"r80tc_rsrc"},"dest":{"index":"r80tc_blocked_autocreate"}}`, nil, nil); rec.Code != 400 && rec.Code != 404 {
		t.Fatalf("expected 400/404 when auto_create_index=false, got %d %s", rec.Code, rec.Body.String())
	}
	r80TopCMustOK(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":true}}`)
}

func TestRound80TopC_BulkUpdateAndDeleteByQueryBranches(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	var returnZeroVer atomic.Bool
	hb := &r80TopCHookBackend{
		mem: mem,
		onGetDocsByIDs: func(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
			res, err := mem.GetDocsByIDs(ctx, db, table, ids)
			if returnZeroVer.Load() {
				for k, v := range res {
					v.Version = 0
					res[k] = v
				}
			}
			return res, err
		},
		onGetDocByID: func(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
			h, found, err := mem.GetDocByID(ctx, db, table, id)
			if returnZeroVer.Load() && h != nil {
				h.Version = -1
			}
			return h, found, err
		},
	}
	s := r80TopCNewServer(t, "es_r80tc_bulk", hb)

	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_b1", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_b2", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_b_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r80TopCMustOK(t, s, http.MethodPost, "/r80tc_b_closed/_close", "")
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_b_rt", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/_index_template/r80tc_bds_t", `{"index_patterns":["r80tc_bds*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/_data_stream/r80tc_bds", "")
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_ts", `{"settings":{"index":{"mode":"time_series","routing_path":["k"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"k":{"type":"keyword","time_series_dimension":true}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/_ingest/pipeline/r80tc_fail", `{"processors":[{"fail":{"message":"boom"}}]}`)
	r80TopCMustOK(t, s, http.MethodPut, "/_ingest/pipeline/r80tc_reroute", `{"processors":[{"set":{"field":"_index","value":"r80tc_b2"}}]}`)
	r80TopCMustOK(t, s, http.MethodPut, "/_ingest/pipeline/r80tc_noop_set", `{"processors":[{"set":{"field":"from_pipe","value":"yes"}}]}`)

	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_b1/_doc/d1?refresh=true", `{"k":"a","n":1}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_b1/_doc/d2?refresh=true", `{"k":"b","n":2}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_b_rt/_doc/r1?routing=rt1&refresh=true", `{"k":"r"}`)

	// Bulk error & evolution branches
	bulkBody := strings.Join([]string{
		`{"index":{"_index":"r80tc_b1","_id":"d3"}}`,
		`{"k":"c","new_col_ev":"ev"}`,
		`{"index":{"_index":"r80tc_b1","_id":"p1","pipeline":"r80tc_fail"}}`,
		`{"k":"p"}`,
		`{"index":{"_index":"r80tc_bds","_id":"ds_explicit"}}`,
		`{"@timestamp":"2025-01-01T00:00:00Z"}`,
		`{"create":{"_index":"r80tc_bds","_id":"ds_bad_ts"}}`,
		`{"k":"no_ts"}`,
		`{"delete":{"_index":"r80tc_ts","_id":"bad_ts_id"}}`,
		`{"update":{"_index":"r80tc_b1","_id":"missing_doc"}}`,
		`{"doc":{"n":10}}`,
		`{"update":{"_index":"r80tc_b1","_id":"d1"}}`,
		`{"script":{"source":"ctx.op = 'create'"}}`,
		`{"update":{"_index":"r80tc_b1","_id":"d2","pipeline":"r80tc_noop_set"}}`,
		`{"doc":{"k":"b"}}`,
		`{"index":{"_index":"r80tc_b_rt","_id":"r_nort"}}`,
		`{"k":"x"}`,
		`{"delete":{"_index":"r80tc_b1","_id":"nf_ext","version":3,"version_type":"external"}}`,
		`{"delete":{"_index":"r80tc_b1","_id":"d2","version":5,"version_type":"external"}}`,
		`{"index":{"_index":"r80tc_b1","_id":"bad_shred"}}`,
		`{"k":"x","n":"not_a_number"}`,
		"",
	}, "\n")
	if rec := r80TopCReq(t, s, http.MethodPost, "/_bulk?refresh=true", bulkBody, nil, nil); rec.Code != 200 {
		t.Fatalf("bulk failed: %d %s", rec.Code, rec.Body.String())
	}

	// Bulk require_alias=true on concrete index
	if rec := r80TopCReq(t, s, http.MethodPost, "/_bulk?require_alias=true", `{"index":{"_index":"r80tc_b1","_id":"ra1"}}`+"\n"+`{"k":"a"}`+"\n", nil, nil); rec.Code != 200 {
		t.Fatalf("bulk require_alias failed: %d %s", rec.Code, rec.Body.String())
	}

	// Bulk RBAC / auto_put / DLS / reroute denied
	dlsP := r80TopCLimitedPrincipal("dls_u", "r80tc_b1", []string{"write", "index", "create_doc"}, nil, `{"term":{"k":"only_this"}}`)
	dlsBulk := strings.Join([]string{
		`{"index":{"_index":"r80tc_b1","_id":"d1"}}`,
		`{"k":"a","n":99}`,
		`{"index":{"_index":"r80tc_b1","_id":"unm1"}}`,
		`{"k":"a","brand_new_f":"x"}`,
		`{"create":{"_index":"r80tc_b1","_id":"rer1","pipeline":"r80tc_reroute"}}`,
		`{"k":"a"}`,
		"",
	}, "\n")
	if rec := r80TopCReq(t, s, http.MethodPost, "/_bulk", dlsBulk, nil, dlsP); rec.Code != 200 {
		t.Fatalf("dls bulk failed: %d %s", rec.Code, rec.Body.String())
	}

	// handleUpdateDoc uncovered branches
	if rec := r80TopCReq(t, s, http.MethodPost, "/r80tc_b1/_update/d1", `{"script":{"source":"ctx.op = 'create'"}}`, nil, nil); rec.Code != 400 && rec.Code != 409 {
		t.Fatalf("expected 400/409 on _update create op, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/r80tc_b1/_update/d1?pipeline=r80tc_noop_set", `{"doc":{"k":"a"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("expected 200 on _update noop+pipeline, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/r80tc_b_rt/_update/r1", `{"doc":{"k":"r2"}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 routing missing on _update, got %d %s", rec.Code, rec.Body.String())
	}
	returnZeroVer.Store(true)
	if rec := r80TopCReq(t, s, http.MethodPost, "/r80tc_b1/_update/d1", `{"doc":{"n":55}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("expected 200 on _update with negative version hook, got %d %s", rec.Code, rec.Body.String())
	}
	returnZeroVer.Store(false)

	// handleUpdateByQuery & handleDeleteByQuery uncovered branches
	flsP := r80TopCLimitedPrincipal("fls_ubq", "r80tc_b1", []string{"read", "write", "index", "delete", "manage"}, map[string]any{"grant": []any{"k"}}, "")
	for _, tc := range []struct {
		path string
		body string
		p    *securityPrincipalR67
		want int
	}{
		{"/r80tc_b1/_update_by_query", `{bad`, nil, 400},
		{"/r80tc_b1/_update_by_query", `{"slice":{"id":5,"max":2}}`, nil, 400},
		{"/r80tc_b1/_update_by_query?conflicts=bad", `{}`, nil, 400},
		{"/r80tc_b_closed/_update_by_query", `{}`, nil, 400},
		{"/r80tc_b1/_update_by_query?max_docs=1", `{"slices":2}`, nil, 400},
		{"/r80tc_b1/_update_by_query", `{"query":{"term":{"k":"a"}}}`, flsP, 403},
		{"/r80tc_b1/_update_by_query", `{"query":{"script":{"script":{"source":"doc['n'].value > 999999"}}}}`, nil, 200},
		{"/r80tc_b1/_update_by_query?pipeline=r80tc_reroute", `{"query":{"term":{"_id":"d1"}}}`, dlsP, 403},
		{"/r80tc_b1/_delete_by_query", `{bad`, nil, 400},
		{"/r80tc_b1/_delete_by_query", `{"query":{"match_all":{}},"slice":{"id":5,"max":2}}`, nil, 400},
		{"/r80tc_b1/_delete_by_query?conflicts=bad", `{"query":{"match_all":{}}}`, nil, 400},
		{"/r80tc_b_closed/_delete_by_query", `{"query":{"match_all":{}}}`, nil, 400},
		{"/r80tc_b1/_delete_by_query?max_docs=1", `{"query":{"match_all":{}},"slices":2}`, nil, 400},
		{"/r80tc_b1/_delete_by_query", `{"query":{"match_all":{}}}`, r80TopCLimitedPrincipal("no_del", "r80tc_b1", []string{"read"}, nil, ""), 403},
		{"/r80tc_b1/_delete_by_query?scroll_size=1", `{"query":{"script":{"script":{"source":"doc['n'].value > 0"}}}}`, nil, 200},
	} {
		rec := r80TopCReq(t, s, http.MethodPost, tc.path, tc.body, nil, tc.p)
		if rec.Code != tc.want {
			t.Fatalf("POST %s body=%s: got %d (%s), want %d", tc.path, tc.body, rec.Code, rec.Body.String(), tc.want)
		}
	}
}

func TestRound80TopC_SearchAndMSearchBranches(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	hb := &r80TopCHookBackend{mem: mem}
	s := r80TopCNewServer(t, "es_r80tc_search", hb)

	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_s1", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"ts":{"type":"date"},"vec":{"type":"dense_vector","dims":2}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_s2", `{"mappings":{"properties":{"k":{"type":"long"},"n":{"type":"long"}}}}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_s_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r80TopCMustOK(t, s, http.MethodPost, "/r80tc_s_closed/_close", "")
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_s1/_doc/1?refresh=true", `{"k":"a","n":10,"ts":"2024-01-01T00:00:00Z","vec":[1.0,0.0]}`)
	r80TopCMustOK(t, s, http.MethodPut, "/r80tc_s2/_doc/2?refresh=true", `{"k":100,"n":20}`)

	// handleSearch error paths
	if rec := r80TopCReq(t, s, http.MethodPost, "/r80tc_s1/_search", `{"collapse":{"field":"k","collapse":{"field":"n"}}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 second level collapse, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/r80tc_s1/_search", `{"collapse":{"field":"k","inner_hits":[{"size":-1}]}}`, map[string]string{"Accept": "application/vnd.elasticsearch+json; compatible-with=8"}, nil); rec.Code != 400 {
		t.Fatalf("expected 400 unnamed collapse inner_hits in ES8 mode, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/r80tc_s1/_search", `{"knn":{"field":"vec","query_vector":[1.0,0.0],"k":0,"num_candidates":5}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 invalid knn k=0, got %d %s", rec.Code, rec.Body.String())
	}
	// Hybrid query + alias filter + max_regex_length transpiler error
	r80TopCMustOK(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r80tc_s1","alias":"r80tc_s1_flt","filter":{"term":{"k":"a"}}}}]}`)
	if rec := r80TopCReq(t, s, http.MethodPost, "/r80tc_s1_flt/_search", `{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"term":{"n":10}}}}],"filter":{"term":{"n":10}}}}}`, nil, nil); rec.Code != 200 && rec.Code != 400 {
		t.Fatalf("unexpected status for hybrid alias filter: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/r80tc_s1/_search", `{"query":{"regexp":{"k":"a{1,50000}"}}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 max_regex_length exceeded, got %d %s", rec.Code, rec.Body.String())
	}

	// Raw query cache hit with unindexed field auto-promote tracking
	qBody := `{"query":{"term":{"unidx_f":"v"}}}`
	r80TopCMustOK(t, s, http.MethodPost, "/r80tc_s1/_search", qBody)
	r80TopCMustOK(t, s, http.MethodPost, "/r80tc_s1/_search", qBody)

	// _msearch branches
	noRead := r80TopCLimitedPrincipal("noread", "r80tc_other", []string{"read"}, nil, "")
	msearchBody := strings.Join([]string{
		`{"index":"r80tc_s1"}`,
		`{"knn":{"field":"vec","query_vector":[1.0,0.0],"k":0,"num_candidates":5}}`,
		`{"index":"r80tc_s*","expand_wildcards":"closed","allow_no_indices":false}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r80tc_missing"}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r80tc_s1"}`,
		`{"query":{"match_all":{}},"docvalue_fields":["k"]}`,
		"",
	}, "\n")
	if rec := r80TopCReq(t, s, http.MethodPost, "/_msearch", msearchBody, nil, nil); rec.Code != 200 {
		t.Fatalf("expected 200 _msearch, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_msearch", `{"index":"r80tc_s1"}`+"\n"+`{"query":{"match_all":{}}}`+"\n", nil, noRead); rec.Code != 200 {
		t.Fatalf("expected 200 _msearch rbac item error, got %d %s", rec.Code, rec.Body.String())
	}

	// executeSearchRequest direct calls covering context & agg & multi-index edge branches
	httpR := httptest.NewRequest(http.MethodPost, "/r80tc_s1/_search", nil)
	ctxWithHTTP := withHTTPRequestCtxR69(context.Background(), httpR)
	if _, st, _, _ := s.executeSearchRequest(ctxWithHTTP, "r80tc_s1", &esast.SearchRequest{}); st != 200 {
		t.Fatalf("expected 200 executeSearchRequest with httpReq ctx, got %d", st)
	}

	// Cross-index terms value-type failure & from >= len(allHits) & script_fields without fields
	if _, st, _, _ := s.executeSearchRequest(ctxWithHTTP, "r80tc_s1,r80tc_s2", &esast.SearchRequest{
		From: r80TopCIntPtr(100),
		Size: r80TopCIntPtr(5),
		ScriptFields: map[string]any{
			"sf1": map[string]any{"script": map[string]any{"source": "1 + 1"}},
		},
		Aggs: map[string]esast.AggSpec{
			"t": {Terms: &esast.TermsAggSpec{Field: "k", ValueType: "string"}},
		},
	}); st != 200 {
		t.Fatalf("expected 200 cross-index search, got %d", st)
	}

	// AutoDateHistogram two-phase rewrite
	if _, st, _, _ := s.executeSearchRequest(ctxWithHTTP, "r80tc_s1", &esast.SearchRequest{
		Size: r80TopCIntPtr(0),
		Aggs: map[string]esast.AggSpec{
			"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts", Buckets: 5}},
		},
	}); st != 200 {
		t.Fatalf("expected 200 auto_date_histogram, got %d", st)
	}

	// Terms order path
	if _, st, _, _ := s.executeSearchRequest(ctxWithHTTP, "r80tc_s1", &esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{Field: "k", Order: map[string]any{"avg_n": "asc"}},
				Aggs:  map[string]esast.AggSpec{"avg_n": {Avg: &esast.MetricAggSpec{Field: "n"}}},
			},
		},
	}); st != 200 && st != 400 {
		t.Fatalf("unexpected status on terms order path: %d", st)
	}

	// extractNestedElementsAtPath & buildNestedInnerHitsForHitWithOpts edge branches
	if got := extractNestedElementsAtPath(map[string]any{"a": "not_map"}, []string{"a", "b"}); got != nil {
		t.Fatalf("expected nil for scalar nested path")
	}
	if got := extractNestedElementsAtPath(map[string]any{"a": 123}, []string{"a"}); got != nil {
		t.Fatalf("expected nil for numeric nested leaf")
	}

	nestSchema := schema.CompileIndexSchema("es_r80tc", "nest_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "text", Store: r80TopCBoolPtr(true)},
					"num":  {Type: "long"},
				},
			},
		},
	})
	nestHit := HitRow{
		Index:     "nest_idx",
		ID:        "1",
		Version:   0,
		RawSource: json.RawMessage(`{"items":[{"name":"hello world","num":10},{"name":"other","num":20}]}`),
		Source:    json.RawMessage(`{"items":[{"name":"hello world","num":10},{"name":"other","num":20}]}`),
		Schema:    nestSchema,
	}
	nq := &esast.NestedQuery{
		Path: "items",
		Query: esast.Query{
			ScriptScore: &esast.ScriptScoreQuery{
				Query:  &esast.Query{MatchAll: map[string]any{}},
				Script: map[string]any{"source": "doc['items.num'].value * 2"},
			},
		},
		InnerHits: &esast.InnerHitsSpec{
			Name:             "items",
			Version:          true,
			SeqNoPrimaryTerm: true,
			Highlight: &esast.HighlightSpec{
				Fields: map[string]any{"name": map[string]any{}, "*": map[string]any{}},
			},
		},
	}
	ihOut := buildNestedInnerHitsForHitWithOpts(nestHit, "nest_idx", nestSchema, nq, false)
	if ihOut == nil {
		t.Fatalf("expected non-nil inner_hits output")
	}
}

func TestRound80TopC_SecurityAndApplicationAPIs(t *testing.T) {
	t.Parallel()
	s := r80TopCNewServer(t, "es_r80tc_sec", nil)
	s.SetAllowTestFixtureAuth(true)

	// handleApplicationAPI uncovered branches
	if rec := r80TopCReq(t, s, http.MethodPut, "/_application/search_application/app1", `{bad`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 bad JSON on put search_application, got %d", rec.Code)
	}
	s.mu.Lock()
	s.searchApplications = nil
	s.aliases = nil
	s.analyticsCollections = nil
	s.mu.Unlock()
	if rec := r80TopCReq(t, s, http.MethodPut, "/_application/search_application/app1", `{"indices":["*"]}`, nil, r80TopCAdminPrincipal()); rec.Code != 200 {
		t.Fatalf("expected 200 put search_application with nil maps, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_application/search_application/app1/_render_query", `{bad`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 bad JSON on _render_query, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPatch, "/_application/search_application/app1", `{}`, nil, nil); rec.Code != 405 {
		t.Fatalf("expected 405 PATCH search_application, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPut, "/_application/analytics/coll1", ``, nil, nil); rec.Code != 200 {
		t.Fatalf("expected 200 put analytics with nil map, got %d %s", rec.Code, rec.Body.String())
	}

	// handleSecurityAPI uncovered branches
	admin := r80TopCAdminPrincipal()
	nonAdmin := r80TopCLimitedPrincipal("plain_u", "idx*", []string{"read"}, nil, "")
	apiKeyP := &securityPrincipalR67{username: "ak_u", authType: "api_key", roles: []string{"superuser"}, isStaticAdmin: true}

	// Create user with nil map, then update retaining __password_sha256, then check disabled _has_privileges
	s.mu.Lock()
	s.securityUsers = nil
	s.securityRoles = nil
	s.securitySessions = nil
	s.securityServiceTokens = nil
	s.securityRoleMappings = nil
	s.mu.Unlock()

	if rec := r80TopCReq(t, s, http.MethodPut, "/_security/user/r80tc_u1", `{"password":"pw1","roles":["superuser"],"enabled":false}`, nil, admin); rec.Code != 200 {
		t.Fatalf("put user failed: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	if u := s.securityUsers["r80tc_u1"]; u != nil {
		delete(u, "__password_pbkdf2")
		u["__password_sha256"] = "dummy_sha256"
	}
	s.mu.Unlock()
	if rec := r80TopCReq(t, s, http.MethodPut, "/_security/user/r80tc_u1", `{"roles":["superuser"],"enabled":false}`, nil, admin); rec.Code != 200 {
		t.Fatalf("update user failed: %d %s", rec.Code, rec.Body.String())
	}

	// Token/API-key auth cannot change password
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/user/_password", `{"password":"pw2"}`, nil, apiKeyP); rec.Code != 403 {
		t.Fatalf("expected 403 for api_key changing password, got %d %s", rec.Code, rec.Body.String())
	}
	// Disabled user _has_privileges check
	if rec := r80TopCReq(t, s, http.MethodGet, "/_security/user/_has_privileges", `{"cluster":["all"]}`, nil, &securityPrincipalR67{username: "r80tc_u1", roles: []string{"superuser"}}); rec.Code >= 500 {
		t.Fatalf("unexpected error on _has_privileges for disabled user: %d %s", rec.Code, rec.Body.String())
	}
	// Unauthenticated / unauthorized user password & delete
	if rec := r80TopCReq(t, s, http.MethodPut, "/_security/user/r80tc_u1/_password", `{"password":"pw2"}`, nil, nil); rec.Code != 401 {
		t.Fatalf("expected 401 unauthenticated _password, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPut, "/_security/user/r80tc_u1/_password", `{"password":"pw2"}`, nil, nonAdmin); rec.Code != 403 {
		t.Fatalf("expected 403 non-admin _password, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodDelete, "/_security/user/r80tc_u1", ``, nil, nonAdmin); rec.Code != 403 {
		t.Fatalf("expected 403 non-admin delete user, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodDelete, "/_security/user/bad*name", ``, nil, admin); rec.Code != 400 {
		t.Fatalf("expected 400 bad user name on delete, got %d", rec.Code)
	}

	// Bulk roles / role validation / clear_cache / delete
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/role", `{"r1":{"cluster":["all"]}}`, nil, nonAdmin); rec.Code != 403 {
		t.Fatalf("expected 403 bulk role create, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/role", `{"r1":"not_a_map"}`, nil, admin); rec.Code != 400 {
		t.Fatalf("expected 400 non-map bulk role, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/role", `{"r80tc_r1":{"cluster":["all"]}}`, nil, admin); rec.Code != 200 {
		t.Fatalf("expected 200 bulk role create, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/role/r80tc_r1/_clear_cache", ``, nil, nonAdmin); rec.Code != 403 {
		t.Fatalf("expected 403 clear_cache, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/role/bad*role/_clear_cache", ``, nil, admin); rec.Code != 400 {
		t.Fatalf("expected 400 bad role name clear_cache, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPut, "/_security/role/r80tc_r1", `{}`, nil, nonAdmin); rec.Code != 403 {
		t.Fatalf("expected 403 put role, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodGet, "/_security/role/bad*role", ``, nil, admin); rec.Code != 400 {
		t.Fatalf("expected 400 bad role name get, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodGet, "/_security/role/r80tc_r1,,", ``, nil, admin); rec.Code != 200 {
		t.Fatalf("expected 200 get role with empty comma seg, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodDelete, "/_security/role/r80tc_r1", ``, nil, nonAdmin); rec.Code != 403 {
		t.Fatalf("expected 403 delete role, got %d", rec.Code)
	}

	// API key & OAuth2 & Service token & Role mapping edge branches
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/api_key", `{"name":"ak1"}`, nil, nil); rec.Code != 401 {
		t.Fatalf("expected 401 unauth create api_key, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"elastic","password":"bad","api_key":{"name":"ak2"},"run_as":"test_admin"}`, nil, admin); rec.Code != 401 && rec.Code != 400 {
		t.Fatalf("expected 400/401 on grant, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodGet, "/_security/api_key", ``, nil, nil); rec.Code != 401 {
		t.Fatalf("expected 401 get api_key, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/api_key/_query", `{}`, nil, nil); rec.Code != 401 {
		t.Fatalf("expected 401 query api_key, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/api_key/_query", `{}`, nil, &securityPrincipalR67{
		username: "empty_meta_u",
		roles:    []string{"r80tc_r1"},
	}); rec.Code != 200 {
		t.Fatalf("expected 200 query api_key for manage role, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, nil, &securityPrincipalR67{
		username: "cc_u",
		metadata: map[string]any{"k": "v"},
	}); rec.Code != 200 {
		t.Fatalf("expected 200 oauth2 client_credentials, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/t1", `{}`, nil, nil); rec.Code != 401 {
		t.Fatalf("expected 401 unauth service token, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/t1", `{}`, nil, nonAdmin); rec.Code != 403 {
		t.Fatalf("expected 403 non-admin create service token, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/t1", `{}`, nil, admin); rec.Code != 200 {
		t.Fatalf("expected 200 create service token, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodDelete, "/_security/service/elastic/fleet-server/credential/token/t1", ``, nil, nonAdmin); rec.Code != 403 {
		t.Fatalf("expected 403 non-admin delete service token, got %d", rec.Code)
	}
	if rec := r80TopCReq(t, s, http.MethodPut, "/_security/role_mapping/rm1", `{"roles":["r80tc_r1"],"enabled":true,"rules":{"field":{"username":"*"}}}`, nil, admin); rec.Code != 200 {
		t.Fatalf("expected 200 put role_mapping with nil map, got %d %s", rec.Code, rec.Body.String())
	}

	// OAuth2 password -> refresh on disabled user; API key grant run_as; delete privilege & user with API keys
	if rec := r80TopCReq(t, s, http.MethodPut, "/_security/user/r80tc_grant_u", `{"password":"pw1","roles":["superuser"],"enabled":true}`, nil, admin); rec.Code >= 300 {
		t.Fatalf("PUT user failed: %d %s", rec.Code, rec.Body.String())
	}
	tokRec := r80TopCReq(t, s, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"r80tc_grant_u","password":"pw1"}`, nil, nil)
	if tokRec.Code != 200 {
		t.Fatalf("oauth2 password token failed: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokBody map[string]any
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokBody)
	refTok, _ := tokBody["refresh_token"].(string)

	for _, ra := range []string{"test_admin", "kibana_system", "unknown_run_as"} {
		_ = r80TopCReq(t, s, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"r80tc_grant_u","password":"pw1","run_as":"`+ra+`","api_key":{"name":"ak_`+ra+`"}}`, nil, admin)
	}
	if rec := r80TopCReq(t, s, http.MethodPut, "/_security/user/r80tc_grant_u/_disable", ``, nil, admin); rec.Code >= 300 {
		t.Fatalf("disable user failed: %d %s", rec.Code, rec.Body.String())
	}
	if refTok != "" {
		if rec := r80TopCReq(t, s, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"refresh_token","refresh_token":"`+refTok+`"}`, nil, nil); rec.Code != 401 {
			t.Fatalf("expected 401 refresh on disabled user, got %d %s", rec.Code, rec.Body.String())
		}
	}
	s.mu.Lock()
	if s.securityAPIKeys == nil {
		s.securityAPIKeys = make(map[string]map[string]any)
	}
	s.securityAPIKeys["nil_k"] = nil
	s.securityAPIKeys["empty_owner_k"] = map[string]any{}
	s.mu.Unlock()
	if rec := r80TopCReq(t, s, http.MethodDelete, "/_security/user/r80tc_grant_u", ``, nil, admin); rec.Code != 200 {
		t.Fatalf("expected 200 delete user, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPut, "/_security/privilege/app_x/p1", `{"actions":["read"]}`, nil, admin); rec.Code >= 300 {
		t.Fatalf("PUT privilege p1 failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodPut, "/_security/privilege/app_x/p2", `{"actions":["write"]}`, nil, admin); rec.Code >= 300 {
		t.Fatalf("PUT privilege p2 failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80TopCReq(t, s, http.MethodDelete, "/_security/privilege/app_x/p1", ``, nil, admin); rec.Code != 200 {
		t.Fatalf("expected 200 delete privilege p1 leaving p2, got %d %s", rec.Code, rec.Body.String())
	}
}
