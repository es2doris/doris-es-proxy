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
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r80SBHookBackend struct {
	mem              *MemoryBackend
	onQueryHits      func(ctx context.Context, sql string) ([]HitRow, error)
	onQueryAggs      func(ctx context.Context, sql string) ([]AggRow, error)
	onQueryRows      func(ctx context.Context, sql string) ([]map[string]any, error)
	onGetDocByID     func(ctx context.Context, db, table, id string) (*HitRow, bool, error)
	onGetDocsByIDs   func(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error)
	onStreamLoad     func(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error
	onDeleteDocsByID func(ctx context.Context, db, table string, ids []string) error
}

func (b *r80SBHookBackend) Ping(ctx context.Context) error { return b.mem.Ping(ctx) }
func (b *r80SBHookBackend) ExecDDL(ctx context.Context, ddl string) error {
	return b.mem.ExecDDL(ctx, ddl)
}
func (b *r80SBHookBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.onQueryHits != nil {
		return b.onQueryHits(ctx, sql)
	}
	return b.mem.QueryHits(ctx, sql)
}
func (b *r80SBHookBackend) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	if b.onQueryAggs != nil {
		return b.onQueryAggs(ctx, sql)
	}
	return b.mem.QueryAggs(ctx, sql)
}
func (b *r80SBHookBackend) QueryRows(ctx context.Context, sql string) ([]map[string]any, error) {
	if b.onQueryRows != nil {
		return b.onQueryRows(ctx, sql)
	}
	return b.mem.QueryRows(ctx, sql)
}
func (b *r80SBHookBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if b.onGetDocByID != nil {
		return b.onGetDocByID(ctx, db, table, id)
	}
	return b.mem.GetDocByID(ctx, db, table, id)
}
func (b *r80SBHookBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	if b.onGetDocsByIDs != nil {
		return b.onGetDocsByIDs(ctx, db, table, ids)
	}
	return b.mem.GetDocsByIDs(ctx, db, table, ids)
}
func (b *r80SBHookBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if b.onStreamLoad != nil {
		return b.onStreamLoad(ctx, table, ndjson, syncRefresh)
	}
	return b.mem.StreamLoad(ctx, table, ndjson, syncRefresh)
}

type r80SBPhysDelHookBackend struct {
	*r80SBHookBackend
}

func (b *r80SBPhysDelHookBackend) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	if b.onDeleteDocsByID != nil {
		return b.onDeleteDocsByID(ctx, db, table, ids)
	}
	return b.mem.DeleteDocsByIDs(ctx, db, table, ids)
}

func r80SBNewServer(t *testing.T, db string, backend DorisBackend) *Server {
	t.Helper()
	if backend == nil {
		backend = NewMemoryBackend(false)
	}
	s := NewServer(db, backend, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

func r80SBReq(t *testing.T, s *Server, method, path, body string, headers map[string]string, p *securityPrincipalR67) *httptest.ResponseRecorder {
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

func r80SBMustOK(t *testing.T, s *Server, method, path, body string) {
	t.Helper()
	rec := r80SBReq(t, s, method, path, body, nil, nil)
	if rec.Code >= 300 {
		t.Fatalf("%s %s failed (%d): %s", method, path, rec.Code, rec.Body.String())
	}
}

func r80SBLimitedPrincipal(name, idxPattern string, privs []string, fls map[string]any, dls string) *securityPrincipalR67 {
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

func TestRound80CovSearchBulk_SearchExecCore(t *testing.T) {
	t.Parallel()
	s := r80SBNewServer(t, "es_r80sb_search_core", nil)

	r80SBMustOK(t, s, http.MethodPut, "/r80_idx1", `{"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"},"vec":{"type":"dense_vector","dims":2}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_idx1/_doc/1?refresh=true", `{"title":"alpha beta","tag":"a","vec":[1.0,0.0]}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_closed", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`)
	r80SBMustOK(t, s, http.MethodPost, "/r80_closed/_close", "")

	es8Hdr := map[string]string{"Accept": "application/vnd.elasticsearch+json; compatible-with=8"}
	es7Hdr := map[string]string{"Accept": "application/vnd.elasticsearch+json; compatible-with=7"}

	// handleSearch error paths & deprecation warnings
	badCases := []struct {
		path string
		body string
		hdrs map[string]string
		want int
	}{
		{"/r80_idx1/_search", `{"from":-1}`, es8Hdr, 400},
		{"/r80_idx1/_search", `{"collapse":{"field":"tag","inner_hits":[{"size":-1}]}}`, es8Hdr, 400},
		{"/r80_idx1/_search", `{"collapse":{"field":"tag"},"rescore":[{"query":{"rescore_query":{"match_all":{}}}}]}`, es7Hdr, 200},
		{"/r80_idx1/_search", `{"knn":{"field":"vec","query_vector":[1.0,0.0],"k":0,"num_candidates":1}}`, es8Hdr, 400},
		{"/r80_idx1/_search?include_named_queries_score=notbool", `{}`, es8Hdr, 400},
		{"/r80_idx1/_search", `{"indices_boost":{"r80_idx1":2.0},"docvalue_fields":[{"field":"tag","format":"use_field_mapping"}]}`, es7Hdr, 200},
		{"/r80_idx1/_search?rest_total_hits_as_int=true", `{"query":{"match_all":{}}}`, es7Hdr, 200},
		{"/r80_idx1/_search?rest_total_hits_as_int=true", `{"query":{"match_all":{}}}`, es7Hdr, 200}, // cache hit when canServeRaw=false
		{"/r80_idx*/_search?expand_wildcards=none&allow_no_indices=true&scroll=1m&rest_total_hits_as_int=true", `{}`, es7Hdr, 200},
		{"/r80_idx*/_search?expand_wildcards=closed&allow_no_indices=true&scroll=1m&rest_total_hits_as_int=true", `{}`, es7Hdr, 200},
		{"/r80_idx*/_search?expand_wildcards=closed&allow_no_indices=false", `{}`, es8Hdr, 404},
		{"/r80_closed/_search?ignore_unavailable=false", `{}`, es8Hdr, 400},
		{"/r80_idx1/_search?stats=grp1,grp2", `{"query":{"match_all":{}}}`, es8Hdr, 200},
	}
	for _, tc := range badCases {
		rec := r80SBReq(t, s, http.MethodPost, tc.path, tc.body, tc.hdrs, nil)
		if rec.Code != tc.want {
			t.Fatalf("POST %s body=%s: got %d (%s), want %d", tc.path, tc.body, rec.Code, rec.Body.String(), tc.want)
		}
	}

	// handleSearch error string prefix branches via malformed AST / collapse
	for _, body := range []string{
		`{"collapse":{"field":"tag","collapse":{"field":"tag"}}}`,
		`{"query":{"unknown_xyz_query":{}}}`,
		`{"rank":{"rrf":{"window_size":5}},"size":10}`,
	} {
		rec := r80SBReq(t, s, http.MethodPost, "/r80_idx1/_search", body, es8Hdr, nil)
		if rec.Code != 400 {
			t.Fatalf("expected 400 for %s, got %d %s", body, rec.Code, rec.Body.String())
		}
	}

	// handleDorisExplain error branches
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_idx1/_doris/explain", `{bad`, nil, nil); rec.Code != 400 {
		t.Fatalf("doris/explain bad json: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_missing/_doris/explain", `{}`, nil, nil); rec.Code != 200 {
		t.Fatalf("doris/explain synthetic idx: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_missing*/_doris/explain?allow_no_indices=false", `{}`, nil, nil); rec.Code != 200 {
		t.Fatalf("doris/explain missing wildcard: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_closed/_doris/explain", `{}`, nil, nil); rec.Code != 200 {
		t.Fatalf("doris/explain closed idx: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_idx1/_doris/explain", `{"query":{"unknown_xyz_query":{}}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("doris/explain bad ast: %d %s", rec.Code, rec.Body.String())
	}

	// handleCount error branches
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_idx1/_count", `{bad`, nil, nil); rec.Code != 400 {
		t.Fatalf("count bad json: %d", rec.Code)
	}
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_closed/_count", `{}`, nil, nil); rec.Code != 400 {
		t.Fatalf("count closed: %d", rec.Code)
	}

	// handleMSearch branches: knn error, search_type+knn, rrf window error, terminate_after<=0,
	// expand_wildcards=none/closed/invalid, allow_no_indices=false, typed_keys+suggest, filter_path, search_pipeline with hybrid
	r80SBMustOK(t, s, http.MethodPut, "/_search/pipeline/r80_sp", `{"response_processors":[{"normalization-processor":{"normalization":{"technique":"min_max"}}},{"rename":{"field":"took","target_field":"took_renamed"}}]}`)

	msearchPayload := strings.Join([]string{
		`{"index":"r80_idx1"}`,
		`{"knn":{"field":"vec","query_vector":[1.0,0.0],"k":0,"num_candidates":1}}`,
		`{"index":"r80_idx1","search_type":"query_then_fetch"}`,
		`{"knn":{"field":"vec","query_vector":[1.0,0.0],"k":1,"num_candidates":2}}`,
		`{"index":"r80_idx1"}`,
		`{"rank":{"rrf":{"window_size":2}},"size":5}`,
		`{"index":"r80_idx1","terminate_after":0}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r80_idx*","expand_wildcards":"bad_val"}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r80_idx*","expand_wildcards":"none","allow_no_indices":false}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r80_idx*","expand_wildcards":"none","allow_no_indices":true}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r80_idx*","expand_wildcards":"closed","allow_no_indices":true}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r80_closed","ignore_unavailable":false}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r80_idx1","typed_keys":true,"filter_path":"took,suggest,status"}`,
		`{"suggest":{"my_term":{"text":"alpa","term":{"field":"title"}}}}`,
		`{"index":"r80_idx1","search_pipeline":"r80_sp","routing":[1,2]}`,
		`{"query":{"hybrid":{"queries":[{"match":{"title":"alpha"}}]}},"indices_boost":{"r80_idx1":1.5}}`,
		"",
	}, "\n")
	msRec := r80SBReq(t, s, http.MethodPost, "/_msearch?typed_keys=true", msearchPayload, es7Hdr, nil)
	if msRec.Code != 200 {
		t.Fatalf("msearch failed: %d %s", msRec.Code, msRec.Body.String())
	}
	var msOut map[string]any
	if err := json.Unmarshal(msRec.Body.Bytes(), &msOut); err != nil {
		t.Fatalf("msearch decode: %v", err)
	}
	resps, _ := msOut["responses"].([]any)
	if len(resps) != 11 {
		t.Fatalf("expected 11 msearch responses, got %d: %s", len(resps), msRec.Body.String())
	}
	_ = msRec.Header().Get("Warning")

	// Sequential msearch (max_concurrent_shard_requests=1) + PIT index mismatch
	msSeq := r80SBReq(t, s, http.MethodPost, "/r80_idx1/_msearch?max_concurrent_shard_requests=1",
		`{"index":"r80_idx1"}`+"\n"+`{"pit":{"id":"fake"}}`+"\n", nil, nil)
	if msSeq.Code != 400 {
		t.Fatalf("expected 400 for PIT + index path in msearch, got %d %s", msSeq.Code, msSeq.Body.String())
	}
}

func TestRound80CovSearchBulk_SearchHelpersAndSorting(t *testing.T) {
	t.Parallel()

	tl := map[string]esast.TermsLookupSpec{
		"tag": {Index: "lookup_idx", ID: "1", Path: "vals"},
	}
	tlQuery := esast.Query{Terms: &esast.TermsQuery{Lookups: tl}}

	// hasTermsLookupInSearchRequest across all branches
	if hasTermsLookupInSearchRequest(nil) {
		t.Fatalf("nil req should be false")
	}
	reqKNN := &esast.SearchRequest{KNN: []esast.KNNQuery{{Filter: esast.QuerySlice{tlQuery}}}}
	if !hasTermsLookupInSearchRequest(reqKNN) {
		t.Fatalf("expected KNN filter terms lookup true")
	}
	reqRescore := &esast.SearchRequest{Rescore: []esast.RescoreSpec{{Query: &esast.RescoreQuerySpec{RescoreQuery: &tlQuery}}}}
	if !hasTermsLookupInSearchRequest(reqRescore) {
		t.Fatalf("expected rescore terms lookup true")
	}
	reqHL1 := &esast.SearchRequest{Highlight: &esast.HighlightSpec{HighlightQuery: &tlQuery}}
	if !hasTermsLookupInSearchRequest(reqHL1) {
		t.Fatalf("expected highlight query terms lookup true")
	}
	reqHL2 := &esast.SearchRequest{Highlight: &esast.HighlightSpec{
		Fields: map[string]any{"body": esast.HighlightFieldSpec{HighlightQuery: &tlQuery}},
	}}
	if !hasTermsLookupInSearchRequest(reqHL2) {
		t.Fatalf("expected highlight field query terms lookup true")
	}
	reqSort := &esast.SearchRequest{Sort: []esast.SortSpec{{Entry: esast.SortFieldSpec{
		Field:  "nest.f",
		Nested: &esast.NestedSortSpec{Path: "nest", Filter: &tlQuery},
	}}}}
	if !hasTermsLookupInSearchRequest(reqSort) {
		t.Fatalf("expected nested sort filter terms lookup true")
	}
	reqCollapse := &esast.SearchRequest{Collapse: &esast.CollapseSpec{
		Field: "tag",
		InnerHits: []esast.InnerHitsSpec{
			{
				Sort: []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "n.f", Nested: &esast.NestedSortSpec{Path: "n", Filter: &tlQuery}}}},
			},
		},
	}}
	if !hasTermsLookupInSearchRequest(reqCollapse) {
		t.Fatalf("expected collapse inner_hits sort terms lookup true")
	}
	reqAgg := &esast.SearchRequest{Aggs: map[string]esast.AggSpec{
		"a": {Filter: &tlQuery},
	}}
	if !hasTermsLookupInSearchRequest(reqAgg) {
		t.Fatalf("expected agg filter terms lookup true")
	}
	reqSigBG := &esast.SearchRequest{Aggs: map[string]esast.AggSpec{
		"b": {SignificantTerms: &esast.TermsAggSpec{Field: "tag", BackgroundFilter: &tlQuery}},
	}}
	if !hasTermsLookupInSearchRequest(reqSigBG) {
		t.Fatalf("expected sig terms background filter terms lookup true")
	}

	// hasTermsLookupInInnerHits
	if hasTermsLookupInInnerHits(nil) {
		t.Fatalf("nil inner hits should be false")
	}
	if !hasTermsLookupInInnerHits(&esast.InnerHitsSpec{Highlight: &esast.HighlightSpec{HighlightQuery: &tlQuery}}) {
		t.Fatalf("expected inner hits highlight query true")
	}
	if !hasTermsLookupInInnerHits(&esast.InnerHitsSpec{Highlight: &esast.HighlightSpec{Fields: map[string]any{"f": esast.HighlightFieldSpec{HighlightQuery: &tlQuery}}}}) {
		t.Fatalf("expected inner hits highlight field query true")
	}
	if hasTermsLookupInInnerHits(&esast.InnerHitsSpec{}) {
		t.Fatalf("empty inner hits should be false")
	}

	// comparePreparedSortKeysR75 & sortHitRowsSchwartzianR75
	sorts := []esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "ip", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "num", Order: "desc"}},
	}
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.1"}, []any{"10.0.0.2", 1}, sorts); cmp >= 0 {
		t.Fatalf("expected ip < comparison, got %d", cmp)
	}
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.2", 1}, []any{"10.0.0.1", 1}, sorts); cmp <= 0 {
		t.Fatalf("expected ip > comparison, got %d", cmp)
	}
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.1", 1}, []any{"not_an_ip", 1}, sorts); cmp == 0 {
		t.Fatalf("expected fallback compareAny != 0")
	}
	hits := []HitRow{
		{ID: "b", Index: "idx2", Score: 1.0, Source: json.RawMessage(`{"ip":"10.0.0.1","num":5}`)},
		{ID: "a", Index: "idx1", Score: 2.0, Source: json.RawMessage(`{"ip":"10.0.0.1","num":5}`)},
		{ID: "c", Index: "idx1", Score: 1.0, Source: json.RawMessage(`{"ip":"10.0.0.1","num":5}`)},
	}
	sortHitRowsSchwartzianR75(hits, sorts, map[string]*schema.IndexSchema{}, nil, true)
	if hits[0].ID != "a" || hits[1].ID != "c" || hits[2].ID != "b" {
		t.Fatalf("unexpected schwartzian sort order: %+v", []string{hits[0].ID, hits[1].ID, hits[2].ID})
	}

	// hitIsAfterSearchAfter
	if !hitIsAfterSearchAfter(
		HitRow{ID: "2", Source: json.RawMessage(`{"ip":"10.0.0.5"}`)},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip", Order: "asc"}}},
		[]any{"10.0.0.2", "1"},
		nil,
	) {
		t.Fatalf("expected hit to be after search_after")
	}
	if hitIsAfterSearchAfter(
		HitRow{ID: "1", Source: json.RawMessage(`{"ip":"10.0.0.2"}`)},
		[]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "ip", Order: "asc"}}},
		[]any{"10.0.0.5", "1"},
		nil,
	) {
		t.Fatalf("expected hit not to be after search_after")
	}

	// applyTypedKeysToSuggestions
	sugOut := map[string]any{
		"s_comp":   []any{"a"},
		"s_phrase": []any{"b"},
		"s_term":   []any{"c"},
	}
	applyTypedKeysToSuggestions(sugOut, map[string]esast.SuggestSpec{
		"text":      {Text: "hello"},
		"s_comp":    {Completion: &esast.CompletionSuggestSpec{Field: "f"}},
		"s_phrase":  {Phrase: &esast.PhraseSuggestSpec{Field: "f"}},
		"s_term":    {Term: &esast.TermSuggestSpec{Field: "f"}},
		"s_missing": {Term: &esast.TermSuggestSpec{Field: "f"}},
	})
	if _, ok := sugOut["completion#s_comp"]; !ok {
		t.Fatalf("expected completion#s_comp")
	}
	if _, ok := sugOut["phrase#s_phrase"]; !ok {
		t.Fatalf("expected phrase#s_phrase")
	}
	if _, ok := sugOut["term#s_term"]; !ok {
		t.Fatalf("expected term#s_term")
	}

	// trackTotalHitsThreshold
	for _, tc := range []struct {
		v    any
		want int64
		ok   bool
	}{
		{int(42), 42, true},
		{int64(99), 99, true},
		{float64(7.0), 7, true},
		{json.Number("123"), 123, true},
		{true, 0, false},
	} {
		got, ok := trackTotalHitsThreshold(&esast.SearchRequest{TrackTotalHits: tc.v})
		if ok != tc.ok || got != tc.want {
			t.Fatalf("trackTotalHitsThreshold(%T=%v) = (%d, %v), want (%d, %v)", tc.v, tc.v, got, ok, tc.want, tc.ok)
		}
	}
}

func TestRound80CovSearchBulk_ExecuteSearchRequestPaths(t *testing.T) {
	t.Parallel()

	mem := NewMemoryBackend(false)
	var panicHits atomic.Bool
	var panicAggs atomic.Bool
	var panicRows atomic.Bool
	hb := &r80SBHookBackend{
		mem: mem,
		onQueryHits: func(ctx context.Context, sql string) ([]HitRow, error) {
			if panicHits.Load() {
				panic("hits worker boom")
			}
			return mem.QueryHits(ctx, sql)
		},
		onQueryAggs: func(ctx context.Context, sql string) ([]AggRow, error) {
			if panicAggs.Load() {
				panic("aggs worker boom")
			}
			return mem.QueryAggs(ctx, sql)
		},
		onQueryRows: func(ctx context.Context, sql string) ([]map[string]any, error) {
			if panicRows.Load() {
				panic("rows worker boom")
			}
			return mem.QueryRows(ctx, sql)
		},
	}
	s := r80SBNewServer(t, "es_r80sb_exec", hb)

	r80SBMustOK(t, s, http.MethodPut, "/r80_e1", `{"settings":{"index.highlight.max_analyzed_offset":10},"mappings":{"properties":{"body":{"type":"text"},"tag":{"type":"keyword"},"gp":{"type":"geo_point"}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_e1/_doc/1?refresh=true", `{"body":"hello world long text exceeding ten chars","tag":"t1","gp":"40.7128,-74.0060"}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_e2", `{"mappings":{"properties":{"body":{"type":"text"},"tag":{"type":"keyword"}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_e2/_doc/2?refresh=true", `{"body":"second doc","tag":"t2"}`)

	// .tasks RBAC denied and allowed
	r80SBMustOK(t, s, http.MethodPut, "/.tasks", `{"mappings":{"properties":{"completed":{"type":"boolean"}}}}`)
	noPriv := r80SBLimitedPrincipal("nopriv", "r80_e1", []string{"read"}, nil, "")
	if rec := r80SBReq(t, s, http.MethodPost, "/.tasks/_search", `{"query":{"match_all":{}}}`, nil, noPriv); rec.Code != 403 {
		t.Fatalf("expected 403 on .tasks search, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_missing*/_search", `{"query":{"match_all":{}}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("expected 200 on wildcard with no targets, got %d %s", rec.Code, rec.Body.String())
	}

	// Highlight max_analyzed_offset exceeded
	hlRec := r80SBReq(t, s, http.MethodPost, "/r80_e1/_search", `{"query":{"match":{"body":"hello"}},"highlight":{"fields":{"body":{}}}}`, nil, nil)
	if hlRec.Code != 400 {
		t.Fatalf("expected 400 for highlight max_analyzed_offset exceeded, got %d %s", hlRec.Code, hlRec.Body.String())
	}

	// Fields error propagation on zero hits & non-zero hits (_routing format error)
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_e1/_search", `{"query":{"term":{"tag":"missing"}},"fields":[{"field":"_routing","format":"bad"}]}`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 on fields _routing format with 0 hits, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_e1/_search", `{"query":{"match_all":{}},"fields":[{"field":"_routing","format":"bad"}]}`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 on fields _routing format with hits, got %d %s", rec.Code, rec.Body.String())
	}

	// Synthetic source forced via synthetic_source query parameter or index setting
	r80SBMustOK(t, s, http.MethodPut, "/r80_syn", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"k":{"type":"keyword"}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_syn/_doc/1?refresh=true", `{"k":"v1"}`)
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_syn/_search", `{"query":{"match_all":{}}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("synthetic source search failed: %d %s", rec.Code, rec.Body.String())
	}

	// Parallel worker panic recovery in executeSearchRequest (hits, aggs, collapseMax)
	panicHits.Store(true)
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_e1/_search", `{"query":{"match_all":{}},"aggs":{"c":{"terms":{"field":"tag"}}}}`, nil, nil); rec.Code != 500 {
		t.Fatalf("expected 500 on hits worker panic, got %d %s", rec.Code, rec.Body.String())
	}
	panicHits.Store(false)

	panicAggs.Store(true)
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_e1/_search", `{"query":{"match_all":{}},"aggs":{"c":{"terms":{"field":"tag"}}}}`, nil, nil); rec.Code != 500 {
		t.Fatalf("expected 500 on aggs worker panic, got %d %s", rec.Code, rec.Body.String())
	}
	panicAggs.Store(false)

	panicRows.Store(true)
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_e1/_search", `{"query":{"match":{"body":"hello"}},"collapse":{"field":"tag"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("expected collapse query with collapse_max panic fallback to still succeed or return cleanly, got %d %s", rec.Code, rec.Body.String())
	}
	panicRows.Store(false)

	// Multi-index fanout with top_hits preloading via GetDocsByIDs
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_e1,r80_e2/_search", `{"size":0,"aggs":{"t":{"terms":{"field":"tag"},"aggs":{"th":{"top_hits":{"size":1}}}}}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("multi-index top_hits agg failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound80CovSearchBulk_DocCrudBulk(t *testing.T) {
	t.Parallel()

	mem := NewMemoryBackend(false)
	var failStream atomic.Bool
	var failPhysDel atomic.Bool
	hb := &r80SBPhysDelHookBackend{
		r80SBHookBackend: &r80SBHookBackend{
			mem: mem,
			onStreamLoad: func(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
				if failStream.Load() {
					return errors.New("injected stream load failure")
				}
				return mem.StreamLoad(ctx, table, ndjson, syncRefresh)
			},
			onDeleteDocsByID: func(ctx context.Context, db, table string, ids []string) error {
				if failPhysDel.Load() {
					return errors.New("injected physical delete failure")
				}
				return mem.DeleteDocsByIDs(ctx, db, table, ids)
			},
		},
	}
	s := r80SBNewServer(t, "es_r80sb_crud", hb)

	// Setup indices, pipelines, aliases, data streams, TSDB
	r80SBMustOK(t, s, http.MethodPut, "/r80_b1", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_b2", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_b1/_doc/d1?refresh=true", `{"k":"a","n":1}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_b1/_doc/d2?refresh=true", `{"k":"b","n":2}`)
	r80SBMustOK(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r80_b1","alias":"r80_alias","filter":{"term":{"k":"a"}}}}]}`)
	r80SBMustOK(t, s, http.MethodPut, "/_ingest/pipeline/r80_drop", `{"processors":[{"drop":{}}]}`)
	r80SBMustOK(t, s, http.MethodPut, "/_ingest/pipeline/r80_reroute", `{"processors":[{"set":{"field":"_index","value":"r80_b2"}},{"set":{"field":"_id","value":"rerouted_1"}}]}`)
	r80SBMustOK(t, s, http.MethodPut, "/_ingest/pipeline/r80_fail", `{"processors":[{"fail":{"message":"boom"}}]}`)
	r80SBMustOK(t, s, http.MethodPut, "/_index_template/r80_ds_tpl", `{"index_patterns":["r80_ds*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/_data_stream/r80_ds", "")
	r80SBMustOK(t, s, http.MethodPut, "/r80_ts", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}`)

	// parseBulkRequestPayloadR74 MaxBytesError + invalid NDJSON
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_bulk", http.MaxBytesReader(rec, io.NopCloser(strings.NewReader(`{"index":{"_index":"r80_b1"}}`+"\n"+`{"k":"x"}`+"\n")), 5))
		if _, _, _, ok := s.parseBulkRequestPayloadR74(rec, req, ""); ok || rec.Code != 413 {
			t.Fatalf("expected 413 MaxBytesError, got ok=%v code=%d %s", ok, rec.Code, rec.Body.String())
		}
		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader("not-json\n"))
		if _, _, _, ok := s.parseBulkRequestPayloadR74(rec2, req2, ""); ok || rec2.Code != 400 {
			t.Fatalf("expected 400 invalid ndjson, got ok=%v code=%d", ok, rec2.Code)
		}
	}

	// handleBulk rich error & edge paths
	bulkBody := strings.Join([]string{
		`{"index":{"_index":"r80_b1","_id":"auto_1","require_alias":true}}`,
		`{"k":"v"}`,
		`{"index":{"_index":"r80_b1","_id":"d3","pipeline":"r80_drop"}}`,
		`{"k":"v"}`,
		`{"index":{"_index":"r80_b1","_id":"d4","pipeline":"r80_fail"}}`,
		`{"k":"v"}`,
		`{"index":{"_index":"r80_ds","_id":"ds1"}}`,
		`{"@timestamp":"2025-01-01T00:00:00Z"}`,
		`{"create":{"_index":"r80_ds"}}`,
		`{"msg":"no timestamp"}`,
		`{"delete":{"_index":"r80_ds","_id":"ds1"}}`,
		`{"update":{"_index":"r80_ts","_id":"t1"}}`,
		`{"doc":{"val":1}}`,
		`{"delete":{"_index":"r80_ts","_id":"bad_ts_id"}}`,
		`{"create":{"_index":"r80_ts"}}`,
		`{"@timestamp":"2025-01-01T00:00:00Z","val":1}`,
		`{"update":{"_index":"r80_alias","_id":"d2"}}`,
		`{"doc":{"n":10}}`,
		`{"update":{"_index":"r80_alias","_id":"d2"}}`,
		`{"doc":{"n":10},"doc_as_upsert":true}`,
		`{"update":{"_index":"r80_b1","_id":"missing_doc"}}`,
		`{"doc":{"n":10}}`,
		`{"update":{"_index":"r80_b1","_id":"d1"}}`,
		`{"script":{"source":"ctx.op = 'create'"}}`,
		`{"update":{"_index":"r80_b1","_id":"d1","pipeline":"r80_reroute"}}`,
		`{"doc":{"n":1}}`,
		`{"index":{"_index":"r80_b2","_id":"batch_ev1"}}`,
		`{"k":"e1","n":10,"extra_f":"hello"}`,
		`{"index":{"_index":"r80_b2","_id":"batch_ev2"}}`,
		`{"k":"e2","n":20,"extra_f":"world"}`,
		"",
	}, "\n")
	bRec := r80SBReq(t, s, http.MethodPost, "/_bulk?refresh=true", bulkBody, nil, nil)
	if bRec.Code != 200 {
		t.Fatalf("bulk returned %d: %s", bRec.Code, bRec.Body.String())
	}

	// Bulk with limited principal: mapping update forbidden & FLS scripted update forbidden
	flsPrincipal := r80SBLimitedPrincipal("fls_u", "r80_*", []string{"write", "index", "create_doc"}, map[string]any{"grant": []any{"k"}}, "")
	flsBulk := strings.Join([]string{
		`{"index":{"_index":"r80_b1","_id":"unmapped_1"}}`,
		`{"k":"x","brand_new_unmapped":"z"}`,
		`{"update":{"_index":"r80_b1","_id":"d2"}}`,
		`{"script":{"source":"ctx._source.n = 9"}}`,
		"",
	}, "\n")
	if rec := r80SBReq(t, s, http.MethodPost, "/_bulk", flsBulk, nil, flsPrincipal); rec.Code != 200 {
		t.Fatalf("fls bulk failed: %d %s", rec.Code, rec.Body.String())
	}

	// Multi-table bulk physicalDeleteDocs error & streamLoad error
	failPhysDel.Store(true)
	delBulk := `{"delete":{"_index":"r80_b1","_id":"d2"}}` + "\n" + `{"delete":{"_index":"r80_b2","_id":"batch_ev1"}}` + "\n"
	if rec := r80SBReq(t, s, http.MethodPost, "/_bulk", delBulk, nil, nil); rec.Code != 200 {
		t.Fatalf("multi-table bulk physDel error expected 200 item errors, got %d %s", rec.Code, rec.Body.String())
	}
	failPhysDel.Store(false)

	failStream.Store(true)
	idxBulk := `{"index":{"_index":"r80_b1","_id":"s1"}}` + "\n" + `{"k":"a"}` + "\n" + `{"index":{"_index":"r80_b2","_id":"s2"}}` + "\n" + `{"k":"b"}` + "\n"
	if rec := r80SBReq(t, s, http.MethodPost, "/_bulk", idxBulk, nil, nil); rec.Code != 200 {
		t.Fatalf("multi-table bulk streamLoad error expected 200 item errors, got %d %s", rec.Code, rec.Body.String())
	}
	failStream.Store(false)

	// handleUpdateDoc paths: disallowed create op (400), noop+pipeline drop, noop+pipeline reroute, isDelete with physDel error
	r80SBMustOK(t, s, http.MethodPut, "/r80_b1/_doc/u1?refresh=true", `{"k":"a","n":5}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_b1/_doc/u_fail?refresh=true", `{"k":"a","n":5}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_b1/_doc/u_del?refresh=true", `{"k":"a","n":5}`)
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_b1/_update/u1", `{"script":{"source":"ctx.op = 'create'"}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 create op unsupported on _update, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_b1/_update/u1?pipeline=r80_drop", `{"doc":{"k":"a"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("expected 200 on noop+drop pipeline, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_b1/_update/u1?pipeline=r80_reroute", `{"doc":{"k":"a"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("expected 200 on noop+reroute pipeline, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_b1/_update/u_fail?pipeline=r80_fail", `{"doc":{"k":"a"}}`, nil, nil); rec.Code != 400 {
		t.Fatalf("expected 400 on noop+fail pipeline, got %d %s", rec.Code, rec.Body.String())
	}
	failPhysDel.Store(true)
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_b1/_update/u_del", `{"script":{"source":"ctx.op = 'delete'"}}`, nil, nil); rec.Code != 500 {
		t.Fatalf("expected 500 on update script delete physDel error, got %d %s", rec.Code, rec.Body.String())
	}
	failPhysDel.Store(false)

	// handleUpdateByQuery & handleDeleteByQuery paths
	for _, tc := range []struct {
		path string
		body string
		hdrs map[string]string
		p    *securityPrincipalR67
		want int
	}{
		{"/r80_b1/_update_by_query", `{bad`, nil, nil, 400},
		{"/r80_b1/_update_by_query", `{"slice":{"id":2,"max":2}}`, nil, nil, 400},
		{"/r80_b1/_update_by_query?q=(unclosed", ``, nil, nil, 400},
		{"/r80_b1/_update_by_query?conflicts=weird", `{}`, nil, nil, 400},
		{"/r80_b*/_update_by_query?expand_wildcards=none&allow_no_indices=false", `{}`, nil, nil, 404},
		{"/r80_b1/_update_by_query?max_docs=1", `{"slices":2}`, nil, nil, 400},
		{"/r80_b1/_update_by_query", `{"script":{"source":"ctx.op = 'create'"}}`, nil, nil, 400},
		{"/r80_b1/_update_by_query", `{"script":{"source":"ctx._source.n = 1"}}`, nil, flsPrincipal, 403},
		{"/r80_b1/_update_by_query?pipeline=r80_reroute", `{"query":{"term":{"_id":"u_fail"}}}`, nil, nil, 200},
		{"/r80_b1/_delete_by_query", `{bad`, nil, nil, 400},
		{"/r80_b1/_delete_by_query", `{"query":{"match_all":{}},"slice":{"id":2,"max":2}}`, nil, nil, 400},
		{"/r80_b1/_delete_by_query?q=(unclosed", ``, nil, nil, 400},
		{"/r80_b1/_delete_by_query?conflicts=weird", `{"query":{"match_all":{}}}`, nil, nil, 400},
		{"/r80_b*/_delete_by_query?expand_wildcards=none&allow_no_indices=false", `{"query":{"match_all":{}}}`, nil, nil, 404},
		{"/r80_b1/_delete_by_query?max_docs=1", `{"query":{"match_all":{}},"slices":2}`, nil, nil, 400},
		{"/r80_missing_dbq/_delete_by_query?allow_no_indices=false", `{"query":{"match_all":{}}}`, nil, nil, 404},
	} {
		rec := r80SBReq(t, s, http.MethodPost, tc.path, tc.body, tc.hdrs, tc.p)
		if rec.Code != tc.want {
			t.Fatalf("POST %s body=%s: got %d (%s), want %d", tc.path, tc.body, rec.Code, rec.Body.String(), tc.want)
		}
	}

	// Mid-flight version conflict on _update_by_query (abort -> 409, proceed -> 200)
	var bumpOnce atomic.Bool
	hb.onQueryHits = func(ctx context.Context, sql string) ([]HitRow, error) {
		rows, err := mem.QueryHits(ctx, sql)
		if bumpOnce.CompareAndSwap(true, false) {
			_ = r80SBReq(t, s, http.MethodPut, "/r80_b1/_doc/u_del?refresh=true", `{"k":"a","n":99}`, nil, nil)
		}
		return rows, err
	}
	bumpOnce.Store(true)
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_b1/_update_by_query", `{"query":{"term":{"_id":"u_del"}},"script":{"source":"ctx._source.n += 1"}}`, nil, nil); rec.Code != 409 {
		t.Fatalf("expected 409 on mid-flight _update_by_query conflict, got %d %s", rec.Code, rec.Body.String())
	}
	bumpOnce.Store(true)
	if rec := r80SBReq(t, s, http.MethodPost, "/r80_b1/_update_by_query?conflicts=proceed", `{"query":{"term":{"_id":"u_del"}},"script":{"source":"ctx._source.n += 1"}}`, nil, nil); rec.Code != 200 {
		t.Fatalf("expected 200 on mid-flight _update_by_query conflicts=proceed, got %d %s", rec.Code, rec.Body.String())
	}
	hb.onQueryHits = nil
}

func TestRound80CovSearchBulk_Reindex(t *testing.T) {
	t.Parallel()
	s := r80SBNewServer(t, "es_r80sb_reidx", nil)

	r80SBMustOK(t, s, http.MethodPut, "/r80_rsrc", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_rsrc/_doc/1?refresh=true", `{"k":"v1"}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_rclosed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	r80SBMustOK(t, s, http.MethodPost, "/r80_rclosed/_close", "")
	r80SBMustOK(t, s, http.MethodPut, "/_index_template/r80_rds_tpl", `{"index_patterns":["r80_rds*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/_data_stream/r80_rds", "")

	noWrite := r80SBLimitedPrincipal("nowrite", "r80_rsrc", []string{"read"}, nil, "")

	for _, tc := range []struct {
		path string
		body string
		p    *securityPrincipalR67
		want int
	}{
		{"/_reindex", `{"source":{"index":"r80_rsrc"},"dest":{"index":"r80_rdst"},"conflicts":"weird"}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80_rsrc"},"dest":{"index":"r80_rdst","op_type":"bad"}}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80_rsrc"},"dest":{"index":"r80_rdst","version_type":"bad"}}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80_rsrc"},"dest":{"index":"r80_rdst","routing":"badmode"}}`, nil, 400},
		{"/_reindex", `{"source":{"index":["r80_rsrc"]},"dest":{"index":""}}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80_rclosed"},"dest":{"index":"r80_rdst"}}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80_rsrc"},"dest":{"index":"r80_rds","op_type":"index"}}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80_rsrc"},"dest":{"index":"r80_rclosed"}}`, nil, 400},
		{"/_reindex", `{"source":{"index":"r80_rsrc"},"dest":{"index":"r80_new_unauth"}}`, noWrite, 403},
		{"/_reindex", `{"source":{"index":"r80_rsrc"},"dest":{"index":"BadUpper"}}`, nil, 400},
		{"/_reindex", `{"source":{"index":["r80_rsrc"],"routing":["r1","r2"]},"dest":{"index":"r80_plain_dst","routing":"=x","version_type":"external"}}`, nil, 200},
	} {
		rec := r80SBReq(t, s, http.MethodPost, tc.path, tc.body, nil, tc.p)
		if rec.Code != tc.want {
			t.Fatalf("POST %s body=%s: got %d (%s), want %d", tc.path, tc.body, rec.Code, rec.Body.String(), tc.want)
		}
	}
}

func TestRound80CovSearchBulk_RetrieversAndEval(t *testing.T) {
	t.Parallel()
	s := r80SBNewServer(t, "es_r80sb_ret", nil)

	r80SBMustOK(t, s, http.MethodPut, "/r80_ret_src", `{"mappings":{"properties":{"title":{"type":"text"},"key":{"type":"keyword"},"tag":{"type":"keyword"}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_ret_src/_doc/1?refresh=true", `{"title":"alpha [beta](ann1) gamma delta epsilon zeta eta","key":"k1","tag":"t1"}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_ret_lkp", `{"mappings":{"properties":{"key":{"type":"keyword"},"label":{"type":"keyword"}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_ret_lkp/_doc/1?refresh=true", `{"key":"k1","label":"matched_label"}`)

	// validateRetrieverDepthAndFanoutBoundedR73: depth > 16 and fanout > 64 across RRF/Linear/Rule/TextSimilarityReranker
	deep := &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{}}
	for i := 0; i < 17; i++ {
		if i%2 == 0 {
			deep = &esast.RetrieverSpec{Rule: &esast.RuleRetrieverSpec{Retriever: deep}}
		} else {
			deep = &esast.RetrieverSpec{TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{Retriever: deep, Field: "title", InferenceID: "m", InferenceText: "q"}}
		}
	}
	totNodes := 0
	if err := validateRetrieverDepthAndFanoutBoundedR73(deep, 1, &totNodes); err == nil {
		t.Fatalf("expected depth exceeded error")
	}

	manyRRF := &esast.RetrieverSpec{RRF: &esast.RRFRetrieverSpec{Retrievers: make([]esast.RetrieverSpec, 65)}}
	totNodes = 0
	if err := validateRetrieverDepthAndFanoutBoundedR73(manyRRF, 1, &totNodes); err == nil {
		t.Fatalf("expected RRF fanout exceeded error")
	}

	manyLin := &esast.RetrieverSpec{Linear: &esast.LinearRetrieverSpec{Retrievers: make([]esast.LinearSubRetrieverSpec, 65)}}
	totNodes = 0
	if err := validateRetrieverDepthAndFanoutBoundedR73(manyLin, 1, &totNodes); err == nil {
		t.Fatalf("expected Linear fanout exceeded error")
	}

	// executeRRFSearchR62Search error paths: >10000 window, window < size, >64 sub_searches+knn
	winTooBig := 10001
	_, st, _, _ := s.executeRRFSearchR62Search(context.Background(), nil, "r80_ret_src", []string{"r80_ret_src"}, &esast.SearchRequest{
		Rank: &esast.RankSpec{RRF: &esast.RRFSpec{WindowSize: &winTooBig}},
	}, time.Now())
	if st != 400 {
		t.Fatalf("expected 400 for window > 10000, got %d", st)
	}
	winSmall := 5
	szBig := 10
	_, st, _, _ = s.executeRRFSearchR62Search(context.Background(), nil, "r80_ret_src", []string{"r80_ret_src"}, &esast.SearchRequest{
		Size: &szBig,
		Rank: &esast.RankSpec{RRF: &esast.RRFSpec{WindowSize: &winSmall}},
	}, time.Now())
	if st != 400 {
		t.Fatalf("expected 400 for window < size, got %d", st)
	}
	_, st, _, _ = s.executeRRFSearchR62Search(context.Background(), nil, "r80_ret_src", []string{"r80_ret_src"}, &esast.SearchRequest{
		Rank:        &esast.RankSpec{RRF: &esast.RRFSpec{}},
		SubSearches: make([]esast.SubSearchSpec, 65),
	}, time.Now())
	if st != 400 {
		t.Fatalf("expected 400 for >64 sub_searches, got %d", st)
	}

	// executeRRFSearchR62Search with nested RRF retriever, 2 global filters, TrackTotalHits=0 and > windowSize
	reqRRF := &esast.SearchRequest{
		Rank:           &esast.RankSpec{RRF: &esast.RRFSpec{}},
		TrackTotalHits: 0,
		Retriever: &esast.RetrieverSpec{
			RRF: &esast.RRFRetrieverSpec{
				Filter: esast.QuerySlice{
					{MatchAll: map[string]any{}},
					{Term: map[string]esast.TermEntry{"tag": {Value: "t1"}}},
				},
				Retrievers: []esast.RetrieverSpec{
					{Standard: &esast.StandardRetrieverSpec{}},
					{Linear: &esast.LinearRetrieverSpec{Retrievers: []esast.LinearSubRetrieverSpec{
						{Retriever: &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}}},
					}}},
					{Rule: &esast.RuleRetrieverSpec{Retriever: nil}},
					{TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{Retriever: nil}},
				},
			},
		},
	}
	rrfResp, st, eT, eR := s.executeRRFSearchR62Search(context.Background(), nil, "r80_ret_src", []string{"r80_ret_src"}, reqRRF, time.Now())
	if st != 200 || eT != "" {
		t.Fatalf("executeRRFSearchR62Search failed: %d %s %s", st, eT, eR)
	}
	if rrfResp == nil {
		t.Fatalf("expected non-nil rrfResp")
	}

	// resolveLookupRuntimeFieldFetchR62Search paths
	var nilSrv *Server
	if vals, lst, _, _ := nilSrv.resolveLookupRuntimeFieldFetchR62Search(context.Background(), nil, nil, nil, "f", esast.FieldProperty{}); vals != nil || lst != 0 {
		t.Fatalf("expected nil server early return")
	}
	if _, lst, _, _ := s.resolveLookupRuntimeFieldFetchR62Search(context.Background(), map[string]any{}, nil, nil, "lk", esast.FieldProperty{Type: "lookup"}); lst != 400 {
		t.Fatalf("expected 400 for incomplete lookup prop, got %d", lst)
	}
	lkProp := esast.FieldProperty{
		Type:        "lookup",
		TargetIndex: "r80_ret_lkp",
		InputField:  "key",
		TargetField: "key",
		FetchFields: []map[string]any{{"field": "label"}},
	}
	if vals, lst, _, _ := s.resolveLookupRuntimeFieldFetchR62Search(context.Background(), map[string]any{}, nil, nil, "lk", lkProp); vals != nil || lst != 0 {
		t.Fatalf("expected empty on missing input vals, got %v %d", vals, lst)
	}
	scSrc := s.getOrCompileReadOnlySchema(context.Background(), "r80_ret_src")
	vals, lst, lET, lER := s.resolveLookupRuntimeFieldFetchR62Search(context.Background(), map[string]any{}, map[string]any{"key": "k1"}, scSrc, "lk", lkProp)
	if lst != 0 || len(vals) == 0 {
		t.Fatalf("expected successful lookup, got %d %s %s %v", lst, lET, lER, vals)
	}
	// FLS denied on source input_field
	flsDenyReq := httptest.NewRequest(http.MethodPost, "/r80_ret_src/_search", nil)
	flsDenyReq = flsDenyReq.WithContext(reqWithSecurityPrincipalR72(flsDenyReq.Context(),
		r80SBLimitedPrincipal("fls_lk", "r80_ret_*", []string{"read"}, map[string]any{"exclude": []any{"key"}}, "")))
	flsCtx := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: flsDenyReq})
	if vals, lst, _, _ := s.resolveLookupRuntimeFieldFetchR62Search(flsCtx, map[string]any{"key": "k1"}, nil, scSrc, "lk", lkProp); vals != nil || lst != 0 {
		t.Fatalf("expected empty when FLS blocks input_field, got %v %d", vals, lst)
	}

	// emitRuntimeSignificantTextAggRowsR62Search paths
	var sigOut []AggRow
	emitRuntimeSignificantTextAggRowsR62Search("bad", "", esast.AggSpec{}, nil, nil, &sigOut, nil)
	if len(sigOut) != 0 {
		t.Fatalf("expected no rows for non-sig agg")
	}
	filterDup := true
	compileMapR80SB := func(idx, specJSON string) (*schema.IndexSchema, error) {
		var mp esast.MappingSpec
		if uErr := json.Unmarshal([]byte(specJSON), &mp); uErr != nil {
			return nil, uErr
		}
		return schema.CompileIndexSchema("es_compat", idx, &mp), nil
	}
	scAnn, err := compileMapR80SB("r80_ann", `{"properties":{"msg":{"type":"annotated_text"},"tag":{"type":"keyword"}}}`)
	if err != nil {
		t.Fatalf("compile mapping: %v", err)
	}
	fgDocs := []runtimeMatchedDoc{
		{doc: map[string]any{"msg": "one two three four five six seven [ann](tag1)", "tag": "fg"}},
		{doc: map[string]any{"msg": "one two three four five six seven [ann](tag1)", "tag": "fg"}}, // duplicate shingle >= 6
		{doc: map[string]any{"msg": "different rare token here", "tag": "fg"}},
	}
	bgDocs := append(append([]runtimeMatchedDoc(nil), fgDocs...),
		runtimeMatchedDoc{doc: map[string]any{"msg": "common background noise words", "tag": "bg"}},
	)
	sigSpec := esast.AggSpec{
		SignificantText: &esast.TermsAggSpec{
			Field:               "msg",
			Size:                5,
			FilterDuplicateText: &filterDup,
			BackgroundFilter:    &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "bg"}}},
		},
	}
	emitRuntimeSignificantTextAggRowsR62Search("sig_msg", "", sigSpec, fgDocs, bgDocs, &sigOut, scAnn)
	if len(sigOut) == 0 {
		t.Fatalf("expected significant text rows")
	}
	// SignificantTerms on non-text field
	sigTermsSpec := esast.AggSpec{
		SignificantTerms: &esast.TermsAggSpec{Field: "tag", Size: 5},
	}
	sigOut = nil
	emitRuntimeSignificantTextAggRowsR62Search("sig_tag", "", sigTermsSpec, fgDocs, bgDocs, &sigOut, scAnn)
	if len(sigOut) == 0 {
		t.Fatalf("expected significant terms rows on keyword field")
	}
}

func TestRound80CovSearchBulk_SearchFetchAndTasksIngest(t *testing.T) {
	t.Parallel()
	s := r80SBNewServer(t, "es_r80sb_fetch", nil)

	// 1. round61_search_fetch.go: extractUnifiedFieldsR61Search, emitSingleMatchedFieldIntoOutR61Search, formatUnifiedFieldSliceR61Search, extractMetadataFieldR61Search, extractRawStoredValuesForFieldR61Search
	compileMapR80SB := func(idx, specJSON string) (*schema.IndexSchema, error) {
		var mp esast.MappingSpec
		if uErr := json.Unmarshal([]byte(specJSON), &mp); uErr != nil {
			return nil, uErr
		}
		return schema.CompileIndexSchema("es_compat", idx, &mp), nil
	}
	sc, err := compileMapR80SB("r80_f", `{
		"_source":{"enabled":false},
		"properties":{
			"ck":{"type":"constant_keyword","value":"const_v"},
			"flat":{"type":"flattened"},
			"amd":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"]},
			"ul":{"type":"unsigned_long","null_value":"0","store":true},
			"bf":{"type":"byte"},
			"sf":{"type":"short"},
			"inf":{"type":"integer"},
			"ff":{"type":"float"},
			"hf":{"type":"half_float"},
			"scf":{"type":"scaled_float","scaling_factor":10},
			"df":{"type":"double"},
			"bo":{"type":"boolean"},
			"ipf":{"type":"ip"},
			"kw":{"type":"keyword","ignore_above":5},
			"mm":{"type":"murmur3"},
			"dn":{"type":"date_nanos"},
			"dt":{"type":"date"}
		},
		"runtime":{
			"rt_gp":{"type":"geo_point"},
			"rt_gs":{"type":"geo_shape"},
			"rt_comp":{"type":"composite","script":{"source":"emit('sub','val')"},"fields":{"sub":{"type":"keyword"}}}
		}
	}`)
	if err != nil {
		t.Fatalf("compile mapping: %v", err)
	}
	scEnabledSrc, err := compileMapR80SB("r80_fs", `{
		"properties":{
			"ck":{"type":"constant_keyword","value":"const_v"},
			"flat":{"type":"flattened"},
			"amd":{"type":"aggregate_metric_double","metrics":["min","max"]},
			"obj_dis":{"type":"object","enabled":false},
			"ul":{"type":"unsigned_long","null_value":"0","store":true},
			"kw":{"type":"keyword"}
		}
	}`)
	if err != nil {
		t.Fatalf("compile mapping2: %v", err)
	}
	es8Scope := newActiveSearchScopeR63(context.Background(), s, nil, nil)
	hitBase := HitRow{
		ID:          "h1",
		Index:       "r80_f",
		Version:     0,
		HasSeqNo:    false,
		SearchScope: es8Scope,
		Source: json.RawMessage(`{
			"flat":{"a":"x","b":1},
			"amd":{"min":1,"max":9,"ignored_m":3},
			"obj_dis":{"nested":"v"},
			"ul":"",
			"bf":200,
			"sf":40000,
			"inf":99999999999,
			"ff":1.5,
			"hf":2.5,
			"scf":1.23,
			"df":3.14,
			"bo":true,
			"ipf":"127.0.0.1",
			"kw":"toolongstring",
			"mm":"abc",
			"dn":"2025-01-01T00:00:00Z",
			"dt":"2025-01-01T00:00:00Z"
		}`),
	}

	// StoredFields _none_ + Fields -> 400
	if _, st, _, _ := extractUnifiedFieldsR61Search(hitBase, "r80_f", &esast.SearchRequest{
		StoredFields: "_none_",
		Fields:       []esast.FieldRequestSpec{{Field: "kw"}},
	}, sc, nil); st != 400 {
		t.Fatalf("expected 400 stored_fields=_none_ + fields, got %d", st)
	}

	// Invalid runtime geo_point / geo_shape formats -> 400
	if _, st, _, _ := extractUnifiedFieldsR61Search(hitBase, "r80_f", &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{{Field: "rt_gp", Format: "badfmt"}},
	}, sc, map[string]any{"rt_gp": "40.0,-74.0"}); st != 400 {
		t.Fatalf("expected 400 runtime geo_point bad format, got %d", st)
	}
	if _, st, _, _ := extractUnifiedFieldsR61Search(hitBase, "r80_f", &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{{Field: "rt_gs", Format: "badfmt"}},
	}, sc, map[string]any{"rt_gs": "POINT (1 2)"}); st != 400 {
		t.Fatalf("expected 400 runtime geo_shape bad format, got %d", st)
	}
	// Valid runtime geo_point geojson/wkt & geo_shape wkt + composite runtime (on _source-enabled schema)
	scEnabledSrc.RawMapping.Runtime = sc.RawMapping.Runtime
	if out, st, _, errMsg := extractUnifiedFieldsR61Search(hitBase, "r80_fs", &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{
			{Field: "rt_gp", Format: "geojson"},
			{Field: "rt_gs", Format: "wkt"},
			{Field: "rt_comp.sub"},
		},
	}, scEnabledSrc, map[string]any{
		"rt_gp":       []float64{-74.0, 40.0},
		"rt_gs":       "POINT (1 2)",
		"rt_comp.sub": "val",
	}); st != 0 || len(out) < 2 {
		t.Fatalf("expected runtime fields extraction, got st=%d err=%q out=%v", st, errMsg, out)
	}

	// Metadata field errors
	for _, mf := range []string{"_routing", "_version", "_seq_no", "_tsid", "_ts_routing_hash", "_ignored"} {
		if _, st, _, _ := extractUnifiedFieldsR61Search(hitBase, "r80_f", &esast.SearchRequest{
			Fields: []esast.FieldRequestSpec{{Field: mf, Format: "bad"}},
		}, sc, nil); st != 400 {
			t.Fatalf("expected 400 for metadata %s with format, got %d", mf, st)
		}
	}

	// aggregate_metric_double on docvalue_fields -> 400; on fields -> ok
	if _, st, _, _ := extractUnifiedFieldsR61Search(hitBase, "r80_fs", &esast.SearchRequest{
		DocvalueFields: []esast.FieldRequestSpec{{Field: "amd"}},
	}, scEnabledSrc, nil); st != 400 {
		t.Fatalf("expected 400 for amd in docvalue_fields, got %d", st)
	}
	// Format types via formatUnifiedFieldSliceR61Search
	dvSpecs := []esast.FieldRequestSpec{
		{Field: "ul"}, {Field: "bf"}, {Field: "sf"}, {Field: "inf"},
		{Field: "ff", Format: "0.0"}, {Field: "hf", Format: "0.0"}, {Field: "scf", Format: "0.0"},
		{Field: "df", Format: "0.0"}, {Field: "bo"}, {Field: "ipf"}, {Field: "kw"},
		{Field: "mm", Format: "0"}, {Field: "dn"}, {Field: "dt"}, {Field: "flat"},
	}
	if out, st, eT, eR := extractUnifiedFieldsR61Search(hitBase, "r80_f", &esast.SearchRequest{
		DocvalueFields: dvSpecs,
	}, sc, nil); st != 0 || len(out) == 0 {
		t.Fatalf("docvalue_fields formatting failed: %d %s %s", st, eT, eR)
	}
	if out, st, eT, eR := extractUnifiedFieldsR61Search(hitBase, "r80_fs", &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{{Field: "ck"}, {Field: "flat"}, {Field: "amd"}},
	}, scEnabledSrc, nil); st != 0 || len(out["ck"]) == 0 || len(out["amd"]) == 0 {
		t.Fatalf("fields constant_keyword/flat/amd failed: %d %s %s %v", st, eT, eR, out)
	}
	if rv := extractRawStoredValuesForFieldR61Search(map[string]any{"ul": uint64(42)}, "ul.keyword", scEnabledSrc); len(rv) == 0 {
		t.Fatalf("expected raw stored values for unsigned_long")
	}

	// 2. round61_tasks_ingest.go
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"{", "x_content_e_o_f_exception"},
		{`{"query":{"bogus":{}}}`, "parsing_exception"},
		{`{"query":{"match":`, "x_content_e_o_f_exception"},
		{`{"bad`, "x_content_e_o_f_exception"},
		{`[1,`, "x_content_e_o_f_exception"},
	} {
		et, _ := classifyInvalidRenderedTemplateJSONRound61([]byte(tc.raw))
		if et != tc.want {
			t.Fatalf("classifyInvalidRenderedTemplateJSONRound61(%q) = %s, want %s", tc.raw, et, tc.want)
		}
	}

	// handleCatSnapshotsRound61
	s.mu.Lock()
	if s.snapshotRepos == nil {
		s.snapshotRepos = make(map[string]map[string]any)
	}
	if s.snapshots == nil {
		s.snapshots = make(map[string]map[string]map[string]any)
	}
	s.snapshotRepos["r80_repo1"] = map[string]any{"type": "fs"}
	s.snapshots["r80_repo1"] = map[string]map[string]any{
		"snap1": {
			"state":                "",
			"indices":              []string{"idx1", "idx2"},
			"start_time_in_millis": int64(1700000000000),
			"end_time_in_millis":   int64(1700000005000),
			"duration_in_millis":   int64(5000),
		},
	}
	s.mu.Unlock()
	{
		recPost := httptest.NewRecorder()
		s.handleCatSnapshotsRound61(recPost, httptest.NewRequest(http.MethodPost, "/_cat/snapshots", nil))
		if recPost.Code != 405 {
			t.Fatalf("expected 405 on POST /_cat/snapshots, got %d", recPost.Code)
		}
		recBadTime := httptest.NewRecorder()
		s.handleCatSnapshotsRound61(recBadTime, httptest.NewRequest(http.MethodGet, "/_cat/snapshots?time=bogus", nil))
		if recBadTime.Code != 400 {
			t.Fatalf("expected 400 on bad time unit, got %d", recBadTime.Code)
		}
		recWild := httptest.NewRecorder()
		s.handleCatSnapshotsRound61(recWild, httptest.NewRequest(http.MethodGet, "/_cat/snapshots?repository=,*,r80_*,missing_r&ignore_unavailable=true&time=s&format=json", nil))
		if recWild.Code != 200 {
			t.Fatalf("expected 200 on cat snapshots wildcard, got %d %s", recWild.Code, recWild.Body.String())
		}
	}

	// validateByQueryPreflightWithWarningsRound61 & validateMaxDocsAndSizePreflightRound61
	for _, tc := range []struct {
		url  string
		body string
		dbq  bool
		want int
	}{
		{"/idx/_update_by_query?allow_no_indices=bad", `{}`, false, 400},
		{"/idx/_update_by_query?scroll=bad", `{}`, false, 400},
		{"/idx/_update_by_query?timeout=bad", `{}`, false, 400},
		{"/idx/_update_by_query?scroll_size=abc", `{}`, false, 400},
		{"/idx/_update_by_query?scroll_size=0", `{}`, false, 400},
		{"/idx/_update_by_query?from=1", `{}`, false, 400},
		{"/idx/_update_by_query?stored_fields=a", `{}`, false, 400},
		{"/idx/_update_by_query?_source=false", `{}`, false, 400},
		{"/idx/_update_by_query", `{"_source":false}`, false, 400},
		{"/idx/_update_by_query", `{"from":1}`, false, 400},
		{"/idx/_update_by_query", `{"stored_fields":["a"]}`, false, 400},
		{"/idx/_delete_by_query", `{"script":{"source":"ctx._source.a=1"}}`, true, 400},
		{"/idx/_delete_by_query", ``, true, 400},
		{"/idx/_delete_by_query", `{}`, true, 400},
		{"/idx/_update_by_query?requests_per_second=0", `{}`, false, 400},
		{"/idx/_update_by_query?slices=9999", `{}`, false, 400},
		{"/idx/_update_by_query", `{"max_docs":-1}`, false, 400},
		{"/idx/_update_by_query", `{"max_docs":0}`, false, 400},
		{"/idx/_update_by_query?max_docs=2", `{"max_docs":3}`, false, 400},
		{"/idx/_update_by_query?size=abc", `{}`, false, 400},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, tc.url, strings.NewReader(tc.body))
		_, _, _, _, st, _, _ := s.validateByQueryPreflightWithWarningsRound61(rec, req, []byte(tc.body), tc.dbq)
		if st != tc.want {
			t.Fatalf("preflight(%s, %s, dbq=%v) = %d, want %d", tc.url, tc.body, tc.dbq, st, tc.want)
		}
	}

	// applyWritePipelinesFullWithPrincipalR70: requireAlias missing -> 404, nil server
	if _, st, _, _ := s.applyWritePipelinesFullWithPrincipalR70("r80_not_alias", "", "1", "", "", "", json.RawMessage(`{"a":1}`), true, nil); st != 404 {
		t.Fatalf("expected 404 for requireAlias on non-alias, got %d", st)
	}
	var nilS *Server
	if res, st, _, _ := nilS.applyWritePipelinesFullWithPrincipalR70("idx", "", "1", "", "", "", json.RawMessage(`{"a":1}`), false, nil); st != 0 || res.ResolvedWriteIdx != "idx" {
		t.Fatalf("expected nil server passthrough, got %d %+v", st, res)
	}
}

func TestRound80CovSearchBulk_ESQLEQLAndMemBackend(t *testing.T) {
	t.Parallel()
	s := r80SBNewServer(t, "es_r80sb_esql", nil)

	// 1. round57_esql_eql.go: evalEQLExpr
	doc := map[string]any{
		"name": "alpha-123",
		"tags": []any{"t1", "t2"},
		"ip":   "10.0.0.5",
	}
	for _, expr := range []eqlExpr{
		&eqlNotExpr{sub: &eqlLitExpr{val: "not_bool"}},
		&eqlInExpr{left: &eqlLitExpr{val: nil}, list: []eqlExpr{&eqlLitExpr{val: 1}}},
		&eqlInExpr{left: &eqlFieldExpr{name: "name"}, list: []eqlExpr{&eqlLitExpr{val: "nope"}}, negate: true},
		&eqlBinExpr{op: "and", left: &eqlLitExpr{val: false}, right: &eqlLitExpr{val: true}},
		&eqlBinExpr{op: "or", left: &eqlLitExpr{val: true}, right: &eqlLitExpr{val: false}},
		&eqlBinExpr{op: "==", left: &eqlFieldExpr{name: "missing"}, right: &eqlLitExpr{val: nil}},
		&eqlBinExpr{op: "!=", left: &eqlFieldExpr{name: "name"}, right: &eqlLitExpr{val: nil}},
		&eqlBinExpr{op: "regex", left: &eqlFieldExpr{name: "name"}, right: &eqlLitExpr{val: "^alpha-[0-9]+$"}},
		&eqlFuncExpr{name: "length", args: []eqlExpr{&eqlLitExpr{val: nil}}},
		&eqlFuncExpr{name: "length", args: []eqlExpr{&eqlFieldExpr{name: "tags"}}},
		&eqlFuncExpr{name: "length", args: []eqlExpr{&eqlFieldExpr{name: "name"}}},
		&eqlFuncExpr{name: "startswith", args: []eqlExpr{&eqlFieldExpr{name: "name"}, &eqlLitExpr{val: "alpha"}}},
		&eqlFuncExpr{name: "endswith", args: []eqlExpr{&eqlFieldExpr{name: "name"}, &eqlLitExpr{val: "123"}}},
		&eqlFuncExpr{name: "stringcontains", args: []eqlExpr{&eqlFieldExpr{name: "name"}, &eqlLitExpr{val: "-1"}}},
		&eqlFuncExpr{name: "cidrmatch", args: []eqlExpr{&eqlFieldExpr{name: "ip"}, &eqlLitExpr{val: "10.0.0.0/24"}}},
		&eqlFuncExpr{name: "regex", args: []eqlExpr{&eqlFieldExpr{name: "name"}, &eqlLitExpr{val: "123"}}},
	} {
		if _, err := evalEQLExpr(expr, doc); err != nil {
			t.Fatalf("evalEQLExpr(%T) failed: %v", expr, err)
		}
	}
	for _, errExpr := range []eqlExpr{
		&eqlBinExpr{op: "regex", left: &eqlFieldExpr{name: "name"}, right: &eqlLitExpr{val: "["}},
		&eqlFuncExpr{name: "cidrmatch", args: []eqlExpr{&eqlFieldExpr{name: "ip"}, &eqlLitExpr{val: "badcidr"}}},
		&eqlFuncExpr{name: "regex", args: []eqlExpr{&eqlFieldExpr{name: "name"}, &eqlLitExpr{val: "["}}},
		&eqlFuncExpr{name: "unknown_fn", args: []eqlExpr{&eqlLitExpr{val: 1}}},
	} {
		if _, err := evalEQLExpr(errExpr, doc); err == nil {
			t.Fatalf("expected evalEQLExpr(%T) error", errExpr)
		}
	}

	// executeESQLExtraStageWithBody: GROK, ENRICH (IP CIDR & multi-match), MV_EXPAND
	r80SBMustOK(t, s, http.MethodPut, "/r80_enrich_src", `{"mappings":{"properties":{"cidr":{"type":"ip_range"},"owner":{"type":"keyword"}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_enrich_src/_doc/1?refresh=true", `{"cidr":"10.1.0.0/16","owner":"netops"}`)
	s.mu.Lock()
	if s.enrichPolicies == nil {
		s.enrichPolicies = make(map[string]map[string]any)
	}
	s.enrichPolicies["r80_ip_pol"] = map[string]any{
		"range": map[string]any{
			"indices":       []string{"r80_enrich_src"},
			"match_field":   "cidr",
			"enrich_fields": []any{"owner"},
		},
	}
	s.mu.Unlock()

	rows := []map[string]any{
		{"msg": "code=42 score=3.5 ok=true", "client_ip": "10.1.2.3"},
	}
	colTypes := map[string]string{"msg": "keyword", "client_ip": "ip"}
	recGrok := httptest.NewRecorder()
	gRows, gOrder, gTypes, handled, ok := s.executeESQLExtraStageWithBody(recGrok, httptest.NewRequest(http.MethodPost, "/_query", nil), nil,
		`GROK msg "code=%{INT:code:int} score=%{NUMBER:score:double} ok=%{WORD:ok:boolean}"`, "GROK MSG ...", rows, []string{"msg", "client_ip"}, colTypes)
	if !handled || !ok || len(gRows) != 1 || gTypes["code"] != "long" {
		t.Fatalf("GROK stage failed: handled=%v ok=%v code=%d %s", handled, ok, recGrok.Code, recGrok.Body.String())
	}
	recEnrich := httptest.NewRecorder()
	eRows, _, _, handled, ok := s.executeESQLExtraStageWithBody(recEnrich, httptest.NewRequest(http.MethodPost, "/_query", nil), nil,
		`ENRICH r80_ip_pol ON client_ip WITH team = owner`, "ENRICH ...", gRows, gOrder, gTypes)
	if !handled || !ok || eRows[0]["team"] != "netops" {
		t.Fatalf("ENRICH stage failed: handled=%v ok=%v rows=%v body=%s", handled, ok, eRows, recEnrich.Body.String())
	}
	recEnrichBadIP := httptest.NewRecorder()
	_, _, _, _, okBadIP := s.executeESQLExtraStageWithBody(recEnrichBadIP, httptest.NewRequest(http.MethodPost, "/_query", nil), nil,
		`ENRICH r80_ip_pol ON msg`, "ENRICH ...", rows, []string{"msg"}, colTypes)
	if okBadIP || recEnrichBadIP.Code != 500 {
		t.Fatalf("expected 500 on non-IP in IP enrich, got ok=%v code=%d", okBadIP, recEnrichBadIP.Code)
	}
	recMVE := httptest.NewRecorder()
	if _, _, _, _, okMVE := s.executeESQLExtraStageWithBody(recMVE, httptest.NewRequest(http.MethodPost, "/_query", nil), nil,
		`MV_EXPAND `, "MV_EXPAND ", rows, []string{"msg"}, colTypes); okMVE || recMVE.Code != 400 {
		t.Fatalf("expected 400 on empty MV_EXPAND, got ok=%v code=%d", okMVE, recMVE.Code)
	}

	// handleEQLSearchAPIRound57: sequence with until + maxspan + sample + trailing absent + keep_alive error
	r80SBMustOK(t, s, http.MethodPut, "/r80_eql", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"event":{"type":"object","properties":{"category":{"type":"keyword"}}},"user":{"type":"keyword"}}}}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_eql/_doc/1?refresh=true", `{"@timestamp":"2025-01-01T00:00:00Z","event":{"category":"start"},"user":"u1"}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_eql/_doc/2?refresh=true", `{"@timestamp":"2025-01-01T00:00:05Z","event":{"category":"end"},"user":"u1"}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_eql/_doc/3?refresh=true", `{"@timestamp":"2025-01-01T00:00:01Z","event":{"category":"start"},"user":"u2"}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_eql/_doc/4?refresh=true", `{"@timestamp":"2025-01-01T00:00:02Z","event":{"category":"abort"},"user":"u2"}`)
	r80SBMustOK(t, s, http.MethodPut, "/r80_eql/_doc/5?refresh=true", `{"@timestamp":"2025-01-01T00:00:03Z","event":{"category":"start"},"user":"u3"}`)

	for _, tc := range []struct {
		url  string
		body string
		want int
	}{
		{"/r80_eql/_eql/search", `{"query":"sequence by user with maxspan=10s [start where true] [end where true] until [abort where true]"}`, 200},
		{"/r80_eql/_eql/search", `{"query":"sequence by user [start where true] ![abort where true]"}`, 200},
		{"/r80_eql/_eql/search", `{"query":"sample by user [start where true] [end where true]"}`, 200},
		{"/r80_eql/_eql/search?keep_on_completion=false", `{"query":"start where user == \"u1\""}`, 200},
		{"/r80_eql/_eql/search?keep_alive=bad_ttl", `{"query":"start"}`, 400},
	} {
		rec := r80SBReq(t, s, http.MethodPost, tc.url, tc.body, nil, nil)
		if rec.Code != tc.want {
			t.Fatalf("EQL %s body=%s: got %d (%s), want %d", tc.url, tc.body, rec.Code, rec.Body.String(), tc.want)
		}
	}

	// 2. round72_esql_sql_pushdown.go
	sum := esqlIndexFieldSummaryRound63{
		cols:     []string{"tag", "num", "const_c", "geo"},
		colTypes: map[string]string{"tag": "keyword", "num": "long", "const_c": "keyword", "geo": "geo_point"},
		constVals: map[string]any{
			"const_c": "x",
		},
	}
	if _, okS := buildESQLSortPushdownR72("", sum); okS {
		t.Fatalf("expected empty sort pushdown false")
	}
	if _, okS := buildESQLSortPushdownR72("const_c ASC", sum); okS {
		t.Fatalf("expected constant sort pushdown false")
	}
	if _, okS := buildESQLSortPushdownR72("geo ASC", sum); okS {
		t.Fatalf("expected geo sort pushdown false")
	}
	if _, okS := buildESQLSortPushdownR72("tag BOGUS", sum); okS {
		t.Fatalf("expected invalid sort modifier false")
	}
	if sp, okS := buildESQLSortPushdownR72("_score DESC, tag ASC NULLS FIRST", sum); !okS || len(sp) != 2 {
		t.Fatalf("expected valid sort pushdown, got %v %v", sp, okS)
	}

	// buildSQLGroupedPushdownR73: DISTINCT & topN terms agg optimization
	if p := buildSQLGroupedPushdownR73(&sqlSelectStmt{distinct: true}, nil, nil, sum.colTypes); p != nil {
		t.Fatalf("expected nil for empty distinct items")
	}
	if p := buildSQLGroupedPushdownR73(&sqlSelectStmt{
		distinct: true,
		items: []sqlSelectItem{
			{expr: &sqlColExpr{name: "tag"}, alias: "t1"},
			{expr: &sqlColExpr{name: "tag"}, alias: "t2"},
		},
	}, nil, nil, sum.colTypes); p == nil || len(p.groupCols) != 1 {
		t.Fatalf("expected deduped distinct pushdown plan, got %+v", p)
	}
	topNPlan := buildSQLGroupedPushdownR73(&sqlSelectStmt{
		items: []sqlSelectItem{
			{expr: &sqlColExpr{name: "tag"}},
			{expr: &sqlFuncExpr{name: "COUNT", starArg: true}, alias: "cnt"},
		},
		where:   &sqlIsNullExpr{sub: &sqlColExpr{name: "tag"}, negate: true},
		groupBy: []sqlExpr{&sqlColExpr{name: "tag"}},
		orderBy: []sqlOrderItem{{expr: &sqlColExpr{name: "cnt"}, desc: true}},
		limit:   5,
	}, nil, nil, sum.colTypes)
	if topNPlan == nil {
		t.Fatalf("expected non-nil topN grouped pushdown plan")
	}
	if buckets := materializeSQLGroupedBucketsR73(topNPlan, map[string]any{
		"aggregations": map[string]any{
			"_grp": map[string]any{
				"buckets": []any{
					map[string]any{"key": "a", "doc_count": json.Number("3")},
					"bad_bucket_ignored",
				},
			},
		},
	}); len(buckets) != 1 || buckets[0].rep["tag"] != "a" {
		t.Fatalf("unexpected materialized buckets: %+v", buckets)
	}
	if tgt, meta := splitESQLFromMetadataClauseR73("idx1 METADATA _id, _index"); tgt != "idx1" || len(meta) != 2 {
		t.Fatalf("splitESQLFromMetadataClauseR73 unexpected: %s %v", tgt, meta)
	}
	if dRows, _, _ := executeESQLDescribeR73(s, httptest.NewRequest(http.MethodPost, "/_query", nil), "r80_eql"); len(dRows) == 0 {
		t.Fatalf("expected describe rows")
	}
	if _, code, _, _ := executeCompositeSearchPagesR73(s, httptest.NewRequest(http.MethodPost, "/_sql", nil), "r80_eql", map[string]any{
		"size": 0,
		"aggs": map[string]any{
			"_grp": map[string]any{
				"composite": map[string]any{
					"size":    1,
					"sources": []any{map[string]any{"g0": map[string]any{"terms": map[string]any{"field": "user"}}}},
				},
			},
		},
	}); code != 200 {
		t.Fatalf("executeCompositeSearchPagesR73 failed: %d", code)
	}

	// 3. membackend.go: evalDoris4SearchDSLR80Mem, resolveDirectKNNTopKSubqueriesR80, resolveRound62AggSubqueriesR62Mem, expandRound62LeadingJoinR62Mem
	memRow := map[string]any{"title": "quick brown fox", "body": "jumps over lazy dog"}
	if evalDoris4SearchDSLR80Mem(memRow, "", "title", "OR") {
		t.Fatalf("empty dsl should be false")
	}
	if !evalDoris4SearchDSLR80Mem(memRow, `+title:"quick brown" -missing`, "body", "OR") {
		t.Fatalf("expected phrase + polarity match")
	}
	if evalDoris4SearchDSLR80Mem(memRow, `+quick +absent`, "title", "AND") {
		t.Fatalf("expected +absent false")
	}

	knnRows := []map[string]any{
		{"_id": "1", "__DORIS_DELETE_SIGN__": int64(0), "score": 0.2, "grp": "g1"},
		{"_id": "2", "__DORIS_DELETE_SIGN__": int64(0), "score": 0.9, "grp": "g1"},
		{"_id": "3", "__DORIS_DELETE_SIGN__": int64(1), "score": 0.1, "grp": "g1"},
	}
	knnSQL := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `score` ASC, `_id` ASC LIMIT 1) `_knn_top`)"
	if res := resolveDirectKNNTopKSubqueriesR80(knnRows, false, knnSQL); !strings.Contains(res, "'1'") {
		t.Fatalf("expected id '1' in asc knn topk, got %s", res)
	}
	knnBadLimit := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `score` DESC, `_id` ASC LIMIT 0) `_knn_top`)"
	if res := resolveDirectKNNTopKSubqueriesR80(knnRows, false, knnBadLimit); res != "FALSE" {
		t.Fatalf("expected FALSE for limit<=0, got %s", res)
	}

	smpSQL := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `base_matched` WHERE TRUE ORDER BY CAST(1.0 AS DOUBLE) DESC, `_id` ASC LIMIT 1))"
	if res := resolveRound62AggSubqueriesR62Mem(knnRows, smpSQL); !strings.Contains(res, "'1'") {
		t.Fatalf("expected sampler subquery resolution, got %s", res)
	}
	divSQL := "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (PARTITION BY `_ds_key` ORDER BY `_ds_score` DESC, `_id` ASC) AS `_ds_rn` FROM (SELECT `_id`, `grp` AS `_ds_key`, CAST(`score` AS DOUBLE) AS `_ds_score` FROM `base_matched` WHERE TRUE ORDER BY `_ds_score` DESC, `_id` ASC LIMIT 2)) WHERE `_ds_rn` <= 1)"
	if res := resolveRound62AggSubqueriesR62Mem(knnRows, divSQL); !strings.Contains(res, "'2'") {
		t.Fatalf("expected diversified_sampler resolution, got %s", res)
	}
	childSQL := "`parent_id` IN (SELECT `_id` FROM `base_matched` WHERE TRUE)"
	if res := resolveRound62AggSubqueriesR62Mem(knnRows, childSQL); !strings.Contains(res, "'1'") {
		t.Fatalf("expected children subquery resolution, got %s", res)
	}
	parentSQL := "`_id` IN (SELECT DISTINCT `grp` FROM `base_matched` WHERE TRUE)"
	if res := resolveRound62AggSubqueriesR62Mem(knnRows, parentSQL); !strings.Contains(res, "'g1'") {
		t.Fatalf("expected parent subquery resolution, got %s", res)
	}

	if _, _, matched := expandRound62LeadingJoinR62Mem(knnRows, knnRows, "`base_matched`"); matched {
		t.Fatalf("expected no join match")
	}
}
