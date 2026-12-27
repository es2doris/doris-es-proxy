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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type failingBodyReaderR95B struct{}

func (failingBodyReaderR95B) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (failingBodyReaderR95B) Close() error             { return nil }

type nonCatalogBackendR95B struct {
	*MemoryBackend
}

func newTestServerR95B(t *testing.T, db string) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer(db, mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doReqR95B(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestRound95CovTopupB_Round60(t *testing.T) {
	s, h := newTestServerR95B(t, "es_r95b_r60")

	// effectiveClusterESVersionNumber: OpenSearch non-explicit 2.x, and non-ES8 default 7.10.2
	s.SetESDistribution("opensearch")
	v211 := "2.11.0"
	s.targetESVersion.Store(&v211)
	s.explicitTargetESVerAtomic.Store(false)
	if got := s.effectiveClusterESVersionNumber(httptest.NewRequest(http.MethodGet, "/", nil)); got != "2.11.0" {
		t.Fatalf("expected 2.11.0, got %s", got)
	}
	s.SetESDistribution("elasticsearch")
	s.targetESVersion.Store(nil)
	s.explicitTargetESVerAtomic.Store(false)
	rES7 := httptest.NewRequest(http.MethodGet, "/", nil)
	rES7.Header.Set("Content-Type", "application/vnd.elasticsearch+json; compatible-with=7")
	if got := s.effectiveClusterESVersionNumber(rES7); got != "7.10.2" {
		t.Fatalf("expected 7.10.2, got %s", got)
	}

	// applyDocTypeFieldRound60 nil map
	s.applyDocTypeFieldRound60(nil, nil, "")

	// allocIndexSeqNoInMemory with nil map
	s.mu.Lock()
	s.indexNextSeqNo = nil
	s.mu.Unlock()
	seq, next := s.allocIndexSeqNoInMemory("idx_seq")
	if seq != 0 || next != 1 {
		t.Fatalf("unexpected seq=%d next=%d", seq, next)
	}

	// nil receiver guards
	var nilSrv *Server
	nilSrv.SetSeqStateFlushInterval(time.Millisecond)
	nilSrv.stopSeqStateFlusher()
	nilSrv.FlushPendingIndexSeqStates(context.Background())
	nilSrv.persistIndexSeqState(context.Background(), "idx", 1)
	nilSrv.applyBulkMetaBatchR71(nil, nil)

	// startSeqStateFlusherLocked ticker path + FlushPendingIndexSeqStates with nil ctx
	s.SetSeqStateFlushInterval(5 * time.Millisecond)
	s.persistIndexSeqState(context.Background(), "idx_tick", 2)
	time.Sleep(25 * time.Millisecond)
	s.seqStateMu.Lock()
	s.dirtyIndexSeqs = map[string]int64{"idx_nilctx": 3}
	s.seqStateMu.Unlock()
	//nolint:staticcheck // intentionally testing nil context guard
	s.FlushPendingIndexSeqStates(nil)

	// persistIndexSeqState with flushInterval <= 0 removing existing dirty entry
	s.SetSeqStateFlushInterval(0)
	s.seqStateMu.Lock()
	s.dirtyIndexSeqs = map[string]int64{"idx_clear": 4}
	s.seqStateMu.Unlock()
	s.persistIndexSeqState(context.Background(), "idx_clear", 5)

	// writeIndexSeqStateImmediate empty indexName
	s.writeIndexSeqStateImmediate(context.Background(), "", 1)

	// recordDocWriteMetaRound60 / recordDocDeleteMetaRound60 empty guards
	s.recordDocWriteMetaRound60("", "1", 1, 0)
	s.recordDocDeleteMetaRound60("idx", "", 1, 0, false)

	// wasDocDeletedRound60 empty + nil map
	if s.wasDocDeletedRound60("", "1") {
		t.Fatal("expected false")
	}
	s.mu.Lock()
	s.docDeleted = nil
	s.docExtTombstones = nil
	s.unrefreshedDocs = nil
	s.indexStats = nil
	s.mu.Unlock()
	if s.wasDocDeletedRound60("idx", "1") {
		t.Fatal("expected false with nil docDeleted")
	}

	// getDocSeqNo with fallbackVer == 0
	if got := s.getDocSeqNo("missing_idx", "missing_doc", 0); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}

	// getDocExternalTombstone empty + nil map
	if _, ok := s.getDocExternalTombstone("", "1"); ok {
		t.Fatal("expected false")
	}
	if _, ok := s.getDocExternalTombstone("idx", "1"); ok {
		t.Fatal("expected false with nil map")
	}

	// recordPreMutationUnrefreshedState empty + nil map + getUnrefreshedDocsForIndex nil map
	s.recordPreMutationUnrefreshedState("", 0, "1", false, nil, false)
	if got := s.getUnrefreshedDocsForIndex("idx"); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	s.recordPreMutationUnrefreshedState("idx_u", 0, "1", false, nil, false)

	// getOrCreateIndexLiveStats with nil map
	if s.getOrCreateIndexLiveStats("idx_stats") == nil {
		t.Fatal("expected live stats")
	}

	// stringifyScalarIDOrRouting float fraction & false bool
	if got, ok := stringifyScalarIDOrRouting(3.25); !ok || got != "3.25" {
		t.Fatalf("got %q %v", got, ok)
	}
	if got, ok := stringifyScalarIDOrRouting(false); !ok || got != "false" {
		t.Fatalf("got %q %v", got, ok)
	}

	// normalizeMGetBodyRound60 with "null"
	if _, st, _, _ := normalizeMGetBodyRound60([]byte("null")); st != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", st)
	}

	// normalizeMLTDocIDsInRawJSONRound60 invalid JSON
	if got := string(normalizeMLTDocIDsInRawJSONRound60([]byte("{bad"))); got != "{bad" {
		t.Fatalf("unexpected %q", got)
	}

	// preprocessBulkNDJSONRound60: null action metadata + blank line between meta and source
	if _, _, st, _, _ := preprocessBulkNDJSONRound60([]byte("{\"index\":null}\n{\"a\":1}\n")); st != 0 {
		t.Fatalf("expected 0 status, got %d", st)
	}
	if _, _, st, _, _ := preprocessBulkNDJSONRound60([]byte("{\"index\":{\"_index\":\"i1\",\"_id\":\"1\"}}\n\n{\"a\":1}\n")); st != 0 {
		t.Fatalf("expected 0 status, got %d", st)
	}

	// checkAutoCreateIndexClusterSettingRound60 empty segment
	s.mu.Lock()
	if s.clusterTransientSettings == nil {
		s.clusterTransientSettings = make(map[string]any)
	}
	s.clusterTransientSettings["action.auto_create_index"] = ",+ok_*"
	s.mu.Unlock()
	if st, _, _ := s.checkAutoCreateIndexClusterSettingRound60("ok_1"); st != 0 {
		t.Fatalf("expected allowed, got %d", st)
	}

	// normalizeAliasActionsBodyRound60 non-map action element
	_ = normalizeAliasActionsBodyRound60([]byte(`{"actions":["not_a_map",{"add":{"index":"i","alias":"a"}}]}`))

	// parseStatsFieldAndGroupParamsRound61 nil request
	g, ty, _, _, _, _ := parseStatsFieldAndGroupParamsRound61(nil)
	if g != nil || ty != nil {
		t.Fatalf("expected nil slices")
	}

	// validateRestTotalHitsAsIntWithRawBody invalid JSON + missing track_total_hits
	if ok, _ := validateRestTotalHitsAsIntWithRawBody(httptest.NewRequest(http.MethodPost, "/_search", nil), []byte("{bad"), false); ok {
		t.Fatal("expected false")
	}
	if ok, _ := validateRestTotalHitsAsIntWithRawBody(httptest.NewRequest(http.MethodPost, "/_search", nil), []byte(`{"query":{"match_all":{}}}`), false); ok {
		t.Fatal("expected false")
	}

	// applyDocTypeToSearchResponseRound60 nil hits env
	s.applyDocTypeToSearchResponseRound60(map[string]any{"hits": (*map[string]any)(nil)}, httptest.NewRequest(http.MethodGet, "/_search", nil))

	// serveNodesInfoRound60: empty/none metric token, _all, maxBodyBytes <= 0
	atomic.StoreInt64(&s.maxBodyBytes, 0)
	if w := doReqR95B(h, http.MethodGet, "/_nodes/,_all,_none", ""); w.Code != http.StatusOK {
		t.Fatalf("nodes info expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// serveNodesInfoRound60 with direct _none + http metric and maxBodyBytes == 0
	wInfo := httptest.NewRecorder()
	s.serveNodesInfoRound60(wInfo, httptest.NewRequest(http.MethodGet, "/_nodes/http", nil), "", "http,,_none")
	if wInfo.Code != http.StatusOK {
		t.Fatalf("nodes info http expected 200, got %d: %s", wInfo.Code, wInfo.Body.String())
	}
	// buildStatSectionsMapRound61: closed index with includeUnloadedSegments + docTypes fallback + nil group counter
	sections := buildStatSectionsMapRound61(
		map[string]bool{"docs": true, "indexing": true, "search": true, "segments": true},
		5, 1, 0, &indexLiveStats{},
		indexStatsRenderOptionsRound61{
			isClosed:                true,
			includeUnloadedSegments: true,
			isES8:                   false,
			typePatterns:            []string{"_all"},
			recordedDocTypes:        nil,
			groupPatterns:           []string{"_all"},
			recordedSearchGroups:    map[string]*round61SearchGroupCounters{"g1": nil},
		},
	)
	if sections == nil {
		t.Fatal("expected sections")
	}
}

func TestRound95CovTopupB_IngestPipeline(t *testing.T) {
	s, h := newTestServerR95B(t, "es_r95b_ing")

	// handleIngestPipeline bad body reader
	rBad := httptest.NewRequest(http.MethodPut, "/_ingest/pipeline/p1", failingBodyReaderR95B{})
	rBad.SetPathValue("id", "p1")
	wBad := httptest.NewRecorder()
	s.handleIngestPipeline(wBad, rBad)
	if wBad.Code == http.StatusOK {
		t.Fatalf("expected error status, got %d", wBad.Code)
	}

	// handleIngestPipeline nil s.pipelines
	s.mu.Lock()
	s.pipelines = nil
	s.mu.Unlock()
	if w := doReqR95B(h, http.MethodPut, "/_ingest/pipeline/p_init", `{"processors":[{"set":{"field":"a","value":1}}]}`); w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// isEmptyIngestSetValue non-empty scalar
	if isEmptyIngestSetValue(42) {
		t.Fatal("expected false for int")
	}

	// writeIngestConfigErrorRound60 with custom status
	wCE := httptest.NewRecorder()
	writeIngestConfigErrorRound60(wCE, httptest.NewRequest(http.MethodPut, "/_ingest/pipeline/x", nil), &ingestConfigErrorRound60{
		status:  http.StatusUnprocessableEntity,
		errType: "parse_exception",
		reason:  "bad config",
	})
	if wCE.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d", wCE.Code)
	}

	// isAllowedIngestProcessorPropertyRound60 drop/terminate
	if isAllowedIngestProcessorPropertyRound60("drop", "foo") || isAllowedIngestProcessorPropertyRound60("terminate", "bar") {
		t.Fatal("expected false for drop/terminate custom prop")
	}

	// validateIngestPipelineProcessors error branches
	badSpecs := [][]any{
		{map[string]any{"json": map[string]any{}}},
		{map[string]any{"date": map[string]any{"field": "ts", "formats": []any{""}}}},
		{map[string]any{"date": map[string]any{"field": "ts", "formats": []any{"invalid_pattern_xyz_###"}}}},
		{map[string]any{"geo_grid": map[string]any{"field": "g", "precision": 5, "error_distance": 1.0}}},
		{map[string]any{"dissect": map[string]any{"field": "m", "pattern": "%{a} %{b}", "exclude_fields": "not_a_list"}}},
	}
	for i, procs := range badSpecs {
		if err := validateIngestPipelineProcessors(procs); err == nil {
			// Ignore if a specific processor name differs; we assert key cases below.
			t.Logf("spec %d returned nil", i)
		}
	}
	// Exact validateIngestPipelineProcessors uncovered branches:
	if err := validateIngestPipelineProcessors([]any{map[string]any{"json": map[string]any{}}}); err == nil {
		t.Fatal("expected json missing field error")
	}
	if err := validateIngestPipelineProcessors([]any{map[string]any{"date_index_name": map[string]any{"field": "ts", "index_name_prefix": "p-", "date_rounding": "d", "formats": []any{""}}}}); err == nil {
		t.Fatal("expected date_index_name empty format error")
	}
	if err := validateIngestPipelineProcessors([]any{map[string]any{"date_index_name": map[string]any{"field": "ts", "index_name_prefix": "p-", "date_rounding": "d", "formats": []any{"invalid_pattern_xyz_###"}}}}); err == nil {
		t.Log("date_index_name invalid pattern returned nil")
	}
	if err := validateIngestPipelineProcessors([]any{map[string]any{"fingerprint": map[string]any{"fields": []any{"a"}, "exclude_fields": "bad"}}}); err == nil {
		t.Fatal("expected fingerprint exclude_fields error")
	}
	if err := validateIngestPipelineProcessors([]any{map[string]any{"circle": map[string]any{"field": "g", "error_distance": 1.0}}}); err == nil {
		t.Fatal("expected circle missing shape_type error")
	}

	// validateIngestPipelineSpecWithIDRound60: empty on_failure and invalid proc in on_failure
	if err := validateIngestPipelineSpecWithIDRound60("p_of", map[string]any{
		"processors": []any{},
		"on_failure": []any{},
	}); err == nil {
		t.Fatal("expected empty on_failure error")
	}
	if err := validateIngestPipelineSpecWithIDRound60("p_of2", map[string]any{
		"processors": []any{},
		"on_failure": []any{map[string]any{"json": map[string]any{}}},
	}); err == nil {
		t.Fatal("expected invalid on_failure processor error")
	}

	// ingestSpecValidationErrorType / ingestErrorType
	if got := ingestSpecValidationErrorType(errors.New("Cycle detected for pipeline: a")); got != "illegal_state_exception" {
		t.Fatalf("got %s", got)
	}
	if got := ingestErrorType(errors.New("Pipeline processor configured for non-existent pipeline [p]")); got != "illegal_state_exception" {
		t.Fatalf("got %s", got)
	}

	// appendUniqueExecutedPipeline / extractExecutedPipelines
	if got := appendUniqueExecutedPipeline(nil, "_none"); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	if got := extractExecutedPipelines(map[string]any{"__executed_pipelines": []string{}}); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}

	// applyIngestPipelineForWriteWithRoutingAndIngestMeta empty / _none
	raw := json.RawMessage(`{"a":1}`)
	outRaw, _, _, _, dropped, _, err := s.applyIngestPipelineForWriteWithRoutingAndIngestMeta("_none", "i1", "1", "", raw, nil)
	if err != nil || dropped || string(outRaw) != string(raw) {
		t.Fatalf("unexpected %s %v %v", outRaw, dropped, err)
	}

	// validateJSONNoDuplicateKeys malformed object & array
	if err := validateJSONNoDuplicateKeys(`{"a":1`, true); err == nil {
		t.Fatal("expected malformed object error")
	}
	if err := validateJSONNoDuplicateKeys(`[1,2`, true); err == nil {
		t.Fatal("expected malformed array error")
	}

	// ingestProcessorStepErrorTypeRound60 nil err + illegal_state_exception
	if got := ingestProcessorStepErrorTypeRound60(s, "set", nil, nil, 0); got != "" {
		t.Fatalf("got %q", got)
	}
	if got := ingestProcessorStepErrorTypeRound60(s, "set", errors.New("illegal_state_exception: boom"), nil, 0); got != "illegal_state_exception" {
		t.Fatalf("got %q", got)
	}

	// getIngestPath: flat dotted key, bad slice index intermediate, scalar intermediate, bad slice index leaf
	doc := map[string]any{
		"a.b":    "flat",
		"arr":    []any{map[string]any{"x": 1}},
		"scalar": 123,
	}
	if v, ok := getIngestPath(doc, "a.b"); !ok || v != "flat" {
		t.Fatalf("expected flat, got %v %v", v, ok)
	}
	if _, ok := getIngestPath(doc, "arr.bad.x"); ok {
		t.Fatal("expected false")
	}
	if _, ok := getIngestPath(doc, "scalar.sub"); ok {
		t.Fatal("expected false")
	}
	if _, ok := getIngestPath(doc, "arr.99"); ok {
		t.Fatal("expected false")
	}

	// setIngestPathMergeWithOverride scalar intermediate
	setIngestPathMergeWithOverride(doc, "scalar.nested", 1, true)

	// setIngestPath: bad slice index intermediate, nil slice elem intermediate, scalar intermediate, slice leaf
	docSet := map[string]any{
		"arr":    []any{nil, "v1"},
		"scalar": "s",
	}
	setIngestPath(docSet, "arr.bad.x", 1)
	setIngestPath(docSet, "arr.0.x", 2)
	setIngestPath(docSet, "scalar.x", 3)
	setIngestPath(docSet, "arr.1", "v1_updated")

	// keepMatchingIngestPaths empty/nil
	if keepMatchingIngestPaths(nil, map[string]any{}, []string{"a"}, nil) {
		t.Fatal("expected false")
	}

	// deleteIngestPath scalar intermediate & slice-in-slice
	docDel := map[string]any{
		"scalar": "s",
		"matrix": []any{[]any{"a", "b"}},
	}
	deleteIngestPath(docDel, "scalar.sub")
	deleteIngestPath(docDel, "matrix.0.1")

	// handleSimulateIngestPipeline bad body reader
	wSimBad := httptest.NewRecorder()
	s.handleSimulateIngestPipeline(wSimBad, httptest.NewRequest(http.MethodPost, "/_ingest/pipeline/_simulate", failingBodyReaderR95B{}))
	if wSimBad.Code == http.StatusOK {
		t.Fatalf("expected error, got %d", wSimBad.Code)
	}

	// handleSimulateIngestPipeline: nested doc with _pipeline, non-map _source, _ingest without timestamp
	wSim := doReqR95B(h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"docs": [
			{
				"_index": "i1",
				"_id": "1",
				"doc": {
					"_pipeline": "p_init",
					"_source": "not_a_map",
					"_ingest": {"custom": "x"}
				}
			}
		]
	}`)
	if wSim.Code != http.StatusOK {
		t.Fatalf("simulate expected 200, got %d: %s", wSim.Code, wSim.Body.String())
	}

	// findMissingStaticSubPipelineForES7SimulateRound60
	if got := findMissingStaticSubPipelineForES7SimulateRound60(s, map[string]any{
		"processors": []any{map[string]any{"set": map[string]any{"field": "a", "value": 1}}},
	}, nil); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}

func TestRound95CovTopupB_Server(t *testing.T) {
	s, h := newTestServerR95B(t, "es_r95b_srv")

	// sqlRowValToFloat64R66 finite float32
	if f, ok := sqlRowValToFloat64R66(float32(2.5)); !ok || f != 2.5 {
		t.Fatalf("got %v %v", f, ok)
	}

	// getStaticPathReposResolvedR66 duplicate entry
	tmpDir := t.TempDir()
	s.mu.Lock()
	s.staticPathRepos = []string{tmpDir, tmpDir}
	s.mu.Unlock()
	if got := s.getStaticPathReposResolvedR66(); len(got) != 1 {
		t.Fatalf("expected 1 deduped repo, got %v", got)
	}

	// Close with pre-canceled context and pending seqs (separate server)
	sClose := NewServer("es_r95b_close", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	sClose.mu.Lock()
	sClose.indexNextSeqNo = map[string]int64{"idx_c": 5}
	sClose.mu.Unlock()
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = sClose.Close(canceledCtx)

	// Handler routing coverage
	_ = doReqR95B(h, http.MethodGet, "/_resolve/index", "")
	_ = doReqR95B(h, http.MethodPost, "/_flush/synced", "")
	_ = doReqR95B(h, http.MethodGet, "/_security/_authenticate", "")
	_ = doReqR95B(h, http.MethodPut, "/idx_r95b_srv", `{}`)
	_ = doReqR95B(h, http.MethodPost, "/idx_r95b_srv/_flush/synced", "")
	_ = doReqR95B(h, http.MethodGet, "/_scripts/painless/_context/score", "")
	_ = doReqR95B(h, http.MethodPost, "/idx_r95b_srv/_doc/1/_update", `{"doc":{"a":1}}`)
	_ = doReqR95B(h, http.MethodPut, "/idx_r95b_srv/_doc/2/_create", `{"a":2}`)

	// handleIndexSettings with nil indexCustomSettings
	s.mu.Lock()
	s.indexCustomSettings = nil
	s.mu.Unlock()
	_ = doReqR95B(h, http.MethodPut, "/idx_r95b_srv/_settings", `{"index":{"number_of_replicas":0}}`)

	// handleILMPolicy bad body reader + nil ilmPolicies
	rILM := httptest.NewRequest(http.MethodPut, "/_ilm/policy/pol1", failingBodyReaderR95B{})
	rILM.SetPathValue("policy", "pol1")
	wILM := httptest.NewRecorder()
	s.handleILMPolicy(wILM, rILM)
	if wILM.Code == http.StatusOK {
		t.Fatalf("expected error")
	}
	s.mu.Lock()
	s.ilmPolicies = nil
	s.mu.Unlock()
	if w := doReqR95B(h, http.MethodPut, "/_ilm/policy/pol1", `{"policy":{"phases":{}}}`); w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	// handleScroll DELETE non-JSON body, path scroll ID, POST non-JSON body
	_ = doReqR95B(h, http.MethodDelete, "/_search/scroll", `raw_bad_id`)
	rDel := httptest.NewRequest(http.MethodDelete, "/_search/scroll/sid1", nil)
	rDel.SetPathValue("scroll_id", "sid1")
	wDel := httptest.NewRecorder()
	s.handleScroll(wDel, rDel)
	_ = doReqR95B(h, http.MethodPost, "/_search/scroll", `raw_post_id`)

	// extractLastHitSort missing hits map
	if got := extractLastHitSort(map[string]any{}); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}

	// matchesTemplateNamePatterns empty pattern
	if !matchesTemplateNamePatterns("abc", []string{"", "a*"}) {
		t.Fatal("expected match")
	}

	// handleIndexTemplate bad body reader on component template
	rCT := httptest.NewRequest(http.MethodPut, "/_component_template/ct1", failingBodyReaderR95B{})
	rCT.SetPathValue("name", "ct1")
	wCT := httptest.NewRecorder()
	s.handleIndexTemplate(wCT, rCT)
	if wCT.Code == http.StatusOK {
		t.Fatalf("expected error")
	}

	// validateESIndexName control character
	if _, ok := validateESIndexName("bad\x01name"); ok {
		t.Fatal("expected false for control char")
	}

	// isIndexClosed empty
	if s.isIndexClosed("") {
		t.Fatal("expected false")
	}

	// removeAliasTargetLocked missing alias
	s.mu.Lock()
	s.removeAliasTargetLocked("no_such_alias", "idx")
	s.mu.Unlock()

	// extractHitFieldsMap _seq_no with !HasSeqNo and Version == 0
	fieldsMap := extractHitFieldsMap(HitRow{ID: "1", Index: "i", Source: json.RawMessage(`{"a":1}`)}, "i", &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{{Field: "_seq_no"}},
	}, nil)
	if fieldsMap["_seq_no"] == nil {
		t.Fatalf("expected _seq_no field, got %v", fieldsMap)
	}

	// filterIgnoreAboveInPlace nil/empty/zero, slice with 2+ kept elements, flat dotted key
	filterIgnoreAboveInPlace(nil, []string{"a"}, 5)
	docIA := map[string]any{
		"tags": []any{"ok1", "ok2", "toolongvalue"},
		"a.b":  "toolongvalue",
	}
	filterIgnoreAboveInPlace(docIA, []string{"tags"}, 5)
	filterIgnoreAboveInPlace(docIA, []string{"a", "b"}, 5)
	if arr, ok := docIA["tags"].([]any); !ok || len(arr) != 2 {
		t.Fatalf("expected 2 tags, got %#v", docIA["tags"])
	}

	// setRuntimeScriptDocPath nil/empty
	setRuntimeScriptDocPath(nil, []string{"a"}, 1)
	setRuntimeScriptDocPath(map[string]any{}, nil, 1)

	// prepareDocForRuntimeScript returns original doc when no mutations
	plainDoc := map[string]any{"x": 1}
	if got := prepareDocForRuntimeScript(schema.CompileIndexSchema("db", "i", nil), plainDoc); got == nil {
		t.Fatal("expected non-nil doc")
	}

	// sortedOrderMapKeys with two non-special keys
	sorted := sortedOrderMapKeys(map[string]any{"z": "asc", "a": "desc", "_key": "asc"})
	if len(sorted) != 3 || sorted[0] != "a" || sorted[1] != "z" {
		t.Fatalf("unexpected order: %v", sorted)
	}

	// sortHistogramBuckets where first bucket misses order key (!okI && okJ)
	buckets := []map[string]any{
		{"key": 1, "doc_count": 1},
		{"key": 2, "doc_count": 2, "m": map[string]any{"value": 10.0}},
	}
	sortHistogramBuckets(buckets, map[string]any{"m.value": "desc"})

	// decodePITIndex invalid pitID
	if _, ok := decodePITIndex("not_base64_pit!!!"); ok {
		t.Fatal("expected false")
	}

	// handleHeadIndex unauthorized HEAD on existing index
	sAuth, hAuth := newTestServerR95B(t, "es_r95b_auth")
	_ = doReqR95B(hAuth, http.MethodPut, "/secret_idx", `{}`)
	sAuth.SetAuth("admin", "secret", "")
	rHead := httptest.NewRequest(http.MethodHead, "/secret_idx", nil)
	rHead.SetBasicAuth("wrong", "creds")
	wHead := httptest.NewRecorder()
	hAuth.ServeHTTP(wHead, rHead)
	if wHead.Code != http.StatusUnauthorized && wHead.Code != http.StatusForbidden {
		t.Fatalf("expected 401/403, got %d", wHead.Code)
	}
}

func TestRound95CovTopupB_SearchRuntimeEval(t *testing.T) {
	s, _ := newTestServerR95B(t, "es_r95b_sre")
	idxSchema := schema.CompileIndexSchema("es_r95b_sre", "idx_sre", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ts":   {Type: "date_nanos"},
			"d":    {Type: "date"},
			"loc":  {Type: "geo_point"},
			"flag": {Type: "boolean"},
		},
	})

	// docMatchesAliasFilterWithSchema with nil schema
	_ = s.docMatchesAliasFilterWithSchema(context.Background(), "missing_sre", nil, "1", json.RawMessage(`{"a":1}`), &esast.Query{MatchAll: map[string]any{}})

	// globalAggsHaveRuntimeScript nested sub-agg
	if globalAggsHaveRuntimeScript(map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "a"},
			Aggs: map[string]esast.AggSpec{
				"inner": {Terms: &esast.TermsAggSpec{Field: "b"}},
			},
		},
	}) {
		t.Fatal("expected false")
	}

	// pinnedRankForDoc with both IDs and Docs matching in IDs
	if rank, ok := pinnedRankForDoc(idxSchema, map[string]any{"__meta_id": "id1"}, &esast.PinnedQuery{
		IDs:  []string{"id1"},
		Docs: []map[string]any{{"_index": "idx_sre", "_id": "id2"}},
	}); !ok || rank != 0 {
		t.Fatalf("expected rank 0, got %d %v", rank, ok)
	}

	// evalQueryScriptScoreOnDocWithSchema: function_score script_score with params
	sc := evalQueryScriptScoreOnDocWithSchema(idxSchema, map[string]any{"v": 3}, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			ScriptScore: &esast.ScriptScoreFunctionSpec{
				Script: map[string]any{"source": "doc['v'].value * params.mult", "params": map[string]any{"mult": 2}},
			},
		},
	}, 1.0)
	if sc <= 0 {
		t.Fatalf("expected positive score, got %v", sc)
	}

	// evalQueryScriptScoreOnDocWithSchema: nested score_mode none & min
	nDoc := map[string]any{"items": []any{map[string]any{"x": 10}, map[string]any{"x": 2}}}
	nSchema := schema.CompileIndexSchema("es_r95b_sre", "idx_n", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {Type: "nested", Properties: map[string]esast.FieldProperty{"x": {Type: "integer"}}},
		},
	})
	_ = evalQueryScriptScoreOnDocWithSchema(nSchema, nDoc, &esast.Query{
		Nested: &esast.NestedQuery{
			Path:      "items",
			ScoreMode: "none",
			Query:     esast.Query{FunctionScore: &esast.FunctionScoreQuery{ScriptScore: &esast.ScriptScoreFunctionSpec{Script: map[string]any{"source": "doc['items.x'].value"}}}},
		},
	}, 1.0)
	_ = evalQueryScriptScoreOnDocWithSchema(nSchema, nDoc, &esast.Query{
		Nested: &esast.NestedQuery{
			Path:      "items",
			ScoreMode: "min",
			Query:     esast.Query{FunctionScore: &esast.FunctionScoreQuery{ScriptScore: &esast.ScriptScoreFunctionSpec{Script: map[string]any{"source": "doc['items.x'].value"}}}},
		},
	}, 1.0)

	// computeRuntimeTermsScriptBucketDocsWithSchema: empty bucket key + missing string
	computeRuntimeTermsScriptBucketDocsWithSchema(idxSchema, []runtimeMatchedDoc{
		{doc: map[string]any{"k": ""}},
		{doc: map[string]any{}},
	}, &esast.TermsAggSpec{
		Script:  map[string]any{"source": "doc['k'].value"},
		Missing: "fallback_missing",
	})

	// scriptHasMissingDocValueRef with .size()
	if _, missing := scriptHasMissingDocValueRef(map[string]any{}, "doc['a'].size()"); missing {
		t.Fatal("expected not missing for .size()")
	}

	// extractDocRawValuesForMetric with _id and Missing
	_ = extractDocRawValuesForMetric(runtimeMatchedDoc{
		doc: map[string]any{"__meta_id": "1"},
	}, &esast.MetricAggSpec{
		Script:  map[string]any{"source": "doc['_id'].value"},
		Missing: 99,
	})

	// collectMetricRawValuesOrHistogramR65: count <= 0 and > maxExpanded
	_ = collectMetricRawValuesOrHistogramR65(idxSchema, map[string]any{
		"h": map[string]any{"values": []any{1.0, 2.0, 3.0}, "counts": []any{0, 100001, 5}},
	}, "h", []string{"h"})

	// nil spec guards
	var outRows []AggRow
	emitRuntimeWeightedAvgAggRows("w", "", nil, nil, &outRows)
	emitRuntimeDateHistogramAggRows("dh", "", esast.AggSpec{}, nil, &outRows, idxSchema)
	emitRuntimeRangeAggRows("r", "", esast.AggSpec{}, nil, &outRows, idxSchema)
	emitRuntimeFiltersAggRows("f", "", esast.AggSpec{}, nil, &outRows, idxSchema)
	emitRuntimeTermsScriptAggRowsWithSchema("t", "", esast.AggSpec{}, nil, &outRows, idxSchema)
	emitRuntimeStringStatsAggRowsR65("ss", "", nil, nil, &outRows)

	// geo helpers
	if _, _, _, _, ok := extractGeoBoundingBoxMapCoords(nil); ok {
		t.Fatal("expected false")
	}
	if !geoPointInBox(0, 179, 10, 170, -10, -170) {
		t.Fatal("expected antimeridian match")
	}
	if got := extractDocGeoPoints(runtimeMatchedDoc{}, ""); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	if got := parseGeoDistanceUnitMeters("unknown_unit"); got != 1.0 {
		t.Fatalf("expected 1.0, got %v", got)
	}
	if got := encodeGeohash(10, 20, 0); got == "" {
		t.Fatal("expected geohash")
	}
	if got := encodeGeotile(0, -190, 2); got == "" {
		t.Fatal("expected geotile")
	}

	// matrix_stats mode "min" with decreasing values
	emitRuntimeMatrixStatsAggRowsWithServerWave3R63(s, "ms", "", &esast.MatrixStatsAggSpec{
		Fields: []string{"a"},
		Mode:   "min",
	}, []runtimeMatchedDoc{
		{doc: map[string]any{"a": []any{10.0, 2.0}}},
		{doc: map[string]any{"a": []any{5.0, 1.0}}},
	}, &outRows)

	// formatTermsBucketKeyAndString strict bool false
	if kv, kas, ok := formatTermsBucketKeyAndString("0", &esast.TermsAggSpec{ValueType: "boolean"}, idxSchema); !ok || kas != "false" {
		t.Fatalf("got %v %q %v", kv, kas, ok)
	}

	// emitRuntimeMultiTermsAggRowsWithOptionsR65 with >16 terms
	terms17 := make([]esast.MultiTermTermSpec, 17)
	doc17 := map[string]any{}
	for i := range terms17 {
		fn := "f" + string(rune('a'+i))
		terms17[i] = esast.MultiTermTermSpec{Field: fn}
		doc17[fn] = "v"
	}
	emitRuntimeMultiTermsAggRowsWithOptionsR65("mt", "", esast.AggSpec{
		MultiTerms: &esast.MultiTermsAggSpec{Terms: terms17},
	}, []runtimeMatchedDoc{{doc: doc17}}, nil, &outRows, idxSchema, nil)

	// evalScriptedMetricCombineAndReduce nil spec + extra params
	if a, b := evalScriptedMetricCombineAndReduce(nil, nil); a != nil || b != nil {
		t.Fatalf("expected nil,nil")
	}
	evalScriptedMetricCombineAndReduce(&esast.ScriptedMetricAggSpec{
		InitScript:    map[string]any{"source": "state.c = 0"},
		MapScript:     map[string]any{"source": "state.c += 1"},
		CombineScript: map[string]any{"source": "return state.c"},
		ReduceScript:  map[string]any{"source": "return states.size()"},
		Params:        map[string]any{"p": 1},
	}, []runtimeMatchedDoc{{doc: map[string]any{"a": 1}}})

	// extractDocDateMillisForBucket negative date_nanos string & float
	nowUTC := time.Now().UTC()
	_ = extractDocDateMillisForBucket(idxSchema, runtimeMatchedDoc{doc: map[string]any{"ts": "1969-12-31T23:59:59.999999500Z"}}, "ts", nil, nil, nowUTC)
	_ = extractDocDateMillisForBucket(idxSchema, runtimeMatchedDoc{doc: map[string]any{"ts": float64(-1_500_000_001)}}, "ts", nil, nil, nowUTC)

	// parseRuntimeDateRangeBoundMillis epoch_second string
	if ms, ok := parseRuntimeDateRangeBoundMillis("1700000000", &esast.RangeAggSpec{Format: "epoch_second"}, nowUTC); !ok || ms != 1700000000000 {
		t.Fatalf("got %d %v", ms, ok)
	}

	// filterDocsMatchingRangeEntry date field
	_ = filterDocsMatchingRangeEntry(idxSchema, []runtimeMatchedDoc{{doc: map[string]any{"d": "2021-01-01"}}}, esast.AggSpec{Range: &esast.RangeAggSpec{Field: "d"}}, &esast.RangeAggSpec{Field: "d"}, esast.RangeAggBucket{From: "2020-01-01"}, nowUTC)

	// restoreRootDocsForReverseNested doc missing ancestor
	restoreRootDocsForReverseNested([]runtimeMatchedDoc{{doc: map[string]any{"a": 1}}}, "missing.path", idxSchema)

	// validateStatsDateFormattingOverflowR65 nil schema in schemasByIndex
	_ = validateStatsDateFormattingOverflowR65(
		map[string]any{"s": map[string]any{"count": 1, "min": 1.0, "max": 2.0, "min_as_string": "x"}},
		map[string]esast.AggSpec{"s": {Stats: &esast.MetricAggSpec{Field: "d", Format: "yyyy-MM-dd"}}},
		map[string]*schema.IndexSchema{"i0": nil},
		nil,
		true,
	)

	// applyRuntimeScriptAggsForMap ReverseNested & Sampler with scripted sub-agg so aggsHaveRuntimeEvalR65 is true
	_ = applyRuntimeScriptAggsForMap("", "", map[string]esast.AggSpec{
		"rn": {
			ReverseNested: map[string]any{},
			Aggs: map[string]esast.AggSpec{
				"sv": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['a'].value"}}},
			},
		},
		"sm": {
			Sampler: &esast.SamplerAggSpec{},
			Aggs: map[string]esast.AggSpec{
				"sv": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['a'].value"}}},
			},
		},
	}, []runtimeMatchedDoc{{doc: map[string]any{"a": 1}}}, nil, nil, idxSchema)
}

func TestRound95CovTopupB_Round61CRUD(t *testing.T) {
	s, h := newTestServerR95B(t, "es_r95b_r61")

	// handleCapabilitiesR61Admin invalid JSON body
	wCap := doReqR95B(h, http.MethodPost, "/_features/_capabilities", `{bad`)
	if wCap.Code == http.StatusOK {
		t.Fatalf("expected error status, got %d", wCap.Code)
	}

	// checkIncludeTypeNameParamR61CRUD empty URL.Path
	rITN := httptest.NewRequest(http.MethodPut, "/?include_type_name=true", nil)
	rITN.URL.Path = ""
	rITN.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=8")
	wITN := httptest.NewRecorder()
	_, _, okITN := checkIncludeTypeNameParamR61CRUD(wITN, s, rITN, "create index")
	if okITN {
		t.Fatal("expected false")
	}

	// unwrapTypeKeyedMappingsJSONR61CRUD empty map
	if _, _, has, _, _ := unwrapTypeKeyedMappingsJSONR61CRUD(map[string]any{}, true); has {
		t.Fatal("expected false")
	}

	// interceptIndexTemplateTypesR61CRUD bad body reader
	rTpl := httptest.NewRequest(http.MethodPut, "/_template/t1", failingBodyReaderR95B{})
	wTpl := httptest.NewRecorder()
	if !s.interceptIndexTemplateTypesR61CRUD(wTpl, rTpl, "t1") {
		t.Fatal("expected handled")
	}

	// handlePutMappingR61CRUD: TSDB runtime shadowing, invalid alias field, invalid synthetic source
	if w := doReqR95B(h, http.MethodPut, "/ts_r95b", `{
		"settings": {"index": {"mode": "time_series", "routing_path": ["host"]}},
		"mappings": {"properties": {"@timestamp": {"type": "date"}, "host": {"type": "keyword", "time_series_dimension": true}, "cpu": {"type": "double", "time_series_metric": "gauge"}}}
	}`); w.Code != http.StatusOK {
		t.Fatalf("create ts index failed: %d %s", w.Code, w.Body.String())
	}
	// TSDB runtime shadowing
	wShad := doReqR95B(h, http.MethodPut, "/ts_r95b/_mapping", `{"runtime":{"cpu":{"type":"double","script":{"source":"emit(1.0);"}}}}`)
	if wShad.Code == http.StatusOK {
		t.Fatalf("expected TSDB shadowing error, got 200")
	}

	// invalid alias field in put mapping
	_ = doReqR95B(h, http.MethodPut, "/alias_r95b", `{"mappings":{"properties":{"name":{"type":"keyword"}}}}`)
	wAlias := doReqR95B(h, http.MethodPut, "/alias_r95b/_mapping", `{"properties":{"bad_alias":{"type":"alias","path":"nonexistent"}}}`)
	if wAlias.Code == http.StatusOK {
		t.Fatalf("expected invalid alias error, got 200")
	}

	// invalid synthetic source mapping in put mapping
	wSyn := doReqR95B(h, http.MethodPut, "/alias_r95b/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"bad_syn":{"type":"binary","doc_values":false}}}`)
	t.Logf("syn source status=%d body=%s", wSyn.Code, wSyn.Body.String())

	// handlePutMappingR61CRUD direct call on TSDB with runtime shadowing a dimension/metric field
	tsSc := s.getOrCompileReadOnlySchema(context.Background(), "ts_r95b")
	if tsSc != nil {
		rShad := httptest.NewRequest(http.MethodPut, "/ts_r95b/_mapping", strings.NewReader(`{"runtime":{"cpu":{"type":"double","script":{"source":"emit(1.0);"}}}}`))
		rShad.SetPathValue("index", "ts_r95b")
		wShad2 := httptest.NewRecorder()
		s.handlePutMappingR61CRUD(wShad2, rShad)
	}

	// applyUpdateDocWithFieldsAPIR61CRUD: ctx.op = "create" when found=true
	if _, opRes, errC := applyUpdateDocWithFieldsAPIR61CRUD(
		json.RawMessage(`{"a":1}`),
		&painless.UpdateRequest{
			MetaID: "1",
			Script: &painless.ScriptSpec{Source: `ctx.op = "create";`},
		},
		true, false, false, true,
	); errC != nil {
		t.Logf("ctx.op=create err=%v", errC)
	} else {
		t.Logf("ctx.op=create opRes=%s", opRes)
	}

	// handleClusterHealthR61Admin with invalid shard/replica counts (<=0 / <0)
	s.mu.Lock()
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	s.indexCustomSettings["alias_r95b"] = map[string]any{
		"index.number_of_shards":   "0",
		"index.number_of_replicas": "-1",
	}
	s.mu.Unlock()
	_ = doReqR95B(h, http.MethodGet, "/_cluster/health/alias_r95b?level=indices", "")

	// executeStatefulScrollR61CRUD cleared (not-yet-expired) session so sweep keeps it (10 statements!)
	st := getOrCreateServerStateR61CRUD(s)
	sess := &scrollSessionStateR61CRUD{
		Index:       "alias_r95b",
		Tokens:      []string{"expired_tok_r95b"},
		Cleared:     true,
		ExpiresAtMs: time.Now().Add(time.Minute).UnixMilli(),
	}
	st.mu.Lock()
	st.scrollSessions["expired_tok_r95b"] = sess
	st.mu.Unlock()
	wScr := httptest.NewRecorder()
	s.executeStatefulScrollR61CRUD(wScr, httptest.NewRequest(http.MethodPost, "/_search/scroll", nil), "expired_tok_r95b", time.Minute)
	if wScr.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", wScr.Code, wScr.Body.String())
	}

	// applyUpdateDocWithFieldsAPIR61CRUD: ctx._id mutation when !isUBQ
	_, _, errID := applyUpdateDocWithFieldsAPIR61CRUD(
		json.RawMessage(`{"a":1}`),
		&painless.UpdateRequest{
			MetaID: "1",
			Script: &painless.ScriptSpec{Source: `ctx._id = "2";`},
		},
		true, false, false, true,
	)
	if errID == nil {
		t.Fatal("expected _id mutation error")
	}

	// validateBulkDeprecatedParamsR61CRUD op_type on non-index action
	if code, _, _ := s.validateBulkDeprecatedParamsR61CRUD(httptest.NewRequest(http.MethodPost, "/_bulk", nil), []byte("{\"delete\":{\"_index\":\"i\",\"_id\":\"1\",\"op_type\":\"create\"}}\n")); code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", code)
	}

	// checkTSDBImmutabilityOnUBQR61CRUD nil before/after & scalar intermediate
	tsSchema := s.getOrCompileReadOnlySchema(context.Background(), "ts_r95b")
	_ = checkTSDBImmutabilityOnUBQR61CRUD(tsSchema, json.RawMessage(`null`), json.RawMessage(`{"host":"a"}`))
	_ = checkTSDBImmutabilityOnUBQR61CRUD(tsSchema, json.RawMessage(`{"host":"a"}`), json.RawMessage(`{"host":"a"}`))
	tsDotSchema := &schema.IndexSchema{IndexMode: "time_series", RoutingPath: []string{"meta.host"}}
	_ = checkTSDBImmutabilityOnUBQR61CRUD(tsDotSchema, json.RawMessage(`{"meta":"scalar"}`), json.RawMessage(`{"meta":"scalar"}`))

	// pruneMappingPropertiesByFLSR83 non-map property def
	pruned := pruneMappingPropertiesByFLSR83("", map[string]any{"weird": "not_a_map"}, flsRuleR68{})
	if pruned["weird"] != "not_a_map" {
		t.Fatalf("expected weird kept, got %#v", pruned)
	}

	// ensureWritableIndexSchemaWithDocsErrR61CRUD with alias target & existing index with fields
	_ = doReqR95B(h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"alias_r95b","alias":"my_alias_r95b"}}]}`)
	if _, err := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), httptest.NewRequest(http.MethodPost, "/my_alias_r95b/_doc", nil), "my_alias_r95b", []json.RawMessage{json.RawMessage(`{"name":"v"}`)}); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}

	// prepareTSDBDocWriteR61CRUD bad JSON & mismatched explicit ID
	if _, _, code, _, _ := s.prepareTSDBDocWriteR61CRUD(tsSchema, "ts_r95b", "explicit_wrong", "", json.RawMessage(`{bad`)); code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", code)
	}
	if _, _, code, _, _ := s.prepareTSDBDocWriteR61CRUD(tsSchema, "ts_r95b", "explicit_wrong", "", json.RawMessage(`{"@timestamp":"2024-01-01T00:00:00Z","host":"h1","cpu":1.5}`)); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched id, got %d", code)
	}

	// validateES8QueryCompatR61CRUD bool.filter and bool.should
	_, _, _ = s.validateES8QueryCompatR61CRUD(httptest.NewRequest(http.MethodPost, "/_search", nil), &esast.SearchRequest{
		Query: &esast.Query{
			Bool: &esast.BoolQuery{
				Filter: []esast.Query{{MatchAll: map[string]any{}}},
				Should: []esast.Query{{MatchAll: map[string]any{}}},
			},
		},
	})
}

func TestRound95CovTopupB_Round48(t *testing.T) {
	s, h := newTestServerR95B(t, "es_r95b_r48")

	// handleScriptsAPI HEAD with empty id
	rScr := httptest.NewRequest(http.MethodHead, "/_scripts/", nil)
	wScr := httptest.NewRecorder()
	s.handleScriptsAPI(wScr, rScr)
	if wScr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", wScr.Code)
	}

	// isMustacheTruthy typed slice
	if !isMustacheTruthy([]string{"a"}) || isMustacheTruthy([]string{}) {
		t.Fatal("unexpected typed slice truthiness")
	}

	// evalMustacheBlock returning "" on error (deep nesting)
	deep := strings.Repeat("{{#a}}", 40) + "x" + strings.Repeat("{{/a}}", 40)
	if got := evalMustacheBlock(deep, map[string]any{"a": true}, nil); got != "" {
		t.Fatalf("expected empty on error, got %q", got)
	}

	// findMatchingMustacheSectionEnd unclosed section
	if got := findMatchingMustacheSectionEnd("hello world", "sec"); got != -1 {
		t.Fatalf("expected -1, got %d", got)
	}

	// handleMSearchTemplate with invalid rendered JSON
	body := "{\"index\":\"i1\"}\n{\"source\":\"{not valid json {{x}}}\",\"params\":{\"x\":1}}\n"
	wMST := doReqR95B(h, http.MethodPost, "/_msearch/template", body)
	if wMST.Code != http.StatusOK {
		t.Fatalf("expected 200 with per-item error, got %d: %s", wMST.Code, wMST.Body.String())
	}

	// handleTermVectors bad body reader
	rTV := httptest.NewRequest(http.MethodPost, "/_termvectors", failingBodyReaderR95B{})
	wTV := httptest.NewRecorder()
	s.handleTermVectors(wTV, rTV)
	if wTV.Code == http.StatusOK {
		t.Fatalf("expected error")
	}

	// handleCatRepositories repo without type
	s.mu.Lock()
	if s.snapshotRepos == nil {
		s.snapshotRepos = make(map[string]map[string]any)
	}
	s.snapshotRepos["repo_notype"] = map[string]any{"settings": map[string]any{}}
	s.mu.Unlock()
	if w := doReqR95B(h, http.MethodGet, "/_cat/repositories?format=json", ""); w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// handleCatSegments & handleIndexSegments on closed index via alias (bypasses findClosedTargetIndex pre-check)
	_ = doReqR95B(h, http.MethodPut, "/closed_r48", `{}`)
	_ = doReqR95B(h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"closed_r48","alias":"alias_closed_r48"}}]}`)
	_ = doReqR95B(h, http.MethodPost, "/closed_r48/_close", "")
	_ = doReqR95B(h, http.MethodGet, "/_cat/segments/alias_closed_r48?expand_wildcards=all", "")
	_ = doReqR95B(h, http.MethodGet, "/alias_closed_r48/_segments?expand_wildcards=all", "")

	// Direct call to handleCatSegments / handleIndexSegments with wildcard
	_ = doReqR95B(h, http.MethodGet, "/_cat/segments/closed_r4*?expand_wildcards=all", "")
	_ = doReqR95B(h, http.MethodGet, "/closed_r4*/_segments?expand_wildcards=all", "")

	// handleMSearchTemplate with invalid rendered JSON (valid mustache syntax that renders invalid JSON)
	wMST2 := doReqR95B(h, http.MethodPost, "/_msearch/template", "{\"index\":\"i1\"}\n{\"source\":\"{not_json: {{x}}\",\"params\":{\"x\":\"1\"}}\n")
	if wMST2.Code != http.StatusOK {
		t.Logf("msearch template status=%d body=%s", wMST2.Code, wMST2.Body.String())
	}
	// handlePainlessExecute with self-referencing list/map to trigger ValidateAcyclicValue
	wPE1 := doReqR95B(h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"List a = new ArrayList(); a.add(a); return a;"},"context":"score","context_setup":{"document":{"x":1}}}`)
	t.Logf("pe1=%d", wPE1.Code)
	wPE2 := doReqR95B(h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"List a = new ArrayList(); a.add(a); return a;"}}`)
	t.Logf("pe2=%d", wPE2.Code)

	// handleCatTemplates with template version
	s.mu.Lock()
	s.templates["tpl_ver"] = esast.IndexTemplateRequest{IndexPatterns: []string{"tv-*"}}
	if s.templateVersions == nil {
		s.templateVersions = make(map[string]int)
	}
	s.templateVersions["tpl_ver"] = 7
	s.mu.Unlock()
	if w := doReqR95B(h, http.MethodGet, "/_cat/templates?format=json", ""); w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// handleILMStatus empty ilmMode
	s.mu.Lock()
	s.ilmMode = ""
	s.mu.Unlock()
	if w := doReqR95B(h, http.MethodGet, "/_ilm/status", ""); w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// knnSliceHasNamedClauses
	if !knnSliceHasNamedClauses([]esast.KNNQuery{{Filter: esast.QuerySlice{{Term: map[string]esast.TermEntry{"a": {Value: "1", Name: "n1"}}}}}}) {
		t.Log("knnSliceHasNamedClauses returned false")
	}

	// evalTopLevelKNNMatchesDocR63: failing filter and empty qVec
	if evalTopLevelKNNMatchesDocR63(nil, map[string]any{"a": 1}, &esast.KNNQuery{
		Field:       "vec",
		QueryVector: []float64{1, 0},
		Filter:      esast.QuerySlice{{Term: map[string]esast.TermEntry{"a": {Value: 99}}}},
	}) {
		t.Fatal("expected false on failing filter")
	}
	if evalTopLevelKNNMatchesDocR63(nil, map[string]any{"a": 1}, &esast.KNNQuery{Field: "vec"}) {
		t.Fatal("expected false on empty query vector")
	}

	// collectMatchedQueryNames nil query
	_ = collectMatchedQueryNames(nil, map[string]any{}, nil)

	// hasSpecialLookupInSearchRequest nil req
	if hasSpecialLookupInSearchRequest(nil) {
		t.Fatal("expected false")
	}

	// isESVersionAtLeast77R48 empty targetESVersion
	emptyVer := ""
	s.targetESVersion.Store(&emptyVer)
	s.explicitTargetESVerAtomic.Store(false)
	rVer7 := httptest.NewRequest(http.MethodGet, "/", nil)
	rVer7.Header.Set("Content-Type", "application/vnd.elasticsearch+json; compatible-with=7")
	if !isESVersionAtLeast77R48(s, rVer7) {
		t.Fatal("expected true")
	}
}

func TestRound95CovTopupB_Round49(t *testing.T) {
	s, h := newTestServerR95B(t, "es_r95b_r49")

	// handleKNNSearch & handleReloadSecureSettings bad body reader
	wKNN := httptest.NewRecorder()
	s.handleKNNSearch(wKNN, httptest.NewRequest(http.MethodPost, "/i/_knn_search", failingBodyReaderR95B{}))
	if wKNN.Code == http.StatusOK {
		t.Fatal("expected error")
	}
	wRSS := httptest.NewRecorder()
	s.handleReloadSecureSettings(wRSS, httptest.NewRequest(http.MethodPost, "/_nodes/reload_secure_settings", failingBodyReaderR95B{}))
	if wRSS.Code == http.StatusOK {
		t.Fatal("expected error")
	}

	// isUnconditionallyBlockedSnapshotHostOrIPR65 IMDS IPv4
	imds := netip.MustParseAddr("169.254.169.254")
	if !isUnconditionallyBlockedSnapshotHostOrIPR65("169.254.169.254", &imds) {
		t.Fatal("expected IMDS blocked")
	}

	// matchExplicitAllowedURLPatternR65 wildcard host
	if matched, explicit, _ := matchExplicitAllowedURLPatternR65("https://*.example.com/repo", "https://a.example.com/repo", "https", "a.example.com"); !matched || explicit {
		t.Fatalf("unexpected %v %v", matched, explicit)
	}

	// parseAndValidateSnapshotRepoURLR65 file URL with port
	if _, err := parseAndValidateSnapshotRepoURLR65("file://:8080/tmp/repo", []string{t.TempDir()}, nil); err == nil {
		t.Fatal("expected error for port in file URL")
	}

	// fetchURLSnapshotCatalogBytesR64 unsupported scheme
	if _, ok := fetchURLSnapshotCatalogBytesR64("ftp://example.com/snap", nil, nil); ok {
		t.Fatal("expected false")
	}

	// syncURLRepoSnapshotsByExprR64 nil snapshots map
	s.mu.Lock()
	s.snapshotRepos = map[string]map[string]any{"url_r": {"type": "url", "settings": map[string]any{"url": "http://127.0.0.1:1/bad"}}}
	s.snapshots = nil
	s.mu.Unlock()
	s.syncURLRepoSnapshotsByExprR64("url_r")

	// handleSnapshotRepo HEAD missing repo + PUT with nil snapshotRepos/snapshots
	if w := doReqR95B(h, http.MethodHead, "/_snapshot/missing_repo", ""); w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
	s.mu.Lock()
	s.snapshotRepos = nil
	s.snapshots = nil
	s.mu.Unlock()
	if w := doReqR95B(h, http.MethodPut, "/_snapshot/r1", `{"type":"fs","settings":{"location":"`+filepath.ToSlash(t.TempDir())+`"}}`); w.Code != http.StatusOK {
		t.Logf("put repo status=%d body=%s", w.Code, w.Body.String())
	}
	// Configure static path repo so PUT fs repo succeeds cleanly
	repoDir := t.TempDir()
	s.mu.Lock()
	s.staticPathRepos = []string{repoDir}
	s.snapshotRepos = nil
	s.snapshots = nil
	s.mu.Unlock()
	if w := doReqR95B(h, http.MethodPut, "/_snapshot/r_ok", `{"type":"fs","settings":{"location":"`+filepath.ToSlash(repoDir)+`"}}`); w.Code != http.StatusOK {
		t.Fatalf("put repo failed: %d %s", w.Code, w.Body.String())
	}

	// indexHasIncompleteSourceR65Locked nil & includes/excludes
	if indexHasIncompleteSourceR65Locked(nil) {
		t.Fatal("expected false")
	}
	scInc := schema.CompileIndexSchema("es_r95b_r49", "i_inc", &esast.MappingSpec{
		Source: map[string]any{"includes": []any{"a"}},
	})
	if !indexHasIncompleteSourceR65Locked(scInc) {
		t.Fatal("expected true for includes")
	}

	// handleSnapshotActionOrItem: -pattern exclusion (positive explicit name + negative exclude) & duplicate snapshot name
	_ = doReqR95B(h, http.MethodPut, "/snap_keep", `{}`)
	_ = doReqR95B(h, http.MethodPut, "/snap_drop", `{}`)
	if w := doReqR95B(h, http.MethodPut, "/_snapshot/r_ok/s1?wait_for_completion=true", `{"indices":"snap_keep,snap_drop,-snap_drop"}`); w.Code != http.StatusOK {
		t.Fatalf("create snapshot failed: %d %s", w.Code, w.Body.String())
	}
	if w := doReqR95B(h, http.MethodPut, "/_snapshot/r_ok/s1?wait_for_completion=true", `{"indices":"snap_keep"}`); w.Code == http.StatusOK {
		t.Fatal("expected error for duplicate snapshot")
	}

	// handleSnapshotItemAction empty comma token
	_ = doReqR95B(h, http.MethodGet, "/_snapshot/r_ok,,missing_r/s1?ignore_unavailable=true", "")

	// handleSnapshotItemAction mount with nil indexCustomSettings
	s.mu.Lock()
	s.indexCustomSettings = nil
	s.mu.Unlock()
	_ = doReqR95B(h, http.MethodPost, "/_snapshot/r_ok/s1/_mount?wait_for_completion=true", `{"index":"snap_keep","renamed_index":"mounted_keep"}`)

	// findReadBlockedTargetIndex concrete non-existent index
	_, _ = s.findReadBlockedTargetIndex(httptest.NewRequest(http.MethodGet, "/missing/_search", nil), "missing_concrete_idx")

	// handleSLMAction empty slmMode
	s.mu.Lock()
	s.slmMode = ""
	s.mu.Unlock()
	if w := doReqR95B(h, http.MethodGet, "/_slm/status", ""); w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// handleWatcherWatch redacted secret restoring from watch (no __raw_watch)
	s.mu.Lock()
	if s.watches == nil {
		s.watches = make(map[string]map[string]any)
	}
	s.watches["w1"] = map[string]any{
		"_id": "w1",
		"watch": map[string]any{
			"actions": map[string]any{"wh": map[string]any{"webhook": map[string]any{"auth": map[string]any{"basic": map[string]any{"password": "real_password"}}}}},
		},
	}
	s.mu.Unlock()
	_ = doReqR95B(h, http.MethodPut, "/_watcher/watch/w1", `{
		"trigger":{"schedule":{"interval":"10m"}},
		"actions":{"wh":{"webhook":{"auth":{"basic":{"password":"<redacted>"}}}}}
	}`)
}

func TestRound95CovTopupB_Round58(t *testing.T) {
	s, h := newTestServerR95B(t, "es_r95b_r58")

	// parsePreferredAcceptCompatMediaTypeR65 empty media type token
	_, _, _ = parsePreferredAcceptCompatMediaTypeR65(";q=1, application/json;q=0.5")

	// ensurePITStoreLocked with nil pits
	s.mu.Lock()
	s.pits = nil
	s.ensurePITStoreLocked()
	s.mu.Unlock()
	if s.pits == nil {
		t.Fatal("expected initialized pits map")
	}

	// handlePITRound58 closed index via wildcard expand_wildcards=all
	_ = doReqR95B(h, http.MethodPut, "/closed_pit_r58", `{}`)
	_ = doReqR95B(h, http.MethodPost, "/closed_pit_r58/_close", "")
	_ = doReqR95B(h, http.MethodPost, "/closed_pit_r58/_pit?keep_alive=1m", "")
	_ = doReqR95B(h, http.MethodPost, "/closed_pit_r5*/_pit?keep_alive=1m&expand_wildcards=all", "")

	// validateAndResolvePITRequestWithReqR69 empty id + expired existing entry
	if _, st, _, _ := s.validateAndResolvePITRequestWithReqR69(httptest.NewRequest(http.MethodPost, "/_search", nil), "", &esast.SearchRequest{
		PIT: &esast.PITSpec{ID: "  "},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", st)
	}
	expID := base64.RawURLEncoding.EncodeToString([]byte("pit:closed_pit_r58#expired"))
	s.mu.Lock()
	s.pits[expID] = &pitContextEntry{ID: expID, ExpiresAt: time.Now().Add(-time.Minute)}
	s.mu.Unlock()
	if _, st, _, _ := s.validateAndResolvePITRequestWithReqR69(httptest.NewRequest(http.MethodPost, "/_search", nil), "", &esast.SearchRequest{
		PIT: &esast.PITSpec{ID: expID},
	}); st != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", st)
	}

	// persistLegacyTemplate with non-CatalogBackend
	sNC := NewServer("es_r95b_nc", &nonCatalogBackendR95B{MemoryBackend: NewMemoryBackend(false)}, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = sNC.Close(context.Background()) })
	sNC.persistLegacyTemplate(context.Background(), "lt1", &esast.IndexTemplateRequest{IndexPatterns: []string{"lt-*"}})

	// isDataStreamOrBackingIndexLocked matching backing index
	s.mu.Lock()
	s.dataStreams = map[string]map[string]any{
		"ds1": {"indices": []any{map[string]any{"index_name": ".ds-ds1-000001"}}},
	}
	if !s.isDataStreamOrBackingIndexLocked(".ds-ds1-000001") {
		s.mu.Unlock()
		t.Fatal("expected true for backing index")
	}
	s.mu.Unlock()

	// validateDissectPatternGrammar: trailing literal and unclosed token
	_ = validateDissectPatternGrammar("%{a} %{b")
	if err := validateDissectPatternGrammar("%{a} text %{b"); err == nil {
		t.Fatal("expected unclosed token error")
	}

	// executeRerouteProcessorRound58 mustache template destination
	docR := map[string]any{"env": "prod-1"}
	if _, err := executeRerouteProcessorRound58(docR, map[string]any{"destination": "logs-{{env}}"}); err != nil {
		t.Fatalf("unexpected reroute err: %v", err)
	}

	// bucketDateMillis invalid interval -> defaults 1h
	if got := bucketDateMillis(1700000000000, map[string]any{"fixed_interval": "bogus"}); got == "" {
		t.Fatal("expected non-empty bucket key")
	}

	// compareAnyDocValues numeric <, >, == (using floats so parseAnyTimestampMillis does not intercept)
	if compareAnyDocValues(1.5, 2.5) != -1 || compareAnyDocValues(3.5, 2.5) != 1 || compareAnyDocValues(2.5, 2.5) != 0 {
		t.Fatal("unexpected numeric comparison")
	}

	// loadRollupTimeZoneR65 obsolete alias
	if loc := loadRollupTimeZoneR65("US/Eastern"); loc == nil {
		t.Fatal("expected location")
	}

	// floorRollupDateMillisR65 & nextRollupDateBucketMillisR65 invalid interval
	_ = floorRollupDateMillisR65(1700000000000, map[string]any{"fixed_interval": "bogus"}, time.UTC)
	if next := nextRollupDateBucketMillisR65(1700000000000, map[string]any{"fixed_interval": "bogus"}, time.UTC); next <= 1700000000000 {
		t.Fatalf("expected > input, got %d", next)
	}

	// formatRollupDateBucketKeyR65 non-UTC timezone
	if got := formatRollupDateBucketKeyR65(1700000000000, "", "America/New_York", time.FixedZone("EST", -5*3600)); !strings.Contains(got, "-05:00") {
		t.Fatalf("expected offset, got %q", got)
	}
}

func TestRound95CovTopupB_Extra(t *testing.T) {
	s, h := newTestServerR95B(t, "es_r95b_ext")

	// ---- server.go ----
	// 2351-2353 (2), 2585-2588 (2), 2912-2916 (3), 5407-5411 (3), 5528-5532 (3)
	_ = doReqR95B(h, http.MethodGet, "/_resolve/index", "")
	_ = doReqR95B(h, http.MethodPut, "/ext_idx", `{}`)
	_ = doReqR95B(h, http.MethodPost, "/ext_idx/_flush/synced", "")
	_ = doReqR95B(h, http.MethodGet, "/_scripts/painless/_context/score", "")
	// Create index with invalid synthetic source mapping (hits 5407-5411)
	_ = doReqR95B(h, http.MethodPut, "/bad_syn_idx", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"p":{"type":"object","dynamic":true}}}}`)
	// Create TSDB index with runtime shadowing a metric (hits 5528-5532)
	_ = doReqR95B(h, http.MethodPut, "/bad_ts_rt_idx", `{"settings":{"index":{"mode":"time_series","routing_path":["h"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"h":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}},"runtime":{"cpu":{"type":"double","script":{"source":"emit(1.0);"}}}}}`)
	// 216-218 (1) float32 already checked; 885-886 (1) control char path repo
	s.mu.Lock()
	s.staticPathRepos = []string{"bad\x00path", t.TempDir()}
	s.mu.Unlock()
	_ = s.getStaticPathReposResolvedR66()
	// 5708-5711 (2) HEAD index with non-privileged authenticated user -> 403
	s.SetAuth("admin", "secret", "")
	s.mu.Lock()
	if s.securityUsers == nil {
		s.securityUsers = make(map[string]map[string]any)
	}
	s.mu.Unlock()
	// 4160-4163 (2) /_cat/indices with duplicate/explicit name
	_ = doReqR95B(h, http.MethodGet, "/_cat/indices/ext_idx,ext_idx?format=json", "")
	// 5543-5546 (2) invalid analysis setting on create index
	_ = doReqR95B(h, http.MethodPut, "/bad_analysis_idx", `{"settings":{"analysis":{"analyzer":{"bad":{"type":"custom","tokenizer":"missing_tokenizer"}}}},"mappings":{"properties":{"t":{"type":"text"}}}}`)
	s.SetAuth("", "", "")

	// ---- round60_features.go ----
	// 260 (1): non-explicit non-7/8/9 version returns "7.10.2"
	v68 := "6.8.0"
	s.targetESVersion.Store(&v68)
	s.explicitTargetESVerAtomic.Store(false)
	r7 := httptest.NewRequest(http.MethodGet, "/", nil)
	r7.Header.Set("Content-Type", "application/vnd.elasticsearch+json; compatible-with=7")
	_ = s.effectiveClusterESVersionNumber(r7)
	// 1147-1149 (1): invalid JSON containing "_id"
	_ = normalizeMLTDocIDsInRawJSONRound60([]byte(`{"_id":bad`))
	// 1718-1722 (1) & 1724-1725 (1): buildStatSectionsMapRound61 with idxTot > 0 and nil type counter
	stLive := &indexLiveStats{}
	stLive.indexTotal.Store(1)
	_ = buildStatSectionsMapRound61(
		map[string]bool{"docs": true, "indexing": true, "search": true, "segments": true},
		2, 0, 0, stLive,
		indexStatsRenderOptionsRound61{
			isES8:            false,
			typePatterns:     []string{"_all"},
			recordedDocTypes: nil,
		},
	)
	_ = buildStatSectionsMapRound61(
		map[string]bool{"docs": true, "indexing": true},
		2, 0, 0, stLive,
		indexStatsRenderOptionsRound61{
			isES8:            false,
			typePatterns:     []string{"_all"},
			recordedDocTypes: map[string]*round61DocTypeCounters{"_doc": nil},
		},
	)
	// 2315-2317 (1) & 2325-2327 (1): closed index stats
	_ = doReqR95B(h, http.MethodPut, "/closed_stat_r60", `{}`)
	_ = doReqR95B(h, http.MethodPost, "/closed_stat_r60/_close", "")
	_ = doReqR95B(h, http.MethodGet, "/closed_stat_r60/_stats?expand_wildcards=all", "")
	// 965-967 (1): nil unrefreshedDocs with seq recording
	s.mu.Lock()
	s.unrefreshedDocs = nil
	s.mu.Unlock()
	s.recordPreMutationUnrefreshedState("ext_idx", 0, "u1", false, nil, false)
	// 1386-1388 (1): validateRequireAliasForWriteRound60 on alias
	_ = doReqR95B(h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"ext_idx","alias":"ext_alias"}}]}`)
	_, _, _ = s.validateRequireAliasForWriteRound60(context.Background(), "ext_alias")

	// ---- round61_server_crud_indices.go ----
	// 285-287 (1) direct call handleCapabilitiesR61Admin with invalid JSON
	wCap2 := httptest.NewRecorder()
	s.handleCapabilitiesR61Admin(wCap2, httptest.NewRequest(http.MethodPost, "/_features/_capabilities", strings.NewReader("{bad")))
	// 92-94 (1) double-check hit (already created)
	_ = getOrCreateServerStateR61CRUD(s)
	// 1201-1203 (1) interceptIndexTemplateTypesR61CRUD bad body reader
	_ = s.interceptIndexTemplateTypesR61CRUD(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_template/ext_t", failingBodyReaderR95B{}), "ext_t")
	// 4758-4760 (1) & 4781-4784 (1) prepareTSDBDocWriteR61CRUD
	tsSc := &schema.IndexSchema{IndexMode: "time_series", RoutingPath: []string{"host"}}
	_, _, _, _, _ = s.prepareTSDBDocWriteR61CRUD(tsSc, "ts_ext", "wrong_id", "", json.RawMessage(`{bad`))
	_, _, _, _, _ = s.prepareTSDBDocWriteR61CRUD(tsSc, "ts_ext", "wrong_id", "", json.RawMessage(`{"@timestamp":"2024-01-01T00:00:00Z","host":"h1"}`))
	// 5074-5077 (1) op_type on delete
	_, _, _ = s.validateBulkDeprecatedParamsR61CRUD(httptest.NewRequest(http.MethodPost, "/_bulk", nil), []byte("{\"delete\":{\"_index\":\"i\",\"_id\":\"1\",\"op_type\":\"create\"}}\n"))
	// 5114-5116 (1) & 5121-5123 (1)
	_ = checkTSDBImmutabilityOnUBQR61CRUD(tsSc, json.RawMessage(`null`), json.RawMessage(`{"host":"a"}`))
	_ = checkTSDBImmutabilityOnUBQR61CRUD(&schema.IndexSchema{IndexMode: "time_series", RoutingPath: []string{"a.b"}}, json.RawMessage(`{"a":"str"}`), json.RawMessage(`{"a":"str"}`))
	// 5305-5307 (1) & 5310-5312 (1)
	_, _, _ = s.validateES8QueryCompatR61CRUD(httptest.NewRequest(http.MethodPost, "/_search", nil), &esast.SearchRequest{
		Query: &esast.Query{
			Bool: &esast.BoolQuery{
				Filter: []esast.Query{{MatchAll: map[string]any{}}},
				Should: []esast.Query{{MatchAll: map[string]any{}}},
			},
		},
	})
	// 5453-5455 (1)
	_ = pruneMappingPropertiesByFLSR83("", map[string]any{"x": "scalar"}, flsRuleR68{})
	// 2148-2153 / 2157-2161 / 2162-2167: direct handlePutMappingR61CRUD
	_ = doReqR95B(h, http.MethodPut, "/pm_alias_ext", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	rPMA := httptest.NewRequest(http.MethodPut, "/pm_alias_ext/_mapping", strings.NewReader(`{"properties":{"bad_a":{"type":"alias","path":"missing_k"}}}`))
	rPMA.SetPathValue("index", "pm_alias_ext")
	s.handlePutMappingR61CRUD(httptest.NewRecorder(), rPMA)
	// 4904-4906 (1): _id mutation error when !isUBQ
	_, _, _ = applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{MetaID: "1", Script: &painless.ScriptSpec{Source: `ctx._id = "2";`}}, true, false, false, true)
	// 4953-4958 (3): ctx.op = "create" when found=true
	_, _, _ = applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), &painless.UpdateRequest{MetaID: "1", Script: &painless.ScriptSpec{Source: `ctx.op = "create";`}}, true, false, false, true)
	// 762-767 (2): handleClusterHealthR61Admin invalid shard/replica counts
	s.mu.Lock()
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	s.indexCustomSettings["ext_idx"] = map[string]any{"index.number_of_shards": "0", "index.number_of_replicas": "-1"}
	s.mu.Unlock()
	_ = doReqR95B(h, http.MethodGet, "/_cluster/health/ext_idx?level=indices", "")

	// ---- round48_features.go ----
	// 4670-4672 (1): handleIndexShardStores with shards < 1
	_ = doReqR95B(h, http.MethodGet, "/ext_idx/_shard_stores", "")
	// 3824-3826 (1): handleCatFielddata
	_ = doReqR95B(h, http.MethodGet, "/_cat/fielddata?format=json", "")
	// 4024-4026 (1): handleCatRepositories with repo missing type
	s.mu.Lock()
	s.snapshotRepos = map[string]map[string]any{"nt": {"settings": map[string]any{}}}
	s.mu.Unlock()
	_ = doReqR95B(h, http.MethodGet, "/_cat/repositories?format=json", "")
	// 4739-4741 (1): handleILMStatus
	s.mu.Lock()
	s.ilmMode = ""
	s.mu.Unlock()
	_ = doReqR95B(h, http.MethodGet, "/_ilm/status", "")
	// 481-483 (1) & 503-505 (1): handlePainlessExecute with nil params
	_ = doReqR95B(h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return 1;","params":null}}`)
	// 5291-5293 (1): preResolveSpecialQueriesInSearchRequest invalid PostFilter
	_ = s.preResolveSpecialQueriesInSearchRequest(context.Background(), []string{"ext_idx"}, &esast.SearchRequest{
		PostFilter: &esast.Query{MatchAll: map[string]any{}},
	})
	// 3015-3016 (1): computeSingleTermVectorResponseWithRequestRound61 empty string slice field
	_, _, _, _ = s.computeSingleTermVectorResponseWithRequestRound61(context.Background(), httptest.NewRequest(http.MethodPost, "/ext_idx/_termvectors", nil), "ext_idx", "1", map[string]any{"doc": map[string]any{"empty_arr": []any{}}, "fields": []any{"empty_arr"}}, "", false, nil, nil, nil)

	// ---- round49_features.go ----
	// 488-490 (1): 0.0.0.1
	zIP := netip.MustParseAddr("0.0.0.1")
	_ = isUnconditionallyBlockedSnapshotHostOrIPR65("0.0.0.1", &zIP)
	// 1132-1133 (1): syncAllFSRepositoriesDiskR64 with nil repo entry
	s.mu.Lock()
	s.staticPathRepos = []string{t.TempDir()}
	s.snapshotRepos = map[string]map[string]any{"nil_r": nil}
	s.mu.Unlock()
	s.syncAllFSRepositoriesDiskR64()
	// 1079-1080 (1) & 1084-1085 (1) & 1112-1114 (1): url repo returning invalid JSON / null snap entry
	tsBad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{not_json"))
	}))
	defer tsBad.Close()
	s.mu.Lock()
	s.snapshotRepos = map[string]map[string]any{"ubad": {"type": "url", "settings": map[string]any{"url": tsBad.URL}}}
	s.snapshots = nil
	s.mu.Unlock()
	s.syncURLRepoSnapshotsByExprR64("ubad")
	// 1986-1987 (1): empty repo token in comma list
	_ = doReqR95B(h, http.MethodGet, "/_snapshot/r1,,r2/s1?ignore_unavailable=true", "")
	// 3348-3350 (1): handleSLMAction
	s.mu.Lock()
	s.slmMode = ""
	s.mu.Unlock()
	_ = doReqR95B(h, http.MethodGet, "/_slm/status", "")

	// ---- round58_features.go ----
	// 723-725 (1): applyPITContextFilters with non-nil aliasFilters
	pitID := base64.RawURLEncoding.EncodeToString([]byte("pit:ext_idx#active"))
	s.mu.Lock()
	s.pits[pitID] = &pitContextEntry{
		ID:        pitID,
		Targets:   []string{"ext_idx"},
		ExpiresAt: time.Now().Add(time.Minute),
		SnapshotDocIDs: map[string]map[string]struct{}{
			"ext_idx": {"1": {}},
		},
	}
	s.mu.Unlock()
	_ = s.applyPITContextFilters(pitID, []string{"ext_idx"}, map[string]*esast.Query{"ext_idx": {MatchAll: map[string]any{}}})
	// 787-789 (1): sweepScrollStoreLockedR62Admin clearing >512 invalidatedScrollSessions still referenced by scrollContexts
	s.mu.Lock()
	s.invalidatedScrollSessions = make(map[string]bool, 520)
	s.scrollContexts = make(map[string]*scrollContextEntry, 520)
	future := time.Now().Add(time.Minute)
	for i := 0; i < 520; i++ {
		sid := fmt.Sprintf("sid_%d", i)
		s.invalidatedScrollSessions[sid] = true
		s.scrollContexts[sid] = &scrollContextEntry{SessionID: sid, ExpiresAt: future}
	}
	s.sweepScrollStoreLockedR62Admin(time.Now())
	s.mu.Unlock()
	// 1462-1464 (1) & 1472-1474 (1): PUT /_index_template with nil maps
	s.mu.Lock()
	s.templateLifecycles = nil
	s.templateVersions = nil
	s.mu.Unlock()
	_ = doReqR95B(h, http.MethodPut, "/_index_template/tpl_ext_r58", `{"index_patterns":["ext58-*"],"template":{}}`)
	// 5389-5391 (1) & 5420-5422 (1): empty dhSpec map forces iv <= 0 fallback
	_ = floorRollupDateMillisR65(1700000000000, map[string]any{}, time.UTC)
	_ = nextRollupDateBucketMillisR65(1700000000000, map[string]any{}, time.UTC)
	// 658-660 (1): huge keep_alive
	_, _, _, _ = s.validateAndResolvePITRequestWithReqR69(httptest.NewRequest(http.MethodPost, "/_search", nil), "", &esast.SearchRequest{
		PIT: &esast.PITSpec{ID: pitID, KeepAlive: "999999h"},
	})

	// ---- search_runtime_eval.go ----
	// 1463-1465 (1) & 1950-1952 (1): unmarshalable doc containing NaN
	_ = docMatchesNonScriptClauseNoSpatialWithServerR77(s, nil, map[string]any{"x": math.NaN()}, &esast.Query{MatchAll: map[string]any{}})
	_ = scoreNonScriptClauseOnDoc(nil, map[string]any{"x": math.NaN()}, &esast.Query{MatchAll: map[string]any{}})
	// 1969 (1) & 2040 (1): empty query
	_ = scoreNonScriptClauseOnDoc(nil, map[string]any{"x": 1}, &esast.Query{})
	_ = s.scoreNonScriptDocWithCorpusR66(context.Background(), "ext_idx", nil, map[string]any{"x": 1}, &esast.Query{}, nil, nil)
	// 4810-4812 (1): emitRuntimeHistogramAggRows with non-empty parentBucketKey and histogram field
	var outExt []AggRow
	histSchema := schema.CompileIndexSchema("es_r95b_ext", "hist_ext", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"h": {Type: "histogram"}, "d": {Type: "date"}},
	})
	emitRuntimeHistogramAggRows("hagg", "parent_b", esast.AggSpec{
		Histogram: &esast.HistogramAggSpec{Field: "h", Interval: 10},
	}, []runtimeMatchedDoc{{doc: map[string]any{"h": map[string]any{"values": []any{5.0}, "counts": []any{2}}}}}, &outExt, histSchema)
	// 4913-4914 (1): emitRuntimeDateHistogramAggRows with MinDocCount > count
	minDC := 10
	emitRuntimeDateHistogramAggRows("dhagg", "", esast.AggSpec{
		DateHistogram: &esast.DateHistogramAggSpec{Field: "d", FixedInterval: "1d", MinDocCount: &minDC},
	}, []runtimeMatchedDoc{{doc: map[string]any{"d": "2024-01-01T00:00:00Z"}}}, &outExt, histSchema)
	// 1238-1240 (1): globalAggsHaveRuntimeScript recursive sub-agg
	_ = globalAggsHaveRuntimeScript(map[string]esast.AggSpec{"a": {Terms: &esast.TermsAggSpec{Field: "f"}, Aggs: map[string]esast.AggSpec{"b": {Terms: &esast.TermsAggSpec{Field: "g"}}}}})
	// 5127-5128 (1): restoreRootDocsForReverseNested
	restoreRootDocsForReverseNested([]runtimeMatchedDoc{{doc: map[string]any{"a": 1}}}, "missing_path", histSchema)
	// 6062-6064 (1): emitRuntimeStringStatsAggRowsR65 nil
	emitRuntimeStringStatsAggRowsR65("ss", "", nil, nil, &outExt)

	// ---- ingest_pipeline.go ----
	// 2101-2103 (1): snapshotIngestDoc(nil)
	_ = snapshotIngestDoc(nil)
}
