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
	"crypto/sha256"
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

type r71FailAlterBackend struct {
	*MemoryBackend
	failAlter atomic.Bool
}

func (b *r71FailAlterBackend) ExecDDL(ctx context.Context, ddl string) error {
	if b.failAlter.Load() && strings.Contains(strings.ToUpper(ddl), "ALTER TABLE") {
		return errors.New("mock doris ddl error")
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func newR71PerfServer(t *testing.T, be DorisBackend) *Server {
	t.Helper()
	srv := NewServer("es_r71", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = srv.Close(context.Background())
	})
	return srv
}

func doR71HTTP(t *testing.T, h http.Handler, method, path, body string, hdrs ...[2]string) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for _, kv := range hdrs {
		req.Header.Set(kv[0], kv[1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRound71_ArrayPromotionAbortsCleanlyOnExecDDLErrorAndProtectsGeoPoint(t *testing.T) {
	t.Parallel()
	baseBe := NewMemoryBackend(false)
	be := &r71FailAlterBackend{MemoryBackend: baseBe}
	srv := newR71PerfServer(t, be)
	h := srv.Handler()

	rec := doR71HTTP(t, h, http.MethodPut, "/r71_arr_abort", `{"mappings":{"properties":{"tags":{"type":"keyword"},"loc":{"type":"geo_point"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", rec.Code, rec.Body.String())
	}

	// Single geo_point [lon, lat] pair must NOT promote to ARRAY.
	srv.mu.RLock()
	scBefore := srv.indices["r71_arr_abort"]
	srv.mu.RUnlock()
	if proms := detectArrayPromotionsFromDocsR71(scBefore, []map[string]any{{"loc": []any{12.5, 55.6}}}); proms != nil {
		t.Fatalf("expected no array promotions for scalar geo_point pair, got %+v", proms)
	}
	if !hasMultiGeoPointArrayAtPathR71([]any{[]any{12.5, 55.6}, []any{13.0, 56.0}}, nil) {
		t.Fatalf("expected multi-geo_point nested array to be detected")
	}

	promoDelta := detectArrayPromotionsFromDocsR71(scBefore, []map[string]any{{"tags": []any{"a", "b"}}})
	if promoDelta == nil {
		t.Fatalf("expected array promotion delta for tags array")
	}

	// Array promotion failure must NOT mutate live schema or catalog.
	be.failAlter.Store(true)
	gotSchema := srv.applyArrayPromotionDelta(context.Background(), "r71_arr_abort", scBefore, promoDelta)
	if gotSchema == nil || gotSchema.Fields["tags"].Kind == schema.StoragePromotedArray {
		t.Fatalf("expected schema not mutated after failed ALTER TABLE, got %+v", gotSchema)
	}
	srv.mu.RLock()
	scAfter := srv.indices["r71_arr_abort"]
	srv.mu.RUnlock()
	if fb, ok := scAfter.Fields["tags"]; !ok || fb.Kind == schema.StoragePromotedArray {
		t.Fatalf("expected live server schema not mutated after failed ALTER TABLE, got %+v", fb)
	}
}

func TestRound71_SteadyStateBulkSkipsLockAndTracksTableKeyModel(t *testing.T) {
	t.Parallel()
	be := NewMemoryBackend(false)
	srv := newR71PerfServer(t, be)
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{TableKeyModel: "duplicate"})
	h := srv.Handler()

	rec := doR71HTTP(t, h, http.MethodPut, "/r71_steady", `{"mappings":{"dynamic":false,"properties":{"msg":{"type":"keyword"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.RLock()
	sc := srv.indices["r71_steady"]
	table := sc.DorisTable
	km := srv.tableKeyModelForTableR68(table)
	srv.mu.RUnlock()
	if sc.HasUnadoptedConstantKeyword {
		t.Fatalf("expected HasUnadoptedConstantKeyword=false")
	}
	if srv.needsIndexSchemaEvolutionFastCheckR71(sc, []json.RawMessage{json.RawMessage(`{"msg":"hello","extra":"ignored"}`)}) {
		t.Fatalf("expected dynamic:false index steady-state doc to skip DDL evolution lock")
	}
	if km != "duplicate" {
		t.Fatalf("expected tableKeyModelForTableR68=duplicate, got %q", km)
	}

	// Delete index clears tableKeyModels entry.
	delRec := doR71HTTP(t, h, http.MethodDelete, "/r71_steady", "")
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete index failed: %d %s", delRec.Code, delRec.Body.String())
	}
	srv.mu.RLock()
	if _, exists := srv.tableKeyModels[table]; exists {
		srv.mu.RUnlock()
		t.Fatalf("expected tableKeyModels entry cleaned on delete")
	}
	srv.mu.RUnlock()
}

func TestRound71_ConcurrentProbeFEHealthAndLoadStateVisibility(t *testing.T) {
	t.Parallel()
	okFE1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/bootstrap" || r.URL.Path == "/api/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer okFE1.Close()

	var loadAttempts atomic.Int32
	var statePolls atomic.Int32
	okFE2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/bootstrap") || strings.HasPrefix(r.URL.Path, "/api/health"):
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/_stream_load"):
			nTry := loadAttempts.Add(1)
			if nTry == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "busy")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Status":"Label Already Exists","ExistingJobStatus":"PREPARE","Message":"label already exists"}`)
		case strings.Contains(r.URL.Path, "/get_load_state"):
			n := statePolls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = io.WriteString(w, `{"state":"PREPARE"}`)
			} else {
				_, _ = io.WriteString(w, `{"state":"VISIBLE"}`)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer okFE2.Close()

	badFE := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer badFE.Close()

	slHealth := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: strings.Join([]string{badFE.URL, okFE1.URL, okFE2.URL}, ","),
		User:           "root",
		Database:       "es_r71",
		Timeout:        2 * time.Second,
	})
	if !slHealth.ProbeFEHealth(context.Background()) {
		t.Fatalf("expected concurrent ProbeFEHealth to succeed when healthy FE exists")
	}
	slAllBad := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: badFE.URL,
		User:           "root",
		Database:       "es_r71",
		Timeout:        2 * time.Second,
	})
	if slAllBad.ProbeFEHealth(context.Background()) {
		t.Fatalf("expected ProbeFEHealth to return false when all FEs are unhealthy")
	}

	// Visibility polling when Label Already Exists is in PREPARE -> VISIBLE.
	slLoad := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: okFE2.URL,
		User:           "root",
		Database:       "es_r71",
		Timeout:        3 * time.Second,
	})
	if err := slLoad.LoadNDJSON(context.Background(), "tbl_r71", []byte(`{"_id":"1"}`+"\n"), true); err != nil {
		t.Fatalf("expected LoadNDJSON to wait until VISIBLE and succeed, got %v", err)
	}
	if loadAttempts.Load() != 2 || statePolls.Load() < 2 {
		t.Fatalf("expected 2 stream load attempts + >=2 get_load_state polls, got loads=%d polls=%d", loadAttempts.Load(), statePolls.Load())
	}
	if !isValidGetLoadStatePathR71("/api/es_r71/get_load_state") || isValidGetLoadStatePathR71("/evil/redirect") {
		t.Fatalf("unexpected isValidGetLoadStatePathR71 behavior")
	}
}

func TestRound71_CatalogSyncSecurityAndStaleEvictionAndServerCloseFlush(t *testing.T) {
	t.Parallel()
	be := NewMemoryBackend(false)
	srvA := newR71PerfServer(t, be)
	hA := srvA.Handler()

	// Create API key first (bootstrapping security with superuser key), then use that key for role/settings/index/user creation.
	keyRec := doR71HTTP(t, hA, http.MethodPost, "/_security/api_key", `{"name":"r71_key"}`)
	if keyRec.Code != http.StatusOK {
		t.Fatalf("POST api_key failed: %d %s", keyRec.Code, keyRec.Body.String())
	}
	var keyResp struct {
		Encoded string `json:"encoded"`
	}
	if err := json.Unmarshal(keyRec.Body.Bytes(), &keyResp); err != nil || keyResp.Encoded == "" {
		t.Fatalf("decode api_key response failed: %v body=%s", err, keyRec.Body.String())
	}
	authHdr := [2]string{"Authorization", "ApiKey " + keyResp.Encoded}
	if rec := doR71HTTP(t, hA, http.MethodPut, "/_security/role/r71_reader", `{"indices":[{"names":["r71_cat_*"],"privileges":["read"]}]}`, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("PUT role failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR71HTTP(t, hA, http.MethodPut, "/_cluster/settings", `{"persistent":{"indices.breaker.total.limit":"80%"}}`, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("PUT cluster settings failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR71HTTP(t, hA, http.MethodPut, "/r71_cat_idx", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("PUT index failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doR71HTTP(t, hA, http.MethodPut, "/_security/user/r71_alice", `{"password":"r71-test-password","roles":["r71_reader"]}`, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("PUT user failed: %d %s", rec.Code, rec.Body.String())
	}

	// Verify catalog entries never store plaintext credentials.
	entries, err := be.LoadCatalogEntries(context.Background(), "es_r71")
	if err != nil {
		t.Fatalf("LoadCatalogEntries failed: %v", err)
	}
	for _, ent := range entries {
		if ent.EntityType == "security_user" || ent.EntityType == "security_api_key" {
			if strings.Contains(ent.PayloadJSON, "r71-test-password") || strings.Contains(ent.PayloadJSON, `"api_key"`) || strings.Contains(ent.PayloadJSON, `"secret"`) {
				t.Fatalf("plaintext secret leaked into catalog entry %s/%s: %s", ent.EntityType, ent.EntityKey, ent.PayloadJSON)
			}
		}
	}

	// Replica B syncs security + settings + index from shared CatalogBackend.
	srvB := newR71PerfServer(t, be)
	if err := srvB.catalogSyncer.Sync(context.Background()); err != nil {
		t.Fatalf("replica B Sync failed: %v", err)
	}
	srvB.mu.RLock()
	_, hasUser := srvB.securityUsers["r71_alice"]
	_, hasRole := srvB.securityRoles["r71_reader"]
	numKeys := len(srvB.securityAPIKeys)
	hasIdx := srvB.indices["r71_cat_idx"] != nil
	limitSetting := srvB.clusterPersistentSettings["indices.breaker.total.limit"]
	srvB.mu.RUnlock()
	if !hasUser || !hasRole || numKeys == 0 || !hasIdx || limitSetting != "80%" {
		t.Fatalf("replica B missed synced entities: user=%v role=%v keys=%d idx=%v setting=%v", hasUser, hasRole, numKeys, hasIdx, limitSetting)
	}

	// External hard delete (missing from full reconcile without tombstone) evicts tracked key,
	// while a concurrently created local index recorded in localWriteByKey survives.
	_ = be.DeleteCatalogEntry(context.Background(), "es_r71", "index", "r71_cat_idx")
	srvB.mu.Lock()
	srvB.indices["r71_local_new"] = schema.CompileIndexSchema("es_r71", "r71_local_new", nil)
	srvB.mu.Unlock()
	srvB.catalogSyncer.recordLocalCatalogWriteR71("index", "r71_local_new")
	srvB.catalogSyncer.lastFullReconcileAt.Store(0) // force full reconcile
	if err := srvB.catalogSyncer.Sync(context.Background()); err != nil {
		t.Fatalf("replica B full reconcile failed: %v", err)
	}
	srvB.mu.RLock()
	_, evictedMissing := srvB.indices["r71_cat_idx"]
	_, keptLocal := srvB.indices["r71_local_new"]
	srvB.mu.RUnlock()
	if evictedMissing {
		t.Fatalf("expected r71_cat_idx absent from full catalog to be evicted")
	}
	if !keptLocal {
		t.Fatalf("expected concurrent locally written index not yet in catalog not to be falsely evicted")
	}

	// Server.Close flushes pending dirty seqs cleanly.
	srvFlush := NewServer("es_r71", be, transpiler.TranspilerOptions{})
	srvFlush.seqStateMu.Lock()
	srvFlush.dirtyIndexSeqs = map[string]int64{"r71_cat_idx": 42}
	srvFlush.seqStateMu.Unlock()
	if err := srvFlush.Close(context.Background()); err != nil {
		t.Fatalf("Server.Close failed: %v", err)
	}
	if len(srvFlush.dirtyIndexSeqs) != 0 {
		t.Fatalf("expected dirtyIndexSeqs flushed on Close, got %+v", srvFlush.dirtyIndexSeqs)
	}
}

func TestRound71_PointLookupSQLRetryAndQueryCacheAndMetrics(t *testing.T) {
	t.Parallel()
	b := NewDorisSQLBackend(nil, nil)
	cands := b.buildPointLookupCandidates(context.Background(), "`es_r71`", "`r71_pt`", "WHERE `_id` = ? LIMIT 1")
	if len(cands) < 4 || strings.Contains(cands[0], "__DORIS_DELETE_SIGN__") || strings.Contains(cands[1], "__DORIS_DELETE_SIGN__") {
		t.Fatalf("expected non-hidden-column candidates first, got first=%v", cands)
	}
	skipCtx := WithSkipRawDocProjection(context.Background(), true)
	candsNoRaw := b.buildPointLookupCandidates(skipCtx, "`es_r71`", "`r71_pt`", "WHERE `_id` = ? LIMIT 1")
	for _, c := range candsNoRaw {
		if strings.Contains(c, "`_doc`") {
			t.Fatalf("expected WithSkipRawDocProjection to exclude _doc column: %s", c)
		}
	}

	// Table-scoped DDL cap invalidation.
	b.clearTableColCaps()
	b.recordPointTableColCapsWithMetaR81(context.Background(), "es_r71", "tbl_a", []string{"`_id`", "`_version`", "`_source`"}, false, false)
	b.recordPointTableColCapsWithMetaR81(context.Background(), "es_r71", "tbl_b", []string{"`_id`", "`_version`", "`_source`"}, false, false)
	b.clearTableColCapsForDDL("ALTER TABLE `es_r71`.`tbl_a` ADD COLUMN `x` STRING")
	b.tableColCapsMu.RLock()
	_, hasA := b.tableColCaps["es_r71\x00tbl_a"]
	_, hasB := b.tableColCaps["es_r71\x00tbl_b"]
	b.tableColCapsMu.RUnlock()
	if hasA || !hasB {
		t.Fatalf("expected only tbl_a invalidated by ALTER TABLE, hasA=%v hasB=%v", hasA, hasB)
	}

	// P1-8: Doris 4.x alter job retryability.
	for _, msg := range []string{
		"Table state is SCHEMA_CHANGE, not NORMAL",
		"alter job is currently running on tablet",
		"waiting for previous unfinished alter",
	} {
		if !isDorisSchemaChangeRetryableError(errors.New(msg)) {
			t.Fatalf("expected %q to be retryable", msg)
		}
	}

	// P2-1: QueryResultCache per-index invalidation & raw shard request cache serve.
	qc := newQueryResultCache()
	qc.mu.Lock()
	qc.ttl = time.Minute
	qc.mu.Unlock()
	reqA := &esast.SearchRequest{Query: &esast.Query{MatchAll: map[string]any{}}}
	qc.Put([]string{"idx_a"}, reqA, map[string]any{"hits": map[string]any{"total": 1}})
	qc.Put([]string{"idx_b"}, reqA, map[string]any{"hits": map[string]any{"total": 2}})
	qc.InvalidateIndices("idx_a")
	if _, ok := qc.Get([]string{"idx_a"}, reqA); ok {
		t.Fatalf("expected idx_a invalidated")
	}
	if _, ok := qc.Get([]string{"idx_b"}, reqA); !ok {
		t.Fatalf("expected idx_b preserved after InvalidateIndices(idx_a)")
	}

	// P2-1 raw shard request cache hit serves ES8 JSON cleanly.
	srv := newR71PerfServer(t, NewMemoryBackend(false))
	h := srv.Handler()
	if rec := doR71HTTP(t, h, http.MethodPut, "/r71_cache", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("PUT index failed: %d", rec.Code)
	}
	if rec := doR71HTTP(t, h, http.MethodPut, "/r71_cache/_doc/1?refresh=true", `{"tag":"hit"}`); rec.Code != http.StatusCreated {
		t.Fatalf("PUT doc failed: %d", rec.Code)
	}
	searchReq := `{"query":{"term":{"tag":"hit"}}}`
	r1 := doR71HTTP(t, h, http.MethodPost, "/r71_cache/_search?request_cache=true", searchReq)
	r2 := doR71HTTP(t, h, http.MethodPost, "/r71_cache/_search?request_cache=true", searchReq)
	if r1.Code != http.StatusOK || r2.Code != http.StatusOK || !strings.Contains(r2.Body.String(), `"hit"`) {
		t.Fatalf("expected 200 cached search hit, r1=%d r2=%d body=%s", r1.Code, r2.Code, r2.Body.String())
	}

	// P2-4: Lock-free runtime stats, unique request IDs, histogram _count, normalized routes, and totalHTTPRequests.
	_, _, sysBytes, _ := readRuntimeMemStatsLockFreeR71()
	if sysBytes == 0 {
		t.Fatalf("expected non-zero sysBytes from readRuntimeMemStatsLockFreeR71")
	}
	if id1, id2 := generateRequestIDR67(), generateRequestIDR67(); id1 == "" || id1 == id2 {
		t.Fatalf("expected distinct non-empty request IDs, got %q %q", id1, id2)
	}
	if got := normalizePromRouteLabelR67("/my_index/_doc/_123"); got != "/{index}/_doc" {
		t.Fatalf("expected /{index}/_doc, got %q", got)
	}
	hist := newPromHistogramR67([]float64{1, 5})
	hist.observe(2)
	hist.observe(10)
	var sb strings.Builder
	hist.writePrometheus(&sb, "r71_hist", "test histogram help")
	if !strings.Contains(sb.String(), "r71_hist_count 2\n") {
		t.Fatalf("expected cumulative count 2, got:\n%s", sb.String())
	}

	beforeTotal := atomic.LoadInt64(&srv.totalHTTPRequests)
	optRec := doR71HTTP(t, h, http.MethodOptions, "/", "")
	if optRec.Code != http.StatusOK || atomic.LoadInt64(&srv.totalHTTPRequests) != beforeTotal+1 {
		t.Fatalf("expected OPTIONS request counted in totalHTTPRequests")
	}

	// Verify sha256 digest map keys compile cleanly.
	kStr, _ := buildQueryCacheKeyWithAuthAndParams([]string{"idx_b"}, reqA, "", 0, nil)
	d := sha256.Sum256([]byte(kStr))
	qc.mu.RLock()
	_, stillPresent := qc.entries[d]
	qc.mu.RUnlock()
	if !stillPresent {
		t.Fatalf("expected idx_b digest present")
	}
}
