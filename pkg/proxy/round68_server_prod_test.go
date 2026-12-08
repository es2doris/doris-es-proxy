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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r68SpyBackend struct {
	*MemoryBackend
	mu                sync.Mutex
	seqUpserts        int
	lastSeqState      map[string]int64
	getDocsCalls      int
	queryHitsInFlight atomic.Int64
	maxQueryHitsConc  atomic.Int64
	sawSkipRawDoc     atomic.Bool
	blockCh           chan struct{}
	readyCh           chan struct{}
	readyCount        atomic.Int64
	waitTargetCount   int64
}

func newR68SpyBackend() *r68SpyBackend {
	return &r68SpyBackend{
		MemoryBackend: NewMemoryBackend(false),
		lastSeqState:  make(map[string]int64),
	}
}

func (b *r68SpyBackend) UpsertCatalogEntry(ctx context.Context, dbName string, entry CatalogEntry) error {
	if entry.EntityType == "index_seq_state" {
		b.mu.Lock()
		b.seqUpserts++
		var st struct {
			NextSeqNo int64 `json:"next_seq_no"`
		}
		if err := json.Unmarshal([]byte(entry.PayloadJSON), &st); err == nil {
			b.lastSeqState[entry.EntityKey] = st.NextSeqNo
		}
		b.mu.Unlock()
	}
	return b.MemoryBackend.UpsertCatalogEntry(ctx, dbName, entry)
}

func (b *r68SpyBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	b.mu.Lock()
	b.getDocsCalls++
	b.mu.Unlock()
	return b.MemoryBackend.GetDocsByIDs(ctx, db, table, ids)
}

func (b *r68SpyBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if inc, set := rawDocProjectionFromContext(ctx); set && !inc {
		b.sawSkipRawDoc.Store(true)
	}
	cur := b.queryHitsInFlight.Add(1)
	for {
		prev := b.maxQueryHitsConc.Load()
		if cur <= prev || b.maxQueryHitsConc.CompareAndSwap(prev, cur) {
			break
		}
	}
	if b.blockCh != nil && b.waitTargetCount > 0 {
		if b.readyCount.Add(1) == b.waitTargetCount && b.readyCh != nil {
			close(b.readyCh)
		}
		<-b.blockCh
	}
	defer b.queryHitsInFlight.Add(-1)
	return b.MemoryBackend.QueryHits(ctx, sql)
}

func doR68ServerReq(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m, rec.Body.String()
}

func TestRound68_BatchedIndexSeqStateAndAutoIDBulkFastPath(t *testing.T) {
	t.Parallel()
	b := newR68SpyBackend()
	s := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := s.Handler()
	defer func() { _ = s.Close(context.Background()) }()

	st, _, raw := doR68ServerReq(t, h, http.MethodPut, "/idx_seq", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create index failed: %d %s", st, raw)
	}

	var bulkBody strings.Builder
	for i := 0; i < 8; i++ {
		bulkBody.WriteString(`{"index":{"_index":"idx_seq"}}` + "\n")
		fmt.Fprintf(&bulkBody, `{"msg":"item-%d"}`+"\n", i)
	}
	st, _, raw = doR68ServerReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulkBody.String(), map[string]string{"Content-Type": "application/x-ndjson"})
	if st != http.StatusOK {
		t.Fatalf("bulk auto-ID failed: %d %s", st, raw)
	}

	b.mu.Lock()
	upserts := b.seqUpserts
	nextSeq := b.lastSeqState["idx_seq"]
	getCalls := b.getDocsCalls
	b.mu.Unlock()
	if upserts != 1 {
		t.Fatalf("expected 1 batched index_seq_state upsert for 8 bulk docs, got %d", upserts)
	}
	if nextSeq != 8 {
		t.Fatalf("expected persisted NextSeqNo=8, got %d", nextSeq)
	}
	if getCalls != 0 {
		t.Fatalf("expected auto-ID bulk fast path to skip GetDocsByIDs (0 calls), got %d", getCalls)
	}

	// Explicit-ID bulk update should still fetch existing docs.
	expBulk := `{"index":{"_index":"idx_seq","_id":"e1"}}` + "\n" + `{"msg":"explicit"}` + "\n"
	st, _, raw = doR68ServerReq(t, h, http.MethodPost, "/_bulk?refresh=true", expBulk, map[string]string{"Content-Type": "application/x-ndjson"})
	if st != http.StatusOK {
		t.Fatalf("explicit bulk failed: %d %s", st, raw)
	}
	b.mu.Lock()
	getCallsAfter := b.getDocsCalls
	b.mu.Unlock()
	if getCallsAfter == 0 {
		t.Fatalf("expected explicit-ID bulk op to invoke GetDocsByIDs")
	}
}

func TestRound68_CloseTwoPhaseDrainAndSeqFlush(t *testing.T) {
	t.Parallel()
	b := newR68SpyBackend()
	s := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := s.Handler()

	st, _, _ := doR68ServerReq(t, h, http.MethodGet, "/readyz", "", nil)
	if st != http.StatusOK {
		t.Fatalf("expected /readyz 200 before Close, got %d", st)
	}

	s.mu.Lock()
	s.indexNextSeqNo["drain_idx"] = 42
	s.mu.Unlock()

	if err := s.Close(context.Background()); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	st, body, raw := doR68ServerReq(t, h, http.MethodGet, "/readyz", "", nil)
	if st != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 after Close, got %d %s", st, raw)
	}
	if body["status"] != "draining" {
		t.Fatalf("expected draining status in /readyz, got %+v", body)
	}
	b.mu.Lock()
	flushedSeq := b.lastSeqState["drain_idx"]
	b.mu.Unlock()
	if flushedSeq != 42 {
		t.Fatalf("expected Close to flush pending seq state 42, got %d", flushedSeq)
	}
}

func TestRound68_BoundedParallelMultiIndexSearchAndSkipRawDoc(t *testing.T) {
	t.Parallel()
	b := newR68SpyBackend()
	s := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := s.Handler()
	defer func() { _ = s.Close(context.Background()) }()

	for i := 0; i < 10; i++ {
		idx := fmt.Sprintf("pidx_%02d", i)
		st, _, raw := doR68ServerReq(t, h, http.MethodPut, "/"+idx, `{"mappings":{"properties":{"rank":{"type":"integer"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", idx, st, raw)
		}
		st, _, raw = doR68ServerReq(t, h, http.MethodPost, "/"+idx+"/_doc/d1?refresh=true", fmt.Sprintf(`{"rank":%d}`, i), nil)
		if st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("index doc in %s failed: %d %s", idx, st, raw)
		}
	}

	b.blockCh = make(chan struct{})
	b.readyCh = make(chan struct{})
	b.waitTargetCount = 8

	type resTuple struct {
		status int
		body   map[string]any
		raw    string
	}
	resCh := make(chan resTuple, 1)
	go func() {
		st, m, raw := doR68ServerReq(t, h, http.MethodPost, "/pidx_*/_search", `{"size":10,"sort":[{"rank":"desc"}],"query":{"match_all":{}}}`, nil)
		resCh <- resTuple{st, m, raw}
	}()

	<-b.readyCh
	close(b.blockCh)
	res := <-resCh
	if res.status != http.StatusOK {
		t.Fatalf("parallel search failed: %d %s", res.status, res.raw)
	}
	if peak := b.maxQueryHitsConc.Load(); peak > 8 || peak < 2 {
		t.Fatalf("expected bounded concurrency in [2..8], got %d", peak)
	}
	if !b.sawSkipRawDoc.Load() {
		t.Fatalf("expected standard stored _source index search to set WithSkipRawDocProjection")
	}
	hitsEnv, _ := res.body["hits"].(map[string]any)
	hitsSlice, _ := hitsEnv["hits"].([]any)
	if len(hitsSlice) != 10 {
		t.Fatalf("expected 10 merged hits, got %d", len(hitsSlice))
	}
	firstHit, _ := hitsSlice[0].(map[string]any)
	if firstHit["_index"] != "pidx_09" {
		t.Fatalf("expected top desc sorted hit pidx_09, got %v", firstHit["_index"])
	}
}

func TestRound68_IndexTimeScriptPreservesRawDocProjection(t *testing.T) {
	t.Parallel()
	b := newR68SpyBackend()
	s := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := s.Handler()
	defer func() { _ = s.Close(context.Background()) }()

	st, _, raw := doR68ServerReq(t, h, http.MethodPut, "/locations_r68", `{
		"mappings": {
			"properties": {
				"location": {"type": "geo_point"},
				"location_from_source": {
					"type": "geo_point",
					"script": {"source": "emit(params._source.location.lat, params._source.location.lon);"}
				}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create locations_r68 failed: %d %s", st, raw)
	}
	st, _, raw = doR68ServerReq(t, h, http.MethodPut, "/locations_r68/_doc/1?refresh=true", `{"location":{"lat":13.5,"lon":34.89}}`, nil)
	if st != http.StatusCreated {
		t.Fatalf("index locations_r68 failed: %d %s", st, raw)
	}
	b.sawSkipRawDoc.Store(false)
	st, _, raw = doR68ServerReq(t, h, http.MethodPost, "/locations_r68/_search", `{"fields":["location","location_from_source"]}`, nil)
	if st != http.StatusOK {
		t.Fatalf("search locations_r68 failed: %d %s", st, raw)
	}
	if b.sawSkipRawDoc.Load() {
		t.Fatalf("expected index-time script property to preserve _raw_doc projection")
	}
}

func TestRound68_RootHandshakeCustomESVersionAndOpenSearchDist(t *testing.T) {
	t.Parallel()
	b := newR68SpyBackend()
	s := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := s.Handler()
	defer func() { _ = s.Close(context.Background()) }()

	s.SetTargetESVersion("9.1.0")
	st, m, raw := doR68ServerReq(t, h, http.MethodGet, "/", "", map[string]string{
		"Accept": "application/vnd.elasticsearch+json; compatible-with=9",
	})
	if st != http.StatusOK {
		t.Fatalf("root handshake failed: %d %s", st, raw)
	}
	verMap, _ := m["version"].(map[string]any)
	if verMap["number"] != "9.1.0" {
		t.Fatalf("expected custom ES version 9.1.0 preserved, got %+v", verMap)
	}

	s.SetTargetESVersion("2.15.0")
	s.SetESDistribution("opensearch")
	st, m, raw = doR68ServerReq(t, h, http.MethodGet, "/", "", nil)
	if st != http.StatusOK {
		t.Fatalf("opensearch handshake failed: %d %s", st, raw)
	}
	verMap, _ = m["version"].(map[string]any)
	if verMap["distribution"] != "opensearch" || verMap["number"] != "2.15.0" {
		t.Fatalf("expected opensearch distribution & version, got %+v", verMap)
	}
	if !strings.Contains(fmt.Sprintf("%v", m["tagline"]), "OpenSearch") {
		t.Fatalf("expected OpenSearch tagline, got %v", m["tagline"])
	}
}

func TestRound68_SecP04_CountGetMGetBulkScrollEnforcement(t *testing.T) {
	t.Parallel()
	b := newR68SpyBackend()
	s := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := s.Handler()
	defer func() { _ = s.Close(context.Background()) }()

	basic := func(u, p string) map[string]string {
		return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p))}
	}
	s.SetAuth("elastic", "admin-pw", "")
	adminHdr := basic("elastic", "admin-pw")

	for _, call := range []struct{ method, path, body string }{
		{http.MethodPut, "/sec_allowed", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"public_msg":{"type":"keyword"},"secret_note":{"type":"keyword"},"rank":{"type":"integer"}}}}`},
		{http.MethodPut, "/sec_secret", `{"mappings":{"properties":{"secret_note":{"type":"keyword"}}}}`},
		{http.MethodPost, "/sec_allowed/_doc/a1?refresh=true", `{"tenant":"acme","public_msg":"hello-acme","secret_note":"top-secret","rank":1}`},
		{http.MethodPost, "/sec_allowed/_doc/a2?refresh=true", `{"tenant":"acme","public_msg":"hello-acme-2","secret_note":"top-secret-2","rank":2}`},
		{http.MethodPost, "/sec_allowed/_doc/g1?refresh=true", `{"tenant":"globex","public_msg":"globex-msg","secret_note":"globex-sec","rank":3}`},
		{http.MethodPost, "/sec_secret/_doc/s1?refresh=true", `{"secret_note":"classified"}`},
		{http.MethodPost, "/_security/role/acme_reader", `{
			"indices": [{
				"names": ["sec_allowed"],
				"privileges": ["read"],
				"query": {"term": {"tenant": "acme"}},
				"field_security": {"grant": ["tenant", "public_msg", "rank"]}
			}]
		}`},
		{http.MethodPost, "/_security/role/acme_writer_role", `{
			"indices": [{
				"names": ["sec_allowed"],
				"privileges": ["write", "read"]
			}]
		}`},
		{http.MethodPost, "/_security/user/acme_u", `{"password":"acme-pw","roles":["acme_reader"]}`},
		{http.MethodPost, "/_security/user/acme_writer", `{"password":"acme-wpw","roles":["acme_writer_role"]}`},
	} {
		st, _, raw := doR68ServerReq(t, h, call.method, call.path, call.body, adminHdr)
		if st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("setup %s %s failed: %d %s", call.method, call.path, st, raw)
		}
	}
	acmeHdr := basic("acme_u", "acme-pw")

	// 1. _count enforces RBAC + DLS.
	st, _, _ := doR68ServerReq(t, h, http.MethodPost, "/sec_secret/_count", `{"query":{"match_all":{}}}`, acmeHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized /sec_secret/_count, got %d", st)
	}
	st, cntBody, raw := doR68ServerReq(t, h, http.MethodPost, "/sec_allowed/_count", `{"query":{"match_all":{}}}`, acmeHdr)
	if st != http.StatusOK || cntBody["count"] != float64(2) {
		t.Fatalf("expected DLS count=2 on /sec_allowed/_count, got %d %s", st, raw)
	}

	// 2. GET _doc and _source enforce RBAC + DLS + FLS.
	st, _, _ = doR68ServerReq(t, h, http.MethodGet, "/sec_secret/_doc/s1", "", acmeHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _doc, got %d", st)
	}
	st, _, _ = doR68ServerReq(t, h, http.MethodGet, "/sec_allowed/_doc/g1", "", acmeHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on DLS-filtered _doc g1, got %d", st)
	}
	st, docBody, raw := doR68ServerReq(t, h, http.MethodGet, "/sec_allowed/_doc/a1", "", acmeHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on allowed _doc a1, got %d %s", st, raw)
	}
	srcMap, _ := docBody["_source"].(map[string]any)
	if _, leaked := srcMap["secret_note"]; leaked || srcMap["public_msg"] != "hello-acme" {
		t.Fatalf("expected FLS redaction of secret_note on _doc, got %+v", srcMap)
	}
	st, srcBody, raw := doR68ServerReq(t, h, http.MethodGet, "/sec_allowed/_source/a1", "", acmeHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on _source a1, got %d %s", st, raw)
	}
	if _, leaked := srcBody["secret_note"]; leaked {
		t.Fatalf("expected FLS redaction on _source, got %+v", srcBody)
	}

	// 3. _mget per-item RBAC + DLS + FLS.
	mgetBody := `{"docs":[{"_index":"sec_secret","_id":"s1"},{"_index":"sec_allowed","_id":"g1"},{"_index":"sec_allowed","_id":"a1"}]}`
	st, mgetRes, raw := doR68ServerReq(t, h, http.MethodPost, "/_mget", mgetBody, acmeHdr)
	if st != http.StatusOK {
		t.Fatalf("_mget failed: %d %s", st, raw)
	}
	docs, _ := mgetRes["docs"].([]any)
	if len(docs) != 3 {
		t.Fatalf("expected 3 mget responses, got %d", len(docs))
	}
	item0, _ := docs[0].(map[string]any)
	if item0["error"] == nil {
		t.Fatalf("expected per-item security_exception on sec_secret in _mget, got %+v", item0)
	}
	item1, _ := docs[1].(map[string]any)
	if item1["found"] != false {
		t.Fatalf("expected DLS masked g1 found=false in _mget, got %+v", item1)
	}
	item2, _ := docs[2].(map[string]any)
	item2Src, _ := item2["_source"].(map[string]any)
	if _, leaked := item2Src["secret_note"]; leaked {
		t.Fatalf("expected FLS redaction in _mget item2, got %+v", item2Src)
	}

	// 4. _bulk blocks read-only users at route level (403) and per-item RBAC blocks writes & auto-creation to unauthorized indices.
	bulkDeny := `{"index":{"_index":"unauth_autocreate","_id":"1"}}` + "\n" + `{"x":1}` + "\n"
	hdrND := map[string]string{"Authorization": acmeHdr["Authorization"], "Content-Type": "application/x-ndjson"}
	st, _, raw = doR68ServerReq(t, h, http.MethodPost, "/_bulk", bulkDeny, hdrND)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 on read-only bulk, got %d %s", st, raw)
	}
	writerHdr := basic("acme_writer", "acme-wpw")
	writerND := map[string]string{"Authorization": writerHdr["Authorization"], "Content-Type": "application/x-ndjson"}
	bulkMixed := `{"index":{"_index":"sec_allowed","_id":"w1"}}` + "\n" + `{"tenant":"acme","public_msg":"w","rank":9}` + "\n" +
		`{"index":{"_index":"unauth_autocreate","_id":"1"}}` + "\n" + `{"x":1}` + "\n"
	st, bulkRes, raw := doR68ServerReq(t, h, http.MethodPost, "/_bulk", bulkMixed, writerND)
	if st != http.StatusOK || bulkRes["errors"] != true {
		t.Fatalf("expected mixed bulk per-item 403 error, got %d %s", st, raw)
	}
	s.mu.RLock()
	_, autoCreated := s.indices["unauth_autocreate"]
	s.mu.RUnlock()
	if autoCreated {
		t.Fatalf("expected unauthorized bulk auto-create target not to be created")
	}

	// 5. Scroll enforces DLS + FLS across pages.
	st, scrollInit, raw := doR68ServerReq(t, h, http.MethodPost, "/sec_allowed/_search?scroll=1m", `{"size":1,"sort":["rank"],"query":{"match_all":{}}}`, acmeHdr)
	if st != http.StatusOK {
		t.Fatalf("scroll init failed: %d %s", st, raw)
	}
	sid, _ := scrollInit["_scroll_id"].(string)
	if sid == "" {
		t.Fatalf("missing _scroll_id in %s", raw)
	}
	st, scrollP2, raw := doR68ServerReq(t, h, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, sid), acmeHdr)
	if st != http.StatusOK {
		t.Fatalf("scroll page 2 failed: %d %s", st, raw)
	}
	p2HitsEnv, _ := scrollP2["hits"].(map[string]any)
	p2Hits, _ := p2HitsEnv["hits"].([]any)
	if len(p2Hits) != 1 {
		t.Fatalf("expected 1 hit on scroll page 2, got %+v", scrollP2)
	}
	p2Hit0, _ := p2Hits[0].(map[string]any)
	p2Src, _ := p2Hit0["_source"].(map[string]any)
	if _, leaked := p2Src["secret_note"]; leaked {
		t.Fatalf("expected FLS redaction on scroll page 2, got %+v", p2Src)
	}
}

func TestRound68_ArrayPromotionUsesFreshSchemaUnderLock(t *testing.T) {
	t.Parallel()
	b := newR68SpyBackend()
	s := NewServer("es_compat", b, transpiler.TranspilerOptions{})
	h := s.Handler()
	defer func() { _ = s.Close(context.Background()) }()

	st, _, _ := doR68ServerReq(t, h, http.MethodPut, "/promo_idx", `{"mappings":{"properties":{"f1":{"type":"keyword"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create failed: %d", st)
	}
	s.mu.RLock()
	staleSchema := s.indices["promo_idx"]
	s.mu.RUnlock()

	// Concurrent schema addition updates s.indices["promo_idx"] after staleSchema snapshot was read.
	st, _, raw := doR68ServerReq(t, h, http.MethodPut, "/promo_idx/_mapping", `{"properties":{"extra_field":{"type":"integer"}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("put mapping failed: %d %s", st, raw)
	}
	updated := s.applyArrayPromotionDelta(context.Background(), "promo_idx", staleSchema, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"arr_f": {Type: "keyword"}},
	})
	if updated == nil || updated.Fields["extra_field"].ESType == "" || updated.Fields["arr_f"].ESType == "" {
		t.Fatalf("expected fresh schema preserved extra_field alongside arr_f, got %+v", updated)
	}
}
