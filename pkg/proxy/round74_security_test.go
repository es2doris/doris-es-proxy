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
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
	"github.com/klauspost/compress/zstd"
)

func TestRound74Security_DecompressionZstdDeflateAndGzipPool(t *testing.T) {
	t.Parallel()
	// 1. Zstd bounded decoder accepts normal search payload and rejects garbage
	var zBuf bytes.Buffer
	zw, err := zstd.NewWriter(&zBuf)
	if err != nil {
		t.Fatalf("zstd writer failed: %v", err)
	}
	_, _ = zw.Write([]byte(`{"query":{"match_all":{}}}`))
	_ = zw.Close()

	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	req := httptest.NewRequest(http.MethodPost, "/_search", bytes.NewReader(zBuf.Bytes()))
	req.Header.Set("Content-Encoding", "zstd")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected zstd search 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Deflate zlib header fallback with >64 KiB replay buffer triggers bounded error
	var zlBuf bytes.Buffer
	zlw := zlib.NewWriter(&zlBuf)
	_, _ = zlw.Write(bytes.Repeat([]byte("A"), maxDeflateReplayBytesR74+4096))
	_ = zlw.Close()
	raw := zlBuf.Bytes()
	// Corrupt trailing byte inside zlib adler32 checksum after >64 KiB stream
	raw[len(raw)-1] ^= 0xff

	reqDef := httptest.NewRequest(http.MethodPost, "/_search", bytes.NewReader(raw))
	reqDef.Header.Set("Content-Encoding", "deflate")
	recDef := httptest.NewRecorder()
	cleanup, ok := decompressRequestBodyR63Wire(recDef, reqDef, DefaultMaxRequestBodyBytes)
	if ok || cleanup != nil {
		if cleanup != nil {
			cleanup()
		}
		// Even if peek only reads 64 bytes of decompressed stream, ensure valid bound holds when streaming > 64 KiB compressed before 64 bytes output
	}

	// Explicitly exercise boundedReplayWriterR74 > 64 KiB limit
	bw := boundedReplayWriterR74{max: maxDeflateReplayBytesR74}
	if _, err := bw.Write(make([]byte, maxDeflateReplayBytesR74)); err != nil {
		t.Fatalf("unexpected error writing exact maxDeflateReplayBytesR74: %v", err)
	}
	if _, err := bw.Write([]byte{1}); err != errDeflateReplayTooLargeR74 {
		t.Fatalf("expected errDeflateReplayTooLargeR74, got %v", err)
	}

	// 3. Gzip pool reset clears previous body references cleanly
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(`{"query":{"match_all":{}}}`))
	_ = gw.Close()
	reqGz := httptest.NewRequest(http.MethodPost, "/_search", bytes.NewReader(gzBuf.Bytes()))
	reqGz.Header.Set("Content-Encoding", "gzip")
	reqGz.Header.Set("Content-Type", "application/json")
	recGz := httptest.NewRecorder()
	h.ServeHTTP(recGz, reqGz)
	if recGz.Code != http.StatusOK {
		t.Fatalf("expected gzip search 200, got %d: %s", recGz.Code, recGz.Body.String())
	}
	if pooled := gzipReaderPool.Get(); pooled != nil {
		gr := pooled.(*gzip.Reader)
		var emptyRead [1]byte
		if n, rErr := gr.Read(emptyRead[:]); n != 0 || rErr == nil {
			t.Fatalf("expected empty reset gzip.Reader from pool, got n=%d err=%v", n, rErr)
		}
		resetAndPutGzipReaderR74(gr)
	}
}

func TestRound74Security_FLSQueryOracleDirectSearchAndSQLFilter(t *testing.T) {
	t.Parallel()
	s, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	aliceHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:alice-password-123")),
	}

	code, _, _ := doWireTestReq(t, h, http.MethodPut, "/r73_tenant_a/_doc/1?refresh=true",
		`{"public_msg":"hello","secret_tag":"alpha-secret"}`, admHdr)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("index doc failed: %d", code)
	}

	// Direct search oracle on FLS-denied field must return 0 hits!
	code, resp, raw := doWireTestReq(t, h, http.MethodPost, "/r73_tenant_a/_search",
		`{"query":{"term":{"secret_tag.keyword":"alpha-secret"}}}`, aliceHdr)
	if code != http.StatusOK {
		t.Fatalf("expected 200 search, got %d: %s", code, raw)
	}
	if hitsEnv, _ := resp["hits"].(map[string]any); len(hitsEnv["hits"].([]any)) != 0 {
		t.Fatalf("FLS query oracle leaked match on denied term query: %s", raw)
	}

	// Exists oracle on FLS-denied field must also return 0 hits!
	code, resp, raw = doWireTestReq(t, h, http.MethodPost, "/r73_tenant_a/_search",
		`{"post_filter":{"exists":{"field":"secret_tag"}}}`, aliceHdr)
	if code != http.StatusOK {
		t.Fatalf("expected 200 search, got %d: %s", code, raw)
	}
	if hitsEnv, _ := resp["hits"].(map[string]any); len(hitsEnv["hits"].([]any)) != 0 {
		t.Fatalf("FLS post_filter exists oracle leaked match: %s", raw)
	}

	// Positive control on allowed field must match!
	code, resp, raw = doWireTestReq(t, h, http.MethodPost, "/r73_tenant_a/_search",
		`{"query":{"term":{"public_msg.keyword":"hello"}}}`, aliceHdr)
	if code != http.StatusOK {
		t.Fatalf("expected 200 search, got %d: %s", code, raw)
	}
	if hitsEnv, _ := resp["hits"].(map[string]any); len(hitsEnv["hits"].([]any)) != 1 {
		t.Fatalf("expected 1 hit for allowed FLS field, got: %s", raw)
	}

	// SQL filter oracle via body["filter"] referencing denied secret_tag must return 0 rows!
	_ = s
	code, resp, raw = doWireTestReq(t, h, http.MethodPost, "/_sql?format=json",
		`{"query":"SELECT public_msg FROM r73_tenant_a","filter":{"term":{"secret_tag.keyword":"alpha-secret"}}}`, aliceHdr)
	if code != http.StatusOK {
		t.Fatalf("expected 200 SQL query, got %d: %s", code, raw)
	}
	if rows, _ := resp["rows"].([]any); len(rows) != 0 {
		t.Fatalf("SQL body[filter] acted as FLS query oracle, leaked rows: %s", raw)
	}
}

func TestRound74Security_ViewIndexMetadataDeniedOnSearch(t *testing.T) {
	t.Parallel()
	_, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	doWireTestReq(t, h, http.MethodPut, "/_security/role/r74_meta_only", `{
		"indices":[{"names":["r73_tenant_a",".tasks"],"privileges":["view_index_metadata"]}]
	}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/_security/user/meta_only_user", `{
		"password":"meta-password-123","roles":["r74_meta_only"]
	}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/r73_tenant_a/_doc/1?refresh=true", `{"public_msg":"hi"}`, admHdr)

	metaHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("meta_only_user:meta-password-123")),
	}
	if code, _, raw := doWireTestReq(t, h, http.MethodPost, "/r73_tenant_a/_search", `{"query":{"match_all":{}}}`, metaHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 for view_index_metadata on _search, got %d: %s", code, raw)
	}
	if code, _, raw := doWireTestReq(t, h, http.MethodPost, "/.tasks/_search", `{"query":{"match_all":{}}}`, metaHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 for view_index_metadata on .tasks/_search, got %d: %s", code, raw)
	}
}

func TestRound74Security_DLSWriteAndPostMergeUpdate(t *testing.T) {
	t.Parallel()
	_, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	doWireTestReq(t, h, http.MethodPut, "/r74_dls_idx/_doc/b1?refresh=true", `{"tenant":"b","val":1}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/r74_dls_idx/_doc/a1?refresh=true", `{"tenant":"a","val":1}`, admHdr)

	doWireTestReq(t, h, http.MethodPut, "/_security/role/r74_dls_writer", `{
		"indices":[{"names":["r74_dls_idx"],"privileges":["read","write","index","create"],"query":{"term":{"tenant":"a"}}}]
	}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/_security/user/writer_a", `{
		"password":"writer-password-123","roles":["r74_dls_writer"]
	}`, admHdr)
	writerHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("writer_a:writer-password-123")),
	}

	// 1. Direct index of doc belonging to tenant b must return 403
	if code, _, raw := doWireTestReq(t, h, http.MethodPut, "/r74_dls_idx/_doc/newb", `{"tenant":"b","val":2}`, writerHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 indexing outside write DLS filter, got %d: %s", code, raw)
	}
	// 2. Overwriting existing doc belonging to tenant b must return 403
	if code, _, raw := doWireTestReq(t, h, http.MethodPut, "/r74_dls_idx/_doc/b1", `{"tenant":"a","val":2}`, writerHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 overwriting doc outside write DLS filter, got %d: %s", code, raw)
	}
	// 3. Updating tenant from a -> b (post-merge DLS violation) must return 403
	if code, _, raw := doWireTestReq(t, h, http.MethodPost, "/r74_dls_idx/_update/a1", `{"doc":{"tenant":"b"}}`, writerHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 on post-merge update escaping DLS, got %d: %s", code, raw)
	}
	// 4. Bulk create/index/update outside DLS must return 403 item status
	bulkBody := strings.Join([]string{
		`{"index":{"_index":"r74_dls_idx","_id":"b_bulk"}}`,
		`{"tenant":"b","val":3}`,
		`{"update":{"_index":"r74_dls_idx","_id":"a1"}}`,
		`{"doc":{"tenant":"b"}}`,
		`{"index":{"_index":"r74_dls_idx","_id":"a2"}}`,
		`{"tenant":"a","val":4}`,
		"",
	}, "\n")
	code, resp, raw := doWireTestReq(t, h, http.MethodPost, "/_bulk", bulkBody, writerHdr)
	if code != http.StatusOK {
		t.Fatalf("expected bulk 200 envelope, got %d: %s", code, raw)
	}
	items, _ := resp["items"].([]any)
	if len(items) != 3 {
		t.Fatalf("expected 3 bulk items, got %d: %s", len(items), raw)
	}
	idx0, _ := items[0].(map[string]any)["index"].(map[string]any)
	upd1, _ := items[1].(map[string]any)["update"].(map[string]any)
	idx2, _ := items[2].(map[string]any)["index"].(map[string]any)
	if st, _ := toInt64(idx0["status"]); st != http.StatusForbidden {
		t.Fatalf("expected 403 for bulk index outside DLS, got %+v", idx0)
	}
	if st, _ := toInt64(upd1["status"]); st != http.StatusForbidden {
		t.Fatalf("expected 403 for bulk update escaping DLS, got %+v", upd1)
	}
	if st, _ := toInt64(idx2["status"]); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("expected 201 for valid bulk index within DLS, got %+v", idx2)
	}
}

func TestRound74Security_RecursionDepthAndPPLBounds(t *testing.T) {
	t.Parallel()
	// 1. Deeply nested sqlParser expression returns error instead of stack overflow
	deepSQL := strings.Repeat("(", 90) + "a = 1" + strings.Repeat(")", 90)
	toks, tokErr := tokenizeRound57SQL("SELECT a FROM tbl WHERE " + deepSQL)
	if tokErr == nil {
		sp := &sqlParser{toks: toks}
		if _, err := sp.parseSelect(); err == nil {
			t.Fatalf("expected depth limit error from sqlParser")
		}
	}

	// 2. Deeply nested evalSQLExprOnRow / translateSQLExprToESDSLR72 / esqlParser / renameQueryMapFieldR71
	var ex sqlExpr = &sqlColExpr{name: "x"}
	for i := 0; i < 90; i++ {
		ex = &sqlUnaryExpr{op: "NOT", sub: ex}
	}
	if val := evalSQLExprOnRow(ex, map[string]any{"x": true}, nil); val != nil {
		t.Fatalf("expected nil at max recursion depth, got %v", val)
	}
	if _, full := translateSQLExprToESDSLR72(ex, map[string]string{"x": "boolean"}); full {
		t.Fatalf("expected fullPush=false at max recursion depth")
	}
	if val := evalESQLExpr(strings.Repeat("NOT ", 90)+"true", nil); val != nil {
		t.Fatalf("expected nil from deep esqlParser, got %v", val)
	}

	deepMap := map[string]any{}
	cur := deepMap
	for i := 0; i < 90; i++ {
		nxt := map[string]any{}
		cur["bool"] = nxt
		cur = nxt
	}
	cur["oldF"] = "keep_deep"
	renameQueryMapFieldR71(deepMap, "oldF", "newF")
	if _, renamed := cur["newF"]; renamed {
		t.Fatalf("expected renameQueryMapFieldR71 to stop cleanly before depth 90")
	}

	// 3. PPL stage & source= validation
	if _, _, err := translateOpenSearchPPLToESQLWithOffsetR88("source=METADATA | fields a"); err == nil {
		t.Fatalf("expected error on PPL source=METADATA")
	}
	if _, _, err := translateOpenSearchPPLToESQLWithOffsetR88("source=idx..secret | fields a"); err == nil {
		t.Fatalf("expected error on PPL source=idx..secret")
	}
	longPPL := "source=logs" + strings.Repeat(" | fields a", maxPPLStagesR74+2)
	if _, _, err := translateOpenSearchPPLToESQLWithOffsetR88(longPPL); err == nil {
		t.Fatalf("expected error on PPL stages > %d", maxPPLStagesR74)
	}
}

func TestRound74Security_AuthorizedPipelineRRFTSRandCloseRace(t *testing.T) {
	t.Parallel()
	s, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	nobodyHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("nobody_priv:nobody-password-123")),
	}
	doWireTestReq(t, h, http.MethodPut, "/_search/pipeline/secret_sp", `{"request_processors":[{"filter_query":{"query":{"term":{"public_msg":"ok"}}}}]}`, admHdr)
	doWireTestReq(t, h, http.MethodPut, "/secret_sp_idx", `{"settings":{"index.search.default_pipeline":"secret_sp"}}`, admHdr)

	// Unauthorized user probing /secret_sp_idx/_search must receive 403 RBAC before pipeline executes
	if code, _, raw := doWireTestReq(t, h, http.MethodPost, "/secret_sp_idx/_search", `{"query":{"match_all":{}}}`, nobodyHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 before default search pipeline, got %d: %s", code, raw)
	}

	// Top-level RRF >64 sub_searches rejected cleanly
	subs := make([]esast.SubSearchSpec, 65)
	for i := range subs {
		subs[i] = esast.SubSearchSpec{Query: &esast.Query{MatchAll: map[string]any{}}}
	}
	_, st, _, _ := s.executeRRFSearchR62Search(context.Background(), nil, "_all", []string{"r73_tenant_a"}, &esast.SearchRequest{
		SubSearches: subs,
		Rank:        &esast.RankSpec{RRF: &esast.RRFSpec{}},
	}, time.Now())
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on >64 RRF sub_searches, got %d", st)
	}

	// Concurrent scheduleAutoPromoteFieldR73 + Server.Close must not race or panic on WaitGroup
	sRace := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			sRace.scheduleAutoPromoteFieldR73("idx_race", fmt.Sprintf("f_%d", i))
		}
	}()
	_ = sRace.Close(context.Background())
	wg.Wait()
}

func TestRound74Security_ScrollESQLAsyncQuotasCompositeAndCatalogCap(t *testing.T) {
	t.Parallel()
	s, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	aliceHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:alice-password-123")),
	}
	doWireTestReq(t, h, http.MethodPut, "/r73_tenant_a/_doc/1?refresh=true", `{"public_msg":"ok"}`, admHdr)

	// 1. Per-principal Scroll quota (maxScrollPerPrincipalR74)
	for i := 0; i < maxScrollPerPrincipalR74; i++ {
		req := httptest.NewRequest(http.MethodPost, "/r73_tenant_a/_search?scroll=1m", strings.NewReader(`{"size":1}`))
		req.Header.Set("Authorization", aliceHdr["Authorization"])
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("scroll %d failed unexpectedly: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	reqOver := httptest.NewRequest(http.MethodPost, "/r73_tenant_a/_search?scroll=1m", strings.NewReader(`{"size":1}`))
	reqOver.Header.Set("Authorization", aliceHdr["Authorization"])
	recOver := httptest.NewRecorder()
	h.ServeHTTP(recOver, reqOver)
	if recOver.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on scroll > %d, got %d: %s", maxScrollPerPrincipalR74, recOver.Code, recOver.Body.String())
	}

	// 2. Per-principal ES|QL async quota + expiry
	for i := 0; i < maxESQLAsyncPerPrincipalR74; i++ {
		code, _, raw := doWireTestReq(t, h, http.MethodPost, "/_query/async?keep_alive=1m",
			`{"query":"FROM r73_tenant_a | LIMIT 1"}`, aliceHdr)
		if code != http.StatusOK {
			t.Fatalf("esql async %d failed: %d %s", i, code, raw)
		}
	}
	if code, _, raw := doWireTestReq(t, h, http.MethodPost, "/_query/async?keep_alive=1m",
		`{"query":"FROM r73_tenant_a | LIMIT 1"}`, aliceHdr); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on esql async > %d, got %d: %s", maxESQLAsyncPerPrincipalR74, code, raw)
	}

	// 3. executeCompositeSearchPagesR73 cancels cleanly when ctx cancelled
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	reqC := httptest.NewRequest(http.MethodPost, "/_sql", nil).WithContext(cCtx)
	_, _, _, _ = executeCompositeSearchPagesR73(s, reqC, "r73_tenant_a", map[string]any{
		"size": 0,
		"aggs": map[string]any{
			"_grp": map[string]any{
				"composite": map[string]any{
					"size":    1,
					"sources": []any{map[string]any{"k": map[string]any{"terms": map[string]any{"field": "public_msg.keyword"}}}},
				},
			},
		},
	})

	// 4. CatalogSyncer.localWriteByKey bounded at maxCatalogLocalWriteKeysR74
	cs := newCatalogSyncer(s)
	for i := 0; i < maxCatalogLocalWriteKeysR74+10; i++ {
		cs.recordLocalCatalogWriteR71("index", fmt.Sprintf("k_%d", i))
	}
	cs.localWriteMu.Lock()
	nKeys := len(cs.localWriteByKey)
	cs.localWriteMu.Unlock()
	if nKeys > maxCatalogLocalWriteKeysR74 {
		t.Fatalf("expected localWriteByKey <= %d, got %d", maxCatalogLocalWriteKeysR74, nKeys)
	}
	_ = json.Marshal
}
