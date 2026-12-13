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
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r78StreamLoadBackend struct {
	*mockDorisBackend
	failStreamLoad bool
	loadPayloads   [][]byte
}

func (b *r78StreamLoadBackend) StreamLoadWithOptions(ctx context.Context, table string, ndjson []byte, syncRefresh bool, _ StreamLoadOptions) error {
	if b.failStreamLoad {
		return errors.New("simulated stream load failure")
	}
	b.loadPayloads = append(b.loadPayloads, append([]byte(nil), ndjson...))
	return b.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func TestRound78_BackfillPreserveVersion_PreservesRoutingAndSkipsPreDeleteOnError(t *testing.T) {
	t.Parallel()

	newSchema := schema.CompileIndexSchema("es_compat", "r78_backfill_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"tag":   {Type: "keyword"},
		},
	})
	newSchema.DorisTable = "r78_backfill_idx"
	newSchema.TableKeyModel = "duplicate"

	// Case A: StreamLoadWithOptions fails on a duplicate-key table; no DELETE DDL may run beforehand.
	baseA := newMockDorisBackend()
	baseA.docs["doc1"] = HitRow{
		ID:      "doc1",
		Version: 2,
		Routing: "shard-a",
		Source:  json.RawMessage(`{"title":"hello","tag":"blue"}`),
	}
	bkA := &r78StreamLoadBackend{mockDorisBackend: baseA, failStreamLoad: true}
	srvA := NewServer("es_compat", bkA, transpiler.TranspilerOptions{})
	err := srvA.backfillIndexSchemaPreserveVersionR63(context.Background(), "r78_backfill_idx", newSchema)
	if err == nil {
		t.Fatal("expected backfill error when StreamLoadWithOptions fails")
	}
	for _, ddl := range bkA.ddls {
		if strings.Contains(strings.ToUpper(ddl), "DELETE") {
			t.Fatalf("backfill executed destructive DELETE before StreamLoadWithOptions: %s", ddl)
		}
	}

	// Case B: StreamLoadWithOptions succeeds and preserves _routing fallback from docRouting/HitRow.
	baseB := newMockDorisBackend()
	baseB.docs["doc1"] = HitRow{
		ID:      "doc1",
		Version: 3,
		Source:  json.RawMessage(`{"title":"hello","tag":"blue"}`),
	}
	bkB := &r78StreamLoadBackend{mockDorisBackend: baseB}
	srvB := NewServer("es_compat", bkB, transpiler.TranspilerOptions{})
	srvB.setDocRouting("r78_backfill_idx", "doc1", "tenant-42")
	if err := srvB.backfillIndexSchemaPreserveVersionR63(context.Background(), "r78_backfill_idx", newSchema); err != nil {
		t.Fatalf("unexpected backfill error: %v", err)
	}
	if len(bkB.loadPayloads) == 0 {
		t.Fatal("expected StreamLoadWithOptions payload")
	}
	var row map[string]any
	line := bytes.Split(bytes.TrimSpace(bkB.loadPayloads[0]), []byte{'\n'})[0]
	if uErr := json.Unmarshal(line, &row); uErr != nil {
		t.Fatalf("unmarshal shredded backfill row: %v", uErr)
	}
	if got, _ := row["_routing"].(string); got != "tenant-42" {
		t.Fatalf("expected _routing=tenant-42 preserved in backfill payload, got %#v", row["_routing"])
	}
}

func TestRound78_SingleIndexOffsetPushdown_GuardedForScoreAndAggs(t *testing.T) {
	t.Parallel()

	bk := newMockDorisBackend()
	bk.docs["d1"] = HitRow{ID: "d1", Version: 1, Source: json.RawMessage(`{"title":"alpha","k":"a"}`)}
	bk.docs["d2"] = HitRow{ID: "d2", Version: 1, Source: json.RawMessage(`{"title":"alpha beta","k":"a"}`)}
	bk.docs["d3"] = HitRow{ID: "d3", Version: 1, Source: json.RawMessage(`{"title":"gamma","k":"b"}`)}

	srv := NewServer("es_compat", bk, transpiler.TranspilerOptions{})
	idxSchema := schema.CompileIndexSchema("es_compat", "r78_offset_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"k":     {Type: "keyword"},
		},
	})
	idxSchema.DorisTable = "r78_offset_idx"
	srv.mu.Lock()
	srv.indices["r78_offset_idx"] = idxSchema
	srv.mu.Unlock()

	runSearch := func(name, body string) string {
		t.Helper()
		bk.mu.Lock()
		bk.hitsSQLs = nil
		bk.mu.Unlock()
		req := httptest.NewRequest(http.MethodPost, "/r78_offset_idx/_search", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d: %s", name, w.Code, w.Body.String())
		}
		bk.mu.Lock()
		defer bk.mu.Unlock()
		if len(bk.hitsSQLs) == 0 {
			return ""
		}
		return bk.hitsSQLs[len(bk.hitsSQLs)-1]
	}

	// Scored query with from>0 and default score sort must NOT push SQL OFFSET.
	if sqlStr := runSearch("scored_match", `{"from":1,"size":1,"query":{"match":{"title":"alpha"}}}`); strings.Contains(strings.ToUpper(sqlStr), "OFFSET 1") {
		t.Fatalf("scored query unexpectedly pushed OFFSET 1: %s", sqlStr)
	}
	// Query with aggs must NOT push SQL OFFSET.
	if sqlStr := runSearch("with_aggs", `{"from":1,"size":1,"sort":["_id"],"aggs":{"by_k":{"terms":{"field":"k"}}}}`); strings.Contains(strings.ToUpper(sqlStr), "OFFSET 1") {
		t.Fatalf("aggs query unexpectedly pushed OFFSET 1: %s", sqlStr)
	}
	// Query with suggest must NOT push SQL OFFSET.
	if sqlStr := runSearch("with_suggest", `{"from":1,"size":1,"sort":["_id"],"suggest":{"s1":{"text":"alp","term":{"field":"title"}}}}`); strings.Contains(strings.ToUpper(sqlStr), "OFFSET 1") {
		t.Fatalf("suggest query unexpectedly pushed OFFSET 1: %s", sqlStr)
	}
	// Query with profile=true must NOT push SQL OFFSET.
	if sqlStr := runSearch("with_profile", `{"from":1,"size":1,"sort":["_id"],"profile":true,"query":{"match_all":{}}}`); strings.Contains(strings.ToUpper(sqlStr), "OFFSET 1") {
		t.Fatalf("profile query unexpectedly pushed OFFSET 1: %s", sqlStr)
	}
	// Non-score sorted query (omitScores) or pure match_all without aggs/suggest/profile pushes OFFSET 1.
	if sqlStr := runSearch("non_score_sort", `{"from":1,"size":1,"sort":["_id"],"query":{"term":{"k":"a"}}}`); !strings.Contains(strings.ToUpper(sqlStr), "OFFSET 1") {
		t.Fatalf("expected non-score sort without aggs/suggest/profile to push OFFSET 1, got: %s", sqlStr)
	}
	if sqlStr := runSearch("match_all", `{"from":1,"size":2,"query":{"match_all":{}}}`); !strings.Contains(strings.ToUpper(sqlStr), "OFFSET 1") {
		t.Fatalf("expected pure match_all to push OFFSET 1, got: %s", sqlStr)
	}
}

func TestRound78_QueryHitsDoesNotPoisonTableColCapsWhenInjectionSkipped(t *testing.T) {
	t.Parallel()

	db := openRound68MockDB(t, func(_ bool, query string, _ []driver.NamedValue) round68SQLSpec {
		if strings.HasPrefix(query, "select ") {
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_source", "_score", "__meta_total"},
				rows: [][]driver.Value{{"doc0", int64(1), `{"k":"v0"}`, float64(1.0), int64(1)}},
			}
		}
		return round68SQLSpec{
			cols: []string{"_id", "_version", "_source", "_raw_doc", "_routing", "_score", "__meta_total"},
			rows: [][]driver.Value{{"doc1", int64(1), `{"k":"v"}`, `{"k":"v"}`, "r1", float64(1.0), int64(1)}},
		}
	})
	bk := NewDorisSQLBackend(db, nil)

	// Non-injectable query (hasExtraCols == false) mentioning the table must NOT set skipRawDoc/skipRouting caps.
	if _, err := bk.QueryHits(context.Background(), "select `_id`, `_version`, `_source`, 1.0 AS `_score`, 1 AS `__meta_total` FROM `r78_cap_db`.`r78_cap_tbl` LIMIT 1"); err != nil {
		t.Fatalf("unexpected QueryHits non-injected error: %v", err)
	}
	bk.tableColCapsMu.RLock()
	capMask := bk.tableColCaps["r78_cap_db\x00r78_cap_tbl"]
	bk.tableColCapsMu.RUnlock()
	if capMask != 0 {
		t.Fatalf("expected tableColCaps=0 when injection skipped, got %d", capMask)
	}

	hits, err := bk.QueryHits(context.Background(), "SELECT `_id`, `_version`, `_source`, 1.0 AS `_score`, 1 AS `__meta_total` FROM `r78_cap_db`.`r78_cap_tbl` LIMIT 10")
	if err != nil {
		t.Fatalf("QueryHits hits failed: %v", err)
	}
	if len(hits) != 1 || hits[0].Routing != "r1" || string(hits[0].RawSource) == "" {
		t.Fatalf("expected normal routing/raw_doc projection after skipped query, got %+v", hits)
	}
}

func TestRound78_GetDocByID_SourceDisabledWithoutRawDoc(t *testing.T) {
	t.Parallel()

	db := openRound68MockDB(t, func(_ bool, query string, args []driver.NamedValue) round68SQLSpec {
		if strings.Contains(query, "_raw_doc") || strings.Contains(query, "_routing") || strings.Contains(query, "__DORIS_DELETE_SIGN__") {
			return round68SQLSpec{err: errors.New("Unknown column in field list")}
		}
		if strings.Contains(query, "ORDER BY `_version`") {
			if len(args) > 0 && args[0].Value == "missing_doc" {
				return round68SQLSpec{
					cols: []string{"_id", "_version", "_source"},
					rows: [][]driver.Value{{"missing_doc", int64(2), nil}},
				}
			}
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_source"},
				rows: [][]driver.Value{{"doc_no_src", int64(2), ""}},
			}
		}
		return round68SQLSpec{cols: []string{"_id", "_version", "_source"}}
	})
	bk := NewDorisSQLBackend(db, nil)

	hit, found, err := bk.GetDocByID(context.Background(), "es_compat", "r78_src_disabled", "doc_no_src")
	if err != nil || !found || hit == nil || hit.ID != "doc_no_src" {
		t.Fatalf("expected existing doc with empty _source and no _raw_doc to be found, got found=%v err=%v hit=%+v", found, err, hit)
	}

	_, foundNull, errNull := bk.GetDocByID(context.Background(), "es_compat", "r78_src_disabled", "missing_doc")
	if errNull != nil || foundNull {
		t.Fatalf("expected SQL NULL _source tombstone to return found=false, got found=%v err=%v", foundNull, errNull)
	}
}

func TestRound78_BM25CacheInvalidationOnDeletedHyphenatedIndex(t *testing.T) {
	t.Parallel()

	bk := newMockDorisBackend()
	srv := NewServer("es_compat", bk, transpiler.TranspilerOptions{})
	idxSchema := schema.CompileIndexSchema("es_compat", "my-hyphen-idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"title": {Type: "text"}},
	})
	idxSchema.DorisTable = "my__hyphen__idx"
	srv.mu.Lock()
	srv.indices["my-hyphen-idx"] = idxSchema
	srv.mu.Unlock()

	cacheKey := bm25TablePrefixR67("es_compat", "my__hyphen__idx") + "q"
	seed := func() {
		srv.bm25Cache.mu.Lock()
		srv.bm25Cache.entries[cacheKey] = bm25CacheEntryR67{
			stats:     map[string]*transpiler.BM25FieldTermStats{"title": {TotalDocs: 5}},
			expiresAt: time.Now().Add(time.Minute),
		}
		srv.bm25Cache.mu.Unlock()
	}

	seed()
	req := httptest.NewRequest(http.MethodDelete, "/my-hyphen-idx", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE /my-hyphen-idx failed: %d %s", w.Code, w.Body.String())
	}
	srv.bm25Cache.mu.RLock()
	_, stillPresent := srv.bm25Cache.entries[cacheKey]
	srv.bm25Cache.mu.RUnlock()
	if stillPresent {
		t.Fatal("expected BM25 cache entry invalidated when deleting hyphenated index")
	}

	// Also verify direct invalidation after s.indices entry was already removed.
	seed()
	srv.invalidateBM25ForIndexFullR68("my-hyphen-idx")
	srv.bm25Cache.mu.RLock()
	_, stillPresentAfterDirect := srv.bm25Cache.entries[cacheKey]
	srv.bm25Cache.mu.RUnlock()
	if stillPresentAfterDirect {
		t.Fatal("expected sanitized fallback in invalidateBM25ForIndexFullR68 to clear BM25 cache")
	}
}

func TestRound78_ESQLRegexPushdown_AlternationAndInternalAnchors(t *testing.T) {
	t.Parallel()

	colTypes := map[string]string{"msg": "keyword"}

	altQ, ok := buildRegexDSLPredicateR77("msg", "foo|bar", false, colTypes)
	if !ok {
		t.Fatal("expected alternation regex pushdown to succeed")
	}
	altMap, _ := altQ.(map[string]any)
	rxBody, _ := altMap["regexp"].(map[string]any)
	fieldCfg, _ := rxBody["msg"].(map[string]any)
	if got, _ := fieldCfg["value"].(string); got != ".*(foo|bar).*" {
		t.Fatalf("expected wrapped alternation .*(foo|bar).*, got %q", got)
	}

	if _, badCaret := buildRegexDSLPredicateR77("msg", "foo^bar", false, colTypes); badCaret {
		t.Fatal("expected internal unescaped ^ to be rejected")
	}
	if _, badDollar := buildRegexDSLPredicateR77("msg", "foo$bar", false, colTypes); badDollar {
		t.Fatal("expected internal unescaped $ to be rejected")
	}

	anchoredQ, okAnchored := buildRegexDSLPredicateR77("msg", "^foo$", false, colTypes)
	if !okAnchored {
		t.Fatal("expected outer ^foo$ to push down cleanly")
	}
	aMap := anchoredQ.(map[string]any)["regexp"].(map[string]any)["msg"].(map[string]any)
	if got, _ := aMap["value"].(string); got != "foo" {
		t.Fatalf("expected stripped anchors foo, got %q", got)
	}

	escQ, okEsc := buildRegexDSLPredicateR77("msg", `foo\$bar`, false, colTypes)
	if !okEsc {
		t.Fatal("expected escaped \\$ in regex to succeed")
	}
	eMap := escQ.(map[string]any)["regexp"].(map[string]any)["msg"].(map[string]any)
	if got, _ := eMap["value"].(string); got != `.*foo\$bar.*` {
		t.Fatalf("expected .*foo\\$bar.*, got %q", got)
	}
}

func TestRound78_ShardRequestCacheHitsAtomicUnderRLock(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_compat", newMockDorisBackend(), transpiler.TranspilerOptions{})
	key := "r78_shard_cache_key"
	srv.storeAndRecordShardRequestCacheMissR63(key, []string{"idx_a", "idx_b"}, map[string]any{
		"took": 1,
		"hits": map[string]any{"total": map[string]any{"value": 0}},
	}, nil)

	const workers = 8
	const perWorker = 50
	var wg sync.WaitGroup
	wg.Add(workers)
	for g := 0; g < workers; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				payload, _, ok := srv.lookupAndRecordShardRequestCacheRawR77(key, []string{"idx_a", "idx_b"})
				if !ok || len(payload) == 0 {
					t.Errorf("expected shard cache hit under concurrent reads")
					return
				}
				_, _, _, _ = srv.getShardRequestCacheStatsR63("idx_a")
			}
		}()
	}
	wg.Wait()

	hitsA, _, _, _ := srv.getShardRequestCacheStatsR63("idx_a")
	hitsB, _, _, _ := srv.getShardRequestCacheStatsR63("idx_b")
	want := int64(workers * perWorker)
	if hitsA != want || hitsB != want {
		t.Fatalf("expected hitsA=%d hitsB=%d, got hitsA=%d hitsB=%d", want, want, hitsA, hitsB)
	}
}
