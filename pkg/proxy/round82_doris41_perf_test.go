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
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound82_Doris41_StreamLoad_FinishedAndRunning(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "_stream_load"):
			n := attempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"Status":"Fail","Message":"too many versions"}`)
				return
			}
			_, _ = io.WriteString(w, `{"Status":"Label Already Exists","ExistingJobStatus":"FINISHED","Message":"already finished"}`)
		default:
			_, _ = io.WriteString(w, `{"status":"success","state":"VISIBLE"}`)
		}
	}))
	defer srv.Close()

	cfg := StreamLoadConfig{
		FEHTTPEndpoint: srv.URL,
		Database:       "es_db",
		User:           "root",
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     5 * time.Millisecond,
	}
	client := NewStreamLoadClient(cfg)
	if err := client.LoadNDJSON(context.Background(), "t_fin", []byte(`{"_id":"1"}`+"\n"), false); err != nil {
		t.Fatalf("expected retry with ExistingJobStatus=FINISHED to succeed, got %v", err)
	}
	if attempts.Load() < 2 {
		t.Fatalf("expected at least 2 attempts, got %d", attempts.Load())
	}

	var runAttempts atomic.Int32
	srvRun := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "_stream_load"):
			n := runAttempts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"Status":"Fail","Message":"too many versions"}`)
				return
			}
			_, _ = io.WriteString(w, `{"Status":"Label Already Exists","ExistingJobStatus":"RUNNING","Message":"in progress"}`)
		default:
			_, _ = io.WriteString(w, `{"status":"success","state":"VISIBLE"}`)
		}
	}))
	defer srvRun.Close()

	clientRun := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: srvRun.URL,
		Database:       "es_db",
		User:           "root",
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     5 * time.Millisecond,
	})
	if err := clientRun.LoadNDJSON(context.Background(), "t_run", []byte(`{"_id":"1"}`+"\n"), false); err != nil {
		t.Fatalf("expected retry with ExistingJobStatus=RUNNING polling VISIBLE to succeed, got %v", err)
	}
}

func TestRound82_Doris41_InjectHitsNoSourceWindowAndShortCircuit(t *testing.T) {
	t.Parallel()

	// 1. Nested window query with _source: false ('' AS `_source`) must not inject _raw_doc/_routing.
	nestedNoSrcSQL := "SELECT `_id`, `_version`, '' AS `_source`, `_score`, `_total_hits` FROM (SELECT `_id`, `_version`, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0) `_scored` WHERE `_score` < 1.0 ORDER BY `_score` DESC LIMIT 10 OFFSET 0"
	if got, changed := injectHitsSelectColumns(nestedNoSrcSQL, true, true); changed || got != nestedNoSrcSQL {
		t.Fatalf("expected nested _source:false window SQL unchanged, changed=%v got=%s", changed, got)
	}

	// 2. Point lookup omits ORDER BY _version on UNIQUE KEY tables (enables Doris SHORT-CIRCUIT) and keeps it on DUPLICATE KEY.
	var mu sync.Mutex
	var seenQueries []string
	db := openR65MockDB(t, func(_ string, q string, _ []driver.NamedValue) r65SQLMockSpec {
		mu.Lock()
		seenQueries = append(seenQueries, q)
		mu.Unlock()
		return r65SQLMockSpec{cols: []string{"_id", "_version", "_source"}}
	})

	beUniq := NewDorisSQLBackend(db, nil)
	beUniq.SetDDLOptions(schema.DorisDDLOptions{TableKeyModel: "unique"})
	_, _, _ = beUniq.GetDocByID(context.Background(), "es_db", "t_uniq", "1")
	_, _ = beUniq.GetDocsByIDs(context.Background(), "es_db", "t_uniq", []string{"1", "2"})

	mu.Lock()
	uniqQs := append([]string(nil), seenQueries...)
	seenQueries = nil
	mu.Unlock()
	for _, q := range uniqQs {
		if strings.Contains(q, "ORDER BY `_version`") {
			t.Fatalf("expected UNIQUE KEY point lookup to omit ORDER BY _version for SHORT-CIRCUIT, got: %s", q)
		}
	}

	beDup := NewDorisSQLBackend(db, nil)
	beDup.SetDDLOptions(schema.DorisDDLOptions{TableKeyModel: "duplicate"})
	_, _, _ = beDup.GetDocByID(context.Background(), "es_db", "t_dup", "1")
	_, _ = beDup.GetDocsByIDs(context.Background(), "es_db", "t_dup", []string{"1", "2"})

	mu.Lock()
	dupQs := append([]string(nil), seenQueries...)
	mu.Unlock()
	if len(dupQs) < 2 || !strings.Contains(dupQs[0], "ORDER BY `_version` DESC") || !strings.Contains(dupQs[1], "ORDER BY `_version` ASC") {
		t.Fatalf("expected DUPLICATE KEY point lookups to preserve ORDER BY _version, got: %v", dupQs)
	}
}

func TestRound82_Doris41_BackfillCutoffCAS_SchemaRetry_CatalogAndBM25(t *testing.T) {
	t.Parallel()

	// 1. nextBackfillCutoffR80 uses bounded +1ms monotonicity across concurrent callers.
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	sc := schema.CompileIndexSchema("es_db", "r82_bf", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	now := time.Now().UTC()
	var wg sync.WaitGroup
	cutoffs := make([]time.Time, 50)
	for i := range cutoffs {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ts, _ := srv.nextBackfillCutoffR80(context.Background(), sc)
			cutoffs[idx] = ts
		}(i)
	}
	wg.Wait()
	seen := make(map[int64]bool, len(cutoffs))
	for _, ts := range cutoffs {
		if ts.Sub(now) > 5*time.Second {
			t.Fatalf("expected bounded ms drift, got %v ahead of now", ts.Sub(now))
		}
		if seen[ts.UnixMilli()] {
			t.Fatalf("expected strictly unique monotonic cutoff ms, saw duplicate %v", ts.UnixMilli())
		}
		seen[ts.UnixMilli()] = true
	}

	// 2. isDorisSchemaChangeRetryableError covers Doris 4.1.x schema-change phrasings.
	for _, msg := range []string{
		"cannot do schema change on table",
		"table is being altered",
		"metadata is busy",
		"state is rollup",
		"tablet state is altering",
	} {
		if !isDorisSchemaChangeRetryableError(errors.New(msg)) {
			t.Fatalf("expected retryable schema change error for %q", msg)
		}
	}

	// 3. bm25_cache merges approx stats consistently on over-row-cap hits.
	bmDB := openR65MockDB(t, func(_ string, _ string, _ []driver.NamedValue) r65SQLMockSpec {
		return r65SQLMockSpec{cols: []string{"__bm25_total_rows"}, rows: [][]driver.Value{{int64(250000)}}}
	})
	bmSrv := NewServer("es_db", NewDorisSQLBackend(bmDB, nil), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = bmSrv.Close(context.Background()) }()
	scBM := schema.CompileIndexSchema("es_db", "r82_bm", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"title": {Type: "text"}},
	})
	bmSrv.bm25Cache.markOverRowCapWithGen(bm25TablePrefixR67("es_db", scBM.DorisTable), 250000, time.Now(), 0, false)
	opts := transpiler.TranspilerOptions{ES8Compat: true}
	bmSrv.populateCorpusBM25StatsWithCacheR67(context.Background(), scBM, &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "hello"}}},
	}, &opts)
	if len(opts.CorpusBM25Stats) == 0 {
		t.Fatalf("expected over-row-cap query to still receive consistent approx BM25 stats")
	}

	// 4. catalog_syncer respects DorisLayoutFinalized=false when TableKeyModel is empty.
	dFalse := compileCatalogIndexDeltaR67("es_db", CatalogEntry{
		EntityType:  "index",
		EntityKey:   "r82_unfin",
		PayloadJSON: `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`,
	})
	if dFalse.dorisLayoutFinalized {
		t.Fatalf("expected dorisLayoutFinalized=false when payload omits flag and key model")
	}
	dTrue := compileCatalogIndexDeltaR67("es_db", CatalogEntry{
		EntityType:  "index",
		EntityKey:   "r82_fin",
		PayloadJSON: `{"_doris_layout_finalized":true,"mappings":{"properties":{"a":{"type":"keyword"}}}}`,
	})
	if !dTrue.dorisLayoutFinalized {
		t.Fatalf("expected dorisLayoutFinalized=true when payload sets _doris_layout_finalized")
	}
}
