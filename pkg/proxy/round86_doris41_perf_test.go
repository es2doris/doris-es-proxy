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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound86_Doris41_StreamLoadFastBailAndBEEviction(t *testing.T) {
	t.Parallel()
	var feCalls, beCalls atomic.Int32
	feSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feCalls.Add(1)
		if strings.Contains(r.URL.Path, "get_load_state") {
			switch r.URL.Query().Get("label") {
			case "lbl_403":
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte("denied"))
			case "lbl_nonzero":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"code":1,"state":"UNKNOWN"}`))
			default:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"state":"VISIBLE"}`))
			}
		}
	}))
	defer feSrv.Close()

	sl := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: feSrv.URL,
		Database:       "es_db",
		User:           "root",
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     2 * time.Millisecond,
	})
	if st := sl.pollLoadStateUntilVisible(context.Background(), []string{feSrv.URL}, "es_db", "lbl_403"); st != "" {
		t.Fatalf("expected immediate empty bail on HTTP 403, got %q", st)
	}
	if got := feCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 call on HTTP 403 fast-bail, got %d", got)
	}
	if st := sl.pollLoadStateUntilVisible(context.Background(), []string{feSrv.URL}, "es_db", "lbl_nonzero"); st != "" {
		t.Fatalf("expected immediate empty bail on non-zero code, got %q", st)
	}
	if got := feCalls.Load(); got != 2 {
		t.Fatalf("expected exactly 2 total calls on non-zero code fast-bail, got %d", got)
	}

	// BE returns non-JSON on attempt 1 -> evicted and retried against FE returning Success.
	beSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		beCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not-json-from-be"))
	}))
	defer beSrv.Close()
	feOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"Status":"Success","NumberLoadedRows":1}`))
	}))
	defer feOK.Close()
	sl2 := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: feOK.URL,
		Database:       "es_db",
		User:           "root",
		MaxRetries:     2,
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     2 * time.Millisecond,
	})
	sl2.recordDiscoveredRedirectBE(beSrv.URL, map[string]struct{}{feOK.URL: {}})
	if err := sl2.LoadNDJSON(context.Background(), "tbl", []byte(`{"_id":"1"}`), false); err != nil {
		t.Fatalf("expected BE non-JSON to evict and retry via FE, got %v", err)
	}
	if beCalls.Load() != 1 {
		t.Fatalf("expected 1 call to bad BE before eviction, got %d", beCalls.Load())
	}
}

func TestRound86_Doris41_BackfillHeldBoundaryDoesNotSkipDoc(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	srv := NewServer("es_db", mem, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	sch := &schema.IndexSchema{
		IndexName:  "bf_idx",
		DorisDB:    "es_db",
		DorisTable: "bf_tbl",
		Fields: map[string]schema.FieldBinding{
			"k": {ColumnName: "f__k", Kind: schema.StoragePromotedScalar, ESType: "keyword", DorisType: schema.DorisString},
		},
	}
	_ = mem.ExecDDL(context.Background(), "CREATE TABLE `es_db`.`bf_tbl` (`_id` VARCHAR(64))")
	// Index 1,005 docs so backfill spans 2 pages (batchSize = 1000) and holds back the 1,000th doc boundary.
	var ndjson strings.Builder
	for i := 0; i < 1005; i++ {
		_, _ = fmt.Fprintf(&ndjson, "{\"_id\":\"doc-%04d\",\"_version\":1,\"_source\":\"{\\\"k\\\":\\\"v%d\\\"}\",\"f__k\":\"v%d\"}\n", i, i, i)
	}
	if err := mem.StreamLoad(context.Background(), "bf_tbl", []byte(ndjson.String()), true); err != nil {
		t.Fatalf("seed StreamLoad failed: %v", err)
	}
	if err := srv.backfillIndexSchemaPreserveVersionR63(context.Background(), "bf_idx", sch); err != nil {
		t.Fatalf("backfillIndexSchemaPreserveVersionR63 failed: %v", err)
	}
	if doc, found, err := mem.GetDocByID(context.Background(), "es_db", "bf_tbl", "doc-0999"); err != nil || !found || doc == nil {
		t.Fatalf("expected boundary doc-0999 preserved after backfill, found=%v err=%v", found, err)
	}
}

func TestRound86_Doris41_BytesHasTopLevelNonEmptyRouting(t *testing.T) {
	t.Parallel()
	if !bytesHasTopLevelNonEmptyRoutingR86([]byte(`{"_id":"1","_routing":"tenant-a","_source":"{}"}`)) {
		t.Fatal("expected true for top-level non-empty _routing")
	}
	if bytesHasTopLevelNonEmptyRoutingR86([]byte(`{"_id":"1","_routing":"","_source":"{}"}`)) {
		t.Fatal("expected false for empty _routing")
	}
	if bytesHasTopLevelNonEmptyRoutingR86([]byte(`{"_id":"1","_source":{"_routing":"nested"}}`)) {
		t.Fatal("expected false when _routing is nested")
	}
	if bytesHasTopLevelNonEmptyRoutingR86([]byte(`{"_id":"1","_source":"ok"}`)) {
		t.Fatal("expected false when _routing is absent")
	}
}
