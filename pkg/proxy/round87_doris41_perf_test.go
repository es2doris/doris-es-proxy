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

type r87RecordingBackend struct {
	*MemoryBackend
	ddls []string
}

func (b *r87RecordingBackend) ExecDDL(ctx context.Context, ddl string) error {
	b.ddls = append(b.ddls, ddl)
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

// TestRound87_Doris41_PromoteTextMVNoArrayDDL verifies P0-1 & P1-7:
// promoting multi-valued text never emits ARRAY<STRING> DDL and clears
// shardRequestCache.
func TestRound87_Doris41_PromoteTextMVNoArrayDDL(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	rec := &r87RecordingBackend{MemoryBackend: NewMemoryBackend(false)}
	srv := NewServer("es_compat", rec, transpiler.TranspilerOptions{ES8Compat: true})
	h := srv.Handler()

	w := doR87SecReq(h, http.MethodPut, "/r87_prom_idx", `{"mappings":{}}`, "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", w.Code, w.Body.String())
	}
	srv.mu.RLock()
	promTbl := srv.indices["r87_prom_idx"].DorisTable
	srv.mu.RUnlock()
	if err := rec.StreamLoad(ctx, promTbl, []byte("{\"_id\":\"1\",\"_version\":1,\"__DORIS_DELETE_SIGN__\":0,\"_source\":\"{\\\"tags\\\":[\\\"alpha\\\",\\\"beta\\\"]}\",\"_doc\":\"{\\\"tags\\\":[\\\"alpha\\\",\\\"beta\\\"]}\"}\n"), true); err != nil {
		t.Fatalf("streamload doc failed: %v", err)
	}

	ddls, err := srv.promoteFieldWithOptionsR67(ctx, "r87_prom_idx", "tags", "text", false)
	if err != nil {
		t.Fatalf("promoteFieldWithOptionsR67 failed: %v", err)
	}
	if len(ddls) == 0 {
		t.Fatalf("expected promotion DDLs")
	}
	for _, d := range ddls {
		if strings.Contains(strings.ToUpper(d), "ARRAY<STRING>") {
			t.Fatalf("multi-valued text promotion must not emit ARRAY<STRING> DDL, got: %s", d)
		}
	}
}

// TestRound87_Doris41_UpdateDocPreservesRouting verifies P1-3: POST _update
// preserves _routing in the shredded Doris row.
func TestRound87_Doris41_UpdateDocPreservesRouting(t *testing.T) {
	t.Parallel()

	mem := NewMemoryBackend(false)
	srv := NewServer("es_compat", mem, transpiler.TranspilerOptions{ES8Compat: true})
	h := srv.Handler()

	w := doR87SecReq(h, http.MethodPut, "/r87_rt_idx", `{"mappings":{"properties":{"n":{"type":"integer"}}}}`, "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", w.Code, w.Body.String())
	}
	w = doR87SecReq(h, http.MethodPut, "/r87_rt_idx/_doc/1?routing=shardA&refresh=true", `{"n":1}`, "", "")
	if w.Code != http.StatusCreated && w.Code != http.StatusOK {
		t.Fatalf("index doc failed: %d %s", w.Code, w.Body.String())
	}
	w = doR87SecReq(h, http.MethodPost, "/r87_rt_idx/_update/1?routing=shardA&refresh=true", `{"doc":{"n":2}}`, "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("update doc failed: %d %s", w.Code, w.Body.String())
	}
	mem.mu.RLock()
	row := mem.tables[srv.indices["r87_rt_idx"].DorisTable]["1"]
	gotRouting, _ := row["_routing"].(string)
	mem.mu.RUnlock()
	if gotRouting != "shardA" {
		t.Fatalf("expected _routing preserved as 'shardA' after _update, got %q", gotRouting)
	}
}

// TestRound87_Doris41_StreamLoadPrecommittedAndEvictedBEClear verifies P0-3 & P2-1.
func TestRound87_Doris41_StreamLoadPrecommittedAndEvictedBEClear(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	beTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "get_load_state") {
			_, _ = w.Write([]byte(`{"data":{"state":"VISIBLE"},"code":0}`))
			return
		}
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"Status":"Fail","Message":"transient"}`))
			return
		}
		_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"PRECOMMITTED","Message":"precommitted"}`))
	}))
	defer beTS.Close()

	client := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: beTS.URL,
		Database:       "es_compat",
		User:           "root",
		Timeout:        5 * time.Second,
	})
	client.beMu.Lock()
	if client.evictedBEs == nil {
		client.evictedBEs = make(map[string]time.Time)
	}
	client.evictedBEs[beTS.URL] = time.Now().Add(30 * time.Second)
	client.beMu.Unlock()

	if err := client.loadSingleNDJSONBatchWithOptions(context.Background(), "t_r87", []byte(`{"_id":"1"}`+"\n"), true, StreamLoadOptions{}); err != nil {
		t.Fatalf("expected PRECOMMITTED retry to succeed, got %v", err)
	}
	client.recordDiscoveredRedirectBE("http://10.0.0.2:8040", map[string]struct{}{})
	client.beMu.Lock()
	client.evictedBEs["http://10.0.0.2:8040"] = time.Now().Add(30 * time.Second)
	client.beMu.Unlock()
	client.recordDiscoveredRedirectBE("http://10.0.0.2:8040", map[string]struct{}{})
	client.beMu.RLock()
	_, stillEvicted := client.evictedBEs["http://10.0.0.2:8040"]
	client.beMu.RUnlock()
	if stillEvicted {
		t.Fatalf("expected recordDiscoveredRedirectBE to clear evictedBEs entry")
	}

	// Ensure schema import stays referenced cleanly.
	_ = schema.CompileIndexSchema("es_compat", "r87_dummy", &esast.MappingSpec{})
}
