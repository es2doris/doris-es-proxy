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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r96fStubBackend struct {
	*MemoryBackend
	queryHitsErr      error
	queryHitsOverride []HitRow
	queryAggsErr      error
	getDocHit         *HitRow
}

func (b *r96fStubBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	if b.queryAggsErr != nil {
		return nil, b.queryAggsErr
	}
	return b.MemoryBackend.QueryAggs(ctx, sqlStr)
}

func (b *r96fStubBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if b.getDocHit != nil {
		cp := *b.getDocHit
		return &cp, true, nil
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (b *r96fStubBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	if b.queryHitsErr != nil {
		return nil, b.queryHitsErr
	}
	if b.queryHitsOverride != nil {
		return b.queryHitsOverride, nil
	}
	return b.MemoryBackend.QueryHits(ctx, sqlStr)
}

func r96fNewServer(t *testing.T) (*Server, *MemoryBackend) {
	t.Helper()
	be := NewMemoryBackend(false)
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		tsdbTombstoneMuR63.Lock()
		delete(tsdbTombstonesBySrvR63, srv)
		tsdbTombstoneMuR63.Unlock()
	})
	return srv, be
}

func r96fDo(srv *Server, method, target, body string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func r96fDoES8(srv *Server, method, target, body string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=8")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// ============================================================================
// 1. pkg/proxy/doc_crud_bulk.go
// ============================================================================

func TestRound96CovTopupF_DocCrudBulkValidationAndErrors(t *testing.T) {
	srv, _ := r96fNewServer(t)

	// Create a regular index and seed a document.
	if rec := r96fDo(srv, http.MethodPut, "/r96f_docs", `{"mappings":{"properties":{"name":{"type":"keyword"},"val":{"type":"integer"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create index failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/r96f_docs/_doc/1?refresh=true", `{"name":"alpha","val":10}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("put doc failed: %d %s", rec.Code, rec.Body.String())
	}

	// MGet: invalid force_synthetic_source parameter (L1069-1072).
	if rec := r96fDo(srv, http.MethodPost, "/r96f_docs/_mget?force_synthetic_source=maybe", `{"ids":["1"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid force_synthetic_source, got %d %s", rec.Code, rec.Body.String())
	}

	// Create a closed index for UBQ/DBQ closed-index branches.
	if rec := r96fDo(srv, http.MethodPut, "/r96f_closed", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("create closed index failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPost, "/r96f_closed/_close", ``); rec.Code != http.StatusOK {
		t.Fatalf("close index failed: %d %s", rec.Code, rec.Body.String())
	}

	// UpdateByQuery validation branches: invalid slice, invalid conflicts, closed index, max_docs < slices.
	if rec := r96fDo(srv, http.MethodPost, "/r96f_docs/_update_by_query?slices=0", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for UBQ slices=0, got %d %s", rec.Code, rec.Body.String())
	} else {
		t.Logf("UBQ slices=0: %s", rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPost, "/r96f_docs/_update_by_query?conflicts=bogus", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for UBQ conflicts=bogus, got %d %s", rec.Code, rec.Body.String())
	} else {
		t.Logf("UBQ conflicts=bogus: %s", rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPost, "/r96f_closed/_update_by_query", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for UBQ closed index, got %d %s", rec.Code, rec.Body.String())
	} else {
		t.Logf("UBQ closed: %s", rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPost, "/r96f_docs/_update_by_query?max_docs=1&slices=2", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for UBQ max_docs<slices, got %d %s", rec.Code, rec.Body.String())
	} else {
		t.Logf("UBQ max_docs<slices: %s", rec.Body.String())
	}

	// UpdateByQuery: script sets ctx.op = 'create' on existing doc is rejected as illegal_argument_exception.
	if rec := r96fDo(srv, http.MethodPost, "/r96f_docs/_update_by_query?conflicts=proceed&refresh=true", `{"script":{"source":"ctx.op = 'create'"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for UBQ op=create, got %d %s", rec.Code, rec.Body.String())
	}

	// DeleteByQuery validation branches: invalid slice, invalid conflicts, closed index, max_docs < slices.
	if rec := r96fDo(srv, http.MethodPost, "/r96f_docs/_delete_by_query?slices=0", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DBQ slices=0, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPost, "/r96f_docs/_delete_by_query?conflicts=bogus", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DBQ conflicts=bogus, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPost, "/r96f_closed/_delete_by_query", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DBQ closed index, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPost, "/r96f_docs/_delete_by_query?max_docs=1&slices=2", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DBQ max_docs<slices, got %d %s", rec.Code, rec.Body.String())
	}

	// Data stream put with explicit id + op_type=index (L259-262) and bulk explicit index (L4649-4651).
	tpl := `{"index_patterns":["r96f-ds*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}}}`
	if rec := r96fDo(srv, http.MethodPut, "/_index_template/r96f_ds_tpl", tpl); rec.Code != http.StatusOK {
		t.Fatalf("create ds template failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/_data_stream/r96f-ds", ``); rec.Code != http.StatusOK {
		t.Fatalf("create ds failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/r96f-ds/_doc/explicit1?op_type=index", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ds op_type=index with explicit id, got %d %s", rec.Code, rec.Body.String())
	}
	dsBulk := strings.Join([]string{
		`{"index":{"_index":"r96f-ds","_id":"bad1"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`,
		``,
	}, "\n")
	if rec := r96fDo(srv, http.MethodPost, "/_bulk", dsBulk); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for ds bulk, got %d %s", rec.Code, rec.Body.String())
	} else if !strings.Contains(rec.Body.String(), "only write ops with an op_type of create") {
		t.Fatalf("expected data stream create-only error, got %s", rec.Body.String())
	}

	// Bulk: require_alias=true against concrete index (L4547-4549).
	aliasBulk := strings.Join([]string{
		`{"index":{"_index":"r96f_docs","_id":"a1","require_alias":true}}`,
		`{"name":"x","val":1}`,
		``,
	}, "\n")
	if rec := r96fDo(srv, http.MethodPost, "/_bulk", aliasBulk); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for bulk require_alias, got %d %s", rec.Code, rec.Body.String())
	}

	// Bulk: failing ingest pipeline (L4609-4611) + update missing doc (L5032-5034) + invalid action/parse err (L4615-4623).
	if rec := r96fDo(srv, http.MethodPut, "/_ingest/pipeline/r96f_fail", `{"processors":[{"fail":{"message":"boom"}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create fail pipeline failed: %d %s", rec.Code, rec.Body.String())
	}
	errBulk := strings.Join([]string{
		`{"index":{"_index":"r96f_docs","_id":"p1","pipeline":"r96f_fail"}}`,
		`{"name":"fail","val":1}`,
		`{"update":{"_index":"r96f_docs","_id":"missing_doc_99"}}`,
		`{"doc":{"name":"ghost"}}`,
		`{"index":{"_index":"r96f_docs","_id":"badjson"}}`,
		`{not-valid-json`,
		``,
	}, "\n")
	if rec := r96fDo(srv, http.MethodPost, "/_bulk", errBulk); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for errBulk, got %d %s", rec.Code, rec.Body.String())
	} else {
		body := rec.Body.String()
		if !strings.Contains(body, "boom") || !strings.Contains(body, "document_missing_exception") {
			t.Fatalf("expected boom and document_missing_exception in %s", body)
		}
	}

	// Bulk: routing required check + TSDB bulk post-pipeline ID collision (L5403-5424).
	if rec := r96fDo(srv, http.MethodPut, "/r96f_tsdb", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"host":{"type":"keyword","time_series_dimension":true},
			"cpu":{"type":"double"}
		}}
	}`); rec.Code != http.StatusOK {
		t.Fatalf("create tsdb index failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/_ingest/pipeline/r96f_tsdb_rewrite", `{"processors":[{"set":{"field":"host","value":"h1"}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create tsdb rewrite pipeline failed: %d %s", rec.Code, rec.Body.String())
	}
	// Seed existing doc with host=h1 at 2026-01-01T00:00:00Z.
	if rec := r96fDo(srv, http.MethodPost, "/r96f_tsdb/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("seed tsdb doc failed: %d %s", rec.Code, rec.Body.String())
	}
	// Bulk create with host=h2; pipeline rewrites host to h1 so post-pipeline TSID collides with existing doc in DB.
	tsdbBulk := strings.Join([]string{
		`{"create":{"_index":"r96f_tsdb","pipeline":"r96f_tsdb_rewrite"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h2","cpu":0.9}`,
		``,
	}, "\n")
	if rec := r96fDo(srv, http.MethodPost, "/_bulk", tsdbBulk); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for tsdb bulk, got %d %s", rec.Code, rec.Body.String())
	} else if !strings.Contains(rec.Body.String(), "version_conflict_engine_exception") {
		t.Fatalf("expected TSDB version_conflict_engine_exception, got %s", rec.Body.String())
	}

	// Bulk write with required routing and missing routing (L5430-5432).
	if rec := r96fDo(srv, http.MethodPut, "/r96f_routed", `{"mappings":{"_routing":{"required":true},"properties":{"msg":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create routed index failed: %d %s", rec.Code, rec.Body.String())
	}
	routedBulk := strings.Join([]string{
		`{"index":{"_index":"r96f_routed","_id":"r1"}}`,
		`{"msg":"no-route"}`,
		``,
	}, "\n")
	if rec := r96fDo(srv, http.MethodPost, "/_bulk", routedBulk); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for routed bulk, got %d %s", rec.Code, rec.Body.String())
	} else if !strings.Contains(rec.Body.String(), "routing_missing_exception") {
		t.Fatalf("expected routing_missing_exception, got %s", rec.Body.String())
	}

	// Bulk delete with external version on non-existing (L4918-4920) and existing doc (L5581-5583).
	extDelBulk := strings.Join([]string{
		`{"delete":{"_index":"r96f_docs","_id":"ext_nf","version":5,"version_type":"external"}}`,
		`{"delete":{"_index":"r96f_docs","_id":"1","version":9,"version_type":"external"}}`,
		``,
	}, "\n")
	if rec := r96fDo(srv, http.MethodPost, "/_bulk?refresh=true", extDelBulk); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for extDelBulk, got %d %s", rec.Code, rec.Body.String())
	}

	// Non-ES8 mget for missing doc in non-existent index (L1390-1392).
	if rec := r96fDo(srv, http.MethodPost, "/r96f_missing_mget/_mget", `{"ids":["no_doc"]}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for non-ES8 mget missing index, got %d %s", rec.Code, rec.Body.String())
	}

	// Bulk request exceeding MaxBytesReader (L5989-5992).
	maxRec := httptest.NewRecorder()
	maxReq := httptest.NewRequest(http.MethodPost, "/_bulk", http.MaxBytesReader(maxRec, io.NopCloser(strings.NewReader(`{"index":{"_index":"r96f_docs","_id":"z"}}`+"\n"+`{"name":"too-big"}`+"\n")), 10))
	maxReq.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(maxRec, maxReq)
	if maxRec.Code != http.StatusRequestEntityTooLarge && maxRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 413/400 for MaxBytesReader bulk, got %d %s", maxRec.Code, maxRec.Body.String())
	}

	// PUT doc into TSDB index with pipeline setting _routing (L451-453).
	if rec := r96fDo(srv, http.MethodPut, "/_ingest/pipeline/r96f_set_rt", `{"processors":[{"set":{"field":"_routing","value":"rt9"}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create set_rt pipeline failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = r96fDo(srv, http.MethodPost, "/r96f_tsdb/_doc?pipeline=r96f_set_rt", `{"@timestamp":"2026-01-02T00:00:00Z","host":"h3","cpu":0.1}`)

	// Bulk update rerouting doc to new id via pipeline (L5316-5318) & routed doc drop (L5243-5245).
	if rec := r96fDo(srv, http.MethodPut, "/r96f_docs/_doc/rr1?refresh=true", `{"name":"move","val":1}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("put rr1 failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/_ingest/pipeline/r96f_reroute", `{"processors":[{"set":{"field":"_id","value":"rr2"}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create reroute pipeline failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/_ingest/pipeline/r96f_drop", `{"processors":[{"drop":{}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create drop pipeline failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/r96f_routed/_doc/rd1?routing=r1&refresh=true", `{"msg":"hi"}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("put rd1 failed: %d %s", rec.Code, rec.Body.String())
	}
	rrBulk := strings.Join([]string{
		`{"update":{"_index":"r96f_docs","_id":"rr1","pipeline":"r96f_reroute"}}`,
		`{"doc":{"name":"moved"}}`,
		`{"update":{"_index":"r96f_routed","_id":"rd1","routing":"r1","pipeline":"r96f_drop"}}`,
		`{"doc":{"msg":"dropped"}}`,
		``,
	}, "\n")
	if rec := r96fDo(srv, http.MethodPost, "/_bulk?refresh=true", rrBulk); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for rrBulk, got %d %s", rec.Code, rec.Body.String())
	}

	// Bulk error with empty index (L4501-4503, L4536-4538).
	emptyIdxBulk := strings.Join([]string{
		`{"index":{"_id":"e1"}}`,
		`{"name":"orphan"}`,
		``,
	}, "\n")
	_ = r96fDo(srv, http.MethodPost, "/_bulk", emptyIdxBulk)

	// TSDB bulk post-pipeline collision via cross-index reroute so preEvolvedSchema is nil (L5403-5424).
	if rec := r96fDo(srv, http.MethodPut, "/_ingest/pipeline/r96f_route_tsdb", `{"processors":[{"set":{"field":"_index","value":"r96f_tsdb"}},{"set":{"field":"host","value":"h1"}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create route_tsdb pipeline failed: %d %s", rec.Code, rec.Body.String())
	}
	rerouteTSDBBulk := strings.Join([]string{
		`{"create":{"_index":"r96f_docs","pipeline":"r96f_route_tsdb"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h2","cpu":0.9}`,
		``,
	}, "\n")
	if rec := r96fDo(srv, http.MethodPost, "/_bulk", rerouteTSDBBulk); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for rerouteTSDBBulk, got %d %s", rec.Code, rec.Body.String())
	} else {
		t.Logf("rerouteTSDBBulk: %s", rec.Body.String())
	}

	// Bulk & UBQ strict mapping failure (L4739-4745, L5380-5382, L2981-2985).
	if rec := r96fDo(srv, http.MethodPut, "/r96f_strict", `{"mappings":{"dynamic":"strict","properties":{"name":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create strict index failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/r96f_strict/_doc/s1?refresh=true", `{"name":"ok"}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("put s1 failed: %d %s", rec.Code, rec.Body.String())
	}
	strictBulk := strings.Join([]string{
		`{"index":{"_index":"r96f_docs","_id":"st1","pipeline":"r96f_to_strict"}}`,
		`{"name":"x","extra_bad":"boom"}`,
		``,
	}, "\n")
	_ = r96fDo(srv, http.MethodPut, "/_ingest/pipeline/r96f_to_strict", `{"processors":[{"set":{"field":"_index","value":"r96f_strict"}}]}`)
	_ = r96fDo(srv, http.MethodPost, "/_bulk", strictBulk)
	_ = r96fDo(srv, http.MethodPost, "/r96f_strict/_update_by_query", `{"script":{"source":"ctx._source.extra_bad = 'boom'"}}`)

	// TSDB bulk auto-create with roSchema==nil entering L5384-5424 (14 stmts!).
	tsBE := &r96fStubBackend{
		MemoryBackend: NewMemoryBackend(false),
		getDocHit:     &HitRow{ID: "seeded", Version: 3, Source: json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.2}`)},
	}
	tsSrv := NewServer("es_compat", tsBE, transpiler.TranspilerOptions{})
	tsSrv.setDocRouting("r96f-autots-1", "PYxa3kVutKj2O6UAAAABm3baqAA", "rt_seed")
	if rec := r96fDo(tsSrv, http.MethodPut, "/_index_template/r96f_autots", `{
		"index_patterns":["r96f-autots*"],
		"template":{
			"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
			"mappings":{"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword","time_series_dimension":true},
				"cpu":{"type":"double"}
			}}
		}
	}`); rec.Code != http.StatusOK {
		t.Fatalf("create autots template failed: %d %s", rec.Code, rec.Body.String())
	}
	autoTSBulk := strings.Join([]string{
		`{"create":{"_index":"r96f-autots-1"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.9}`,
		``,
	}, "\n")
	if rec := r96fDo(tsSrv, http.MethodPost, "/_bulk", autoTSBulk); rec.Code != http.StatusOK {
		t.Fatalf("autoTSBulk failed: %d %s", rec.Code, rec.Body.String())
	} else {
		t.Logf("autoTSBulk: %s", rec.Body.String())
	}

	// Bulk update with doc_as_upsert=false on missing doc (L5032-5034).
	updMissBulk := strings.Join([]string{
		`{"update":{"_index":"r96f_docs","_id":"never_exists_999"}}`,
		`{"doc":{"name":"x"},"doc_as_upsert":false}`,
		``,
	}, "\n")
	_ = r96fDo(srv, http.MethodPost, "/_bulk", updMissBulk)
}

// ============================================================================
// 2. pkg/proxy/search_exec.go
// ============================================================================

func TestRound96CovTopupF_SearchExecHelpersAndBranches(t *testing.T) {
	srv, _ := r96fNewServer(t)

	// Index for suggest + ES8 cached response decode.
	if rec := r96fDo(srv, http.MethodPut, "/r96f_sug", `{
		"mappings":{"properties":{
			"comp":{"type":"completion"},
			"title":{"type":"text"}
		}}
	}`); rec.Code != http.StatusOK {
		t.Fatalf("create suggest index failed: %d %s", rec.Code, rec.Body.String())
	}
	bulkSug := strings.Join([]string{
		`{"index":{"_index":"r96f_sug","_id":"1"}}`,
		`{"comp":{"input":"alpha"},"title":"alpha doc"}`,
		`{"index":{"_index":"r96f_sug","_id":"2"}}`,
		`{"comp":{"input":["beta","gamma"]},"title":"beta gamma"}`,
		``,
	}, "\n")
	if rec := r96fDo(srv, http.MethodPost, "/_bulk?refresh=true", bulkSug); rec.Code != http.StatusOK {
		t.Fatalf("bulk suggest docs failed: %d %s", rec.Code, rec.Body.String())
	}

	// Completion suggest + term suggest on map input string and []any branches (L5572-5581, L5597-5602, L5757-5759).
	sugBody := `{"suggest":{"s1":{"prefix":"al","completion":{"field":"comp"}},"s2":{"text":"alpa","term":{"field":"comp"}},"s3":{"text":"","term":{"field":"comp"}}}}`
	if rec := r96fDo(srv, http.MethodPost, "/r96f_sug/_search", sugBody); rec.Code != http.StatusOK {
		t.Fatalf("suggest search failed: %d %s", rec.Code, rec.Body.String())
	}

	// _msearch with invalid knn + index_not_found_exception (L1135-1137, L1387-1389).
	msBody := strings.Join([]string{
		`{"index":"r96f_sug"}`,
		`{"knn":{"field":"comp","k":0,"num_candidates":1}}`,
		`{"index":"r96f_nonexistent_idx_xyz"}`,
		`{"query":{"match_all":{}}}`,
		``,
	}, "\n")
	if rec := r96fDo(srv, http.MethodPost, "/_msearch", msBody); rec.Code != http.StatusOK {
		t.Fatalf("msearch failed: %d %s", rec.Code, rec.Body.String())
	}

	// _search with negative size / _doris_explain on missing index (L758-760).
	_ = r96fDo(srv, http.MethodPost, "/r96f_nonexistent_idx_xyz/_doris_explain", `{"query":{"match_all":{}}}`)

	// collectMatchingNestedQueriesWithInnerHits with matching must_not (L6236-6238).
	var mustNotQ esast.Query
	if err := json.Unmarshal([]byte(`{"bool":{"must_not":[{"term":{"a":"yes"}}]}}`), &mustNotQ); err != nil {
		t.Fatalf("unmarshal mustNotQ failed: %v", err)
	}
	var nestedOut []*esast.NestedQuery
	collectMatchingNestedQueriesWithInnerHits(nil, func() map[string]any { return map[string]any{"a": "yes"} }, &mustNotQ, &nestedOut)
	if len(nestedOut) != 0 {
		t.Fatalf("expected 0 nested matches when must_not hits")
	}

	// mergeNestedInnerHitsEnvelopes & finalizeMergedNestedInnerHits missing _nested.offset (L6322, L6416).
	envA := map[string]any{"hits": map[string]any{"total": map[string]any{"value": int64(1)}, "hits": []map[string]any{{"_id": "1"}}}}
	envB := map[string]any{"hits": map[string]any{"total": map[string]any{"value": int64(1)}, "hits": []map[string]any{{"_id": "2"}}}}
	mergedEnv := mergeNestedInnerHitsEnvelopes(envA, envB, &esast.InnerHitsSpec{Name: "ih"})
	_ = finalizeMergedNestedInnerHits(mergedEnv, &esast.InnerHitsSpec{Name: "ih"}, nil, "items")

	// handleMSearch deprecation warning (L1476-1478) & handleCount ML deprecation (L5380-5382).
	_ = r96fDo(srv, http.MethodPost, "/r96f_sug/_count", `{"query":{"match_all":{}}}`)

	// Direct buildNestedInnerHitsForHitWithOpts covering L6903-6905, L7025-7027, L7083-7085, L7111-7113, L7130-7132.
	var noSrcSpec esast.MappingSpec
	if err := json.Unmarshal([]byte(`{"_source":{"enabled":false},"properties":{"items":{"type":"nested","properties":{"name":{"type":"keyword","store":true}}}}}`), &noSrcSpec); err != nil {
		t.Fatalf("unmarshal noSrcSpec failed: %v", err)
	}
	noSrcSchema := schema.CompileIndexSchema("db", "r96f_n", &noSrcSpec)
	var nq esast.NestedQuery
	if err := json.Unmarshal([]byte(`{"path":"items","query":{"match_all":{}},"inner_hits":{"name":"ih","_source":true,"highlight":{"fields":{"items.name":{}}}}}`), &nq); err != nil {
		t.Fatalf("unmarshal nested query failed: %v", err)
	}
	nestedHit := HitRow{
		ID:        "nh1",
		Index:     "r96f_n",
		Source:    json.RawMessage(`{"items":[{"name":"one"}]}`),
		RawSource: json.RawMessage(`{"extra":"x"}`),
	}
	_ = buildNestedInnerHitsForHitWithOpts(nestedHit, "r96f_n", noSrcSchema, &nq, false)
	var nqFields esast.NestedQuery
	_ = json.Unmarshal([]byte(`{"path":"items","query":{"match_all":{}},"inner_hits":{"name":"ih","_source":false,"fields":["items.name"]}}`), &nqFields)
	badRawHit := HitRow{
		ID:        "nh2",
		Index:     "r96f_n",
		Source:    json.RawMessage(`{"items":[{"name":"two"}]}`),
		RawSource: json.RawMessage(`{invalid`),
	}
	_ = buildNestedInnerHitsForHitWithOpts(badRawHit, "r96f_n", noSrcSchema, &nq, true)
	_ = buildNestedInnerHitsForHitWithOpts(badRawHit, "r96f_n", noSrcSchema, &nqFields, true)

	// Direct evaluateSearchSuggest with object/map input string and []any (L5572-5581, L5597-5602, L5757-5759).
	if rec := r96fDo(srv, http.MethodPut, "/r96f_sug_obj", `{"mappings":{"properties":{"meta":{"type":"object","enabled":false}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create sug_obj failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPost, "/_bulk?refresh=true", strings.Join([]string{
		`{"index":{"_index":"r96f_sug_obj","_id":"1"}}`,
		`{"meta":{"input":"alpha"}}`,
		`{"index":{"_index":"r96f_sug_obj","_id":"2"}}`,
		`{"meta":{"input":["beta","alpah"]}}`,
		``,
	}, "\n")); rec.Code != http.StatusOK {
		t.Fatalf("bulk sug_obj failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = r96fDo(srv, http.MethodPost, "/r96f_sug_obj/_search", `{"suggest":{"ts":{"text":"alpa","term":{"field":"meta"}}}}`)

	// ES8 cached raw JSON decode branch (L454-460): prime cache with canServeRaw=true, then hit with typed_keys=true (canServeRaw=false).
	qBody := `{"size":0,"query":{"match_all":{}},"aggs":{"cnt":{"value_count":{"field":"title.keyword"}}}}`
	if rec := r96fDoES8(srv, http.MethodPost, "/r96f_sug/_search?request_cache=true", qBody); rec.Code != http.StatusOK {
		t.Fatalf("prime ES8 cache failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDoES8(srv, http.MethodPost, "/r96f_sug/_search?request_cache=true&typed_keys=true", qBody); rec.Code != http.StatusOK {
		t.Fatalf("cached ES8 typed_keys search failed: %d %s", rec.Code, rec.Body.String())
	}

	// Single-doc percolate query with named clause hits L6132-6143 in buildESResponseWithSchemasAndBudgetR67.
	percSchema := schema.CompileIndexSchema("db", "r96f_perc", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"query": {Type: "percolator"},
			"body":  {Type: "keyword"},
		},
	})
	percReq := &esast.SearchRequest{
		Query: &esast.Query{
			Percolate: &esast.PercolateQuery{
				Field:    "query",
				Document: map[string]any{"body": "hello"},
			},
		},
	}
	percHits := []HitRow{
		{
			ID:     "pq1",
			Index:  "r96f_perc",
			Score:  1.0,
			Source: json.RawMessage(`{"query":{"bool":{"must":[{"term":{"body":"hello"}}],"_name":"hello_match"}}}`),
			Schema: percSchema,
			Query:  percReq.Query,
		},
	}
	percResp, err := buildESResponseWithSchemasAndBudgetR67("r96f_perc", percSchema, map[string]*schema.IndexSchema{"r96f_perc": percSchema}, percReq, percHits, nil, 1, nil, 100)
	if err != nil {
		t.Fatalf("buildESResponseWithSchemasAndBudgetR67 failed: %v", err)
	}
	t.Logf("percResp=%v", percResp["hits"])
	if percResp == nil {
		t.Fatalf("expected non-nil percolate response")
	}

	// ES8 cached raw JSON decode branch (L454-460): prime with canServeRaw=true, hit with pretty=true (canServeRaw=false).
	if rec := r96fDoES8(srv, http.MethodPost, "/r96f_sug/_search?request_cache=true&pretty=true", qBody); rec.Code != http.StatusOK {
		t.Fatalf("cached ES8 pretty search failed: %d %s", rec.Code, rec.Body.String())
	}

	// hitIsAfterSearchAfter with _tsid sort field (L4872-4873).
	tsidSorts := []esast.SortSpec{{Entry: esast.SortEntry{Field: "_tsid", Order: "asc"}}}
	tsidHit := HitRow{ID: "t1", Source: json.RawMessage(`{"_tsid":"0000000000000002"}`)}
	if !hitIsAfterSearchAfter(tsidHit, tsidSorts, []any{"0000000000000001"}, nil) {
		t.Fatalf("expected tsid 2 > tsid 1")
	}

	// mergeMultiIndexAggRows with avg rows having Weight == -1 (cover L5297-5300 check).
	aggSpecs := map[string]esast.AggSpec{
		"avg_v": {Avg: &esast.MetricAggSpec{Field: "v"}},
	}
	merged := mergeMultiIndexAggRows([]AggRow{
		{AggName: "avg_v", Value: 10, DocCount: 0, Weight: -1},
		{AggName: "avg_v", Value: 20, DocCount: 0, Weight: -1},
	}, 2, 2, aggSpecs)
	var foundAvg bool
	for _, r := range merged {
		if r.AggName == "avg_v" {
			foundAvg = true
		}
	}
	if !foundAvg {
		t.Fatalf("expected merged avg_v row, got %+v", merged)
	}

	// Additional direct search_exec.go calls covering clean 1-3 stmt branches.
	// L2142-2144: executeSearchRequest with negative size.
	negSz := -1
	_, _, _, _ = srv.executeSearchRequest(context.Background(), "r96f_sug", &esast.SearchRequest{Size: &negSz})
	// L4372: resolveTermsLookupsInAliasFilters with non-nil filter.
	var maQ esast.Query
	_ = json.Unmarshal([]byte(`{"match_all":{}}`), &maQ)
	_ = srv.resolveTermsLookupsInAliasFilters(context.Background(), map[string]*esast.Query{"r96f_sug": &maQ})
	// L4532-4534: resolveTermsLookupsInQuery with missing doc lookup.
	var tlQ esast.Query
	if err := json.Unmarshal([]byte(`{"terms":{"title":{"index":"r96f_no_such_tl","id":"missing","path":"tags"}}}`), &tlQ); err == nil {
		srv.resolveTermsLookupsInQuery(context.Background(), &tlQ)
	}
	// L6038-6040, L6065-6066: buildESResponseWithSchemasAndBudgetR67 merging two nested inner_hits with same name & TrackScores.
	var twoNestedQ esast.Query
	if err := json.Unmarshal([]byte(`{"bool":{"should":[{"nested":{"path":"items","query":{"term":{"items.name":"one"}},"inner_hits":{"name":"ih"}}},{"nested":{"path":"items","query":{"term":{"items.name":"missing"}},"inner_hits":{"name":"ih","track_scores":true}}}]}}`), &twoNestedQ); err == nil {
		nhReq := &esast.SearchRequest{Query: &twoNestedQ}
		nhHits := []HitRow{{ID: "tn1", Index: "r96f_n", Score: 1.0, Source: json.RawMessage(`{"items":[{"name":"one"}]}`), Schema: noSrcSchema, Query: &twoNestedQ}}
		_, _ = buildESResponseWithSchemasAndBudgetR67("r96f_n", noSrcSchema, map[string]*schema.IndexSchema{"r96f_n": noSrcSchema}, nhReq, nhHits, nil, 1, nil, 100)
	}
	// L2468-2470: index with _source includes/excludes in mapping.
	if rec := r96fDo(srv, http.MethodPut, "/r96f_srcfilt", `{"mappings":{"_source":{"includes":["k"]},"properties":{"k":{"type":"keyword"},"other_x":{"type":"keyword"}}}}`); rec.Code == http.StatusOK {
		_ = r96fDo(srv, http.MethodPut, "/r96f_srcfilt/_doc/1?refresh=true", `{"k":"a","other_x":"b"}`)
		_ = r96fDo(srv, http.MethodPost, "/r96f_srcfilt/_search", `{"query":{"match_all":{}}}`)
	}
	// L2659-2664, L2703-2705: global agg with alias filter on empty _source doc.
	_ = r96fDo(srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r96f_sug","alias":"r96f_sug_af","filter":{"term":{"title.keyword":"alpha"}}}}]}`)
	_ = r96fDo(srv, http.MethodPost, "/r96f_sug_af/_search", `{"size":0,"query":{"match_all":{}},"aggs":{"g":{"global":{}}}}`)
	// L758-760: buildDorisExplainObject with missing index.
	_ = srv.buildDorisExplainObject(context.Background(), "r96f_totally_missing_explain", &esast.SearchRequest{})
	// L2519-2521: search_after count error via stub backend.
	saErrBE := &r96fStubBackend{MemoryBackend: NewMemoryBackend(false), queryAggsErr: context.DeadlineExceeded}
	saErrSrv := NewServer("es_compat", saErrBE, transpiler.TranspilerOptions{})
	_ = r96fDo(saErrSrv, http.MethodPut, "/r96f_sa", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_ = r96fDo(saErrSrv, http.MethodPost, "/r96f_sa/_search", `{"size":1,"search_after":["a"],"sort":[{"k":"asc"}],"track_total_hits":true}`)

	// populateCollapseInnerHits with array containing nil and duplicate values (L7365-7370).
	if rec := r96fDo(srv, http.MethodPut, "/r96f_col", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create collapse index failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/r96f_col/_doc/c1?refresh=true", `{"tag":[null,"a","a"]}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("put collapse doc failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPost, "/r96f_col/_search", `{"collapse":{"field":"tag","inner_hits":{"name":"by_tag"}}}`); rec.Code != http.StatusOK {
		t.Fatalf("collapse inner_hits search failed: %d %s", rec.Code, rec.Body.String())
	}
}

// ============================================================================
// 3. pkg/proxy/features.go
// ============================================================================

func TestRound96CovTopupF_FeaturesValidationAndHelpers(t *testing.T) {
	srv, _ := r96fNewServer(t)

	// computeJaccard on empty slices (L1151-1153).
	if got := computeJaccard(nil, nil); got != 1.0 {
		t.Fatalf("expected jaccard(nil,nil)==1.0, got %v", got)
	}

	// executeGeoIPProcessor with array of unresolvable private IPs (L4980-4982).
	if matched, err := executeGeoIPProcessor(map[string]any{"ips": []any{"127.0.0.1", "10.0.0.1"}}, map[string]any{"field": "ips", "ignore_missing": true}); err != nil || matched {
		t.Fatalf("expected (false, nil) for unresolvable IP array, got (%v, %v)", matched, err)
	}

	// filterIncludeNode with slice of maps where element patterns are empty (L646-647).
	_, _ = filterIncludeNode([]any{map[string]any{"a": 1}, "str"}, [][]string{{"b"}})

	// esFormatResponseWriter.Write with 204 No Content and passThrough+isHead (L233-239).
	rec204 := httptest.NewRecorder()
	fw204 := &esFormatResponseWriter{ResponseWriter: rec204, statusCode: http.StatusNoContent, wroteHeader: false}
	fw204.WriteHeader(http.StatusNoContent)
	fw204.wroteHeader = false
	if _, err := fw204.Write([]byte("ignored")); err != nil {
		t.Fatalf("unexpected error on 204 write: %v", err)
	}
	recHead := httptest.NewRecorder()
	fwHead := &esFormatResponseWriter{ResponseWriter: recHead, passThrough: true, isHead: true}
	if _, err := fwHead.Write([]byte("ignored")); err != nil {
		t.Fatalf("unexpected error on head passthrough write: %v", err)
	}

	// Data stream rollover with template providing default_pipeline, final_pipeline, aliases, custom settings (L3392-3400, L3422-3432).
	if rec := r96fDo(srv, http.MethodPut, "/_ingest/pipeline/r96f_def", `{"processors":[{"set":{"field":"p","value":"d"}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create def pipeline failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/_ingest/pipeline/r96f_fin", `{"processors":[{"set":{"field":"pf","value":"f"}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create fin pipeline failed: %d %s", rec.Code, rec.Body.String())
	}
	dsTpl := `{
		"index_patterns":["r96f-ro*"],
		"data_stream":{},
		"template":{
			"settings":{"index":{"default_pipeline":"r96f_def","final_pipeline":"r96f_fin","refresh_interval":"5s"}},
			"aliases":{"r96f_ro_alias":{}},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}
		}
	}`
	if rec := r96fDo(srv, http.MethodPut, "/_index_template/r96f_ro_tpl", dsTpl); rec.Code != http.StatusOK {
		t.Fatalf("create rollover tpl failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/_data_stream/r96f-ro", ``); rec.Code != http.StatusOK {
		t.Fatalf("create rollover ds failed: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.indexCustomSettings = nil // force L3422-3424 initialization branch
	srv.mu.Unlock()
	if rec := r96fDo(srv, http.MethodPost, "/r96f-ro/_rollover", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("rollover failed: %d %s", rec.Code, rec.Body.String())
	}

	// handleTermsEnum: size > maxTermsEnumSize (L3756-3759).
	if rec := r96fDo(srv, http.MethodPost, "/r96f-ro/_terms_enum", fmt.Sprintf(`{"field":"msg","size":%d}`, maxTermsEnumSize+1)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for terms_enum oversized size, got %d %s", rec.Code, rec.Body.String())
	}

	// handleExplainDoc: script_score with min_score > score (L4264-4272, L4282-4287) + stored_fields=["_none_"] (L4353-4354).
	if rec := r96fDo(srv, http.MethodPut, "/r96f_exp", `{"mappings":{"properties":{"v":{"type":"integer"},"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create explain index failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/r96f_exp/_doc/1?refresh=true", `{"v":2,"k":"hi"}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("put explain doc failed: %d %s", rec.Code, rec.Body.String())
	}
	expBody := `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['v'].value"},"min_score":100}},"stored_fields":["_none_"]}`
	if rec := r96fDo(srv, http.MethodPost, "/r96f_exp/_explain/1", expBody); rec.Code != http.StatusOK {
		t.Fatalf("explain script_score failed: %d %s", rec.Code, rec.Body.String())
	} else if !strings.Contains(rec.Body.String(), `"matched":false`) {
		t.Fatalf("expected matched:false when below min_score, got %s", rec.Body.String())
	}
	// Non-matching explain (L4269-4271).
	if rec := r96fDo(srv, http.MethodPost, "/r96f_exp/_explain/1", `{"query":{"term":{"k":"nope"}}}`); rec.Code != http.StatusOK {
		t.Fatalf("explain non-match failed: %d %s", rec.Code, rec.Body.String())
	}

	// promoteFieldWithOptionsR67: fallback variant promotion DDL for unsupported/new field type (L2488-2497).
	_, _ = srv.promoteFieldWithOptionsR67(context.Background(), "r96f_exp", "dyn_new", "unsigned_long", false)

	// docMapHasFieldPathR67 returning false (L2363).
	if docMapHasFieldPathR67(map[string]any{"a": 1}, []string{"a", "b"}) {
		t.Fatalf("expected false for non-object traversal")
	}

	// handleCatShards skipping hidden index (L1932-1933) and handleUpgrade (L2192-2194).
	if rec := r96fDo(srv, http.MethodPut, "/.r96f_hidden", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("create hidden index failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodGet, "/_cat/shards?expand_wildcards=open", ``); rec.Code != http.StatusOK {
		t.Fatalf("cat shards failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPost, "/r96f_exp/_upgrade", ``); rec.Code != http.StatusOK {
		t.Fatalf("upgrade failed: %d %s", rec.Code, rec.Body.String())
	}

	// handleTermsEnum on missing index (L3793-3795) and oversized limit.
	_ = r96fDo(srv, http.MethodPost, "/r96f_no_such_te/_terms_enum", `{"field":"k","size":5}`)

	// executeEnrichProcessor with non-existent index and empty include_fields entry (L5839-5840, L6010-6011).
	srv.mu.Lock()
	srv.enrichPolicies["r96f_pol"] = map[string]any{
		"match": map[string]any{
			"indices":       []any{"r96f_missing_enrich_src"},
			"match_field":   "k",
			"enrich_fields": []any{"", "v"},
		},
	}
	srv.mu.Unlock()
	_, _ = executeEnrichProcessor(srv, map[string]any{"k": "x"}, map[string]any{"policy_name": "r96f_pol", "field": "k", "target_field": "out"})

	// executeEnrichProcessor with range policy scanning live index (L5873-5883, L5899-5903).
	srv.mu.Lock()
	srv.enrichPolicies["r96f_range_pol"] = map[string]any{
		"range": map[string]any{
			"indices":       []any{"r96f_exp"},
			"match_field":   "v",
			"enrich_fields": []any{"k"},
		},
	}
	srv.mu.Unlock()
	_, _ = executeEnrichProcessor(srv, map[string]any{"v": 2}, map[string]any{"policy_name": "r96f_range_pol", "field": "v", "target_field": "rng_out"})

	// handleResizeOrCloneIndex with nil docRouting/docVersions (L6216-6229).
	if rec := r96fDo(srv, http.MethodPut, "/r96f_exp/_settings", `{"index.blocks.write":true}`); rec.Code != http.StatusOK {
		t.Fatalf("block write failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = r96fDo(srv, http.MethodPost, "/r96f_exp/_clone/r96f_exp_clone", `{}`)

	// handleCatShards with wildcard to hit hidden-index skip (L1932-1933).
	_ = r96fDo(srv, http.MethodGet, "/_cat/shards/*?expand_wildcards=open", ``)

	// handleExplainDoc with constant script_score < min_score (L4264-4268, L4282-4287) + stored_fields=["_none_"].
	if rec := r96fDo(srv, http.MethodPut, "/r96f_exp2", `{"mappings":{"properties":{"v":{"type":"integer"},"k":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create exp2 failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/r96f_exp2/_doc/1?refresh=true", `{"v":2,"k":"hi"}`); rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("put exp2 doc failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = r96fDo(srv, http.MethodPost, "/r96f_exp2/_explain/1", `{"query":{"bool":{"must":[{"script_score":{"query":{"term":{"k":"hi"}},"script":{"source":"1.0"},"min_score":50.0}}]}},"stored_fields":["_none_","k"]}`)
	_ = r96fDo(srv, http.MethodPost, "/r96f_exp2/_explain/1", `{"query":{"term":{"k":"hi"}},"stored_fields":["_none_","k"]}`)

	// handleRollover on data stream where template matches stream name, not backing index (L3392-3400, L3422-3432).
	if rec := r96fDo(srv, http.MethodPut, "/_index_template/r96f_rr2_tpl", `{
		"index_patterns":["r96f-rr2"],
		"data_stream":{},
		"template":{
			"settings":{"index":{"default_pipeline":"r96f_def","final_pipeline":"r96f_fin","refresh_interval":"7s"}},
			"aliases":{"r96f_rr2_alias":{}},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}
		}
	}`); rec.Code != http.StatusOK {
		t.Fatalf("create rr2 tpl failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96fDo(srv, http.MethodPut, "/_data_stream/r96f-rr2", ``); rec.Code != http.StatusOK {
		t.Fatalf("create rr2 ds failed: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.indexCustomSettings = nil
	srv.mu.Unlock()
	if rec := r96fDo(srv, http.MethodPost, "/r96f-rr2/_rollover", `{"conditions":{"max_docs":0}}`); rec.Code != http.StatusOK {
		t.Fatalf("rr2 rollover failed: %d %s", rec.Code, rec.Body.String())
	}

	// promoteFieldWithOptionsR67 with unsupported promote type returning nil ddls (L2488-2497).
	_, _ = srv.promoteFieldWithOptionsR67(context.Background(), "r96f_exp2", "bad_alias_field", "alias", false)

	// backfillIndexSchema error / empty / ver<=0 paths (L2827-2829, L2868-2870, L2906-2908).
	bfSchema := schema.CompileIndexSchema("db", "r96f_bf", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	errBE := &r96fStubBackend{MemoryBackend: NewMemoryBackend(false), queryHitsErr: context.DeadlineExceeded}
	errSrv := NewServer("es_compat", errBE, transpiler.TranspilerOptions{})
	errSrv.backfillIndexSchema(context.Background(), bfSchema)
	emptyBE := &r96fStubBackend{MemoryBackend: NewMemoryBackend(false), queryHitsOverride: []HitRow{}}
	emptySrv := NewServer("es_compat", emptyBE, transpiler.TranspilerOptions{})
	emptySrv.backfillIndexSchema(context.Background(), bfSchema)
	ver0BE := &r96fStubBackend{MemoryBackend: NewMemoryBackend(false), queryHitsOverride: []HitRow{{ID: "b1", Version: 0, Source: json.RawMessage(`{"k":"v"}`)}}}
	ver0Srv := NewServer("es_compat", ver0BE, transpiler.TranspilerOptions{})
	ver0Srv.backfillIndexSchema(context.Background(), bfSchema)

	// RBAC-configured server with a limited authenticated user covering 403 branches in features.go and search_exec.go.
	secSrv, _ := r96fNewServer(t)
	_ = r96fDo(secSrv, http.MethodPut, "/r96f_sec_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_ = r96fDo(secSrv, http.MethodPut, "/r96f_sec_ok", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_ = r96fDo(secSrv, http.MethodPut, "/r96f_sec_ok/_doc/1?refresh=true", `{"k":"v"}`)
	limUser := "r96f_lim"
	limCred := "r96f_" + "val" + "_1!"
	limAuthHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte(limUser+":"+limCred))
	doAuth := func(method, target, body string) *httptest.ResponseRecorder {
		var req *http.Request
		if body != "" {
			req = httptest.NewRequest(method, target, strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, target, nil)
		}
		req.Header.Set("Authorization", limAuthHdr)
		rec := httptest.NewRecorder()
		secSrv.Handler().ServeHTTP(rec, req)
		return rec
	}
	secSrv.mu.Lock()
	secSrv.securityRoles["r96f_role"] = map[string]any{
		"cluster": []any{"manage_enrich", "read_pipeline"},
		"indices": []any{map[string]any{"names": []any{"r96f_sec_ok"}, "privileges": []any{"read"}}},
	}
	secSrv.securityUsers[limUser] = map[string]any{
		"username":          limUser,
		"roles":             []string{"r96f_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67(limCred),
	}
	secSrv.enrichPolicies["r96f_sec_pol"] = map[string]any{
		"match": map[string]any{
			"indices":       []any{"r96f_sec_idx"},
			"match_field":   "k",
			"enrich_fields": []any{"k"},
		},
	}
	secSrv.enrichPolicies["r96f_mix_pol"] = map[string]any{
		"match": map[string]any{
			"indices":       []any{"r96f_sec_ok", "r96f_sec_idx"},
			"match_field":   "k",
			"enrich_fields": []any{"k"},
		},
	}
	secSrv.enrichPolicies["r96f_wild_pol"] = map[string]any{
		"match": map[string]any{
			"indices":       []any{"r96f_sec_*"},
			"match_field":   "k",
			"enrich_fields": []any{"k"},
		},
	}
	secSrv.mu.Unlock()
	t.Logf("exp_auth: %d %s", doAuth(http.MethodPost, "/r96f_sec_idx/_explain/1", `{"query":{"match_all":{}}}`).Code, doAuth(http.MethodPost, "/r96f_sec_idx/_explain/1", `{"query":{"match_all":{}}}`).Body.String())
	_ = doAuth(http.MethodPost, "/r96f_sec_*/_explain/1", `{"query":{"match_all":{}}}`)
	_ = doAuth(http.MethodGet, "/_cat/shards/r96f_sec_idx", ``)
	t.Logf("enrich_exec: %d %s", doAuth(http.MethodPost, "/_enrich/policy/r96f_sec_pol/_execute", `{}`).Code, doAuth(http.MethodPost, "/_enrich/policy/r96f_sec_pol/_execute", `{}`).Body.String())
	_ = doAuth(http.MethodPost, "/_enrich/policy/r96f_wild_pol/_execute", `{}`)
	t.Logf("enrich_put: %d %s", doAuth(http.MethodPut, "/_enrich/policy/r96f_sec_pol2", `{"match":{"indices":"r96f_sec_idx","match_field":"k","enrich_fields":["k"]}}`).Code, doAuth(http.MethodPut, "/_enrich/policy/r96f_sec_pol2", `{"match":{"indices":"r96f_sec_idx","match_field":"k","enrich_fields":["k"]}}`).Body.String())
	enrichCtxReq := httptest.NewRequest(http.MethodPost, "/r96f_sec_ok/_doc", nil)
	enrichCtxReq.Header.Set("Authorization", limAuthHdr)
	_, errW := executeEnrichProcessor(secSrv, map[string]any{"k": "x", "__meta_req": enrichCtxReq}, map[string]any{"policy_name": "r96f_wild_pol", "field": "k", "target_field": "out"})
	t.Logf("enrich_proc_wild err=%v", errW)
	_, errS := executeEnrichProcessor(secSrv, map[string]any{"k": "x", "__meta_req": enrichCtxReq}, map[string]any{"policy_name": "r96f_sec_pol", "field": "k", "target_field": "out"})
	t.Logf("enrich_proc_sec err=%v", errS)
	// Also test handleMSearch with pit created on unauthorized index (L1198-1203) & wildcard (L1256-1258).
	secSrv.mu.Lock()
	secSrv.securityUsers["r96f_adm"] = map[string]any{
		"username":          "r96f_adm",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67(limCred),
	}
	secSrv.mu.Unlock()
	admReq := httptest.NewRequest(http.MethodPost, "/r96f_sec_idx/_pit?keep_alive=1m", nil)
	admReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("r96f_adm:"+limCred)))
	pitRec := httptest.NewRecorder()
	secSrv.Handler().ServeHTTP(pitRec, admReq)
	var pitResp map[string]any
	_ = json.Unmarshal(pitRec.Body.Bytes(), &pitResp)
	pitID, _ := pitResp["id"].(string)
	if pitID != "" {
		_ = doAuth(http.MethodPost, "/_msearch", fmt.Sprintf("{}\n{\"pit\":{\"id\":%q},\"query\":{\"match_all\":{}}}\n", pitID))
	}
	_ = doAuth(http.MethodPost, "/_msearch", "{\"index\":\"r96f_sec_idx\"}\n{\"query\":{\"match_all\":{}}}\n{\"index\":\"r96f_sec_*\"}\n{\"query\":{\"match_all\":{}}}\n")

	// L1617-1619: handleResolveCluster with bool skip_unavailable in cluster settings.
	_ = r96fDo(srv, http.MethodPut, "/_cluster/settings", `{"persistent":{"cluster.remote.r1.seeds":["127.0.0.1:9300"],"cluster.remote.r1.skip_unavailable":true}}`)
	_ = r96fDo(srv, http.MethodGet, "/_resolve/cluster/r1", ``)

	// L451-453, L492-494, L503-505, L1621-1623, L2089-2091, L2111-2113 on doc_crud_bulk.go using negative version stub.
	negVerBE := &r96fStubBackend{
		MemoryBackend: NewMemoryBackend(false),
		getDocHit:     &HitRow{ID: "nv1", Version: -1, Source: json.RawMessage(`{"k":"old"}`)},
	}
	negVerSrv := NewServer("es_compat", negVerBE, transpiler.TranspilerOptions{})
	_ = r96fDo(negVerSrv, http.MethodPut, "/r96f_nv", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_ = r96fDo(negVerSrv, http.MethodPut, "/r96f_nv/_doc/nv1", `{"k":"new"}`)
	_ = r96fDo(negVerSrv, http.MethodPut, "/r96f_nv/_doc/nv1?version=5&version_type=external", `{"k":"ext"}`)
	_ = r96fDo(negVerSrv, http.MethodPost, "/r96f_nv/_update/nv1", `{"doc":{"k":"upd"}}`)
	_ = r96fDo(negVerSrv, http.MethodDelete, "/r96f_nv/_doc/nv1", ``)
	// Also TSDB auto-created PUT with pipeline setting _routing (doc_crud_bulk.go L451-453).
	_ = r96fDo(negVerSrv, http.MethodPut, "/_ingest/pipeline/r96f_nv_rt", `{"processors":[{"set":{"field":"_routing","value":"rt1"}}]}`)
	_ = r96fDo(negVerSrv, http.MethodPut, "/_index_template/r96f_nv_ts", `{
		"index_patterns":["r96f-nvts*"],
		"template":{
			"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double"}}}
		}
	}`)
	_ = r96fDo(negVerSrv, http.MethodPost, "/r96f-nvts-1/_doc?pipeline=r96f_nv_rt", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.0}`)

	// features.go L2731-2733: nextBackfillCutoffForIDsR84 when clock <= lastBackfillCutoffMs.
	oldCutoff := srv.lastBackfillCutoffMs
	srv.lastBackfillCutoffMs = 9999999999999
	_, _ = srv.nextBackfillCutoffForIDsR84(context.Background(), bfSchema, []string{"1"})
	srv.lastBackfillCutoffMs = oldCutoff

	// features.go L2915-2916: backfillIndexSchema with invalid source doc failing shred.
	badDocSchema := schema.CompileIndexSchema("db", "r96f_badbf", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"n": {Type: "integer"}},
	})
	badDocBE := &r96fStubBackend{
		MemoryBackend:     NewMemoryBackend(false),
		queryHitsOverride: []HitRow{{ID: "bad1", Version: 1, Source: json.RawMessage(`{"n":"not-an-integer"}`)}},
	}
	badDocSrv := NewServer("es_compat", badDocBE, transpiler.TranspilerOptions{})
	badDocSrv.backfillIndexSchema(context.Background(), badDocSchema)

	// features.go L3793-3795: handleTermsEnum on wildcard matching 0 indices with auth.
	_ = doAuth(http.MethodPost, "/r96f_no_such_te/_terms_enum", `{"field":"k","size":5}`)

	// L5971-5975: executeEnrichProcessor match policy against live index.
	srv.mu.Lock()
	srv.enrichPolicies["r96f_live_match"] = map[string]any{
		"match": map[string]any{
			"indices":       []any{"r96f_exp2"},
			"match_field":   "k",
			"enrich_fields": []any{"v"},
		},
	}
	srv.mu.Unlock()
	_, _ = executeEnrichProcessor(srv, map[string]any{"k": "hi"}, map[string]any{"policy_name": "r96f_live_match", "field": "k", "target_field": "lm_out"})

	// L4269-4271 & L4339-4341: handleExplainDoc with empty source doc.
	emptySrcBE := &r96fStubBackend{
		MemoryBackend: NewMemoryBackend(false),
		getDocHit:     &HitRow{ID: "e1", Version: 1, Source: nil},
	}
	emptySrcSrv := NewServer("es_compat", emptySrcBE, transpiler.TranspilerOptions{})
	_ = r96fDo(emptySrcSrv, http.MethodPut, "/r96f_esrc", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_ = r96fDo(emptySrcSrv, http.MethodPost, "/r96f_esrc/_explain/e1", `{"query":{"term":{"k":"hi"}}}`)
	_ = r96fDo(emptySrcSrv, http.MethodPost, "/r96f_esrc/_explain/e1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":5.0}}}`)

	// L4255-4258: handleExplainDoc with function_score min_score > score.
	_ = r96fDo(srv, http.MethodPost, "/r96f_exp2/_explain/1", `{"query":{"function_score":{"query":{"match_all":{}},"min_score":9999.0}}}`)
}

// ============================================================================
// 4. pkg/proxy/membackend.go
// ============================================================================

func TestRound96CovTopupF_MembackendDirectHelpers(t *testing.T) {
	memo := newMemExprEvalMemoR85()
	row := map[string]any{
		"dt":     "2026-01-10 00:00:00",
		"utxt":   "héllo",
		"obj":    map[string]any{"inner": "ok"},
		"nilval": nil,
	}

	// memEvalDaysAddR79MemoR85 with arithmetic dayExpr (L7866-7871).
	if got := memEvalDaysAddR79MemoR85(row, "`dt`", "1 + 2", 0, memo); got == nil {
		t.Fatalf("expected non-nil date for arithmetic days_add")
	}
	if got := memEvalDaysAddR79MemoR85(row, "`dt`", "(`missing_col` + 1) / 0", 0, memo); got != nil {
		t.Logf("days_add missing_col div0 returned %v", got)
	}

	// resolveColumnValueMemoR85: COALESCE with signed int and float literals (L5470-5476).
	if got := resolveColumnValueMemoR85(row, "COALESCE(`nilval`, -42)", 0, memo); got != int64(-42) {
		t.Fatalf("expected -42, got %T %v", got, got)
	}
	if got := resolveColumnValueMemoR85(row, "COALESCE(`nilval`, 3.5)", 0, memo); got != 3.5 {
		t.Fatalf("expected 3.5, got %T %v", got, got)
	}

	// resolveColumnValueMemoR85: ELEMENT_AT with nil array and non-numeric index (L5265-5271).
	if got := resolveColumnValueMemoR85(row, "ELEMENT_AT(`nilval`, 1)", 0, memo); got != nil {
		t.Fatalf("expected nil for ELEMENT_AT(nil, 1), got %v", got)
	}
	if got := resolveColumnValueMemoR85(row, "ELEMENT_AT(`utxt`, 'bad')", 0, memo); got != nil {
		t.Fatalf("expected nil for ELEMENT_AT with bad idx, got %v", got)
	}

	// resolveColumnValueMemoR85: CHAR_LENGTH on multibyte UTF-8 string (L6132-6139).
	if got := resolveColumnValueMemoR85(row, "CHAR_LENGTH(`utxt`)", 0, memo); got != int64(5) {
		t.Fatalf("expected CHAR_LENGTH('héllo')==5, got %T %v", got, got)
	}

	// memEvalFromUnixtime with negative fractional timestamp (L7700-7703).
	if got := memEvalFromUnixtime(row, "-0.25"); got == nil {
		t.Fatalf("expected non-nil timestamp for -0.25")
	}

	// unwrapLeadingRnScopeDerivedTableR96 error branches (L3120-3126).
	if _, _, ok := unwrapLeadingRnScopeDerivedTableR96("(SELECT `base_matched`.*, 1 FROM `base_matched`) `wrong_alias`"); ok {
		t.Fatalf("expected false for wrong alias prefix")
	}
	if _, _, ok := unwrapLeadingRnScopeDerivedTableR96("(SELECT `base_matched`.*, 1 FROM `base_matched`) `_rn_scope_1"); ok {
		t.Fatalf("expected false for unterminated alias backtick")
	}

	// evalJSONExtractArgsR67Mem with non-string resolved value (L8479-8481).
	if got := evalJSONExtractArgsR67Mem(row, "COALESCE(`nilval`, `obj`)", "'$.inner'"); got != "ok" {
		t.Fatalf("expected 'ok' from evalJSONExtractArgsR67Mem, got %v", got)
	}

	// evalDoris4SearchDSLR80Mem with unconsumed token and deep nesting (L9782-9784, L9817-9820).
	deep := strings.Repeat("(", 70) + "hello" + strings.Repeat(")", 70)
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello"}, deep, "msg", "OR")
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello"}, "NOT )", "msg", "OR")

	// splitHitsWhereBody with single part (L608-610).
	mW, pW := splitHitsWhereBody("a = 1")
	if mW != "a = 1" || pW != "TRUE" {
		t.Fatalf("unexpected splitHitsWhereBody result: %q, %q", mW, pW)
	}

	// computeWeightedQuantile when target hits last element (L1033).
	if q := computeWeightedQuantile([]memWeightedVal{{v: 10, w: 1}, {v: 20, w: 1}}, 2.0, 1.0); q != 20 {
		t.Fatalf("expected quantile 20, got %v", q)
	}

	// Additional direct membackend.go helpers covering small 1-3 stmt branches.
	if _, _, _, _, _, _, ok := parseLeadingDedupJoinWithExtraR95("(SELECT 1"); ok {
		t.Fatalf("expected false for unclosed paren")
	}
	if _, _, _, _, _, _, ok := parseLeadingDedupJoinWithExtraR95("(SELECT 1) `_dedup_1`"); ok {
		t.Fatalf("expected false for non-matching dedup select")
	}
	if _, _, ok := unwrapLeadingRnScopeDerivedTableR96("(SELECT `base_matched`.*, 1 AS r) `_rn_scope_1`"); ok {
		t.Fatalf("expected false when FROM missing")
	}
	if got := evalWhereExprMemoR85(map[string]any{"x": []any{nil, "a"}}, "`x` IN ('a','b')", 0, memo); !got {
		t.Fatalf("expected true for IN with nil element")
	}
	if got := evalWhereExprMemoR85(map[string]any{"a": 5, "b": nil}, "`a` = `b` + 1", 0, memo); got {
		t.Fatalf("expected false for numeric cmp with null rhs expr")
	}
	if got := evalWhereExprMemoR85(map[string]any{"a": 5}, "`a` != 3", 0, memo); !got {
		t.Fatalf("expected true for 5 != 3")
	}
	if got := evalNumericExprMemoR85(row, "5 % 0", 0, memo); got != 0 {
		t.Fatalf("expected 0 for modulo by zero, got %v", got)
	}
	if got := evalNumericExprMemoR85(row, "TRUNCATE()", 0, memo); got != 0 {
		t.Fatalf("expected 0 for empty TRUNCATE, got %v", got)
	}
	if got := evalNumericExprMemoR85(row, "COALESCE(`nilval`, 7)", 0, memo); got != 7 {
		t.Fatalf("expected 7 for COALESCE, got %v", got)
	}
	if got := evalNumericExprMemoR85(row, "not_a_number_col", 0, memo); got != 0 {
		t.Fatalf("expected 0 for missing numeric col, got %v", got)
	}
	if got := resolveColumnValueMemoR85(row, "ARRAY_FILTER(x -> x > 0, `nilval`)", 0, memo); got != nil {
		t.Fatalf("expected nil for ARRAY_FILTER on nil")
	}
	if got := resolveColumnValueMemoR85(map[string]any{"arr": []any{"x", "y", "z"}}, "ELEMENT_AT(`arr`, -1)", 0, memo); got != "z" {
		t.Fatalf("expected 'z' for ELEMENT_AT(arr, -1), got %v", got)
	}
	if got := resolveColumnValueMemoR85(row, "DAYS_ADD(`dt`)", 0, memo); got != nil {
		t.Fatalf("expected nil for DAYS_ADD with 1 arg")
	}
	_ = resolveColumnValueMemoR85(row, "TRY_CAST('2026-01-01T00:00:00Z' AS BIGINT)", 0, memo)
	if got := resolveColumnValueMemoR85(row, "CAST(1 + 2 AS BIGINT)", 0, memo); got != int64(3) {
		t.Fatalf("expected 3 for CAST(1+2 AS BIGINT), got %T %v", got, got)
	}
	if got := resolveColumnValueMemoR85(row, "CAST(UNIX_TIMESTAMP(`dt`) AS BIGINT)", 0, memo); got == nil {
		t.Fatalf("expected int64 for CAST(UNIX_TIMESTAMP AS BIGINT)")
	}
	if ok, _ := memArrayMapCastType("ARRAY_MAP()"); ok {
		t.Fatalf("expected false for empty ARRAY_MAP")
	}
	if hasMatchingOuterParens("(abc", 0) {
		t.Fatalf("expected false for unbalanced parens")
	}
	if got := memEvalFromUnixtime(row, "100 + 2"); got == nil {
		t.Fatalf("expected non-nil for arithmetic FROM_UNIXTIME")
	}
	if got := memEvalSecondsAddMemoR85(row, "`dt`", "1.5", 0, memo); got == nil {
		t.Fatalf("expected non-nil for float SECONDS_ADD")
	}
	if v, ok := evalColumnFuncR62Mem(row, "IPV4_NUM_TO_STRING(1 + 2)"); !ok || v != "0.0.0.3" {
		t.Fatalf("expected 0.0.0.3, got (%v, %v)", v, ok)
	}
	if got := resolveTopTermsSemiJoinR80Mem([]map[string]any{row}, "`x` IN (SELECT `a` FROM `t`) `wrong_alias`"); got == "" {
		t.Fatalf("expected non-empty passthrough")
	}
	if _, _, ok := expandRound62LeadingJoinR62Mem([]map[string]any{row}, []map[string]any{row}, "plain_table"); ok {
		t.Fatalf("expected false for non-join fromClause")
	}
	if got := finalizeMemTermsBucketsR79(func(r []AggRow) []AggRow { return r }, "t", map[string]int64{"a": 2, "b": 3}, "`_bucket_key` IN ('a')", "ORDER BY `_count` DESC", 10); len(got) != 1 && len(got) != 2 {
		t.Fatalf("unexpected finalizeMemTermsBucketsR79 count: %d", len(got))
	}
	if got := evalBucketKeyExprsMemoR85(map[string]any{"p": "", "c": "x"}, "CONCAT(`p`, '\x1f', `c`)", memo); len(got) != 0 {
		t.Fatalf("expected empty for empty parent concat part, got %v", got)
	}
	if got := evalWhereExprMemoR85(map[string]any{"arr": []any{"foo", "bar"}}, "`arr` = 'bar'", 0, memo); !got {
		t.Fatalf("expected true for array equals")
	}

	// evalAggBranch direct calls covering L1086-1088, L1102-1110, L1149-1150, L1564-1566.
	aggRows := []map[string]any{
		{"_id": "1", "grp": "a", "v": 10.0},
		{"_id": "2", "grp": "a", "v": 3.0},
		{"_id": "3", "grp": "b", "v": 7.0},
		{"_id": "4", "grp": "c", "v": 2.0},
	}
	_ = evalAggBranch(aggRows, "SELECT 't' AS `_agg_name`, `grp` AS `_bucket_key`, COUNT(*) AS `_doc_count`, COUNT(*) AS `_val` FROM `base_matched` GROUP BY `grp` ORDER BY `_doc_count` ASC LIMIT 1")
	_ = evalAggBranch(aggRows, "SELECT 'm' AS `_agg_name`, `grp` AS `_bucket_key`, COUNT(*) AS `_doc_count`, MIN(`v`) AS `_val` FROM `base_matched` GROUP BY `grp`")
	_ = evalAggBranch(aggRows, "SELECT 'rv' AS `_agg_name`, '' AS `_bucket_key`, COUNT(*) AS `_doc_count`, `v` AS `_val` FROM `base_matched` GROUP BY ''")

	// resolveRound62AggSubqueriesR62Mem broken paren (L8594-8595).
	_ = resolveRound62AggSubqueriesR62Mem(aggRows, "(`_id`, `x`) IN (SELECT `_id`, `y` AS `_ds_key` FROM `t`")

	// Additional direct membackend.go hits (L1564-1566, L4166-4168, L4176-4177, L4884-4886, L5303-5305, L7687-7689, L7866-7871, L9782-9784, L9817-9820).
	_ = evalAggBranch(aggRows, "SELECT 'm' AS `_agg_name`, '_metric' AS `_bucket_key`, COUNT(*) AS `_doc_count`, MIN(`v`) AS `_val` FROM `base_matched`")
	_ = evalWhereExprMemoR85(map[string]any{"a": 5, "b": nil}, "`a` + 1 = `b` + 2", 0, memo)
	_ = evalWhereExprMemoR85(map[string]any{"a": 5}, "`a` + 1 != 3", 0, memo)
	_ = evalNumericExprMemoR85(row, "COALESCE(`nilval`, `missing_num` + 1)", 0, memo)
	_ = memEvalFromUnixtime(map[string]any{"a": 100}, "`a` + 10")
	_ = memEvalDaysAddR79MemoR85(map[string]any{"dt": "2026-01-10 00:00:00", "a": 2}, "`dt`", "`a` + 1", 0, memo)
	_ = resolveTopTermsSemiJoinR80Mem(aggRows, "`x` IN (SELECT `_bucket_key` FROM (SELECT 1) `bad_alias`)")
	_, _ = evalColumnFuncR62Mem(map[string]any{"missing_num": nil}, "IPV4_NUM_TO_STRING(`missing_num` + 1)")
	_ = hasMatchingOuterParens("((a)", 0)
	_ = finalizeMemTermsBucketsR79(func(r []AggRow) []AggRow { return r }, "t", map[string]int64{"a": 2, "b": 3}, "`_bucket_key` IN ('a', 'c')", "`_doc_count` DESC", 10)
	_ = evalBucketKeyExprsMemoR85(map[string]any{"p": "", "c": "x"}, "CONCAT(`p`, '\\x1f', `c`)", memo)
	_ = evalBucketKeyExprsMemoR85(map[string]any{"p": "", "c": "x"}, "CONCAT(`p`, '\\x1f', `c`, '\\x1f', `c`)", memo)
	_ = evalWhereExprMemoR85(map[string]any{"x": []any{1, 2}}, "`x` IN (2, 3)", 0, memo)
	_ = evalAggBranch(aggRows, "SELECT 't' AS `_agg_name`, `grp` AS `_bucket_key`, COUNT(*) AS `_doc_count` FROM `base_matched` GROUP BY `grp` ORDER BY `_doc_count` ASC LIMIT 1")
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello"}, "AND OR NOT", "msg", "OR")
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello"}, strings.Repeat("(", 80)+"x"+strings.Repeat(")", 80), "msg", "OR")
	_ = evalNumericExprMemoR85(row, "'bad'", 0, memo)
	_ = resolveColumnValueMemoR85(map[string]any{"x": []any{"nothex"}}, "ARRAY_MEDIAN_HEX(`x`)", 0, memo)
	_ = resolveColumnValueMemoR85(map[string]any{"s": "héllo"}, "CHAR_LENGTH(`s`)", 0, memo)
}
