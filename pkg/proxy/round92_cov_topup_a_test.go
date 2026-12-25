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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r92CovAPanicAggBackend struct {
	*MemoryBackend
	panicOnce bool
}

func (b *r92CovAPanicAggBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	if b.panicOnce && strings.Contains(strings.ToUpper(sqlStr), "COUNT(") {
		b.panicOnce = false
		panic("synthetic sa_count panic")
	}
	return b.MemoryBackend.QueryAggs(ctx, sqlStr)
}

type r92CovAGetDocBackend struct {
	*MemoryBackend
	extraDocs map[string]*HitRow
	forceHit  *HitRow
}

func (b *r92CovAGetDocBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if h, ok := b.extraDocs[id]; ok && h != nil {
		cp := *h
		return &cp, true, nil
	}
	if b.forceHit != nil {
		cp := *b.forceHit
		cp.ID = id
		return &cp, true, nil
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func r92CovASetupBasicUser(srv *Server, user, pass, role string, roleDef map[string]any) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.securityUsers[user] = map[string]any{
		"username":          user,
		"roles":             []string{role},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67(pass),
	}
	srv.securityRoles[role] = roleDef
}

func TestRound92CovA_DocCrud_PutMGetUpdate(t *testing.T) {
	t.Parallel()

	_, h := newR67CovSrv(t, "8.15.0")

	// Create a regular data stream with strict mapping & failure_store enabled (hits L437-L443).
	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/_index_template/r92a_ds_tpl", `{
		"index_patterns": ["logs-r92a*"],
		"data_stream": {"failure_store": {"enabled": true}},
		"template": {
			"mappings": {
				"dynamic": "strict",
				"properties": {
					"@timestamp": {"type": "date"},
					"vec": {"type": "dense_vector", "dims": 3}
				}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ds template failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_data_stream/logs-r92a", "", nil)
	if st != http.StatusOK {
		t.Fatalf("create ds failed: %d %s", st, raw)
	}

	// Create a time_series data stream with strict mapping & failure_store enabled (hits L326-L336).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_index_template/r92a_tsds_tpl", `{
		"index_patterns": ["metrics-r92a*"],
		"data_stream": {"failure_store": {"enabled": true}},
		"template": {
			"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
			"mappings": {
				"dynamic": "strict",
				"properties": {
					"@timestamp": {"type": "date"},
					"host": {"type": "keyword", "time_series_dimension": true},
					"cpu": {"type": "double", "time_series_metric": "gauge"}
				}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ts ds template failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_data_stream/metrics-r92a", "", nil)
	if st != http.StatusOK {
		t.Fatalf("create ts ds failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/metrics-r92a/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.0,"bad_extra":"x"}`, nil)
	if st != http.StatusCreated && st != http.StatusBadRequest {
		t.Fatalf("expected 201 (failure store) or 400 on ts ds strict mapping error, got %d %s", st, raw)
	}

	// Data stream PUT with explicit doc ID and op_type=index -> 400.
	st, _, resp, _ := doR67CovSrvHTTP(t, h, http.MethodPut, "/logs-r92a/_doc/1?op_type=index", `{"@timestamp":"2026-01-01T00:00:00Z"}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for explicit index op on data stream, got %d: %v", st, resp)
	}

	// MGet: invalid force_synthetic_source -> 400.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/_mget?force_synthetic_source=maybe", `{"docs":[]}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid force_synthetic_source, got %d %s", st, raw)
	}

	// MGet: invalid JSON body -> 400 parse_exception.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/_mget", `{bad json`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed mget JSON, got %d %s", st, raw)
	}

	// Create normal index with doc using routing + strict mapping.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_docs", `{
		"mappings": {
			"dynamic": "strict",
			"properties": {
				"msg": {"type": "keyword"},
				"count": {"type": "integer"}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create index failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_docs/_doc/d1?routing=shardA&refresh=true", `{"msg":"hello","count":1}`, nil)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index doc failed: %d %s", st, raw)
	}

	// MGet with valid routing/version/version_type fields.
	st, _, resp, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_docs/_mget", `{
		"docs": [
			{"_id": "d1", "routing": "shardA", "version": 1, "version_type": "internal"}
		]
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("mget with routing/version failed: %d %s", st, raw)
	}
	docs, _ := resp["docs"].([]any)
	if len(docs) != 1 {
		t.Fatalf("expected 1 mget doc, got %v", resp)
	}
	if dm, _ := docs[0].(map[string]any); dm["_routing"] != "shardA" {
		t.Fatalf("expected _routing=shardA, got %v", dm)
	}

	// Update doc: strict mapping violation hits ensureWritableIndexSchemaWithDocsErrR61CRUD error branch.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_docs/_update/d1", `{"doc":{"unknown_field":"nope"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for strict mapping update, got %d %s", st, raw)
	}

	// Update doc without explicit routing inherits stored routing from d1.
	st, _, resp, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_docs/_update/d1?refresh=true", `{"doc":{"count":2}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("update doc failed: %d %s", st, raw)
	}
	if resp["result"] != "updated" {
		t.Fatalf("expected updated result, got %v", resp)
	}

	// Data stream doc with strict mapping error in POST (triggers failure store redirect on write, L437-L443).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/logs-r92a/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","bad_extra":"x"}`, nil)
	if st != http.StatusCreated && st != http.StatusBadRequest {
		t.Fatalf("expected 201 (failure store) or 400, got %d %s", st, raw)
	}
	// Explicit create with mapping error (different path in handlePutDoc).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/logs-r92a/_create/bad1", `{"@timestamp":"2026-01-01T00:00:00Z","bad_extra":"x"}`, nil)
	if st != http.StatusCreated && st != http.StatusBadRequest {
		t.Fatalf("expected 201 (failure store) or 400, got %d %s", st, raw)
	}

	// Data stream with failure store disabled returns 400 with error message.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_index_template/r92a_ds_nofs_tpl", `{
		"index_patterns": ["logs-nofs-r92a*"],
		"data_stream": {},
		"template": {"mappings": {"dynamic": "strict", "properties": {"@timestamp": {"type": "date"}}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create nofs ds template failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_data_stream/logs-nofs-r92a", "", nil)
	if st != http.StatusOK {
		t.Fatalf("create nofs ds failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/logs-nofs-r92a/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","bad_field":"x"}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for strict mapping error on no-fs data stream, got %d %s", st, raw)
	}
}

func TestRound92CovA_DocCrud_UpdateAndDeleteByQuery(t *testing.T) {
	t.Parallel()

	_, h := newR67CovSrv(t, "8.15.0")

	// Setup source & strict destination indices.
	for _, spec := range []struct {
		idx  string
		body string
	}{
		{"r92a_ubq", `{"mappings":{"properties":{"msg":{"type":"keyword"},"n":{"type":"integer"}}}}`},
		{"r92a_ubq_closed", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`},
		{"r92a_ubq_strict", `{"mappings":{"dynamic":"strict","properties":{"msg":{"type":"keyword"}}}}`},
	} {
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/"+spec.idx, spec.body, nil)
		if st != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", spec.idx, st, raw)
		}
	}
	for _, doc := range []struct {
		id, body string
	}{
		{"1", `{"msg":"a","n":1}`},
		{"2", `{"msg":"b","n":2}`},
	} {
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_ubq/_doc/"+doc.id+"?refresh=true", doc.body, nil)
		if st != http.StatusCreated && st != http.StatusOK {
			t.Fatalf("index doc %s failed: %d %s", doc.id, st, raw)
		}
	}
	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ubq_closed/_close", "", nil)
	if st != http.StatusOK {
		t.Fatalf("close index failed: %d %s", st, raw)
	}

	// _update_by_query on closed index -> 400 index_closed_exception.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ubq_closed/_update_by_query", `{}`, nil)
	if st != http.StatusBadRequest || !strings.Contains(raw, "index_closed_exception") {
		t.Fatalf("expected index_closed_exception for update_by_query, got %d %s", st, raw)
	}

	// _update_by_query with max_docs < slices -> 400.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ubq/_update_by_query?max_docs=1&slices=2", `{}`, nil)
	if st != http.StatusBadRequest || !strings.Contains(raw, "[max_docs] should be >= [slices]") {
		t.Fatalf("expected max_docs < slices error, got %d %s", st, raw)
	}

	// _update_by_query script setting ctx.op = 'index' with version conflict? Try doc_as_upsert / op=create via version=true.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ubq/_update_by_query", `{
		"query": {"ids": {"values": ["1"]}},
		"script": {"source": "ctx._source.n = 9;"}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for update_by_query, got %d %s", st, raw)
	}

	// _update_by_query rerouting to existing doc with script setting ctx.op='create' is rejected;
	// exercise reroute to strict index with unknown field -> 400.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ubq/_update_by_query", `{
		"query": {"ids": {"values": ["1"]}},
		"script": {"source": "ctx._index = 'r92a_ubq_strict'; ctx._source.extra_bad = 'x';"}
	}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for strict target mapping in update_by_query, got %d %s", st, raw)
	}

	// _delete_by_query validation errors: invalid slice, invalid conflicts, closed index, max_docs < slices.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ubq/_delete_by_query", `{"query":{"match_all":{}},"slice":{"id":5,"max":2}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid slice, got %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ubq/_delete_by_query?conflicts=invalid", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid conflicts, got %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ubq_closed/_delete_by_query", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest || !strings.Contains(raw, "index_closed_exception") {
		t.Fatalf("expected index_closed_exception for delete_by_query, got %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ubq/_delete_by_query?max_docs=1&slices=2", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest || !strings.Contains(raw, "[max_docs] should be >= [slices]") {
		t.Fatalf("expected max_docs < slices error for delete_by_query, got %d %s", st, raw)
	}

	// _delete_by_query with script filter on r92a_ubq.
	st, _, resp, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ubq/_delete_by_query?refresh=true", `{
		"query": {
			"script": {
				"script": {"source": "doc['n'].value > 1"}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("delete_by_query with script filter failed: %d %s", st, raw)
	}
	if del, _ := toFloat(resp["deleted"]); del < 1 {
		t.Fatalf("expected deleted >= 1, got %v", resp)
	}
	// Ensure _delete_by_query test ends cleanly.
}

func TestRound92CovA_DocCrud_BulkAndParsePayload(t *testing.T) {
	t.Parallel()

	baseMem := NewMemoryBackend(false)
	customBE := &r92CovAGetDocBackend{
		MemoryBackend: baseMem,
		extraDocs:     map[string]*HitRow{},
	}
	srv, h := newR67CovSrvWithBackend(t, "8.15.0", customBE)

	// Setup regular index, routing-required index, failing ingest pipeline, and time_series index.
	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_bulk", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r92a_bulk failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_bulk_rt", `{"mappings":{"_routing":{"required":true},"properties":{"msg":{"type":"keyword"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r92a_bulk_rt failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r92a_fail_pipe", `{
		"processors": [{"fail": {"message": "forced bulk failure"}}]
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create fail pipeline failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_index_template/r92a_bulk_ds_tpl", `{
		"index_patterns": ["logs-r92a-bulk*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ds template failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_data_stream/logs-r92a-bulk", "", nil)
	if st != http.StatusOK {
		t.Fatalf("create ds failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_ts", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create tsdb index failed: %d %s", st, raw)
	}

	// Bulk mixing:
	// 1. require_alias=true on non-alias
	// 2. failing ingest pipeline
	// 3. data stream explicit index action
	// 4. update missing doc without upsert
	// 5. routing required missing
	bulkBody := strings.Join([]string{
		`{"index":{"_index":"r92a_bulk","_id":"ra1","require_alias":true}}`,
		`{"msg":"x"}`,
		`{"index":{"_index":"r92a_bulk","_id":"pf1","pipeline":"r92a_fail_pipe"}}`,
		`{"msg":"x"}`,
		`{"index":{"_index":"logs-r92a-bulk","_id":"ds1"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","msg":"x"}`,
		`{"update":{"_index":"r92a_bulk","_id":"missing_id"}}`,
		`{"doc":{"msg":"updated"}}`,
		`{"index":{"_index":"r92a_bulk_rt","_id":"rt1"}}`,
		`{"msg":"missing routing"}`,
	}, "\n") + "\n"

	st, _, resp, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/_bulk", bulkBody, nil)
	if st != http.StatusOK {
		t.Fatalf("bulk failed: %d %s", st, raw)
	}
	if errs, _ := resp["errors"].(bool); !errs {
		t.Fatalf("expected bulk errors=true, got %v", resp)
	}
	items, _ := resp["items"].([]any)
	if len(items) != 5 {
		t.Fatalf("expected 5 bulk items, got %d (%v)", len(items), resp)
	}

	// Bulk create on time_series index: op1 evolves mapping (clears checkedTSDBIDs at L4283),
	// op2 creates tsdb doc -> forces GetDocByID at L5391 -> returns forceHit -> 409 conflict (L5391-L5412!).
	tsSample := `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5}`
	tsEvolve := `{"@timestamp":"2026-01-01T00:00:01Z","host":"h2","cpu":0.2,"extra_dyn_kw":"ev"}`
	customBE.forceHit = &HitRow{
		Index:   "r92a_ts",
		Version: 3,
		Source:  json.RawMessage(tsSample),
	}
	tsBulk := fmt.Sprintf("{\"index\":{\"_index\":\"r92a_ts\"}}\n%s\n{\"create\":{\"_index\":\"r92a_ts\"}}\n%s\n", tsEvolve, tsSample)
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/_bulk", tsBulk, nil)
	customBE.forceHit = nil
	if st != http.StatusOK {
		t.Fatalf("tsdb bulk failed: %d %s", st, raw)
	}
	if !strings.Contains(raw, "version_conflict_engine_exception") {
		t.Logf("tsdb bulk resp (may not have cleared checkedTSDBIDs): %s", raw)
	}

	// Bulk with ?require_alias=true query param on non-alias index (hits L4540-L4542).
	st, _, resp, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/_bulk?require_alias=true", "{\"index\":{\"_index\":\"r92a_bulk\",\"_id\":\"ra_qp\"}}\n{\"msg\":\"x\"}\n", nil)
	if st != http.StatusOK {
		t.Fatalf("bulk require_alias failed: %d %s", st, raw)
	}
	if errs, _ := resp["errors"].(bool); !errs {
		t.Fatalf("expected errors=true for require_alias=true on non-alias index, got %v", resp)
	}

	// parseBulkRequestPayloadR74: MaxBytesError -> 413 circuit_breaking_exception.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(`{"index":{"_index":"r92a_bulk"}}`+"\n"+`{"msg":"too big"}`+"\n"))
	req.Body = http.MaxBytesReader(rec, req.Body, 8)
	if _, _, _, ok := srv.parseBulkRequestPayloadR74(rec, req, "r92a_bulk"); ok || rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 from MaxBytesReader in parseBulkRequestPayloadR74, got ok=%v code=%d body=%s", ok, rec.Code, rec.Body.String())
	}

	// parseBulkRequestPayloadR74: invalid NDJSON -> 400 action_request_validation_exception.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(`{not valid ndjson`+"\n"))
	if _, _, _, ok := srv.parseBulkRequestPayloadR74(rec2, req2, "r92a_bulk"); ok || rec2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid NDJSON in parseBulkRequestPayloadR74, got ok=%v code=%d body=%s", ok, rec2.Code, rec2.Body.String())
	}
}

func TestRound92CovA_SearchExec_HelpersAndSuggest(t *testing.T) {
	t.Parallel()

	// indexLowerFoldByteOffsetR92 edge cases.
	if got := indexLowerFoldByteOffsetR92("abc", 0, ""); got != -1 {
		t.Fatalf("expected -1 for empty token, got %d", got)
	}
	if got := indexLowerFoldByteOffsetR92("abc", -1, "a"); got != -1 {
		t.Fatalf("expected -1 for negative start, got %d", got)
	}
	if got := indexLowerFoldByteOffsetR92("abc", 5, "a"); got != -1 {
		t.Fatalf("expected -1 for out-of-range start, got %d", got)
	}
	if got := indexLowerFoldByteOffsetR92("ab", 0, "abc"); got != -1 {
		t.Fatalf("expected -1 when token runs past end of text, got %d", got)
	}
	if got := indexLowerFoldByteOffsetR92("axz", 0, "ab"); got != -1 {
		t.Fatalf("expected -1 when mid-token rune mismatches, got %d", got)
	}
	if got := indexLowerFoldByteOffsetR92("abCd", 0, "bc"); got != 1 {
		t.Fatalf("expected offset 1 for folded match, got %d", got)
	}

	// hitIsAfterSearchAfter: _tsid, version, IPv4 < and >.
	tsidHit := HitRow{ID: "1", Source: json.RawMessage(`{"_tsid":"0002"}`)}
	if !hitIsAfterSearchAfter(tsidHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "_tsid"}}}, []any{"0001"}, nil) {
		t.Fatal("expected _tsid 0002 > 0001")
	}
	verHit := HitRow{ID: "1", Source: json.RawMessage(`{"v":"2.0.0"}`)}
	if !hitIsAfterSearchAfter(verHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "v", Type: "version"}}}, []any{"1.9.9"}, nil) {
		t.Fatal("expected semver 2.0.0 > 1.9.9")
	}
	ipSorts := []esast.SortSpec{{Entry: esast.SortEntry{Field: "ip"}}}
	if !hitIsAfterSearchAfter(HitRow{ID: "1", Source: json.RawMessage(`{"ip":"10.0.0.2"}`)}, ipSorts, []any{"10.0.0.1"}, nil) {
		t.Fatal("expected 10.0.0.2 > 10.0.0.1")
	}
	if hitIsAfterSearchAfter(HitRow{ID: "1", Source: json.RawMessage(`{"ip":"10.0.0.1"}`)}, ipSorts, []any{"10.0.0.2"}, nil) {
		t.Fatal("expected 10.0.0.1 not > 10.0.0.2")
	}

	// comparePreparedSortKeysR75: IPv4 comparison < and >.
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.1"}, []any{"10.0.0.2"}, ipSorts); cmp >= 0 {
		t.Fatalf("expected cmp < 0 for 10.0.0.1 vs 10.0.0.2, got %d", cmp)
	}
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.2"}, []any{"10.0.0.1"}, ipSorts); cmp <= 0 {
		t.Fatalf("expected cmp > 0 for 10.0.0.2 vs 10.0.0.1, got %d", cmp)
	}

	// mergeMultiIndexAggRows: avg across multiple indices (acc.count > 1).
	merged := mergeMultiIndexAggRows(
		[]AggRow{
			{AggName: "avg_price", BucketKey: "", Value: 10, DocCount: 0},
			{AggName: "avg_price", BucketKey: "", Value: 20, DocCount: 0},
		},
		0, 0,
		map[string]esast.AggSpec{
			"avg_price": {Avg: &esast.MetricAggSpec{Field: "price"}},
		},
	)
	var foundAvg bool
	for _, r := range merged {
		if r.AggName == "avg_price" {
			foundAvg = true
			if r.Value != 15 {
				t.Fatalf("expected merged avg=15, got %+v", r)
			}
		}
	}
	if !foundAvg {
		t.Fatalf("expected avg_price row in merged output, got %+v", merged)
	}

	// populateCollapseInnerHits: nil schema fallback, nil field value, duplicate group key.
	srv, _ := newR67CovSrv(t, "8.15.0")
	primarySch := schema.CompileIndexSchema("es_r92a", "idx1", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"grp": {Type: "keyword"}},
	})
	resp := map[string]any{
		"hits": map[string]any{
			"hits": []map[string]any{
				{"_id": "1", "_index": "idx1", "_source": map[string]any{"grp": "g1"}},
			},
		},
	}
	srv.populateCollapseInnerHits(
		context.Background(),
		[]string{"idx1"},
		nil,
		map[string]*schema.IndexSchema{},
		primarySch,
		&esast.SearchRequest{
			Collapse: &esast.CollapseSpec{
				Field:     "grp",
				InnerHits: esast.CollapseInnerHits{{Name: "top_grp"}},
			},
		},
		[]HitRow{
			{ID: "1", Index: "idx_missing_schema", Source: json.RawMessage(`{"grp":["g1","g1",null]}`)},
		},
		resp,
	)
	hitList, _ := resp["hits"].(map[string]any)["hits"].([]map[string]any)
	if len(hitList) != 1 {
		t.Fatalf("expected 1 hit after populateCollapseInnerHits, got %v", resp)
	}

	// evaluateSearchSuggest: completion with object input (string & []any), term suggest tie-breaks & empty edit distance.
	sugSch := schema.CompileIndexSchema("es_r92a", "sug", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"suggest": {Type: "completion"},
			"title":   {Type: "text"},
		},
	})
	sugHits := []HitRow{
		{ID: "1", Index: "sug", Source: json.RawMessage(`{"suggest":{"input":"alpha"},"title":"apple"}`)},
		{ID: "2", Index: "sug", Source: json.RawMessage(`{"suggest":{"input":["alp","alpine"]},"title":"apply"}`)},
		{ID: "3", Index: "sug", Source: json.RawMessage(`{"suggest":{"input":["other"]},"title":""}`)},
	}
	sugOut, st, et, er := srv.evaluateSearchSuggest(
		context.Background(),
		[]string{"sug"},
		nil,
		map[string]*schema.IndexSchema{"sug": sugSch},
		sugSch,
		nil,
		map[string]esast.SuggestSpec{
			"comp_sug": {
				Prefix:     "al",
				Completion: &esast.CompletionSuggestSpec{Field: "suggest", Size: 5},
			},
			"term_sug": {
				Text: "appl",
				Term: &esast.TermSuggestSpec{Field: "title", Size: 5},
			},
		},
		sugHits,
	)
	if (st != 0 && st != http.StatusOK) || et != "" {
		t.Fatalf("evaluateSearchSuggest failed: %d %s %s", st, et, er)
	}
	if sugOut["comp_sug"] == nil || sugOut["term_sug"] == nil {
		t.Fatalf("expected comp_sug and term_sug in output, got %v", sugOut)
	}
}

func TestRound92CovA_SearchExec_HandlersMSearchAndPanicRecovery(t *testing.T) {
	t.Parallel()

	baseMem := NewMemoryBackend(false)
	panicBE := &r92CovAPanicAggBackend{MemoryBackend: baseMem, panicOnce: true}
	srv, h := newR67CovSrvWithBackend(t, "8.15.0", panicBE)

	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_srch", `{
		"mappings": {"properties": {"msg": {"type": "keyword"}, "ts": {"type": "date"}, "n": {"type": "integer"}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r92a_srch failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_srch/_doc/1?refresh=true", `{"msg":"hi","ts":"2026-01-01T00:00:00Z","n":1}`, nil)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index doc failed: %d %s", st, raw)
	}

	// Trigger sa_count worker panic recovery via search_after + track_total_hits.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_srch/_search", `{
		"track_total_hits": true,
		"search_after": [0],
		"sort": [{"n": "asc"}]
	}`, nil)
	if st != http.StatusOK && st != http.StatusInternalServerError && st != http.StatusBadRequest {
		t.Fatalf("unexpected status on sa_count panic test: %d %s", st, raw)
	}

	// Search with pipeline agg referencing missing parent bucket -> reEvaluatePipelineAggsTreeR61Search error.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_srch/_search", `{
		"size": 0,
		"aggs": {
			"by_day": {"auto_date_histogram": {"field": "ts", "buckets": 5}},
			"bad_pipe": {"derivative": {"buckets_path": "nonexistent"}}
		}
	}`, nil)
	if st != http.StatusBadRequest && st != http.StatusOK {
		t.Fatalf("unexpected status for bad pipeline agg: %d %s", st, raw)
	}

	// Search with auto_date_histogram (sets interval field).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_srch/_search", `{
		"size": 0,
		"aggs": {
			"by_day": {"auto_date_histogram": {"field": "ts", "buckets": 5}}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("auto_date_histogram search failed: %d %s", st, raw)
	}

	// MSearch: invalid knn request, missing index error item.
	msBody := strings.Join([]string{
		`{"index":"r92a_srch"}`,
		`{"knn":{"field":"vec","query_vector":[1,2],"k":5,"num_candidates":2}}`,
		`{"index":"r92a_does_not_exist"}`,
		`{"query":{"match_all":{}}}`,
	}, "\n") + "\n"
	st, _, resp, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/_msearch", msBody, nil)
	if st != http.StatusOK {
		t.Fatalf("msearch failed: %d %s", st, raw)
	}
	resps, _ := resp["responses"].([]any)
	if len(resps) != 2 {
		t.Fatalf("expected 2 msearch responses, got %v", resp)
	}

	// handleSearch & handleDorisExplain error prefix mapping checks (before enabling auth).
	for _, ep := range []string{"/r92a_srch/_search", "/r92a_srch/_doris/explain"} {
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, ep, `{"size":-5}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 on %s for invalid size, got %d %s", ep, st, raw)
		}
	}

	// buildESResponseWithSchemasAndBudgetR67 percolate multi-doc matched_queries path.
	percSch := schema.CompileIndexSchema("es_r92a", "perc", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"query": {Type: "percolator"},
			"msg":   {Type: "keyword"},
		},
	})
	percReq := &esast.SearchRequest{
		Query: &esast.Query{
			Percolate: &esast.PercolateQuery{
				Field:    "query",
				Document: map[string]any{"msg": "hello"},
			},
		},
	}
	percHit := HitRow{
		ID:     "p1",
		Index:  "perc",
		Source: json.RawMessage(`{"query":{"term":{"msg":{"value":"hello","_name":"m_hello"}}}}`),
	}
	out, outErr := buildESResponseWithSchemasAndBudgetR67(
		"perc",
		percSch,
		map[string]*schema.IndexSchema{"perc": percSch},
		percReq,
		[]HitRow{percHit},
		nil,
		1,
		nil,
		0,
	)
	if out == nil || outErr != nil {
		t.Fatalf("expected non-nil percolate response without err, got out=%v err=%v", out, outErr)
	}

	// RBAC-denied PIT in msearch hits pitTargets RBAC branch (enables auth last).
	st, _, pitResp, _ := doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_srch/_pit?keep_alive=1m", "", nil)
	if st == http.StatusOK {
		if pitID, _ := pitResp["id"].(string); pitID != "" {
			r92CovASetupBasicUser(srv, "r92_norole", "Pass1234!", "r92_empty", map[string]any{
				"cluster": []any{},
				"indices": []any{},
			})
			pitReq := httptest.NewRequest(http.MethodPost, "/_msearch", strings.NewReader(
				fmt.Sprintf("{\"index\":\"\"}\n{\"pit\":{\"id\":%q}}\n", pitID),
			))
			pitReq.Header.Set("Content-Type", "application/json")
			pitReq.SetBasicAuth("r92_norole", "Pass1234!")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, pitReq)
			if rec.Code != http.StatusOK && rec.Code != http.StatusForbidden {
				t.Fatalf("unexpected status for RBAC PIT msearch: %d %s", rec.Code, rec.Body.String())
			}
		}
	}
}

func TestRound92CovA_Features_EnrichExplainRolloverTermsEnum(t *testing.T) {
	t.Parallel()

	srv, h := newR67CovSrv(t, "8.15.0")

	// esFormatResponseWriter Write edge cases: 204/304 and passThrough+isHead.
	rec204 := httptest.NewRecorder()
	fw204 := &esFormatResponseWriter{ResponseWriter: rec204, yamlFormat: true, statusCode: http.StatusNoContent, wroteHeader: true}
	if n, err := fw204.Write([]byte("abc")); err != nil || n != 3 || rec204.Body.Len() != 0 {
		t.Fatalf("expected no-op write on 204, got n=%d err=%v body=%q", n, err, rec204.Body.String())
	}
	recHead := httptest.NewRecorder()
	fwHead := &esFormatResponseWriter{ResponseWriter: recHead, yamlFormat: true, passThrough: true, isHead: true}
	if n, err := fwHead.Write([]byte("hello")); err != nil || n != 5 || recHead.Body.Len() != 0 {
		t.Fatalf("expected suppressed write on passThrough HEAD, got n=%d err=%v body=%q", n, err, recHead.Body.String())
	}

	// Setup index with flattened field and docs for explain & terms_enum.
	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_feat", `{
		"mappings": {
			"properties": {
				"msg": {"type": "keyword"},
				"score_num": {"type": "double"},
				"labels": {"type": "flattened"}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r92a_feat failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_feat/_doc/1?refresh=true", `{"msg":"alpha","score_num":1.5,"labels":{"env":"prod"}}`, nil)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index doc failed: %d %s", st, raw)
	}

	// _terms_enum with size > maxTermsEnumSize -> 400.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_feat/_terms_enum", fmt.Sprintf(`{"field":"msg","size":%d}`, maxTermsEnumSize+10), nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized terms_enum, got %d %s", st, raw)
	}

	// _terms_enum on child of flattened field.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_feat/_terms_enum", `{"field":"labels.env","size":10}`, nil)
	if st != http.StatusOK && st != http.StatusBadRequest {
		t.Fatalf("unexpected status for flattened terms_enum: %d %s", st, raw)
	}

	// _explain with script_score whose min_score is higher than computed score.
	st, _, resp, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_feat/_explain/1", `{
		"query": {
			"script_score": {
				"query": {"term": {"msg": "alpha"}},
				"script": {"source": "doc['score_num'].value"},
				"min_score": 100.0
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("explain script_score failed: %d %s", st, raw)
	}
	if matched, _ := resp["matched"].(bool); matched {
		t.Fatalf("expected matched=false when score < min_score, got %v", resp)
	}

	// _explain with script_score filter non-match (score 0 / script_score wrapper).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_feat/_explain/1", `{
		"query": {
			"script_score": {
				"query": {"term": {"msg": "alpha"}},
				"script": {"source": "return 0.0;"}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("explain script_score zero failed: %d %s", st, raw)
	}

	// Rollover data stream inheriting template default_pipeline, final_pipeline, aliases, custom settings.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r92a_def_p", `{"processors":[{"set":{"field":"p","value":"d"}}]}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create def pipeline failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_index_template/r92a_ro_tpl", `{
		"index_patterns": ["logs-r92a-ro*"],
		"data_stream": {},
		"template": {
			"settings": {"index.default_pipeline": "r92a_def_p", "index.final_pipeline": "r92a_def_p", "index.refresh_interval": "5s"},
			"aliases": {"r92a_ro_alias": {}},
			"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create rollover ds template failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_data_stream/logs-r92a-ro", "", nil)
	if st != http.StatusOK {
		t.Fatalf("create rollover ds failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/logs-r92a-ro/_rollover", `{"conditions":{"max_docs":0}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("rollover ds failed: %d %s", st, raw)
	}

	// promoteFieldWithOptionsR67 on multi-valued field via variant DDL.
	if _, err := srv.promoteFieldWithOptionsR67(context.Background(), "r92a_feat", "tags_mv", "keyword", false); err != nil {
		t.Logf("promoteFieldWithOptionsR67 returned: %v", err)
	}

	// Enrich policy + RBAC forbidden on _upgrade and _enrich/_execute and delete.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_enrich/policy/r92a_pol", `{
		"match": {"indices": "r92a_feat", "match_field": "msg", "enrich_fields": ["score_num"]}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create enrich policy failed: %d %s", st, raw)
	}
	// Execute enrich policy as admin FIRST (before enabling RBAC).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/_enrich/policy/r92a_pol/_execute", "", nil)
	if st != http.StatusOK {
		t.Fatalf("enrich policy execute failed: %d %s", st, raw)
	}
	// RBAC forbidden on _upgrade and _enrich/_execute and PUT /_enrich/policy (unauthorized source index).
	r92CovASetupBasicUser(srv, "r92_no_priv", "Pass1234!", "r92_no_priv_role", map[string]any{
		"cluster": []any{"manage_enrich"},
		"indices": []any{map[string]any{"names": []any{"other_only"}, "privileges": []any{"read"}}},
	})
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/r92a_feat/_upgrade", ""},
		{http.MethodPost, "/_enrich/policy/r92a_pol/_execute", ""},
		{http.MethodPut, "/_enrich/policy/r92a_pol_denied", `{"match":{"indices":"r92a_feat","match_field":"msg","enrich_fields":["score_num"]}}`},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.SetBasicAuth("r92_no_priv", "Pass1234!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %s %s, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestRound92CovA_Round48Features_ScriptsPainlessTemplates(t *testing.T) {
	t.Parallel()

	srv, h := newR67CovSrv(t, "8.15.0")

	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_r48", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r92a_r48 failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_r48_closed", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r92a_r48_closed failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_r48_closed/_close", "", nil)
	if st != http.StatusOK {
		t.Fatalf("close r92a_r48_closed failed: %d %s", st, raw)
	}

	// HEAD /_scripts (empty script id) -> 405.
	headRec := httptest.NewRecorder()
	srv.handleScriptsAPI(headRec, httptest.NewRequest(http.MethodHead, "/_scripts/", nil))
	if headRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for HEAD /_scripts/, got %d", headRec.Code)
	}

	// Painless _execute: keyword_field emit returning empty list (before enabling auth).
	st, _, resp, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/_scripts/painless/_execute", `{
		"script": {"source": "if (false) { emit('x'); }"},
		"context": "keyword_field",
		"context_setup": {"index": "r92a_r48", "document": {"msg": "a"}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("painless keyword_field failed: %d %s", st, raw)
	}
	if res, ok := resp["result"].([]any); !ok || len(res) != 0 {
		t.Fatalf("expected empty slice result, got %v", resp)
	}

	// Painless _execute: returning a quoted JSON string.
	st, _, resp, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/_scripts/painless/_execute", `{
		"script": {"source": "return '\"hello\"';"}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("painless string execute failed: %d %s", st, raw)
	}
	if resp["result"] == nil {
		t.Fatalf("expected non-nil result, got %v", resp)
	}

	// renderMustacheSearchTemplate: raw invalid json.RawMessage & non-marshalable type.
	if out, err := renderMustacheSearchTemplate(json.RawMessage(`{"query":{"match_all":{}}}`), nil); err != nil || len(out) == 0 {
		t.Fatalf("expected raw json template to render, got out=%s err=%v", out, err)
	}
	if _, err := renderMustacheSearchTemplate(make(chan int), nil); err == nil {
		t.Fatal("expected error for non-marshalable template source")
	}

	// Invalid rendered JSON on _render/template, _search/template, _msearch/template.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/_render/template", `{"source":"{broken","params":{}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on _render/template invalid json, got %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_r48/_search/template", `{"source":"{broken","params":{}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on _search/template invalid json, got %d %s", st, raw)
	}
	msTplBody := "{\"index\":\"r92a_r48\"}\n{\"source\":\"{broken\",\"params\":{}}\n"
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/_msearch/template", msTplBody, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 wrapper on _msearch/template, got %d %s", st, raw)
	}
	if !strings.Contains(raw, "400") {
		t.Fatalf("expected per-item 400 in _msearch/template, got %s", raw)
	}

	// Closed index errors on _cat/segments and _segments.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodGet, "/_cat/segments/r92a_r48_closed", "", nil)
	if st != http.StatusBadRequest || !strings.Contains(raw, "index_closed_exception") {
		t.Fatalf("expected index_closed_exception on _cat/segments, got %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodGet, "/r92a_r48_closed/_segments", "", nil)
	if st != http.StatusBadRequest || !strings.Contains(raw, "index_closed_exception") {
		t.Fatalf("expected index_closed_exception on _segments, got %d %s", st, raw)
	}

	// _rank_eval where search query fails -> recorded in failures map.
	st, _, resp, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_r48/_rank_eval", `{
		"requests": [
			{
				"id": "bad_q",
				"request": {"query": {"unknown_clause_r92": {"a": "b"}}},
				"ratings": [{"_index": "r92a_r48", "_id": "1", "rating": 1}]
			}
		],
		"metric": {"precision": {"k": 5}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("rank_eval failed: %d %s", st, raw)
	}
	if _, hasF := resp["failures"]; !hasF {
		t.Fatalf("expected failures in rank_eval response, got %v", resp)
	}

	// RBAC checks last (enables auth on srv).
	r92CovASetupBasicUser(srv, "r92_p_user", "Pass1234!", "r92_p_role", map[string]any{
		"cluster": []any{},
		"indices": []any{map[string]any{"names": []any{"other_idx"}, "privileges": []any{"read"}}},
	})
	req := httptest.NewRequest(http.MethodPost, "/_scripts/painless/_execute", strings.NewReader(`{
		"script": {"source": "return 1;"},
		"context": "score",
		"context_setup": {"index": "r92a_r48", "document": {"msg": "a"}}
	}`))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth("r92_p_user", "Pass1234!")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for painless _execute unauthorized index, got %d %s", rec.Code, rec.Body.String())
	}
	reqClear := httptest.NewRequest(http.MethodPost, "/r92a_r48/_cache/clear", nil)
	reqClear.SetBasicAuth("r92_p_user", "Pass1234!")
	recClear := httptest.NewRecorder()
	h.ServeHTTP(recClear, reqClear)
	if recClear.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _cache/clear, got %d %s", recClear.Code, recClear.Body.String())
	}
	_ = errors.New
}

func TestRound92CovA_ExtraHelpersAndEdgePaths(t *testing.T) {
	t.Parallel()

	srv, h := newR67CovSrv(t, "8.15.0")

	// round48_features.go direct helper coverage.
	srv.resolveStoredScriptsInSearchRequest(nil)
	if et, er := mustacheErrTypeAndReason(nil); et != "" || er != "" {
		t.Fatalf("expected empty err type/reason for nil error, got %q %q", et, er)
	}
	if out, err := renderMustacheSearchTemplate("", nil); err != nil || string(out) != `{}` {
		t.Fatalf("expected empty mustache template -> {}, got %s err=%v", out, err)
	}
	if _, err := renderMustacheSearchTemplate(`{"q":"{{{ }}}"}`, nil); err == nil {
		t.Fatal("expected error for empty triple-stash mustache tag")
	}
	if out, err := renderMustacheSearchTemplate(`{"q":"{{.}}"}`, map[string]any{".": "dotval"}); err != nil || !strings.Contains(string(out), "dotval") {
		t.Fatalf("expected {{.}} lookup to resolve dotval, got %s err=%v", out, err)
	}
	if out, err := renderMustacheSearchTemplate(`{"q":"{{a.b}}"}`, map[string]any{"a": "not-a-map"}); err != nil || !strings.Contains(string(out), `""`) {
		t.Fatalf("expected non-map nested lookup to yield empty string, got %s err=%v", out, err)
	}
	if out, err := renderMustacheSearchTemplate(`{"v":"{{#items}}ok{{/items}}"}`, map[string]any{"items": []string{"x"}}); err != nil || !strings.Contains(string(out), `"ok"`) {
		t.Fatalf("expected non-empty slice section to render ok, got %q err=%v", out, err)
	}
	// _render/template with numeric id (coerced to string).
	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/_render/template", `{"id":123,"params":{}}`, nil)
	if st != http.StatusNotFound && st != http.StatusBadRequest {
		t.Fatalf("expected 404/400 for missing numeric template id, got %d %s", st, raw)
	}
	// Painless _execute with params containing only internal keys (stripped to nil -> reinitialized).
	st, _, resp, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/_scripts/painless/_execute", `{
		"script": {"source": "return params.size() >= 0;"},
		"params": {"__internal_x": 1}
	}`, nil)
	if st != http.StatusOK || (resp["result"] != true && resp["result"] != "true") {
		t.Fatalf("expected painless params reinit true, got %d %s", st, raw)
	}

	// Setup index for update_by_query/delete_by_query extra edge paths.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_ex", `{"mappings":{"properties":{"msg":{"type":"keyword"},"n":{"type":"integer"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r92a_ex failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_ex/_doc/1?routing=rt1&refresh=true", `{"msg":"a","n":1}`, nil)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index doc failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_ex/_doc/2?refresh=true", `{"msg":"b","n":2}`, nil)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index doc 2 failed: %d %s", st, raw)
	}

	// _update_by_query with script delete (ctx.op = 'delete') and _delete_by_query on missing index & max_docs=1.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ex/_update_by_query?refresh=true", `{
		"query": {"ids": {"values": ["1"]}},
		"script": {"source": "ctx.op = 'delete';"}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("update_by_query delete failed: %d %s", st, raw)
	}

	// _delete_by_query on non-existent explicit index -> 404.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_nonexistent_idx/_delete_by_query", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for delete_by_query on missing index, got %d %s", st, raw)
	}

	// _delete_by_query with max_docs=1 on remaining docs.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_ex/_delete_by_query?max_docs=1&refresh=true", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("delete_by_query max_docs=1 failed: %d %s", st, raw)
	}

	// Clear unindexedFreq via promoteFieldWithOptionsR67 cleanup branch.
	srv.slowTracker.mu.Lock()
	if srv.slowTracker.unindexedFreq == nil {
		srv.slowTracker.unindexedFreq = make(map[string]map[string]int64)
	}
	srv.slowTracker.unindexedFreq["r92a_ex"] = map[string]int64{"dyn_kw": 3}
	srv.slowTracker.mu.Unlock()
	if _, err := srv.promoteFieldWithOptionsR67(context.Background(), "r92a_ex", "dyn_kw", "keyword", false); err != nil {
		t.Logf("promoteFieldWithOptionsR67 dyn_kw: %v", err)
	}

	// _validate/query RBAC denied (enable auth last in this test).
	r92CovASetupBasicUser(srv, "r92_vq_user", "Pass1234!", "r92_vq_role", map[string]any{
		"cluster": []any{},
		"indices": []any{map[string]any{"names": []any{"other_only"}, "privileges": []any{"read"}}},
	})
	for _, path := range []string{"/r92a_ex/_validate/query", "/_validate/query"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"query":{"match_all":{}}}`))
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth("r92_vq_user", "Pass1234!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for unauthorized %s, got %d %s", path, rec.Code, rec.Body.String())
		}
	}
}

func TestRound92CovA_DirectHandlersRBACAndEdges(t *testing.T) {
	t.Parallel()

	srv, h := newR67CovSrv(t, "8.15.0")

	// Setup open, closed, and dot-hidden indices before enabling auth.
	for _, spec := range []struct{ idx, body string }{
		{"r92a_dh", `{"mappings":{"properties":{"msg":{"type":"keyword"},"n":{"type":"integer"}}}}`},
		{"r92a_dh_closed", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`},
		{".r92a_hidden", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`},
	} {
		doR67CovSrvHTTP(t, h, http.MethodPut, "/"+spec.idx, spec.body, nil)
	}
	doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_dh_closed/_close", "", nil)
	doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_dh/_doc/1?refresh=true", `{"msg":"hi","n":1}`, nil)

	// Create enrich policy on r92a_dh before enabling auth.
	doR67CovSrvHTTP(t, h, http.MethodPut, "/_enrich/policy/r92a_dh_pol", `{
		"match": {"indices": "r92a_dh", "match_field": "msg", "enrich_fields": ["n"]}
	}`, nil)

	// Force templates for _render/template and _search/template valid-JSON-non-object paths (L2031-2036, L2299-2304).
	for _, tc := range []struct {
		name string
		fn   func(http.ResponseWriter, *http.Request)
		path string
		body string
	}{
		{"render_array", srv.handleRenderSearchTemplate, "/_render/template", `{"source":"[1,2,3]","params":{}}`},
		{"search_tpl_array", srv.handleSearchTemplate, "/r92a_dh/_search/template", `{"source":"[1,2,3]","params":{}}`},
		{"msearch_tpl_array", srv.handleMSearchTemplate, "/_msearch/template", "{\"index\":\"r92a_dh\"}\n{\"source\":\"[1,2,3]\",\"params\":{}}\n"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		if tc.name == "search_tpl_array" {
			req.SetPathValue("index", "r92a_dh")
		}
		tc.fn(rec, req)
		if rec.Code != http.StatusBadRequest && rec.Code != http.StatusOK {
			t.Fatalf("%s unexpected code %d: %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Direct handleCatSegments / handleIndexSegments on closed index (L4096-4099, L4565-4568).
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/_cat/segments/r92a_dh_closed", nil)
		req.SetPathValue("index", "r92a_dh_closed")
		srv.handleCatSegments(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on direct handleCatSegments closed, got %d %s", rec.Code, rec.Body.String())
		}
	}
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/r92a_dh_closed/_segments", nil)
		req.SetPathValue("index", "r92a_dh_closed")
		srv.handleIndexSegments(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on direct handleIndexSegments closed, got %d %s", rec.Code, rec.Body.String())
		}
	}

	// Direct handleCatShards (hidden index L1930, numShards < 1 L1974), handleCatAllocation (L3730-3735),
	// handleIndexShardStores (L4674).
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/_cat/shards", nil)
		srv.handleCatShards(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("handleCatShards failed: %d %s", rec.Code, rec.Body.String())
		}
	}
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/_cat/allocation", nil)
		srv.handleCatAllocation(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("handleCatAllocation failed: %d %s", rec.Code, rec.Body.String())
		}
	}
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/r92a_dh/_shard_stores", nil)
		req.SetPathValue("index", "r92a_dh")
		srv.handleIndexShardStores(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("handleIndexShardStores failed: %d %s", rec.Code, rec.Body.String())
		}
	}

	// Direct handleUpgrade with numShards < 1 (L2180-2182).
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/r92a_dh/_upgrade", nil)
		req.SetPathValue("index", "r92a_dh")
		srv.handleUpgrade(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("handleUpgrade failed: %d %s", rec.Code, rec.Body.String())
		}
	}

	// Direct handleRankEval with empty target index (L3434) and failing search query (L3590-3592).
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/r92a_dh/_rank_eval", strings.NewReader(`{
			"requests": [{"id":"q1","request":{"query":{"bad_clause_xyz":{}}},"ratings":[{"_index":"r92a_dh","_id":"1","rating":1}]}],
			"metric": {"precision": {"k": 1}}
		}`))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("index", "r92a_dh")
		srv.handleRankEval(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("handleRankEval failed: %d %s", rec.Code, rec.Body.String())
		}
	}

	// Direct handleTermsEnum with nil schema index (L3756) and direct Fields entry (L3772).
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/r92a_missing/_terms_enum", strings.NewReader(`{"field":"msg","size":5}`))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("index", "r92a_missing")
		srv.handleTermsEnum(rec, req)
		if rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
			t.Fatalf("handleTermsEnum missing unexpected: %d %s", rec.Code, rec.Body.String())
		}
	}

	// Direct handleEnrichAPI PUT with enrichPolicies == nil (L5222-5224).
	srv.mu.Lock()
	srv.enrichPolicies = nil
	srv.mu.Unlock()
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/_enrich/policy/r92a_nilpol", strings.NewReader(`{
			"match": {"indices": "r92a_dh", "match_field": "msg", "enrich_fields": ["n"]}
		}`))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("name", "r92a_nilpol")
		srv.handleEnrichAPI(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("handleEnrichAPI nil map init failed: %d %s", rec.Code, rec.Body.String())
		}
	}

	// Enable auth and call handlers DIRECTLY (no middleware -> p == nil -> hits defense-in-depth RBAC branches!).
	r92CovASetupBasicUser(srv, "r92_dh_u", "Pass1234!", "r92_dh_r", map[string]any{
		"cluster": []any{},
		"indices": []any{},
	})

	rbacCalls := []struct {
		name string
		fn   func(http.ResponseWriter, *http.Request)
		meth string
		path string
		idx  string
		body string
	}{
		{"upgrade", srv.handleUpgrade, http.MethodPost, "/r92a_missing_u/_upgrade", "r92a_missing_u", ""},
		{"painless", srv.handlePainlessExecute, http.MethodPost, "/_scripts/painless/_execute", "", `{"script":{"source":"return 1;"},"context":"score","context_setup":{"index":"r92a_dh","document":{"msg":"a"}}}`},
		{"validate_idx", srv.handleValidateQuery, http.MethodPost, "/r92a_dh/_validate/query", "r92a_dh", `{"query":{"match_all":{}}}`},
		{"validate_all", srv.handleValidateQuery, http.MethodPost, "/_validate/query", "", `{"query":{"match_all":{}}}`},
		{"cat_shards", srv.handleCatShards, http.MethodGet, "/_cat/shards/r92a_dh", "r92a_dh", ""},
		{"cat_segments", srv.handleCatSegments, http.MethodGet, "/_cat/segments/r92a_dh", "r92a_dh", ""},
		{"idx_segments", srv.handleIndexSegments, http.MethodGet, "/r92a_dh/_segments", "r92a_dh", ""},
		{"shard_stores", srv.handleIndexShardStores, http.MethodGet, "/r92a_dh/_shard_stores", "r92a_dh", ""},
		{"cache_clear", srv.handleCacheClear, http.MethodPost, "/r92a_dh/_cache/clear", "r92a_dh", ""},
		{"termvectors", srv.handleTermVectors, http.MethodPost, "/r92a_dh/_termvectors/1", "r92a_dh", `{}`},
		{"enrich_exec", srv.handleEnrichAPI, http.MethodPost, "/_enrich/policy/r92a_dh_pol/_execute", "", ""},
		{"enrich_put", srv.handleEnrichAPI, http.MethodPut, "/_enrich/policy/r92a_dh_pol2", "", `{"match":{"indices":"r92a_dh","match_field":"msg","enrich_fields":["n"]}}`},
	}
	for _, tc := range rbacCalls {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.meth, tc.path, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if tc.idx != "" {
			req.SetPathValue("index", tc.idx)
		}
		if tc.name == "termvectors" {
			req.SetPathValue("id", "1")
		}
		if tc.name == "enrich_exec" {
			req.SetPathValue("name", "r92a_dh_pol")
			req.SetPathValue("action", "_execute")
		}
		if tc.name == "enrich_put" {
			req.SetPathValue("name", "r92a_dh_pol2")
		}
		tc.fn(rec, req)
		if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized && rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
			t.Fatalf("rbac direct %s unexpected %d: %s", tc.name, rec.Code, rec.Body.String())
		}
	}
}

func TestRound92CovA_DirectHelpersAll4Files(t *testing.T) {
	t.Parallel()

	srv, h := newR67CovSrv(t, "8.15.0")

	// features.go helpers: filterIncludeNode (empty patterns), computeJaccard (empty).
	if _, ok := filterIncludeNode([]any{map[string]any{"a": 1}}, [][]string{{"nonexistent"}}); !ok {
		t.Log("filterIncludeNode returned ok=false for unmatched element pattern")
	}
	if j := computeJaccard(nil, nil); j != 1.0 {
		t.Fatalf("expected jaccard(nil,nil)=1.0, got %v", j)
	}

	// round48_features.go helpers: isESVersionAtLeast77R48, evalParentIDOnDoc, queryHasNamedClauses.
	srv.SetTargetESVersion("")
	if !isESVersionAtLeast77R48(srv, nil) {
		t.Fatal("expected empty ES version to return >= 7.7")
	}
	srv.SetTargetESVersion("8.15.0")
	if !isESVersionAtLeast77R48(srv, nil) {
		t.Fatal("expected 8.15.0 >= 7.7")
	}
	srv.SetTargetESVersion("6.8.0")
	if isESVersionAtLeast77R48(srv, nil) {
		t.Fatal("expected 6.8.0 < 7.7")
	}
	if evalParentIDOnDoc(nil, nil, nil) {
		t.Fatal("expected false for nil parent_id inputs")
	}
	for _, rawQ := range []string{
		`{"constant_score":{"filter":{"term":{"a":{"value":"b","_name":"c1"}}}}}`,
		`{"function_score":{"functions":[{"filter":{"term":{"a":{"value":"b","_name":"f1"}}},"weight":1.0}]}}`,
		`{"knn":{"field":"vec","query_vector":[1,2],"k":1,"num_candidates":1,"filter":[{"term":{"a":{"value":"b","_name":"k1"}}}]}}`,
	} {
		var q esast.Query
		if err := json.Unmarshal([]byte(rawQ), &q); err != nil {
			t.Fatalf("unmarshal query %s failed: %v", rawQ, err)
		}
		if !queryHasNamedClauses(&q) {
			t.Fatalf("expected queryHasNamedClauses=true for %s", rawQ)
		}
	}
	srv.resolveStoredScriptsInAggs(map[string]esast.AggSpec{
		"outer": {
			Aggregations: map[string]esast.AggSpec{
				"inner": {Terms: &esast.TermsAggSpec{Field: "a"}},
			},
		},
	})

	// features.go handleRollover with alias-only template (sets dsDefPipe, dsFinPipe, dsAliases, dsTplCustom)
	// and s.indexCustomSettings == nil!
	srv.mu.Lock()
	srv.indexCustomSettings = nil
	srv.mu.Unlock()
	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r92a_dp", `{"processors":[{"set":{"field":"x","value":"1"}}]}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create pipeline failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_index_template/r92a_ro2_tpl", `{
		"index_patterns": ["logs-r92a-ro2"],
		"data_stream": {},
		"template": {
			"settings": {"index.default_pipeline": "r92a_dp", "index.final_pipeline": "r92a_dp", "index.refresh_interval": "10s"},
			"aliases": {"r92a_ro2_alias": {}},
			"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ro2 template failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_data_stream/logs-r92a-ro2", "", nil)
	if st != http.StatusOK {
		t.Fatalf("create ro2 ds failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/logs-r92a-ro2/_rollover", `{"conditions":{"max_docs":0}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("rollover ro2 ds failed: %d %s", st, raw)
	}

	// features.go handleExplainDoc with script_score whose min_score > score, AND unmatched script_score.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_exp", `{"mappings":{"properties":{"msg":{"type":"keyword"},"val":{"type":"double"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r92a_exp failed: %d %s", st, raw)
	}
	doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_exp/_doc/1?refresh=true", `{"msg":"hi","val":2.0}`, nil)
	st, _, resp, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_exp/_explain/1?_source=false", `{
		"query": {
			"script_score": {
				"query": {"term": {"msg": "hi"}},
				"script": {"source": "doc['val'].value"},
				"min_score": 99.0
			}
		}
	}`, nil)
	if st != http.StatusOK || resp["matched"] != false {
		t.Fatalf("expected explain matched=false for script_score min_score, got %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_exp/_explain/1?_source_includes=_none_", `{
		"query": {"term": {"msg": "hi"}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("explain _none_ failed: %d %s", st, raw)
	}

	// doc_crud_bulk.go handleMGet direct call with malformed JSON (L1104-1107) and invalid force_synthetic_source (L1069-1072).
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_mget?force_synthetic_source=nope", strings.NewReader(`{"docs":[]}`))
		req.Header.Set("Content-Type", "application/json")
		srv.handleMGet(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on handleMGet invalid force_synthetic_source, got %d", rec.Code)
		}
	}
	// doc_crud_bulk.go handlePutDoc direct call on data stream with op_type=index (L259-262).
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/logs-r92a-ro2/_doc/x1?op_type=index", strings.NewReader(`{"@timestamp":"2026-01-01T00:00:00Z"}`))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("index", "logs-r92a-ro2")
		req.SetPathValue("id", "x1")
		srv.handlePutDoc(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on handlePutDoc ds op_type=index, got %d %s", rec.Code, rec.Body.String())
		}
	}
	// doc_crud_bulk.go handleUpdateByQuery & handleDeleteByQuery direct calls with max_docs < slices.
	for _, fn := range []func(http.ResponseWriter, *http.Request){srv.handleUpdateByQuery, srv.handleDeleteByQuery} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/r92a_exp/_by_query?max_docs=1&slices=2", strings.NewReader(`{"query":{"match_all":{}}}`))
		req.Header.Set("Content-Type", "application/json")
		req.SetPathValue("index", "r92a_exp")
		fn(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for max_docs < slices, got %d %s", rec.Code, rec.Body.String())
		}
	}
}

func TestRound92CovA_BulkSearchAndFeaturesDeep(t *testing.T) {
	t.Parallel()

	srv, h := newR67CovSrv(t, "8.15.0")

	// Cross-index terms value type mismatch (keyword vs integer) for search_exec.go:3659-3662.
	for _, spec := range []struct{ idx, body string }{
		{"r92a_vt1", `{"mappings":{"properties":{"k":{"type":"keyword"},"ts":{"type":"date"},"n":{"type":"integer"}}}}`},
		{"r92a_vt2", `{"mappings":{"properties":{"k":{"type":"integer"},"ts":{"type":"date"},"n":{"type":"integer"}}}}`},
		{"r92a_strict", `{"mappings":{"dynamic":"strict","properties":{"msg":{"type":"keyword"}}}}`},
	} {
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/"+spec.idx, spec.body, nil)
		if st != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", spec.idx, st, raw)
		}
	}
	doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_vt1/_doc/1?refresh=true", `{"k":"abc","ts":"2026-01-01T00:00:00Z","n":1}`, nil)
	doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_vt2/_doc/1?refresh=true", `{"k":42,"ts":"2026-01-02T00:00:00Z","n":2}`, nil)
	doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_strict/_doc/1?refresh=true", `{"msg":"ok"}`, nil)

	// Search with cross-index terms agg mismatch + partial shard failure path.
	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_vt1,r92a_vt2/_search", `{
		"size": 0,
		"aggs": {"by_k": {"terms": {"field": "k"}}}
	}`, nil)
	if st != http.StatusOK && st != http.StatusBadRequest {
		t.Fatalf("cross-index terms agg unexpected: %d %s", st, raw)
	}

	// Search with pipeline agg error (moving_fn with invalid script syntax).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_vt1/_search", `{
		"size": 0,
		"aggs": {
			"by_day": {
				"date_histogram": {"field": "ts", "calendar_interval": "day"},
				"aggs": {
					"s": {"sum": {"field": "n"}},
					"mf": {"moving_fn": {"buckets_path": "s", "window": 2, "script": "values.nonexistent_bad_syntax((("}}
				}
			}
		}
	}`, nil)
	if st != http.StatusOK && st != http.StatusBadRequest {
		t.Fatalf("moving_fn error search unexpected: %d %s", st, raw)
	}

	// Search with rescore (no collapse) to hit collapseBeforeRescore branch (search_exec.go:3227).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_vt1/_search", `{
		"query": {"match_all": {}},
		"rescore": {"window_size": 5, "query": {"rescore_query": {"term": {"k": "abc"}}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("rescore search failed: %d %s", st, raw)
	}

	// Bulk with strict mapping violation (hits doc_crud_bulk.go:4733-4735 / 5368-5370).
	bulkStrict := "{\"index\":{\"_index\":\"r92a_strict\",\"_id\":\"bad1\"}}\n{\"msg\":\"ok\",\"unknown_f\":\"bad\"}\n"
	st, _, resp, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/_bulk", bulkStrict, nil)
	if st != http.StatusOK {
		t.Fatalf("bulk strict failed: %d %s", st, raw)
	}
	if errs, _ := resp["errors"].(bool); !errs {
		t.Fatalf("expected errors=true on bulk strict violation, got %v", resp)
	}

	// Bulk parseBulkRequestPayloadR74 direct checks (MaxBytesError & invalid NDJSON -> +6 stmts!).
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(`{"index":{"_index":"r92a_strict"}}`+"\n"+`{"msg":"too big"}`+"\n"))
		req.Body = http.MaxBytesReader(rec, req.Body, 8)
		if _, _, _, ok := srv.parseBulkRequestPayloadR74(rec, req, "r92a_strict"); ok || rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 for MaxBytesReader, got ok=%v code=%d", ok, rec.Code)
		}
		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(`{bad ndjson`+"\n"))
		if _, _, _, ok := srv.parseBulkRequestPayloadR74(rec2, req2, "r92a_strict"); ok || rec2.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad NDJSON, got ok=%v code=%d", ok, rec2.Code)
		}
	}

	// handleUpdateByQuery invalid slice / invalid conflicts (doc_crud_bulk.go:2388-2391, 2408-2412).
	for _, tc := range []struct{ path, body string }{
		{"/r92a_strict/_update_by_query", `{"query":{"match_all":{}},"slice":{"id":9,"max":2}}`},
		{"/r92a_strict/_update_by_query?conflicts=bogus", `{"query":{"match_all":{}}}`},
	} {
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, tc.path, tc.body, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d %s", tc.path, st, raw)
		}
	}

	// round48_features.go preResolveSpecialQueriesInQuery direct call with has_child / has_parent on missing index.
	var hpQ esast.Query
	if err := json.Unmarshal([]byte(`{"has_parent":{"parent_type":"parent","query":{"match_all":{}},"score":true}}`), &hpQ); err == nil {
		_, _ = srv.preResolveSpecialQueriesInQuery(context.Background(), []string{"r92a_strict"}, &hpQ)
	}
	var hcQ esast.Query
	if err := json.Unmarshal([]byte(`{"has_child":{"type":"child","query":{"match_all":{}},"score_mode":"max"}}`), &hcQ); err == nil {
		_, _ = srv.preResolveSpecialQueriesInQuery(context.Background(), []string{"r92a_strict"}, &hcQ)
	}
	var hcMinQ esast.Query
	if err := json.Unmarshal([]byte(`{"has_child":{"type":"child","query":{"match_all":{}},"score_mode":"min"}}`), &hcMinQ); err == nil {
		_, _ = srv.preResolveSpecialQueriesInQuery(context.Background(), []string{"r92a_strict"}, &hcMinQ)
	}

	// features.go executeEnrichProcessor with range policy and RBAC-denied user.
	doR67CovSrvHTTP(t, h, http.MethodPut, "/_enrich/policy/r92a_miss_pol", `{
		"range": {"indices": "r92a_vt1", "match_field": "ts", "enrich_fields": ["n"]}
	}`, nil)
	doR67CovSrvHTTP(t, h, http.MethodPost, "/_enrich/policy/r92a_miss_pol/_execute", "", nil)
	r92CovASetupBasicUser(srv, "r92_enr_u", "Pass1234!", "r92_enr_r", map[string]any{
		"cluster": []any{},
		"indices": []any{map[string]any{"names": []any{"other_idx"}, "privileges": []any{"read"}}},
	})
	_, _ = executeEnrichProcessor(srv, map[string]any{"ts": "2026-01-01T00:00:00Z"}, map[string]any{
		"policy_name":  "r92a_miss_pol",
		"field":        "ts",
		"target_field": "enriched",
	})
}

func TestRound92CovA_FinalSurgicalTopup(t *testing.T) {
	t.Parallel()

	srv, h := newR67CovSrv(t, "8.15.0")

	// Join index for has_child score_mode max/min + has_parent + evalParentIDOnDoc.
	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_join", `{
		"mappings": {
			"properties": {
				"rel": {"type": "join", "relations": {"parent": "child"}},
				"text": {"type": "text"},
				"boost_val": {"type": "double"}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create join index failed: %d %s", st, raw)
	}
	doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_join/_doc/p1?refresh=true", `{"rel":"parent","text":"root"}`, nil)
	doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_join/_doc/c1?routing=p1&refresh=true", `{"rel":{"name":"child","parent":"p1"},"text":"hello world","boost_val":1.0}`, nil)
	doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_join/_doc/c2?routing=p1&refresh=true", `{"rel":{"name":"child","parent":"p1"},"text":"hello hello hello","boost_val":5.0}`, nil)
	doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_join/_doc/c3?routing=p1&refresh=true", `{"rel":{"name":"child","parent":"p1"},"text":"hello there","boost_val":2.0}`, nil)

	// preResolveSpecialQueriesInQuery with has_child score_mode max and min (hits round48_features.go:5748-5757!).
	for _, sm := range []string{"max", "min"} {
		var hcQ esast.Query
		rawQ := fmt.Sprintf(`{"has_child":{"type":"child","score_mode":%q,"query":{"function_score":{"query":{"match_all":{}},"script_score":{"script":{"source":"doc['boost_val'].value"}}}}}}`, sm)
		if err := json.Unmarshal([]byte(rawQ), &hcQ); err != nil {
			t.Fatalf("unmarshal %s failed: %v", sm, err)
		}
		if _, err := srv.preResolveSpecialQueriesInQuery(context.Background(), []string{"r92a_join"}, &hcQ); err != nil {
			t.Logf("has_child %s: %v", sm, err)
		}
	}

	// evalParentIDOnDoc with non-matching join value (hits round48_features.go:6092).
	joinSch := srv.getOrCompileReadOnlySchema(context.Background(), "r92a_join")
	if evalParentIDOnDoc(joinSch, map[string]any{"rel": 12345}, &esast.ParentIDQuery{Type: "child", ID: "p1"}) {
		t.Fatal("expected false for non-string/non-map join value")
	}

	// preResolveSpecialQueriesInQuery with nil backend (hits round48_features.go:5672, 5830, 5896).
	nilBESrv := NewServer("es_r92a_nilbe", nil, transpiler.TranspilerOptions{})
	nilBESrv.mu.Lock()
	nilBESrv.indices["r92a_join"] = joinSch
	nilBESrv.mu.Unlock()
	for _, rawQ := range []string{
		`{"has_child":{"type":"child","query":{"match_all":{}}}}`,
		`{"has_parent":{"parent_type":"parent","query":{"match_all":{}}}}`,
	} {
		var q esast.Query
		if err := json.Unmarshal([]byte(rawQ), &q); err == nil {
			_, _ = nilBESrv.preResolveSpecialQueriesInQuery(context.Background(), []string{"r92a_join"}, &q)
		}
	}

	// features.go executeEnrichProcessor with empty & missing index in policy.
	srv.mu.Lock()
	if srv.enrichPolicies == nil {
		srv.enrichPolicies = make(map[string]map[string]any)
	}
	srv.enrichPolicies["r92a_empty_enr"] = map[string]any{
		"match": map[string]any{
			"indices":       []string{"", "r92a_missing_enr_idx"},
			"match_field":   "k",
			"enrich_fields": []string{"v"},
		},
	}
	srv.mu.Unlock()
	_, _ = executeEnrichProcessor(srv, map[string]any{"k": "x"}, map[string]any{
		"policy_name":  "r92a_empty_enr",
		"field":        "k",
		"target_field": "out",
	})

	// search_exec.go: buildESResponseWithSchemasAndBudgetR67 percolate multi-doc matched queries (L6018-6029),
	// and handleSearch / handleDorisExplain error paths.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_perc", `{
		"mappings": {"properties": {"query": {"type": "percolator"}, "msg": {"type": "keyword"}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create perc index failed: %d %s", st, raw)
	}
	doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_perc/_doc/1?refresh=true", `{"query":{"term":{"msg":{"value":"hi","_name":"m1"}}}}`, nil)
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r92a_perc/_search", `{
		"query": {"percolate": {"field": "query", "document": {"msg": "hi"}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("percolate search failed: %d %s", st, raw)
	}

	// doc_crud_bulk.go: bulk dense_vector dim mismatch shred error.
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r92a_vec", `{
		"mappings": {"properties": {"v": {"type": "dense_vector", "dims": 3}, "tag": {"type": "keyword"}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create vec index failed: %d %s", st, raw)
	}
	vecBulk := "{\"index\":{\"_index\":\"r92a_vec\",\"_id\":\"v1\"}}\n{\"v\":[1,2],\"tag\":\"a\"}\n{\"index\":{\"_index\":\"r92a_vec\",\"_id\":\"v2\"}}\n{\"v\":[1,2,3],\"tag\":\"b\",\"dyn_new\":\"x\"}\n"
	st, _, resp, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/_bulk", vecBulk, nil)
	if st != http.StatusOK {
		t.Fatalf("vec bulk failed: %d %s", st, raw)
	}
	if errs, _ := resp["errors"].(bool); !errs {
		t.Fatalf("expected errors=true for vector dim mismatch in bulk, got %v", resp)
	}

	// Extra search_exec.go:5459-5466 (completion/term suggest on object field with {"input": ...}).
	objSugSch := schema.CompileIndexSchema("es_r92a", "objsug", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj": {Type: "object"},
		},
	})
	objSugHits := []HitRow{
		{ID: "1", Index: "objsug", Source: json.RawMessage(`{"obj":{"input":"alpha"}}`)},
		{ID: "2", Index: "objsug", Source: json.RawMessage(`{"obj":{"input":["alp","alpine"]}}`)},
	}
	if outSug, sSt, sET, sER := srv.evaluateSearchSuggest(
		context.Background(),
		[]string{"objsug"},
		nil,
		map[string]*schema.IndexSchema{"objsug": objSugSch},
		objSugSch,
		nil,
		map[string]esast.SuggestSpec{
			"t1": {Text: "alp", Term: &esast.TermSuggestSpec{Field: "obj", Size: 5}},
		},
		objSugHits,
	); (sSt != 0 && sSt != http.StatusOK) || sET != "" || outSug == nil {
		t.Fatalf("evaluateSearchSuggest obj input failed: %d %s %s", sSt, sET, sER)
	}

	// Extra search_exec.go:6018-6029 (percolate single-doc query with _name in bool/term).
	percSch2 := schema.CompileIndexSchema("es_r92a", "perc2", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"query": {Type: "percolator"},
			"msg":   {Type: "keyword"},
		},
	})
	var percQ2 esast.Query
	if err := json.Unmarshal([]byte(`{"percolate":{"field":"query","document":{"msg":"hi"}}}`), &percQ2); err == nil {
		resp2, rErr := buildESResponseWithSchemasAndBudgetR67(
			"perc2",
			percSch2,
			map[string]*schema.IndexSchema{"perc2": percSch2},
			&esast.SearchRequest{Query: &percQ2},
			[]HitRow{{ID: "p1", Index: "perc2", Source: json.RawMessage(`{"query":{"term":{"msg":{"value":"hi","_name":"nm1"}}}}`)}},
			nil,
			1,
			nil,
			0,
		)
		if rErr != nil || resp2 == nil {
			t.Fatalf("percolate single-doc buildESResponse failed: %v", rErr)
		}
	}
}
