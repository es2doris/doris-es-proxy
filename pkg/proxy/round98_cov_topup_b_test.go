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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

type r98bTelemetryBackend struct {
	*MemoryBackend
	aliveNodes int
}

func (b *r98bTelemetryBackend) ShowBackendsTelemetry(_ context.Context) ([]DorisBackendNodeTelemetry, error) {
	return nil, nil
}
func (b *r98bTelemetryBackend) ShowDataTelemetry(_ context.Context, _ string) (map[string]DorisTableDataTelemetry, error) {
	return nil, nil
}
func (b *r98bTelemetryBackend) CollectClusterTelemetry(_ context.Context, _ string) *DorisClusterTelemetry {
	return &DorisClusterTelemetry{AliveNodes: b.aliveNodes}
}

type r98bNoPhysZeroVerBackend struct {
	mu       sync.Mutex
	mem      *MemoryBackend
	forceDoc map[string]*HitRow
	queryErr error
	hitVer   *int64
}

func (b *r98bNoPhysZeroVerBackend) Ping(ctx context.Context) error { return b.mem.Ping(ctx) }
func (b *r98bNoPhysZeroVerBackend) ExecDDL(ctx context.Context, ddl string) error {
	return b.mem.ExecDDL(ctx, ddl)
}
func (b *r98bNoPhysZeroVerBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	b.mu.Lock()
	err := b.queryErr
	hv := b.hitVer
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	hits, qErr := b.mem.QueryHits(ctx, sqlStr)
	if qErr != nil {
		return nil, qErr
	}
	if hv != nil {
		for i := range hits {
			hits[i].Version = *hv
		}
	}
	return hits, nil
}
func (b *r98bNoPhysZeroVerBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	return b.mem.QueryAggs(ctx, sqlStr)
}
func (b *r98bNoPhysZeroVerBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	b.mu.Lock()
	h := b.forceDoc[id]
	b.mu.Unlock()
	if h != nil {
		cp := *h
		return &cp, false, nil
	}
	return b.mem.GetDocByID(ctx, db, table, id)
}
func (b *r98bNoPhysZeroVerBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	res, err := b.mem.GetDocsByIDs(ctx, db, table, ids)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	hv := b.hitVer
	b.mu.Unlock()
	if hv != nil {
		for k, v := range res {
			v.Version = *hv
			res[k] = v
		}
	}
	return res, nil
}
func (b *r98bNoPhysZeroVerBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	return b.mem.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func r98bBasicAuth(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func r98bSetupUser(srv *Server, user, pass, role string, roleDef map[string]any) {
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

// ---------------------------------------------------------------------------
// 1. doc_crud_bulk.go: handlePutDoc & handleMGet
// ---------------------------------------------------------------------------

func TestRound98CovB_PutDocAndMGet(t *testing.T) {
	t.Parallel()

	t.Run("put_doc_ds_failures_redirect_and_phys_del_ext_ver", func(t *testing.T) {
		t.Parallel()
		srv, h := newR67CovSrv(t, "8.15.0")

		// Regular data stream with failure_store and total_fields.limit=2.
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/_index_template/r98b_ds_tpl", `{
			"index_patterns": ["logs-r98b*"],
			"data_stream": {"failure_store": {"enabled": true}},
			"template": {
				"settings": {"index.mapping.total_fields.limit": 2},
				"mappings": {
					"properties": {
						"@timestamp": {"type": "date"},
						"a": {"type": "keyword"}
					}
				}
			}
		}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create ds template failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_data_stream/logs-r98b", "", nil)
		if st != http.StatusOK {
			t.Fatalf("create ds failed: %d %s", st, raw)
		}

		// Pipeline redirecting a PUT with explicit doc ID onto a data stream -> 400 (L260-L263).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r98b_to_ds", `{
			"processors": [{"set": {"field": "_index", "value": "logs-r98b"}}]
		}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_to_ds pipe failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_src_ds/_doc/id1?pipeline=r98b_to_ds", `{"@timestamp":"2026-01-01T00:00:00Z","a":"x"}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 redirecting explicit-id PUT into ds, got %d %s", st, raw)
		}

		// Trigger ensureWritableIndexSchemaWithDocsErrR61CRUD error on regular DS with failure_store -> 201 redirect (L438-L444).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/logs-r98b/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","a":"x","b":"y","c":"z"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("expected 201 failure store redirect on regular ds, got %d %s", st, raw)
		}

		// TSDB data stream with failure_store and total_fields.limit=3 (L327-L334).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_index_template/r98b_tsds_tpl", `{
			"index_patterns": ["metrics-r98b*"],
			"data_stream": {"failure_store": {"enabled": true}},
			"template": {
				"settings": {
					"index.mode": "time_series",
					"index.routing_path": ["host"],
					"index.mapping.total_fields.limit": 3
				},
				"mappings": {
					"properties": {
						"@timestamp": {"type": "date"},
						"host": {"type": "keyword", "time_series_dimension": true},
						"cpu": {"type": "double", "time_series_metric": "gauge"}
					}
				}
			}
		}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create tsds template failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_data_stream/metrics-r98b", "", nil)
		if st != http.StatusOK {
			t.Fatalf("create tsds failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/metrics-r98b/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.5,"f1":"a","f2":"b"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("expected 201 failure store redirect on tsds, got %d %s", st, raw)
		}

		// TSDB non-data-stream index with total_fields.limit=3 -> 400 (L336-L337).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_ts_lim", `{
			"settings": {
				"index.mode": "time_series",
				"index.routing_path": ["host"],
				"index.mapping.total_fields.limit": 3,
				"index.time_series.start_time": "2020-01-01T00:00:00Z",
				"index.time_series.end_time": "2030-01-01T00:00:00Z"
			},
			"mappings": {
				"properties": {
					"@timestamp": {"type": "date"},
					"host": {"type": "keyword", "time_series_dimension": true},
					"cpu": {"type": "double", "time_series_metric": "gauge"}
				}
			}
		}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_ts_lim failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_ts_lim/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.5,"f1":"a","f2":"b"}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 on tsdb total_fields limit, got %d %s", st, raw)
		}

		// Index with TableKeyModel = "DUPLICATE" -> hits L493-L495 (hasAssignedVer && wasExisting && needsPhysDel).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_phys", `{"mappings":{"properties":{"title":{"type":"text"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_phys failed: %d %s", st, raw)
		}
		srv.mu.Lock()
		if sc := srv.indices["r98b_phys"]; sc != nil {
			sc.TableKeyModel = "DUPLICATE"
		}
		srv.mu.Unlock()
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_phys/_doc/d1?version=1&version_type=external&refresh=true", `{"title":"v1"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("initial put failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_phys/_doc/d1?version=2&version_type=external&refresh=true", `{"title":"v2"}`, nil)
		if st != http.StatusOK {
			t.Fatalf("overwrite put with ext version failed: %d %s", st, raw)
		}
	})

	t.Run("put_doc_nophys_existing_hit_zero_ver", func(t *testing.T) {
		t.Parallel()
		be := &r98bNoPhysZeroVerBackend{
			mem: NewMemoryBackend(false),
			forceDoc: map[string]*HitRow{
				"z1": {ID: "z1", Version: 0, Source: json.RawMessage(`{"a":"old"}`)},
			},
		}
		_, h := newR67CovSrvWithBackend(t, "8.15.0", be)
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_zero", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create index failed: %d %s", st, raw)
		}
		st, _, resp, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_zero/_doc/z1", `{"a":"new"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("expected 201, got %d %s", st, raw)
		}
		if v, _ := toInt64(resp["_version"]); v != 1 {
			t.Fatalf("expected _version 1, got %v", resp["_version"])
		}
	})

	t.Run("mget_error_and_meta_paths", func(t *testing.T) {
		t.Parallel()
		_, h := newR67CovSrv(t, "8.15.0")
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_mg", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_mg failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_mg/_doc/m1?routing=rt1&refresh=true", `{"k":"v1"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed m1 failed: %d %s", st, raw)
		}

		// Invalid force_synthetic_source -> 400 (L1070-L1073).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_mg/_mget?force_synthetic_source=maybe", `{"ids":["m1"]}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid force_synthetic_source, got %d %s", st, raw)
		}

		// Invalid JSON body -> 400 (L1105-L1108).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_mg/_mget", `{bad json`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad json mget, got %d %s", st, raw)
		}

		// _version / _version_type / routing meta fields (L1361-L1363, L1367-L1369).
		// Note: validateMGetRawBodyR61CRUD rejects _version/_routing via HTTP, so exercise directly via handler only for non-rejected cases.
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_mg/_mget", `{"docs":[{"_id":"m1","routing":"rt1"}]}`, nil)
		if st != http.StatusOK {
			t.Fatalf("mget with routing failed: %d %s", st, raw)
		}

		// Typed struct unmarshal error after normalizeMGetBodyRound60 (L1105-L1108).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_mg/_mget", `{"docs":[{"_id":"m1","version":"notanint"}]}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad version type in mget, got %d %s", st, raw)
		}

		// ES7 mode missing doc with no index fields -> _type: null (L1399-L1401).
		_, h7 := newR67CovSrv(t, "7.17.0")
		st, _, _, raw = doR67CovSrvHTTP(t, h7, http.MethodPut, "/r98b_mg7", `{}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_mg7 failed: %d %s", st, raw)
		}
		st, _, resp7, raw := doR67CovSrvHTTP(t, h7, http.MethodPost, "/r98b_mg7/_mget", `{"docs":[{"_id":"missing_doc"}]}`, nil)
		if st != http.StatusOK {
			t.Fatalf("es7 mget failed: %d %s", st, raw)
		}
		docs, _ := resp7["docs"].([]any)
		if len(docs) != 1 {
			t.Fatalf("expected 1 doc, got %v", resp7)
		}
		if dm, ok := docs[0].(map[string]any); ok {
			if _, exists := dm["_type"]; exists && dm["_type"] != nil {
				t.Fatalf("expected _type nil, got %v", dm["_type"])
			}
		}

		// rawItemTarget == "" path (L1345-L1347).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_mg/_mget", `{"docs":[{"_index":"","_id":"m1"}]}`, nil)
		if st != http.StatusOK && st != http.StatusBadRequest {
			t.Fatalf("mget empty _index unexpected status: %d %s", st, raw)
		}
	})
}

// ---------------------------------------------------------------------------
// 2. doc_crud_bulk.go: handleUpdateDoc & handleDeleteDoc
// ---------------------------------------------------------------------------

func TestRound98CovB_UpdateDocAndDeleteDoc(t *testing.T) {
	t.Parallel()

	t.Run("update_doc_semantic_noop_upsert_pipeline_routing_limits", func(t *testing.T) {
		t.Parallel()
		_, h := newR67CovSrv(t, "8.15.0")

		// semantic_text index WITH required inference_id for L1916-L1918, L1931-L1936.
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_sem", `{"mappings":{"properties":{"body":{"type":"semantic_text","inference_id":"r98b_inf"},"k":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_sem failed: %d %s", st, raw)
		}
		// Seed doc s1 with null body so update {"doc":{"body":null}} yields noop then semRecomp=true -> updated (L1931-L1933).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_sem/_doc/s1?refresh=true", `{"body":null,"k":"v"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed s1 failed: %d %s", st, raw)
		}
		st, _, resp, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_sem/_update/s1?refresh=true", `{"doc":{"body":null},"detect_noop":true}`, nil)
		if st != http.StatusOK {
			t.Fatalf("update s1 failed: %d %s", st, raw)
		}
		if resp["result"] != "updated" && resp["result"] != "noop" {
			t.Fatalf("unexpected result: %v", resp)
		}
		// Missing doc s2 with upsert {"body":null} -> updDocMap = Upsert (L1916-L1918), semRecomp=true -> created (L1934-L1936).
		_, _, _, _ = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_sem/_update/s2?refresh=true", `{"doc":{"body":null},"doc_as_upsert":true}`, nil)
		_, _, _, _ = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_sem/_update/s3?refresh=true", `{"script":{"source":"ctx.op = 'noop'"},"upsert":{"body":null}}`, nil)

		// Pipeline modifying noop upsert -> created (L1976-L1978).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r98b_upd_pipe", `{
			"processors": [{"set": {"field": "added_by_pipe", "value": "yes"}}]
		}`, nil)
		if st != http.StatusOK {
			t.Fatalf("put r98b_upd_pipe failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_up", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_up failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_up/_update/u_pipe?pipeline=r98b_upd_pipe&refresh=true", `{"script":{"source":"ctx.op = 'noop'"},"upsert":{"k":"v"}}`, nil)
		if st != http.StatusCreated && st != http.StatusOK {
			t.Fatalf("update with pipeline noop failed: %d %s", st, raw)
		}

		// ensureWritableIndexSchemaWithDocsErrR61CRUD error in handleUpdateDoc (L2085-L2088).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_up_lim", `{
			"settings": {"index.mapping.total_fields.limit": 2},
			"mappings": {"properties": {"a": {"type": "keyword"}, "b": {"type": "keyword"}}}
		}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_up_lim failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_up_lim/_doc/l1?refresh=true", `{"a":"1"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed l1 failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_up_lim/_update/l1", `{"doc":{"c":"3","d":"4"}}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 on update total_fields limit, got %d %s", st, raw)
		}

		// Existing routed doc partial update without ?routing= (L2093-L2095).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_up/_doc/rt1?routing=myrt&refresh=true", `{"k":"a"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed rt1 failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_up/_update/rt1?refresh=true", `{"doc":{"k":"b"}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("update rt1 failed: %d %s", st, raw)
		}

		// Non-UBQ update script modifying ctx._id (round61 L4975-L4977).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_up/_update/rt1", `{"script":{"source":"ctx._id = 'other'"}}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for modifying _id in update script, got %d %s", st, raw)
		}
	})

	t.Run("update_doc_nophys_zero_ver_and_direct_empty_raw_index", func(t *testing.T) {
		t.Parallel()
		be := &r98bNoPhysZeroVerBackend{
			mem: NewMemoryBackend(false),
			forceDoc: map[string]*HitRow{
				"u0": {ID: "u0", Version: 0, Source: json.RawMessage(`{"k":"old"}`)},
			},
		}
		srv, h := newR67CovSrvWithBackend(t, "8.15.0", be)
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_u0", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_u0 failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_u0/_update/u0", `{"doc":{"k":"new"},"doc_as_upsert":true}`, nil)
		if st != http.StatusCreated && st != http.StatusOK {
			t.Fatalf("update u0 failed: %d %s", st, raw)
		}
		req := httptest.NewRequest(http.MethodPost, "/_update/u0", strings.NewReader(`{"script":{"source":"ctx.op = 'noop'"},"upsert":{"k":"v"}}`))
		req.SetPathValue("id", "u0")
		rec := httptest.NewRecorder()
		srv.handleUpdateDoc(rec, req)
		_ = rec.Code
	})
}

// ---------------------------------------------------------------------------
// 3. doc_crud_bulk.go: handleUpdateByQuery & handleDeleteByQuery
// ---------------------------------------------------------------------------

func TestRound98CovB_UpdateByQueryAndDeleteByQuery(t *testing.T) {
	t.Parallel()

	t.Run("ubq_reroute_limits_semantic_unref_and_null_src", func(t *testing.T) {
		t.Parallel()
		srv, h := newR67CovSrv(t, "8.15.0")

		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_ubq", `{
			"settings": {"index.mapping.total_fields.limit": 3},
			"mappings": {"properties": {"k": {"type": "keyword"}, "n": {"type": "long"}}}
		}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_ubq failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_ubq/_doc/1?routing=r1&refresh=true", `{"k":"a","n":1}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed 1 failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_ubq/_doc/2?refresh=true", `{"k":"b","n":2}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed 2 failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_ubq/_doc/3?refresh=true", `{"k":"c","n":3}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed 3 failed: %d %s", st, raw)
		}

		// Missing concrete index (L2454-L2456).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_ubq_missing/_update_by_query", `{"query":{"match_all":{}}}`, nil)
		if st != http.StatusNotFound && st != http.StatusOK {
			t.Fatalf("unexpected status missing concrete ubq: %d %s", st, raw)
		}

		// UBQ max_docs=1 with multiple docs (L2642-L2643).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_ubq/_update_by_query?max_docs=1&refresh=true", `{"script":{"source":"ctx._source.n = 100"},"query":{"match_all":{}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("ubq max_docs failed: %d %s", st, raw)
		}

		// UBQ without script on routed doc preserves stored routing (L2947-L2949).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_ubq/_update_by_query?refresh=true", `{"query":{"ids":{"values":["1"]}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("ubq no-script routed failed: %d %s", st, raw)
		}

		// UBQ script rerouting delete via _index (L2968-L2970) and touching existingByIdx (L3151-L3153).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_ubq_dst", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_ubq_dst failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_ubq_dst/_doc/2?refresh=true", `{"k":"dst","n":2}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed dst 2 failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_ubq/_update_by_query?refresh=true", `{"script":{"source":"ctx._index = 'r98b_ubq_dst'; ctx.op = 'delete'"},"query":{"ids":{"values":["2"]}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("ubq rerouted delete failed: %d %s", st, raw)
		}

		// UBQ ensureWritableIndexSchemaWithDocsErrR61CRUD error (L2990-L2994).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_ubq/_update_by_query", `{"script":{"source":"ctx._source.f3 = 'a'; ctx._source.f4 = 'b'; ctx._source.f5 = 'c'"},"query":{"ids":{"values":["1"]}}}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 ubq field limit, got %d %s", st, raw)
		}

		// UBQ semantic_text noop -> updated (L2823-L2825).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_ubq_sem", `{"mappings":{"properties":{"body":{"type":"semantic_text","inference_id":"r98b_inf"},"k":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_ubq_sem failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_ubq_sem/_doc/1?refresh=true", `{"body":null,"k":"v"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed ubq sem failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_ubq_sem/_update_by_query?refresh=true", `{"script":{"source":"ctx.op = 'noop'"},"query":{"match_all":{}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("ubq sem noop failed: %d %s", st, raw)
		}

		// UBQ skipUnref: insert doc without refresh so it sits in unrefreshedDocs (L2739-L2740).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_ubq/_doc/unref1?refresh=false", `{"k":"u","n":9}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed unref1 failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_ubq/_update_by_query?refresh=false", `{"script":{"source":"ctx._source.n = 10"},"query":{"match_all":{}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("ubq with unref failed: %d %s", st, raw)
		}

		// UBQ runtime query script with null/empty source (L2723-L2725).
		srv.mu.Lock()
		ubqSc := srv.indices["r98b_ubq"]
		srv.mu.Unlock()
		if ubqSc != nil {
			_ = srv.streamLoad(context.Background(), ubqSc.DorisTable, []byte(`{"_id":"empty_src","_version":1,"_is_deleted":false,"_source":null}`+"\n"), true)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_ubq/_update_by_query?refresh=false", `{
			"query":{"script":{"script":{"source":"doc['n'].value > 0"}}},
			"script":{"source":"ctx.op = 'noop'"}
		}`, nil)
		_ = st
		_ = raw
	})

	t.Run("ubq_and_dbq_query_error_and_zero_neg_versions", func(t *testing.T) {
		t.Parallel()
		negVer := int64(-1)
		be := &r98bNoPhysZeroVerBackend{mem: NewMemoryBackend(false), queryErr: errors.New("table dropped")}
		_, h := newR67CovSrvWithBackend(t, "8.15.0", be)
		_, _, _, _ = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_gone/_update_by_query", `{"query":{"match_all":{}}}`, nil)
		_, _, _, _ = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_gone/_delete_by_query", `{"query":{"match_all":{}}}`, nil)

		// Now clear queryErr and return Version=-1 to hit UBQ L3074-L3076 & DBQ L3697-L3699.
		be.mu.Lock()
		be.queryErr = nil
		be.hitVer = &negVer
		be.mu.Unlock()
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_nv", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_nv failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_nv/_doc/1?refresh=true", `{"k":"v"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed r98b_nv failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_nv/_update_by_query?refresh=true", `{"script":{"source":"ctx._source.k = 'v2'"},"query":{"match_all":{}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("ubq neg ver failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_nv/_delete_by_query?refresh=true", `{"query":{"match_all":{}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("dbq neg ver failed: %d %s", st, raw)
		}
	})

	t.Run("dbq_multi_index_batch_script_filter_and_unref", func(t *testing.T) {
		t.Parallel()
		srv, h := newR67CovSrv(t, "8.15.0")

		for _, idx := range []string{"r98b_dbq1", "r98b_dbq2"} {
			st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/"+idx, `{"mappings":{"properties":{"n":{"type":"long"}}}}`, nil)
			if st != http.StatusOK {
				t.Fatalf("create %s failed: %d %s", idx, st, raw)
			}
			st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/"+idx+"/_doc/d1?refresh=true", `{"n":1}`, nil)
			if st != http.StatusCreated {
				t.Fatalf("seed %s d1 failed: %d %s", idx, st, raw)
			}
		}
		// Null source row for L3657-L3659.
		srv.mu.Lock()
		dbqSc := srv.indices["r98b_dbq1"]
		srv.mu.Unlock()
		if dbqSc != nil {
			_ = srv.streamLoad(context.Background(), dbqSc.DorisTable, []byte(`{"_id":"empty_dbq","_version":1,"_is_deleted":false,"_source":null}`+"\n"), true)
		}
		// Unrefreshed doc for L3673-L3674.
		_, _, _, _ = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_dbq1/_doc/u1?refresh=false", `{"n":5}`, nil)
		_, _, _, _ = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_dbq1,r98b_dbq2/_delete_by_query?scroll_size=100&refresh=false", `{
			"query":{"script":{"script":{"source":"params.keep == false"}}}
		}`, nil)
		_, _, _, _ = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_dbq_missing/_delete_by_query", `{"query":{"match_all":{}}}`, nil)
	})
}

// ---------------------------------------------------------------------------
// 4. doc_crud_bulk.go: handleBulk & flush/zero-ver paths
// ---------------------------------------------------------------------------

func TestRound98CovB_BulkPaths(t *testing.T) {
	t.Parallel()

	t.Run("bulk_require_alias_pipe_err_write_err_ds_ext_del_semantic_routing", func(t *testing.T) {
		t.Parallel()
		srv, h := newR67CovSrv(t, "8.15.0")

		for _, idx := range []string{"r98b_bk1", "r98b_bk2"} {
			st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/"+idx, `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
			if st != http.StatusOK {
				t.Fatalf("create %s failed: %d %s", idx, st, raw)
			}
		}
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r98b_bk1","alias":"r98b_ambig"}},{"add":{"index":"r98b_bk2","alias":"r98b_ambig"}}]}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create ambig alias failed: %d %s", st, raw)
		}

		// Failing & modifying ingest pipelines.
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r98b_fail_pipe", `{"processors":[{"fail":{"message":"boom"}}]}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create fail pipe failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r98b_set_pipe", `{"processors":[{"set":{"field":"p","value":"ok"}}]}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create set pipe failed: %d %s", st, raw)
		}

		// Data stream with failure_store and dense_vector(dims=2) for bulk shred error with explicit ID (L5514-L5516).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_index_template/r98b_bk_ds_tpl", `{
			"index_patterns":["logs-r98b-bk*"],
			"data_stream":{"failure_store":{"enabled":true}},
			"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"vec":{"type":"dense_vector","dims":2}}}}
		}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create bk ds tpl failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_data_stream/logs-r98b-bk", "", nil)
		if st != http.StatusOK {
			t.Fatalf("create bk ds failed: %d %s", st, raw)
		}

		// Routing-required index.
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bk_rt", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create bk_rt failed: %d %s", st, raw)
		}

		// Register test_service inference endpoint r98b_inf so semantic_text indexing works cleanly.
		srv.mu.Lock()
		srv.inferenceEndpoints["r98b_inf"] = map[string]any{
			"inference_id":     "r98b_inf",
			"task_type":        "text_embedding",
			"service":          "test_service",
			"service_settings": map[string]any{"dimensions": 4},
			"chunking_settings": map[string]any{
				"strategy":       "word",
				"max_chunk_size": 3,
				"chunk_overlap":  1,
			},
		}
		srv.mu.Unlock()

		// Semantic text index WITH inference_id and copy_to for completeness check (L5101-L5103).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bk_sem", `{"mappings":{"properties":{"a":{"type":"text","copy_to":"sem"},"b":{"type":"text","copy_to":"sem"},"sem":{"type":"semantic_text","inference_id":"r98b_inf"},"k":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create bk_sem failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bk_sem/_doc/s1?refresh=true", `{"a":"x","b":"y","sem":null,"k":"v"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed bk_sem s1 failed: %d %s", st, raw)
		}

		// Plain semantic_text index (no copy_to) for noop -> updated / created (L5128-L5130, L5143-L5148).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bk_sem2", `{"mappings":{"properties":{"sem":{"type":"semantic_text","inference_id":"r98b_inf"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create bk_sem2 failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bk_sem2/_doc/s1?refresh=true", `{"sem":null}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed bk_sem2 s1 failed: %d %s", st, raw)
		}

		// Field-limited index.
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bk_lim", `{"settings":{"index.mapping.total_fields.limit":2},"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create bk_lim failed: %d %s", st, raw)
		}

		// TSDB index.
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bk_ts", `{
			"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.time_series.start_time":"2020-01-01T00:00:00Z","index.time_series.end_time":"2030-01-01T00:00:00Z"},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}
		}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create bk_ts failed: %d %s", st, raw)
		}

		// Seed existing doc for external delete + reroute pipeline.
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bk1/_doc/del_ex?version=2&version_type=external&refresh=true", `{"k":"v"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed del_ex failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bk1/_doc/ts_doc?refresh=true", `{"k":"v"}`, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed ts_doc failed: %d %s", st, raw)
		}

		// Create TSDB doc then delete it to leave a tombstone, then re-create it in bulk (L4393-L4395, L5499-L5501).
		tsDocBody := `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.0}`
		st, _, tsResp, raw := doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_bk_ts/_doc?refresh=true", tsDocBody, nil)
		if st != http.StatusCreated {
			t.Fatalf("seed bk_ts doc failed: %d %s", st, raw)
		}
		tsGenID, _ := tsResp["_id"].(string)
		if tsGenID != "" {
			_, _, _, _ = doR67CovSrvHTTP(t, h, http.MethodDelete, "/r98b_bk_ts/_doc/"+tsGenID+"?refresh=true", "", nil)
		}

		// Bulk against URL default index /r98b_bk1/_bulk (hits L5157-L5159, L5247-L5249 when op.Index is omitted!).
		bulkBody := strings.Join([]string{
			`{"index":{"_index":"r98b_bk1","_id":"ra1","require_alias":true}}`,
			`{"k":"v"}`,
			`{"index":{"_index":"r98b_bk1","_id":"pf1","pipeline":"r98b_fail_pipe"}}`,
			`{"k":"v"}`,
			`{"index":{"_index":"r98b_ambig","_id":"am1"}}`,
			`{"k":"v"}`,
			`{"index":{"_index":"logs-r98b-bk","_id":"ds1"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z"}`,
			`{"create":{"_index":"logs-r98b-bk","_id":"ds_bad_vec"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z","vec":[1.0,2.0,3.0,4.0]}`,
			`{"delete":{"_index":"r98b_bk1","_id":"no_such_ext","version":5,"version_type":"external"}}`,
			`{"delete":{"_index":"r98b_bk1","_id":"del_ex","version":6,"version_type":"external"}}`,
			`{"update":{"_index":"r98b_bk1","_id":"missing_u"}}`,
			`{"doc":{"k":"z"}}`,
			`{"update":{"_index":"r98b_bk_sem","_id":"s1"}}`,
			`{"doc":{"a":"only_a"}}`,
			`{"update":{"_index":"r98b_bk_sem2","_id":"s1"}}`,
			`{"doc":{"sem":null},"detect_noop":true}`,
			`{"update":{"_index":"r98b_bk_sem2","_id":"s_new"}}`,
			`{"script":{"source":"ctx.op = 'noop'"},"upsert":{"sem":null}}`,
			`{"update":{"_id":"u_pipe","pipeline":"r98b_set_pipe"}}`,
			`{"script":{"source":"ctx.op = 'noop'"},"upsert":{"k":"v"}}`,
			`{"index":{"_index":"r98b_bk_rt","_id":"rt_miss"}}`,
			`{"k":"v"}`,
			`{"index":{"_index":"r98b_bk_lim","_id":"lim1"}}`,
			`{"a":"1","b":"2","c":"3","d":"4"}`,
			`{"create":{"_index":"r98b_bk_ts","_id":"` + tsGenID + `"}}`,
			tsDocBody,
			`{"delete":{"_index":"r98b_bk_ts","_id":"` + tsGenID + `"}}`,
			``,
		}, "\n")
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_bk1/_bulk?refresh=true", bulkBody, nil)
		if st != http.StatusOK {
			t.Fatalf("bulk failed: %d %s", st, raw)
		}

		// ES7 typed bulk hitting ensureWritableIndexSchemaWithDocsErrR61CRUD error (L4785-L4791).
		_, h7 := newR67CovSrv(t, "7.17.0")
		st, _, _, raw = doR67CovSrvHTTP(t, h7, http.MethodPut, "/r98b_bk7_lim", `{"settings":{"index.mapping.total_fields.limit":2},"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create bk7_lim failed: %d %s", st, raw)
		}
		b7 := "{\"index\":{\"_index\":\"r98b_bk7_lim\",\"_type\":\"doc\",\"_id\":\"1\"}}\n{\"a\":\"1\",\"b\":\"2\",\"c\":\"3\",\"d\":\"4\"}\n"
		_, _, _, _ = doR67CovSrvHTTP(t, h7, http.MethodPost, "/_bulk?include_type_name=true", b7, nil)

		// Also cover parseBulkRequestPayloadR74 MaxBytesError using direct reader wrapper (L6050-L6053).
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_bulk", http.MaxBytesReader(rec, io.NopCloser(strings.NewReader(`{"index":{"_index":"r98b_bk1","_id":"1"}}`+"\n"+`{"k":"`+strings.Repeat("x", 128)+`"}`+"\n")), 16))
		_, _, _, _ = srv.parseBulkRequestPayloadR74(rec, req, "")
	})

	t.Run("bulk_zero_ver_delete_overwrite_and_reroute", func(t *testing.T) {
		t.Parallel()
		zero := int64(0)
		be := &r98bNoPhysZeroVerBackend{mem: NewMemoryBackend(false), hitVer: &zero}
		_, h := newR67CovSrvWithBackend(t, "8.15.0", be)
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bz1", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create bz1 failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bz2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create bz2 failed: %d %s", st, raw)
		}
		for _, id := range []string{"ow1", "dl1", "rr1"} {
			st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_bz1/_doc/"+id+"?refresh=true", `{"k":"old"}`, nil)
			if st != http.StatusCreated {
				t.Fatalf("seed %s failed: %d %s", id, st, raw)
			}
		}
		// Hits L5487-L5489 (delete existing ver=0), L5493-L5495 (overwrite existing ver=0), L5362-L5364 (reroute existing ver=0).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r98b_rr_pipe", `{"processors":[{"set":{"field":"_index","value":"r98b_bz2"}}]}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create rr pipe failed: %d %s", st, raw)
		}
		bulk := strings.Join([]string{
			`{"index":{"_index":"r98b_bz1","_id":"ow1"}}`,
			`{"k":"new"}`,
			`{"delete":{"_index":"r98b_bz1","_id":"dl1"}}`,
			`{"update":{"_index":"r98b_bz1","_id":"rr1","pipeline":"r98b_rr_pipe"}}`,
			`{"doc":{"k":"moved"}}`,
			``,
		}, "\n")
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/_bulk?refresh=true", bulk, nil)
		if st != http.StatusOK {
			t.Fatalf("bulk zero ver failed: %d %s", st, raw)
		}
	})
}

// ---------------------------------------------------------------------------
// 5. round61_server_crud_indices.go: Admin, Health, Mappings, Aliases, Scroll, Helpers
// ---------------------------------------------------------------------------

func TestRound98CovB_R61AdminAndMappings(t *testing.T) {
	t.Parallel()

	t.Run("cluster_health_shards_replicas_telemetry_and_expand_none", func(t *testing.T) {
		t.Parallel()
		be := &r98bTelemetryBackend{MemoryBackend: NewMemoryBackend(false), aliveNodes: 5}
		srv, h := newR67CovSrvWithBackend(t, "8.15.0", be)

		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_h_rep", `{"settings":{"number_of_shards":1,"number_of_replicas":1}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_h_rep failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_h_edge", `{}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_h_edge failed: %d %s", st, raw)
		}
		srv.mu.Lock()
		if srv.indexCustomSettings == nil {
			srv.indexCustomSettings = make(map[string]map[string]any)
		}
		srv.indexCustomSettings["r98b_h_edge"] = map[string]any{"number_of_shards": 0, "number_of_replicas": -1}
		srv.mu.Unlock()

		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodGet, "/_cluster/health/r98b_h_rep,r98b_h_edge?level=indices", "", nil)
		if st != http.StatusOK {
			t.Fatalf("cluster health failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodGet, "/_cluster/health/r98b_h_rep,r98b_*?expand_wildcards=none", "", nil)
		if st != http.StatusOK {
			t.Fatalf("cluster health ewNone failed: %d %s", st, raw)
		}
	})

	t.Run("put_mapping_tsdb_shadow_alias_synthetic_and_get_mappings", func(t *testing.T) {
		t.Parallel()
		srv, h := newR67CovSrv(t, "8.15.0")

		// TSDB index -> PUT _mapping with runtime field shadowing @timestamp (no script -> hits L2214-L2219!).
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_pm_ts", `{
			"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.time_series.start_time":"2020-01-01T00:00:00Z","index.time_series.end_time":"2030-01-01T00:00:00Z"},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}
		}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_pm_ts failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_pm_ts/_mapping", `{"runtime":{"cpu":{"type":"double"}}}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 tsdb runtime shadowing, got %d %s", st, raw)
		}

		// Plain index -> PUT _mapping hitting ValidateSyntheticSourceMapping on mergedPreview (L2228-L2233).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_pm_syn", `{"mappings":{"properties":{"k":{"type":"keyword"},"txt":{"type":"text"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_pm_syn failed: %d %s", st, raw)
		}
		srv.mu.Lock()
		if sc := srv.indices["r98b_pm_syn"]; sc != nil && sc.RawMapping != nil {
			sc.RawMapping.Properties["bad_alias"] = esast.FieldProperty{Type: "alias", Path: "k"}
			sc.RawMapping.Properties["bad_keep"] = esast.FieldProperty{Type: "text", Fields: map[string]esast.FieldProperty{"kw": {Type: "keyword", SyntheticSourceKeep: "bad"}}}
		}
		srv.mu.Unlock()
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_pm_syn/_mapping", `{"_source":{"mode":"synthetic"}}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid synthetic source mapping, got %d %s", st, raw)
		}
		// Alias validation on mergedPreview (L2223-L2227).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_pm_al", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create r98b_pm_al failed: %d %s", st, raw)
		}
		srv.mu.Lock()
		if sc := srv.indices["r98b_pm_al"]; sc != nil && sc.RawMapping != nil {
			sc.RawMapping.Properties["bad_alias"] = esast.FieldProperty{Type: "alias"}
		}
		srv.mu.Unlock()
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_pm_al/_mapping", `{"properties":{"extra":{"type":"keyword"}}}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid alias mapping, got %d %s", st, raw)
		}

		// handleGetMappingsWithTypesR61CRUD missing concrete in comma list (L1835-L1837).
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodGet, "/r98b_pm_syn,r98b_missing_concrete/_mapping", "", nil)
		if st != http.StatusNotFound {
			t.Fatalf("expected 404 missing concrete mapping, got %d %s", st, raw)
		}

		// applyPutMappingTargetR67 with time_series and nil RawMapping (L2321-L2326).
		scTSNil := schema.CompileIndexSchema(srv.dorisDB, "r98b_pm_ts_nil", nil)
		scTSNil.IndexMode = "time_series"
		scTSNil.RawMapping = nil
		srv.mu.Lock()
		srv.indices["r98b_pm_ts_nil"] = scTSNil
		srv.mu.Unlock()
		_, _, _ = srv.applyPutMappingTargetR67(context.Background(), "r98b_pm_ts_nil", &esast.MappingSpec{}, true, "")

		// Alias ops: hidden alias with expand_wildcards=open (L2840-L2841), ewNone (L2766-L2767), missing index alias PUT (L3028-L3030).
		srv.mu.Lock()
		srv.aliases[".r98b_hidden_al"] = []string{"r98b_pm_syn"}
		srv.mu.Unlock()
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodGet, "/r98b_pm_syn/_alias?expand_wildcards=open", "", nil)
		if st != http.StatusOK {
			t.Fatalf("get alias open failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodGet, "/r98b_pm_syn,r98b_pm_*/_alias?expand_wildcards=none", "", nil)
		if st != http.StatusOK {
			t.Fatalf("get alias ewNone failed: %d %s", st, raw)
		}
		st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_no_idx_al/_alias/a1", "", nil)
		if st != http.StatusNotFound && st != http.StatusOK {
			t.Fatalf("unexpected put alias missing idx: %d %s", st, raw)
		}

		// Direct calls for dangling alias targets (L1561-L1562, L1905-L1906).
		srv.mu.Lock()
		srv.aliases["r98b_dangle_al"] = []string{"r98b_no_such_target"}
		srv.mu.Unlock()
		reqFM := httptest.NewRequest(http.MethodGet, "/r98b_dangle_al/_mapping/field/*", nil)
		reqFM.SetPathValue("index", "r98b_dangle_al")
		reqFM.SetPathValue("field", "*")
		recFM := httptest.NewRecorder()
		srv.handleGetFieldMappingR61CRUD(recFM, reqFM)
		reqGM := httptest.NewRequest(http.MethodGet, "/r98b_dangle_al/_mapping", nil)
		reqGM.SetPathValue("index", "r98b_dangle_al")
		recGM := httptest.NewRecorder()
		srv.handleGetMappingsWithTypesR61CRUD(recGM, reqGM, false)
	})
}

func TestRound98CovB_R61ScrollSchemaAndHelpers(t *testing.T) {
	t.Parallel()

	srv, _ := newR67CovSrv(t, "8.15.0")

	// Nil/empty guards (L1139-L1141, L1174-L1176).
	var nilSrv *Server
	nilSrv.purgeDeletedIndexStateLockedR98("x", nil)
	srv.purgeDeletedIndexStateLockedR98("", nil)
	nilSrv.clearDeletedIndexSeqStateR98("x")
	srv.clearDeletedIndexSeqStateR98("")

	// registerStatefulScrollForRequestR69 & clearStatefulScrollForRequestR69 with nil entry in openScrollList (L3680-L3681, L3735-L3736).
	st := getOrCreateServerStateR61CRUD(srv)
	st.mu.Lock()
	st.openScrollList = append(st.openScrollList, nil)
	st.mu.Unlock()
	rUser := httptest.NewRequest(http.MethodPost, "/idx/_search?scroll=1m", nil)
	rUser = rUser.WithContext(context.WithValue(rUser.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "u_scroll"}))
	_, _, _ = srv.registerStatefulScrollForRequestR69(rUser, "tok_r98b", "idx", &esast.SearchRequest{}, nil, 0, 0, false, time.Minute)
	_, _ = srv.clearStatefulScrollForRequestR69(rUser, nil, true)

	// executeStatefulScrollR61CRUD with nil LastSort -> hits finalResp == nil (L4117-L4120).
	st.mu.Lock()
	st.scrollSessions["tok_eof_r98b"] = &scrollSessionStateR61CRUD{
		Index:       "r98b_no_scroll",
		Tokens:      []string{"tok_eof_r98b"},
		LastSort:    nil,
		ExpiresAtMs: time.Now().Add(time.Minute).UnixMilli(),
	}
	st.mu.Unlock()
	recScroll := httptest.NewRecorder()
	srv.executeStatefulScrollR61CRUD(recScroll, httptest.NewRequest(http.MethodPost, "/_search/scroll", nil), "tok_eof_r98b", time.Minute)

	// filterScrollHitsBySnapshotSeqNoR61CRUD with resp lacking "hits" (L3871).
	fc, _ := srv.filterScrollHitsBySnapshotSeqNoR61CRUD(map[string]any{}, map[string]int64{"i": 1})
	if fc != 0 {
		t.Fatalf("expected 0 filtered count, got %d", fc)
	}

	// needsIndexSchemaEvolutionFastCheckR71 with non-JSON sampleDocs (L4384-L4386).
	sc := schema.CompileIndexSchema(srv.dorisDB, "r98b_evo", nil)
	if srv.needsIndexSchemaEvolutionFastCheckR71(sc, []json.RawMessage{json.RawMessage(`not-json`)}) {
		t.Fatalf("expected false for undecodable sample docs")
	}

	// validateAndEvolveExistingIndexR61CRUD with constant_keyword conflict (L4501-L4503).
	ckSc := schema.CompileIndexSchema(srv.dorisDB, "r98b_ck", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"ck": {Type: "constant_keyword"}},
	})
	ckSc.HasUnadoptedConstantKeyword = true
	srv.mu.Lock()
	srv.indices["r98b_ck"] = ckSc
	srv.mu.Unlock()
	if _, err := srv.validateAndEvolveExistingIndexR61CRUD(context.Background(), true, "r98b_ck", ckSc, []json.RawMessage{
		json.RawMessage(`{"ck":"a"}`),
		json.RawMessage(`{"ck":"b"}`),
	}); err == nil {
		t.Fatalf("expected error for conflicting constant_keyword docs")
	}

	// ensureWritableIndexSchemaWithDocsErrR61CRUD: bad index settings (L4646-L4648), bad TSDB settings (L4649-L4651), limits error (L4698-L4700).
	srv.mu.Lock()
	if srv.indexCustomSettings == nil {
		srv.indexCustomSettings = make(map[string]map[string]any)
	}
	srv.indexCustomSettings["r98b_bad_set"] = map[string]any{"index.mapping.total_fields.limit": "not-a-number"}
	srv.indexCustomSettings["r98b_bad_ts"] = map[string]any{"index.mode": "time_series", "index.routing_path": []any{}}
	srv.indexCustomSettings["r98b_new_lim"] = map[string]any{"index.mapping.total_fields.limit": 1}
	srv.mu.Unlock()
	_, _ = srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r98b_bad_set", []json.RawMessage{json.RawMessage(`{"a":"1"}`)})
	_, _ = srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r98b_bad_ts", []json.RawMessage{json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","a":"1"}`)})
	_, _ = srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), nil, "r98b_new_lim", []json.RawMessage{json.RawMessage(`{"a":"1","b":"2","c":"3"}`)})

	// prepareTSDBDocWriteR61CRUD explicit id mismatch using a VALID generated ID from another dimension (L4852-L4855).
	tsDimTrue := true
	tsSc := schema.CompileIndexSchema(srv.dorisDB, "r98b_prep_ts", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: &tsDimTrue},
			"cpu":        {Type: "double", TimeSeriesMetric: "gauge"},
		},
	})
	tsSc.IndexMode = "time_series"
	tsSc.RoutingPath = []string{"host"}
	_, otherDetID, _, _, errID := schema.ComputeTSDBIdentityWithRoutingHash(tsSc, map[string]any{
		"@timestamp": "2026-01-01T00:00:00Z",
		"host":       "h2",
		"cpu":        1.0,
	}, nil)
	if errID == nil && otherDetID != "" {
		if _, _, stCode, _, _ := srv.prepareTSDBDocWriteR61CRUD(tsSc, "r98b_prep_ts", otherDetID, "", json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.0}`)); stCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for explicit TSDB id mismatch, got %d", stCode)
		}
	}

	// applyUpdateDocWithFieldsAPIR61CRUD ctx.op = 'create' with found=true (L5024-L5029 is guarded by ValidateUBQAndUpdateCtx; exercise non-UBQ _id mutation L4975-L4977).
	updReq := &painless.UpdateRequest{
		MetaID: "id1",
		Script: &painless.ScriptSpec{Source: "ctx._id = 'other'"},
	}
	if _, _, err := applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"a":1}`), updReq, true, false, false, true); err == nil {
		t.Fatalf("expected error for modifying _id in non-UBQ update script")
	}

	// validateUpdateBodyFieldsR61CRUD non-string token (L5077-L5078).
	_, _, _ = validateUpdateBodyFieldsR61CRUD([]byte(`{123:456}`))

	// bytesHasDeprecatedBulkParamR97 nested object/array in header line (L5186-L5187, L5193).
	_ = bytesHasDeprecatedBulkParamR97([]byte(`{"index":{"_index":"idx","dynamic_templates":[{"t":{}}],"_id":"1"}}`+"\n"+`{"a":1}`+"\n"), true)

	// validateBulkDeprecatedParamsR61CRUD blank lines between header and source (L5292-L5294).
	reqBulk := httptest.NewRequest(http.MethodPost, "/_bulk", nil)
	_, _, _ = srv.validateBulkDeprecatedParamsR61CRUD(reqBulk, []byte(`{"index":{"_index":"idx","_id":"1"}}`+"\n\n\n"+`{"a":1}`+"\n"))

	// checkTSDBImmutabilityOnUBQR61CRUD intermediate non-map scalar (L5323-L5325).
	tsNested := schema.CompileIndexSchema(srv.dorisDB, "r98b_ts_nest", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"meta.host": {Type: "keyword", TimeSeriesDimension: &tsDimTrue},
		},
	})
	tsNested.IndexMode = "time_series"
	_ = checkTSDBImmutabilityOnUBQR61CRUD(tsNested, json.RawMessage(`{"meta":"scalar_val"}`), json.RawMessage(`{"meta":"scalar_val2"}`))

	// checkByQueryConflictSafeR61CRUD with st.existedBefore == true (L5375-L5377).
	srv.mu.Lock()
	if srv.unrefreshedDocs == nil {
		srv.unrefreshedDocs = make(map[string]map[int]map[string]unrefreshedDocState)
	}
	srv.unrefreshedDocs["r98b_cf"] = map[int]map[string]unrefreshedDocState{
		0: {"doc1": {existedBefore: true}},
	}
	srv.mu.Unlock()
	_, _, _ = srv.checkByQueryConflictSafeR61CRUD("r98b_cf", "doc1", map[string]map[string]int64{}, map[string]map[string]int64{})

	// validateTSDBSearchConstraintsR61CRUD missing concrete index (L5427-L5429).
	_, _, _ = srv.validateTSDBSearchConstraintsR61CRUD(httptest.NewRequest(http.MethodGet, "/missing/_search", nil), "r98b_missing_ts_search", &esast.SearchRequest{})

	// validateES8QueryCompatR61CRUD bool filter (benign) and should recursion (forbidden) (L5512-L5514).
	es8Req := httptest.NewRequest(http.MethodPost, "/_search", nil)
	_, _, _ = srv.validateES8QueryCompatR61CRUD(es8Req, &esast.SearchRequest{
		Query: &esast.Query{
			Bool: &esast.BoolQuery{
				Filter: []esast.Query{{}},
				Should: []esast.Query{{Type: &esast.TypeQuerySpec{Value: "_doc"}}},
			},
		},
	})
}

// ---------------------------------------------------------------------------
// 6. RBAC, FLS & DLS paths across both files
// ---------------------------------------------------------------------------

func TestRound98CovB_RBAC_FLS_DLS_Paths(t *testing.T) {
	t.Parallel()
	srv, h := newR67CovSrv(t, "8.15.0")

	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_sec_pub", `{
		"mappings": {
			"properties": {
				"msg": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"sayt": {"type": "search_as_you_type"},
				"secret": {"type": "keyword"},
				"tenant": {"type": "keyword"}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r98b_sec_pub failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_sec_priv", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r98b_sec_priv failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_sec_dls", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"v":{"type":"keyword"}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r98b_sec_dls failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_sec_pub/_doc/1?refresh=true", `{"msg":"hi","sayt":"hello","secret":"s","tenant":"t1"}`, nil)
	if st != http.StatusCreated {
		t.Fatalf("seed pub failed: %d %s", st, raw)
	}
	// Pipeline that redirects UBQ docs into DLS-protected destination index (doc_crud_bulk L2926-L2929).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r98b_ubq_dls_pipe", `{
		"processors": [
			{"set": {"field": "_index", "value": "r98b_sec_dls"}},
			{"set": {"field": "tenant", "value": "t1"}}
		]
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create ubq dls pipe failed: %d %s", st, raw)
	}

	r98bSetupUser(srv, "r98b_fls", "Pass1234!", "r98b_fls_role", map[string]any{
		"cluster": []any{"monitor"},
		"indices": []any{map[string]any{
			"names":      []any{"r98b_sec_pub"},
			"privileges": []any{"read", "view_index_metadata", "monitor"},
			"field_security": map[string]any{
				"except": []any{"msg.keyword", "sayt.*", "secret"},
			},
		}},
	})
	r98bSetupUser(srv, "r98b_dls", "Pass1234!", "r98b_dls_role", map[string]any{
		"cluster": []any{},
		"indices": []any{
			map[string]any{
				"names":      []any{"r98b_sec_pub"},
				"privileges": []any{"read", "write", "index"},
			},
			map[string]any{
				"names":      []any{"r98b_sec_dls"},
				"privileges": []any{"read", "write", "index"},
				"query":      `{"term":{"tenant":"t1"}}`,
			},
		},
	})
	hdrFLS := r98bBasicAuth("r98b_fls", "Pass1234!")
	hdrDLS := r98bBasicAuth("r98b_dls", "Pass1234!")

	// Cluster health filters out unauthorized index (round61 L705-L706).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodGet, "/_cluster/health/r98b_sec_pub,r98b_sec_priv", "", hdrFLS)
	if st != http.StatusOK {
		t.Fatalf("cluster health fls failed: %d %s", st, raw)
	}

	// Get field mapping hides companion .keyword & search_as_you_type subfields (round61 L1657-L1658, L1674-L1675).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodGet, "/r98b_sec_pub/_mapping/field/*", "", hdrFLS)
	if st != http.StatusOK {
		t.Fatalf("get field mapping fls failed: %d %s", st, raw)
	}

	// Get mappings prunes response by FLS (round61 L1923-L1925).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodGet, "/r98b_sec_pub/_mapping", "", hdrFLS)
	if st != http.StatusOK {
		t.Fatalf("get mapping fls failed: %d %s", st, raw)
	}

	// Delete index RBAC forbidden (round61 L2543-L2545).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodDelete, "/r98b_sec_priv", "", hdrFLS)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 delete index, got %d %s", st, raw)
	}

	// Put alias RBAC forbidden (round61 L3034-L3036).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_sec_priv/_alias/a1", "", hdrFLS)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 put alias, got %d %s", st, raw)
	}

	// Bulk index RBAC denied checking extBulkMetas (doc_crud_bulk L3932-L3934).
	bulkDenied := "{\"index\":{\"_index\":\"r98b_sec_priv\",\"_id\":\"1\"}}\n{\"k\":\"v\"}\n"
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/_bulk", bulkDenied, hdrFLS)
	if st != http.StatusOK && st != http.StatusForbidden {
		t.Fatalf("unexpected bulk rbac status: %d %s", st, raw)
	}

	// UBQ script rerouting into DLS-protected destination index (doc_crud_bulk L2870-L2873).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_sec_pub/_update_by_query?refresh=true", `{"script":{"source":"ctx._index = 'r98b_sec_dls'; ctx._source.tenant = 't1'"},"query":{"match_all":{}}}`, hdrDLS)
	if st != http.StatusOK {
		t.Fatalf("ubq script reroute dls failed: %d %s", st, raw)
	}

	// UBQ pipeline rerouting into DLS-protected destination index (doc_crud_bulk L2926-L2929).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_sec_pub/_update_by_query?pipeline=r98b_ubq_dls_pipe&refresh=true", `{"query":{"match_all":{}}}`, hdrDLS)
	if st != http.StatusOK {
		t.Fatalf("ubq pipeline reroute dls failed: %d %s", st, raw)
	}
}

func TestRound98CovB_FinalDirectCalls(t *testing.T) {
	t.Parallel()

	srv, h := newR67CovSrv(t, "8.15.0")

	// Seed indices for direct bulk/UBQ/DBQ/PutDoc/MGet/R61 checks.
	for _, idx := range []string{"r98b_f1", "r98b_f2"} {
		st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/"+idx, `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"d":{"type":"date"}}}}`, nil)
		if st != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", idx, st, raw)
		}
	}
	st, _, _, raw := doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_f1/_doc/d1?routing=rt1&refresh=true", `{"k":"a","n":1,"d":"2026-01-01T00:00:00Z"}`, nil)
	if st != http.StatusCreated {
		t.Fatalf("seed d1 failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_f1/_doc/ext_del?version=3&version_type=external&refresh=true", `{"k":"b","n":2,"d":"2026-01-01T00:00:00Z"}`, nil)
	if st != http.StatusCreated {
		t.Fatalf("seed ext_del failed: %d %s", st, raw)
	}

	// Bulk isolated ops targeting:
	// - L5078-L5080: update missing doc with NO upsert
	// - L4964-L4966: delete missing doc with external version
	// - L5627-L5629: delete existing doc with external version
	// - L5157-L5159 / L5183-L5185 / L5247-L5249: noop upsert with pipeline on URL default index
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r98b_f_pipe", `{"processors":[{"set":{"field":"added","value":"1"}}]}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r98b_f_pipe failed: %d %s", st, raw)
	}
	bulkIsolated := strings.Join([]string{
		`{"update":{"_index":"r98b_f1","_id":"totally_missing_xyz"}}`,
		`{"doc":{"k":"z"}}`,
		`{"delete":{"_index":"r98b_f1","_id":"miss_ext_99","version":5,"version_type":"external"}}`,
		`{"delete":{"_index":"r98b_f1","_id":"ext_del","version":9,"version_type":"external"}}`,
		`{"update":{"_id":"noop_up_pipe","pipeline":"r98b_f_pipe"}}`,
		`{"script":{"source":"ctx.op = 'noop'"},"upsert":{"k":"u","n":3}}`,
		``,
	}, "\n")
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPost, "/r98b_f1/_bulk?refresh=true", bulkIsolated, nil)
	if st != http.StatusOK {
		t.Fatalf("bulkIsolated failed: %d %s", st, raw)
	}

	// Direct handlePutDoc with pipeline redirecting onto data stream while op_type=index (doc_crud_bulk L260-L263).
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_index_template/r98b_fds_tpl", `{"index_patterns":["logs-r98b-f*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create fds tpl failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_data_stream/logs-r98b-f", "", nil)
	if st != http.StatusOK {
		t.Fatalf("create fds failed: %d %s", st, raw)
	}
	st, _, _, raw = doR67CovSrvHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r98b_to_fds", `{"processors":[{"set":{"field":"_index","value":"logs-r98b-f"}}]}`, nil)
	if st != http.StatusOK {
		t.Fatalf("create r98b_to_fds failed: %d %s", st, raw)
	}
	reqPut := httptest.NewRequest(http.MethodPut, "/r98b_f1/_doc/id1?op_type=index&pipeline=r98b_to_fds", strings.NewReader(`{"@timestamp":"2026-01-01T00:00:00Z"}`))
	reqPut.SetPathValue("index", "r98b_f1")
	reqPut.SetPathValue("id", "id1")
	recPut := httptest.NewRecorder()
	srv.handlePutDoc(recPut, reqPut)

	// Direct handleGetMappingsWithTypesR61CRUD with nil schema entry (round61 L1905-L1906).
	srv.mu.Lock()
	srv.indices["r98b_nil_sc"] = nil
	srv.mu.Unlock()
	reqGM := httptest.NewRequest(http.MethodGet, "/r98b_nil_sc/_mapping", nil)
	reqGM.SetPathValue("index", "r98b_nil_sc")
	recGM := httptest.NewRecorder()
	srv.handleGetMappingsWithTypesR61CRUD(recGM, reqGM, false)

	// Direct handleGetMappingsWithTypesR61CRUD / handleDeleteIndexR61CRUD / handleIndexAliasByNameR61CRUD with restricted principal (round61 L1923-L1925, L2543-L2545, L3034-L3036).
	r98bSetupUser(srv, "r98b_fin_u", "Pass1234!", "r98b_fin_r", map[string]any{
		"cluster": []any{},
		"indices": []any{map[string]any{
			"names":          []any{"r98b_f1"},
			"privileges":     []any{"read", "view_index_metadata"},
			"field_security": map[string]any{"except": []any{"n"}},
		}},
	})
	finPrincipal := &securityPrincipalR67{username: "r98b_fin_u", roles: []string{"r98b_fin_r"}}
	withFin := func(req *http.Request) *http.Request {
		return req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, finPrincipal))
	}
	reqGM2 := withFin(httptest.NewRequest(http.MethodGet, "/r98b_f1/_mapping", nil))
	reqGM2.SetPathValue("index", "r98b_f1")
	srv.handleGetMappingsWithTypesR61CRUD(httptest.NewRecorder(), reqGM2, false)

	reqDel := withFin(httptest.NewRequest(http.MethodDelete, "/r98b_f1", nil))
	reqDel.SetPathValue("index", "r98b_f1")
	srv.handleDeleteIndexR61CRUD(httptest.NewRecorder(), reqDel)

	reqAl := withFin(httptest.NewRequest(http.MethodPut, "/r98b_f1/_alias/a_fin", nil))
	reqAl.SetPathValue("index", "r98b_f1")
	reqAl.SetPathValue("name", "a_fin")
	srv.handleIndexAliasByNameR61CRUD(httptest.NewRecorder(), reqAl)

	// Direct validateES8QueryCompatR61CRUD hitting bool Filter recursion (round61 L5507-L5509).
	es8Req := httptest.NewRequest(http.MethodPost, "/_search", nil)
	_, _, _ = srv.validateES8QueryCompatR61CRUD(es8Req, &esast.SearchRequest{
		Query: &esast.Query{
			Bool: &esast.BoolQuery{
				Filter: []esast.Query{{Type: &esast.TypeQuerySpec{Value: "_doc"}}},
			},
		},
	})

	// Direct validateTSDBSearchConstraintsR61CRUD missing concrete index (round61 L5427-L5429).
	_, _, _ = srv.validateTSDBSearchConstraintsR61CRUD(httptest.NewRequest(http.MethodGet, "/no_ts/_search", nil), "r98b_no_ts_fin", &esast.SearchRequest{})

	// Direct filterScrollHitsBySnapshotSeqNoR61CRUD without hits (round61 L3871).
	_, _ = srv.filterScrollHitsBySnapshotSeqNoR61CRUD(map[string]any{"hits": "not_a_map"}, map[string]int64{})

	// Direct handleBulk with invalid/unconvertible bulk body hitting L4592 / L4695 / L5476 / L5433.
	st, _, _, _ = doR67CovSrvHTTP(t, h, http.MethodPut, "/r98b_f_rt", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = st
	reqBk := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(
		`{"index":{"_index":"r98b_f1","_id":"ra_f","require_alias":true}}`+"\n"+`{"k":"v"}`+"\n"+
			`{"index":{"_index":"r98b_f_rt","_id":"rt_f"}}`+"\n"+`{"k":"v"}`+"\n",
	))
	srv.handleBulk(httptest.NewRecorder(), reqBk)

	// Direct validateAndEvolveExistingIndexR61CRUD with invalid RawMapping (round61 L4474-L4476).
	badSc := schema.CompileIndexSchema(srv.dorisDB, "r98b_bad_evo", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"x": {Type: "alias"}},
	})
	srv.mu.Lock()
	srv.indices["r98b_bad_evo"] = badSc
	srv.mu.Unlock()
	_, _ = srv.validateAndEvolveExistingIndexR61CRUD(context.Background(), true, "r98b_bad_evo", badSc, []json.RawMessage{json.RawMessage(`{"y":"1"}`)})
}
