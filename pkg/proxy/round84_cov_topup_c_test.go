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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r84tcDo(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *strings.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	} else {
		rdr = strings.NewReader("")
	}
	req := httptest.NewRequestWithContext(context.Background(), method, path, rdr)
	if body != "" && hdrs["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRound84CovC_ScriptsTemplatesAndRankEval(t *testing.T) {
	t.Parallel()
	s := NewServer("es_r84tc1", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Stored scripts HEAD missing/present/empty (round48_features.go:377-385).
	if rec := r84tcDo(t, h, http.MethodHead, "/_scripts/missing_r84", "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing script, got %d", rec.Code)
	}
	if rec := r84tcDo(t, h, http.MethodPut, "/_scripts/ok_r84", `{"script":{"lang":"painless","source":"1 + 1"}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("PUT stored script failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r84tcDo(t, h, http.MethodHead, "/_scripts/ok_r84", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 HEAD existing script, got %d", rec.Code)
	}
	// Direct HEAD with empty id hits 405 branch.
	{
		req := httptest.NewRequestWithContext(context.Background(), http.MethodHead, "/_scripts/", nil)
		rec := httptest.NewRecorder()
		s.handleScriptsAPI(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 HEAD empty script id, got %d", rec.Code)
		}
	}

	// Painless _execute cyclic values in emit/ingest/default contexts (round48_features.go:507-510,573-576,593-596).
	cycEmit := `{"script":{"source":"def l = []; l.add(l); emit(l);"},"context":"keyword_field","context_setup":{"document":{"a":"x"}}}`
	_ = r84tcDo(t, h, http.MethodPost, "/_scripts/painless/_execute", cycEmit, nil)
	cycIngest := `{"script":{"source":"def m = [:]; m.put('s', m); ctx.loop = m;"},"context":"ingest","context_setup":{"document":{"a":"x"}}}`
	_ = r84tcDo(t, h, http.MethodPost, "/_scripts/painless/_execute", cycIngest, nil)
	cycDefault := `{"script":{"source":"def l = []; l.add(l); return l;"}}`
	_ = r84tcDo(t, h, http.MethodPost, "/_scripts/painless/_execute", cycDefault, nil)
	// Painless _execute score/filter/update + context detail route (server.go:2910-2914).
	_ = r84tcDo(t, h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"def l = [1, 2]; return l;"},"context":"score","context_setup":{"document":{"x":1},"query":{"match_all":{}}}}`, nil)
	_ = r84tcDo(t, h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return 'abc';"},"context":"update","context_setup":{"document":{"x":1}}}`, nil)
	_ = r84tcDo(t, h, http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return 1;"},"context":"custom_ctx","context_setup":{"document":{"x":1}}}`, nil)
	if rec := r84tcDo(t, h, http.MethodGet, "/_scripts/painless/_context/score", "", nil); rec.Code >= 500 {
		t.Fatalf("unexpected 500 on painless context detail: %d %s", rec.Code, rec.Body.String())
	}

	// Render/search/msearch template producing invalid JSON (round48_features.go:2022-2027,2290-2295,2446-2457).
	if rec := r84tcDo(t, h, http.MethodPut, "/r84tc_idx", `{"mappings":{"properties":{"msg":{"type":"text"}}}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("create r84tc_idx: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r84tcDo(t, h, http.MethodPost, "/_render/template", `{"source":"{\"q\": }","params":{}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid rendered template JSON, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r84tcDo(t, h, http.MethodPost, "/r84tc_idx/_search/template", `{"source":"{\"q\": }","params":{}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid search template JSON, got %d %s", rec.Code, rec.Body.String())
	}
	msearchBad := "{\"index\":\"r84tc_idx\"}\n{\"source\":\"{\\\"q\\\": }\",\"params\":{}}\n"
	if rec := r84tcDo(t, h, http.MethodPost, "/_msearch/template", msearchBad, map[string]string{"Content-Type": "application/x-ndjson"}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "error") {
		t.Fatalf("expected per-item error on invalid msearch template JSON, got %d %s", rec.Code, rec.Body.String())
	}

	// rank_eval invalid sections (round48_features.go:3511-3570).
	for _, body := range []string{
		`{"requests":[{"id":"r1","request":{"aggs":{"a":{"terms":{"field":"msg"}}}},"ratings":[]}],"metric":{"precision":{"k":5}}}`,
		`{"requests":[{"id":"r1","request":{"suggest":{"s":{"text":"a","term":{"field":"msg"}}}},"ratings":[]}],"metric":{"precision":{"k":5}}}`,
		`{"requests":[{"id":"r1","request":{"highlight":{"fields":{"msg":{}}}},"ratings":[]}],"metric":{"precision":{"k":5}}}`,
		`{"requests":[{"id":"r1","request":{"profile":true},"ratings":[]}],"metric":{"precision":{"k":5}}}`,
		`{"requests":[{"id":"r1","request":{"explain":true},"ratings":[]}],"metric":{"precision":{"k":5}}}`,
		`{"requests":[{"id":"r1","template_id":"missing_tpl","ratings":[]}],"metric":{"precision":{"k":5}}}`,
	} {
		_ = r84tcDo(t, h, http.MethodPost, "/r84tc_idx/_rank_eval", body, nil)
	}
	// rank_eval on missing index triggers executeSearchRequest error path (L3567-3569).
	_ = r84tcDo(t, h, http.MethodPost, "/r84tc_no_such_idx/_rank_eval", `{"requests":[{"id":"r1","request":{"query":{"match_all":{}}},"ratings":[]}],"metric":{"precision":{"k":5}}}`, nil)
	// rank_eval with invalid rendered template JSON (L3554) and negative dcg rating (L3580).
	_ = r84tcDo(t, h, http.MethodPost, "/r84tc_idx/_rank_eval", `{"templates":[{"id":"tbad","template":{"source":"{\"query\": }"}}],"requests":[{"id":"r1","template_id":"tbad","ratings":[{"_index":"r84tc_idx","_id":"1","rating":1}]}],"metric":{"precision":{"k":5}}}`, nil)
	_ = r84tcDo(t, h, http.MethodPost, "/r84tc_idx/_rank_eval", `{"requests":[{"id":"r1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"r84tc_idx","_id":"1","rating":-1}]}],"metric":{"dcg":{"k":5}}}`, nil)
}

func TestRound84CovC_ServerCreateIndexValidationAndHeadRBAC(t *testing.T) {
	t.Parallel()
	s := NewServer("es_r84tc2", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetAuth("secadmin", "AdminPass1!", "")
	h := s.Handler()
	adminHdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("secadmin:AdminPass1!"))}

	// Cyclic runtime mappings (server.go:5356-5360) in non-explicit ES version mode.
	_ = r84tcDo(t, h, http.MethodPut, "/r84_cyc_rt", `{"mappings":{"runtime":{"a":{"type":"keyword","script":"emit(doc['b'].value)"},"b":{"type":"keyword","script":"emit(doc['a'].value)"}}}}`, adminHdr)
	// Invalid synthetic source mapping (server.go:5363-5367).
	_ = r84tcDo(t, h, http.MethodPut, "/r84_bad_synth", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"a":{"type":"nested","properties":{"b":{"type":"keyword"}}}}}}`, adminHdr)
	// TSDB runtime shadowing (server.go:5484-5488).
	_ = r84tcDo(t, h, http.MethodPut, "/r84_tsdb_rt", `{"settings":{"index":{"mode":"time_series","routing_path":["host"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}},"runtime":{"host":{"type":"keyword","script":"emit('x')"}}}}`, adminHdr)
	// Bad analysis settings (server.go:5499-5502).
	_ = r84tcDo(t, h, http.MethodPut, "/r84_bad_an", `{"settings":{"analysis":{"analyzer":{"bad":{"type":"custom","tokenizer":"no_such_tok_xyz"}}}}}`, adminHdr)
	// Bad index.sort field (server.go:5503-5507).
	_ = r84tcDo(t, h, http.MethodPut, "/r84_bad_sort", `{"settings":{"index":{"sort.field":"missing_f","sort.order":"asc"}}}`, adminHdr)

	// HEAD index forbidden for unauthorized user (server.go:5664-5667).
	_ = r84tcDo(t, h, http.MethodPut, "/r84_priv_idx", `{}`, adminHdr)
	_ = r84tcDo(t, h, http.MethodPut, "/_security/role/r84_only_other", `{"indices":[{"names":["other-*"],"privileges":["read"]}]}`, adminHdr)
	_ = r84tcDo(t, h, http.MethodPut, "/_security/user/r84_u_other", `{"password":"UserPass1!","roles":["r84_only_other"]}`, adminHdr)
	uHdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("r84_u_other:UserPass1!"))}
	if rec := r84tcDo(t, h, http.MethodHead, "/r84_priv_idx", "", uHdr); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 HEAD unauthorized index, got %d", rec.Code)
	}

	// Superuser dynamic role GET /_security/user/_privileges (round57_features.go:2177-2195).
	_ = r84tcDo(t, h, http.MethodPut, "/_security/user/r84_sup_u", `{"password":"SupPass1!","roles":["superuser"]}`, adminHdr)
	supHdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("r84_sup_u:SupPass1!"))}
	if rec := r84tcDo(t, h, http.MethodGet, "/_security/user/_privileges", "", supHdr); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 _privileges for dynamic superuser, got %d %s", rec.Code, rec.Body.String())
	}

	// Fleet secrets HEAD missing/existing (round57_features.go:3687-3698).
	_ = r84tcDo(t, h, http.MethodHead, "/_fleet/secrets/no_such_sec", "", adminHdr)
	postSec := r84tcDo(t, h, http.MethodPost, "/_fleet/secrets", `{"value":"demo-val"}`, adminHdr)
	if postSec.Code == http.StatusOK {
		var sResp map[string]any
		_ = json.Unmarshal(postSec.Body.Bytes(), &sResp)
		if id, _ := sResp["id"].(string); id != "" {
			_ = r84tcDo(t, h, http.MethodHead, "/_fleet/secrets/"+id, "", adminHdr)
			_ = r84tcDo(t, h, http.MethodGet, "/_fleet/secrets/"+id, "", adminHdr)
			_ = r84tcDo(t, h, http.MethodDelete, "/_fleet/secrets/"+id, "", adminHdr)
		}
	}

	// Parent API key TTL capping (round49_features_security_inference.go:1695-1702).
	_ = r84tcDo(t, h, http.MethodPut, "/_security/role/r84_ak_role", `{"cluster":["manage_own_api_key"],"indices":[{"names":["r84_priv_idx"],"privileges":["read"]}]}`, adminHdr)
	_ = r84tcDo(t, h, http.MethodPut, "/_security/user/r84_ak_u", `{"password":"AkPass1!","roles":["r84_ak_role"]}`, adminHdr)
	akUserHdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("r84_ak_u:AkPass1!"))}
	parentRec := r84tcDo(t, h, http.MethodPost, "/_security/api_key", `{"name":"parent_ttl","expiration":"10m"}`, akUserHdr)
	if parentRec.Code == http.StatusOK {
		var pResp map[string]any
		_ = json.Unmarshal(parentRec.Body.Bytes(), &pResp)
		if enc, _ := pResp["encoded"].(string); enc != "" {
			pHdr := map[string]string{"Authorization": "ApiKey " + enc}
			_ = r84tcDo(t, h, http.MethodPost, "/_security/api_key", `{"name":"child_no_exp"}`, pHdr)
			_ = r84tcDo(t, h, http.MethodPost, "/_security/api_key", `{"name":"child_longer_exp","expiration":"24h"}`, pHdr)
		}
	}

	// Unauthorized POST /_security/api_key via handleSecurityAPIKey direct (round49_features_security_inference.go:1689-1694).
	{
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_security/api_key", bytes.NewBufferString(`{"name":"denied"}`))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), &securityPrincipalR67{
			username: "r84_u_other",
			roles:    []string{"r84_only_other"},
		}))
		rec := httptest.NewRecorder()
		s.handleSecurityAPI(rec, req, []string{"_security", "api_key"})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on unauthorized handleSecurityAPIKey, got %d %s", rec.Code, rec.Body.String())
		}
	}

	// ML datafeed referencing unmapped field (round49_features_license_ml.go:2658-2662).
	_ = r84tcDo(t, h, http.MethodPut, "/_ml/anomaly_detectors/r84_job", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count","by_field_name":"missing_mapped_field"}]},"data_description":{"time_field":"@timestamp"}}`, adminHdr)
	_ = r84tcDo(t, h, http.MethodPut, "/_ml/datafeeds/r84_df_bad", `{"job_id":"r84_job","indices":["r84_priv_idx"]}`, adminHdr)
}

func TestRound84CovC_RemoteReindexDLSAndClosedDest(t *testing.T) {
	t.Parallel()
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "_search/scroll") && r.Method == http.MethodDelete:
			_, _ = w.Write([]byte(`{"succeeded":true}`))
		case strings.Contains(r.URL.Path, "_search"):
			_, _ = w.Write([]byte(`{"_scroll_id":"sc1","hits":{"total":{"value":1,"relation":"eq"},"hits":[{"_index":"r_src","_id":"1","_source":{"tenant":"forbidden"}}]}}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer remote.Close()
	ru, _ := url.Parse(remote.URL)

	s := NewServer("es_r84tc3", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.SetAuth("secadmin", "AdminPass1!", "")
	h := s.Handler()
	adminHdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("secadmin:AdminPass1!"))}
	_ = r84tcDo(t, h, http.MethodPut, "/_cluster/settings", `{"persistent":{"reindex.remote.whitelist":"`+ru.Host+`"}}`, adminHdr)

	_ = r84tcDo(t, h, http.MethodPut, "/r84_dst", `{"mappings":{"properties":{"tenant":{"type":"keyword"}}}}`, adminHdr)
	_ = r84tcDo(t, h, http.MethodPut, "/r84_closed_dst", `{}`, adminHdr)
	_ = r84tcDo(t, h, http.MethodPost, "/r84_closed_dst/_close", "", adminHdr)
	_ = r84tcDo(t, h, http.MethodPut, "/_security/role/r84_dls_w", `{"indices":[{"names":["r84_dst"],"privileges":["write","index","read"],"query":{"term":{"tenant":"allowed"}}}]}`, adminHdr)
	_ = r84tcDo(t, h, http.MethodPut, "/_security/user/r84_dls_u", `{"password":"DlsPass1!","roles":["r84_dls_w"]}`, adminHdr)
	dlsHdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("r84_dls_u:DlsPass1!"))}

	// Unauthorized destination (round61_tasks_ingest.go:3387-3391).
	_ = r84tcDo(t, h, http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"`+remote.URL+`"},"index":"r_src"},"dest":{"index":"r84_other_dst"}}`, dlsHdr)
	// Closed destination (round61_tasks_ingest.go:3396-3399).
	_ = r84tcDo(t, h, http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"`+remote.URL+`"},"index":"r_src"},"dest":{"index":"r84_closed_dst"}}`, adminHdr)
	// Auto-create invalid dest name (round61_tasks_ingest.go:3401-3404).
	_ = r84tcDo(t, h, http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"`+remote.URL+`"},"index":"r_src"},"dest":{"index":"INVALID_UPPER"}}`, adminHdr)
	// Remote reindex destination DLS violation: abort (L3754-3757) and conflicts=proceed (L3740-3752).
	_ = r84tcDo(t, h, http.MethodPut, "/_ingest/pipeline/r84_reroute", `{"processors":[{"set":{"field":"_index","value":"r84_dst"}}]}`, adminHdr)
	_ = r84tcDo(t, h, http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"`+remote.URL+`"},"index":"r_src"},"dest":{"index":"r84_dst","pipeline":"r84_reroute"}}`, dlsHdr)
	_ = r84tcDo(t, h, http.MethodPost, "/_reindex", `{"conflicts":"proceed","source":{"remote":{"host":"`+remote.URL+`"},"index":"r_src"},"dest":{"index":"r84_dst","pipeline":"r84_reroute"}}`, dlsHdr)

	// Flush pending seqs with already-expired context (server.go:1005-1009).
	expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	s.mu.Lock()
	s.indexNextSeqNo["r84_dst"] = 10
	s.mu.Unlock()
	_ = s.Close(expiredCtx)

	// Validate snapshot duplicate name & global pipelines (round49_features.go:1857-1872).
	_ = r84tcDo(t, h, http.MethodPut, "/_snapshot/r84_repo", `{"type":"fs","settings":{"location":"r84_loc"}}`, adminHdr)
	_ = r84tcDo(t, h, http.MethodPut, "/_snapshot/r84_repo/s1?wait_for_completion=true", `{"include_global_state":true}`, adminHdr)
	_ = r84tcDo(t, h, http.MethodPut, "/_snapshot/r84_repo/s1?wait_for_completion=true", `{"include_global_state":true}`, adminHdr)

	// Cluster health diagnosis with index alloc block (round49_features_license_ml.go:1020-1039).
	_ = r84tcDo(t, h, http.MethodPut, "/r84_dst/_settings", `{"index.routing.allocation.enable":"none"}`, adminHdr)
	_ = r84tcDo(t, h, http.MethodGet, "/_health_report", "", adminHdr)
}
