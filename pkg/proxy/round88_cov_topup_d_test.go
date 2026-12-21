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
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r88CovDReq(t *testing.T, h http.Handler, method, target, body, user, pass string) (int, string) {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequestWithContext(context.Background(), method, target, nil)
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestRound88CovD_DiffHelpersAndPPL(t *testing.T) {
	t.Parallel()

	// round72_esql_sql_pushdown.go:123-148 (convertEQLWildcardToLuceneR88)
	if got := convertEQLWildcardToLuceneR88(`foo\*bar\?baz\\end\a\`); got != `foo\*bar\?baz\\enda\\` {
		t.Fatalf("unexpected convertEQLWildcardToLuceneR88: %q", got)
	}
	// round56_features.go:5193-5219 (matchEQLWildcard)
	if !matchEQLWildcard(`a*b?c`, `a\*b\?c`, false) {
		t.Fatal("expected escaped wildcard match")
	}
	if !matchEQLWildcard("hello world", "h*o?world", false) {
		t.Fatal("expected * and ? wildcard match")
	}
	if matchEQLWildcard("hello", `h\*llo`, false) {
		t.Fatal("expected escaped asterisk mismatch")
	}
	// round56_features.go:5045-5070 (esqlAsUint64ExactR88, esqlAsFloat64ExactR88)
	if _, ok := esqlAsUint64ExactR88(json.Number("")); ok {
		t.Fatal("expected false for empty json.Number uint64")
	}
	if _, ok := esqlAsUint64ExactR88(json.Number("-1")); ok {
		t.Fatal("expected false for negative json.Number uint64")
	}
	if _, ok := esqlAsUint64ExactR88(json.Number("1.5")); ok {
		t.Fatal("expected false for float json.Number uint64")
	}
	if u, ok := esqlAsUint64ExactR88(json.Number("18446744073709551615")); !ok || u != math.MaxUint64 {
		t.Fatalf("expected MaxUint64, got %d %v", u, ok)
	}
	if f, ok := esqlAsFloat64ExactR88(json.Number("2.5")); !ok || f != 2.5 {
		t.Fatalf("expected 2.5, got %v %v", f, ok)
	}
	if _, ok := esqlAsFloat64ExactR88(json.Number("bad")); ok {
		t.Fatal("expected false for bad json.Number float64")
	}
	// round56_features.go:5072 (compareESQLValues with json.Number)
	if cmp := compareESQLValues(json.Number("18446744073709551615"), json.Number("10")); cmp <= 0 {
		t.Fatalf("expected >0 comparing MaxUint64 vs 10, got %d", cmp)
	}
	if cmp := compareESQLValues(json.Number("1.5"), json.Number("2.5")); cmp >= 0 {
		t.Fatalf("expected <0 comparing 1.5 vs 2.5, got %d", cmp)
	}

	// round72_ecosystem_parity.go:1495-1548 (PPL head/top/rare/fillnull errors)
	pplErrCases := []string{
		"source=idx | head 1 from -1",
		"source=idx | head 1 from abc",
		"source=idx | head 1 extra 2 3",
		"source=idx | top",
		"source=idx | top 10",
		"source=idx | rare",
		"source=idx | rare 5",
		"source=idx | fillnull with",
	}
	for _, q := range pplErrCases {
		if _, _, err := translateOpenSearchPPLToESQLWithOffsetR88(q); err == nil {
			t.Fatalf("expected error for PPL query %q", q)
		}
	}

	// round72_ecosystem_parity.go:1614-1620 (PPL head N FROM offset slicing)
	srv := NewServer("es_r88cd", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	_, _ = r88CovDReq(t, h, http.MethodPut, "/r88cd_ppl", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, "", "")
	_, _ = r88CovDReq(t, h, http.MethodPost, "/r88cd_ppl/_doc/1?refresh=true", `{"k":"a","n":1}`, "", "")
	_, _ = r88CovDReq(t, h, http.MethodPost, "/r88cd_ppl/_doc/2?refresh=true", `{"k":"b","n":2}`, "", "")
	_, _ = r88CovDReq(t, h, http.MethodPost, "/r88cd_ppl/_doc/3?refresh=true", `{"k":"c","n":3}`, "", "")
	code, body := r88CovDReq(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":"source=r88cd_ppl | sort n | head 1 from 1"}`, "", "")
	if code != http.StatusOK || !strings.Contains(body, `"total":1`) {
		t.Fatalf("expected 200 total:1 for PPL head 1 from 1, got %d %s", code, body)
	}
	code, body = r88CovDReq(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":"source=r88cd_ppl | sort n | head 2 from 99"}`, "", "")
	if code != http.StatusOK || !strings.Contains(body, `"total":0`) {
		t.Fatalf("expected 200 total:0 for PPL offset past end, got %d %s", code, body)
	}

	// round72_ecosystem_parity.go:576-585 (linear retriever negative weight & unknown normalizer)
	negW := -1.0
	linReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/r88cd_ppl/_search", nil)
	if _, st, _, _ := srv.executeLinearRetrieverSearchR72(context.Background(), linReq, "r88cd_ppl", []string{"r88cd_ppl"}, &esast.SearchRequest{
		Retriever: &esast.RetrieverSpec{
			Linear: &esast.LinearRetrieverSpec{
				Retrievers: []esast.LinearSubRetrieverSpec{{
					Retriever: &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{}},
					Weight:    &negW,
				}},
			},
		},
	}, time.Now()); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative linear weight, got %d", st)
	}
	if _, st, _, _ := srv.executeLinearRetrieverSearchR72(context.Background(), linReq, "r88cd_ppl", []string{"r88cd_ppl"}, &esast.SearchRequest{
		Retriever: &esast.RetrieverSpec{
			Linear: &esast.LinearRetrieverSpec{
				Retrievers: []esast.LinearSubRetrieverSpec{{
					Retriever:  &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{}},
					Normalizer: "bogus_norm",
				}},
			},
		},
	}, time.Now()); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown linear normalizer, got %d", st)
	}

	// bm25_cache.go:839-842 (skipped_doris_score metric when UseDoris4SearchFunc=true)
	bm25Wrap := struct{ *MemoryBackend }{MemoryBackend: NewMemoryBackend(false)}
	bm25Srv := NewServer("es_r88cd_bm25", bm25Wrap, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = bm25Srv.Close(context.Background()) })
	scText := schema.CompileIndexSchema("es_r88cd_bm25", "r88cd_bm25", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"body": {Type: "text"}},
	})
	bmOpts := transpiler.TranspilerOptions{UseDoris4SearchFunc: true, ES8Compat: true}
	bm25Srv.populateCorpusBM25StatsWithCacheR67(context.Background(), scText, &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "hello"}}},
	}, &bmOpts)
}

func TestRound88CovD_TemplatesExplainAndCRUDMultiStmt(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r88cd_tpl", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// Auth setup for RBAC branches in round48_features.go:488-492,4684-4687 and server.go:4016-4018,4476-4480.
	srv.mu.Lock()
	srv.securityUsers["elastic"] = map[string]any{
		"username":          "elastic",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	srv.securityRoles["r88cd_other"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"r88cd_allowed"}, "privileges": []any{"read"}}},
	}
	srv.securityUsers["r88cd_u"] = map[string]any{
		"username":          "r88cd_u",
		"roles":             []string{"r88cd_other"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("UserPass1!"),
	}
	srv.mu.Unlock()

	_, _ = r88CovDReq(t, h, http.MethodPut, "/r88cd_idx", `{"mappings":{"properties":{"kw":{"type":"keyword"},"n":{"type":"long"}}}}`, "elastic", "AdminPass1!")
	_, _ = r88CovDReq(t, h, http.MethodPost, "/r88cd_idx/_doc/1?refresh=true", `{"kw":"alpha","n":10}`, "elastic", "AdminPass1!")

	// round48_features.go:488-492 (_scripts/painless/_execute RBAC denial on unauthorized index)
	if code, _ := r88CovDReq(t, h, http.MethodPost, "/_scripts/painless/_execute",
		`{"script":{"source":"1+1"},"context":"filter","context_setup":{"index":"r88cd_idx","document":{"kw":"a"}}}`, "r88cd_u", "UserPass1!"); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _scripts/painless/_execute, got %d", code)
	}
	// round48_features.go:503-505 (_scripts/painless/_execute stripping internal-only params leaving empty map)
	if code, _ := r88CovDReq(t, h, http.MethodPost, "/_scripts/painless/_execute",
		`{"script":{"source":"params.size()","params":{"__internal":"x"}}}`, "elastic", "AdminPass1!"); code != http.StatusOK {
		t.Fatalf("expected 200 for stripped internal params _execute, got %d", code)
	}

	// round48_features.go:4684-4687 (/_cache/clear RBAC denial on unauthorized index)
	if code, _ := r88CovDReq(t, h, http.MethodPost, "/r88cd_idx/_cache/clear", "", "r88cd_u", "UserPass1!"); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _cache/clear, got %d", code)
	}
	// server.go:4016-4018 (/_ilm/explain RBAC denial)
	if code, _ := r88CovDReq(t, h, http.MethodGet, "/r88cd_idx/_ilm/explain", "", "r88cd_u", "UserPass1!"); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _ilm/explain, got %d", code)
	}
	// server.go:4476-4480 (/_flush RBAC denial)
	if code, _ := r88CovDReq(t, h, http.MethodPost, "/r88cd_idx/_flush", "", "r88cd_u", "UserPass1!"); code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _flush, got %d", code)
	}
	// server.go:5122-5124 (findClosedTargetIndex via alias pointing to closed index)
	_, _ = r88CovDReq(t, h, http.MethodPut, "/r88cd_cl", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, "elastic", "AdminPass1!")
	_, _ = r88CovDReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r88cd_cl","alias":"r88cd_cl_al"}}]}`, "elastic", "AdminPass1!")
	_, _ = r88CovDReq(t, h, http.MethodPost, "/r88cd_cl/_close", "", "elastic", "AdminPass1!")
	clReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/r88cd_cl_al/_search", nil)
	if got := srv.findClosedTargetIndex(clReq, "r88cd_cl_al"); got != "r88cd_cl" {
		t.Fatalf("expected closed alias target r88cd_cl, got %q", got)
	}

	// round48_features.go:2031-2036, 2299-2304, 2455-2466 (invalid rendered JSON in _render/template, _search/template, _msearch/template)
	if code, _ := r88CovDReq(t, h, http.MethodPost, "/_render/template", `{"source":"{not json {{x}}","params":{"x":"}"}}`, "elastic", "AdminPass1!"); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid rendered _render/template, got %d", code)
	}
	if code, _ := r88CovDReq(t, h, http.MethodPost, "/r88cd_idx/_search/template", `{"source":"{not json {{x}}","params":{"x":"}"}}`, "elastic", "AdminPass1!"); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid rendered _search/template, got %d", code)
	}
	msearchTpl := "{\"index\":\"r88cd_idx\"}\n{\"source\":\"{not json {{x}}\",\"params\":{\"x\":\"}\"}}\n"
	if code, body := r88CovDReq(t, h, http.MethodPost, "/_msearch/template", msearchTpl, "elastic", "AdminPass1!"); code != http.StatusOK || !strings.Contains(body, `"status":400`) {
		t.Fatalf("expected 200 with per-item 400 for invalid _msearch/template, got %d %s", code, body)
	}

	// features.go:4233-4243 (_explain with script_score.min_score and function_score.min_score)
	if code, body := r88CovDReq(t, h, http.MethodPost, "/r88cd_idx/_explain/1",
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"def x = doc['n'].value; return x * 0.0 + 1.0;"},"min_score":99.0}}}`, "elastic", "AdminPass1!"); code != http.StatusOK || !strings.Contains(body, `"matched":false`) {
		t.Fatalf("expected 200 script_score min_score explain, got %d %s", code, body)
	}
	if code, body := r88CovDReq(t, h, http.MethodPost, "/r88cd_idx/_explain/1",
		`{"query":{"function_score":{"query":{"match_all":{}},"functions":[{"script_score":{"script":{"source":"def x = doc['n'].value; return x * 0.0 + 1.0;"}}}],"min_score":99.0}}}`, "elastic", "AdminPass1!"); code != http.StatusOK || !strings.Contains(body, `"matched":false`) {
		t.Fatalf("expected 200 function_score min_score explain, got %d %s", code, body)
	}

	// round61_server_crud_indices.go:2143-2148 (ValidateTSDBRuntimeShadowing) & 2157-2162 (ValidateSyntheticSourceMapping)
	_, _ = r88CovDReq(t, h, http.MethodPut, "/r88cd_ts", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}`, "elastic", "AdminPass1!")
	if code, _ := r88CovDReq(t, h, http.MethodPut, "/r88cd_ts/_mapping", `{"runtime":{"@timestamp":{"type":"date"}}}`, "elastic", "AdminPass1!"); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for TSDB runtime shadowing @timestamp, got %d", code)
	}
	if code, _ := r88CovDReq(t, h, http.MethodPut, "/r88cd_idx/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"bad_alias":{"type":"alias","path":"kw"}}}`, "elastic", "AdminPass1!"); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid synthetic source mapping, got %d", code)
	}

	// round61_server_crud_indices.go:3885-3897 (cleared scroll session cleanup)
	scrollID := "r88cd_cleared_scroll"
	stScroll := getOrCreateServerStateR61CRUD(srv)
	stScroll.mu.Lock()
	stScroll.scrollSessions[scrollID] = &scrollSessionStateR61CRUD{
		Tokens:      []string{scrollID},
		Index:       "r88cd_idx",
		Cleared:     true,
		ExpiresAtMs: time.Now().Add(time.Minute).UnixMilli(),
	}
	stScroll.mu.Unlock()
	if code, _ := r88CovDReq(t, h, http.MethodPost, "/_search/scroll", `{"scroll_id":"`+scrollID+`"}`, "elastic", "AdminPass1!"); code != http.StatusNotFound {
		t.Fatalf("expected 404 for cleared scroll session, got %d", code)
	}

	// security_rbac.go:1944-1946 (roleIndexEntriesMatchingTargetLockedR67 alias pointing to restricted index)
	roleMap := map[string]any{"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"read"}}}}
	if _, ok := roleIndexEntriesMatchingTargetLockedR67(roleMap, "r88cd_alias", map[string][]string{"r88cd_alias": {".security-7"}}, []string{"read"}); ok {
		t.Fatal("expected alias to .security-7 to be denied for wildcard role without allow_restricted_indices")
	}

	// round49_features_security_inference.go:1250-1254 (privilege application store limit)
	srv.mu.Lock()
	origPrivs := srv.securityPrivileges
	bigPrivs := make(map[string]map[string]map[string]any, maxAdminStoreEntriesR67)
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		bigPrivs["app_"+strconv.Itoa(i)] = map[string]map[string]any{}
	}
	srv.securityPrivileges = bigPrivs
	srv.mu.Unlock()
	code, _ := r88CovDReq(t, h, http.MethodPut, "/_security/privilege", `{"overflow_app":{"read_it":{"actions":["read"]}}}`, "elastic", "AdminPass1!")
	srv.mu.Lock()
	srv.securityPrivileges = origPrivs
	srv.mu.Unlock()
	if code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 at privilege app store cap, got %d", code)
	}
}
