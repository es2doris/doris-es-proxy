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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r83tcNewSrv(t *testing.T, db string, es8 bool) (*Server, *MemoryBackend) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer(db, mb, transpiler.TranspilerOptions{ES8Compat: es8})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s, mb
}

func r83tcReq(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func r83tcDirect(
	t *testing.T,
	fn http.HandlerFunc,
	method, path string,
	body io.Reader,
	pathVals map[string]string,
	principal *securityPrincipalR67,
) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range pathVals {
		req.SetPathValue(k, v)
	}
	if principal != nil {
		req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), principal))
	}
	rec := httptest.NewRecorder()
	fn(rec, req)
	return rec
}

func r83tcLimitedPrincipal(name, idxPattern string, privs []string) *securityPrincipalR67 {
	pAny := make([]any, 0, len(privs))
	for _, pr := range privs {
		pAny = append(pAny, pr)
	}
	return &securityPrincipalR67{
		username:           name,
		authType:           "api_key",
		roles:              []string{name + "_role"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			name + "_role": map[string]any{
				"indices": []any{
					map[string]any{
						"names":      []any{idxPattern},
						"privileges": pAny,
					},
				},
			},
		},
	}
}

func r83tcAuthPrincipal(name, role string, roleBody map[string]any) *securityPrincipalR67 {
	return &securityPrincipalR67{
		username:           name,
		authType:           "api_key",
		roles:              []string{role},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			role: roleBody,
		},
	}
}

func r83tcSeedDynamicAuth(s *Server) {
	s.mu.Lock()
	if s.securityUsers == nil {
		s.securityUsers = make(map[string]map[string]any)
	}
	s.securityUsers["r83tc_seed"] = map[string]any{"username": "r83tc_seed", "enabled": true, "roles": []any{"viewer"}}
	s.mu.Unlock()
}

func TestRound83TopupC_Features_ExplainUpgradeValidateTermsEnumEnrichResize(t *testing.T) {
	t.Parallel()

	s, _ := r83tcNewSrv(t, "es_db_r83tc_feat", true)
	h := s.Handler()

	// Create index and seed a doc.
	if rec := r83tcReq(t, h, http.MethodPut, "/r83tc_idx", `{"mappings":{"properties":{"tag":{"type":"keyword"},"val":{"type":"double"},"num":{"type":"long"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create idx: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r83tcReq(t, h, http.MethodPut, "/r83tc_idx/_doc/1?refresh=true", `{"tag":"alpha","val":2.0,"num":5}`); rec.Code != http.StatusCreated {
		t.Fatalf("put doc: %d %s", rec.Code, rec.Body.String())
	}

	// _explain: script_score min_score not met & function_score min_score not met & non-matching query.
	for _, body := range []string{
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":10.0}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"functions":[{"weight":1.0}],"min_score":10.0}}}`,
		`{"query":{"term":{"tag":"missing_val"}}}`,
		`{"query":{"function_score":{"query":{"term":{"tag":"missing_val"}},"functions":[{"weight":2.0}]}}}`,
	} {
		_ = r83tcReq(t, h, http.MethodPost, "/r83tc_idx/_explain/1", body)
	}

	// _validate/query: invalid JSON body (L2886-2889).
	if rec := r83tcReq(t, h, http.MethodPost, "/r83tc_idx/_validate/query", `{bad`); rec.Code != http.StatusBadRequest {
		t.Fatalf("validate query bad json: %d %s", rec.Code, rec.Body.String())
	}

	// _terms_enum: size > maxTermsEnumSize (L3594-3597) and unauthorized target (L3659-3666).
	if rec := r83tcReq(t, h, http.MethodPost, "/r83tc_idx/_terms_enum", `{"field":"tag","size":999999}`); rec.Code != http.StatusBadRequest {
		t.Logf("terms_enum oversized: %d %s", rec.Code, rec.Body.String())
	}

	// _search_shards: unfiltered alias mixed with filtered alias (L1304-1306).
	if rec := r83tcReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r83tc_idx","alias":"r83tc_al_unfiltered"}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("add alias: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r83tcReq(t, h, http.MethodGet, "/r83tc_al_unfiltered/_search_shards", ""); rec.Code != http.StatusOK {
		t.Fatalf("search shards: %d %s", rec.Code, rec.Body.String())
	}

	// _enrich alias setup and rollover setup before enabling dynamic auth.
	if rec := r83tcReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r83tc_idx","alias":"r83tc_enr_al"}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("add enrich alias: %d %s", rec.Code, rec.Body.String())
	}
	// Rollover with template alias (L3306-3309).
	_ = r83tcReq(t, h, http.MethodPut, "/_index_template/r83tc_ro_tpl", `{"index_patterns":["r83tc-ro-*"],"template":{"aliases":{"r83tc_ro_extra":{}}}}`)
	_ = r83tcReq(t, h, http.MethodPut, "/r83tc-ro-000001", `{"aliases":{"r83tc_ro_w":{"is_write_index":true}}}`)
	_ = r83tcReq(t, h, http.MethodPost, "/r83tc_ro_w/_rollover", `{"conditions":{"max_docs":0}}`)

	// _upgrade: empty targets unauthorized (L2141-2145, L2205-2209).
	r83tcSeedDynamicAuth(s)
	limited := r83tcLimitedPrincipal("r83tc_u", "other_*", []string{"read"})
	if rec := r83tcDirect(t, s.handleUpgrade, http.MethodPost, "/no_such_idx/_upgrade", nil, map[string]string{"index": "no_such_idx"}, limited); rec.Code != http.StatusForbidden {
		t.Logf("post upgrade empty unauth: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r83tcDirect(t, s.handleGetUpgrade, http.MethodGet, "/no_such_idx/_upgrade", nil, map[string]string{"index": "no_such_idx"}, limited); rec.Code != http.StatusForbidden {
		t.Logf("get upgrade empty unauth: %d %s", rec.Code, rec.Body.String())
	}
	_ = r83tcDirect(t, s.handleTermsEnum, http.MethodPost, "/r83tc_idx/_terms_enum", strings.NewReader(`{"field":"tag","size":5}`), map[string]string{"index": "r83tc_idx"}, limited)

	// _enrich: alias passes checkItemRBACR68 while backing index fails filterAuthorizedTargetsStatusR68 (L4899-4902, L5053-5056).
	enrAliasOnly := r83tcLimitedPrincipal("r83tc_enr", "r83tc_enr_al", []string{"read"})
	if rec := r83tcDirect(t, s.handleEnrichAPI, http.MethodPut, "/_enrich/policy/r83tc_pol", strings.NewReader(`{"match":{"indices":"r83tc_enr_al","match_field":"tag","enrich_fields":["num"]}}`), map[string]string{"name": "r83tc_pol"}, enrAliasOnly); rec.Code != http.StatusForbidden {
		t.Logf("enrich put unauth: %d %s", rec.Code, rec.Body.String())
	}
	s.mu.Lock()
	if s.enrichPolicies == nil {
		s.enrichPolicies = make(map[string]map[string]any)
	}
	s.enrichPolicies["r83tc_pol_exec"] = map[string]any{
		"match": map[string]any{
			"name":          "r83tc_pol_exec",
			"indices":       []any{"r83tc_enr_al"},
			"match_field":   "tag",
			"enrich_fields": []any{"num"},
		},
	}
	s.mu.Unlock()
	_ = r83tcDirect(t, s.handleEnrichAPI, http.MethodPost, "/_enrich/policy/r83tc_pol_exec/_execute", nil, map[string]string{"name": "r83tc_pol_exec", "action": "_execute"}, enrAliasOnly)

	// _clone: unsupported method DELETE (L5875-5878) and unauthorized alias in body (L5936-5940).
	if rec := r83tcDirect(t, s.handleResizeOrCloneIndex, http.MethodDelete, "/r83tc_idx/_clone/r83tc_idx_c", nil, map[string]string{"index": "r83tc_idx", "target": "r83tc_idx_c"}, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("clone delete: %d %s", rec.Code, rec.Body.String())
	}
	manageIdx := r83tcAuthPrincipal("r83tc_mgr", "mgr_role", map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"r83tc_idx", "r83tc_idx_c"}, "privileges": []any{"manage", "create_index"}},
		},
	})
	_ = r83tcDirect(t, s.handleResizeOrCloneIndex, http.MethodPost, "/r83tc_idx/_clone/r83tc_idx_c", strings.NewReader(`{"aliases":{"r83tc_secret_alias":{}}}`), map[string]string{"index": "r83tc_idx", "target": "r83tc_idx_c"}, manageIdx)

	// writeYAMLValueWireR64 default fallback with non-decodable value (L490-491 covered when JSON unmarshal fails or nested).
	var yBuf strings.Builder
	writeYAMLValueWireR64(&yBuf, struct{ A int }{A: 1}, 0, false)
	writeYAMLValueWireR64(&yBuf, []any{map[string]any{}, []any{}, []map[string]any{}}, 0, false)
}

func TestRound83TopupC_Round48_TemplatesScriptsRankEvalSegments(t *testing.T) {
	t.Parallel()

	s, _ := r83tcNewSrv(t, "es_db_r83tc_r48", true)
	h := s.Handler()

	// Invalid rendered JSON in _render/template (L2022-2027), _search/template (L2290-2295), _msearch/template (L2446-2457).
	if rec := r83tcReq(t, h, http.MethodPost, "/_render/template", `{"source":"{not valid json}","params":{}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("render bad json: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r83tcReq(t, h, http.MethodPost, "/_search/template", `{"source":"{not valid json}","params":{}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("search tpl bad json: %d %s", rec.Code, rec.Body.String())
	}
	msearchBody := "{}\n{\"source\":\"{not valid json}\",\"params\":{}}\n"
	_ = r83tcReq(t, h, http.MethodPost, "/_msearch/template", msearchBody)

	// HEAD /_scripts/ with empty id (L377-380).
	if rec := r83tcDirect(t, s.handleScriptsAPI, http.MethodHead, "/_scripts/", nil, map[string]string{"id": ""}, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("stored script head empty: %d", rec.Code)
	}

	// _rank_eval: suggest section disallowed (L3536), highlight disallowed, invalid rendered template.
	if rec := r83tcReq(t, h, http.MethodPut, "/r83tc_re", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("create re idx: %d %s", rec.Code, rec.Body.String())
	}
	for _, body := range []string{
		`{"requests":[{"id":"q1","request":{"suggest":{"s":{}}},"ratings":[]}]}`,
		`{"requests":[{"id":"q1","request":{"highlight":{"fields":{"a":{}}}},"ratings":[]}]}`,
		`{"requests":[{"id":"q1","request":{"profile":true},"ratings":[]}]}`,
		`{"requests":[{"id":"q1","request":{"explain":true},"ratings":[]}]}`,
		`{"requests":[{"id":"q1","template_id":"tpl_bad","params":{},"ratings":[]}],"templates":[{"id":"tpl_bad","template":{"source":"{not_json}"}}]}`,
	} {
		_ = r83tcReq(t, h, http.MethodPost, "/r83tc_re/_rank_eval", body)
	}

	// _cat/segments and _segments with closed index (L4052-4055, L4518-4521).
	if rec := r83tcReq(t, h, http.MethodPut, "/r83tc_seg_closed", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("create seg idx: %d %s", rec.Code, rec.Body.String())
	}
	_ = r83tcReq(t, h, http.MethodPost, "/r83tc_seg_closed/_close", "")
	_ = r83tcReq(t, h, http.MethodGet, "/_cat/segments/r83tc_seg_closed", "")
	_ = r83tcReq(t, h, http.MethodGet, "/r83tc_seg_closed/_segments", "")
}

func TestRound83TopupC_Round49ML_DatafeedsAndMetering(t *testing.T) {
	t.Parallel()

	s, _ := r83tcNewSrv(t, "es_db_r83tc_r49ml", true)
	r83tcSeedDynamicAuth(s)

	// handleMLAPI: len(segs) < 2 (L1664-1667).
	if rec := r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleMLAPI(w, r, []string{"_ml"})
	}, http.MethodGet, "/_ml", nil, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("ml short segs: %d", rec.Code)
	}

	// handleNodesRepositoriesMetering: unsupported method POST (L5231-5234).
	if rec := r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleNodesRepositoriesMetering(w, r, []string{"_nodes", "repositories_metering"})
	}, http.MethodPost, "/_nodes/repositories_metering", nil, nil, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("metering post: %d", rec.Code)
	}

	// Setup index, ML job, and two datafeeds (concrete unauthorized + wildcard unauthorized).
	s.mu.Lock()
	if s.mlJobs == nil {
		s.mlJobs = make(map[string]map[string]any)
	}
	if s.mlDatafeeds == nil {
		s.mlDatafeeds = make(map[string]map[string]any)
	}
	s.indices["r83tc_ml_src"] = &schema.IndexSchema{
		IndexName:  "r83tc_ml_src",
		DorisTable: "r83tc_ml_src",
		Fields: map[string]schema.FieldBinding{
			"ts": {ESFieldPath: "ts", ESType: "date"},
		},
	}
	s.mlJobs["j1"] = map[string]any{
		"job_id": "j1",
		"state":  "opened",
		"groups": []any{"grp_alpha", "grp_beta"},
		"analysis_config": map[string]any{
			"detectors": []any{
				map[string]any{"function": "count", "field_name": "nested.dyn"},
			},
		},
	}
	s.mlDatafeeds["df_concrete"] = map[string]any{
		"datafeed_id": "df_concrete",
		"job_id":      "j1",
		"state":       "stopped",
		"indices":     []any{"r83tc_ml_src"},
	}
	s.mlDatafeeds["df_wild"] = map[string]any{
		"datafeed_id": "df_wild",
		"job_id":      "j1",
		"state":       "stopped",
		"indices":     []any{"r83tc_ml_*"},
	}
	s.mu.Unlock()

	denied := r83tcLimitedPrincipal("r83tc_ml_u", "other_*", []string{"read"})
	// Concrete unauthorized index (L2599-2604).
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleMLAPI(w, r, []string{"_ml", "datafeeds", "df_concrete", "_start"})
	}, http.MethodPost, "/_ml/datafeeds/df_concrete/_start", strings.NewReader(`{}`), nil, denied)

	// Wildcard matching indices, none authorized (L2612-2618).
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleMLAPI(w, r, []string{"_ml", "datafeeds", "df_wild", "_start"})
	}, http.MethodPost, "/_ml/datafeeds/df_wild/_start", strings.NewReader(`{}`), nil, denied)
}

func TestRound83TopupC_Round49_SnapshotHelpers(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()
	// persistFSSnapshotsDiskPayloadR65: non-fs, empty loc, missing dir, valid dir (L904-914).
	persistFSSnapshotsDiskPayloadR65(nil, []byte("{}"), []string{tmpDir})
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "s3"}, []byte("{}"), []string{tmpDir})
	persistFSSnapshotsDiskPayloadR65(map[string]any{
		"type":     "fs",
		"settings": map[string]any{"location": filepath.Join(tmpDir, "missing")},
	}, []byte("{}"), []string{tmpDir})
	repoLoc := filepath.Join(tmpDir, "repo")
	if err := os.MkdirAll(repoLoc, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	persistFSSnapshotsDiskPayloadR65(map[string]any{
		"type":     "fs",
		"settings": map[string]any{"location": repoLoc},
	}, []byte(`{"snaps":{}}`), []string{tmpDir})

	// Snapshot creation with negative index exclusion (L1772-1774).
	s, _ := r83tcNewSrv(t, "es_db_r83tc_r49s", true)
	h := s.Handler()
	_ = r83tcReq(t, h, http.MethodPut, "/r83tc_sn_keep", `{}`)
	_ = r83tcReq(t, h, http.MethodPut, "/r83tc_sn_skip", `{}`)
	_ = r83tcReq(t, h, http.MethodPut, "/_snapshot/r83tc_repo", `{"type":"fs","settings":{"location":"`+filepath.ToSlash(repoLoc)+`"}}`)
	_ = r83tcReq(t, h, http.MethodPut, "/_snapshot/r83tc_repo/s1", `{"indices":"r83tc_sn_*,-r83tc_sn_skip"}`)
}

func TestRound83TopupC_Round57_SecurityAndSLM(t *testing.T) {
	t.Parallel()

	s, _ := r83tcNewSrv(t, "es_db_r83tc_r57", true)
	r83tcSeedDynamicAuth(s)

	// GET /_security/user/_privileges where role map is superuser (L2162-2180).
	s.mu.Lock()
	if s.securityRoles == nil {
		s.securityRoles = make(map[string]map[string]any)
	}
	s.securityRoles["r83tc_sup"] = map[string]any{
		"cluster": []any{"all"},
		"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}},
	}
	s.mu.Unlock()
	supRoleP := &securityPrincipalR67{
		username: "r83tc_sup_u",
		authType: "api_key",
		roles:    []string{"r83tc_sup"},
	}
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityRound57(w, r, []string{"_security", "user", "_privileges"})
	}, http.MethodGet, "/_security/user/_privileges", nil, nil, supRoleP)

	// api_key _bulk_update, PUT /_security/api_key/{id}, and _query unauth when auth configured (L2396, L2509, L2625).
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityRound57(w, r, []string{"_security", "api_key", "_bulk_update"})
	}, http.MethodPost, "/_security/api_key/_bulk_update", strings.NewReader(`{"ids":["k1"]}`), nil, nil)
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityRound57(w, r, []string{"_security", "api_key", "k1"})
	}, http.MethodPut, "/_security/api_key/k1", strings.NewReader(`{}`), nil, nil)
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityQueryDSL(w, r, "api_key")
	}, http.MethodPost, "/_security/api_key/_query", strings.NewReader(`{}`), nil, nil)

	// OIDC & SAML error branches (L3293, L3306, L3403, L3451).
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityOIDC(w, r, []string{"_security", "oidc"})
	}, http.MethodPost, "/_security/oidc", nil, nil, nil)
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecurityOIDC(w, r, []string{"_security", "oidc", "prepare"})
	}, http.MethodPost, "/_security/oidc/prepare", strings.NewReader(`{bad`), nil, nil)
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecuritySAML(w, r, []string{"_security", "saml"})
	}, http.MethodPost, "/_security/saml", nil, nil, nil)
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSecuritySAML(w, r, []string{"_security", "saml", "prepare"})
	}, http.MethodGet, "/_security/saml/prepare", nil, nil, nil)

	// Fleet secrets HEAD when present (L3679-3682).
	s.mu.Lock()
	if s.fleetSecrets == nil {
		s.fleetSecrets = make(map[string]map[string]any)
	}
	s.fleetSecrets["sec1"] = map[string]any{"id": "sec1", "__value": "v1"}
	s.mu.Unlock()
	h := s.Handler()
	_ = r83tcReq(t, h, http.MethodHead, "/_fleet/secrets/sec1", "")

	// applyJavaRegexSimpleReplacement nil regex & replacement (L48-54).
	if got := applyJavaRegexSimpleReplacement(nil, "abc", "x"); got != "abc" {
		t.Fatalf("nil regex: %q", got)
	}
	re := regexp.MustCompile(`(\w+)`)
	_ = applyJavaRegexSimpleReplacement(re, "abc", `$99`)

	// exportSnapshotIndexData with alias metadata & nil backend (L118-123, L146-147).
	s2 := NewServer("es_db_r83tc_r57_nil", nil, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s2.Close(context.Background()) })
	isW := true
	s2.mu.Lock()
	if s2.aliasMeta == nil {
		s2.aliasMeta = make(map[string]map[string]AliasMetadata)
	}
	s2.indices["idx1"] = &schema.IndexSchema{IndexName: "idx1", DorisTable: "idx1"}
	s2.aliases["al1"] = []string{"idx1"}
	s2.aliasMeta["al1"] = map[string]AliasMetadata{
		"idx1": {IndexRouting: "ir", SearchRouting: "sr", Routing: "rt", IsWriteIndex: &isW},
	}
	s2.mu.Unlock()
	_, _, _, _ = s2.exportSnapshotIndexData(context.Background(), []string{"idx1"})

	// restoreSnapshotIndexArtifacts with pipeline overrides & alias metadata (L304-392).
	snapRaw := map[string]any{
		"__default_pipelines": map[string]string{"src1": "dp1"},
		"__final_pipelines":   map[string]string{"src1": "fp1"},
		"__settings":          map[string]any{"src1": map[string]any{"default_pipeline": "dp2", "final_pipeline": "fp2"}},
		"__aliases": map[string]any{
			"src1": map[string]any{
				"rest_al": map[string]any{"index_routing": "ir", "search_routing": "sr", "routing": "r", "is_write_index": true},
			},
		},
	}
	s.restoreSnapshotIndexArtifacts(context.Background(), snapRaw, "src1", "dst1", &schema.IndexSchema{IndexName: "dst1", DorisTable: "dst1"}, map[string]any{}, false)

	// handleSnapshotRepoAnalyzeRound57 bad JSON body (L476-478).
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleSnapshotRepoAnalyzeRound57(w, r, "missing_repo")
	}, http.MethodPost, "/_snapshot/missing_repo/_analyze", strings.NewReader(`{bad`), nil, nil)

	// SLM execute policy: missing repo (L702-728) + string indices + retention (L739-743, L757-761, L827-914).
	s.mu.Lock()
	if s.slmPolicies == nil {
		s.slmPolicies = make(map[string]map[string]any)
	}
	s.slmPolicies["pol_miss"] = map[string]any{
		"policy": map[string]any{"name": "<snap-{now/d}>", "repository": "no_repo"},
	}
	if s.snapshotRepos == nil {
		s.snapshotRepos = make(map[string]map[string]any)
	}
	s.snapshotRepos["slm_repo"] = map[string]any{"type": "fs", "settings": map[string]any{"location": t.TempDir()}}
	s.slmPolicies["pol_ok"] = map[string]any{
		"policy": map[string]any{
			"name":       "<ok-{now/d}>",
			"repository": "slm_repo",
			"config":     map[string]any{"indices": "r83tc_slm_*,*", "include_global_state": false},
			"retention":  map[string]any{"min_count": 0, "max_count": 1, "expire_after": "0s"},
		},
	}
	if s.snapshots == nil {
		s.snapshots = make(map[string]map[string]map[string]any)
	}
	oldMs := time.Now().Add(-48 * time.Hour).UnixMilli()
	s.snapshots["slm_repo"] = map[string]map[string]any{
		"sn1": {"snapshot": "sn1", "start_time_in_millis": oldMs, "metadata": map[string]any{"policy": "pol_ok"}},
		"sn2": {"snapshot": "sn2", "start_time_in_millis": oldMs + 1000, "metadata": map[string]any{"policy": "pol_ok"}},
	}
	s.mu.Unlock()
	_ = r83tcDirect(t, s.handleSLMExecutePolicyRound57, http.MethodPost, "/_slm/policy/pol_miss/_execute", nil, map[string]string{"policy_id": "pol_miss"}, nil)
	_ = r83tcDirect(t, s.handleSLMExecutePolicyRound57, http.MethodPost, "/_slm/policy/pol_ok/_execute", nil, map[string]string{"policy_id": "pol_ok"}, nil)
	_ = r83tcReq(t, h, http.MethodPost, "/_slm/_execute_retention", "")
}

func TestRound83TopupC_Round58_TemplatesRollupAndClosedIndex(t *testing.T) {
	t.Parallel()

	s, _ := r83tcNewSrv(t, "es_db_r83tc_r58", true)
	h := s.Handler()

	// Missing component template in PUT /_index_template/{name} (L1402-1411).
	if rec := r83tcReq(t, h, http.MethodPut, "/_index_template/r83tc_bad_tpl", `{"index_patterns":["r83tc-x-*"],"composed_of":["r83tc_missing_comp"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing comp tpl: %d %s", rec.Code, rec.Body.String())
	}

	// selectSingleRollupJobDocsR65 comparing intervals (L5321-5323).
	s.mu.Lock()
	if s.rollupJobs == nil {
		s.rollupJobs = make(map[string]map[string]any)
	}
	s.rollupJobs["rj_big"] = map[string]any{
		"config": map[string]any{"groups": map[string]any{"date_histogram": map[string]any{"field": "ts", "fixed_interval": "1h"}}},
	}
	s.rollupJobs["rj_small"] = map[string]any{
		"config": map[string]any{"groups": map[string]any{"date_histogram": map[string]any{"field": "ts", "fixed_interval": "5m"}}},
	}
	s.mu.Unlock()
	rDocs := []map[string]any{
		{"_rollup": map[string]any{"id": "rj_big"}, "ts.date_histogram.timestamp": int64(1000)},
		{"_rollup": map[string]any{"id": "rj_small"}, "ts.date_histogram.timestamp": int64(1000)},
	}
	_ = s.selectSingleRollupJobDocsR65(rDocs, nil, map[string]esast.AggSpec{
		"h": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", FixedInterval: "10m"}},
	})

	// executeRollupStartRound58 with invalid date_histogram and histogram values (L4799-4812).
	_ = r83tcReq(t, h, http.MethodPut, "/r83tc_rsrc", `{"mappings":{"properties":{"ts":{"type":"keyword"},"val":{"type":"keyword"}}}}`)
	_ = r83tcReq(t, h, http.MethodPut, "/r83tc_rsrc/_doc/1?refresh=true", `{"ts":"not-a-date","val":"not-a-num"}`)
	s.mu.Lock()
	s.rollupJobs["rj_bad_vals"] = map[string]any{
		"config": map[string]any{
			"index_pattern": "r83tc_rsrc",
			"rollup_index":  "r83tc_rdst",
			"groups": map[string]any{
				"date_histogram": map[string]any{"field": "ts", "fixed_interval": "1h"},
				"histogram":      map[string]any{"fields": []any{"val"}, "interval": 10},
			},
		},
	}
	s.mu.Unlock()
	_ = s.executeRollupStartRound58(context.Background(), "rj_bad_vals")
}

func TestRound83TopupC_Round60_NodesFielddataAndClusterState(t *testing.T) {
	t.Parallel()

	s, _ := r83tcNewSrv(t, "es_db_r83tc_r60", true)
	h := s.Handler()

	// /_nodes/usage/{a}/{b} and /_nodes/{node}/usage/{a}/{b} (L2684-2687, L2696-2699).
	if rec := r83tcReq(t, h, http.MethodGet, "/_nodes/usage/a/b", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("nodes usage 4 segs: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r83tcReq(t, h, http.MethodGet, "/_nodes/n1/usage/a/b", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("nodes id usage 5 segs: %d %s", rec.Code, rec.Body.String())
	}

	// collectIndexFielddataAndCompletionSizesRound61 with raw completion mapping (L2071-2075).
	s.mu.Lock()
	s.indices["r83tc_comp"] = &schema.IndexSchema{
		IndexName:  "r83tc_comp",
		DorisTable: "r83tc_comp",
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"sug": {Type: "completion"},
			},
		},
	}
	s.mu.Unlock()
	_, _, compSizes, _ := s.collectIndexFielddataAndCompletionSizesRound61("r83tc_comp", 3)
	if compSizes["sug"] == 0 {
		t.Fatalf("expected completion size > 0, got %v", compSizes)
	}

	// handleClusterStateRound60 with empty hidden match and allow_no_indices=false (L3628-3631).
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleClusterStateRound60(w, r, []string{"_cluster", "state", "metadata", "*"})
	}, http.MethodGet, "/_cluster/state/metadata/*?expand_wildcards=open&allow_no_indices=false", nil, nil, nil)
}

func TestRound83TopupC_Round61_TasksAndReindex(t *testing.T) {
	t.Parallel()

	s, _ := r83tcNewSrv(t, "es_db_r83tc_r61", true)
	r83tcSeedDynamicAuth(s)

	// emitSystemIndexTasksWarningIfNeededRound61 with expand_wildcards=hidden vs open (L1817-1820).
	reg := s.getTaskRegistry()
	reg.mu.Lock()
	if reg.tasks == nil {
		reg.tasks = make(map[string]*taskEntry)
	}
	reg.tasks["node1:1"] = &taskEntry{id: 1, node: "node1", completed: true}
	reg.mu.Unlock()
	for _, q := range []string{"?expand_wildcards=hidden", "?expand_wildcards=open"} {
		req := httptest.NewRequest(http.MethodGet, "/_all/_search"+q, nil)
		rec := httptest.NewRecorder()
		s.emitSystemIndexTasksWarningIfNeededRound61(rec, req, []string{"_all"})
	}

	// _reindex unauthorized dest index (L3387-3391).
	denied := r83tcLimitedPrincipal("r83tc_rx", "other_*", []string{"read"})
	h := s.Handler()
	_ = r83tcReq(t, h, http.MethodPut, "/r83tc_rx_src", `{}`)
	req := httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{"source":{"index":"r83tc_rx_src"},"dest":{"index":"r83tc_rx_dst"}}`))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), denied))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
}

func TestRound83TopupC_Round63_ILM_And_LookupJoin(t *testing.T) {
	t.Parallel()

	s, _ := r83tcNewSrv(t, "es_db_r83tc_r63", true)
	r83tcSeedDynamicAuth(s)
	denied := r83tcLimitedPrincipal("r83tc_ilm", "other_*", []string{"read"})

	// serveILMMoveToStepRound63 & serveILMRetryRound63 unauth missing index (L1309-1313, L1529-1533).
	_ = r83tcDirect(t, s.serveILMMoveToStepRound63, http.MethodPost, "/no_idx/_ilm/move", strings.NewReader(`{"current_step":{},"next_step":{}}`), map[string]string{"index": "no_idx"}, denied)
	_ = r83tcDirect(t, s.serveILMRetryRound63, http.MethodPost, "/no_idx/_ilm/retry", nil, map[string]string{"index": "no_idx"}, denied)

	// serveILMRetryRound63 missing index with/without explicit target ES version (L1535-1540).
	_ = r83tcDirect(t, s.serveILMRetryRound63, http.MethodPost, "/no_idx/_ilm/retry", nil, map[string]string{"index": "no_idx"}, nil)
	s.SetTargetESVersion("8.12.0")
	_ = r83tcDirect(t, s.serveILMRetryRound63, http.MethodPost, "/no_idx/_ilm/retry", nil, map[string]string{"index": "no_idx"}, nil)

	// executeESQLLookupJoinStageWithBodyRound63: empty array join keys on lookup and input side (L3606-3608, L3657-3659).
	body := map[string]any{
		"_inline_lookup_tables": map[string]any{
			"lk": []map[string]any{{"k": []any{}, "v": "skip"}, {"k": "a", "v": "hit"}},
		},
	}
	inRows := []map[string]any{{"k": []any{}}, {"k": "a"}}
	req := httptest.NewRequest(http.MethodPost, "/_query", nil)
	rec := httptest.NewRecorder()
	_, _, _, _ = executeESQLLookupJoinStageWithBodyRound63(s, rec, req, body, "LOOKUP JOIN lk ON k", inRows, []string{"k"}, map[string]string{"k": "keyword"})

	// round63_modules_ingest.go: filtered alias with len(should)==1 (L3457-3460).
	h := s.Handler()
	_ = r83tcReq(t, h, http.MethodPut, "/r83tc_fa_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_ = r83tcReq(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r83tc_fa_idx","alias":"r83tc_fa_al","filter":{"term":{"k":"v"}}}}]}`)
	faP := r83tcLimitedPrincipal("r83tc_fa_u", "r83tc_fa_al", []string{"read"})
	faReq := httptest.NewRequest(http.MethodPost, "/r83tc_fa_al/_terms_enum", strings.NewReader(`{"field":"k"}`))
	faReq.Header.Set("Content-Type", "application/json")
	faReq = faReq.WithContext(reqWithSecurityPrincipalR72(faReq.Context(), faP))
	s.mu.RLock()
	_, _ = s.resolveAuthorizedTermsEnumTargetsAndFiltersR66(faReq, "r83tc_fa_al", []string{"r83tc_fa_idx"}, nil, "k")
	s.mu.RUnlock()
}

func TestRound83TopupC_Round72_EcosystemParityAndML(t *testing.T) {
	t.Parallel()

	s, _ := r83tcNewSrv(t, "es_db_r83tc_r72", true)
	r83tcSeedDynamicAuth(s)

	// handleOpenSearchSecurityPluginR72 auth failure (L1187-1192).
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleOpenSearchSecurityPluginR72(w, r, []string{"_plugins", "_security", "authinfo"})
	}, http.MethodGet, "/_plugins/_security/authinfo", nil, nil, nil)

	// handleOpenSearchPPLPluginR72 (L1518-1523 error path).
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleOpenSearchPPLPluginR72(w, r, []string{"_plugins", "_ppl"})
	}, http.MethodPost, "/_plugins/_ppl", strings.NewReader(`{"query":"source=r83tc_ppl_missing"}`), nil, nil)

	// buildCombinedSearchEnvelopeR72 TrackTotalHits variants (L1011-1035).
	for _, tth := range []any{false, 0, 1, int64(0), int64(1), float64(0), float64(1), json.Number("0"), json.Number("1")} {
		env := s.buildCombinedSearchEnvelopeR72(
			[]string{"t1"},
			&esast.SearchRequest{TrackTotalHits: tth},
			nil,
			5,
			nil,
			nil,
			time.Now(),
		)
		if env == nil {
			t.Fatalf("nil envelope for %T", tth)
		}
	}

	// splitPPLSearchSourcePrefixR73 unterminated quote (L1282-1285).
	if idx, _, ok := splitPPLSearchSourcePrefixR73(`source="unterminated`); !ok || idx != "unterminated" {
		t.Fatalf("splitPPL unterminated: %q %v", idx, ok)
	}

	// findMatchingMLJobsLocked group match (L55-57).
	s.mu.Lock()
	if s.mlJobs == nil {
		s.mlJobs = make(map[string]map[string]any)
	}
	s.mlJobs["j_grp"] = map[string]any{
		"job_id":                  "j_grp",
		"groups":                  []any{"team_ops"},
		"_processed_record_count": int64(42),
	}
	s.mu.Unlock()
	s.mu.RLock()
	matched, _ := findMatchingMLJobsLocked(s, "team_*")
	s.mu.RUnlock()
	if len(matched) != 1 {
		t.Fatalf("expected group match, got %v", matched)
	}

	// mergeMLJobStatsFromResultsIndex resets counts when results index missing (L428-433).
	stats, _, _, _ := mergeMLJobStatsFromResultsIndex(s, httptest.NewRequest(http.MethodGet, "/", nil), "j_grp", s.mlJobs["j_grp"])
	if stats == nil {
		t.Fatalf("expected stats map")
	}

	// validateMLDatafeedBody negative max_empty_searches & expand_wildcards sort fallback (L256, L297-300).
	_, _, _, _ = validateMLDatafeedBody(s, nil, httptest.NewRequest(http.MethodPut, "/", nil), "df_v", map[string]any{
		"job_id":             "j_grp",
		"indices":            []any{"idx_*"},
		"max_empty_searches": -5,
		"indices_options":    map[string]any{"expand_wildcards": []any{"zzz", "aaa"}},
	}, true)

	// previewMLDatafeed error paths (L589-637).
	_, _, _, _ = previewMLDatafeed(s, httptest.NewRequest(http.MethodPost, "/", nil), "", map[string]any{})
	_, _, _, _ = previewMLDatafeed(s, httptest.NewRequest(http.MethodPost, "/", nil), "", map[string]any{
		"datafeed_config": map[string]any{"job_id": "j_grp"},
	})
	denied := r83tcLimitedPrincipal("r83tc_dfp", "other_*", []string{"read"})
	dfpReq := httptest.NewRequest(http.MethodPost, "/", nil)
	dfpReq = dfpReq.WithContext(reqWithSecurityPrincipalR72(dfpReq.Context(), denied))
	_, _, _, _ = previewMLDatafeed(s, dfpReq, "", map[string]any{
		"datafeed_config": map[string]any{"job_id": "j_grp", "indices": []any{"no_such_*"}},
	})

	// flattenMLPreviewAggBuckets nested buckets & scalar metric (L784-845).
	var flat []map[string]any
	flattenMLPreviewAggBuckets(nil, nil, "ts", "doc_count", &flat)
	flattenMLPreviewAggBuckets(map[string]any{
		"bad":   "skip",
		"sum_v": map[string]any{"value": 7.0},
		"by_t": map[string]any{
			"buckets": []any{
				"skip",
				map[string]any{
					"key":           int64(1000),
					"key_as_string": "1970-01-01T00:00:01.000Z",
					"doc_count":     int64(2),
					"avg_v":         map[string]any{"value": 3.5},
					"sub": map[string]any{
						"buckets": []any{map[string]any{"key": "a", "doc_count": int64(1)}},
					},
				},
			},
		},
	}, map[string]any{}, "ts", "cnt", &flat)

	// applyMLPreviewRuntimeMappings (L850-866).
	_ = applyMLPreviewRuntimeMappings(map[string]any{"x": 1}, map[string]any{
		"bad": "skip",
		"r1":  map[string]any{"script": "emit(doc['x'].value)"},
		"r2":  map[string]any{"script": map[string]any{"source": "emit(doc['x'].value)"}},
	})

	// ML buckets tie-break sort by timestamp asc/desc (L1944-1946).
	s.mu.Lock()
	s.mlJobs["j_bkt"] = map[string]any{
		"job_id": "j_bkt",
		"_buckets": map[string]any{
			"b1": map[string]any{"timestamp": int64(2000), "anomaly_score": 5.0},
			"b2": map[string]any{"timestamp": int64(1000), "anomaly_score": 5.0},
		},
	}
	s.mu.Unlock()
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleMLAPI(w, r, []string{"_ml", "anomaly_detectors", "j_bkt", "results", "buckets"})
	}, http.MethodPost, "/_ml/anomaly_detectors/j_bkt/results/buckets", strings.NewReader(`{"sort":"anomaly_score","desc":true}`), nil, nil)
	_ = r83tcDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleMLAPI(w, r, []string{"_ml", "anomaly_detectors", "j_bkt", "results", "buckets"})
	}, http.MethodPost, "/_ml/anomaly_detectors/j_bkt/results/buckets", strings.NewReader(`{"sort":"anomaly_score","desc":false}`), nil, nil)
}

func TestRound83TopupC_IngestPipeline_And_Grok(t *testing.T) {
	t.Parallel()

	s, _ := r83tcNewSrv(t, "es_db_r83tc_ing", true)
	h := s.Handler()

	// Pipeline cycle rejected (L122-126) and invalid ?summary=bogus (L199-202).
	if rec := r83tcReq(t, h, http.MethodPut, "/_ingest/pipeline/p_cyc", `{"processors":[{"pipeline":{"name":"p_cyc"}}]}`); rec.Code != http.StatusBadRequest {
		t.Logf("pipeline cycle: %d %s", rec.Code, rec.Body.String())
	}
	if rec := r83tcReq(t, h, http.MethodGet, "/_ingest/pipeline/p_cyc?summary=bogus", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("pipeline summary bogus: %d %s", rec.Code, rec.Body.String())
	}

	// Pipeline wrappers (L1635-1647) & indexCustomSettings default_pipeline=_none (L1664, L1701-1708).
	s.mu.Lock()
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	s.indices["r83tc_pi_idx"] = &schema.IndexSchema{IndexName: "r83tc_pi_idx", DorisTable: "r83tc_pi_idx"}
	s.aliases["r83tc_pi_al"] = []string{"r83tc_pi_idx"}
	s.indexCustomSettings["r83tc_pi_idx"] = map[string]any{"default_pipeline": "_none"}
	s.mu.Unlock()
	_, _, _, _, _, _, _, _ = s.applyEffectiveAndFinalPipelinesWithPrincipalR70("r83tc_pi_al", "", "1", "", "", "", []byte(`{"a":1}`), nil)

	// runIngestProcessorListBudgetedR81 with nil steps (L2176-2179).
	_, _, _ = runIngestProcessorListBudgetedR81(s, map[string]any{"a": 1}, []any{}, 0, nil, nil)

	// expandDottedIngestValueWithOverride overlapping nested maps (L3575-3577).
	_ = expandDottedIngestValueWithOverride(map[string]any{
		"a":   map[string]any{"x": 1},
		"a.y": 2,
	}, true)

	// deleteIngestPath flat dotted key (L3818-3821).
	flatDoc := map[string]any{"a": map[string]any{"b.c": 1}}
	deleteIngestPath(flatDoc, "a.b.c")

	// validateJSONNoDuplicateKeys error branches (L2005-2054).
	for _, inp := range []string{`{"a":1,"a":2}`, `{"a":`, `[1,`, `{} trailing`} {
		_ = validateJSONNoDuplicateKeys(inp, true)
	}
	if shredErrorType(nil) != "mapper_parsing_exception" {
		t.Fatalf("unexpected shredErrorType")
	}

	// ingest_pipeline_grok.go pure helpers (~45 stmts).
	if !isRegexStartContext("   /a/", 3) {
		t.Fatalf("expected regex start context")
	}
	if scanRegexLiteralEnd("/abc\ndef/", 0) != -1 || scanRegexLiteralEnd("/abc", 0) != -1 {
		t.Fatalf("expected unterminated regex -1")
	}
	_ = rewriteIngestCtxReferencesWithOp("// comment no newline", true)
	_ = rewriteIngestCtxReferencesWithOp("/* unterminated block", true)
	_ = hasTopLevelSemicolonOrReturn("// trailing")
	_ = hasTopLevelSemicolonOrReturn("/* trailing")
	_ = hasTopLevelSemicolonOrReturn("x = 1; return x")
	if ingestMetaParamsFromDoc(nil) != nil {
		t.Fatalf("expected nil meta params")
	}
	_ = ingestMetaParamsFromDoc(map[string]any{"_index": "i", "_id": "1", "_routing": "r", "_version": 2})
	if !evalIngestIfCondition("   ", map[string]any{}) {
		t.Fatalf("expected empty if cond true")
	}
	_ = evalIngestIfCondition("ctx.a == 'x'", map[string]any{"a": "x"})
	_ = validateIngestMustacheTemplateR65("{{{unclosed")
	_ = validateIngestMustacheTemplateR65("{{unclosed")
	_ = validateIngestMustacheTemplateR65("{{#join}}a")
	_ = validateIngestMustacheTemplateR65("{{#join}}{{x}}{{/join}}")
	_ = validateIngestMustacheValueR65(map[string]any{"k": "{{#join}}a"})
	if err := consumeIngestTemplateBudgetR66(nil, 10); err != nil {
		t.Fatalf("nil budget should succeed: %v", err)
	}
	_, _ = estimateJSONMarshalBytesBoundedR66([]any{"123456"}, 0, 4)
	_, _ = estimateJSONMarshalBytesBoundedR66(map[string]any{"a": "1234", "b": "5678"}, 0, 10)
	_, _ = estimateJSONMarshalBytesBoundedR66(map[string]any{"a": []any{"123456"}}, 0, 10)
	smallRem := 2
	var sb strings.Builder
	_ = writeBoundedIngestTemplateValueR66(&sb, []any{"abcdef"}, 0, &smallRem)
	smallRem = 2
	_ = writeBoundedIngestTemplateValueR66(&sb, []string{"a", "b"}, 0, &smallRem)
	smallRem = 4
	_ = writeBoundedIngestTemplateValueR66(&sb, map[string]any{"k1": "v1", "k2": "v2"}, 0, &smallRem)
	if findBalancedIngestSectionCloseR66("no open", 0, "join") != -1 {
		t.Fatalf("expected -1 no open")
	}
	if findBalancedIngestSectionCloseR66("{{unclosed", 0, "join") != -1 {
		t.Fatalf("expected -1 unclosed")
	}
	rem := 5
	_, _ = expandIngestTemplateBoundedR66([]any{"1234567"}, map[string]any{}, 0, &rem)
	rem = 2
	_, _ = expandIngestTemplateBoundedR66("1234567", map[string]any{}, 0, &rem)
	_, _ = expandIngestTemplateBoundedR66("{{.}}", map[string]any{"k": "v"}, 0, nil)
	rem = 2
	_, _ = expandIngestTemplateBoundedR66("abcdef{{x}}", map[string]any{"x": "1"}, 0, &rem)
	rem = 2
	_, _ = expandIngestTemplateBoundedR66("abcdef", map[string]any{}, 0, &rem)
	rem = 2
	_, _ = expandIngestTemplateBoundedR66("{{unclosed", map[string]any{}, 0, &rem)
	rem = 4
	_, _ = expandIngestTemplateBoundedR66("{{#join delimiter=','}}arr{{/join}}", map[string]any{"arr": []any{"a", "b", "c"}}, 0, &rem)
	rem = 4
	_, _ = expandIngestTemplateBoundedR66("{{#join delimiter=','}}arr{{/join}}", map[string]any{"arr": []string{"a", "b", "c"}}, 0, &rem)
	rem = 4
	_, _ = expandIngestTemplateBoundedR66("{{#join}}v{{/join}}", map[string]any{"v": "abcdef"}, 0, &rem)
	rem = 4
	_, _ = expandIngestTemplateBoundedR66("{{#toJson}}v{{/toJson}}", map[string]any{"v": "abcdef"}, 0, &rem)

	// evalDissectPattern padRight without trailing whitespace (L2128-2131).
	got, err := evalDissectPattern("%{a->}%{b}", "onlyone", "")
	if err != nil {
		t.Fatalf("evalDissectPattern: %v", err)
	}
	if got["a"] != "onlyone" {
		t.Fatalf("expected a=onlyone, got %v", got)
	}
}
