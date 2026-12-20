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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func doR86SecJSONReq(t *testing.T, srv *Server, method, target, user, pass, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestRound86_Security_APIKeyRestrictedIndicesEscalationBlocked(t *testing.T) {
	t.Parallel()
	srv, _, _ := setupR82SecServer(t)
	srv.mu.Lock()
	srv.indices["public-1"] = &schema.IndexSchema{IndexName: "public-1", DorisTable: "public_1"}
	srv.indices[".security-7"] = &schema.IndexSchema{IndexName: ".security-7", DorisTable: "sec_7"}
	srv.securityRoles["wild_reader"] = map[string]any{
		"cluster": []any{"manage_own_api_key"},
		"indices": []any{
			map[string]any{
				"names":      []any{"*"},
				"privileges": []any{"read"},
			},
		},
	}
	srv.securityRoles["lit_sec_reader"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{".security-7"},
				"privileges": []any{"read"},
			},
		},
	}
	srv.securityUsers["alice"] = map[string]any{
		"username":          "alice",
		"roles":             []any{"wild_reader"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("pass-alice"),
	}
	srv.securityUsers["sec_lit"] = map[string]any{
		"username":          "sec_lit",
		"roles":             []any{"lit_sec_reader"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("pass-lit"),
	}
	srv.mu.Unlock()

	// Path A: wildcard owner without allow_restricted_indices cannot grant allow_restricted_indices=true
	reqA := map[string]any{
		"esc": map[string]any{
			"indices": []any{
				map[string]any{
					"names":                    []any{"*"},
					"privileges":               []any{"read"},
					"allow_restricted_indices": true,
				},
			},
		},
	}
	srv.mu.RLock()
	ownerRM := []map[string]any{srv.securityRoles["wild_reader"]}
	interA := srv.intersectRoleDescriptorsWithOwnerLockedR68(reqA, ownerRM)
	exceedsA := srv.roleDescriptorsExceedRoleMapsLockedR69(reqA, ownerRM)
	srv.mu.RUnlock()
	if !exceedsA {
		t.Fatal("expected Path A (allow_restricted_indices: true from wildcard owner without it) to exceed owner role maps")
	}
	for _, rm := range interA {
		for _, ent := range extractIndexEntriesSliceR68(rm) {
			if ar, has := ent["allow_restricted_indices"].(bool); has && ar {
				t.Fatalf("expected allow_restricted_indices=false after intersection, got %#v", ent)
			}
		}
	}

	// Path B: wildcard owner without allow_restricted_indices cannot narrow to literal .security-7
	reqB := map[string]any{
		"esc": map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{".security-7"},
					"privileges": []any{"read"},
				},
			},
		},
	}
	srv.mu.RLock()
	exceedsB := srv.roleDescriptorsExceedRoleMapsLockedR69(reqB, ownerRM)
	interB := srv.intersectRoleDescriptorsWithOwnerLockedR68(reqB, ownerRM)
	srv.mu.RUnlock()
	if !exceedsB {
		t.Fatal("expected Path B (literal .security-7 from wildcard owner without allow_restricted_indices) to exceed owner role maps")
	}
	for _, rm := range interB {
		for _, ent := range extractIndexEntriesSliceR68(rm) {
			ar, has := ent["allow_restricted_indices"].(bool)
			if !has || ar {
				t.Fatalf("expected Path B allow_restricted_indices=false, got %#v", ent)
			}
		}
	}

	// Compatibility: literal .security-7 owner role (no wildcard, omitted allow_restricted_indices) stays allowed.
	srv.mu.RLock()
	litRM := []map[string]any{srv.securityRoles["lit_sec_reader"]}
	exceedsLit := srv.roleDescriptorsExceedRoleMapsLockedR69(reqB, litRM)
	srv.mu.RUnlock()
	if exceedsLit {
		t.Fatal("expected literal .security-7 owner role (without wildcard) to remain allowed")
	}
}

func TestRound86_Security_IngestRedactAndKVBounds(t *testing.T) {
	t.Parallel()
	srv, _, _ := setupR82SecServer(t)
	// Input > 1 MiB must be rejected via _simulate.
	bigInput, _ := json.Marshal(map[string]any{
		"pipeline": map[string]any{
			"processors": []any{
				map[string]any{"redact": map[string]any{"field": "msg", "patterns": []any{"a"}}},
			},
		},
		"docs": []any{
			map[string]any{"_source": map[string]any{"msg": strings.Repeat("a", maxIngestGrokDissectBytesRound63+1)}},
		},
	})
	code, body := doR86SecJSONReq(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", "elastic", "AdminPass1!", string(bigInput))
	if code != http.StatusOK || !strings.Contains(body, "redact input exceeds") {
		t.Fatalf("expected redact input size error in _simulate, got %d %s", code, body[:min(len(body), 300)])
	}

	// Output amplification > 4 MiB must be rejected.
	ampInput, _ := json.Marshal(map[string]any{
		"pipeline": map[string]any{
			"processors": []any{
				map[string]any{
					"redact": map[string]any{
						"field":    "msg",
						"patterns": []any{"."},
						"prefix":   strings.Repeat("P", 2000),
						"suffix":   strings.Repeat("S", 2000),
					},
				},
			},
		},
		"docs": []any{
			map[string]any{"_source": map[string]any{"msg": strings.Repeat("x", 1500)}},
		},
	})
	code, body = doR86SecJSONReq(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", "elastic", "AdminPass1!", string(ampInput))
	if code != http.StatusOK || !strings.Contains(body, "redact output exceeds") {
		t.Fatalf("expected redact output amplification error, got %d %s", code, body)
	}

	// Match count cap must reject excessive matches.
	var manyGroups strings.Builder
	for i := 0; i < 64; i++ {
		manyGroups.WriteString("(a)?")
	}
	slotInput, _ := json.Marshal(map[string]any{
		"pipeline": map[string]any{
			"processors": []any{
				map[string]any{
					"redact": map[string]any{
						"field":    "msg",
						"patterns": []any{manyGroups.String()},
					},
				},
			},
		},
		"docs": []any{
			map[string]any{"_source": map[string]any{"msg": strings.Repeat("b", 7000)}},
		},
	})
	code, body = doR86SecJSONReq(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", "elastic", "AdminPass1!", string(slotInput))
	if code != http.StatusOK || !strings.Contains(body, "redact match count exceeds") {
		t.Fatalf("expected redact match count limit error, got %d %s", code, body)
	}

	// KV processor: quoted string with non-matching regex field_split completes promptly (anchored).
	quotedNonMatch := `"` + strings.Repeat("x", 2000) + `"` + strings.Repeat("y", 4000)
	pairs, err := splitIngestKVPairs(quotedNonMatch, "ZZZ")
	if err != nil || len(pairs) != 1 {
		t.Fatalf("expected 1 pair for non-matching field_split, got len=%d err=%v", len(pairs), err)
	}
	// KV processor: exceeding maxIngestKVPairs (10_000) fails cleanly.
	_, err = splitIngestKVPairs(strings.Repeat("a=1&", 10005), "&")
	if err == nil || !strings.Contains(err.Error(), "kv pair count exceeds") {
		t.Fatalf("expected kv pair count limit error, got %v", err)
	}
}

func TestRound86_Security_RollupAndPreRBACOracles(t *testing.T) {
	t.Parallel()
	srv, _, _ := setupR82SecServer(t)
	srv.mu.Lock()
	srv.indices["pub_idx"] = &schema.IndexSchema{
		IndexName:  "pub_idx",
		DorisTable: "pub_idx",
		Fields: map[string]schema.FieldBinding{
			"public_f": {ESType: "keyword"},
			"secret_f": {ESType: "keyword"},
		},
	}
	srv.indices["priv_idx"] = &schema.IndexSchema{IndexName: "priv_idx", DorisTable: "priv_idx"}
	srv.closedIndices["priv_idx"] = true
	srv.rollupJobs["rj_pub"] = map[string]any{
		"config": map[string]any{
			"rollup_index":  "pub_idx",
			"index_pattern": "pub_*",
			"groups": map[string]any{
				"terms": map[string]any{"fields": []any{"public_f", "secret_f"}},
			},
		},
	}
	srv.rollupJobs["rj_priv"] = map[string]any{
		"config": map[string]any{
			"rollup_index":  "priv_idx",
			"index_pattern": "priv_*",
		},
	}
	srv.securityRoles["pub_fls"] = map[string]any{
		"cluster": []any{"monitor_rollup"},
		"indices": []any{
			map[string]any{
				"names":      []any{"pub_idx"},
				"privileges": []any{"read"},
				"field_security": map[string]any{
					"grant": []any{"public_f"},
				},
			},
		},
	}
	srv.securityRoles["meta_only"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"pub_idx"},
				"privileges": []any{"view_index_metadata"},
			},
		},
	}
	srv.securityUsers["bob"] = map[string]any{
		"username":          "bob",
		"roles":             []any{"pub_fls"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("pass-bob"),
	}
	srv.securityUsers["meta"] = map[string]any{
		"username":          "meta",
		"roles":             []any{"meta_only"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("pass-meta"),
	}
	srv.mu.Unlock()

	// Rollup /_rollup/data enforces per-index RBAC and FLS pruning on fields.
	code, body := doR86SecJSONReq(t, srv, http.MethodGet, "/_rollup/data/*", "bob", "pass-bob", "")
	if code != http.StatusOK {
		t.Fatalf("expected 200 on /_rollup/data/*, got %d %s", code, body)
	}
	if strings.Contains(body, "priv_idx") || strings.Contains(body, "secret_f") {
		t.Fatalf("expected priv_idx and secret_f pruned from rollup data, got %s", body)
	}
	if !strings.Contains(body, "public_f") {
		t.Fatalf("expected public_f preserved in rollup data, got %s", body)
	}

	// Rollup search denies view_index_metadata-only caller.
	metaReq := httptest.NewRequest(http.MethodGet, "/pub_idx/_search", nil)
	metaReq.SetBasicAuth("meta", "pass-meta")
	metaCtx := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: metaReq})
	if _, ok := srv.tryEvaluateRollupSearchAggs(metaCtx, "pub_idx", &esast.SearchRequest{}); ok {
		t.Fatal("expected view_index_metadata-only caller denied rollup search evaluation")
	}

	// Pre-RBAC oracle parity: _mget returns security_exception for both missing and closed unauthorized indices.
	code, body = doR86SecJSONReq(t, srv, http.MethodPost, "/_mget", "bob", "pass-bob",
		`{"docs":[{"_index":"priv_idx","_id":"1"},{"_index":"nonexistent_secret","_id":"2"}]}`)
	if code != http.StatusOK {
		t.Fatalf("expected 200 from _mget, got %d %s", code, body)
	}
	if strings.Count(body, `"type":"security_exception"`) != 4 {
		t.Fatalf("expected both _mget items to return security_exception (no oracle), got %s", body)
	}

	// Pre-RBAC oracle parity: _mpercolate handler returns security_exception before 404/closed.
	bobPrincipal := &securityPrincipalR67{username: "bob", roles: []string{"pub_fls"}}
	mpReq := httptest.NewRequest(http.MethodPost, "/_mpercolate", strings.NewReader(
		"{\"percolate\":{\"index\":\"priv_idx\",\"id\":\"1\"}}\n{}\n{\"percolate\":{\"index\":\"nonexistent_secret\",\"id\":\"2\"}}\n{}\n"))
	mpReq = mpReq.WithContext(context.WithValue(mpReq.Context(), securityPrincipalCtxKeyR67{}, bobPrincipal))
	mpReq.Header.Set("Content-Type", "application/x-ndjson")
	mpRec := httptest.NewRecorder()
	srv.handleMPercolate(mpRec, mpReq)
	code, body = mpRec.Code, mpRec.Body.String()
	if code != http.StatusOK || strings.Count(body, `"type":"security_exception"`) != 4 {
		t.Fatalf("expected both _mpercolate items to return security_exception, got %d %s", code, body)
	}

	// Pre-RBAC oracle parity: SQL DESCRIBE returns 403 for unauthorized nonexistent concrete index.
	code, body = doR86SecJSONReq(t, srv, http.MethodPost, "/_sql", "bob", "pass-bob", `{"query":"DESCRIBE nonexistent_secret"}`)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on SQL DESCRIBE unauthorized nonexistent index, got %d %s", code, body)
	}
}

func TestRound86_Security_AdminCaps_RBAC_Watcher_RRF_CrossCluster(t *testing.T) {
	t.Parallel()
	srv, _, _ := setupR82SecServer(t)
	srv.mu.Lock()
	srv.indices["pub_idx"] = &schema.IndexSchema{IndexName: "pub_idx", DorisTable: "pub_idx"}
	srv.indices["priv_idx"] = &schema.IndexSchema{IndexName: "priv_idx", DorisTable: "priv_idx"}
	srv.securityRoles["limited"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"pub_idx"}, "privileges": []any{"read"}},
		},
	}
	srv.securityUsers["eve"] = map[string]any{
		"username":          "eve",
		"roles":             []any{"limited"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("pass-eve"),
	}
	srv.ilmPolicies = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.slmPolicies = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.geoipDatabases = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.snapshotRepos = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.enrichPolicies = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.componentTemplates = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.templates = make(map[string]esast.IndexTemplateRequest, maxAdminStoreEntriesR67)
	srv.legacyTemplates = make(map[string]esast.IndexTemplateRequest, maxAdminStoreEntriesR67)
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		k := fmt.Sprintf("k_%d", i)
		srv.ilmPolicies[k] = map[string]any{}
		srv.slmPolicies[k] = map[string]any{}
		srv.geoipDatabases[k] = map[string]any{}
		srv.snapshotRepos[k] = map[string]any{}
		srv.enrichPolicies[k] = map[string]any{}
		srv.componentTemplates[k] = map[string]any{}
		srv.templates[k] = esast.IndexTemplateRequest{}
		srv.legacyTemplates[k] = esast.IndexTemplateRequest{}
	}
	srv.securityAPIKeys["cc1"] = map[string]any{
		"id":       "cc1",
		"username": "elastic",
		"type":     "cross_cluster",
	}
	srv.mu.Unlock()

	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/_ilm/policy/overflow", `{"policy":{"phases":{}}}`},
		{http.MethodPut, "/_slm/policy/overflow", `{"schedule":"0 30 1 * * ?","name":"<s-{now/d}>","repository":"k_0"}`},
		{http.MethodPut, "/_ingest/geoip/database/overflow", `{"database_file":"a.mmdb"}`},
		{http.MethodPut, "/_snapshot/overflow", `{"type":"fs","settings":{"location":"/tmp/x"}}`},
		{http.MethodPut, "/_enrich/policy/overflow", `{"match":{"indices":"pub_idx","match_field":"k","enrich_fields":["v"]}}`},
		{http.MethodPut, "/_component_template/overflow", `{"template":{}}`},
		{http.MethodPut, "/_index_template/overflow", `{"index_patterns":["ovf-*"]}`},
		{http.MethodPut, "/_template/overflow", `{"index_patterns":["ovf-*"]}`},
	} {
		code, body := doR86SecJSONReq(t, srv, tc.method, tc.path, "elastic", "AdminPass1!", tc.body)
		if code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 for %s %s, got %d %s", tc.method, tc.path, code, body)
		}
	}

	// ISM explain RBAC filters unauthorized indices and returns 403 on concrete unauthorized target.
	evePrincipal := &securityPrincipalR67{username: "eve", roles: []string{"limited"}}
	ismReqAll := httptest.NewRequest(http.MethodGet, "/_plugins/_ism/explain/*", nil)
	ismReqAll = ismReqAll.WithContext(context.WithValue(ismReqAll.Context(), securityPrincipalCtxKeyR67{}, evePrincipal))
	ismRecAll := httptest.NewRecorder()
	srv.handleISMExplainR71(ismRecAll, ismReqAll, []string{"_plugins", "_ism", "explain", "*"})
	code, body := ismRecAll.Code, ismRecAll.Body.String()
	if code != http.StatusOK || strings.Contains(body, "priv_idx") || !strings.Contains(body, "pub_idx") {
		t.Fatalf("expected ISM explain * filtered to pub_idx only, got %d %s", code, body)
	}
	ismReqPriv := httptest.NewRequest(http.MethodGet, "/_plugins/_ism/explain/priv_idx", nil)
	ismReqPriv = ismReqPriv.WithContext(context.WithValue(ismReqPriv.Context(), securityPrincipalCtxKeyR67{}, evePrincipal))
	ismRecPriv := httptest.NewRecorder()
	srv.handleISMExplainR71(ismRecPriv, ismReqPriv, []string{"_plugins", "_ism", "explain", "priv_idx"})
	if ismRecPriv.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on ISM explain priv_idx, got %d %s", ismRecPriv.Code, ismRecPriv.Body.String())
	}

	// Service account credential GET RBAC.
	code, _ = doR86SecJSONReq(t, srv, http.MethodGet, "/_security/service/elastic/kibana/credential", "eve", "pass-eve", "")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on service credential GET for eve, got %d", code)
	}
	code, _ = doR86SecJSONReq(t, srv, http.MethodGet, "/_security/service/elastic/kibana/credential/token", "eve", "pass-eve", "")
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on service credential token GET for eve, got %d", code)
	}

	// Watcher Mustache array loop increments budget.steps even for empty inner template.
	items := make([]any, maxWatcherMustacheStepsR70+50)
	budget := newMustacheBudgetR70()
	_ = renderMustacheStringWithBudgetR70("{{#arr}}{{/arr}}", budget, map[string]any{"arr": items})
	if !budget.exhausted() {
		t.Fatalf("expected Mustache budget exhausted after %d array items, steps=%d", len(items), budget.steps)
	}

	// Default RRF windowSize capped at 10000 when rank_window_size is omitted.
	hugeFrom := 50000
	size := 10
	req := &esast.SearchRequest{
		From: &hugeFrom,
		Size: &size,
		Rank: &esast.RankSpec{
			RRF: &esast.RRFSpec{
				WindowSize: nil,
			},
		},
	}
	_, gotCode, _, gotMsg := srv.executeRRFSearchR62Search(context.Background(), nil, "pub_idx", []string{"pub_idx"}, req, time.Now())
	if gotCode == http.StatusBadRequest && strings.Contains(gotMsg, "10000") {
		t.Fatalf("unexpected explicit rank_window_size error when omitted: %s", gotMsg)
	}

	// Regular API key update rejects cross_cluster keys.
	code, body = doR86SecJSONReq(t, srv, http.MethodPut, "/_security/api_key/cc1", "elastic", "AdminPass1!", `{"metadata":{"x":1}}`)
	if code != http.StatusBadRequest || !strings.Contains(body, "cross-cluster") {
		t.Fatalf("expected 400 rejecting cross_cluster PUT api_key, got %d %s", code, body)
	}
	code, body = doR86SecJSONReq(t, srv, http.MethodPost, "/_security/api_key/_bulk_update", "elastic", "AdminPass1!", `{"ids":["cc1"],"metadata":{"x":1}}`)
	if code != http.StatusOK || !strings.Contains(body, "cross-cluster") {
		t.Fatalf("expected bulk_update error detail for cross_cluster key, got %d %s", code, body)
	}

	// Cross-cluster API key creation sets __has_role_descriptors=true.
	code, body = doR86SecJSONReq(t, srv, http.MethodPost, "/_security/cross_cluster/api_key", "elastic", "AdminPass1!",
		`{"name":"cc-test","access":{"replication":[{"names":["*"]}]}}`)
	if code != http.StatusOK {
		t.Fatalf("expected 200 creating cross_cluster api key, got %d %s", code, body)
	}
	var created map[string]any
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatal(err)
	}
	ccID, _ := created["id"].(string)
	srv.mu.RLock()
	hasRD, _ := srv.securityAPIKeys[ccID]["__has_role_descriptors"].(bool)
	srv.mu.RUnlock()
	if !hasRD {
		t.Fatalf("expected __has_role_descriptors=true on created cross_cluster api key %s", ccID)
	}
}
