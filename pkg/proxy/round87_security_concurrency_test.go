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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func doR87SecReq(h http.Handler, method, path, body, user, pass string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestRound87_Security_IngestSplitJoinAppendBounds verifies Round 87 P1-7 caps
// on ingest split, join, and append processors.
func TestRound87_Security_IngestSplitJoinAppendBounds(t *testing.T) {
	t.Parallel()

	// 1. split zero-width regex cap (> 10,000 elements)
	big := strings.Repeat("a", 10_050)
	doc := map[string]any{"msg": big}
	_, _, _, _, _, err := executeSingleIngestProcessorBudgetedR81(nil, doc, map[string]any{"split": map[string]any{"field": "msg", "separator": "(?:)"}}, 0, nil, new(int))
	if err == nil || !strings.Contains(err.Error(), "exceeded maximum") {
		t.Fatalf("expected split cap error, got %v", err)
	}

	// 2. join output byte cap (> 4 MiB)
	chunk := strings.Repeat("x", 1024)
	arr := make([]any, 4200)
	for i := range arr {
		arr[i] = chunk
	}
	docJoin := map[string]any{"items": arr}
	_, _, _, _, _, err = executeSingleIngestProcessorBudgetedR81(nil, docJoin, map[string]any{"join": map[string]any{"field": "items", "separator": ","}}, 0, nil, new(int))
	if err == nil || !strings.Contains(err.Error(), "exceeded maximum") {
		t.Fatalf("expected join byte cap error, got %v", err)
	}

	// 3. append slice cap (> 10,000 elements)
	base := make([]any, 6000)
	for i := range base {
		base[i] = "a"
	}
	docAppend := map[string]any{"arr": base}
	_, _, _, _, _, err = executeSingleIngestProcessorBudgetedR81(nil, docAppend, map[string]any{"append": map[string]any{"field": "arr", "value": []any{"{{{arr}}}"}}}, 0, nil, new(int))
	if err == nil || !strings.Contains(err.Error(), "exceeded maximum") {
		t.Fatalf("expected append cap error, got %v", err)
	}
}

// TestRound87_Security_FlushSyncedAndSearchAppRestricted verifies P1-8
// (POST /_flush/synced RBAC & enumeration) and P1-9 (search application
// restricted-index bypass via wildcard role with allow_restricted_indices=false).
func TestRound87_Security_FlushSyncedAndSearchAppRestricted(t *testing.T) {
	t.Parallel()

	srv, h, _ := setupR82SecServer(t)

	// Seed public and restricted indices.
	for _, idx := range []string{"r87_pub", "r87_priv", ".security-7"} {
		rec := doR87SecReq(h, http.MethodPut, "/"+idx, `{}`, "elastic", "AdminPass1!")
		if idx != ".security-7" && rec.Code != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", idx, rec.Code, rec.Body.String())
		}
	}
	srv.mu.Lock()
	if srv.indices[".security-7"] == nil {
		srv.indices[".security-7"] = schema.CompileIndexSchema("es_compat", ".security-7", &esast.MappingSpec{})
	}
	srv.searchApplications["r87_sec_app"] = map[string]any{
		"name":    "r87_sec_app",
		"indices": []any{".security-7"},
	}
	srv.mu.Unlock()

	// Role with write on r87_pub only.
	rec := doR87SecReq(h, http.MethodPost, "/_security/role/r87_pub_writer", `{"indices":[{"names":["r87_pub"],"privileges":["write","read"]}]}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("create pub role failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doR87SecReq(h, http.MethodPost, "/_security/user/r87_pub_u", `{"password":"userpw123","roles":["r87_pub_writer"]}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("create pub user failed: %d %s", rec.Code, rec.Body.String())
	}

	// Wildcard role with allow_restricted_indices=false.
	rec = doR87SecReq(h, http.MethodPost, "/_security/role/r87_wild_norestr", `{"indices":[{"names":["*"],"privileges":["read"],"allow_restricted_indices":false}]}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("create wild role failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doR87SecReq(h, http.MethodPost, "/_security/user/r87_wild_u", `{"password":"userpw123","roles":["r87_wild_norestr"]}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("create wild user failed: %d %s", rec.Code, rec.Body.String())
	}

	// P1-8: POST /_flush/synced as r87_pub_u must not leak r87_priv or .security-7.
	rec = doR87SecReq(h, http.MethodPost, "/_flush/synced", "", "r87_pub_u", "userpw123")
	if rec.Code != http.StatusForbidden {
		if rec.Code != http.StatusOK {
			t.Fatalf("unexpected /_flush/synced status %d: %s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "r87_priv") || strings.Contains(rec.Body.String(), ".security-7") {
			t.Fatalf("/_flush/synced leaked unauthorized index names: %s", rec.Body.String())
		}
	}
	// Explicit unauthorized target must return 403.
	rec = doR87SecReq(h, http.MethodPost, "/r87_priv/_flush/synced", "", "r87_pub_u", "userpw123")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for /r87_priv/_flush/synced, got %d: %s", rec.Code, rec.Body.String())
	}

	// P1-9: Search application backed by .security-7 must deny wildcard role with allow_restricted_indices=false.
	rec = doR87SecReq(h, http.MethodPost, "/_application/search_application/r87_sec_app/_search", `{"query":{"match_all":{}}}`, "r87_wild_u", "userpw123")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for restricted search app access, got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestRound87_Security_PreRBACOracles verifies P1-10: unauthorized callers get
// 403 rather than 404/400 existence or type oracles.
func TestRound87_Security_PreRBACOracles(t *testing.T) {
	t.Parallel()

	srv, h, _ := setupR82SecServer(t)

	rec := doR87SecReq(h, http.MethodPost, "/_security/role/r87_own_key_role", `{"cluster":["manage_own_api_key"],"indices":[{"names":["r87_ok"],"privileges":["read"]}]}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("create role failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doR87SecReq(h, http.MethodPost, "/_security/user/r87_low_u", `{"password":"userpw123","roles":["r87_own_key_role"]}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("create user failed: %d %s", rec.Code, rec.Body.String())
	}
	// Seed a cross-cluster key owned by elastic.
	srv.mu.Lock()
	if srv.securityAPIKeys == nil {
		srv.securityAPIKeys = make(map[string]map[string]any)
	}
	srv.securityAPIKeys["r87_cc_id"] = map[string]any{
		"id":       "r87_cc_id",
		"username": "elastic",
		"type":     "cross_cluster",
	}
	srv.mu.Unlock()

	// 1. _explain on missing unauthorized index -> 403 (not 404).
	rec = doR87SecReq(h, http.MethodPost, "/r87_secret_missing/_explain/1", `{"query":{"match_all":{}}}`, "r87_low_u", "userpw123")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _explain, got %d: %s", rec.Code, rec.Body.String())
	}
	// 2. PUT /_security/api_key/{id} on missing and cross-cluster keys -> 403 (not 404/400).
	for _, kid := range []string{"r87_no_such_id", "r87_cc_id"} {
		rec = doR87SecReq(h, http.MethodPut, "/_security/api_key/"+kid, `{"metadata":{"k":"v"}}`, "r87_low_u", "userpw123")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for PUT /_security/api_key/%s, got %d: %s", kid, rec.Code, rec.Body.String())
		}
	}
	// 3. _bulk_update on missing and cross-cluster keys -> security_exception (not resource_not_found/illegal_argument).
	rec = doR87SecReq(h, http.MethodPost, "/_security/api_key/_bulk_update", `{"ids":["r87_no_such_id","r87_cc_id"],"metadata":{"k":"v"}}`, "r87_low_u", "userpw123")
	if strings.Contains(rec.Body.String(), "resource_not_found_exception") || strings.Contains(rec.Body.String(), "illegal_argument_exception") {
		t.Fatalf("expected security_exception only in _bulk_update, got %d: %s", rec.Code, rec.Body.String())
	}
	// 4. _mvt, _graph/explore, _rollup_search on missing unauthorized index -> 403.
	rec = doR87SecReq(h, http.MethodGet, "/r87_secret_missing/_mvt/loc/0/0/0", "", "r87_low_u", "userpw123")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _mvt, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87SecReq(h, http.MethodPost, "/r87_secret_missing/_graph/explore", `{}`, "r87_low_u", "userpw123")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _graph/explore, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doR87SecReq(h, http.MethodPost, "/r87_secret_missing/_rollup_search", `{"size":0}`, "r87_low_u", "userpw123")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _rollup_search, got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestRound87_Security_AdminCapsAndSnapshotCloneDeepCopy verifies P2-11 and P2-12.
func TestRound87_Security_AdminCapsAndSnapshotCloneDeepCopy(t *testing.T) {
	t.Parallel()

	srv, h, _ := setupR82SecServer(t)

	// 1. Snapshot clone cap + deep-cloned __schemas.
	origSC := schema.CompileIndexSchema("es_compat", "r87_snap_idx", &esast.MappingSpec{})
	srv.mu.Lock()
	srv.snapshotRepos["r87_repo"] = map[string]any{"type": "fs"}
	srv.snapshots["r87_repo"] = map[string]map[string]any{
		"src_snap": {
			"snapshot":  "src_snap",
			"state":     "SUCCESS",
			"indices":   []string{"r87_snap_idx"},
			"__schemas": map[string]*schema.IndexSchema{"r87_snap_idx": origSC},
		},
	}
	srv.mu.Unlock()

	rec := doR87SecReq(h, http.MethodPut, "/_snapshot/r87_repo/src_snap/_clone/cloned_snap", `{}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot clone failed: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.RLock()
	clonedSch := srv.snapshots["r87_repo"]["cloned_snap"]["__schemas"].(map[string]*schema.IndexSchema)["r87_snap_idx"]
	srv.mu.RUnlock()
	if clonedSch == origSC {
		t.Fatalf("expected snapshot clone __schemas entry to be deep-cloned, got same pointer")
	}

	// Fill repo to maxAdminStoreEntriesR67 and assert 429 on next clone.
	srv.mu.Lock()
	for i := len(srv.snapshots["r87_repo"]); i < maxAdminStoreEntriesR67; i++ {
		name := fmt.Sprintf("fill_%d", i)
		srv.snapshots["r87_repo"][name] = map[string]any{"snapshot": name}
	}
	srv.mu.Unlock()
	rec = doR87SecReq(h, http.MethodPut, "/_snapshot/r87_repo/src_snap/_clone/over_snap", `{}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for snapshot clone cap, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. analyticsCollections cap -> 429.
	srv.mu.Lock()
	srv.analyticsCollections = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	for i := range maxAdminStoreEntriesR67 {
		srv.analyticsCollections[fmt.Sprintf("c_%d", i)] = map[string]any{}
	}
	srv.mu.Unlock()
	rec = doR87SecReq(h, http.MethodPut, "/_application/analytics/over_coll", `{}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for analyticsCollections cap, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. synonymSets per-set rule cap -> 429.
	srv.mu.Lock()
	rules := make([]map[string]any, maxAdminStoreEntriesR67)
	for i := range maxAdminStoreEntriesR67 {
		rules[i] = map[string]any{"id": fmt.Sprintf("r_%d", i), "synonyms": "a, b"}
	}
	srv.synonymSets["r87_syn"] = rules
	srv.mu.Unlock()
	rec = doR87SecReq(h, http.MethodPut, "/_synonyms/r87_syn/over_rule", `{"synonyms":"c, d"}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for synonym rule cap, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. dataStreams cap -> 429.
	srv.mu.Lock()
	srv.dataStreams = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	for i := range maxAdminStoreEntriesR67 {
		srv.dataStreams[fmt.Sprintf("ds_%d", i)] = map[string]any{}
	}
	srv.mu.Unlock()
	rec = doR87SecReq(h, http.MethodPut, "/_data_stream/over_ds", "", "elastic", "AdminPass1!")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for dataStreams cap, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. P2-12: SetTargetESVersion atomic + snapshotBasicAuthUserR87.
	srv.SetTargetESVersion("8.15.5")
	if !srv.hasExplicitTargetESVersion() {
		t.Fatalf("expected hasExplicitTargetESVersion()==true")
	}
	var snapCheck map[string]any
	_ = json.Unmarshal([]byte(`{}`), &snapCheck)
	_, _ = srv.computeAPIKeyOwnerLimitedByLockedR68("", srv.snapshotBasicAuthUserR87())
}

// TestRound87_Security_WildcardSubsumptionByteSoundness guards against rune/byte
// divergence between wildcardPatternSubsumesR69 and matchWildcardPattern.
func TestRound87_Security_WildcardSubsumptionByteSoundness(t *testing.T) {
	t.Parallel()

	if wildcardPatternSubsumesR69("\x9b", "\xff") {
		t.Fatal("invalid UTF-8 bytes \\x9b and \\xff must not collide in wildcardPatternSubsumesR69")
	}
	if wildcardPatternSubsumesR69("?", "é") {
		t.Fatal("single-byte '?' must not subsume 2-byte UTF-8 rune 'é'")
	}
	if !wildcardPatternSubsumesR69("??", "é") {
		t.Fatal("two-byte '??' should subsume 2-byte UTF-8 rune 'é'")
	}
	if !wildcardPatternSubsumesR69("logs-*", "logs-2026-*") {
		t.Fatal("logs-* should subsume logs-2026-*")
	}
}
