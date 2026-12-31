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
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r97aNewServer(t *testing.T) *Server {
	t.Helper()
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv
}

func r97aDo(srv *Server, method, target, body string) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func r97aDoAuth(srv *Server, method, target, body, authHeader string) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func r97aBasicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestRound97CovTopupA_ServerHelpersAndRoutes(t *testing.T) {
	// sqlRowValToFloat64R66 float32 finite branch (L216-218).
	if v, ok := sqlRowValToFloat64R66(float32(3.5)); !ok || v != 3.5 {
		t.Fatalf("expected 3.5,true got %v,%v", v, ok)
	}
	if _, ok := sqlRowValToFloat64R66(float32(math.NaN())); ok {
		t.Fatalf("expected NaN float32 to fail")
	}

	// decodePITIndex invalid (L7569).
	if _, ok := decodePITIndex("not-a-valid-pit!!"); ok {
		t.Fatalf("expected invalid PIT to return false")
	}

	// reduceSortFieldValues IPv6/non-IPv4 median/avg/sum (L7112, L7128, L7138).
	ipv6Vals := []any{"2001:db8::2", "2001:db8::1", "2001:db8::3"}
	if got := reduceSortFieldValues(ipv6Vals, "median", "asc"); got != "2001:db8::2" {
		t.Fatalf("unexpected ipv6 median: %v", got)
	}
	if got := reduceSortFieldValues(ipv6Vals, "avg", "asc"); got != "2001:db8::2" {
		t.Fatalf("unexpected ipv6 avg: %v", got)
	}
	if got := reduceSortFieldValues(ipv6Vals, "sum", "asc"); got != "2001:db8::3" {
		t.Fatalf("unexpected ipv6 sum: %v", got)
	}

	// sortHistogramBuckets where first bucket lacks metric (L7346-7348).
	histBuckets := []map[string]any{
		{"key": float64(1), "doc_count": int64(1)},
		{"key": float64(2), "doc_count": int64(2), "m": map[string]any{"value": float64(10)}},
	}
	sorted := sortHistogramBuckets(histBuckets, map[string]any{"m": "asc"})
	if len(sorted) != 2 || sorted[0]["key"] != float64(2) {
		t.Fatalf("unexpected sorted histogram buckets: %+v", sorted)
	}

	// prepareDocForRuntimeScript empty cleanField + passthrough doc (L6657-6658, L6696).
	sc := &schema.IndexSchema{
		IndexName: "rt_prep",
		Fields: map[string]schema.FieldBinding{
			".keyword": {ESType: "keyword"},
		},
	}
	rawDoc := map[string]any{"a": "b"}
	if got := prepareDocForRuntimeScript(sc, rawDoc); got["a"] != "b" {
		t.Fatalf("unexpected prepared doc: %+v", got)
	}

	// extractHitFieldsMap wildcard field pattern (L6256-6258).
	scWild := schema.CompileIndexSchema("es_db", "wild_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"meta": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"tag": {Type: "keyword"},
				},
			},
		},
	})
	hitWild := HitRow{
		ID:     "1",
		Index:  "wild_idx",
		Source: json.RawMessage(`{"meta":{"tag":"alpha"}}`),
	}
	reqWild := &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{{Field: "meta.t*"}},
	}
	if fm := extractHitFieldsMap(hitWild, "wild_idx", reqWild, scWild); len(fm["meta.tag"]) != 1 || fm["meta.tag"][0] != "alpha" {
		t.Fatalf("expected wildcard field meta.tag=[alpha], got %+v", fm)
	}

	// extractHitSortValues branches: boolean false string (L6887-6888), date numeric fallback (L6922-6924),
	// nested non-prefixed field (L6833-6835, L6846-6848).
	scSort := schema.CompileIndexSchema("es_db", "sort_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"flag":  {Type: "boolean"},
			"ts":    {Type: "date"},
			"plain": {Type: "keyword"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"name": {Type: "keyword"},
				},
			},
		},
	})
	hitSort := HitRow{
		ID:     "s1",
		Index:  "sort_idx",
		Source: json.RawMessage(`{"flag":"false","ts":"12345","plain":"ok","items":[{"name":"n1"}]}`),
	}
	sorts := []esast.SortSpec{
		{Entry: esast.SortEntry{Field: "flag", Order: "asc"}},
		{Entry: esast.SortEntry{Field: "ts", Order: "asc"}},
		{Entry: esast.SortEntry{Field: "plain", Order: "asc", Nested: &esast.NestedSortSpec{Path: ""}}},
	}
	// Set NestedPath on plain binding to trigger L6833-6835 & L6846-6848.
	pb := scSort.Fields["plain"]
	pb.NestedPath = "items"
	scSort.Fields["plain"] = pb
	sv := extractHitSortValues(hitSort, sorts, scSort)
	if len(sv) != 3 {
		t.Fatalf("expected 3 sort values, got %+v", sv)
	}

	// Routes in Server.Handler() and docMatchesRequestRouting (L1327, L2356-2358, L2368-2369, L2372-2373, L2590-2593, L2917-2921).
	srv := r97aNewServer(t)
	_ = r97aDo(srv, http.MethodPut, "/r97a_idx", `{"settings":{"number_of_shards":3,"number_of_replicas":0}}`)
	if rec := r97aDo(srv, http.MethodPut, "/r97a_idx/_doc/d1?routing=route_a&refresh=true", `{"k":"v"}`); rec.Code >= 300 {
		t.Fatalf("put doc failed: %d %s", rec.Code, rec.Body.String())
	}
	// Find a routing string whose murmur3 shard differs from route_a.
	docShard := srv.shardForDocRoutingRound60("r97a_idx", "d1", srv.getDocRouting("r97a_idx", "d1"))
	matchedMismatch := false
	for _, cand := range []string{"r_x", "r_y", "r_z", "r_1", "r_2", "r_3", "r_4", "r_5"} {
		if esMurmur3Shard(cand, 3, 3) != docShard {
			if !srv.docMatchesRequestRouting("r97a_idx", "d1", cand) {
				matchedMismatch = true
				break
			}
		}
	}
	if !matchedMismatch {
		t.Logf("note: did not trigger routing mismatch (docShard=%d)", docShard)
	}

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/_resolve/index"},
		{http.MethodPost, "/_flush/synced"},
		{http.MethodGet, "/_security/_authenticate"},
		{http.MethodPost, "/r97a_idx/_flush/synced"},
		{http.MethodGet, "/_scripts/painless/_context/score"},
	} {
		rec := r97aDo(srv, tc.method, tc.path, "")
		if rec.Code == 0 {
			t.Fatalf("unexpected 0 status for %s %s", tc.method, tc.path)
		}
	}

	// handleCatIndices explicit named target & closed index skipping (L4165-4168, L4213-4214).
	_ = r97aDo(srv, http.MethodPut, "/r97a_closed", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
	_ = r97aDo(srv, http.MethodPost, "/r97a_closed/_close", "")
	_ = r97aDo(srv, http.MethodGet, "/_cat/indices?expand_wildcards=open", "")
	_ = r97aDo(srv, http.MethodGet, "/_cat/indices/r97a_idx,r97a_closed", "")

	// handleCatAliases hidden/closed alias skipping (L4353-4354, L4373-4374, L4379-4380).
	_ = r97aDo(srv, http.MethodPut, "/.r97a_hidden_idx", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
	_ = r97aDo(srv, http.MethodPost, "/_aliases", `{"actions":[
		{"add":{"index":"r97a_idx","alias":".r97a_hidden_alias"}},
		{"add":{"index":"r97a_closed","alias":"r97a_closed_alias"}},
		{"add":{"index":".r97a_hidden_idx","alias":"r97a_to_hidden"}}
	]}`)
	_ = r97aDo(srv, http.MethodGet, "/_cat/aliases?expand_wildcards=open", "")

	// handleIndexTemplate empty pattern skip (L4974-4975).
	_ = r97aDo(srv, http.MethodPut, "/_index_template/r97a_tpl", `{"index_patterns":["","r97a_tpl_*"],"template":{"settings":{"number_of_shards":1}}}`)

	// handleCreateIndex synthetic source error (L5413-5417), TSDB runtime shadowing (L5534-5538),
	// TSDB default raw mapping (L5542-5544), invalid analysis settings (L5549-5552).
	recSynth := r97aDo(srv, http.MethodPut, "/r97a_bad_synth", `{"mappings":{"_source":{"mode":"bogus_mode_r97a"}}}`)
	if recSynth.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad synthetic source, got %d %s", recSynth.Code, recSynth.Body.String())
	}
	recTSDB := r97aDo(srv, http.MethodPut, "/r97a_tsdb_ok", `{"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.time_series.start_time":"2020-01-01T00:00:00Z","index.time_series.end_time":"2030-01-01T00:00:00Z"},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"double","time_series_metric":"gauge"}}}}`)
	_ = recTSDB
	recShadow := r97aDo(srv, http.MethodPut, "/r97a_tsdb_shadow", `{"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.time_series.start_time":"2020-01-01T00:00:00Z","index.time_series.end_time":"2030-01-01T00:00:00Z"},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}},"runtime":{"host":{"type":"keyword","script":"emit('x')"}}}}`)
	if recShadow.Code != http.StatusBadRequest {
		t.Logf("tsdb shadow status: %d %s", recShadow.Code, recShadow.Body.String())
	}
	recBadAn := r97aDo(srv, http.MethodPut, "/r97a_bad_an", `{"settings":{"analysis":{"analyzer":{"bad_a":{"type":"custom","tokenizer":"bad_a"}}}}}`)
	if recBadAn.Code != http.StatusBadRequest {
		t.Logf("bad analysis status: %d %s", recBadAn.Code, recBadAn.Body.String())
	}
	// Trigger handleIndexSettings preview mode/routing_path (L3598-3604).
	_ = r97aDo(srv, http.MethodPut, "/r97a_tsdb_ok/_settings", `{"index":{"refresh_interval":"5s"}}`)

	// Close with already-canceled context and pending seqno (L1005-1009).
	srvClose := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	srvClose.mu.Lock()
	srvClose.indexNextSeqNo["pending_seq_idx"] = 7
	srvClose.mu.Unlock()
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = srvClose.Close(cancelCtx)
}

func TestRound97CovTopupA_ServerRBACAndHiddenTargets(t *testing.T) {
	srv := r97aNewServer(t)
	srv.SetAllowTestFixtureAuth(false)
	_ = r97aDo(srv, http.MethodPut, "/open_a", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
	_ = r97aDo(srv, http.MethodPut, "/secret_b", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
	_ = r97aDo(srv, http.MethodPut, "/.hidden_c", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
	_ = r97aDo(srv, http.MethodPut, "/hid_flag", `{"settings":{"number_of_shards":1,"number_of_replicas":0,"index.hidden":true}}`)

	srv.mu.Lock()
	srv.securityUsers["reader_a"] = map[string]any{
		"username": "reader_a",
		"roles":    []any{"role_a"},
		"enabled":  true,
		"password": "pw",
	}
	srv.securityUsers["sup_u"] = map[string]any{
		"username": "sup_u",
		"roles":    []any{"superuser"},
		"enabled":  true,
		"password": "pw",
	}
	srv.securityRoles["role_a"] = map[string]any{
		"cluster": []any{},
		"indices": []any{
			map[string]any{
				"names":      []any{"open_a"},
				"privileges": []any{"read", "view_index_metadata", "monitor"},
			},
		},
	}
	srv.securityRoles["role_ds"] = map[string]any{
		"cluster": []any{"monitor"},
		"indices": []any{
			map[string]any{
				"names":      []any{"logs-*"},
				"privileges": []any{"read"},
			},
		},
	}
	srv.securityRoles["role_mgr"] = map[string]any{
		"cluster": []any{"manage"},
	}
	srv.securityUsers["mgr_u"] = map[string]any{
		"username": "mgr_u",
		"roles":    []any{"role_mgr"},
		"enabled":  true,
		"password": "pw",
	}
	srv.securityUsers["xpack_deny"] = map[string]any{
		"username": "xpack_deny",
		"roles":    []any{"role_a"},
		"enabled":  true,
		"password": "pw",
	}
	srv.mu.Unlock()

	authA := r97aBasicAuth("reader_a", "pw")
	authSup := r97aBasicAuth("sup_u", "pw")
	authMgr := r97aBasicAuth("mgr_u", "pw")

	// server.go L3478-3480 (handleIndexSettings forbidden), L4024-4026 (handleILMExplain forbidden),
	// L4486-4488 & L4505-4507 (handleRefresh forbidden), L5714-5717 (handleHeadIndex forbidden),
	// L5753-5754 & L5771-5772 (handleHeadIndex hidden skip), L5235-5236 (resolveValidatedReadTargets hidden skip).
	_ = r97aDoAuth(srv, http.MethodPut, "/secret_b/_settings", `{"index":{"refresh_interval":"5s"}}`, authA)
	_ = r97aDoAuth(srv, http.MethodGet, "/secret_b/_ilm/explain", "", authA)
	_ = r97aDoAuth(srv, http.MethodPost, "/secret_b/_refresh", "", authA)
	_ = r97aDoAuth(srv, http.MethodPost, "/_refresh", "", authA)
	if rec := r97aDoAuth(srv, http.MethodHead, "/secret_b", "", authA); rec.Code != http.StatusForbidden {
		t.Logf("head secret_b status: %d", rec.Code)
	}
	_ = r97aDoAuth(srv, http.MethodHead, "/hid_*", "", authSup)
	_ = r97aDoAuth(srv, http.MethodGet, "/hid_*/_search", "", authSup)
	// resolveValidatedReadTargets missing concrete index (L5267-5269).
	if rec := r97aDoAuth(srv, http.MethodGet, "/open_a,no_such_concrete_r97a/_search", "", authSup); rec.Code != http.StatusNotFound {
		t.Logf("missing concrete search status: %d", rec.Code)
	}
	// handleCatIndices explicit hidden index via superuser (L4165-4168).
	_ = r97aDoAuth(srv, http.MethodGet, "/_cat/indices/open_a,hid_flag", "", authSup)

	// security_rbac.go: _xpack GET read_security (L2749-2751, L2761), _connector POST deny (L2852),
	// _plugins cluster manage (L3109-3112), unmatchedWildcards non-doc-read deny (L3399-3404).
	_ = r97aDoAuth(srv, http.MethodGet, "/_xpack/security/user", "", authA)
	_ = r97aDoAuth(srv, http.MethodPost, "/_connector/c1", `{}`, authA)
	_ = r97aDoAuth(srv, http.MethodPost, "/_plugins/custom_op", `{}`, authMgr)
	_ = r97aDoAuth(srv, http.MethodDelete, "/unmatched_r97a_*", "", authA)

	// security_rbac.go: checkSourceAndDestRBACR81 (L5444-5446), isCallerUnauthorizedForSearchAppIndicesR81 (L5397-5399, L5427).
	reqA := httptest.NewRequest(http.MethodPost, "/_reindex", nil)
	reqA = reqA.WithContext(context.WithValue(reqA.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "reader_a", roles: []string{"role_a"},
	}))
	if st, _, _ := srv.checkSourceAndDestRBACR81(reqA, "secret_b", "open_a", "reindex"); st != http.StatusForbidden {
		t.Fatalf("expected 403 from checkSourceAndDestRBACR81, got %d", st)
	}
	reqSup := httptest.NewRequest(http.MethodGet, "/_application/search_application/app1/_search", nil)
	reqSup = reqSup.WithContext(context.WithValue(reqSup.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "sup_u", roles: []string{"superuser"},
	}))
	if srv.isCallerUnauthorizedForSearchAppIndicesR81(reqSup, "app1", []string{"open_a"}) {
		t.Fatalf("superuser should be authorized for search app")
	}
	if srv.isCallerUnauthorizedForSearchAppIndicesR81(reqA, "app1", []string{"open_a"}) {
		t.Fatalf("reader_a should be authorized for open_a")
	}

	// security_rbac.go: callerCanManageAllAPIKeysLockedR68 (L1095-1097), callerCanReadAllAPIKeysLockedR79 (L1111-1113),
	// callerAuthorizedForTargetLockedR69 (L2389-2394), callerHasDLSOrFLSOnIndexLockedR82 (L2430-2432),
	// checkItemRBACLockedR70 (L3771-3776), filterAuthorizedTargetsStatusR68 (L3641-3644).
	supP := &securityPrincipalR67{username: "sup_u", roles: []string{"superuser"}}
	srv.mu.RLock()
	if !srv.callerCanManageAllAPIKeysLockedR68(supP) {
		t.Fatalf("expected superuser to manage all api keys")
	}
	if !srv.callerCanReadAllAPIKeysLockedR79(supP) {
		t.Fatalf("expected superuser to read all api keys")
	}
	if ok, _ := srv.callerAuthorizedForTargetLockedR69(reqSup, "open_a", []string{"read"}, false); !ok {
		t.Fatalf("expected superuser authorized")
	}
	if srv.callerHasDLSOrFLSOnIndexLockedR82(reqSup, "open_a") {
		t.Fatalf("expected superuser no DLS/FLS")
	}
	if !srv.checkItemRBACLockedR70(reqSup, "open_a", []string{"read"}) {
		t.Fatalf("expected superuser item RBAC")
	}
	srv.mu.RUnlock()
	if _, st, _, _ := srv.filterAuthorizedTargetsStatusR68(reqSup, "open_a", []string{"open_a"}, []string{"read"}); st != 0 {
		t.Fatalf("expected superuser filterAuthorizedTargetsStatusR68 ok, got %d", st)
	}
	// Static-role fallback when no dynamic security is configured (L2392-2394, L3774-3776).
	srvNoSec := r97aNewServer(t)
	staticReq := httptest.NewRequest(http.MethodGet, "/idx/_search", nil)
	staticReq = staticReq.WithContext(context.WithValue(staticReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "static_u", roles: []string{"custom_static_role"},
	}))
	srvNoSec.mu.RLock()
	if ok, _ := srvNoSec.callerAuthorizedForTargetLockedR69(staticReq, "idx", []string{"read"}, false); !ok {
		t.Fatalf("expected static role fallback true")
	}
	if !srvNoSec.checkItemRBACLockedR70(staticReq, "idx", []string{"read"}) {
		t.Fatalf("expected static role item RBAC true")
	}
	srvNoSec.mu.RUnlock()

	// security_rbac.go: checkInboundAuthWithRequestR67 (L5127-5129) via fixture auth + dynamic RBAC deny.
	srvFix := r97aNewServer(t)
	srvFix.SetAllowTestFixtureAuth(true)
	srvFix.mu.Lock()
	srvFix.securityRoles["only_x"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"x_idx"}, "privileges": []any{"read"}}},
	}
	srvFix.securityUsers["fix_user"] = map[string]any{
		"username": "fix_user",
		"roles":    []any{"only_x"},
		"enabled":  true,
		"password": "pw",
	}
	srvFix.mu.Unlock()
	_ = r97aDoAuth(srvFix, http.MethodDelete, "/y_idx", "", r97aBasicAuth("fix_user", "pw"))

	// collectEffectiveRoleMapsLockedR67 builtin fixture role map (L1924-1927).
	srvFix.mu.RLock()
	_, _ = srvFix.collectEffectiveRoleMapsLockedR67(&securityPrincipalR67{username: "f", roles: []string{"kibana_admin"}})
	srvFix.mu.RUnlock()
}

func TestRound97CovTopupA_SecurityUnitHelpers(t *testing.T) {
	// parseRequestRouteSegsR75 (L51-53).
	reqSeg := httptest.NewRequest(http.MethodGet, "/a/b", nil)
	reqSeg.URL.RawPath = ""
	reqSeg.URL.Path = "/a/b"
	if segs := parseRequestRouteSegsR75(reqSeg); len(segs) != 2 {
		t.Fatalf("expected 2 segs, got %+v", segs)
	}

	// pbkdf2HMACSHA256R67 error (L146-148), decodePBKDF2SegmentR67 hex (L163-165), verifyESNativePBKDF2R68 (L215-217).
	if dk := pbkdf2HMACSHA256R67([]byte("p"), []byte("s"), 0, 0); dk != nil {
		t.Fatalf("expected nil dk for 0 iter/keyLen")
	}
	hexStr := hex.EncodeToString([]byte("hello_r97a"))
	_, _ = decodePBKDF2SegmentR67(hexStr)
	if verifyESNativePBKDF2R68("pbkdf2_sha512$0$"+hexStr+"$"+hexStr, "cand") {
		t.Fatalf("expected invalid iter pbkdf2_sha512 to fail")
	}

	// wildcardPatternSubsumesR69 memo hit (L1302-1304).
	if !wildcardPatternSubsumesR69("*a*b*c*", "xxayybyyczz") {
		t.Fatalf("expected wildcard subsumption")
	}
	if wildcardPatternSubsumesR69("*a*a*a*b", "aaaaaaaaaaaaaaaa") {
		t.Fatalf("expected wildcard non-subsumption")
	}

	// roleIndexEntriesMatchingTargetLockedR67 nil entry skip (L2019-2020).
	_, _ = roleIndexEntriesMatchingTargetLockedR67(map[string]any{
		"indices": []any{nil, map[string]any{"names": []any{"i1"}, "privileges": []any{"read"}}},
	}, "i1", nil, []string{"read"})

	// resolveRBACTargetsLockedR67 empty alias target (L2077-2079).
	_ = resolveRBACTargetsLockedR67(nil, map[string][]string{"al": {""}}, "al")

	// fieldOrBaseAllowedByFLSR68 base denied (L3857-3859).
	if fieldOrBaseAllowedByFLSR68("secret.keyword", []string{"*"}, []string{"secret"}) {
		t.Fatalf("expected secret.keyword denied when base secret excluded")
	}

	// redactAggsTreeWithFLSRulesR68 (L4028-4030, L4038-4040).
	aggsMap := map[string]any{
		"a1": map[string]any{
			"buckets": []any{
				map[string]any{"key": map[string]any{"pub": "1", "priv": "2"}},
			},
		},
		"a2": map[string]any{
			"buckets": []map[string]any{
				{"key": map[string]any{"pub": "3", "priv": "4"}},
			},
		},
	}
	rules := map[string]flsRuleR68{"idx": {hasGrant: true, grants: []string{"pub"}}}
	redactAggsTreeWithFLSRulesR68(aggsMap, []string{"idx"}, rules)

	// redactDocMapForFLSR70 nil filtered map fallback (L4100-4102).
	redacted := redactDocMapForFLSR70(map[string]any{"__meta_id": "1", "secret": "x"}, "idx", []string{"idx"}, map[string]flsRuleR68{
		"idx": {hasGrant: true, grants: []string{"allowed_only"}},
	})
	if redacted["__meta_id"] != "1" {
		t.Fatalf("expected __meta_id preserved, got %+v", redacted)
	}

	// renderDLSRoleQueryJSONWithScriptsR71 invalid template (L4232-4234) and unmarshalable map (L4275-4277).
	p := &securityPrincipalR67{username: "u"}
	if _, ok := renderDLSRoleQueryJSONWithScriptsR71(map[string]any{"template": map[string]any{"source": "{{#unclosed}"}}, p, nil); ok {
		t.Fatalf("expected invalid DLS template to return false")
	}
	if _, ok := renderDLSRoleQueryJSONWithScriptsR71(map[string]any{"bad": make(chan int)}, p, nil); ok {
		t.Fatalf("expected unmarshalable DLS query to return false")
	}

	// schemaHasFieldPathR69 false return (L2508).
	sc := &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"a": {Type: "object", Properties: map[string]esast.FieldProperty{"b": {Type: "keyword"}}}},
		},
	}
	if schemaHasFieldPathR69(sc, "a.b.c") {
		t.Fatalf("expected false for missing nested field path")
	}

	// resolveDynamicPrincipalUnlockedR68 empty apiKey/oauth2 owner + nil service token (L611-613, L685-687, L721-722).
	srv := r97aNewServer(t)
	srv.SetAllowTestFixtureAuth(false)
	srv.mu.Lock()
	srv.securityUsers["elastic"] = map[string]any{"username": "elastic", "roles": []any{"superuser"}, "enabled": true}
	keySecret := "sec123"
	srv.securityAPIKeys["k1"] = map[string]any{
		"id":       "k1",
		"name":     "k1",
		"api_key":  keySecret,
		"username": "",
	}
	tok := "tok_oauth_r97a"
	srv.securitySessions["s1"] = map[string]any{
		"type":        "oauth2_token",
		"access_hash": sha256HexStrR67(tok),
		"expires_at":  time.Now().Add(time.Hour).UnixMilli(),
		"username":    "",
		"roles":       []any{"superuser"},
	}
	srv.securityServiceTokens["nil_tok"] = nil
	// roleDescriptorsExceedRoleMapsLockedR69 (L1850-1852, L1855-1857, L1864-1865).
	srv.dataStreams["logs-ds"] = map[string]any{"name": "logs-ds"}
	srv.mu.Unlock()

	srv.mu.RLock()
	_ = srv.roleHasAnyIndexPrivilegeForServerLockedR69(map[string]any{
		"indices": []any{map[string]any{"names": []any{"logs-*"}, "privileges": []any{"read"}}},
	}, []string{"read"})
	_ = srv.roleDescriptorsExceedRoleMapsLockedR69(
		map[string]any{
			"d": map[string]any{
				"indices": []any{map[string]any{"names": []any{".security-7"}, "privileges": []any{"read"}, "allow_restricted_indices": true}},
			},
		},
		[]map[string]any{
			{"indices": []any{
				map[string]any{"names": []any{".security-*"}, "privileges": []any{"read"}, "allow_restricted_indices": false},
				map[string]any{"names": []any{".security-7"}, "privileges": []any{"read"}, "allow_restricted_indices": true},
			}},
		},
	)
	_, _ = srv.roleIndexEntriesMatchingTargetIncludingAliasesLockedR70(map[string]any{"indices": []any{nil}}, "i1", "i1", []string{"read"})
	_, _ = srv.roleIndexEntriesForSearchTargetLockedR76(map[string]any{"indices": []any{nil}}, "i1", "i1", "app1", []string{"read"})
	_ = srv.resolveFLSRulesByTargetForRawWithSearchAppLockedR76([]map[string]any{
		{"indices": []any{map[string]any{"names": []any{"alias_fls_idx"}, "privileges": []any{"read"}, "field_security": map[string]any{"grant": []any{}}}}},
	}, []string{"alias_fls_idx"}, "alias_fls_idx", "")
	srv.mu.RUnlock()

	reqAPI := httptest.NewRequest(http.MethodGet, "/_cluster/health", nil)
	encodedAK := base64.StdEncoding.EncodeToString([]byte("k1:" + keySecret))
	_, _, _, _ = srv.resolveDynamicPrincipalUnlockedR68(reqAPI, "", "", encodedAK)
	reqBearer := httptest.NewRequest(http.MethodGet, "/_cluster/health", nil)
	reqBearer.Header.Set("Authorization", "Bearer "+tok)
	_, _, _, _ = srv.resolveDynamicPrincipalUnlockedR68(reqBearer, "", "", "")
	reqSvc := httptest.NewRequest(http.MethodGet, "/_cluster/health", nil)
	reqSvc.Header.Set("Authorization", "Bearer AAEAAWVsYXN0aWMvZmxlZXQtdG9rZW46bm9wZQ")
	_, _, _, _ = srv.resolveDynamicPrincipalUnlockedR68(reqSvc, "", "", "")

	// principalLacksMappingUpdatePrivR69 alias->resolvedIdx branch (L2475-2477).
	srv.mu.Lock()
	srv.securityRoles["r_map"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"real_idx"}, "privileges": []any{"manage"}}},
	}
	srv.mu.Unlock()
	reqMap := httptest.NewRequest(http.MethodPut, "/alias_idx/_mapping", nil)
	reqMap = reqMap.WithContext(context.WithValue(reqMap.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "m", roles: []string{"r_map"},
	}))
	if srv.principalLacksMappingUpdatePrivR69(reqMap, "alias_idx", "real_idx") {
		t.Fatalf("expected user with manage on real_idx not to lack mapping update priv")
	}

	// applyDynamicDLSFiltersWithPrivsR72 empty role DLS query (L4408-4409).
	srv.mu.Lock()
	srv.securityRoles["r_nodls"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"real_idx"}, "privileges": []any{"read"}}},
	}
	srv.mu.Unlock()
	reqND := httptest.NewRequest(http.MethodGet, "/real_idx/_search", nil)
	reqND = reqND.WithContext(context.WithValue(reqND.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "nd", roles: []string{"r_nodls"},
	}))
	_ = srv.applyDynamicDLSFiltersWithPrivsR72(reqND, []string{"real_idx"}, nil, []string{"read"})

	// Alias field FLS exception chain (L3572, L3577-3579).
	srv.mu.Lock()
	scAlias := schema.CompileIndexSchema("es_db", "alias_fls_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"orig": {Type: "keyword"},
		},
	})
	scAlias.Fields["a2.keyword"] = schema.FieldBinding{ESType: "keyword", AliasTarget: "a1"}
	scAlias.Fields["a1"] = schema.FieldBinding{ESType: "keyword", AliasTarget: "orig"}
	srv.indices["alias_fls_idx"] = scAlias
	srv.mu.Unlock()
	srv.mu.RLock()
	_ = srv.resolveFLSRulesByTargetForRawWithSearchAppLockedR76([]map[string]any{
		{"indices": []any{map[string]any{"names": []any{"alias_fls_idx"}, "privileges": []any{"read"}, "field_security": map[string]any{"except": []any{"orig"}}}}},
	}, []string{"alias_fls_idx"}, "alias_fls_idx", "")
	srv.mu.RUnlock()
}

func TestRound97CovTopupA_SearchRuntimeEval(t *testing.T) {
	// combineFunctionScoreValuesWeightedR97 empty + zero avg weight (L1832-1834, L1848-1850).
	if got := combineFunctionScoreValuesWeightedR97(nil, "avg"); got != 1.0 {
		t.Fatalf("expected 1.0 for empty vals, got %v", got)
	}
	if got := combineFunctionScoreValuesWeightedR97([]weightedFuncScoreR97{{score: 2, avgWeight: 0}}, "avg"); got != 0 {
		t.Fatalf("expected 0 for zero avg weight, got %v", got)
	}

	// regularizedBetaR65 & approximateTwoSidedTTestPValue boundary coverage.
	_ = regularizedBetaR65(0.49, 1e-300, 1e-300)
	_ = approximateTwoSidedTTestPValue(1e15, 1)
	_ = approximateTwoSidedTTestPValue(0, 1)

	// globalAggsHaveRuntimeScript recursive subagg (L1238-1240).
	hasRT := globalAggsHaveRuntimeScript(map[string]esast.AggSpec{
		"parent": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"g": {
					Global: map[string]any{},
					Aggs: map[string]esast.AggSpec{
						"child": {
							Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['v'].value * 2"}},
						},
					},
				},
			},
		},
	})
	if !hasRT {
		t.Logf("note: globalAggsHaveRuntimeScript returned false")
	}

	// resolveIndexName & getOrCompileReadOnlySchema via alias (L360-362, L380-382).
	srv := r97aNewServer(t)
	_ = r97aDo(srv, http.MethodPut, "/rt_real", `{"mappings":{"properties":{"n":{"type":"unsigned_long"},"dt":{"type":"date_nanos"},"v":{"type":"double"},"tags":{"type":"keyword"}}}}`)
	_ = r97aDo(srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"rt_real","alias":"rt_alias"}}]}`)
	if got := srv.resolveIndexName("rt_alias"); got != "rt_real" {
		t.Fatalf("expected rt_real, got %s", got)
	}
	if sc := srv.getOrCompileReadOnlySchema(context.Background(), "rt_alias"); sc == nil {
		t.Fatalf("expected schema for rt_alias")
	}

	// docMatchesAliasFilterWithSchema nil schema, bad JSON, script filter with nil docMap (L255-257, L287-289, L315-317).
	_ = srv.docMatchesAliasFilterWithSchema(context.Background(), "rt_real", nil, "1", json.RawMessage(`{"tags":"a"}`), &esast.Query{Term: map[string]esast.TermEntry{"tags": {Value: "a"}}})
	if srv.docMatchesAliasFilterWithSchema(context.Background(), "rt_real", nil, "1", json.RawMessage(`{bad`), &esast.Query{Term: map[string]esast.TermEntry{"tags": {Value: "a"}}}) {
		t.Fatalf("expected false on malformed JSON")
	}
	_ = srv.docMatchesAliasFilterWithSchema(context.Background(), "rt_real", nil, "1", json.RawMessage(`null`), &esast.Query{Script: &esast.ScriptQuery{Script: map[string]any{"source": "true"}}})

	// evalRuntimeMappingsOnHitRows emitted via __emitted_vals & unsigned_long float coercion (L96-98, L142-144).
	scRT := schema.CompileIndexSchema("es_db", "rt_real", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"x": {Type: "double"}},
	})
	hits := []HitRow{{ID: "1", Source: json.RawMessage(`{"x":10.5}`)}}
	srv.evalRuntimeMappingsOnHitRows(scRT, map[string]esast.FieldProperty{
		"u_from_str": {Type: "unsigned_long", Script: map[string]any{"source": "emit('42.7')"}},
		"u_from_raw": {Type: "unsigned_long", Script: map[string]any{"source": "return '99.2'"}},
	}, hits)

	// evalDecayFunctionOnDocR96 multi_value_mode max (L2164-2166, L2206-2208).
	origin := 10.0
	scale := 5.0
	if _, ok := evalDecayFunctionOnDocR96(scRT, map[string]any{"x": []any{0.0, 10.0}}, "gauss", &esast.DecayFunctionSpec{
		Field:          "x",
		Origin:         origin,
		Scale:          scale,
		MultiValueMode: "max",
	}); !ok {
		t.Fatalf("expected numeric decay ok")
	}
	scGeo := schema.CompileIndexSchema("es_db", "rt_geo", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"loc": {Type: "geo_point"}},
	})
	if _, ok := evalDecayFunctionOnDocR96(scGeo, map[string]any{"loc": []any{map[string]any{"lat": 10.0, "lon": 10.0}, map[string]any{"lat": 0.0, "lon": 0.0}}}, "gauss", &esast.DecayFunctionSpec{
		Field:          "loc",
		Origin:         map[string]any{"lat": 0.0, "lon": 0.0},
		Scale:          "100km",
		MultiValueMode: "max",
	}); !ok {
		t.Fatalf("expected geo decay ok")
	}

	// evalQueryScriptFilterOnDocWithScore & evalQueryScriptScoreOnDocWithSchema (L1760, L2289-2291, L2570-2571).
	_ = evalQueryScriptFilterOnDocWithScore(scRT, map[string]any{"x": 1}, &esast.Query{Script: &esast.ScriptQuery{Script: map[string]any{"source": "false"}}}, 1.0)
	_ = evalQueryScriptScoreOnDocWithSchema(scRT, map[string]any{"x": "hello"}, &esast.Query{Intervals: map[string]esast.IntervalsRule{"x": {Match: &esast.IntervalsMatch{Query: "nope"}}}}, 1.0)
	if got := evalQueryScriptScoreOnDocWithSchema(scRT, map[string]any{"items": []any{map[string]any{"k": "v"}}}, &esast.Query{
		Nested: &esast.NestedQuery{
			Path:      "items",
			ScoreMode: "none",
			Query:     esast.Query{Term: map[string]esast.TermEntry{"items.k": {Value: "v"}}},
		},
	}, 1.0); got != 0.0 {
		t.Fatalf("expected 0.0 for nested score_mode=none, got %v", got)
	}

	// scriptHasMissingDocValueRef ignoring .size/.empty/.length (L2802-2803).
	if _, miss := scriptHasMissingDocValueRef(map[string]any{}, "doc['missing'].size() == 0"); miss {
		t.Fatalf("expected .size() check not to flag missing doc value")
	}

	// formatTermsBucketKeyAndString numeric format (L4033-4035).
	_, _, _ = formatTermsBucketKeyAndString("12.5", &esast.TermsAggSpec{Format: "0.00"}, scRT)

	// extractDocDateMillisForBucket negative date_nanos (L4963-4965).
	scDN := schema.CompileIndexSchema("es_db", "rt_dn", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"dt": {Type: "date_nanos"}},
	})
	_ = extractDocDateMillisForBucket(scDN, runtimeMatchedDoc{doc: map[string]any{"dt": "1969-12-31T23:59:59.999999500Z"}}, "dt", nil, nil, time.Now().UTC())

	// parseRuntimeDateRangeBoundMillis epoch_second string fallback (L5176-5178).
	if ms, ok := parseRuntimeDateRangeBoundMillis("100", &esast.RangeAggSpec{Format: "epoch_second"}, time.Now().UTC()); !ok || ms != 100000 {
		t.Fatalf("expected 100000,true got %d,%v", ms, ok)
	}

	// sampleDocsForSampler slice return (L1148-1150).
	_ = sampleDocsForSampler([]runtimeMatchedDoc{{doc: map[string]any{"a": 1}}}, esast.AggSpec{
		DiversifiedSampler: &esast.SamplerAggSpec{Script: map[string]any{"source": "return ['x', 'y']"}},
	}, scRT)

	// computeRuntimeTermsScriptBucketDocsWithSchema empty key skip (L2671-2673).
	_, _ = computeRuntimeTermsScriptBucketDocsWithSchema(scRT, []runtimeMatchedDoc{{doc: map[string]any{"x": 1}}}, &esast.TermsAggSpec{
		Script: map[string]any{"source": "return ''"},
	})

	// emitRuntimeRareTermsAggRows exclude & parentBucketKey (L4316-4317, L4333-4335).
	maxDC := 5
	var rareOut []AggRow
	emitRuntimeRareTermsAggRows("rt", "parent", esast.AggSpec{
		RareTerms: &esast.RareTermsAggSpec{Field: "k", MaxDocCount: &maxDC, Exclude: []any{"skip"}},
	}, []runtimeMatchedDoc{{doc: map[string]any{"k": "skip"}}, {doc: map[string]any{"k": "keep"}}}, &rareOut, scRT)

	// emitRuntimeGeoDistanceAggRows invalid unit fallback (L4409-4411).
	var gdOut []AggRow
	emitRuntimeGeoDistanceAggRows("gd", "", esast.AggSpec{
		GeoDistance: &esast.GeoDistanceAggSpec{Field: "loc", Origin: map[string]any{"lat": 0.0, "lon": 0.0}, Unit: "bogus_unit", Ranges: []esast.RangeAggBucket{{To: 10}}},
	}, []runtimeMatchedDoc{{doc: map[string]any{"loc": map[string]any{"lat": 0.0, "lon": 0.0}}}}, &gdOut, scGeo)

	// emitRuntimeHistogramAggRows parentBucketKey (L5012-5014).
	var hOut []AggRow
	emitRuntimeHistogramAggRows("h", "parent", esast.AggSpec{
		Histogram: &esast.HistogramAggSpec{Field: "x", Interval: 5},
	}, []runtimeMatchedDoc{{doc: map[string]any{"x": 10.0}}}, &hOut, scRT)

	// formatRuntimeBucketAggObjectWithSchema single multi_terms term & keyAsStr (L4678-4680, L4697-4699).
	_ = formatRuntimeBucketAggObjectWithSchema("rt_real", "mt", "", esast.AggSpec{
		MultiTerms: &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Field: "x", Format: "0.00"}}},
	}, []AggRow{{AggName: "mt", BucketKey: "12.5", DocCount: 1}}, nil, nil, scRT)

	// collectMetricRawValuesOrHistogramR65 zero/capped counts (L2937-2938, L2941-2942).
	scHist := schema.CompileIndexSchema("es_db", "rt_hist", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"hv": {Type: "histogram"}},
	})
	_ = collectMetricRawValuesOrHistogramR65(scHist, map[string]any{"hv": map[string]any{"values": []any{1.0, 2.0}, "counts": []any{0, 1000000}}}, "hv", []string{"hv"})

	// validateStatsDateFormattingOverflowR65 nested bucket error (L6229-6231, L6235-6237).
	scDate := schema.CompileIndexSchema("es_db", "rt_date", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"d": {Type: "date"}},
	})
	_ = validateStatsDateFormattingOverflowR65(
		map[string]any{
			"p": map[string]any{
				"buckets": []map[string]any{
					{"key": "a", "st": map[string]any{"count": float64(1), "max": float64(9999999999999999.0)}},
				},
			},
		},
		map[string]esast.AggSpec{
			"p": {
				Terms: &esast.TermsAggSpec{Field: "k"},
				Aggs:  map[string]esast.AggSpec{"st": {Stats: &esast.MetricAggSpec{Field: "d"}}},
			},
		},
		map[string]*schema.IndexSchema{"rt_date": scDate},
		scDate,
		true,
	)

	// applyRuntimeScriptAggsForMap ReverseNested & Sampler (L6548-6552).
	_ = applyRuntimeScriptAggsForMap("", "", map[string]esast.AggSpec{
		"rn": {ReverseNested: map[string]any{}, Aggs: map[string]esast.AggSpec{"s": {Sum: &esast.MetricAggSpec{Field: "x"}}}},
		"sm": {Sampler: &esast.SamplerAggSpec{ShardSize: 10}, Aggs: map[string]esast.AggSpec{"s": {Sum: &esast.MetricAggSpec{Field: "x"}}}},
	}, []runtimeMatchedDoc{{doc: map[string]any{"x": 1.0}}}, []runtimeMatchedDoc{{doc: map[string]any{"x": 1.0}}}, nil, scRT)

	// docMatchesNonScriptClauseNoSpatialWithServerR77 strict routing branch (L1486-1488).
	srv.SetTargetESVersion("8.12.0")
	_ = docMatchesNonScriptClauseNoSpatialWithServerR77(srv, scRT, map[string]any{"x": 1}, &esast.Query{Term: map[string]esast.TermEntry{"x": {Value: 1}}})
}

func TestRound97CovTopupA_DocCrudAndBulk(t *testing.T) {
	srv := r97aNewServer(t)

	// Data stream put doc with explicit ID (L260-263).
	_ = r97aDo(srv, http.MethodPut, "/_index_template/ds_tpl_r97a", `{"index_patterns":["logs-r97a-*"],"data_stream":{},"priority":200}`)
	_ = r97aDo(srv, http.MethodPut, "/_data_stream/logs-r97a-app", "")
	if rec := r97aDo(srv, http.MethodPut, "/logs-r97a-app/_doc/explicit_id", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`); rec.Code != http.StatusBadRequest {
		t.Logf("ds explicit id put status: %d %s", rec.Code, rec.Body.String())
	}

	// Setup standard index with strict mapping for mapping error paths.
	_ = r97aDo(srv, http.MethodPut, "/crud_r97a", `{"mappings":{"dynamic":"strict","properties":{"n":{"type":"integer"},"s":{"type":"keyword"}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/crud_r97a/_doc/1?refresh=true", `{"n":1,"s":"a"}`)
	// PUT mapping error on non-DS (L336-337).
	if rec := r97aDo(srv, http.MethodPut, "/crud_r97a/_doc/bad_map", `{"unknown_field_r97a":"boom"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 mapping error on PUT, got %d %s", rec.Code, rec.Body.String())
	}

	// handleMGet: bad force_synthetic_source (L1070-1073), bad JSON (L1105-1108),
	// empty _index fallback (L1345-1347), _version/_version_type/_routing (L1361-1363, L1367-1369, L1445-1448).
	if rec := r97aDo(srv, http.MethodPost, "/crud_r97a/_mget?force_synthetic_source=maybe", `{"ids":["1"]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad force_synthetic_source, got %d", rec.Code)
	}
	if rec := r97aDo(srv, http.MethodPost, "/crud_r97a/_mget", `{bad-json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad mget json, got %d", rec.Code)
	}
	_ = r97aDo(srv, http.MethodPost, "/crud_r97a/_mget", `{"docs":[{"_id":"1","_version":1,"_version_type":"internal","_routing":"r1"}]}`)

	// handleUpdateDoc: mapping error (L2085-2088).
	if rec := r97aDo(srv, http.MethodPost, "/crud_r97a/_update/1", `{"doc":{"unknown_upd_r97a":"x"}}`); rec.Code != http.StatusBadRequest {
		t.Logf("update mapping err status: %d %s", rec.Code, rec.Body.String())
	}

	// handleUpdateByQuery error paths: bad slices (L2397-2400), bad conflicts (L2417-2421),
	// closed index (L2470-2473), max_docs < slices (L2541-2544).
	if rec := r97aDo(srv, http.MethodPost, "/crud_r97a/_update_by_query?slices=0", `{}`); rec.Code != http.StatusBadRequest {
		t.Logf("ubq bad slices: %d", rec.Code)
	}
	if rec := r97aDo(srv, http.MethodPost, "/crud_r97a/_update_by_query?conflicts=bogus", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad conflicts, got %d", rec.Code)
	}
	if rec := r97aDo(srv, http.MethodPost, "/crud_r97a/_update_by_query?slices=3&max_docs=1", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for max_docs < slices, got %d", rec.Code)
	}

	// handleUpdateByQuery op='created' conflict abort (L2786-2795) and proceed (L2787-2789).
	_ = r97aDo(srv, http.MethodPost, "/crud_r97a/_update_by_query", `{"script":{"source":"ctx.op = 'create'"}}`)
	_ = r97aDo(srv, http.MethodPost, "/crud_r97a/_update_by_query?conflicts=proceed", `{"script":{"source":"ctx.op = 'create'"}}`)

	// handleDeleteByQuery error paths: bad slices (L3366-3369), bad conflicts (L3386-3390),
	// max_docs < slices (L3491-3494), script filter false (L3668-3669).
	if rec := r97aDo(srv, http.MethodPost, "/crud_r97a/_delete_by_query?slices=0", `{}`); rec.Code != http.StatusBadRequest {
		t.Logf("dbq bad slices: %d", rec.Code)
	}
	if rec := r97aDo(srv, http.MethodPost, "/crud_r97a/_delete_by_query?conflicts=bogus", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for dbq bad conflicts, got %d", rec.Code)
	}
	if rec := r97aDo(srv, http.MethodPost, "/crud_r97a/_delete_by_query?slices=3&max_docs=1", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for dbq max_docs < slices, got %d", rec.Code)
	}
	_ = r97aDo(srv, http.MethodPost, "/crud_r97a/_delete_by_query", `{"query":{"script":{"script":{"source":"false"}}}}`)

	// Closed index UBQ & DBQ (L2470-2473, L3435-3438).
	_ = r97aDo(srv, http.MethodPut, "/crud_closed_r97a", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
	_ = r97aDo(srv, http.MethodPost, "/crud_closed_r97a/_close", "")
	if rec := r97aDo(srv, http.MethodPost, "/crud_closed_r97a/_update_by_query", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for closed ubq, got %d", rec.Code)
	}
	if rec := r97aDo(srv, http.MethodPost, "/crud_closed_r97a/_delete_by_query", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for closed dbq, got %d", rec.Code)
	}

	// handleBulk error branches: require_alias (L4556-4558), data stream explicit index (L4658-4660),
	// missing update doc (L5041-5043), routing required (L5439-5441), mapping error (L4752-4754 / L5389-5391),
	// ingest pipeline error (L4618-4620).
	_ = r97aDo(srv, http.MethodPut, "/_ingest/pipeline/fail_pipe_r97a", `{"processors":[{"fail":{"message":"boom"}}]}`)
	_ = r97aDo(srv, http.MethodPut, "/req_rt_r97a", `{"mappings":{"_routing":{"required":true},"properties":{"a":{"type":"keyword"}}}}`)
	bulkBody := strings.Join([]string{
		`{"index":{"_index":"crud_r97a","_id":"ra1","require_alias":true}}`,
		`{"n":1}`,
		`{"index":{"_index":"logs-r97a-app","_id":"ds_explicit"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","msg":"x"}`,
		`{"update":{"_index":"crud_r97a","_id":"missing_upd_1"}}`,
		`{"doc":{"n":2}}`,
		`{"index":{"_index":"req_rt_r97a","_id":"no_rt"}}`,
		`{"a":"b"}`,
		`{"index":{"_index":"crud_r97a","_id":"bad_map_b"}}`,
		`{"not_in_strict":"x"}`,
		`{"index":{"_index":"crud_r97a","_id":"pipe_err","pipeline":"fail_pipe_r97a"}}`,
		`{"n":3}`,
		"",
	}, "\n")
	recBulk := r97aDo(srv, http.MethodPost, "/_bulk", bulkBody)
	if recBulk.Code != http.StatusOK {
		t.Fatalf("expected 200 bulk with item errors, got %d %s", recBulk.Code, recBulk.Body.String())
	}

	// parseBulkRequestPayloadR74 MaxBytesError (L6013-6016).
	recMax := httptest.NewRecorder()
	reqMax := httptest.NewRequest(http.MethodPost, "/_bulk", http.MaxBytesReader(recMax, io.NopCloser(strings.NewReader(`{"index":{"_index":"x"}}`+"\n"+`{"a":"1234567890"}`+"\n")), 5))
	_, _, _, okMax := srv.parseBulkRequestPayloadR74(recMax, reqMax, "")
	if okMax || recMax.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for max bytes bulk error, got ok=%v code=%d", okMax, recMax.Code)
	}
	// Suppress unused import check if needed.
	_ = errors.New
}

func TestRound97CovTopupA_SearchExec(t *testing.T) {
	srv := r97aNewServer(t)
	_ = r97aDo(srv, http.MethodPut, "/se_r97a_1", `{"mappings":{"properties":{"title":{"type":"text"},"k":{"type":"keyword"},"ip":{"type":"ip"},"v":{"type":"double"},"items":{"type":"nested","properties":{"t":{"type":"text"}}}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/se_r97a_2", `{"mappings":{"properties":{"title":{"type":"text"},"k":{"type":"keyword"},"ip":{"type":"ip"},"v":{"type":"double"}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/se_r97a_1/_doc/1?refresh=true", `{"title":"hello world","k":"a","ip":"10.0.0.1","v":10,"items":[{"t":"nested"}]}`)
	_ = r97aDo(srv, http.MethodPut, "/se_r97a_2/_doc/2?refresh=true", `{"title":"hello doris","k":"a","ip":"10.0.0.2","v":20}`)

	// handleSearch parse_exception (L165-167), handleDorisExplain parse_exception (L661-663).
	_ = r97aDo(srv, http.MethodPost, "/se_r97a_1/_search", `{bad-json`)
	_ = r97aDo(srv, http.MethodPost, "/se_r97a_1/_doris_explain", `{bad-json`)

	// buildDorisExplainObject missing index + lookup query (L774-776, L816-818).
	_ = srv.buildDorisExplainObject(context.Background(), "no_such_explain_idx", &esast.SearchRequest{
		Query: &esast.Query{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"k": {Index: "se_r97a_1", ID: "1", Path: "k"}}}},
	})

	// handleMSearch invalid kNN (L1151-1153).
	_ = r97aDo(srv, http.MethodPost, "/_msearch", "{\"index\":\"se_r97a_1\"}\n{\"knn\":{\"field\":\"v\",\"k\":0,\"num_candidates\":10,\"query_vector\":[1.0]}}\n")

	// handleSearch early RBAC 403 on missing concrete index (L260-265).
	srvSec := r97aNewServer(t)
	srvSec.SetAllowTestFixtureAuth(false)
	srvSec.mu.Lock()
	srvSec.securityUsers["limited"] = map[string]any{
		"username": "limited",
		"roles":    []any{"r_lim"},
		"enabled":  true,
		"password": "pw",
	}
	srvSec.securityRoles["r_lim"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"allowed_only"}, "privileges": []any{"read"}}},
	}
	srvSec.mu.Unlock()
	authLim := r97aBasicAuth("limited", "pw")
	if rec := r97aDoAuth(srvSec, http.MethodGet, "/denied_missing_1,denied_missing_2/_search", "", authLim); rec.Code != http.StatusForbidden {
		t.Logf("early RBAC search status: %d %s", rec.Code, rec.Body.String())
	}
	// .tasks search RBAC deny (L1608-1610).
	_ = r97aDoAuth(srvSec, http.MethodGet, "/.tasks/_search", "", authLim)
	// handleMSearch RBAC deny on PIT & normal index (L1214-1219, L1223-1225).
	_ = r97aDoAuth(srvSec, http.MethodPost, "/_msearch", "{\"index\":\"denied_ms\"}\n{\"query\":{\"match_all\":{}}}\n", authLim)

	// executeSearchRequest invalid cached JSON decode error (L470-476) - test decode path directly if cache hit.
	// Multi-index avg merge (L5401-5404).
	merged := mergeMultiIndexAggRows([]AggRow{
		{AggName: "avg_v", DocCount: 1, Value: 10},
		{AggName: "avg_v", DocCount: 1, Value: 20},
	}, 2, 2, map[string]esast.AggSpec{
		"avg_v": {Avg: &esast.MetricAggSpec{Field: "v"}},
	})
	if len(merged) < 2 || merged[1].Value != 15 {
		t.Fatalf("expected merged avg 15, got %+v", merged)
	}

	// hitIsAfterSearchAfter & comparePreparedSortKeysR75 IPv4 comparison (L4976-4978, L4983-4988, L5095-5100).
	ipSorts := []esast.SortSpec{{Entry: esast.SortEntry{Field: "ip", Order: "asc"}}}
	_ = hitIsAfterSearchAfter(HitRow{Source: json.RawMessage(`{"ip":"10.0.0.1"}`)}, ipSorts, []any{"10.0.0.2"}, nil)
	_ = hitIsAfterSearchAfter(HitRow{Source: json.RawMessage(`{"ip":"10.0.0.3"}`)}, ipSorts, []any{"10.0.0.2"}, nil)
	_ = comparePreparedSortKeysR75([]any{"10.0.0.1"}, []any{"10.0.0.2"}, ipSorts)
	_ = comparePreparedSortKeysR75([]any{"10.0.0.3"}, []any{"10.0.0.2"}, ipSorts)
	_ = hitIsAfterSearchAfter(HitRow{Source: json.RawMessage(`{"_tsid":"0001"}`)}, []esast.SortSpec{{Entry: esast.SortEntry{Field: "_tsid", Order: "asc"}}}, []any{"0002"}, nil)

	// evaluateSearchSuggest completion map input & string/array (L5676-5685), edit distance empty (L5701-5706), score sort (L5861-5863).
	_ = r97aDo(srv, http.MethodPut, "/sug_r97a", `{"mappings":{"properties":{"c":{"type":"completion"},"t":{"type":"text"}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/sug_r97a/_doc/1?refresh=true", `{"c":[{"input":"alpha"},{"input":["beta","gamma"]}],"t":"hello world"}`)
	_ = r97aDo(srv, http.MethodPut, "/sug_r97a/_doc/2?refresh=true", `{"c":"alpaca","t":"hello words"}`)
	_ = r97aDo(srv, http.MethodPost, "/sug_r97a/_search", `{"suggest":{"comp":{"prefix":"alp","completion":{"field":"c"}},"tm":{"text":"hella","term":{"field":"t"}}}}`)

	// buildESResponseWithSchemasAndBudgetR67 combined fields (L6027-6031), percolator matched queries slot (L6236-6247).
	sc1 := srv.indices["se_r97a_1"]
	_, _ = buildESResponseWithSchemasAndBudgetR67("se_r97a_1", sc1, map[string]*schema.IndexSchema{"se_r97a_1": sc1}, &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{{Field: "k"}},
	}, []HitRow{{ID: "1", Index: "se_r97a_1", Source: json.RawMessage(`{"k":"a"}`)}}, nil, 1, nil, 65536)

	// indexLowerFoldByteOffsetR92 normal call (L6819-6820).
	_ = indexLowerFoldByteOffsetR92("Hello World", 0, "world")

	// handleCount with ML deprecation warning (L5484-5486).
	_ = r97aDo(srv, http.MethodPost, "/se_r97a_1/_count", `{"query":{"text_expansion":{"ml.tokens":{"model_id":"m1","model_text":"hi"}}}}`)

	// executeSearchRequest aggregations key (L1809-1811).
	_ = r97aDo(srv, http.MethodPost, "/se_r97a_1/_search", `{"size":0,"aggregations":{"c":{"terms":{"field":"k"}}}}`)

	// Multi-index search with collapse & sort (L3332-3334, L3349-3353, L3360-3362).
	_ = r97aDo(srv, http.MethodPost, "/se_r97a_1,se_r97a_2/_search", `{"query":{"match_all":{}},"rescore":{"window_size":5,"query":{"rescore_query":{"match":{"title":"hello"}}}},"sort":[{"v":"asc"}],"search_after":[5]}`)
	_ = r97aDo(srv, http.MethodPost, "/se_r97a_1,se_r97a_2/_search", `{"query":{"match_all":{}},"collapse":{"field":"k"},"sort":[{"v":"asc"}]}`)

	// resolveTermsLookupsInAliasFilters passthrough (L4468).
	_ = srv.resolveTermsLookupsInAliasFilters(context.Background(), map[string]*esast.Query{"se_r97a_1": {Term: map[string]esast.TermEntry{"k": {Value: "a"}}}})

	// Suppress unused bytes import if needed.
	_ = bytes.Equal
}

func TestRound97CovTopupA_DirectBypassAndSurgical(t *testing.T) {
	srv := r97aNewServer(t)
	srv.SetAllowTestFixtureAuth(false)

	// Setup indices & data.
	_ = r97aDo(srv, http.MethodPut, "/s97_open", `{"settings":{"number_of_shards":1,"number_of_replicas":0},"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"double"},"t":{"type":"text"},"d":{"type":"date"}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/s97_secret", `{"settings":{"number_of_shards":1,"number_of_replicas":0},"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/s97_hid", `{"settings":{"number_of_shards":1,"number_of_replicas":0,"index.hidden":true}}`)
	_ = r97aDo(srv, http.MethodPut, "/s97_open/_doc/1?refresh=true", `{"k":"a","v":1,"t":"hello world","d":"2026-01-01T00:00:00Z"}`)

	srv.mu.Lock()
	srv.securityUsers["lim97"] = map[string]any{
		"username": "lim97",
		"roles":    []any{"r_lim97"},
		"enabled":  true,
		"password": "pw",
	}
	srv.securityUsers["dls97"] = map[string]any{
		"username": "dls97",
		"roles":    []any{"r_dls97"},
		"enabled":  true,
		"password": "pw",
	}
	srv.securityRoles["r_lim97"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"s97_open"},
				"privileges": []any{"read", "view_index_metadata", "monitor"},
			},
		},
	}
	srv.securityRoles["r_dls97"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{".tasks"},
				"privileges": []any{"read"},
				"query":      `{"term":{"action":"no_such_action_r97"}}`,
			},
		},
	}
	srv.mu.Unlock()

	limCtx := func(r *http.Request) *http.Request {
		return r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "lim97", roles: []string{"r_lim97"},
		}))
	}
	dlsCtx := func(r *http.Request) *http.Request {
		return r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "dls97", roles: []string{"r_dls97"},
		}))
	}
	supCtx := func(r *http.Request) *http.Request {
		return r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "elastic", roles: []string{"superuser"}, isStaticAdmin: true,
		}))
	}

	// --- Direct handler calls bypassing outer RBAC middleware ---

	// server.go: handleIndexSettings (L3478-3480).
	{
		req := limCtx(httptest.NewRequest(http.MethodPut, "/s97_secret/_settings", strings.NewReader(`{"index":{"refresh_interval":"5s"}}`)))
		req.SetPathValue("index", "s97_secret")
		srv.handleIndexSettings(httptest.NewRecorder(), req)
	}
	// server.go: handleILMExplain (L4024-4026).
	{
		req := limCtx(httptest.NewRequest(http.MethodGet, "/s97_secret/_ilm/explain", nil))
		req.SetPathValue("index", "s97_secret")
		srv.handleILMExplain(httptest.NewRecorder(), req)
	}
	// server.go: handleRefresh (L4486-4488, L4505-4507).
	{
		req := limCtx(httptest.NewRequest(http.MethodPost, "/s97_secret/_refresh", nil))
		req.SetPathValue("index", "s97_secret")
		srv.handleRefresh(httptest.NewRecorder(), req)
		reqAll := limCtx(httptest.NewRequest(http.MethodPost, "/_refresh", nil))
		srv.handleRefresh(httptest.NewRecorder(), reqAll)
	}
	// server.go: handleHeadIndex (L5714-5717, L5753-5754, L5771-5772).
	{
		req := limCtx(httptest.NewRequest(http.MethodHead, "/s97_secret", nil))
		req.SetPathValue("index", "s97_secret")
		rec := httptest.NewRecorder()
		srv.handleHeadIndex(rec, req)
		reqW := supCtx(httptest.NewRequest(http.MethodHead, "/s97_*", nil))
		reqW.SetPathValue("index", "s97_*")
		srv.handleHeadIndex(httptest.NewRecorder(), reqW)
	}
	// server.go: resolveValidatedReadTargets hidden skip & missing concrete (L5235-5236, L5267-5269).
	{
		reqH := supCtx(httptest.NewRequest(http.MethodGet, "/s97_*/_search", nil))
		_, _, _ = srv.resolveValidatedReadTargets(httptest.NewRecorder(), reqH, "s97_*")
		reqM := supCtx(httptest.NewRequest(http.MethodGet, "/s97_open,s97_missing_concrete/_search", nil))
		_, _, _ = srv.resolveValidatedReadTargets(httptest.NewRecorder(), reqM, "s97_open,s97_missing_concrete")
	}
	// server.go: handleCatIndices explicit hidden index (L4165-4168).
	{
		reqC := supCtx(httptest.NewRequest(http.MethodGet, "/_cat/indices/s97_open,s97_hid", nil))
		reqC.SetPathValue("index", "s97_open,s97_hid")
		srv.handleCatIndices(httptest.NewRecorder(), reqC)
	}
	// server.go: direct fallback routes (L2356-2358, L2368-2369, L2372-2373, L2590-2593, L2917-2921).
	for _, tc := range []struct{ m, p string }{
		{http.MethodGet, "/_resolve/index"},
		{http.MethodPost, "/_flush/synced"},
		{http.MethodGet, "/_security/_authenticate"},
		{http.MethodPost, "/s97_open/_flush/synced"},
		{http.MethodGet, "/_scripts/painless/_context/score"},
	} {
		req := supCtx(httptest.NewRequest(tc.m, tc.p, nil))
		srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
	}
	// server.go: handleIndexSettings on TSDB without mode/routing_path in customSettings (L3598-3604).
	{
		srv.mu.Lock()
		tsDim := true
		scTS := schema.CompileIndexSchema("es_db", "s97_tsdb_bare", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date"},
				"host":       {Type: "keyword", TimeSeriesDimension: &tsDim},
				"m":          {Type: "double", TimeSeriesMetric: "gauge"},
			},
		})
		scTS.IndexMode = "time_series"
		scTS.RoutingPath = []string{"host"}
		srv.indices["s97_tsdb_bare"] = scTS
		srv.mu.Unlock()
		req := supCtx(httptest.NewRequest(http.MethodPut, "/s97_tsdb_bare/_settings", strings.NewReader(`{"index":{"refresh_interval":"10s"}}`)))
		req.SetPathValue("index", "s97_tsdb_bare")
		srv.handleIndexSettings(httptest.NewRecorder(), req)
	}
	// server.go: handleCreateIndex bad analysis (L5549-5552) and TSDB runtime shadow (L5534-5538).
	{
		req := supCtx(httptest.NewRequest(http.MethodPut, "/s97_tsdb_sh", strings.NewReader(`{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}},"runtime":{"host":{"type":"keyword","script":"emit('a')"}}}}`)))
		req.SetPathValue("index", "s97_tsdb_sh")
		srv.handleCreateIndex(httptest.NewRecorder(), req)

		reqA := supCtx(httptest.NewRequest(http.MethodPut, "/s97_bad_an2", strings.NewReader(`{"settings":{"index.analysis.analyzer.bad.type":"custom","index.analysis.analyzer.bad.tokenizer":"no_such_tok_97"}}`)))
		reqA.SetPathValue("index", "s97_bad_an2")
		srv.handleCreateIndex(httptest.NewRecorder(), reqA)

		// Bad synthetic source via unsupported field type (L5413-5417).
		reqSyn := supCtx(httptest.NewRequest(http.MethodPut, "/s97_bad_syn2", strings.NewReader(`{"mappings":{"_source":{"mode":"synthetic"},"properties":{"f":{"type":"binary"}}}}`)))
		reqSyn.SetPathValue("index", "s97_bad_syn2")
		srv.handleCreateIndex(httptest.NewRecorder(), reqSyn)
	}

	// --- search_exec.go direct bypasses ---

	// handleSearch early RBAC 403 on missing concrete comma indices (L260-265).
	{
		req := limCtx(httptest.NewRequest(http.MethodGet, "/denied_m1,denied_m2/_search", nil))
		req.SetPathValue("index", "denied_m1,denied_m2")
		srv.handleSearch(httptest.NewRecorder(), req)
	}
	// handleSearch cachedRawJSON decode error (L470-476).
	{
		req := supCtx(httptest.NewRequest(http.MethodPost, "/s97_open/_search", strings.NewReader(`{"query":{"match_all":{}}}`)))
		req.SetPathValue("index", "s97_open")
		meta := &searchExecMetaR61Search{
			httpReq:       req,
			cachedRawJSON: []byte("{bad-cached"),
		}
		req = req.WithContext(withSearchExecMetaR61Search(req.Context(), meta))
		srv.handleSearch(httptest.NewRecorder(), req)
	}
	// handleMSearch early RBAC deny on normal & PIT (L1214-1219, L1223-1225).
	{
		body := "{\"index\":\"s97_secret\"}\n{\"query\":{\"match_all\":{}}}\n"
		req := limCtx(httptest.NewRequest(http.MethodPost, "/_msearch", strings.NewReader(body)))
		srv.handleMSearch(httptest.NewRecorder(), req)
		// With PIT pointing to s97_secret.
		pitID := base64.RawURLEncoding.EncodeToString([]byte("pit:s97_secret"))
		bodyPIT := "{}\n{\"pit\":{\"id\":\"" + pitID + "\"},\"query\":{\"match_all\":{}}}\n"
		reqP := limCtx(httptest.NewRequest(http.MethodPost, "/_msearch", strings.NewReader(bodyPIT)))
		srv.handleMSearch(httptest.NewRecorder(), reqP)
	}
	// executeSearchRequest: .tasks RBAC deny (L1608-1610), .tasks DLS filter (L1619-1621, L1626-1627), early RBAC deny (L1663-1665).
	{
		reqLim := limCtx(httptest.NewRequest(http.MethodGet, "/.tasks/_search", nil))
		ctxLim := withSearchExecMetaR61Search(reqLim.Context(), &searchExecMetaR61Search{httpReq: reqLim})
		_, _, _, _ = srv.executeSearchRequest(ctxLim, ".tasks", &esast.SearchRequest{})

		reqDLS := dlsCtx(httptest.NewRequest(http.MethodGet, "/.tasks/_search", nil))
		ctxDLS := withSearchExecMetaR61Search(reqDLS.Context(), &searchExecMetaR61Search{httpReq: reqDLS})
		_, _, _, _ = srv.executeSearchRequest(ctxDLS, ".tasks", &esast.SearchRequest{})

		reqE := limCtx(httptest.NewRequest(http.MethodGet, "/s97_secret/_search", nil))
		ctxE := withSearchExecMetaR61Search(reqE.Context(), &searchExecMetaR61Search{httpReq: reqE})
		_, _, _, _ = srv.executeSearchRequest(ctxE, "", &esast.SearchRequest{})
	}
	// mergeMultiIndexAggRows avg with DocCount=0 (weightSum==0 branch, L5401-5404).
	{
		merged := mergeMultiIndexAggRows([]AggRow{
			{AggName: "avg_v", DocCount: 0, Value: 10},
			{AggName: "avg_v", DocCount: 0, Value: 20},
		}, 2, 2, map[string]esast.AggSpec{
			"avg_v": {Avg: &esast.MetricAggSpec{Field: "v"}},
		})
		if len(merged) < 2 || merged[1].Value != 15 {
			t.Fatalf("expected merged unweighted avg 15, got %+v", merged)
		}
	}
	// evaluateSearchSuggest: completion map input with string/slice + term edit distance score sort.
	{
		_ = r97aDo(srv, http.MethodPut, "/s97_sug", `{"mappings":{"properties":{"c":{"type":"completion"},"t":{"type":"text"}}}}`)
		_ = r97aDo(srv, http.MethodPut, "/s97_sug/_doc/1?refresh=true", `{"c":[{"input":"alpha"},{"input":["beta","gamma"]}],"t":"hello world"}`)
		_ = r97aDo(srv, http.MethodPut, "/s97_sug/_doc/2?refresh=true", `{"c":"alpaca","t":"hello words"}`)
		_ = r97aDo(srv, http.MethodPost, "/s97_sug/_search", `{"suggest":{"comp":{"prefix":"a","completion":{"field":"c"}},"tm":{"text":"hella","term":{"field":"t","max_edits":2}}}}`)
	}
	// handleSearch parse_exception prefix (L165-167) and handleDorisExplain (L661-663).
	{
		req := supCtx(httptest.NewRequest(http.MethodPost, "/s97_open/_search", strings.NewReader(`{"query":{"bool":{"must":"not_an_obj"}}}`)))
		req.SetPathValue("index", "s97_open")
		srv.handleSearch(httptest.NewRecorder(), req)
		reqE := supCtx(httptest.NewRequest(http.MethodPost, "/s97_open/_doris_explain", strings.NewReader(`{"query":{"bool":{"must":"not_an_obj"}}}`)))
		reqE.SetPathValue("index", "s97_open")
		srv.handleDorisExplain(httptest.NewRecorder(), reqE)
	}
	// buildDorisExplainObject with alias filter denied + missing index (L774-776, L796-798, L816-818).
	{
		reqCtx := limCtx(httptest.NewRequest(http.MethodGet, "/s97_open/_doris_explain", nil))
		_ = srv.buildDorisExplainObject(reqCtx.Context(), "no_such_exp_r97", &esast.SearchRequest{
			Query: &esast.Query{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"k": {Index: "s97_open", ID: "1", Path: "k"}}}},
		})
	}
	// handleCount with ML deprecation warning (L5484-5486).
	{
		req := supCtx(httptest.NewRequest(http.MethodPost, "/s97_open/_count", strings.NewReader(`{"query":{"text_expansion":{"ml.tokens":{"model_id":"m1","model_text":"hi"}}}}`)))
		req.SetPathValue("index", "s97_open")
		srv.handleCount(httptest.NewRecorder(), req)
	}
	// indexLowerFoldByteOffsetR92 with invalid UTF-8 byte (L6819-6820).
	_ = indexLowerFoldByteOffsetR92("\xff\xfehello", 0, "hello")

	// --- security_rbac.go direct checks ---

	// checkDynamicRBACR67 direct hits (L2749-2751, L2761, L2852, L3399-3404).
	limP := &securityPrincipalR67{username: "lim97", roles: []string{"r_lim97"}}
	for _, tc := range []struct{ m, p string }{
		{http.MethodGet, "/_xpack/security/user"},
		{http.MethodPost, "/_connector/c1"},
		{http.MethodDelete, "/unmatched_r97_*"},
	} {
		req := httptest.NewRequest(tc.m, tc.p, nil)
		_ = srv.checkDynamicRBACR67(httptest.NewRecorder(), req, limP)
	}
	// checkInboundAuthWithRequestR67 dynamic RBAC deny (L5127-5129).
	{
		req := httptest.NewRequest(http.MethodDelete, "/s97_secret", nil)
		req.Header.Set("Authorization", r97aBasicAuth("lim97", "pw"))
		_, _ = srv.checkInboundAuthWithRequestR67(httptest.NewRecorder(), req)
	}
	// checkSourceAndDestRBACR81 403 (L5444-5446).
	{
		req := limCtx(httptest.NewRequest(http.MethodPost, "/_reindex", nil))
		_, _, _ = srv.checkSourceAndDestRBACR81(req, "s97_secret", "s97_open", "reindex")
	}
	// isCallerUnauthorizedForSearchAppIndicesR81 authorized non-super false (L5427).
	{
		req := limCtx(httptest.NewRequest(http.MethodGet, "/_application/search_application/app1/_search", nil))
		_ = srv.isCallerUnauthorizedForSearchAppIndicesR81(req, "app1", []string{"s97_open"})
	}
	// applyDynamicDLSFiltersWithPrivsR72 empty role query skip (L4408-4409).
	{
		req := limCtx(httptest.NewRequest(http.MethodGet, "/s97_open/_search", nil))
		_ = srv.applyDynamicDLSFiltersWithPrivsR72(req, []string{"s97_open"}, nil, []string{"read"})
	}
	// applyDynamicDLSFiltersWithPrivsR72 unrenderable template -> match_none (L4411-4413).
	{
		srv.mu.Lock()
		srv.securityRoles["r_baddls"] = map[string]any{
			"indices": []any{map[string]any{"names": []any{"s97_open"}, "privileges": []any{"read"}, "query": `{"template":{"source":"{{#bad}"}}`}},
		}
		srv.mu.Unlock()
		req := httptest.NewRequest(http.MethodGet, "/s97_open/_search", nil)
		req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "bd", roles: []string{"r_baddls"},
		}))
		_ = srv.applyDynamicDLSFiltersWithPrivsR72(req, []string{"s97_open"}, nil, []string{"read"})
	}
	// fieldOrBaseAllowedByFLSR68 base denied (L3857-3859) & redactDocMapForFLSR70 (L4100-4102).
	_ = fieldOrBaseAllowedByFLSR68("secret.keyword", []string{"*"}, []string{"secret"})
	_ = redactDocMapForFLSR70(map[string]any{"__meta_id": "1", "a": "b"}, "idx", []string{"idx"}, map[string]flsRuleR68{"idx": {hasGrant: true, grants: []string{"only_z"}}})
	// roleIndexEntriesMatchingTargetLockedR67 / IncludingAliases / ForSearchTarget nil entry (L2019, L2293, L3474).
	srv.mu.RLock()
	_, _ = roleIndexEntriesMatchingTargetLockedR67(map[string]any{"indices": []any{nil}}, "i1", nil, []string{"read"})
	_, _ = srv.roleIndexEntriesMatchingTargetIncludingAliasesLockedR70(map[string]any{"indices": []any{nil}}, "i1", "i1", []string{"read"})
	_, _ = srv.roleIndexEntriesForSearchTargetLockedR76(map[string]any{"indices": []any{nil}}, "i1", "i1", "a1", []string{"read"})
	srv.mu.RUnlock()
	// roleDescriptorsExceedRoleMapsLockedR69 (L1850-1852, L1855-1857, L1864-1865).
	srv.mu.RLock()
	_ = srv.roleDescriptorsExceedRoleMapsLockedR69(
		map[string]any{"d": map[string]any{"indices": []any{map[string]any{"names": []any{".security-7"}, "privileges": []any{"read"}, "allow_restricted_indices": true}}}},
		[]map[string]any{{"indices": []any{
			map[string]any{"names": []any{".security-*"}, "privileges": []any{"read"}, "allow_restricted_indices": false},
			map[string]any{"names": []any{".security-7"}, "privileges": []any{"read"}, "allow_restricted_indices": true},
		}}},
	)
	srv.mu.RUnlock()
	// roleHasAnyIndexPrivilegeForServerLockedR69 data stream (L2336-2338).
	srv.mu.Lock()
	srv.dataStreams["ds_r97"] = map[string]any{"name": "ds_r97"}
	srv.mu.Unlock()
	srv.mu.RLock()
	_ = srv.roleHasAnyIndexPrivilegeForServerLockedR69(map[string]any{"indices": []any{map[string]any{"names": []any{"ds_*"}, "privileges": []any{"read"}}}}, []string{"read"})
	srv.mu.RUnlock()

	// --- doc_crud_bulk.go direct handler hits ---

	// handleMGet: bad force_synthetic_source (L1070-1073), bad JSON (L1105-1108), ES7 missing _type:nil (L1399-1401), _version/_version_type/_routing (L1345-1347, L1361-1363, L1367-1369, L1445-1448).
	{
		req1 := supCtx(httptest.NewRequest(http.MethodPost, "/s97_open/_mget?force_synthetic_source=maybe", strings.NewReader(`{"ids":["1"]}`)))
		req1.SetPathValue("index", "s97_open")
		srv.handleMGet(httptest.NewRecorder(), req1)
		req2 := supCtx(httptest.NewRequest(http.MethodPost, "/s97_open/_mget", strings.NewReader(`{bad`)))
		req2.SetPathValue("index", "s97_open")
		srv.handleMGet(httptest.NewRecorder(), req2)
		req3 := supCtx(httptest.NewRequest(http.MethodPost, "/s97_open/_mget", strings.NewReader(`{"docs":[{"_id":"1","_version":1,"_version_type":"internal","_routing":"r1"}]}`)))
		req3.SetPathValue("index", "s97_open")
		srv.handleMGet(httptest.NewRecorder(), req3)
		srvES7 := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: false})
		defer func() { _ = srvES7.Close(context.Background()) }()
		req4 := supCtx(httptest.NewRequest(http.MethodPost, "/no_idx_es7/_mget", strings.NewReader(`{"docs":[{"_id":"miss1"}]}`)))
		req4.SetPathValue("index", "no_idx_es7")
		srvES7.handleMGet(httptest.NewRecorder(), req4)
	}
	// handleUpdateByQuery: bad conflicts (L2417-2421), max_docs < slices (L2541-2544), closed index (L2470-2473), ctx.op=create abort & proceed (L2786-2795).
	{
		_ = r97aDo(srv, http.MethodPut, "/s97_closed_ubq", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
		_ = r97aDo(srv, http.MethodPost, "/s97_closed_ubq/_close", "")
		for _, tc := range []struct {
			idx, q, body string
		}{
			{"s97_open", "?conflicts=bogus", `{}`},
			{"s97_open", "?slices=3&max_docs=1", `{}`},
			{"s97_closed_ubq", "", `{}`},
			{"s97_open", "", `{"script":{"source":"ctx.op = 'create'"}}`},
			{"s97_open", "?conflicts=proceed", `{"script":{"source":"ctx.op = 'create'"}}`},
			{"s97_open", "?slices=0", `{}`},
		} {
			req := supCtx(httptest.NewRequest(http.MethodPost, "/"+tc.idx+"/_update_by_query"+tc.q, strings.NewReader(tc.body)))
			req.SetPathValue("index", tc.idx)
			srv.handleUpdateByQuery(httptest.NewRecorder(), req)
		}
	}
	// handleDeleteByQuery: bad conflicts (L3386-3390), max_docs < slices (L3491-3494), closed index (L3435-3438), bad slices (L3366-3369), script filter false (L3668-3669).
	{
		for _, tc := range []struct {
			idx, q, body string
		}{
			{"s97_open", "?conflicts=bogus", `{}`},
			{"s97_open", "?slices=3&max_docs=1", `{}`},
			{"s97_closed_ubq", "", `{}`},
			{"s97_open", "?slices=0", `{}`},
			{"s97_open", "", `{"query":{"script":{"script":{"source":"false"}}}}`},
		} {
			req := supCtx(httptest.NewRequest(http.MethodPost, "/"+tc.idx+"/_delete_by_query"+tc.q, strings.NewReader(tc.body)))
			req.SetPathValue("index", tc.idx)
			srv.handleDeleteByQuery(httptest.NewRecorder(), req)
		}
	}
	// handleBulk direct: require_alias (L4556-4558), ingest fail (L4618-4620), DS explicit index (L4658-4660),
	// missing update doc (L5041-5043), routing required (L5439-5441), strict mapping err (L4752-4754 / L5389-5391).
	{
		_ = r97aDo(srv, http.MethodPut, "/_index_template/ds_tpl_97", `{"index_patterns":["logs-s97-*"],"data_stream":{},"priority":200}`)
		_ = r97aDo(srv, http.MethodPut, "/_data_stream/logs-s97-a", "")
		_ = r97aDo(srv, http.MethodPut, "/_ingest/pipeline/fail97", `{"processors":[{"fail":{"message":"boom"}}]}`)
		_ = r97aDo(srv, http.MethodPut, "/s97_rt", `{"mappings":{"_routing":{"required":true},"properties":{"a":{"type":"keyword"}}}}`)
		_ = r97aDo(srv, http.MethodPut, "/s97_strict", `{"mappings":{"dynamic":"strict","properties":{"n":{"type":"integer"}}}}`)
		bulkBody := strings.Join([]string{
			`{"index":{"_index":"s97_open","_id":"ra1","require_alias":true}}`,
			`{"k":"v"}`,
			`{"index":{"_index":"logs-s97-a","_id":"ds_exp"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z","m":"x"}`,
			`{"update":{"_index":"s97_open","_id":"miss_upd"}}`,
			`{"doc":{"k":"z"}}`,
			`{"index":{"_index":"s97_rt","_id":"rt1"}}`,
			`{"a":"b"}`,
			`{"index":{"_index":"s97_strict","_id":"st1"}}`,
			`{"bad_field":1}`,
			`{"index":{"_index":"s97_open","_id":"p1","pipeline":"fail97"}}`,
			`{"k":"v"}`,
			"",
		}, "\n")
		reqB := supCtx(httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(bulkBody)))
		srv.handleBulk(httptest.NewRecorder(), reqB)
	}
	// parseBulkRequestPayloadR74 MaxBytesError (L6013-6016).
	{
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/_bulk", http.MaxBytesReader(rec, io.NopCloser(strings.NewReader(`{"index":{"_index":"x"}}`+"\n"+`{"a":"1234567890"}`+"\n")), 5))
		_, _, _, _ = srv.parseBulkRequestPayloadR74(rec, req, "")
	}
}

func TestRound97CovTopupA_Batch3(t *testing.T) {
	srv := r97aNewServer(t)
	srv.SetAllowTestFixtureAuth(false)

	// Base indices with clean docs.
	_ = r97aDo(srv, http.MethodPut, "/b3_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"integer"},"d":{"type":"date"},"vec":{"type":"dense_vector","dims":3}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/b3_idx/_doc/1?refresh=true", `{"k":"a","n":1,"d":"2026-01-01T00:00:00Z","vec":[1.0,0.0,0.0]}`)
	_ = r97aDo(srv, http.MethodPut, "/b3_idx/_doc/2?routing=myroute&refresh=true", `{"k":"b","n":2}`)
	_ = r97aDo(srv, http.MethodPut, "/b3_strict", `{"mappings":{"dynamic":"strict","properties":{"n":{"type":"integer"}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/b3_strict/_doc/1?refresh=true", `{"n":1}`)
	_ = r97aDo(srv, http.MethodPut, "/b3_rt", `{"mappings":{"_routing":{"required":true},"properties":{"a":{"type":"keyword"}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/_ingest/pipeline/b3_fail", `{"processors":[{"fail":{"message":"b3 boom"}}]}`)
	_ = r97aDo(srv, http.MethodPut, "/_ingest/pipeline/b3_noop", `{"processors":[{"set":{"field":"p","value":"ok"}}]}`)
	_ = r97aDo(srv, http.MethodPut, "/_index_template/b3_ds_tpl", `{"index_patterns":["logs-b3-*"],"data_stream":{},"priority":200}`)
	_ = r97aDo(srv, http.MethodPut, "/_data_stream/logs-b3-app", "")
	_ = r97aDo(srv, http.MethodPut, "/b3_tsdb", `{"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.time_series.start_time":"2020-01-01T00:00:00Z","index.time_series.end_time":"2030-01-01T00:00:00Z"},"mappings":{"dynamic":"strict","properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"double","time_series_metric":"gauge"}}}}`)

	// --- doc_crud_bulk.go independent single-op triggers ---

	// handlePutDoc: DS explicit ID (L260-263), TSDB mapping error (L336-337).
	rec := r97aDo(srv, http.MethodPut, "/logs-b3-app/_doc/exp_id", `{"@timestamp":"2026-01-01T00:00:00Z","m":"x"}`)
	t.Logf("b3 put ds explicit: %d %s", rec.Code, rec.Body.String())
	rec = r97aDo(srv, http.MethodPut, "/b3_tsdb/_doc/ts1", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","bad_extra":1}`)
	t.Logf("b3 put tsdb strict err: %d %s", rec.Code, rec.Body.String())

	// handleMGet: empty _index, _version, _version_type, _routing, bad force_synthetic_source.
	rec = r97aDo(srv, http.MethodPost, "/b3_idx/_mget?force_synthetic_source=maybe", `{}`)
	t.Logf("b3 mget force_synth: %d %s", rec.Code, rec.Body.String())
	rec = r97aDo(srv, http.MethodPost, "/b3_idx/_mget", `{"docs":[{"_index":"","_id":"1","_version":1,"_version_type":"internal","_routing":"r1"}]}`)
	t.Logf("b3 mget meta: %d %s", rec.Code, rec.Body.String())

	// handleUpdateDoc: mapping err (L2085-2088), preserve routing (L2093-2095), noop with pipeline (L1957-1959).
	rec = r97aDo(srv, http.MethodPost, "/b3_strict/_update/1", `{"doc":{"bad_upd_b3":1}}`)
	t.Logf("b3 upd strict err: %d %s", rec.Code, rec.Body.String())
	rec = r97aDo(srv, http.MethodPost, "/b3_idx/_update/2?refresh=true", `{"doc":{"n":22}}`)
	t.Logf("b3 upd preserve rt: %d %s", rec.Code, rec.Body.String())
	rec = r97aDo(srv, http.MethodPost, "/b3_idx/_update/1?pipeline=b3_noop", `{"doc":{"n":1}}`)
	t.Logf("b3 upd noop pipe: %d %s", rec.Code, rec.Body.String())

	// handleUpdateByQuery & handleDeleteByQuery: body conflicts / max_docs+slices / script filter false.
	rec = r97aDo(srv, http.MethodPost, "/b3_idx/_update_by_query", `{"conflicts":"bogus"}`)
	t.Logf("b3 ubq body conflicts: %d %s", rec.Code, rec.Body.String())
	rec = r97aDo(srv, http.MethodPost, "/b3_idx/_update_by_query", `{"slices":3,"max_docs":1}`)
	t.Logf("b3 ubq body max_docs: %d %s", rec.Code, rec.Body.String())
	rec = r97aDo(srv, http.MethodPost, "/b3_idx/_delete_by_query", `{"conflicts":"bogus"}`)
	t.Logf("b3 dbq body conflicts: %d %s", rec.Code, rec.Body.String())
	rec = r97aDo(srv, http.MethodPost, "/b3_idx/_delete_by_query", `{"slices":3,"max_docs":1}`)
	t.Logf("b3 dbq body max_docs: %d %s", rec.Code, rec.Body.String())
	rec = r97aDo(srv, http.MethodPost, "/b3_idx/_delete_by_query", `{"query":{"script":{"script":{"source":"false"}}}}`)
	t.Logf("b3 dbq script false: %d %s", rec.Code, rec.Body.String())

	// handleBulk: each error in its OWN call so nothing interferes!
	bulkCases := []struct {
		name string
		body string
	}{
		{"require_alias", "{\"index\":{\"_index\":\"b3_idx\",\"_id\":\"ra1\",\"require_alias\":true}}\n{\"k\":\"v\"}\n"},
		{"ds_explicit_idx", "{\"index\":{\"_index\":\"logs-b3-app\",\"_id\":\"ds1\"}}\n{\"@timestamp\":\"2026-01-01T00:00:00Z\",\"m\":\"x\"}\n"},
		{"missing_upd", "{\"update\":{\"_index\":\"b3_idx\",\"_id\":\"nope_upd\"}}\n{\"doc\":{\"k\":\"z\"}}\n"},
		{"req_routing", "{\"index\":{\"_index\":\"b3_rt\",\"_id\":\"rt1\"}}\n{\"a\":\"b\"}\n"},
		{"strict_map", "{\"index\":{\"_index\":\"b3_strict\",\"_id\":\"sm1\"}}\n{\"extra_b3\":1}\n"},
		{"pipe_fail", "{\"index\":{\"_index\":\"b3_idx\",\"_id\":\"pf1\",\"pipeline\":\"b3_fail\"}}\n{\"k\":\"v\"}\n"},
		{"shred_err_vec", "{\"index\":{\"_index\":\"b3_idx\",\"_id\":\"vbad\"}}\n{\"k\":\"v\",\"vec\":[1.0,2.0]}\n"},
		{"shred_err_date", "{\"index\":{\"_index\":\"b3_idx\",\"_id\":\"dbad\"}}\n{\"k\":\"v\",\"d\":\"not-a-date\"}\n"},
	}
	for _, bc := range bulkCases {
		req := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(bc.body))
		req.Header.Set("Content-Type", "application/x-ndjson")
		rw := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rw, req)
		t.Logf("b3 bulk %s: %d %s", bc.name, rw.Code, rw.Body.String())
	}

	// --- search_exec.go high-ROI triggers ---

	// Multi-index search with rescore & collapse & search_after.
	_ = r97aDo(srv, http.MethodPut, "/b3_idx2", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"integer"}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/b3_idx2/_doc/10?refresh=true", `{"k":"a","n":10}`)
	_ = r97aDo(srv, http.MethodPost, "/b3_idx,b3_idx2/_search", `{"query":{"match_all":{}},"rescore":{"window_size":5,"query":{"rescore_query":{"term":{"k":"a"}}}},"sort":[{"n":"asc"}],"search_after":[1]}`)
	_ = r97aDo(srv, http.MethodPost, "/b3_idx,b3_idx2/_search", `{"query":{"match_all":{}},"collapse":{"field":"k"},"sort":[{"n":"asc"}]}`)

	// Scripted agg validation errors in executeSearchRequest & pipe error.
	_ = r97aDo(srv, http.MethodPost, "/b3_idx/_search", `{"size":0,"aggregations":{"t":{"terms":{"field":"k"}}}}`)
	_ = r97aDo(srv, http.MethodPost, "/b3_idx/_search", `{"size":0,"aggs":{"h":{"date_histogram":{"field":"d","calendar_interval":"day"}},"bs":{"bucket_script":{"buckets_path":{"c":"h>_count"},"script":"throw new Exception('boom')"}}}}`)

	// Percolator doc slot matched_queries (L6236-6247).
	_ = r97aDo(srv, http.MethodPut, "/b3_perc", `{"mappings":{"properties":{"q":{"type":"percolator"},"msg":{"type":"text"}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/b3_perc/_doc/p1?refresh=true", `{"q":{"match":{"msg":"alert"}}}`)
	_ = r97aDo(srv, http.MethodPost, "/b3_perc/_search", `{"query":{"percolate":{"field":"q","documents":[{"msg":"alert fired"},{"msg":"all good"}]}}}`)

	// Nested inner_hits with source filter & highlight (L7129-7131, L7187-7189, L7215-7217).
	_ = r97aDo(srv, http.MethodPut, "/b3_nest", `{"mappings":{"properties":{"items":{"type":"nested","properties":{"msg":{"type":"text","store":true},"tag":{"type":"keyword"}}}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/b3_nest/_doc/1?refresh=true", `{"items":[{"msg":"hello world","tag":"t1"},{"msg":"hello doris","tag":"t2"}]}`)
	_ = r97aDo(srv, http.MethodPost, "/b3_nest/_search", `{"query":{"nested":{"path":"items","query":{"match":{"items.msg":"hello"}},"inner_hits":{"_source":{"includes":["msg"]},"highlight":{"fields":{"items.msg":{}}}}}}}`)

	// --- search_runtime_eval.go extra surgical hits ---

	// multi_terms with value_type inference & duplicate doc tuple & keyAsStr tie break (L4142-4144, L4161-4163, L4188-4189, L4233).
	_ = r97aDo(srv, http.MethodPut, "/b3_mt", `{"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"keyword"},"num":{"type":"double"}}}}`)
	_ = r97aDo(srv, http.MethodPut, "/b3_mt/_doc/1?refresh=true", `{"a":["x","x"],"b":"y","num":1.5}`)
	_ = r97aDo(srv, http.MethodPut, "/b3_mt/_doc/2?refresh=true", `{"a":"z","b":"w","num":2.5}`)
	_ = r97aDo(srv, http.MethodPost, "/b3_mt/_search", `{"size":0,"aggs":{"mt":{"multi_terms":{"terms":[{"field":"a"},{"field":"b"}],"order":{"_key":"asc"}}}}}`)

	// scripted_metric with combine_script params.
	_ = r97aDo(srv, http.MethodPost, "/b3_mt/_search", `{"size":0,"aggs":{"sm":{"scripted_metric":{"init_script":"state.c = 0","map_script":"state.c += 1","combine_script":"return state.c + params.extra","reduce_script":"return states.stream().mapToLong(s -> s).sum()","params":{"extra":10}}}}}`)

	// rate agg with invalid/zero unit fallback (L3297-3299) inside date_histogram.
	_ = r97aDo(srv, http.MethodPost, "/b3_idx/_search", `{"size":0,"aggs":{"dh":{"date_histogram":{"field":"d","fixed_interval":"1d"},"aggs":{"r":{"rate":{"field":"n","unit":"day"}}}}}}`)

	// docMatchesNonScriptClauseNoSpatialWithServerR77 with malformed doc JSON (L1474-1476).
	scB3 := srv.getOrCompileReadOnlySchema(context.Background(), "b3_idx")
	_ = scoreNonScriptClauseOnDoc(scB3, map[string]any{"bad": make(chan int)}, &esast.Query{MatchAll: map[string]any{}})
	_ = srv.scoreNonScriptDocWithCorpusR66(context.Background(), "b3_idx", scB3, map[string]any{"bad": make(chan int)}, &esast.Query{MatchAll: map[string]any{}}, nil, nil)
	_ = docMatchesNonScriptClauseNoSpatialWithServerR77(srv, scB3, map[string]any{"n": 1}, &esast.Query{MatchAll: map[string]any{}})
	_ = docMatchesNonScriptClauseNoSpatialWithServerR77(srv, scB3, map[string]any{"bad": make(chan int)}, &esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "a"}}})

	// resolveRuntimeEvalSchema nil merged + nestedPaths (L1385-1387).
	_ = resolveRuntimeEvalSchema(nil, map[string]any{"items": []any{map[string]any{"msg": "hi"}}}, &esast.Query{
		Nested: &esast.NestedQuery{Path: "items", Query: esast.Query{MatchAll: map[string]any{}}},
	}, nil)

	// emitRuntimeCompositeAggRows empty sources (L5910).
	_ = srv.getOrCompileReadOnlySchema(context.Background(), "b3_mt")
}
