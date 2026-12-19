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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRound83_Security_Profiling_Downsample_TransformReroute(t *testing.T) {
	t.Parallel()

	s, h, adm := setupR82SecServer(t)
	mustOK := func(method, path, body string) {
		t.Helper()
		c, _, r := doR81SecReq(t, h, method, path, body, adm)
		if c >= 400 {
			t.Fatalf("setup %s %s failed: %d %s", method, path, c, r)
		}
	}

	mustOK(http.MethodPut, "/tenant-a-prof", `{"mappings":{"properties":{"Stacktrace":{"properties":{"id":{"type":"keyword"},"count":{"type":"long"}}},"secret_field":{"type":"keyword"}}}}`)
	mustOK(http.MethodPut, "/tenant-a-prof/_doc/1?refresh=true", `{"Stacktrace":{"id":"trace-a","count":1},"secret_field":"pub-a"}`)
	mustOK(http.MethodPut, "/tenant-b-secret", `{"mappings":{"properties":{"Stacktrace":{"properties":{"id":{"type":"keyword"},"count":{"type":"long"}}},"secret_field":{"type":"keyword"}}}}`)
	mustOK(http.MethodPut, "/tenant-b-secret/_doc/1?refresh=true", `{"Stacktrace":{"id":"trace-b","count":9},"secret_field":"LEAKED-B-VALUE"}`)

	mustOK(http.MethodPut, "/_security/role/role_tenant_a", `{
		"cluster":["manage_transform"],
		"indices":[{"names":["tenant-a-*"],"privileges":["all"]}]
	}`)
	mustOK(http.MethodPut, "/_security/user/user_a", `{"password":"UserPass1!","roles":["role_tenant_a"]}`)
	userA := basicHdrR81("user_a", "UserPass1!")

	mustOK(http.MethodPut, "/_security/role/role_wild_norestricted", `{
		"indices":[{"names":["*"],"privileges":["read"],"allow_restricted_indices":false}]
	}`)
	mustOK(http.MethodPut, "/_security/user/user_wild", `{"password":"WildPass1!","roles":["role_wild_norestricted"]}`)
	userWild := basicHdrR81("user_wild", "WildPass1!")

	// P0-1: /_profiling/stacktraces rejects comma-joined cross-tenant indices and restricted indices.
	c, _, body := doR81SecReq(t, h, http.MethodPost, "/_profiling/stacktraces", `{"indices":["tenant-a-prof,tenant-b-secret"],"stacktrace_ids_field":"secret_field"}`, userA)
	if c != http.StatusForbidden || strings.Contains(body, "LEAKED-B-VALUE") {
		t.Fatalf("expected 403 and no leak for cross-tenant profiling stacktraces, got %d %s", c, body)
	}
	c, _, body = doR81SecReq(t, h, http.MethodPost, "/_profiling/stacktraces", `{"indices":["tenant-a-prof,.security-7"],"stacktrace_ids_field":"secret_field"}`, userA)
	if c != http.StatusForbidden {
		t.Fatalf("expected 403 for restricted index in profiling stacktraces, got %d %s", c, body)
	}
	c, _, body = doR81SecReq(t, h, http.MethodPost, "/_profiling/stacktraces", `{"indices":["*"],"stacktrace_ids_field":"secret_field"}`, userWild)
	if c != http.StatusForbidden && strings.Contains(body, "security") {
		t.Fatalf("expected restricted indices blocked on wildcard profiling, got %d %s", c, body)
	}

	// P0-2: POST /{src}/_downsample/{target} requires manage on src and blocks unauthorized restricted target indices (per ES 8.15.5 80_downsample.yml).
	mustOK(http.MethodPut, "/tenant-a-ts", `{"settings":{"index":{"mode":"time_series","routing_path":["host"]}},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}}`)
	c, _, body = doR81SecReq(t, h, http.MethodPost, "/tenant-a-ts/_downsample/.security-injected", `{"fixed_interval":"1h"}`, userA)
	if c != http.StatusForbidden {
		t.Fatalf("expected 403 for restricted downsample target, got %d %s", c, body)
	}
	s.mu.RLock()
	_, created := s.indices[".security-injected"]
	s.mu.RUnlock()
	if created {
		t.Fatalf("unauthorized restricted downsample target .security-injected must not be created")
	}
	c, _, body = doR81SecReq(t, h, http.MethodPost, "/tenant-a-ts/_downsample/tenant-a-ds", `{"fixed_interval":"1h"}`, userWild)
	if c != http.StatusForbidden {
		t.Fatalf("expected 403 for downsample without manage on source, got %d %s", c, body)
	}

	// P0-3: Transform _start rejects ingest pipeline _index reroute to unauthorized index.
	mustOK(http.MethodPut, "/_ingest/pipeline/reroute_b", `{"processors":[{"set":{"field":"_index","value":"tenant-b-secret"}}]}`)
	mustOK(http.MethodPut, "/_transform/tx-reroute", `{
		"source":{"index":["tenant-a-prof"]},
		"dest":{"index":"tenant-a-out","pipeline":"reroute_b"},
		"pivot":{"group_by":{"secret_field":{"terms":{"field":"secret_field"}}},"aggregations":{"cnt":{"value_count":{"field":"secret_field"}}}}
	}`)
	c, _, body = doR81SecReq(t, h, http.MethodPost, "/_transform/tx-reroute/_start", `{}`, userA)
	if c != http.StatusForbidden && c != http.StatusInternalServerError && c != http.StatusBadRequest {
		t.Fatalf("expected error starting transform with unauthorized _index reroute, got %d %s", c, body)
	}
	if !strings.Contains(body, "security_exception") && !strings.Contains(body, "unauthorized") {
		t.Fatalf("expected unauthorized error in transform reroute response, got %d %s", c, body)
	}
}

func TestRound83_Security_FieldCaps_MappingFLS_FlushSynced_Oracles_And_EdgeCases(t *testing.T) {
	t.Parallel()

	s, h, adm := setupR82SecServer(t)
	mustOK := func(method, path, body string) {
		t.Helper()
		c, _, r := doR81SecReq(t, h, method, path, body, adm)
		if c >= 400 {
			t.Fatalf("setup %s %s failed: %d %s", method, path, c, r)
		}
	}

	mustOK(http.MethodPut, "/tenant-a", `{"mappings":{"properties":{"public_tag":{"type":"keyword"},"secret_tag":{"type":"constant_keyword","value":"TOP-SECRET-VAL"},"nested":{"properties":{"public_sub":{"type":"keyword"},"secret_sub":{"type":"keyword"}}}},"runtime":{"public_rt":{"type":"keyword"},"secret_rt":{"type":"keyword","script":{"source":"emit('secret')"}}}}}`)
	mustOK(http.MethodPut, "/tenant-a/_doc/1?refresh=true", `{"public_tag":"ok","nested":{"public_sub":"p","secret_sub":"s"}}`)
	mustOK(http.MethodPut, "/tenant-b", `{"mappings":{"properties":{"b_secret_col":{"type":"keyword"}}}}`)
	mustOK(http.MethodPut, "/tenant-b/_doc/1?refresh=true", `{"b_secret_col":"b-val"}`)
	mustOK(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"tenant-a","alias":"secret-multi-alias"}},{"add":{"index":"tenant-b","alias":"secret-multi-alias"}}]}`)

	mustOK(http.MethodPut, "/_index_template/tmpl-ds-r83", `{"index_patterns":["ds-r83-*"],"data_stream":{}}`)
	mustOK(http.MethodPut, "/_data_stream/ds-r83-b", `{}`)

	mustOK(http.MethodPut, "/_security/role/role_a_fls_r83", `{
		"indices":[{
			"names":["tenant-a"],
			"privileges":["read","write","view_index_metadata","manage"],
			"field_security":{"grant":["public_*","nested.public_sub"]}
		}]
	}`)
	mustOK(http.MethodPut, "/_security/user/fls_user", `{"password":"FlsPass1!","roles":["role_a_fls_r83"]}`)
	flsHdr := basicHdrR81("fls_user", "FlsPass1!")

	// P1-1: /_field_caps filters unauthorized indices and empty-field scans.
	c, _, body := doR81SecReq(t, h, http.MethodGet, "/_field_caps?fields=*", "", flsHdr)
	if c != http.StatusOK || strings.Contains(body, "tenant-b") || strings.Contains(body, "b_secret_col") {
		t.Fatalf("expected /_field_caps to omit tenant-b, got %d %s", c, body)
	}
	c, _, body = doR81SecReq(t, h, http.MethodGet, "/_field_caps?fields=*&include_empty_fields=false", "", flsHdr)
	if c != http.StatusOK || strings.Contains(body, "tenant-b") || strings.Contains(body, "b_secret_col") {
		t.Fatalf("expected /_field_caps include_empty_fields=false to omit tenant-b, got %d %s", c, body)
	}

	// P1-2: GET /{index}/_mapping and GET /{index} prune FLS-denied constant_keyword, nested, and runtime fields.
	for _, ep := range []string{"/tenant-a/_mapping", "/tenant-a"} {
		c, _, body = doR81SecReq(t, h, http.MethodGet, ep, "", flsHdr)
		if c != http.StatusOK {
			t.Fatalf("GET %s failed: %d %s", ep, c, body)
		}
		if strings.Contains(body, "secret_tag") || strings.Contains(body, "TOP-SECRET-VAL") || strings.Contains(body, "secret_sub") || strings.Contains(body, "secret_rt") {
			t.Fatalf("GET %s leaked FLS-denied mapping fields: %s", ep, body)
		}
		if !strings.Contains(body, "public_tag") || !strings.Contains(body, "public_sub") || !strings.Contains(body, "public_rt") {
			t.Fatalf("GET %s unexpectedly pruned allowed fields: %s", ep, body)
		}
	}

	// P1-3: POST /_flush/synced filters unauthorized indices.
	c, _, body = doR81SecReq(t, h, http.MethodPost, "/_flush/synced", "", flsHdr)
	if c != http.StatusOK || strings.Contains(body, "tenant-b") {
		t.Fatalf("expected /_flush/synced to exclude tenant-b, got %d %s", c, body)
	}

	// P2-2: Pre-RBAC existence/backing-index oracles return 403.
	c, _, body = doR81SecReq(t, h, http.MethodGet, "/no-such-secret-idx/_termvectors/1", "", flsHdr)
	if c != http.StatusForbidden {
		t.Fatalf("expected 403 pre-RBAC on missing index _termvectors, got %d %s", c, body)
	}
	c, _, body = doR81SecReq(t, h, http.MethodGet, "/secret-multi-alias/_termvectors/1", "", flsHdr)
	if c != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized alias _termvectors, got %d %s", c, body)
	}
	// Verify handler-level pre-RBAC check also returns 403 without disclosing backing indices.
	tvReq := httptest.NewRequest(http.MethodGet, "/secret-multi-alias/_termvectors/1", nil)
	tvReq = tvReq.WithContext(reqWithSecurityPrincipalR72(tvReq.Context(), &securityPrincipalR67{username: "fls_user", roles: []string{"role_a_fls_r83"}}))
	_, tvStatus, _, tvReason := s.computeSingleTermVectorResponseWithRequestRound61(tvReq.Context(), tvReq, "secret-multi-alias", "1", nil, "", false, nil, nil, nil)
	if tvStatus != http.StatusForbidden || strings.Contains(tvReason, "tenant-b") {
		t.Fatalf("expected handler-level 403 without disclosing backing indices, got %d %s", tvStatus, tvReason)
	}
	for _, m := range []string{http.MethodPut, http.MethodGet, http.MethodDelete} {
		reqBody := ""
		if m == http.MethodPut {
			reqBody = `{"data_retention":"7d"}`
		}
		c, _, body = doR81SecReq(t, h, m, "/_data_stream/missing-secret-ds/_lifecycle", reqBody, flsHdr)
		if c != http.StatusForbidden {
			t.Fatalf("expected 403 pre-RBAC on %s _lifecycle, got %d %s", m, c, body)
		}
	}

	// P2-3b: ES|QL LOOKUP JOIN omits FLS-denied lookup columns.
	mustOK(http.MethodPut, "/lookup-a", `{"settings":{"index":{"mode":"lookup"}},"mappings":{"properties":{"k":{"type":"keyword"},"public_note":{"type":"keyword"},"secret_note":{"type":"keyword"}}}}`)
	mustOK(http.MethodPut, "/lookup-a/_doc/1?refresh=true", `{"k":"ok","public_note":"visible","secret_note":"hidden"}`)
	mustOK(http.MethodPut, "/_security/role/role_esql_lookup", `{
		"indices":[
			{"names":["tenant-a"],"privileges":["read"]},
			{"names":["lookup-a"],"privileges":["read"],"field_security":{"grant":["k","public_note"]}}
		]
	}`)
	mustOK(http.MethodPut, "/_security/user/esql_user", `{"password":"EsqlPass1!","roles":["role_esql_lookup"]}`)
	esqlHdr := basicHdrR81("esql_user", "EsqlPass1!")
	c, _, body = doR81SecReq(t, h, http.MethodPost, "/_query", `{"query":"FROM tenant-a | LOOKUP JOIN lookup-a ON public_tag"}`, esqlHdr)
	if c == http.StatusOK && (strings.Contains(body, "secret_note") || strings.Contains(body, "hidden")) {
		t.Fatalf("ES|QL LOOKUP JOIN leaked FLS-denied column: %s", body)
	}

	// P2-3c: POST /_forcemerge only clears unmergedDeletedSources for authorized targets.
	s.mu.Lock()
	s.unmergedDeletedSources["tenant-a"] = [][]byte{[]byte(`{"id":"a"}`)}
	s.unmergedDeletedSources["tenant-b"] = [][]byte{[]byte(`{"id":"b"}`)}
	s.mu.Unlock()
	c, _, body = doR81SecReq(t, h, http.MethodPost, "/_forcemerge", "", flsHdr)
	if c != http.StatusOK {
		t.Fatalf("POST /_forcemerge failed: %d %s", c, body)
	}
	s.mu.RLock()
	_, hasA := s.unmergedDeletedSources["tenant-a"]
	_, hasB := s.unmergedDeletedSources["tenant-b"]
	s.mu.RUnlock()
	if hasA || !hasB {
		t.Fatalf("expected _forcemerge to clear tenant-a only, got hasA=%v hasB=%v", hasA, hasB)
	}

	// P2-3d: _reindex script ctx.op="delete" on rerouted index requires delete/write/manage.
	mustOK(http.MethodPut, "/_security/role/role_reindex_createonly", `{
		"indices":[
			{"names":["tenant-a"],"privileges":["read"]},
			{"names":["tenant-b"],"privileges":["create_index"]}
		]
	}`)
	mustOK(http.MethodPut, "/_security/user/reindex_user", `{"password":"ReidxPass1!","roles":["role_reindex_createonly"]}`)
	reidxHdr := basicHdrR81("reindex_user", "ReidxPass1!")
	c, _, body = doR81SecReq(t, h, http.MethodPost, "/_reindex", `{
		"source":{"index":"tenant-a"},
		"dest":{"index":"tenant-a"},
		"script":{"source":"ctx._index = 'tenant-b'; ctx.op = 'delete';"}
	}`, reidxHdr)
	if c != http.StatusForbidden {
		t.Fatalf("expected 403 for _reindex script ctx.op=delete without delete/write/manage, got %d %s", c, body)
	}
}

func TestRound83_Security_ConcurrencyRaces(t *testing.T) {
	t.Parallel()

	s, h, adm := setupR82SecServer(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(4)
		go func(id int) {
			defer wg.Done()
			if id%2 == 0 {
				s.SetTargetESVersion("8.15.5")
			} else {
				s.SetTargetESVersion("7.10.2")
			}
			_, _, _ = doR81SecReq(t, h, http.MethodPost, "/missing/_freeze", `{}`, adm)
		}(i)
		go func(id int) {
			defer wg.Done()
			atomic.StoreInt64(&s.maxBodyBytes, int64(1024*(id+1)))
			_, _, _ = doR81SecReq(t, h, http.MethodGet, "/_nodes/stats/breaker", "", adm)
		}(i)
		go func(id int) {
			defer wg.Done()
			_, _, _ = doR81SecReq(t, h, http.MethodPut, fmt.Sprintf("/_search/pipeline/pl-%d", id%3), `{"description":"ok"}`, adm)
		}(i)
		go func(id int) {
			defer wg.Done()
			_, _, _ = doR81SecReq(t, h, http.MethodPut, fmt.Sprintf("/_security/role_mapping/rm-%d", id%3), `{"enabled":true,"roles":["superuser"],"rules":{"field":{"username":"elastic"}}}`, adm)
		}(i)
	}
	wg.Wait()
	_ = s.Close(context.Background())
}
