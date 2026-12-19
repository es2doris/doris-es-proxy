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
	"sync"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func setupR82SecServer(t *testing.T) (*Server, http.Handler, map[string]string) {
	t.Helper()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.mu.Lock()
	s.securityUsers["elastic"] = map[string]any{
		"username":          "elastic",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()
	return s, s.Handler(), basicHdrR81("elastic", "AdminPass1!")
}

func TestRound82_Security_DataStreams_AllRoutes_ML_And_CacheIsolation(t *testing.T) {
	t.Parallel()

	s, h, adm := setupR82SecServer(t)
	mustOK := func(method, path, body string) {
		t.Helper()
		c, _, r := doR81SecReq(t, h, method, path, body, adm)
		if c >= 400 {
			t.Fatalf("setup %s %s failed: %d %s", method, path, c, r)
		}
	}

	mustOK(http.MethodPut, "/idx-a", `{"mappings":{"properties":{"k":{"type":"keyword"},"val":{"type":"long"},"secret":{"type":"keyword"},"@timestamp":{"type":"date"}}}}`)
	mustOK(http.MethodPut, "/idx-a/_doc/1?refresh=true", `{"k":"a1","val":10,"secret":"top-a","@timestamp":"2026-01-01T00:00:00Z"}`)
	mustOK(http.MethodPut, "/idx-b", `{"mappings":{"properties":{"k":{"type":"keyword"},"val":{"type":"long"},"secret":{"type":"keyword"},"@timestamp":{"type":"date"}}}}`)
	mustOK(http.MethodPut, "/idx-b/_doc/1?refresh=true", `{"k":"b1","val":20,"secret":"top-b","@timestamp":"2026-01-01T00:00:00Z"}`)

	mustOK(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"idx-b","alias":"alias-b","is_write_index":true}}]}`)
	mustOK(http.MethodPut, "/_index_template/tmpl-ds", `{"index_patterns":["ds-sec-*"],"data_stream":{}}`)
	mustOK(http.MethodPut, "/_data_stream/ds-sec-b", `{}`)

	// Writer user on idx-a only (no manage on idx-a, no access on idx-b / ds-sec-b)
	mustOK(http.MethodPut, "/_security/role/role_a_writer", `{
		"cluster":["manage_ml","manage_search_application","manage_ingest_pipelines","manage_ilm","manage_data_streams"],
		"indices":[{
			"names":["idx-a","ds-sec-a"],
			"privileges":["read","write","create_doc","view_index_metadata","create_index"]
		}]
	}`)
	mustOK(http.MethodPut, "/_security/user/writer_a", `{"password":"WriterPass1!","roles":["role_a_writer"]}`)
	writerA := basicHdrR81("writer_a", "WriterPass1!")

	// FLS-restricted user on idx-a
	mustOK(http.MethodPut, "/_security/role/role_a_fls", `{
		"cluster":["manage_ml"],
		"indices":[{
			"names":["idx-a"],
			"privileges":["read","manage","view_index_metadata"],
			"field_security":{"except":["secret"]}
		}]
	}`)
	mustOK(http.MethodPut, "/_security/user/fls_a", `{"password":"FlsPass1!","roles":["role_a_fls"]}`)
	flsA := basicHdrR81("fls_a", "FlsPass1!")

	// 1. Data streams cross-tenant RBAC & FLS/DLS guards
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_data_stream/_modify", `{"actions":[{"add_backing_index":{"data_stream":"ds-sec-b","index":"idx-b"}}]}`, writerA); c != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _data_stream/_modify, got %d %s", c, r)
	}
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_data_stream/_migrate/alias-b", ``, writerA); c != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _data_stream/_migrate, got %d %s", c, r)
	}
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_data_stream/_promote/ds-sec-b", ``, writerA); c != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _data_stream/_promote, got %d %s", c, r)
	}
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/ds-sec-b/_rollover", ``, writerA); c != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized ds-sec-b/_rollover, got %d %s", c, r)
	}

	// 2. /_all/* & admin endpoints tightened to manage
	adminPaths := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/_all/_mapping", `{"properties":{"p":{"type":"keyword"}}}`},
		{http.MethodPost, "/_all/_open", ``},
		{http.MethodPost, "/_all/_close", ``},
		{http.MethodPost, "/_all/_freeze", ``},
		{http.MethodPost, "/_all/_downgrade", `{"accept_data_loss":true}`},
		{http.MethodPost, "/_all/_upgrade", ``},
		{http.MethodPost, "/_all/_ilm/retry", ``},
		{http.MethodDelete, "/_all/_ilm/policy", ``},
		{http.MethodPut, "/_all/_block/read", ``},
	}
	for _, tc := range adminPaths {
		if c, _, r := doR81SecReq(t, h, tc.method, tc.path, tc.body, writerA); c != http.StatusForbidden {
			t.Fatalf("expected 403 for writer without manage on %s %s, got %d %s", tc.method, tc.path, c, r)
		}
	}

	// 3. ML Data Frame Analytics RBAC & FLS
	if c, _, r := doR81SecReq(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa-steal", `{"source":{"index":"idx-b"},"dest":{"index":"idx-a-out"},"analysis":{"outlier_detection":{}}}`, writerA); c != http.StatusForbidden {
		t.Fatalf("expected 403 creating DFA on unauthorized idx-b, got %d %s", c, r)
	}
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"idx-a"},"analysis":{"outlier_detection":{}}}`, flsA); c != http.StatusOK || strings.Contains(r, `"name":"secret"`) {
		t.Fatalf("expected FLS field 'secret' omitted from DFA _explain, got %d %s", c, r)
	} else {
		_ = c
	}
	mustOK(http.MethodPut, "/_ml/data_frame/analytics/dfa-a", `{"source":{"index":"idx-a"},"dest":{"index":"idx-a-out"},"analysis":{"outlier_detection":{}}}`)
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa-a/_update", `{"dest":{"index":"idx-b"}}`, writerA); c != http.StatusForbidden {
		t.Fatalf("expected 403 updating DFA dest to unauthorized idx-b, got %d %s", c, r)
	}
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa-a/_start", ``, writerA); c != http.StatusForbidden {
		t.Fatalf("expected 403 starting DFA with unauthorized dest or missing manage, got %d %s", c, r)
	}

	// ML DFA _preview n_grams budget cap
	manySpecs := make([]string, 0, 33)
	for i := 0; i < 33; i++ {
		manySpecs = append(manySpecs, `{"n_gram_encoding":{"field":"k","n_grams":[1]}}`)
	}
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{"source":{"index":"idx-a"},"analysis":{"classification":{"dependent_variable":"k","feature_processors":[`+strings.Join(manySpecs, ",")+`]}}}`, adm); c != http.StatusBadRequest {
		t.Fatalf("expected 400 on >32 n_gram_encoding specs in DFA _preview, got %d %s", c, r)
	}

	// 4. ML Datafeeds RBAC + FLS check on _start
	mustOK(http.MethodPut, "/_ml/anomaly_detectors/job-a", `{"analysis_config":{"bucket_span":"1h","detectors":[{"function":"count","by_field_name":"secret"}]},"data_description":{"time_field":"@timestamp"}}`)
	if c, _, r := doR81SecReq(t, h, http.MethodPut, "/_ml/datafeeds/df-steal", `{"job_id":"job-a","indices":["idx-b"]}`, writerA); c != http.StatusForbidden {
		t.Fatalf("expected 403 creating datafeed reading unauthorized idx-b, got %d %s", c, r)
	}
	mustOK(http.MethodPut, "/_ml/datafeeds/df-a", `{"job_id":"job-a","indices":["idx-a"]}`)
	mustOK(http.MethodPost, "/_ml/anomaly_detectors/job-a/_open", ``)
	// flsA cannot see 'secret', so _start must fail FLS-masked field mapping check rather than disclosing existence of 'secret'
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_ml/datafeeds/df-a/_start", ``, flsA); c != http.StatusBadRequest {
		t.Fatalf("expected 400 missing field under FLS in datafeed _start, got %d %s", c, r)
	}

	// 5. Search Application cache isolation & invalidation
	mustOK(http.MethodPut, "/_application/search_application/app-a", `{"indices":["idx-a"],"template":{"script":{"source":"{\"query\":{\"match_all\":{}}}"}}}`)
	cApp1, dApp1, rApp1 := doR81SecReq(t, h, http.MethodPost, "/_application/search_application/app-a/_search", `{}`, adm)
	if cApp1 != http.StatusOK {
		t.Fatalf("app-a _search failed: %d %s", cApp1, rApp1)
	}
	cDirect, dDirect, _ := doR81SecReq(t, h, http.MethodPost, "/idx-a/_search", `{"query":{"match_all":{}}}`, adm)
	if cDirect != http.StatusOK || fmt.Sprint(dApp1["hits"]) != fmt.Sprint(dDirect["hits"]) {
		t.Fatalf("expected matching initial search results app=%v direct=%v", dApp1, dDirect)
	}
	// Repoint app-a to idx-b and verify cache invalidated + memoKey isolated
	mustOK(http.MethodPut, "/_application/search_application/app-a", `{"indices":["idx-b"],"template":{"script":{"source":"{\"query\":{\"match_all\":{}}}"}}}`)
	cApp2, _, rApp2 := doR81SecReq(t, h, http.MethodPost, "/_application/search_application/app-a/_search", `{}`, adm)
	if cApp2 != http.StatusOK || !strings.Contains(rApp2, `"b1"`) {
		t.Fatalf("expected app-a to serve idx-b after update, got %d %s", cApp2, rApp2)
	}
	// Direct idx-a search still returns a1
	cDirect2, _, rDirect2 := doR81SecReq(t, h, http.MethodPost, "/idx-a/_search", `{"query":{"match_all":{}}}`, adm)
	if cDirect2 != http.StatusOK || !strings.Contains(rDirect2, `"a1"`) || strings.Contains(rDirect2, `"b1"`) {
		t.Fatalf("expected direct idx-a search isolated from app-a cache, got %d %s", cDirect2, rDirect2)
	}
	_ = s
}

func TestRound82_Security_ReindexRemote_EnrichFLS_MustacheDoS_InferenceAndRolloverRace(t *testing.T) {
	t.Parallel()

	s, h, adm := setupR82SecServer(t)
	mustOK := func(method, path, body string) {
		t.Helper()
		c, _, r := doR81SecReq(t, h, method, path, body, adm)
		if c >= 400 {
			t.Fatalf("setup %s %s failed: %d %s", method, path, c, r)
		}
	}
	mustOK(http.MethodPut, "/r82-src", `{"mappings":{"properties":{"k":{"type":"keyword"},"secret":{"type":"keyword"}}}}`)
	mustOK(http.MethodPut, "/r82-src/_doc/1?refresh=true", `{"k":"k1","secret":"classified"}`)
	mustOK(http.MethodPut, "/r82-dest", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustOK(http.MethodPut, "/r82-forbidden", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustOK(http.MethodPut, "/_ingest/pipeline/reroute_b", `{"processors":[{"set":{"field":"_index","value":"r82-forbidden"}}]}`)

	mustOK(http.MethodPut, "/_security/role/role_r82_rei", `{
		"cluster":["manage_ingest_pipelines"],
		"indices":[
			{"names":["r82-dest"],"privileges":["write","create_index"]},
			{"names":["r82-src"],"privileges":["read"],"field_security":{"except":["secret"]}}
		]
	}`)
	mustOK(http.MethodPut, "/_security/user/rei_user", `{"password":"ReiPass1!","roles":["role_r82_rei"]}`)
	reiHdr := basicHdrR81("rei_user", "ReiPass1!")

	// 1. Remote reindex server returning 1 hit; test ctx._index & dest.pipeline reroute RBAC
	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/_search/scroll") {
			if r.Method == http.MethodDelete {
				_ = json.NewEncoder(w).Encode(map[string]any{"succeeded": true})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"_scroll_id": "sc1", "hits": map[string]any{"hits": []any{}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"_scroll_id": "sc1",
			"hits": map[string]any{
				"total": map[string]any{"value": 1},
				"hits": []any{
					map[string]any{"_index": "ext", "_id": "1", "_source": map[string]any{"k": "k1"}},
				},
			},
		})
	}))
	defer remoteSrv.Close()
	s.SetRemoteReindexWhitelistForTest(strings.TrimPrefix(remoteSrv.URL, "http://"))
	s.SetRemoteReindexAllowPrivateIPs(true)
	t.Cleanup(func() { s.SetRemoteReindexAllowPrivateIPs(false) })

	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{
		"source":{"remote":{"host":%q},"index":"ext"},
		"dest":{"index":"r82-dest"},
		"script":{"source":"ctx._index = 'r82-forbidden';"}
	}`, remoteSrv.URL), reiHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on remote reindex ctx._index reroute, got %d %s", c, r)
	}
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{
		"source":{"remote":{"host":%q},"index":"ext"},
		"dest":{"index":"r82-dest","pipeline":"reroute_b"}
	}`, remoteSrv.URL), reiHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 on remote reindex dest.pipeline reroute, got %d %s", c, r)
	}

	// 2. Multi-index Enrich snapshot must bypass snapshotDocs when FLS is active
	mustOK(http.MethodPut, "/_enrich/policy/enr-fls", `{"match":{"indices":"r82-src","match_field":"k","enrich_fields":["secret"]}}`)
	mustOK(http.MethodPost, "/_enrich/policy/enr-fls/_execute", ``)
	cSim, _, rSim := doR81SecReq(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{"processors":[{"enrich":{"policy_name":"enr-fls","field":"k","target_field":"enr"}}]},
		"docs":[{"_source":{"k":"k1"}}]
	}`, reiHdr)
	if cSim == http.StatusOK && strings.Contains(rSim, "classified") {
		t.Fatalf("enrich snapshot leaked FLS-denied secret: %s", rSim)
	}

	// 3. Mustache template DoS protection (nested loop amplification exceeds maxMustacheStepsR82)
	b := maxMustacheOutputBytes
	nestedTpl := "{{#a}}{{#a}}{{#a}}{{#a}}{{#a}}x{{/a}}{{/a}}{{/a}}{{/a}}{{/a}}"
	ten := []any{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	if _, err := evalMustacheBlockBounded(nestedTpl, map[string]any{"a": ten}, nil, 0, &b); err == nil {
		t.Fatalf("expected step budget error on nested 10^5 mustache amplification")
	}

	// 4. Ingest date timezone invalid bounds (+99:99 rejected cleanly)
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{"processors":[{"date":{"field":"ts","formats":["ISO8601"],"timezone":"+99:99"}}]},
		"docs":[{"_source":{"ts":"2026-01-01T00:00:00Z"}}]
	}`, adm); c != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid timezone +99:99, got %d %s", c, r)
	}

	// 5. Inference input batch cap + concurrent rerank vs endpoint PUT/DELETE
	bigInputs := make([]string, 1025)
	for i := range bigInputs {
		bigInputs[i] = fmt.Sprintf(`"t%d"`, i)
	}
	mustOK(http.MethodPut, "/_inference/rerank/r82-rerank", `{"service":"elser","service_settings":{}}`)
	if c, _, r := doR81SecReq(t, h, http.MethodPost, "/_inference/rerank/r82-rerank", `{"query":"q","input":[`+strings.Join(bigInputs, ",")+`]}`, adm); c != http.StatusBadRequest {
		t.Fatalf("expected 400 on >1024 inference inputs, got %d %s", c, r)
	}

	// 6. Concurrent Data Stream Rollover & DELETE + Rerank Inference under -race
	mustOK(http.MethodPut, "/_index_template/tmpl-race", `{"index_patterns":["ds-race-*"],"data_stream":{}}`)
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			dsName := fmt.Sprintf("ds-race-%d", id%2)
			for i := 0; i < 15; i++ {
				_, _, _ = doR81SecReq(t, h, http.MethodPut, "/_data_stream/"+dsName, ``, adm)
				_, _, _ = doR81SecReq(t, h, http.MethodPost, "/"+dsName+"/_rollover", ``, adm)
				_, _, _ = doR81SecReq(t, h, http.MethodDelete, "/_data_stream/"+dsName, ``, adm)
				_, _, _ = doR81SecReq(t, h, http.MethodPost, "/_inference/rerank/r82-rerank", `{"query":"q","input":["hello","world"]}`, adm)
				_, _, _ = doR81SecReq(t, h, http.MethodPut, "/_inference/rerank/r82-rerank", `{"service":"elser","service_settings":{}}`, adm)
			}
		}(g)
	}
	wg.Wait()
}
