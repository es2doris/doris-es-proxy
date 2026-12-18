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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doR81SecReq(t *testing.T, h http.Handler, method, path, body string, hdr map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var doc map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &doc)
	}
	return rec.Code, doc, rec.Body.String()
}

func basicHdrR81(user, pass string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
	}
}

func TestRound81_Security_ConcurrentMLAndEnrichRacesAndCaps(t *testing.T) {
	t.Parallel()

	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = s.Close(context.Background()) }()
	h := s.Handler()

	// 1. OpenSearch ML model concurrent GET / _predict vs _deploy / _undeploy under -race + text_docs cap
	cReg, dReg, rReg := doR81SecReq(t, h, http.MethodPost, "/_plugins/_ml/models/_register", `{"name":"race-emb","model_format":"ONNX","version":"1.0"}`, nil)
	if cReg != http.StatusOK {
		t.Fatalf("ml register failed: %d %s", cReg, rReg)
	}
	mid, _ := dReg["model_id"].(string)

	var bigDocs []string
	for i := 0; i < 1025; i++ {
		bigDocs = append(bigDocs, fmt.Sprintf(`"d%d"`, i))
	}
	_, _, _ = doR81SecReq(t, h, http.MethodPost, "/_plugins/_ml/models/"+mid+"/_deploy", `{}`, nil)
	cCap, _, rCap := doR81SecReq(t, h, http.MethodPost, "/_plugins/_ml/_predict/text_embedding/"+mid, `{"text_docs":[`+strings.Join(bigDocs, ",")+`]}`, nil)
	if cCap != http.StatusBadRequest {
		t.Fatalf("expected 400 on text_docs > 1024, got %d %s", cCap, rCap)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				switch (id + i) % 4 {
				case 0:
					c, _, _ := doR81SecReq(t, h, http.MethodPost, "/_plugins/_ml/models/"+mid+"/_deploy", `{}`, nil)
					if c != http.StatusOK {
						t.Errorf("deploy failed: %d", c)
					}
				case 1:
					c, _, _ := doR81SecReq(t, h, http.MethodPost, "/_plugins/_ml/models/"+mid+"/_undeploy", `{}`, nil)
					if c != http.StatusOK {
						t.Errorf("undeploy failed: %d", c)
					}
				case 2:
					c, _, _ := doR81SecReq(t, h, http.MethodGet, "/_plugins/_ml/models/"+mid, ``, nil)
					if c != http.StatusOK {
						t.Errorf("get model failed: %d", c)
					}
				default:
					_, _, _ = doR81SecReq(t, h, http.MethodPost, "/_plugins/_ml/_predict/text_embedding/"+mid, `{"text_docs":["hello"]}`, nil)
				}
			}
		}(g)
	}
	wg.Wait()

	// 2. Concurrent enrich _execute vs pipeline ingest simulate under -race
	doR81SecReq(t, h, http.MethodPut, "/r81_enr_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"val":{"type":"keyword"}}}}`, nil)
	doR81SecReq(t, h, http.MethodPut, "/r81_enr_src/_doc/1?refresh=true", `{"k":"a","val":"v1"}`, nil)
	doR81SecReq(t, h, http.MethodPut, "/_enrich/policy/r81_pol", `{"match":{"indices":"r81_enr_src","match_field":"k","enrich_fields":["val"]}}`, nil)
	var ewg sync.WaitGroup
	for g := 0; g < 4; g++ {
		ewg.Add(1)
		go func(id int) {
			defer ewg.Done()
			for i := 0; i < 10; i++ {
				if (id+i)%2 == 0 {
					_, _, _ = doR81SecReq(t, h, http.MethodPost, "/_enrich/policy/r81_pol/_execute", ``, nil)
				} else {
					_, _, _ = doR81SecReq(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{"pipeline":{"processors":[{"enrich":{"policy_name":"r81_pol","field":"k","target_field":"out"}}]},"docs":[{"_source":{"k":"a"}}]}`, nil)
				}
			}
		}(g)
	}
	ewg.Wait()

	// 3. Nested foreach step budget exhaustion (>10000 processor executions)
	inner := `["` + strings.Join(strings.Split(strings.Repeat("x", 20), ""), `","`) + `"]`
	elems := make([]string, 550)
	for i := range elems {
		elems[i] = inner
	}
	simBody := `{"pipeline":{"processors":[{"foreach":{"field":"outer","processor":{"foreach":{"field":"_ingest._value","processor":{"set":{"field":"_ingest._value","value":"v"}}}}}}]},"docs":[{"_source":{"outer":[` + strings.Join(elems, ",") + `]}}]}`
	cSim, dSim, _ := doR81SecReq(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", simBody, nil)
	if cSim == http.StatusOK && dSim != nil {
		if docs, ok := dSim["docs"].([]any); ok && len(docs) > 0 {
			if errObj := docs[0].(map[string]any)["error"]; errObj == nil {
				t.Fatalf("expected nested foreach step budget error, got %v", docs[0])
			}
		}
	}
}

func TestRound81_Security_MLT_Enrich_SearchApp_Transform_Rollup_DS_Reindex_Doris(t *testing.T) {
	t.Parallel()

	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = s.Close(context.Background()) }()
	s.mu.Lock()
	s.securityUsers["elastic"] = map[string]any{
		"username":          "elastic",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()
	h := s.Handler()
	adm := basicHdrR81("elastic", "AdminPass1!")

	mustOK := func(method, path, body string) {
		t.Helper()
		c, _, r := doR81SecReq(t, h, method, path, body, adm)
		if c >= 400 {
			t.Fatalf("setup %s %s failed: %d %s", method, path, c, r)
		}
	}

	mustOK(http.MethodPut, "/tenant-a-docs", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"pub":{"type":"text"},"secret_tok":{"type":"text"},"k":{"type":"keyword"},"@timestamp":{"type":"date"}}}}`)
	mustOK(http.MethodPut, "/tenant-a-docs/_doc/1?refresh=true", `{"tenant":"a","pub":"hello alpha","secret_tok":"topsecret_xyzzy","k":"k1","@timestamp":"2026-01-01T00:00:00Z"}`)
	mustOK(http.MethodPut, "/tenant-a-docs/_doc/2?refresh=true", `{"tenant":"b","pub":"hello beta","secret_tok":"othersecret_999","k":"k2","@timestamp":"2026-01-02T00:00:00Z"}`)
	mustOK(http.MethodPut, "/tenant-b-secrets", `{"mappings":{"properties":{"k":{"type":"keyword"},"secret":{"type":"keyword"}}}}`)
	mustOK(http.MethodPut, "/tenant-b-secrets/_doc/1?refresh=true", `{"k":"k1","secret":"classified-b"}`)
	mustOK(http.MethodPut, "/tenant-a-tsdb", `{"settings":{"index.mode":"time_series","index.routing_path":["k"]},"mappings":{"properties":{"k":{"type":"keyword","time_series_dimension":true},"@timestamp":{"type":"date"},"m":{"type":"double","time_series_metric":"gauge"}}}}`)
	mustOK(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"tenant-b-secrets","alias":"victim-alias"}}]}`)
	mustOK(http.MethodPut, "/_data_stream/ds-a", `{}`)
	mustOK(http.MethodPut, "/_data_stream/ds-b", `{}`)

	// Create limited roles
	mustOK(http.MethodPut, "/_security/role/role_a_restricted", `{
		"cluster":["manage_search_application","manage_ingest_pipelines","manage_enrich","manage_transform","manage_rollup","monitor"],
		"indices":[{
			"names":["tenant-a-*","ds-a"],
			"privileges":["read","write","create_index","manage"],
			"query":{"term":{"tenant":"a"}},
			"field_security":{"except":["secret_tok"]}
		}]
	}`)
	mustOK(http.MethodPut, "/_security/user/alice", `{"password":"AlicePass1!","roles":["role_a_restricted"]}`)
	aliceHdr := basicHdrR81("alice", "AlicePass1!")

	mustOK(http.MethodPut, "/_security/role/role_mgr_only", `{"cluster":["manage_search_application"]}`)
	mustOK(http.MethodPut, "/_security/user/appmgr", `{"password":"MgrPass1!","roles":["role_mgr_only"]}`)
	mgrHdr := basicHdrR81("appmgr", "MgrPass1!")

	// 1. more_like_this must enforce FLS & DLS on corpus scan
	cMLT, dMLT, rMLT := doR81SecReq(t, h, http.MethodPost, "/tenant-a-docs/_search", `{
		"query":{"more_like_this":{"fields":["secret_tok"],"like":["topsecret_xyzzy"],"min_term_freq":1,"min_doc_freq":1}}
	}`, aliceHdr)
	if cMLT != http.StatusOK || len(dMLT["hits"].(map[string]any)["hits"].([]any)) != 0 {
		t.Fatalf("expected MLT over FLS-denied field to return 0 hits, got %d %s", cMLT, rMLT)
	}

	// 2. Enrich: alice with manage_enrich cannot create/execute policy on tenant-b-secrets
	cEP, _, rEP := doR81SecReq(t, h, http.MethodPut, "/_enrich/policy/steal_b", `{"match":{"indices":"tenant-b-secrets","match_field":"k","enrich_fields":["secret"]}}`, aliceHdr)
	if cEP != http.StatusForbidden {
		t.Fatalf("expected 403 putting enrich policy on unauthorized tenant-b-secrets, got %d %s", cEP, rEP)
	}
	mustOK(http.MethodPut, "/_enrich/policy/adm_b", `{"match":{"indices":"tenant-b-secrets","match_field":"k","enrich_fields":["secret"]}}`)
	mustOK(http.MethodPost, "/_enrich/policy/adm_b/_execute", ``)
	cSim, dSim, rSim := doR81SecReq(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{"pipeline":{"processors":[{"enrich":{"policy_name":"adm_b","field":"k","target_field":"stolen"}}]},"docs":[{"_source":{"k":"k1"}}]}`, aliceHdr)
	if cSim == http.StatusOK && dSim != nil && strings.Contains(rSim, "classified-b") {
		t.Fatalf("enrich snapshot leaked unauthorized tenant-b-secrets: %s", rSim)
	}

	// 3. Search Application: cross-tenant creation & alias hijack & cluster-only search blocked
	if cSA, _, rSA := doR81SecReq(t, h, http.MethodPut, "/_application/search_application/tenant-a-steal", `{"indices":["tenant-b-secrets"]}`, aliceHdr); cSA != http.StatusForbidden {
		t.Fatalf("expected 403 creating cross-tenant search app, got %d %s", cSA, rSA)
	}
	if cHij, _, rHij := doR81SecReq(t, h, http.MethodPut, "/_application/search_application/victim-alias", `{"indices":["tenant-a-docs"]}`, adm); cHij != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting alias collision on search app PUT, got %d %s", cHij, rHij)
	}
	mustOK(http.MethodPut, "/_application/search_application/adm_app_b", `{"indices":["tenant-b-secrets"]}`)
	if cMS, _, rMS := doR81SecReq(t, h, http.MethodPost, "/_application/search_application/adm_app_b/_search", `{}`, mgrHdr); cMS != http.StatusForbidden {
		t.Fatalf("expected 403 for cluster-only manage_search_application searching tenant-b-secrets, got %d %s", cMS, rMS)
	}

	// 4. Transform & Rollup RBAC + auth context
	if cTr, _, rTr := doR81SecReq(t, h, http.MethodPut, "/_transform/tr_steal", `{
		"source":{"index":["tenant-b-secrets"]},
		"dest":{"index":"tenant-a-out"},
		"pivot":{"group_by":{"k":{"terms":{"field":"k"}}},"aggregations":{"cnt":{"value_count":{"field":"k"}}}}
	}`, aliceHdr); cTr != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized transform source, got %d %s", cTr, rTr)
	}
	if cRl, _, rRl := doR81SecReq(t, h, http.MethodPut, "/_rollup/job/rl_steal", `{
		"index_pattern":"tenant-b-*",
		"rollup_index":"tenant-a-rollup",
		"cron":"0 * * * * ?",
		"page_size":10,
		"groups":{"terms":{"fields":["k"]}},
		"metrics":[]
	}`, aliceHdr); cRl != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized rollup source, got %d %s", cRl, rRl)
	}

	// 5. Data Stream Lifecycle & _downsample RBAC
	if cDS, _, rDS := doR81SecReq(t, h, http.MethodDelete, "/_data_stream/ds-b/_lifecycle", ``, aliceHdr); cDS != http.StatusForbidden {
		t.Fatalf("expected 403 deleting ds-b lifecycle, got %d %s", cDS, rDS)
	}
	if cDown, _, rDown := doR81SecReq(t, h, http.MethodPost, "/tenant-b-tsdb/_downsample/tenant-a-injected", `{"fixed_interval":"1h"}`, aliceHdr); cDown != http.StatusForbidden {
		t.Fatalf("expected 403 downsampling unauthorized source tenant-b-tsdb, got %d %s", cDown, rDown)
	}

	// 6. _reindex / _ubq / _dbq FLS slice & script sort enforcement
	mustOK(http.MethodPut, "/tenant-a-dest", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	if cRei, _, rRei := doR81SecReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"tenant-a-docs","sort":[{"_script":{"type":"number","script":{"source":"1"}}}]},"dest":{"index":"tenant-a-dest"}}`, aliceHdr); cRei != http.StatusForbidden {
		t.Fatalf("expected 403 on _reindex script sort under FLS, got %d %s", cRei, rRei)
	}
	if cReiS, _, rReiS := doR81SecReq(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"tenant-a-docs","slice":{"field":"secret_tok","id":0,"max":2}},"dest":{"index":"tenant-a-dest"}}`, aliceHdr); cReiS != http.StatusForbidden {
		t.Fatalf("expected 403 on _reindex denied slice field under FLS, got %d %s", cReiS, rReiS)
	}
	if cUBQ, _, rUBQ := doR81SecReq(t, h, http.MethodPost, "/tenant-a-docs/_update_by_query", `{"slice":{"field":"secret_tok","id":0,"max":2}}`, aliceHdr); cUBQ != http.StatusForbidden {
		t.Fatalf("expected 403 on _update_by_query denied slice field under FLS, got %d %s", cUBQ, rUBQ)
	}
	if cDBQ, _, rDBQ := doR81SecReq(t, h, http.MethodPost, "/tenant-a-docs/_delete_by_query", `{"slice":{"field":"secret_tok","id":0,"max":2},"query":{"match_all":{}}}`, aliceHdr); cDBQ != http.StatusForbidden {
		t.Fatalf("expected 403 on _delete_by_query denied slice field under FLS, got %d %s", cDBQ, rDBQ)
	}

	// 7. _doris/slowlog & _doris/explain FLS field_bindings redaction
	mustOK(http.MethodPut, "/_security/role/role_read_only", `{"indices":[{"names":["tenant-a-*"],"privileges":["read"],"field_security":{"except":["secret_tok"]}}]}`)
	mustOK(http.MethodPut, "/_security/user/reader", `{"password":"ReadPass1!","roles":["role_read_only"]}`)
	readerHdr := basicHdrR81("reader", "ReadPass1!")
	if cSlow, _, rSlow := doR81SecReq(t, h, http.MethodGet, "/tenant-a-docs/_doris/slowlog", ``, readerHdr); cSlow != http.StatusForbidden {
		t.Fatalf("expected 403 on reader accessing _doris/slowlog, got %d %s", cSlow, rSlow)
	}
	cExp, dExp, rExp := doR81SecReq(t, h, http.MethodPost, "/tenant-a-docs/_doris/explain", `{"query":{"match_all":{}}}`, readerHdr)
	if cExp != http.StatusOK {
		t.Fatalf("expected 200 on reader _doris/explain, got %d %s", cExp, rExp)
	}
	if strings.Contains(fmt.Sprintf("%v", dExp["field_bindings"]), "secret_tok") {
		t.Fatalf("expected FLS-denied secret_tok omitted from field_bindings: %v", dExp["field_bindings"])
	}

	// 8. validateTermsLookupsExistForReqR81: no index existence oracle across unauthorized indices
	cEx, _, _ := doR81SecReq(t, h, http.MethodPost, "/tenant-a-docs/_search", `{"query":{"terms":{"k":{"index":"tenant-b-secrets","id":"1","path":"secret"}}}}`, readerHdr)
	cNoEx, _, _ := doR81SecReq(t, h, http.MethodPost, "/tenant-a-docs/_search", `{"query":{"terms":{"k":{"index":"tenant-b-does-not-exist","id":"1","path":"secret"}}}}`, readerHdr)
	if cEx != cNoEx {
		t.Fatalf("expected identical status for unauthorized existing vs nonexistent terms lookup target, got %d vs %d", cEx, cNoEx)
	}
}
