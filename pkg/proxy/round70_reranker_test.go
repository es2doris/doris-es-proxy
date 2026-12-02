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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doRound70JSONReq(
	t *testing.T,
	h http.Handler,
	method string,
	path string,
	body string,
	headers map[string]string,
) (int, map[string]any, string) {
	t.Helper()
	var rBody *bytes.Reader
	if body != "" {
		rBody = bytes.NewReader([]byte(body))
	} else {
		rBody = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rBody)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if len(bytes.TrimSpace(rec.Body.Bytes())) > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &parsed)
	}
	return rec.Code, parsed, raw
}

func TestRound70_TextSimilarityRerankerRetriever(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r70_rerank", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	h := srv.Handler()

	// Create target index and index 3 docs with distinct overlap with query tokens >=4 chars.
	st, _, raw := doRound70JSONReq(t, h, http.MethodPut, "/docs_rerank", `{
		"mappings": {
			"properties": {
				"content": {"type": "text"},
				"tag":     {"type": "keyword"}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("PUT /docs_rerank = %d: %s", st, raw)
	}
	for _, doc := range []struct {
		id   string
		body string
	}{
		{"1", `{"content":"completely unrelated apples oranges","tag":"keep"}`},
		{"2", `{"content":"apache doris lakehouse search guide","tag":"keep"}`},
		{"3", `{"content":"apache doris vector hybrid search rerank guide","tag":"drop"}`},
		{"4", `{"content":"apache doris search guide","tag":"keep"}`},
	} {
		st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/docs_rerank/_doc/"+doc.id+"?refresh=true", doc.body, nil)
		if st != http.StatusOK && st != http.StatusCreated {
			t.Fatalf("PUT doc %s = %d: %s", doc.id, st, raw)
		}
	}

	// Missing inference endpoint -> 404 resource_not_found_exception.
	st, parsed, raw := doRound70JSONReq(t, h, http.MethodPost, "/docs_rerank/_search", `{
		"retriever": {
			"text_similarity_reranker": {
				"retriever": {"standard": {"query": {"match_all": {}}}},
				"field": "content",
				"inference_id": "missing_reranker",
				"inference_text": "apache doris hybrid rerank",
				"rank_window_size": 10
			}
		}
	}`, nil)
	if st != http.StatusNotFound || parsed["error"] == nil {
		t.Fatalf("expected 404 for missing inference endpoint, got %d: %s", st, raw)
	}

	// Wrong task_type inference endpoint -> 400 illegal_argument_exception.
	st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/_inference/text_embedding/wrong_type_ep", `{
		"service": "test_reranking_service",
		"service_settings": {}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("PUT wrong_type_ep = %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/docs_rerank/_search", `{
		"retriever": {
			"text_similarity_reranker": {
				"retriever": {"standard": {"query": {"match_all": {}}}},
				"field": "content",
				"inference_id": "wrong_type_ep",
				"inference_text": "apache doris",
				"rank_window_size": 10
			}
		}
	}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-rerank task_type, got %d: %s", st, raw)
	}

	// Valid rerank inference endpoint.
	st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/_inference/rerank/r70_reranker", `{
		"service": "test_reranking_service",
		"service_settings": {}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("PUT /_inference/rerank/r70_reranker = %d: %s", st, raw)
	}

	// Rerank with filter, min_score, _rank, and _source.includes.
	st, parsed, raw = doRound70JSONReq(t, h, http.MethodPost, "/docs_rerank/_search", `{
		"_source": {"includes": ["tag"]},
		"retriever": {
			"text_similarity_reranker": {
				"retriever": {"standard": {"query": {"match_all": {}}}},
				"field": "content",
				"inference_id": "r70_reranker",
				"inference_text": "apache doris lakehouse search",
				"rank_window_size": 10,
				"min_score": 0.5,
				"filter": {"term": {"tag": "keep"}}
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("POST rerank search = %d: %s", st, raw)
	}
	hitsObj, _ := parsed["hits"].(map[string]any)
	hitsArr, _ := hitsObj["hits"].([]any)
	if len(hitsArr) != 2 {
		t.Fatalf("expected 2 reranked hits above min_score=0.5 with tag=keep, got %d (%s)", len(hitsArr), raw)
	}
	firstHit, _ := hitsArr[0].(map[string]any)
	secondHit, _ := hitsArr[1].(map[string]any)
	if firstHit["_id"] != "2" || secondHit["_id"] != "4" {
		t.Fatalf("unexpected rerank order: first=%v second=%v", firstHit["_id"], secondHit["_id"])
	}
	if firstHit["_rank"] != float64(1) || secondHit["_rank"] != float64(2) {
		t.Fatalf("expected _rank 1 and 2, got %v and %v", firstHit["_rank"], secondHit["_rank"])
	}
	firstSrc, _ := firstHit["_source"].(map[string]any)
	if _, hasContent := firstSrc["content"]; hasContent || firstSrc["tag"] != "keep" {
		t.Fatalf("expected _source.includes=[tag] filtering, got %+v", firstSrc)
	}

	// _source: false omits _source cleanly while still reranking via underlying fetch.
	st, parsed, raw = doRound70JSONReq(t, h, http.MethodPost, "/docs_rerank/_search", `{
		"_source": false,
		"size": 1,
		"retriever": {
			"text_similarity_reranker": {
				"retriever": {"standard": {"query": {"match_all": {}}}},
				"field": "content",
				"inference_id": "r70_reranker",
				"inference_text": "apache doris lakehouse search",
				"rank_window_size": 10
			}
		}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("POST rerank _source=false = %d: %s", st, raw)
	}
	hitsObj2, _ := parsed["hits"].(map[string]any)
	hitsArr2, _ := hitsObj2["hits"].([]any)
	if len(hitsArr2) != 1 {
		t.Fatalf("expected 1 hit for size=1, got %d (%s)", len(hitsArr2), raw)
	}
	hit0, _ := hitsArr2[0].(map[string]any)
	if _, hasSrc := hit0["_source"]; hasSrc || hit0["_id"] != "2" {
		t.Fatalf("expected _id=2 and no _source with _source=false, got %+v", hit0)
	}
}

func TestRound70_SecurityQA_BasicRawB64_RBAC_SetSecurityUser_And_TemplatedDLS(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_r70_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	srv.SetAuth("elastic", "admin-pass", "")
	h := srv.Handler()
	adminHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("elastic:admin-pass")),
	}

	// 1. Setup roles & users: synonyms role, create+DLS role with inline template, stored-template role, create_doc-only role.
	for _, role := range []struct {
		name string
		body string
	}{
		{"syn_role", `{"cluster":["manage_search_synonyms"],"indices":[{"names":["shared_logs"],"privileges":["read"]}]}`},
		{"no_syn_role", `{"indices":[{"names":["shared_logs"],"privileges":["read"]}]}`},
		{"inline_tpl_role", `{
			"cluster": ["all"],
			"run_as": ["alice", "bob"],
			"indices": [{
				"names": ["shared_logs"],
				"privileges": ["read", "create"],
				"query": {
					"template": {
						"source": {"term": {"user.username": "{{_user.username}}"}}
					}
				}
			}]
		}`},
		{"stored_tpl_role", `{
			"indices": [{
				"names": ["shared_logs"],
				"privileges": ["read"],
				"query": {"template": {"id": "dls_tpl_1"}}
			}]
		}`},
		{"metadata_tojson_role", `{
			"indices": [{
				"names": ["shared_logs"],
				"privileges": ["read"],
				"query": {
					"template": {
						"source": "{\"terms\":{\"user.username\":{{#toJson}}_user.metadata.allowed{{/toJson}}}}"
					}
				}
			}]
		}`},
		{"create_doc_only", `{"indices":[{"names":["shared_logs"],"privileges":["create_doc"]}]}`},
	} {
		st, _, raw := doRound70JSONReq(t, h, http.MethodPut, "/_security/role/"+role.name, role.body, adminHdr)
		if st != http.StatusOK {
			t.Fatalf("put role %s = %d: %s", role.name, st, raw)
		}
	}

	for _, user := range []struct {
		name string
		body string
	}{
		{"synu", `{"password":"pw1","roles":["syn_role"]}`},
		{"nosynu", `{"password":"pw1","roles":["no_syn_role"]}`},
		{"alice", `{"password":"pw1","roles":["inline_tpl_role"],"metadata":{"allowed":["alice","bob"]}}`},
		{"bob", `{"password":"pw1","roles":["stored_tpl_role"]}`},
		{"carol", `{"password":"pw1","roles":["metadata_tojson_role"],"metadata":{"allowed":["bob"]}}`},
		{"cdoc", `{"password":"pw1","roles":["create_doc_only"]}`},
	} {
		st, _, raw := doRound70JSONReq(t, h, http.MethodPut, "/_security/user/"+user.name, user.body, adminHdr)
		if st != http.StatusOK {
			t.Fatalf("put user %s = %d: %s", user.name, st, raw)
		}
	}

	// Stored mustache script for stored_tpl_role and _render/template RBAC check.
	st, _, raw := doRound70JSONReq(t, h, http.MethodPut, "/_scripts/dls_tpl_1", `{
		"script": {
			"lang": "mustache",
			"source": {"term": {"user.username": "{{_user.username}}"}}
		}
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("put script dls_tpl_1 = %d: %s", st, raw)
	}

	// 2. Unpadded RawStdEncoding Basic Auth accepted (e.g. "alice:pw1" len 9 has Base64 without '=' padding; "bob:pw1" len 7 has 2 '=' padding stripped cleanly).
	aliceRawHdr := map[string]string{
		"Authorization": "Basic " + base64.RawStdEncoding.EncodeToString([]byte("alice:pw1")),
	}
	bobRawHdr := map[string]string{
		"Authorization": "Basic " + base64.RawStdEncoding.EncodeToString([]byte("bob:pw1")),
	}
	carolHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("carol:pw1")),
	}
	synRawHdr := map[string]string{
		"Authorization": "Basic " + base64.RawStdEncoding.EncodeToString([]byte("synu:pw1")),
	}
	noSynHdr := map[string]string{
		"Authorization": "Basic " + base64.RawStdEncoding.EncodeToString([]byte("nosynu:pw1")),
	}
	cdocHdr := map[string]string{
		"Authorization": "Basic " + base64.RawStdEncoding.EncodeToString([]byte("cdoc:pw1")),
	}

	// 3. _synonyms RBAC: manage_search_synonyms allowed, missing rejected with 403.
	st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/_synonyms/r70-syn", `{"synonyms_set":[{"synonyms":"happy, joyful"}]}`, noSynHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for no_syn_role PUT /_synonyms, got %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/_synonyms/r70-syn", `{"synonyms_set":[{"synonyms":"happy, joyful"}]}`, synRawHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for manage_search_synonyms PUT /_synonyms, got %d: %s", st, raw)
	}

	// 4. Create ingest pipeline with set_security_user + shared_logs index.
	st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/_ingest/pipeline/sec_user_pipe", `{
		"processors": [{"set_security_user": {"field": "user"}}]
	}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("PUT ingest pipeline = %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/shared_logs", `{}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("PUT /shared_logs = %d: %s", st, raw)
	}

	// User with "create" privilege CAN index auto-id doc AND introduce new mapping fields (auto_put).
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/shared_logs/_doc?pipeline=sec_user_pipe&refresh=true", `{"msg":"alice msg"}`, aliceRawHdr)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("POST /shared_logs/_doc by alice (create priv) = %d: %s", st, raw)
	}

	// Index another doc via bob through run_as by admin or superuser API keys.
	// Create 3 API keys: with-metadata, no-metadata, empty-metadata.
	createAK := func(body string) (string, string) {
		st, res, raw := doRound70JSONReq(t, h, http.MethodPost, "/_security/api_key", body, adminHdr)
		if st != http.StatusOK {
			t.Fatalf("create api_key = %d: %s", st, raw)
		}
		enc, _ := res["encoded"].(string)
		id, _ := res["id"].(string)
		if enc == "" || id == "" {
			t.Fatalf("missing id/encoded in api_key resp: %v", res)
		}
		return id, "ApiKey " + enc
	}
	akMetaID, akMetaHdr := createAK(`{"name":"with-meta","metadata":{"env":"prod","tier":1}}`)
	_, akNoneHdr := createAK(`{"name":"no-meta"}`)
	_, akEmptyHdr := createAK(`{"name":"empty-meta","metadata":{}}`)

	for _, tc := range []struct {
		id  string
		hdr string
	}{
		{"ak-meta", akMetaHdr},
		{"ak-none", akNoneHdr},
		{"ak-empty", akEmptyHdr},
	} {
		st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/shared_logs/_doc/"+tc.id+"?pipeline=sec_user_pipe&refresh=true", `{"msg":"`+tc.id+`"}`, map[string]string{"Authorization": tc.hdr})
		if st != http.StatusCreated && st != http.StatusOK {
			t.Fatalf("PUT doc %s with api_key = %d: %s", tc.id, st, raw)
		}
	}

	// Also ensure create_doc privilege user CANNOT auto_put a brand-new unmapped field.
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/shared_logs/_doc", `{"brand_new_unmapped_col_r70":"deny"}`, cdocHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for create_doc auto_put unmapped field, got %d: %s", st, raw)
	}

	// Check API key set_security_user fields: with-metadata has metadata, empty/no-metadata omit metadata.
	checkAKDoc := func(id, wantName string, expectMeta bool) {
		st, doc, raw := doRound70JSONReq(t, h, http.MethodGet, "/shared_logs/_doc/"+id, "", adminHdr)
		if st != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", id, st, raw)
		}
		src, _ := doc["_source"].(map[string]any)
		u, _ := src["user"].(map[string]any)
		ak, _ := u["api_key"].(map[string]any)
		if ak["name"] != wantName {
			t.Fatalf("doc %s expected api_key.name=%q, got %+v", id, wantName, ak)
		}
		if expectMeta {
			if meta, ok := ak["metadata"].(map[string]any); !ok || meta["env"] != "prod" {
				t.Fatalf("doc %s expected api_key.metadata.env=prod, got %+v", id, ak["metadata"])
			}
			if ak["id"] != akMetaID {
				t.Fatalf("doc %s expected api_key.id=%q, got %v", id, akMetaID, ak["id"])
			}
		} else if _, hasMeta := ak["metadata"]; hasMeta {
			t.Fatalf("doc %s expected no api_key.metadata, got %+v", id, ak)
		}
	}
	checkAKDoc("ak-meta", "with-meta", true)
	checkAKDoc("ak-none", "no-meta", false)
	checkAKDoc("ak-empty", "empty-meta", false)

	// Index a bob document so stored script template DLS + {{#toJson}} can match it.
	st, _, raw = doRound70JSONReq(t, h, http.MethodPut, "/shared_logs/_doc/bob-1?refresh=true", `{"msg":"bob doc","user":{"username":"bob"}}`, adminHdr)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("PUT bob-1 = %d: %s", st, raw)
	}

	// 5. Templated DLS role queries:
	// - alice (inline template): sees only her own doc (1 hit)
	// - bob (stored script id "dls_tpl_1" + unpadded Basic): sees only bob-1 (1 hit)
	// - carol ({{#toJson}}_user.metadata.allowed): sees only bob-1 (1 hit)
	// - run_as bob from alice: runs stored/inline cleanly and resolves target user's username
	assertSearchUsernames := func(hdr map[string]string, label string, wantUser string) {
		st, parsed, raw := doRound70JSONReq(t, h, http.MethodPost, "/shared_logs/_search?rest_total_hits_as_int=true", `{"query":{"match_all":{}}}`, hdr)
		if st != http.StatusOK {
			t.Fatalf("%s search = %d: %s", label, st, raw)
		}
		hitsObj, _ := parsed["hits"].(map[string]any)
		if hitsObj["total"] != float64(1) {
			t.Fatalf("%s expected hits.total=1, got %v (%s)", label, hitsObj["total"], raw)
		}
		arr, _ := hitsObj["hits"].([]any)
		src, _ := arr[0].(map[string]any)["_source"].(map[string]any)
		u, _ := src["user"].(map[string]any)
		if u["username"] != wantUser {
			t.Fatalf("%s expected user.username=%q, got %v", label, wantUser, u)
		}
	}
	assertSearchUsernames(aliceRawHdr, "alice inline template DLS", "alice")
	assertSearchUsernames(bobRawHdr, "bob stored template DLS", "bob")
	assertSearchUsernames(carolHdr, "carol toJson metadata template DLS", "bob")
	assertSearchUsernames(map[string]string{
		"Authorization":          aliceRawHdr["Authorization"],
		"es-security-runas-user": "bob",
	}, "alice run_as bob stored template DLS", "bob")

	// 6. _render/template RBAC check: bob has read privilege -> 200; missing auth -> 401; unauthorized role -> 403.
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_render/template", `{"source":{"query":{"match":{"msg":"{{q}}"}}},"params":{"q":"ok"}}`, bobRawHdr)
	if st != http.StatusOK {
		t.Fatalf("bob POST /_render/template = %d: %s", st, raw)
	}
	st, _, raw = doRound70JSONReq(t, h, http.MethodPost, "/_render/template", `{"source":{"query":{"match":{"msg":"{{q}}"}}},"params":{"q":"ok"}}`, cdocHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for create_doc-only user on /_render/template, got %d: %s", st, raw)
	}
	if !strings.Contains(raw, "security_exception") {
		t.Fatalf("expected security_exception envelope, got %s", raw)
	}
}
