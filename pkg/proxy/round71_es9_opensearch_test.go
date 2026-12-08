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

func doWireTestReq(t *testing.T, h http.Handler, method, target, body string, hdrs map[string]string) (int, map[string]any, http.Header) {
	t.Helper()
	var br *bytes.Buffer
	if body != "" {
		br = bytes.NewBufferString(body)
	} else {
		br = &bytes.Buffer{}
	}
	req := httptest.NewRequest(method, target, br)
	if body != "" && hdrs["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	if rec.Body.Len() > 0 && strings.HasPrefix(strings.TrimSpace(rec.Body.String()), "{") {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec.Code, out, rec.Header()
}

func TestRound71ES9WireHandshakeAndCompat(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()

	// 1. Implicit negotiation via Accept compatible-with=9
	code, doc, hdr := doWireTestReq(t, h, http.MethodGet, "/", "", map[string]string{
		"Accept": "application/vnd.elasticsearch+json; compatible-with=9",
	})
	if code != http.StatusOK {
		t.Fatalf("ES 9 compat handshake failed: %d", code)
	}
	if ct := hdr.Get("Content-Type"); !strings.Contains(ct, "compatible-with=9") {
		t.Fatalf("expected compatible-with=9 Content-Type, got %q", ct)
	}
	ver, _ := doc["version"].(map[string]any)
	if ver["number"] != "9.0.0" || ver["lucene_version"] != "10.1.0" ||
		ver["minimum_wire_compatibility_version"] != "8.18.0" ||
		ver["minimum_index_compatibility_version"] != "8.0.0" {
		t.Fatalf("unexpected ES 9 handshake version: %#v", ver)
	}
	if hdr.Get("X-Elastic-Product") != "Elasticsearch" {
		t.Fatalf("expected X-Elastic-Product header in ES mode, got %q", hdr.Get("X-Elastic-Product"))
	}

	// 2. Implicit negotiation via X-Elastic-Client-Meta and User-Agent go-elasticsearch/9.
	code, doc, _ = doWireTestReq(t, h, http.MethodGet, "/", "", map[string]string{
		"X-Elastic-Client-Meta": "es=9.0.1,go=1.24",
		"User-Agent":            "go-elasticsearch/9.0.0 (darwin arm64)",
	})
	ver, _ = doc["version"].(map[string]any)
	if code != http.StatusOK || ver["number"] != "9.0.0" || ver["lucene_version"] != "10.1.0" {
		t.Fatalf("unexpected ES 9 client-meta handshake: code=%d ver=%#v", code, ver)
	}

	// 3. Explicit TargetESVersion("9.1.2")
	s.SetTargetESVersion("9.1.2")
	code, doc, _ = doWireTestReq(t, h, http.MethodGet, "/", "", nil)
	ver, _ = doc["version"].(map[string]any)
	if code != http.StatusOK || ver["number"] != "9.1.2" || ver["lucene_version"] != "10.1.0" ||
		ver["minimum_wire_compatibility_version"] != "8.18.0" {
		t.Fatalf("unexpected explicit ES 9.1.2 handshake: code=%d ver=%#v", code, ver)
	}
}

func TestRound71OpenSearch2And3WireHandshakeAndProductHeaderSuppression(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	s.SetESDistribution("opensearch")
	h := s.Handler()

	// Default OpenSearch 2.x (2.15.0, Lucene 9.10.0)
	code, doc, hdr := doWireTestReq(t, h, http.MethodGet, "/", "", map[string]string{
		"Accept": "application/vnd.opensearch+json; compatible-with=2",
	})
	if code != http.StatusOK {
		t.Fatalf("OpenSearch 2.x handshake failed: %d", code)
	}
	ver, _ := doc["version"].(map[string]any)
	if ver["distribution"] != "opensearch" || ver["number"] != "2.15.0" || ver["lucene_version"] != "9.10.0" {
		t.Fatalf("unexpected OpenSearch 2.x version: %#v", ver)
	}
	if xep := hdr.Get("X-Elastic-Product"); xep != "" {
		t.Fatalf("expected X-Elastic-Product suppressed in OpenSearch mode, got %q", xep)
	}
	if exp := hdr.Get("Access-Control-Expose-Headers"); strings.Contains(exp, "X-Elastic-Product") {
		t.Fatalf("expected X-Elastic-Product removed from Access-Control-Expose-Headers, got %q", exp)
	}

	// OpenSearch 3.0.0 -> Lucene 10.1.0 + compatible-with=3 + 404/400 header suppression
	s.SetTargetESVersion("3.0.0")
	code, doc, hdr = doWireTestReq(t, h, http.MethodGet, "/", "", map[string]string{
		"Accept":       "application/vnd.opensearch+json; compatible-with=3",
		"Content-Type": "application/vnd.opensearch+json; compatible-with=3",
	})
	ver, _ = doc["version"].(map[string]any)
	if code != http.StatusOK || ver["distribution"] != "opensearch" || ver["number"] != "3.0.0" || ver["lucene_version"] != "10.1.0" {
		t.Fatalf("unexpected OpenSearch 3.0.0 version: code=%d ver=%#v", code, ver)
	}
	if hdr.Get("X-Elastic-Product") != "" {
		t.Fatalf("expected X-Elastic-Product absent on OpenSearch 3.0.0")
	}

	// Unsupported OpenSearch compatible-with=4 mentions "must be 1, 2, or 3"
	code, doc, hdr = doWireTestReq(t, h, http.MethodGet, "/", "", map[string]string{
		"Accept": "application/vnd.opensearch+json; compatible-with=4",
	})
	if code != http.StatusNotAcceptable {
		t.Fatalf("expected 406 for opensearch compatible-with=4, got %d", code)
	}
	errObj, _ := doc["error"].(map[string]any)
	if !strings.Contains(strVal(errObj["reason"]), "must be 1, 2, or 3") {
		t.Fatalf("expected 'must be 1, 2, or 3' reason, got %#v", errObj)
	}
	if hdr.Get("X-Elastic-Product") != "" {
		t.Fatalf("expected X-Elastic-Product absent on 406 response, got %q", hdr.Get("X-Elastic-Product"))
	}

	// 404 & 400 error responses also suppress X-Elastic-Product
	_, _, hdr404 := doWireTestReq(t, h, http.MethodGet, "/no_such_os_idx", "", nil)
	if hdr404.Get("X-Elastic-Product") != "" {
		t.Fatalf("expected X-Elastic-Product absent on 404 in OpenSearch mode")
	}
	_, _, hdr400 := doWireTestReq(t, h, http.MethodPost, "/_plugins/_sql", `{bad`, nil)
	if hdr400.Get("X-Elastic-Product") != "" {
		t.Fatalf("expected X-Elastic-Product absent on 400 in OpenSearch mode")
	}
}

func TestRound71OpenSearchSearchPipelinesISMAndSQL(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	s.SetESDistribution("opensearch")
	h := s.Handler()

	// Seed index + docs
	code, _, _ := doWireTestReq(t, h, http.MethodPut, "/os_items", `{
		"mappings": {"properties": {"name": {"type": "keyword"}, "category": {"type": "keyword"}, "price": {"type": "double"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PUT /os_items failed: %d", code)
	}
	for _, d := range []struct {
		id, body string
	}{
		{"1", `{"name":"Widget","category":"tools","price":10.5}`},
		{"2", `{"name":"Gadget","category":"electronics","price":25.0}`},
		{"3", `{"name":"Bolt","category":"tools","price":2.0}`},
	} {
		if c, _, _ := doWireTestReq(t, h, http.MethodPut, "/os_items/_doc/"+d.id+"?refresh=true", d.body, nil); c != http.StatusOK && c != http.StatusCreated {
			t.Fatalf("index %s failed: %d", d.id, c)
		}
	}

	// 1. Search pipeline CRUD + ?search_pipeline= execution
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_search/pipeline/os_pipe", `{
		"description": "Filter tools and rename field + normalize scores",
		"request_processors": [
			{"filter_query": {"term": {"category": "tools"}}}
		],
		"response_processors": [
			{"rename_field": {"field": "name", "target_field": "item_name"}},
			{"normalization-processor": {"normalization": {"technique": "min_max"}}}
		]
	}`, nil)
	if code != http.StatusOK || doc["acknowledged"] != true {
		t.Fatalf("PUT search_pipeline failed: %d %#v", code, doc)
	}
	if c, _, _ := doWireTestReq(t, h, http.MethodHead, "/_search/pipeline/os_pipe", "", nil); c != http.StatusOK {
		t.Fatalf("HEAD search_pipeline failed: %d", c)
	}
	if c, docGet, _ := doWireTestReq(t, h, http.MethodGet, "/_search/pipeline/os_pipe", "", nil); c != http.StatusOK || docGet["os_pipe"] == nil {
		t.Fatalf("GET search_pipeline failed: %d %#v", c, docGet)
	}

	// Search using ?search_pipeline=os_pipe filters out electronics and renames name -> item_name
	code, searchDoc, _ := doWireTestReq(t, h, http.MethodPost, "/os_items/_search?search_pipeline=os_pipe", `{"query":{"match_all":{}}}`, nil)
	if code != http.StatusOK {
		t.Fatalf("search with pipeline failed: %d %#v", code, searchDoc)
	}
	hitsWrap, _ := searchDoc["hits"].(map[string]any)
	hitsArr, _ := hitsWrap["hits"].([]any)
	if len(hitsArr) != 2 {
		t.Fatalf("expected 2 filtered tool hits via search_pipeline, got %d (%#v)", len(hitsArr), searchDoc)
	}
	h0, _ := hitsArr[0].(map[string]any)
	src0, _ := h0["_source"].(map[string]any)
	if src0["item_name"] == nil || src0["name"] != nil {
		t.Fatalf("expected rename_field name -> item_name in response, got %#v", src0)
	}

	// Missing search_pipeline returns 404
	if c, _, _ := doWireTestReq(t, h, http.MethodPost, "/os_items/_search?search_pipeline=missing_pipe", `{}`, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 for missing search_pipeline, got %d", c)
	}

	if c, _, _ := doWireTestReq(t, h, http.MethodDelete, "/_search/pipeline/os_pipe", "", nil); c != http.StatusOK {
		t.Fatalf("DELETE search_pipeline failed: %d", c)
	}
	if c, _, _ := doWireTestReq(t, h, http.MethodGet, "/_search/pipeline/os_pipe", "", nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", c)
	}

	// 2. ISM policy CRUD + optimistic concurrency + add/explain/remove
	code, pDoc, _ := doWireTestReq(t, h, http.MethodPut, "/_plugins/_ism/policies/hot_warm_policy", `{
		"policy": {"description": "hot warm", "default_state": "hot", "states": [{"name": "hot"}]}
	}`, nil)
	if code != http.StatusCreated || pDoc["_seq_no"] != float64(0) || pDoc["_primary_term"] != float64(1) {
		t.Fatalf("PUT ISM policy create failed: %d %#v", code, pDoc)
	}
	// Stale if_seq_no=99 -> 409
	if c, _, _ := doWireTestReq(t, h, http.MethodPut, "/_plugins/_ism/policies/hot_warm_policy?if_seq_no=99&if_primary_term=1", `{
		"policy": {"description": "v2", "default_state": "hot"}
	}`, nil); c != http.StatusConflict {
		t.Fatalf("expected 409 on stale if_seq_no, got %d", c)
	}
	// Valid if_seq_no=0 -> 200 and _seq_no=1
	code, pDoc2, _ := doWireTestReq(t, h, http.MethodPut, "/_plugins/_ism/policies/hot_warm_policy?if_seq_no=0&if_primary_term=1", `{
		"policy": {"description": "v2", "default_state": "hot"}
	}`, nil)
	if code != http.StatusOK || pDoc2["_seq_no"] != float64(1) {
		t.Fatalf("expected 200 seq_no=1 on valid CAS update, got %d %#v", code, pDoc2)
	}
	if c, listDoc, _ := doWireTestReq(t, h, http.MethodGet, "/_plugins/_ism/policies", "", nil); c != http.StatusOK || listDoc["total_policies"] != float64(1) {
		t.Fatalf("GET ISM policies list failed: %d %#v", c, listDoc)
	}

	code, addDoc, _ := doWireTestReq(t, h, http.MethodPost, "/_plugins/_ism/add/os_items", `{"policy_id":"hot_warm_policy"}`, nil)
	if code != http.StatusOK || addDoc["updated_indices"] != float64(1) {
		t.Fatalf("ISM add failed: %d %#v", code, addDoc)
	}
	code, expDoc, _ := doWireTestReq(t, h, http.MethodGet, "/_plugins/_ism/explain/os_items", "", nil)
	if code != http.StatusOK || expDoc["total_managed_indices"] != float64(1) {
		t.Fatalf("ISM explain failed: %d %#v", code, expDoc)
	}
	if idxInfo, _ := expDoc["os_items"].(map[string]any); idxInfo["policy_id"] != "hot_warm_policy" {
		t.Fatalf("expected policy_id=hot_warm_policy in explain, got %#v", idxInfo)
	}
	code, remDoc, _ := doWireTestReq(t, h, http.MethodPost, "/_plugins/_ism/remove/os_items", `{}`, nil)
	if code != http.StatusOK || remDoc["updated_indices"] != float64(1) {
		t.Fatalf("ISM remove failed: %d %#v", code, remDoc)
	}
	if c, _, _ := doWireTestReq(t, h, http.MethodDelete, "/_plugins/_ism/policies/hot_warm_policy", "", nil); c != http.StatusOK {
		t.Fatalf("DELETE ISM policy failed: %d", c)
	}

	// 3. _plugins/_sql and _plugins/_sql/_explain
	code, sqlDoc, _ := doWireTestReq(t, h, http.MethodPost, "/_plugins/_sql", `{"query":"SELECT name, price FROM os_items WHERE category = 'tools' ORDER BY price DESC"}`, nil)
	if code != http.StatusOK {
		t.Fatalf("POST /_plugins/_sql failed: %d %#v", code, sqlDoc)
	}
	schemaArr, _ := sqlDoc["schema"].([]any)
	rowsArr, _ := sqlDoc["datarows"].([]any)
	if len(schemaArr) != 2 || len(rowsArr) != 2 || sqlDoc["total"] != float64(2) || sqlDoc["status"] != float64(200) {
		t.Fatalf("unexpected OpenSearch SQL response: %#v", sqlDoc)
	}
	code, expSQL, _ := doWireTestReq(t, h, http.MethodPost, "/_plugins/_sql/_explain", `{"query":"SELECT name FROM os_items WHERE category = 'tools'"}`, nil)
	if code != http.StatusOK || expSQL["query"] == nil {
		t.Fatalf("POST /_plugins/_sql/_explain failed: %d %#v", code, expSQL)
	}
}

func TestRound71OpenSearchEndpointsDynamicRBAC(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	s.SetESDistribution("opensearch")
	h := s.Handler()

	// Seed an index so RBAC read user exists against os_rbac_idx
	_, _, _ = doWireTestReq(t, h, http.MethodPut, "/os_rbac_idx", `{}`, nil)
	_, _, _ = doWireTestReq(t, h, http.MethodPut, "/_security/role/os_reader_role", `{
		"cluster": [],
		"indices": [{"names": ["os_rbac_idx"], "privileges": ["read"]}]
	}`, nil)
	_, _, _ = doWireTestReq(t, h, http.MethodPut, "/_security/user/os_reader", `{
		"password": "os_reader_pw",
		"roles": ["os_reader_role"]
	}`, nil)

	hdrReader := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("os_reader:os_reader_pw")),
	}

	// Reader cannot manage _search/pipeline or _plugins/_ism, nor monitor without cluster privilege
	if c, _, _ := doWireTestReq(t, h, http.MethodPut, "/_search/pipeline/p1", `{}`, hdrReader); c != http.StatusForbidden {
		t.Fatalf("expected 403 for reader PUT _search/pipeline, got %d", c)
	}
	if c, _, _ := doWireTestReq(t, h, http.MethodGet, "/_plugins/_ism/policies", "", hdrReader); c != http.StatusForbidden {
		t.Fatalf("expected 403 for reader GET _plugins/_ism/policies, got %d", c)
	}
	// Reader CAN query _plugins/_sql with index read privilege
	if c, _, _ := doWireTestReq(t, h, http.MethodPost, "/_plugins/_sql", `{"query":"SELECT * FROM os_rbac_idx"}`, hdrReader); c != http.StatusOK {
		t.Fatalf("expected 200 for reader POST _plugins/_sql, got %d", c)
	}
}
