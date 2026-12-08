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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func doReqR69Semantic(t *testing.T, handler http.Handler, method, path, body, contentType string) (int, map[string]any) {
	t.Helper()
	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	} else {
		reader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, reader)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	} else if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var parsed map[string]any
	if len(bytes.TrimSpace(rec.Body.Bytes())) > 0 {
		dec := json.NewDecoder(rec.Body)
		dec.UseNumber()
		_ = dec.Decode(&parsed)
	}
	return rec.Code, parsed
}

func TestRound69_SemanticTextLifecycle(t *testing.T) {
	t.Parallel()
	_, handler := newRound61AdminTestServer(t, "8.15.5")

	// 1. Register sparse & dense test_service inference endpoints
	code, _ := doReqR69Semantic(t, handler, http.MethodPut, "/_inference/sparse_embedding/sparse-ep",
		`{"service":"test_service","service_settings":{}}`, "")
	if code != http.StatusOK {
		t.Fatalf("create sparse endpoint failed: %d", code)
	}
	code, _ = doReqR69Semantic(t, handler, http.MethodPut, "/_inference/text_embedding/dense-ep",
		`{"service":"test_service","service_settings":{"dimensions":8}}`, "")
	if code != http.StatusOK {
		t.Fatalf("create dense endpoint failed: %d", code)
	}

	// 2. Reject invalid semantic_text mapping rules (nested, multifield, copy_to, missing inference_id)
	badMappings := []struct {
		name string
		body string
	}{
		{"missing_inference_id", `{"mappings":{"properties":{"s":{"type":"semantic_text"}}}}`},
		{"nested", `{"mappings":{"properties":{"n":{"type":"nested","properties":{"s":{"type":"semantic_text","inference_id":"sparse-ep"}}}}}}`},
		{"multifield_parent", `{"mappings":{"properties":{"s":{"type":"semantic_text","inference_id":"sparse-ep","fields":{"kw":{"type":"keyword"}}}}}}`},
		{"multifield_child", `{"mappings":{"properties":{"t":{"type":"text","fields":{"s":{"type":"semantic_text","inference_id":"sparse-ep"}}}}}}`},
		{"copy_to", `{"mappings":{"properties":{"s":{"type":"semantic_text","inference_id":"sparse-ep","copy_to":"other"},"other":{"type":"text"}}}}`},
	}
	for _, tc := range badMappings {
		code, resp := doReqR69Semantic(t, handler, http.MethodPut, "/bad-"+tc.name, tc.body, "")
		if code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d (%v)", tc.name, code, resp)
		}
	}

	// 3. Create index with copy_to + sparse/dense semantic_text fields
	code, resp := doReqR69Semantic(t, handler, http.MethodPut, "/sem-idx", `{
		"mappings": {
			"properties": {
				"dense_field": {"type": "semantic_text", "inference_id": "dense-ep"},
				"sparse_field": {"type": "semantic_text", "inference_id": "sparse-ep"},
				"a_source": {"type": "text", "copy_to": "sparse_field"}
			}
		}
	}`, "")
	if code != http.StatusOK {
		t.Fatalf("create sem-idx failed: %d %v", code, resp)
	}

	// 4. Index documents (doc_1 populated + copy_to, doc_2 null semantic_text)
	code, resp = doReqR69Semantic(t, handler, http.MethodPut, "/sem-idx/_doc/doc_1?refresh=true",
		`{"dense_field":"another inference test","sparse_field":"direct text","a_source":"copied source"}`, "")
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("index doc_1 failed: %d %v", code, resp)
	}
	code, resp = doReqR69Semantic(t, handler, http.MethodPut, "/sem-idx/_doc/doc_2?refresh=true",
		`{"dense_field":null,"sparse_field":""}`, "")
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("index doc_2 failed: %d %v", code, resp)
	}

	// 5. Verify model_settings auto-locked in GET _mapping
	code, mResp := doReqR69Semantic(t, handler, http.MethodGet, "/sem-idx/_mapping", "", "")
	if code != http.StatusOK {
		t.Fatalf("get mapping failed: %d %v", code, mResp)
	}
	props := mResp["sem-idx"].(map[string]any)["mappings"].(map[string]any)["properties"].(map[string]any)
	denseMS, _ := props["dense_field"].(map[string]any)["model_settings"].(map[string]any)
	if denseMS["task_type"] != "text_embedding" {
		t.Fatalf("expected locked task_type text_embedding, got %v", denseMS)
	}

	// 6. Verify copy_to preserves direct _source.sparse_field.text and orders chunks alphabetically (a_source before sparse_field)
	code, getResp := doReqR69Semantic(t, handler, http.MethodGet, "/sem-idx/_doc/doc_1", "", "")
	if code != http.StatusOK {
		t.Fatalf("get doc_1 failed: %d %v", code, getResp)
	}
	src := getResp["_source"].(map[string]any)
	sf := src["sparse_field"].(map[string]any)
	if sf["text"] != "direct text" {
		t.Fatalf("expected _source.sparse_field.text='direct text', got %v", sf["text"])
	}
	chunks := sf["inference"].(map[string]any)["chunks"].([]any)
	if len(chunks) != 2 || chunks[0].(map[string]any)["text"] != "copied source" || chunks[1].(map[string]any)["text"] != "direct text" {
		t.Fatalf("unexpected chunk ordering: %v", chunks)
	}

	// 7. Partial update on non-semantic field preserves existing embeddings
	origInf, _ := json.Marshal(sf["inference"])
	code, resp = doReqR69Semantic(t, handler, http.MethodPost, "/sem-idx/_update/doc_1?refresh=true",
		`{"doc":{"extra_tag":"preserved"}}`, "")
	if code != http.StatusOK {
		t.Fatalf("partial update failed: %d %v", code, resp)
	}
	_, getAfter := doReqR69Semantic(t, handler, http.MethodGet, "/sem-idx/_doc/doc_1", "", "")
	afterInf, _ := json.Marshal(getAfter["_source"].(map[string]any)["sparse_field"].(map[string]any)["inference"])
	if string(origInf) != string(afterInf) {
		t.Fatalf("expected sparse inference preserved across unrelated partial update:\nbefore=%s\nafter=%s", origInf, afterInf)
	}

	// 8. Script updates rejected on _update and _bulk
	code, resp = doReqR69Semantic(t, handler, http.MethodPost, "/sem-idx/_update/doc_1",
		`{"script":{"source":"ctx._source.extra_tag = 'x'"}}`, "")
	if code != http.StatusBadRequest || !strings.Contains(resp["error"].(map[string]any)["reason"].(string), "inference field(s)") {
		t.Fatalf("expected _update script rejection, got %d %v", code, resp)
	}
	code, resp = doReqR69Semantic(t, handler, http.MethodPost, "/sem-idx/_bulk",
		`{"update":{"_id":"doc_1"}}`+"\n"+`{"script":{"source":{"ctx.x":"y"}}}`+"\n", "application/x-ndjson")
	if code != http.StatusOK || resp["errors"] != true {
		t.Fatalf("expected bulk item error for script update, got %d %v", code, resp)
	}

	// 9. Semantic search (dense + _name) & exists query (ignores null/empty doc_2)
	code, sResp := doReqR69Semantic(t, handler, http.MethodPost, "/sem-idx/_search",
		`{"query":{"semantic":{"field":"dense_field","query":"another inference test","_name":"q1"}}}`, "")
	if code != http.StatusOK {
		t.Fatalf("semantic dense search failed: %d %v", code, sResp)
	}
	hits := sResp["hits"].(map[string]any)["hits"].([]any)
	if len(hits) != 1 || hits[0].(map[string]any)["_id"] != "doc_1" {
		t.Fatalf("expected 1 hit (doc_1), got %v", hits)
	}
	code, exResp := doReqR69Semantic(t, handler, http.MethodPost, "/sem-idx/_search",
		`{"query":{"exists":{"field":"dense_field"}}}`, "")
	if code != http.StatusOK {
		t.Fatalf("exists query failed: %d %v", code, exResp)
	}
	exHits := exResp["hits"].(map[string]any)["hits"].([]any)
	if len(exHits) != 1 || exHits[0].(map[string]any)["_id"] != "doc_1" {
		t.Fatalf("expected exists to match only doc_1, got %v", exHits)
	}
}
