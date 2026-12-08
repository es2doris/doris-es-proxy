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

package compliance

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func doComplianceHTTP(t *testing.T, h http.Handler, method, target, body string) (int, map[string]any, string) {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = bytes.NewBufferString(body)
	}
	req := httptest.NewRequest(method, target, bodyReader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if strings.TrimSpace(raw) != "" && strings.HasPrefix(strings.TrimSpace(raw), "{") {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, parsed, raw
}

func TestRound71UpstreamSelfSkipped_DataStreamLifecycleBasicAndNotFound(t *testing.T) {
	t.Parallel()
	h, cleanup := newConformanceProxySectionHandler("8.15.5")
	defer cleanup()

	// Setup index templates with data_stream lifecycle and create data streams (mirrors data_stream/lifecycle/20_basic.yml)
	code, _, raw := doComplianceHTTP(t, h, http.MethodPut, "/_index_template/my-lifecycle", `{
		"index_patterns": ["data-stream-with-lifecycle"],
		"template": {
			"settings": {"index.number_of_replicas": 0},
			"lifecycle": {"data_retention": "10d"}
		},
		"data_stream": {}
	}`)
	if code != http.StatusOK {
		t.Fatalf("PUT my-lifecycle failed (%d): %s", code, raw)
	}

	code, _, raw = doComplianceHTTP(t, h, http.MethodPut, "/_index_template/my-template1", `{
		"index_patterns": ["simple-data-stream1"],
		"template": {
			"mappings": {"properties": {"@timestamp": {"type": "date_nanos"}}}
		},
		"data_stream": {}
	}`)
	if code != http.StatusOK {
		t.Fatalf("PUT my-template1 failed (%d): %s", code, raw)
	}

	for _, ds := range []string{"data-stream-with-lifecycle", "simple-data-stream1"} {
		code, _, raw = doComplianceHTTP(t, h, http.MethodPut, "/_data_stream/"+ds, ``)
		if code != http.StatusOK {
			t.Fatalf("PUT _data_stream/%s failed (%d): %s", ds, code, raw)
		}
	}

	// Get data stream lifecycle
	code, doc, raw := doComplianceHTTP(t, h, http.MethodGet, "/_data_stream/data-stream-with-lifecycle/_lifecycle", ``)
	if code != http.StatusOK {
		t.Fatalf("GET lifecycle failed (%d): %s", code, raw)
	}
	streams, _ := doc["data_streams"].([]any)
	if len(streams) != 1 {
		t.Fatalf("expected 1 data_stream, got %d (%s)", len(streams), raw)
	}
	ds0, _ := streams[0].(map[string]any)
	lc0, _ := ds0["lifecycle"].(map[string]any)
	if ds0["name"] != "data-stream-with-lifecycle" || lc0["data_retention"] != "10d" || lc0["enabled"] != true {
		t.Fatalf("unexpected lifecycle doc: %#v", ds0)
	}

	// Put data stream lifecycle on "*"
	code, doc, raw = doComplianceHTTP(t, h, http.MethodPut, "/_data_stream/*/_lifecycle", `{
		"downsampling": [
			{"after": "10d", "fixed_interval": "1h"},
			{"after": "100d", "fixed_interval": "10h"}
		],
		"data_retention": "30d",
		"enabled": false
	}`)
	if code != http.StatusOK || doc["acknowledged"] != true {
		t.Fatalf("PUT _lifecycle * failed (%d): %s", code, raw)
	}

	code, doc, raw = doComplianceHTTP(t, h, http.MethodGet, "/_data_stream/*/_lifecycle", ``)
	if code != http.StatusOK {
		t.Fatalf("GET * _lifecycle failed (%d): %s", code, raw)
	}
	streams, _ = doc["data_streams"].([]any)
	if len(streams) != 2 {
		t.Fatalf("expected 2 data_streams, got %d (%s)", len(streams), raw)
	}

	// Delete lifecycle from simple-data-stream1
	code, doc, raw = doComplianceHTTP(t, h, http.MethodDelete, "/_data_stream/simple-data-stream1/_lifecycle", ``)
	if code != http.StatusOK || doc["acknowledged"] != true {
		t.Fatalf("DELETE simple-data-stream1 _lifecycle failed (%d): %s", code, raw)
	}
	code, doc, raw = doComplianceHTTP(t, h, http.MethodGet, "/_data_stream/simple-data-stream1/_lifecycle", ``)
	if code != http.StatusOK {
		t.Fatalf("GET simple-data-stream1 _lifecycle after delete failed (%d): %s", code, raw)
	}
	streams, _ = doc["data_streams"].([]any)
	if len(streams) != 1 {
		t.Fatalf("expected 1 stream, got %d", len(streams))
	}
	sMap, _ := streams[0].(map[string]any)
	if _, hasLC := sMap["lifecycle"]; hasLC {
		t.Fatalf("expected lifecycle omitted after DELETE, got %#v", sMap["lifecycle"])
	}

	// Include defaults returns rollover
	code, doc, raw = doComplianceHTTP(t, h, http.MethodGet, "/_data_stream/data-stream-with-lifecycle/_lifecycle?include_defaults=true", ``)
	if code != http.StatusOK {
		t.Fatalf("GET include_defaults failed (%d): %s", code, raw)
	}
	streams, _ = doc["data_streams"].([]any)
	s0, _ := streams[0].(map[string]any)
	lc0, _ = s0["lifecycle"].(map[string]any)
	if _, hasRollover := lc0["rollover"]; !hasRollover {
		t.Fatalf("expected default rollover when include_defaults=true, got %#v", lc0)
	}

	// Mirrors data_stream/lifecycle/30_not_found.yml: comma list with missing stream returns 404 without mutating valid stream
	for _, tc := range []struct {
		method string
		body   string
	}{
		{http.MethodGet, ``},
		{http.MethodPut, `{"data_retention":"90d"}`},
		{http.MethodDelete, ``},
	} {
		code, doc, raw = doComplianceHTTP(t, h, tc.method, "/_data_stream/data-stream-with-lifecycle,does-not-exist/_lifecycle", tc.body)
		if code != http.StatusNotFound {
			t.Fatalf("%s missing comma list expected 404, got %d: %s", tc.method, code, raw)
		}
		errObj, _ := doc["error"].(map[string]any)
		if errObj == nil || !strings.Contains(raw, "does-not-exist") {
			t.Fatalf("%s missing comma list expected error naming does-not-exist, got %s", tc.method, raw)
		}
	}
}

func TestRound71UpstreamSelfSkipped_GetIndexTemplateLifecycleAndComposedOf(t *testing.T) {
	t.Parallel()
	h, cleanup := newConformanceProxySectionHandler("8.15.5")
	defer cleanup()

	// Mirrors indices.get_index_template/10_basic.yml self-skipped >=8.11/8.13 sections
	code, _, raw := doComplianceHTTP(t, h, http.MethodPut, "/_index_template/test-lifecycle", `{
		"index_patterns": ["data-stream-with-lifecycle-*"],
		"template": {
			"settings": {"number_of_shards": 1},
			"mappings": {"properties": {"field": {"type": "keyword"}}},
			"lifecycle": {"data_retention": "30d"}
		},
		"data_stream": {}
	}`)
	if code != http.StatusOK {
		t.Fatalf("PUT test-lifecycle failed (%d): %s", code, raw)
	}

	code, doc, raw := doComplianceHTTP(t, h, http.MethodGet, "/_index_template/test-lifecycle?include_defaults=true", ``)
	if code != http.StatusOK {
		t.Fatalf("GET test-lifecycle failed (%d): %s", code, raw)
	}
	tpls, _ := doc["index_templates"].([]any)
	if len(tpls) != 1 {
		t.Fatalf("expected 1 index_template, got %d (%s)", len(tpls), raw)
	}
	t0, _ := tpls[0].(map[string]any)
	it, _ := t0["index_template"].(map[string]any)
	tpl, _ := it["template"].(map[string]any)
	lc, _ := tpl["lifecycle"].(map[string]any)
	if lc["enabled"] != true || lc["data_retention"] != "30d" {
		t.Fatalf("unexpected template lifecycle: %#v", lc)
	}
	if _, hasRollover := lc["rollover"]; !hasRollover {
		t.Fatalf("expected rollover when include_defaults=true, got %#v", lc)
	}
	if _, hasComposed := it["composed_of"]; !hasComposed {
		t.Fatalf("expected composed_of field present (ES 8.13+ behavior), got %#v", it)
	}

	// Reject data stream lifecycle without data_stream configuration
	code, _, raw = doComplianceHTTP(t, h, http.MethodPut, "/_index_template/invalid-test-lifecycle", `{
		"index_patterns": ["index-with-lifecycle-*"],
		"template": {
			"settings": {"number_of_shards": 1},
			"lifecycle": {"data_retention": "30d"}
		}
	}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 when lifecycle set without data_stream, got %d: %s", code, raw)
	}
}

func TestRound71UpstreamSelfSkipped_ParentJoinOrderBySubAgg(t *testing.T) {
	t.Parallel()
	h, cleanup := newConformanceProxySectionHandler("8.15.5")
	defer cleanup()

	// Mirrors parent-join/50_order_by.yml
	code, _, raw := doComplianceHTTP(t, h, http.MethodPut, "/test_1", `{
		"settings": {"number_of_shards": 1, "number_of_replicas": 0},
		"mappings": {
			"properties": {
				"name": {"type": "keyword"},
				"join": {"type": "join", "relations": {"animal": "feature"}}
			}
		}
	}`)
	if code != http.StatusOK {
		t.Fatalf("PUT /test_1 failed (%d): %s", code, raw)
	}

	bulkBody := strings.Join([]string{
		`{"index":{"_id":"sheep"}}`,
		`{"name":"sheep","join":{"name":"animal"}}`,
		`{"index":{"_id":"cow"}}`,
		`{"name":"cow","join":{"name":"animal"}}`,
		`{"index":{"_id":"pig"}}`,
		`{"name":"pig","join":{"name":"animal"}}`,
		`{"index":{"routing":"sheep"}}`,
		`{"join":{"name":"feature","parent":"sheep"},"tag":"danger","number":1}`,
		`{"index":{"routing":"sheep"}}`,
		`{"join":{"name":"feature","parent":"sheep"},"tag":"fluffiness","number":10}`,
		`{"index":{"routing":"cow"}}`,
		`{"join":{"name":"feature","parent":"cow"},"tag":"danger","number":3}`,
		`{"index":{"routing":"cow"}}`,
		`{"join":{"name":"feature","parent":"cow"},"tag":"fluffiness","number":1}`,
		`{"index":{"routing":"pig"}}`,
		`{"join":{"name":"feature","parent":"pig"},"tag":"danger","number":100}`,
		`{"index":{"routing":"pig"}}`,
		`{"join":{"name":"feature","parent":"pig"},"tag":"fluffiness","number":1}`,
		"",
	}, "\n")
	req := httptest.NewRequest(http.MethodPost, "/test_1/_bulk?refresh=true", strings.NewReader(bulkBody))
	req.Header.Set("Content-Type", "application/x-ndjson")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk failed (%d): %s", rec.Code, rec.Body.String())
	}

	code, doc, raw := doComplianceHTTP(t, h, http.MethodPost, "/test_1/_search", `{
		"size": 0,
		"aggs": {
			"name": {
				"terms": {
					"size": 1,
					"shard_size": 1,
					"field": "name",
					"order": [{"children>max_number": "desc"}]
				},
				"aggs": {
					"children": {
						"children": {"type": "feature"},
						"aggs": {
							"max_number": {"max": {"field": "number"}}
						}
					}
				}
			}
		}
	}`)
	if code != http.StatusOK {
		t.Fatalf("search order by children>max_number failed (%d): %s", code, raw)
	}
	aggs, _ := doc["aggregations"].(map[string]any)
	nameAgg, _ := aggs["name"].(map[string]any)
	buckets, _ := nameAgg["buckets"].([]any)
	if len(buckets) != 1 {
		t.Fatalf("expected 1 bucket, got %d (%s)", len(buckets), raw)
	}
	b0, _ := buckets[0].(map[string]any)
	ch, _ := b0["children"].(map[string]any)
	mn, _ := ch["max_number"].(map[string]any)
	if b0["key"] != "pig" || b0["doc_count"] != float64(1) || mn["value"] != float64(100) {
		t.Fatalf("unexpected parent-join ordered bucket: %#v", b0)
	}
}

func TestRound71UpstreamSelfSkipped_CatIndicesClosedIndex(t *testing.T) {
	t.Parallel()
	h, cleanup := newConformanceProxySectionHandler("8.15.5")
	defer cleanup()

	// Mirrors cat.indices/10_basic.yml closed index section
	code, _, raw := doComplianceHTTP(t, h, http.MethodPut, "/index-2", `{
		"settings": {"number_of_shards": 3, "number_of_replicas": 0}
	}`)
	if code != http.StatusOK {
		t.Fatalf("PUT /index-2 failed (%d): %s", code, raw)
	}

	code, doc, raw := doComplianceHTTP(t, h, http.MethodPost, "/index-2/_close", ``)
	if code != http.StatusOK || doc["acknowledged"] != true {
		t.Fatalf("POST /index-2/_close failed (%d): %s", code, raw)
	}

	reqCat := httptest.NewRequest(http.MethodGet, "/_cat/indices/index-*", nil)
	reqCat.Header.Set("Accept", "text/plain")
	recCat := httptest.NewRecorder()
	h.ServeHTTP(recCat, reqCat)
	if recCat.Code != http.StatusOK {
		t.Fatalf("GET /_cat/indices/index-* failed (%d): %s", recCat.Code, recCat.Body.String())
	}
	raw = recCat.Body.String()
	re := regexp.MustCompile(`^green\s+close\s+index-2\s+\S+\s+3\s+0`)
	if !re.MatchString(strings.TrimSpace(raw)) {
		t.Fatalf("unexpected closed index _cat/indices output:\n%s", raw)
	}
}
