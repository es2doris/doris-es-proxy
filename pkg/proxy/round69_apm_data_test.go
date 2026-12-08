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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRound69_APMLenientLimit(t *testing.T) {
	t.Parallel()
	srv, handler := newRound61AdminTestServer(t, "8.15.5")

	reqPut := httptest.NewRequest(http.MethodPut, "/_component_template/logs-apm.app@custom", strings.NewReader(`{
		"template": {
			"settings": {
				"mapping": {
					"total_fields": {
						"limit": 20
					}
				}
			}
		}
	}`))
	reqPut.Header.Set("Content-Type", "application/json")
	recPut := httptest.NewRecorder()
	handler.ServeHTTP(recPut, reqPut)
	if recPut.Code != http.StatusOK {
		t.Fatalf("put component template failed: %d %s", recPut.Code, recPut.Body.String())
	}

	var bulkBuf bytes.Buffer
	for i := 1; i <= 20; i++ {
		bulkBuf.WriteString(`{"create":{}}` + "\n")
		fmt.Fprintf(&bulkBuf, `{"@timestamp":"2017-06-22","k%d":""}`+"\n", i)
	}
	reqBulk := httptest.NewRequest(http.MethodPost, "/logs-apm.app.svc1-testing/_bulk?refresh=true", &bulkBuf)
	reqBulk.Header.Set("Content-Type", "application/x-ndjson")
	recBulk := httptest.NewRecorder()
	handler.ServeHTTP(recBulk, reqBulk)
	if recBulk.Code != http.StatusOK {
		t.Fatalf("bulk failed: %d %s", recBulk.Code, recBulk.Body.String())
	}

	reqSearch := httptest.NewRequest(http.MethodPost, "/logs-apm.app.svc1-testing/_search", strings.NewReader(`{
		"query": {
			"term": {
				"_ignored": {
					"value": "k20"
				}
			}
		}
	}`))
	reqSearch.Header.Set("Content-Type", "application/json")
	recSearch := httptest.NewRecorder()
	handler.ServeHTTP(recSearch, reqSearch)
	if recSearch.Code != http.StatusOK {
		t.Fatalf("search failed: %d %s", recSearch.Code, recSearch.Body.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(recSearch.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal search failed: %v", err)
	}
	hits, _ := parsed["hits"].(map[string]any)["hits"].([]any)
	if len(hits) != 1 {
		backing, _, _ := srv.resolveWriteIndexWithFilter("logs-apm.app.svc1-testing")
		sc := srv.ensureIndexSchema(t.Context(), backing)
		t.Fatalf("expected 1 hit for _ignored=k20, got %d (backing=%s maxTotal=%d ignBeyond=%v fields=%d body=%s)",
			len(hits), backing, sc.MaxTotalFields, sc.IgnoreDynamicBeyondLimit, len(sc.Fields), recSearch.Body.String())
	}
}
