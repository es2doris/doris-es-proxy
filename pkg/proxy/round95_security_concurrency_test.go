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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound95_Security_InlineBaseMatchedCTENoSQLInjection(t *testing.T) {
	t.Parallel()
	// (a) Literal "FROM `base_matched`" inside single-quoted string must NOT be rewritten.
	cteWithLit := "WITH `base_matched` AS (SELECT * FROM `db`.`t` WHERE (`f__msg` = 'alice'))\n" +
		"SELECT 'FROM `base_matched`' AS `_agg_name`, COUNT(*) AS `_doc_count` FROM `base_matched` WHERE array_exists(_x -> _x = 'a', `f__arr__tags`)\n" +
		"UNION ALL\n" +
		"SELECT 'b' AS `_agg_name`, COUNT(*) AS `_doc_count` FROM `base_matched`"
	outA := inlineBaseMatchedCTEIfLambdaR94(cteWithLit)
	if !strings.Contains(outA, "'FROM `base_matched`'") {
		t.Fatalf("literal inside single quotes was rewritten: %s", outA)
	}
	if strings.Contains(outA, "WITH `base_matched`") {
		t.Fatalf("expected CTE header stripped when lambda present: %s", outA)
	}
	if err := CheckStrictNereidsNormalizedSQLR94(outA); err != nil {
		t.Fatalf("inlined SQL failed strict Nereids check: %v\n%s", err, outA)
	}

	// (b) Embedded `)\n` inside a single-quoted WHERE literal must NOT split the CTE header.
	cteWithNewline := "WITH `base_matched` AS (SELECT * FROM `db`.`t` WHERE (`f__msg` = 'foo)\nbar'))\n" +
		"SELECT 'a' AS `_agg_name`, COUNT(*) AS `_doc_count` FROM `base_matched` WHERE array_exists(_x -> _x = 'a', `f__arr__tags`)"
	outB := inlineBaseMatchedCTEIfLambdaR94(cteWithNewline)
	if !strings.Contains(outB, "('f__msg' =") && !strings.Contains(outB, "(`f__msg` = 'foo)\nbar')") {
		t.Fatalf("newline inside literal corrupted inner SELECT: %s", outB)
	}
	if err := CheckStrictNereidsNormalizedSQLR94(outB); err != nil {
		t.Fatalf("single-consumer CTE with newline literal failed strict check: %v\n%s", err, outB)
	}

	// (c) Doubled backticks inside identifier in hasLambdaArrowOutsideLiteralsR94.
	if hasLambdaArrowOutsideLiteralsR94("SELECT `col``->still_ident` FROM t") {
		t.Fatalf("expected -> inside doubled-backtick identifier to be ignored")
	}
	if !hasLambdaArrowOutsideLiteralsR94("SELECT `col``end`, array_exists(x -> x = 1, a) FROM t") {
		t.Fatalf("expected real lambda arrow after doubled-backtick identifier to be detected")
	}
}

func TestRound95_Security_FLSNeutralizeCumulativeCardinalityAndPipeline(t *testing.T) {
	t.Parallel()
	// Verify neutralizeAggSpecForFLSR77 clears Script/Missing/MissingBucket across all agg types.
	adh := neutralizeAggSpecForFLSR77(esast.AggSpec{
		AutoDateHistogram: &esast.AutoDateHistogramAggSpec{
			Field:   "secret_ts",
			Script:  &esast.ScriptSpec{Source: "doc['secret_ts'].value"},
			Missing: "2024-01-01",
		},
	})
	if adh.AutoDateHistogram.Script != nil || adh.AutoDateHistogram.Missing != nil {
		t.Fatalf("auto_date_histogram not fully neutralized: %+v", adh.AutoDateHistogram)
	}
	vwh := neutralizeAggSpecForFLSR77(esast.AggSpec{
		VariableWidthHistogram: &esast.VariableWidthHistogramAggSpec{
			Field:   "secret",
			Script:  &esast.ScriptSpec{Source: "doc['secret'].value"},
			Missing: 0,
		},
	})
	if vwh.VariableWidthHistogram.Script != nil || vwh.VariableWidthHistogram.Missing != nil {
		t.Fatalf("variable_width_histogram not fully neutralized: %+v", vwh.VariableWidthHistogram)
	}
	ipr := neutralizeAggSpecForFLSR77(esast.AggSpec{
		IPRange: &esast.IPRangeAggSpec{
			Field:   "secret_ip",
			Script:  &esast.ScriptSpec{Source: "doc['secret_ip'].value"},
			Missing: "10.0.0.1",
		},
	})
	if ipr.IPRange.Script != nil || ipr.IPRange.Missing != nil {
		t.Fatalf("ip_range not fully neutralized: %+v", ipr.IPRange)
	}

	// End-to-end FLS test: cumulative_cardinality + sibling pipeline agg referencing denied agg.
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.SetAllowTestFixtureAuth(true)
	do := func(user, pass, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := do("", "", http.MethodPut, "/_security/user/admin", `{"password":"pw","roles":["superuser"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create admin: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "pw", http.MethodPut, "/_security/role/fls_r", `{"indices":[{"names":["fls_idx"],"privileges":["read"],"field_security":{"grant":["pub","bucket"]}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create role: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "pw", http.MethodPut, "/_security/user/reader", `{"password":"pw","roles":["fls_r"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create reader: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "pw", http.MethodPut, "/fls_idx/_settings", `{"index":{"highlight":{"max_analyzed_offset":5}}}`); rec.Code != http.StatusNotFound {
		// create index first if absent
		if cRec := do("admin", "pw", http.MethodPut, "/fls_idx", `{"settings":{"index":{"highlight":{"max_analyzed_offset":5}}},"mappings":{"properties":{"pub":{"type":"text"},"bucket":{"type":"long"},"secret":{"type":"text"}}}}`); cRec.Code != http.StatusOK {
			t.Fatalf("create fls_idx: %d %s", cRec.Code, cRec.Body.String())
		}
	}
	for _, doc := range []string{
		`{"pub":"ok","bucket":1,"secret":"super-secret-value-1111"}`,
		`{"pub":"ok","bucket":2,"secret":"super-secret-value-2222"}`,
	} {
		if rec := do("admin", "pw", http.MethodPost, "/fls_idx/_doc?refresh=true", doc); rec.Code != http.StatusCreated {
			t.Fatalf("index doc: %d %s", rec.Code, rec.Body.String())
		}
	}

	// Highlight max_analyzed_offset must NOT leak length of denied field `secret`.
	hlRec := do("reader", "pw", http.MethodPost, "/fls_idx/_search", `{"query":{"match_all":{}},"highlight":{"fields":{"secret":{},"*":{}}}}`)
	if hlRec.Code != http.StatusOK {
		t.Fatalf("expected 200 (no length oracle) for FLS highlight, got %d %s", hlRec.Code, hlRec.Body.String())
	}

	// cumulative_cardinality over denied cardinality sub-agg must be redacted to nil.
	ccRec := do("reader", "pw", http.MethodPost, "/fls_idx/_search", `{"size":0,"aggs":{"b":{"histogram":{"field":"bucket","interval":1},"aggs":{"sc":{"cardinality":{"field":"secret"}},"cum":{"cumulative_cardinality":{"buckets_path":"sc"}}}}}}`)
	if ccRec.Code != http.StatusOK {
		t.Fatalf("search failed: %d %s", ccRec.Code, ccRec.Body.String())
	}
	var ccParsed map[string]any
	if err := json.Unmarshal(ccRec.Body.Bytes(), &ccParsed); err != nil {
		t.Fatalf("unmarshal cc response: %v", err)
	}
	aggsMap, _ := ccParsed["aggregations"].(map[string]any)
	bMap, _ := aggsMap["b"].(map[string]any)
	buckets, _ := bMap["buckets"].([]any)
	if len(buckets) != 2 {
		t.Fatalf("expected 2 histogram buckets, got %d body=%s", len(buckets), ccRec.Body.String())
	}
	for _, item := range buckets {
		bm, _ := item.(map[string]any)
		for _, k := range []string{"sc", "cum"} {
			sub, _ := bm[k].(map[string]any)
			if sub["value"] != nil {
				t.Fatalf("FLS leak via %s: expected nil value, got %v (body=%s)", k, sub["value"], ccRec.Body.String())
			}
		}
	}

	// Negation wildcard /-fls_idx/_search with zero remaining authorized indices returns 403 (matching Round 79 contract).
	negRec := do("reader", "pw", http.MethodPost, "/-fls_idx/_search", `{"query":{"match_all":{}}}`)
	if negRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for /-fls_idx/_search when caller has no remaining authorized index, got %d %s", negRec.Code, negRec.Body.String())
	}

	// Concurrent GET /* + GET /_resolve/index/* + PUT /{idx}/_settings with nested map (no lock/race issue).
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = do("admin", "pw", http.MethodGet, "/fls_idx", "")
				_ = do("admin", "pw", http.MethodGet, "/_resolve/index/fls_*", "")
				_ = do("admin", "pw", http.MethodPut, "/fls_idx/_settings", `{"index":{"custom_nested":{"k":"v"}}}`)
			}
		}()
	}
	wg.Wait()

	// Ensure buildIndexSettingsMapLocked deep-clones nested custom settings.
	srv.mu.RLock()
	stMap := srv.buildIndexSettingsMapLocked("fls_idx")
	srv.mu.RUnlock()
	if nm, ok := stMap["custom_nested"].(map[string]any); ok {
		nm["k"] = "mutated"
	}
	srv.mu.RLock()
	origBytes, _ := json.Marshal(srv.indexCustomSettings["fls_idx"])
	srv.mu.RUnlock()
	if strings.Contains(string(origBytes), "mutated") {
		t.Fatalf("buildIndexSettingsMapLocked returned shallow reference to indexCustomSettings: %s", string(origBytes))
	}
}
