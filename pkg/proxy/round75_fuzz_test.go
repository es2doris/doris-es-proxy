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
	"encoding/csv"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound75ESQLStatsWhereAndCSV(f *testing.F) {
	f.Add("cnt = COUNT(*) WHERE status == \"ok\" AND score >= 10", "%{ts} %{host} %{?skip} %{msg}", "hello, \"world\"\nline2")
	f.Add("s = STD_DEV(val) WHERE active == true", "%{a}-%{b}", "a\tb\tc")
	f.Add("v = VARIANCE(latency)", "", "plain")
	f.Add("m = PERCENTILE(rt, 95) WHERE env IN (\"prod\", \"stage\")", "%{id} %{+msg} %{+msg/1}", "=CMD()\"")

	f.Fuzz(func(t *testing.T, statsItem, dissectPattern, cellText string) {
		if len(statsItem) > 2048 || len(dissectPattern) > 1024 || len(cellText) > 1024 {
			return
		}
		_, lhs, ok := splitESQLStatsItemAssignmentR75(statsItem)
		if ok {
			_, _ = splitESQLStatsAggWhereR75(lhs)
		}
		_, _ = splitESQLStatsAggWhereR75(statsItem)
		_ = extractDissectOutputKeysR75(dissectPattern)
		_, _ = evalESQLFuncRound57("ISNULL", []any{nil})
		_, _ = evalESQLFuncRound57("ISNOTNULL", []any{cellText})

		var buf bytes.Buffer
		cw := csv.NewWriter(&buf)
		_ = cw.Write([]string{cellText, statsItem})
		cw.Flush()
	})
}

func FuzzRound75SQLCaseCastILike(f *testing.F) {
	f.Add("SELECT CASE WHEN title ILIKE '%vec%' THEN CAST(score AS INT) ELSE 0 END AS bucket FROM t WHERE MATCH(title, 'doris') AND QUERY('status:ok')")
	f.Add("SELECT CAST('2026-01-01T00:00:00Z' AS DATETIME) AS ts, CASE category WHEN 'a' THEN 1 ELSE 2 END FROM t WHERE name NOT ILIKE 'tmp%'")
	f.Add("SELECT COUNT(*) FROM t WHERE id IN (1, 2, 3) AND tag IS NOT NULL")

	srv := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	f.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	f.Fuzz(func(t *testing.T, sqlText string) {
		if len(sqlText) > 2048 {
			return
		}
		toks, err := tokenizeRound57SQL(sqlText)
		if err == nil && len(toks) > 0 {
			p := &sqlParser{toks: toks}
			if stmt, pErr := p.parseSelect(); pErr == nil && stmt != nil {
				row := map[string]any{
					"title":    "Vector Search",
					"score":    42.5,
					"category": "a",
					"name":     "prod",
					"status":   "ok",
				}
				for _, item := range stmt.items {
					_ = evalSQLExprOnRow(item.expr, row, nil)
				}
				if stmt.where != nil {
					_ = evalSQLExprOnRow(stmt.where, row, nil)
					_ = translateSQLWhereToDSL(stmt.where)
				}
			}
		}

		body := `{"query":` + mustMarshalJSONStringR75(sqlText) + `}`
		req := httptest.NewRequest(http.MethodPost, "/_sql/translate", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	})
}

func FuzzRound75PPLAndSearchPipeline(f *testing.F) {
	f.Add("source=logs | where isnotnull(host) | stats count() by span(ts, 1h) | fillnull value=0 cnt", "default-model-1", 2)
	f.Add("source=metrics | where isnull(err) | fillnull with 0 in latency, errors | stats avg(latency) by span(timestamp, 5m)", "", 1)
	f.Add("source=events | where status = 200 | fillnull using a=0, b='na' | sort - timestamp | head 10", "m2", 0)

	f.Fuzz(func(t *testing.T, pplText, defaultModel string, maxHits int) {
		if len(pplText) > 2048 || len(defaultModel) > 128 {
			return
		}
		_, _, _ = translateOpenSearchPPLToESQLWithMetaR94(pplText)
		if _, _, err := translateOpenSearchPPLToESQLWithMetaR94("source=logs | top 0 host"); err == nil {
			t.Fatalf("expected top 0 to be rejected")
		}
		if _, _, err := translateOpenSearchPPLToESQLWithMetaR94("source=logs | rare 0 host"); err == nil {
			t.Fatalf("expected rare 0 to be rejected")
		}

		reqBody := map[string]any{
			"query": map[string]any{
				"neural": map[string]any{
					"vec": map[string]any{"query_text": "doris search"},
				},
			},
		}
		enrichNeuralQueriesWithDefaultModelsR75(reqBody, map[string]any{
			"default_model_id": defaultModel,
		})

		hitsList := []any{
			map[string]any{"_id": "1", "_score": 0.4, "_source": map[string]any{"body": "first hit"}},
			map[string]any{"_id": "2", "_score": 0.9, "_source": map[string]any{"body": "second hit"}},
			map[string]any{"_id": "3", "_score": 0.7, "_source": map[string]any{"body": "third hit"}},
		}
		hitsWrapper := map[string]any{"hits": hitsList}
		reranked := rerankSearchHitScoresR75(map[string]any{"by_field": map[string]any{"target_field": "body"}}, reqBody, hitsWrapper, hitsList)
		if len(reranked) != len(hitsList) {
			t.Fatalf("rerank changed hit count: got %d want %d", len(reranked), len(hitsList))
		}
		for _, h := range reranked {
			if hm, ok := h.(map[string]any); ok {
				if sc, okS := hm["_score"].(float64); okS && (math.IsNaN(sc) || math.IsInf(sc, 0)) {
					t.Fatalf("rerank produced non-finite score: %v", sc)
				}
			}
		}
		truncated := truncateSearchHitsR75(map[string]any{"target_size": maxHits}, hitsWrapper, hitsList)
		if maxHits >= 0 && len(truncated) > maxHits {
			t.Fatalf("truncate exceeded target_size=%d: got %d", maxHits, len(truncated))
		}

		respMap := map[string]any{"hits": map[string]any{"hits": hitsList}}
		procs := []any{
			map[string]any{"truncate_hits": map[string]any{"target_size": maxHits}},
		}
		applySearchPipelineResponseProcessorsWithBodyR75(procs, []byte(`{"query":{"match_all":{}}}`), respMap)
	})
}

func mustMarshalJSONStringR75(s string) string {
	var b bytes.Buffer
	b.Grow(len(s) + 8)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				continue
			}
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}
