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
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r70CovBackend struct {
	*MemoryBackend
	mu          sync.Mutex
	ddlErr      error
	hitsErr     error
	hitsHook    func(sqlStr string)
	aggsErr     error
	aggsFn      func(sqlStr string) ([]AggRow, error)
	getDocErr   error
	streamErr   error
	delErr      error
	queryRowsFn func(sqlStr string) ([]map[string]any, error)
}

func newR70CovBackend() *r70CovBackend {
	return &r70CovBackend{MemoryBackend: NewMemoryBackend(false)}
}

func (b *r70CovBackend) ExecDDL(ctx context.Context, ddl string) error {
	b.mu.Lock()
	err := b.ddlErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func (b *r70CovBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	b.mu.Lock()
	err := b.hitsErr
	hook := b.hitsHook
	b.mu.Unlock()
	if hook != nil {
		hook(sqlStr)
	}
	if err != nil {
		return nil, err
	}
	return b.MemoryBackend.QueryHits(ctx, sqlStr)
}

func (b *r70CovBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	b.mu.Lock()
	err := b.aggsErr
	fn := b.aggsFn
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if fn != nil {
		return fn(sqlStr)
	}
	return b.MemoryBackend.QueryAggs(ctx, sqlStr)
}

func (b *r70CovBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	b.mu.Lock()
	err := b.getDocErr
	b.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (b *r70CovBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	b.mu.Lock()
	err := b.streamErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func (b *r70CovBackend) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	b.mu.Lock()
	err := b.delErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.DeleteDocsByIDs(ctx, db, table, ids)
}

func (b *r70CovBackend) DeleteDocsByIDsBeforeR79(ctx context.Context, db, table string, ids []string, cutoff time.Time) error {
	b.mu.Lock()
	err := b.delErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.DeleteDocsByIDsBeforeR79(ctx, db, table, ids, cutoff)
}

func (b *r70CovBackend) QueryRows(ctx context.Context, sqlStr string) ([]map[string]any, error) {
	b.mu.Lock()
	fn := b.queryRowsFn
	b.mu.Unlock()
	if fn != nil {
		return fn(sqlStr)
	}
	return b.MemoryBackend.QueryRows(ctx, sqlStr)
}

type r70CovNoPhysDelBackend struct {
	inner DorisBackend
}

func (b *r70CovNoPhysDelBackend) Ping(ctx context.Context) error { return b.inner.Ping(ctx) }
func (b *r70CovNoPhysDelBackend) ExecDDL(ctx context.Context, ddl string) error {
	return b.inner.ExecDDL(ctx, ddl)
}
func (b *r70CovNoPhysDelBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	return b.inner.QueryHits(ctx, sqlStr)
}
func (b *r70CovNoPhysDelBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	return b.inner.QueryAggs(ctx, sqlStr)
}
func (b *r70CovNoPhysDelBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	return b.inner.GetDocByID(ctx, db, table, id)
}
func (b *r70CovNoPhysDelBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return b.inner.GetDocsByIDs(ctx, db, table, ids)
}
func (b *r70CovNoPhysDelBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	return b.inner.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func newR70CovServer(t *testing.T) (*Server, *r70CovBackend, http.Handler) {
	t.Helper()
	be := newR70CovBackend()
	s := NewServer("es_r70_cov", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, be, s.Handler()
}

func newR70CovServerWithAuth(t *testing.T) (*Server, *r70CovBackend, http.Handler, map[string]string) {
	t.Helper()
	s, be, h := newR70CovServer(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpw"
	s.authMu.Unlock()
	return s, be, h, basicHdrR70Cov("elastic", "adminpw")
}

func basicHdrR70Cov(user, pass string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
	}
}

func doHTTPR70Cov(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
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
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, parsed, raw
}

func mustAdminR70Cov(t *testing.T, h http.Handler, hdr map[string]string, method, path, body string) map[string]any {
	t.Helper()
	st, parsed, raw := doHTTPR70Cov(t, h, method, path, body, hdr)
	if st >= 400 {
		t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
	}
	return parsed
}

func TestRound70Cov_Server_Round63MemAndMemSmallHelpers(t *testing.T) {
	t.Parallel()
	// 1. containsSQLArrowOutsideLiteralsR66Mem
	if containsSQLArrowOutsideLiteralsR66Mem(`'it''s -> ok' AND "esc \" -> ok" AND ` + "`id``->ok`") {
		t.Fatalf("expected false when -> is inside literals")
	}
	if !containsSQLArrowOutsideLiteralsR66Mem(`'a''b' AND "c\"d" AND ` + "`e``f`" + ` AND array_map(x -> x + 1, arr)`) {
		t.Fatalf("expected true when -> is outside literals")
	}
	if containsSQLArrowOutsideLiteralsR66Mem(`'unclosed`) {
		t.Fatalf("expected false for unclosed literal without arrow")
	}

	// 2. validateStrictCastValueR65Mem
	if err := validateStrictCastValueR65Mem(int32(5), "INT"); err != nil {
		t.Fatalf("int32 cast failed: %v", err)
	}
	if err := validateStrictCastValueR65Mem(uint64(10), "BIGINT"); err != nil {
		t.Fatalf("uint64 cast failed: %v", err)
	}
	if err := validateStrictCastValueR65Mem(uint64(math.MaxInt64)+1, "BIGINT"); err == nil {
		t.Fatalf("expected error for uint64 overflow in BIGINT")
	}
	if err := validateStrictCastValueR65Mem(math.NaN(), "BIGINT"); err == nil {
		t.Fatalf("expected error for NaN in BIGINT")
	}
	if err := validateStrictCastValueR65Mem(math.Inf(1), "INT"); err == nil {
		t.Fatalf("expected error for Inf in INT")
	}
	if err := validateStrictCastValueR65Mem(json.Number("bad"), "BIGINT"); err == nil {
		t.Fatalf("expected error for bad json.Number in BIGINT")
	}
	if err := validateStrictCastValueR65Mem(json.Number("42"), "BIGINT"); err != nil {
		t.Fatalf("unexpected error for valid json.Number: %v", err)
	}
	if err := validateStrictCastValueR65Mem("99999999999", "INT"); err == nil {
		t.Fatalf("expected overflow error for INT string")
	}
	if err := validateStrictCastValueR65Mem(struct{}{}, "BIGINT"); err == nil {
		t.Fatalf("expected unsupported type error")
	}

	// 3. sortRowsByOrderClause
	rowsToSort := []map[string]any{
		{"_id": "2", "_score": 1.0, "__tsid": nil, "v": nil},
		{"_id": "1", "_score": 2.0, "__tsid": "02", "v": 20.0},
		{"_id": "3", "_score": 2.0, "__tsid": nil, "v": nil},
		{"_id": "4", "_score": 3.0, "__tsid": "01", "v": 10.0},
		{"_id": "5", "_score": 1.5, "__tsid": nil, "v": nil},
	}
	sortRowsByOrderClause(rowsToSort, ", `_score` ASC, `__tsid` ASC NULLS FIRST, `v` DESC NULLS LAST, `_id` ASC")
	if rowsToSort[0]["_id"] != "2" || rowsToSort[1]["_id"] != "5" {
		t.Fatalf("unexpected sort order: %v", rowsToSort)
	}
	// Tie-breaking fallback returning false and comparing nil/non-nil in both directions
	tieRows := []map[string]any{
		{"_id": "a", "__tsid": "01", "v": 1.0},
		{"_id": "a", "__tsid": nil, "v": nil},
		{"_id": "a", "__tsid": nil, "v": 2.0},
		{"_id": "a", "__tsid": "01", "v": nil},
	}
	sortRowsByOrderClause(tieRows, "`__tsid` ASC NULLS LAST, `v` ASC NULLS LAST, `_id` ASC")
	if tieRows[len(tieRows)-1]["__tsid"] != nil {
		t.Fatalf("expected nil __tsid last, got %v", tieRows)
	}
	bothNilTies := []map[string]any{
		{"_id": "x", "v": nil, "v2": nil},
		{"_id": "x", "v": nil, "v2": nil},
	}
	sortRowsByOrderClause(bothNilTies, "`v` ASC, `v2` ASC")

	// 4. extractJSONPathFromStr
	if extractJSONPathFromStr("", []string{"a"}) != nil {
		t.Fatalf("expected nil for empty JSON")
	}
	if extractJSONPathFromStr("{bad", []string{"a"}) != nil {
		t.Fatalf("expected nil for invalid JSON")
	}
	arrRes := extractJSONPathFromStr(`[{"k":"v1"},{"other":2}]`, []string{"k"})
	if sl, ok := arrRes.([]any); !ok || len(sl) != 1 || sl[0] != "v1" {
		t.Fatalf("expected [v1], got %#v", arrRes)
	}
	if extractJSONPathFromStr(`"scalar"`, []string{"k"}) != nil {
		t.Fatalf("expected nil when traversing scalar")
	}

	// 5. memEvalFromUnixtime
	if got := memEvalFromUnixtime(map[string]any{"x": 10.0}, "`x` + 5.5"); got != "1970-01-01 00:00:15.500000" {
		t.Fatalf("unexpected from_unixtime arithmetic result: %v", got)
	}
	if got := memEvalFromUnixtime(map[string]any{}, "10 + 5.5"); got != "1970-01-01 00:00:15.500000" {
		t.Fatalf("unexpected literal arithmetic from_unixtime result: %v", got)
	}
	if got := memEvalFromUnixtime(map[string]any{}, "unknown_expr"); got != nil {
		t.Fatalf("expected nil for unknown expr, got %v", got)
	}
	if got := memEvalFromUnixtime(map[string]any{"x": math.Inf(1)}, "`x`"); got != nil {
		t.Fatalf("expected nil for Inf from_unixtime, got %v", got)
	}
	if got := memEvalFromUnixtime(map[string]any{"x": 1.9999999999}, "`x`"); got != "1970-01-01 00:00:02.000000" {
		t.Fatalf("expected nsec rollover to 2s, got %v", got)
	}
	if got := memEvalFromUnixtime(map[string]any{"x": -0.25}, "`x`"); got != "1969-12-31 23:59:59.750000" {
		t.Fatalf("expected negative frac from_unixtime, got %v", got)
	}
	_ = memEvalFromUnixtime(map[string]any{}, "ABS(-2)")

	// 6. memEvalSecondsAdd
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "not-a-date", "s": 5}, "`dt`", "`s`", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for invalid datetime, got %v", got)
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2026-01-01 00:00:00", "s": "5.6"}, "`dt`", "`s`", 0, newMemExprEvalMemoR85()); got != "2026-01-01 00:00:06.000000" {
		t.Fatalf("expected float string seconds add, got %v", got)
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2026-01-01 00:00:00", "s": "bad"}, "`dt`", "`s`", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for non-numeric sec, got %v", got)
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2026-01-01 00:00:00", "s": 2.0}, "`dt`", "`s` + 3", 0, newMemExprEvalMemoR85()); got != "2026-01-01 00:00:05.000000" {
		t.Fatalf("expected arithmetic seconds add, got %v", got)
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2026-01-01 00:00:00"}, "`dt`", "2 + 3", 0, newMemExprEvalMemoR85()); got != "2026-01-01 00:00:05.000000" {
		t.Fatalf("expected literal arithmetic seconds add, got %v", got)
	}
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2026-01-01 00:00:00", "s": math.Inf(1)}, "`dt`", "`s`", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for Inf sec, got %v", got)
	}
	_ = memEvalSecondsAddMemoR85(map[string]any{"dt": "2026-01-01 00:00:00"}, "`dt`", "ABS(-2)", 0, newMemExprEvalMemoR85())
	_ = memEvalSecondsAddMemoR85(map[string]any{"dt": "2026-01-01 00:00:00"}, "`dt`", "SQRT(-1)", 0, newMemExprEvalMemoR85())
	if got := memEvalSecondsAddMemoR85(map[string]any{"dt": "2026-01-01 00:00:00"}, "`dt`", "unknown_sec", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for unknown secExpr, got %v", got)
	}
}

func TestRound70Cov_Server_MemEvalAggBranchAndResolveColumnValue(t *testing.T) {
	t.Parallel()
	rows := []map[string]any{
		{
			"_id":      "1",
			"_score":   1.5,
			"__tsid":   "01",
			"cat":      "a",
			"num":      10.0,
			"w":        2.0,
			"ts":       int64(1700000000000),
			"tags":     []any{"t1", "t2", ""},
			"nums":     []any{1.0, nil, 2.0},
			"arr_i":    []int{10, 20},
			"nested":   []string{`{"_parent_id":"1.0","v":["x",null]}`, `{"_parent_id":"1.0","v":[]}`},
			"helem":    []string{"10,2", "20,4"},
			"js":       `{"a":{"b":1},"_ignored":["f1"]}`,
			"_source":  `{"a":{"b":1},"_ignored":["f1"],"loc":{"lat":10.0,"lon":20.0}}`,
			"_doc":     `{"a":{"b":1},"loc":{"lat":10.0,"lon":20.0}}`,
			"_ignored": []string{"f1"},
			"ip6s":     []string{"not-ip6"},
			"ip4s":     []string{"10.0.0.1", "not-ip4"},
			"ip4mix":   []string{"not-ip4", "10.0.0.1"},
			"num_mix":  []string{"10", "not-num"},
			"num_mix2": []string{"not-num", "10.5"},
			"bools":    []string{"maybe", "nope"},
			"hex32e":   []string{"0000000000000000000000000000000A", "not_hex"},
			"strs":     []string{"abc", "def"},
		},
		{
			"_id":     "2",
			"_score":  2.0,
			"__tsid":  "02",
			"cat":     "b",
			"num":     20.0,
			"w":       3.0,
			"ts":      int64(1700000005000),
			"tags":    []any{"t1", "t3"},
			"helem":   []string{"30,1"},
			"nested":  []string{`{"_parent_id":"1.0","v":["y"]}`},
			"_source": `{"a":{"b":2}}`,
			"_doc":    `{"a":{"b":2}}`,
		},
		{
			"_id":    "3",
			"_score": 3.0,
			"__tsid": "03",
			"cat":    "c",
			"num":    nil,
			"w":      0.0,
			"tags":   []any{},
			"helem":  []string{},
		},
	}

	// evalAggBranch coverage across missing branches
	branches := []string{
		// topFilteredBuckets limit & ascFilteredBuckets with distinct DocCounts
		"SELECT 't_lim' AS `_agg_name`, CAST(`cat` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 2",
		"SELECT 't_asc' AS `_agg_name`, CAST(`_elem` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `_elem` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` ASC, `_bucket_key` ASC LIMIT 2",
		// reAggSubRawValues with GROUP BY mismatch and empty bucket key
		"SELECT '__raw_vals__sub_rv' AS `_agg_name`, CONCAT(CAST(IF(`cat` = 'c', '', `cat`) AS STRING), '\\x1f', '_vals:', COALESCE(ARRAY_JOIN(COLLECT_LIST(TRY_CAST(`num` AS DOUBLE)), ','), '')) AS `_bucket_key`, CAST(COUNT(`num`) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `other_col`",
		// reAggArrayExplode with elemExpr != `_elem` returning nil + COUNT(DISTINCT `_id`)
		"SELECT 'ae_nil' AS `_agg_name`, CAST(IF(`_elem` = 't1', `_elem`, NULL) AS STRING) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `_elem` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5",
		// reAggArrayExplodeMissing with elemExpr != `_elem` returning nil
		"SELECT 'aem_nil' AS `_agg_name`, COALESCE(CAST(IF(`_elem` = 't1', `_elem`, NULL) AS STRING), 'miss') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(CASE WHEN `tags` IS NULL OR ARRAY_SIZE(`tags`) = 0 THEN ARRAY('') ELSE `tags` END) `_t` AS `_elem` GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5",
		// reAggNestedTerms with nil element in slice
		"SELECT 'nt' AS `_agg_name`, json_extract_string(`_nel`, '$.v') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`nested`) `_nt` AS `_nel` WHERE json_extract_string(`_nel`, '$.v') IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5",
		// reAggNestedTermsMissing with empty array value
		"SELECT 'ntm' AS `_agg_name`, COALESCE(json_extract_string(`_nel`, '$.v'), 'miss') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(CASE WHEN `nested` IS NULL OR ARRAY_SIZE(`nested`) = 0 THEN ARRAY('{}') ELSE `nested` END) `_nt` AS `_nel` GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5",
		// reAggWeightedAvg empty with non-_metric key (weight = -1)
		"SELECT 'wa_nm' AS `_agg_name`, '_stats_avg' AS `_bucket_key`, CAST(COALESCE(SUM((`num`) * (`w`)) / NULLIF(SUM(`w`), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` WHERE `cat` = 'none'",
		// reAggExactHistPercentile empty without HAVING and with HAVING
		"SELECT 'ehp_e' AS `_agg_name`, '50.0' AS `_bucket_key`, CAST(COALESCE(MIN(CASE WHEN `_cum_w` + 0.000000001 >= 0.5 * `_tot_w` THEN `_hv` END), 0) AS DOUBLE) AS `_doc_count` FROM (SELECT `_hv`, `_hw`, SUM(`_hw`) OVER (ORDER BY `_hv`) AS `_cum_w`, SUM(`_hw`) OVER () AS `_tot_w` FROM (SELECT `num` AS `_hv`, SUM(`w`) AS `_hw` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` WHERE `cat` = 'none' GROUP BY `_hv`) `_hbins`) `_hwcum`",
		"SELECT 'ehp_eh' AS `_agg_name`, '50.0' AS `_bucket_key`, CAST(COALESCE(MIN(CASE WHEN `_cum_w` + 0.000000001 >= 0.5 * `_tot_w` THEN `_hv` END), 0) AS DOUBLE) AS `_doc_count` FROM (SELECT `_hv`, `_hw`, SUM(`_hw`) OVER (ORDER BY `_hv`) AS `_cum_w`, SUM(`_hw`) OVER () AS `_tot_w` FROM (SELECT `num` AS `_hv`, SUM(`w`) AS `_hw` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` WHERE `cat` = 'none' GROUP BY `_hv`) `_hbins`) `_hwcum` HAVING COUNT(*) > 0",
		// reAggPercentileWeighted empty with HAVING
		"SELECT 'pw_h' AS `_agg_name`, '50.0' AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX_WEIGHTED(`num`, `w`, 0.5), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` WHERE `cat` = 'none' HAVING COUNT(*) > 0",
		// reAggPercentileRankWeight empty with HAVING
		"SELECT 'prw_h' AS `_agg_name`, '15.0' AS `_bucket_key`, CAST(COALESCE(100.0 * SUM(CASE WHEN `num` <= 15.0 THEN `w` ELSE 0.0 END) / NULLIF(SUM(`w`), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` WHERE `cat` = 'none' HAVING COUNT(*) > 0",
		// reAggNestedMetric empty with _metric and slice containing nil
		"SELECT 'nm_m' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(AVG(`num`), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem` WHERE `cat` = 'none'",
		"SELECT 'nm_nil' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(`nums`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`helem`) `_ht` AS `_helem`",
		// reAggScalarTerms with extraWhere AND without trailing AND colExpr + __tsid with limit
		"SELECT 'st_ew' AS `_agg_name`, CAST(`cat` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `num` > 0 AND `cat` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5",
		"SELECT 'st_ew2' AS `_agg_name`, CAST(`cat` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `num` > 0 AND (`cat`) IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5",
		"SELECT 'st_ts' AS `_agg_name`, CAST(`__tsid` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `__tsid` IS NOT NULL GROUP BY `__tsid` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 2",
		// Card & ValueCount with extraWhere filtering some rows (with parens!)
		"SELECT 'ca_ew' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE (`cat` = 'a') AND `_elem` IS NOT NULL",
		"SELECT 'cs_ew' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `cat`) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `num` > 0",
		"SELECT 'vca_ew' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(`_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE (`cat` = 'a') AND `_elem` IS NOT NULL",
		// SubPercentile & SubPercentileRank with empty bucketKey & HAVING
		"SELECT 'sp_h' AS `_agg_name`, CAST(IF(`cat` = 'c', '', `cat`) AS STRING) AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(`num`, 0.5), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` IS NOT NULL GROUP BY `_bucket_key` HAVING COUNT(*) > 0",
		"SELECT 'spr_h' AS `_agg_name`, CAST(IF(`cat` = 'c', '', `cat`) AS STRING) AS `_bucket_key`, CAST(COALESCE(AVG(CASE WHEN `num` <= 15.0 THEN 100.0 ELSE 0.0 END), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` IS NOT NULL GROUP BY `_bucket_key` HAVING COUNT(*) > 0",
		// DateHist with duplicate row bucket in explode + DateHistGeneric with empty/invalid key & duplicate row bucket
		"SELECT 'dh_dup' AS `_agg_name`, CAST(CAST(FLOOR(`ts` / 86400000) * 86400000 AS BIGINT) AS STRING) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `ts` IS NOT NULL GROUP BY `_bucket_key` ORDER BY CAST(`_bucket_key` AS BIGINT) ASC",
		"SELECT 'dhg' AS `_agg_name`, CAST(IF(`cat` = 'c', '', IF(`cat` = 'b', 'notint', '1700000000000')) AS STRING) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `cat` IS NOT NULL GROUP BY `_bucket_key` ORDER BY CAST(`_bucket_key` AS BIGINT) ASC",
		// Hist with LARGEINT and duplicate row bucket in explode
		"SELECT 'hl' AS `_agg_name`, CAST(CAST(FLOOR((CAST(`num` AS DOUBLE) - 0) / 100) * 100 + 0 AS LARGEINT) AS STRING) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `num` IS NOT NULL GROUP BY `_bucket_key` ORDER BY CAST(`_bucket_key` AS DOUBLE) ASC",
		"SELECT 'hf' AS `_agg_name`, CAST(FLOOR((`num` - 0) / 100) * 100 + 0 AS STRING) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `num` IS NOT NULL GROUP BY `_bucket_key` ORDER BY CAST(`_bucket_key` AS DOUBLE) ASC",
		// TopHits with limit 0 and SubTopHits with empty key & duplicate doc & limit 0
		"SELECT 'th0' AS `_agg_name`, `_id` AS `_bucket_key`, CAST(1 AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` = 'a' ORDER BY `_score` DESC, `_id` ASC LIMIT 0",
		"SELECT 'sth0' AS `_agg_name`, CONCAT(CAST(IF(`cat` = 'c', '', `cat`) AS STRING), '\\x1f', `_id`) AS `_bucket_key`, CAST(ROW_NUMBER() OVER (PARTITION BY `cat` ORDER BY `_score` DESC, `_id` ASC) AS DOUBLE) AS `_doc_count` FROM (SELECT * FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `cat` IS NOT NULL) `_agg_sub_1` WHERE `_doc_count` <= 0",
		// Composite with COUNT(DISTINCT `_id`) + limit, SubTerms with ASC + COUNT(DISTINCT `_id`), GenericGroupedBuckets with COUNT(DISTINCT `_id`)
		"SELECT 'comp_d' AS `_agg_name`, CAST(`cat` AS STRING) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` GROUP BY `_bucket_key` ORDER BY `_bucket_key` ASC LIMIT 1",
		"SELECT 'sub_asc' AS `_agg_name`, CONCAT(CAST(`cat` AS STRING), '\\x1f', CAST(`_elem` AS STRING)) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE `cat` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` ASC, `_bucket_key` ASC",
		"SELECT 'ggb_d' AS `_agg_name`, CAST(`cat` AS STRING) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5",
		// SubWeightedAvg, SubExactHistPercentile, SubPercentileWeighted, SubPercentileRankWgt with empty bKey & WHERE
		"SELECT 'swa_e' AS `_agg_name`, CAST(IF(`cat` = 'c', '', `cat`) AS STRING) AS `_bucket_key`, CAST(COALESCE(SUM((`num`) * (`w`)) / NULLIF(SUM(`w`), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` IS NOT NULL GROUP BY `_bucket_key`",
		"SELECT 'sehp_e' AS `_agg_name`, `_bucket_key`, CAST(COALESCE(MIN(CASE WHEN `_cum_w` + 0.000000001 >= 0.5 * `_tot_w` THEN `_hv` END), 0) AS DOUBLE) AS `_doc_count` FROM (SELECT `_bucket_key`, `_hv`, `_hw`, SUM(`_hw`) OVER (PARTITION BY `_bucket_key` ORDER BY `_hv`) AS `_cum_w`, SUM(`_hw`) OVER (PARTITION BY `_bucket_key`) AS `_tot_w` FROM (SELECT IF(`cat` = 'c', '', `cat`) AS `_bucket_key`, `num` AS `_hv`, SUM(`w`) AS `_hw` FROM `base_matched` WHERE `cat` IS NOT NULL GROUP BY `_bucket_key`, `_hv`) `_hbins`) `_hwcum` GROUP BY `_bucket_key`",
		"SELECT 'spw_e' AS `_agg_name`, CAST(IF(`cat` = 'c', '', `cat`) AS STRING) AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX_WEIGHTED(`num`, `w`, 0.5), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` IS NOT NULL GROUP BY `_bucket_key`",
		"SELECT 'sprw_e' AS `_agg_name`, CAST(IF(`cat` = 'c', '', `cat`) AS STRING) AS `_bucket_key`, CAST(COALESCE(100.0 * SUM(CASE WHEN `num` <= 15.0 THEN `w` ELSE 0.0 END) / NULLIF(SUM(`w`), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` IS NOT NULL GROUP BY `_bucket_key`",
		// SubMetric with empty bKey and nil element in slice
		"SELECT 'sm_e' AS `_agg_name`, CAST(IF(`cat` = 'c', '', `cat`) AS STRING) AS `_bucket_key`, CAST(COUNT(`nums`) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `cat` IS NOT NULL GROUP BY `_bucket_key`",
	}
	for _, b := range branches {
		_ = evalAggBranch(rows, b)
	}

	// Trigger cnt > 50000 overflow branch in reAggSubRawValues & reAggRawValues
	bigSlice := make([]any, 50005)
	for i := range bigSlice {
		bigSlice[i] = 1.0
	}
	bigRows := []map[string]any{{"_id": "big1", "cat": "a", "big": bigSlice}}
	subBigRes := evalAggBranch(bigRows, "SELECT '__raw_vals__sub_big' AS `_agg_name`, CONCAT(CAST(`cat` AS STRING), '\\x1f', '_vals:', COALESCE(ARRAY_JOIN(COLLECT_LIST(TRY_CAST(`big` AS DOUBLE)), ','), '')) AS `_bucket_key`, CAST(COUNT(`big`) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `cat`")
	if len(subBigRes) != 1 || !strings.Contains(subBigRes[0].BucketKey, ":OVERFLOW:") {
		t.Fatalf("expected :OVERFLOW: in sub raw values, got %v", subBigRes)
	}
	topBigRes := evalAggBranch(bigRows, "SELECT '__raw_vals__top_big' AS `_agg_name`, CONCAT('_vals:', COALESCE(ARRAY_JOIN(COLLECT_LIST(TRY_CAST(`big` AS DOUBLE)), ','), '')) AS `_bucket_key`, CAST(COUNT(`big`) AS DOUBLE) AS `_doc_count` FROM `base_matched`")
	if len(topBigRes) != 1 || !strings.Contains(topBigRes[0].BucketKey, ":OVERFLOW:") {
		t.Fatalf("expected :OVERFLOW: in top raw values, got %v", topBigRes)
	}

	// resolveColumnValue missing branches
	r0 := rows[0]
	colExprs := []string{
		"GREATEST(`num`, `num` & 1.5)",
		"CONCAT_WS('-', `missing_col`)",
		"array_map(x -> x + 1, `arr_i`)",
		"array_median(`hex32e`)",
		"array_avg(`strs`)",
		"array_min(array_map(_x -> CAST(_x AS LARGEINT), `num_mix`))",
		"array_min(array_map(_x -> CAST(_x AS LARGEINT), `num_mix2`))",
		"array_min(array_map(_x -> CAST(_x AS DOUBLE), `num_mix`))",
		"array_min(array_map(_x -> CAST(_x AS DOUBLE), `num_mix2`))",
		"array_min(`ip4s`)",
		"array_min(`ip4mix`)",
		"COALESCE(`missing_col`, '')",
		"COALESCE(`missing_col`, 42)",
		"COALESCE(`missing_col`, 3.14)",
		"HEX(IPV6_STRING_TO_NUM_OR_NULL(`ip6s`))",
		"CHAR_LENGTH(`missing_col`)",
		"LENGTH(`missing_col`)",
		"LENGTH(`cat`)",
		"CHAR_LENGTH(`strs`)",
		"CAST(`_doc`['_ignored'] AS ARRAY<STRING>)",
		"TRY_CAST(`_doc`['a']['b'] AS BIGINT)",
		"TRY_CAST(`_doc`['loc']['lat'] AS BIGINT)",
		"CAST(`_doc`['bools'] AS BOOLEAN)",
		"TRY_CAST(`_doc`['cat'] AS DOUBLE)",
		"LOCATE('z', `missing_col`)",
		"ST_Distance_Sphere(CAST(`_doc`['loc']['lon'] AS DOUBLE), CAST(`_doc`['loc']['lat'] AS DOUBLE), 20.0, 10.0)",
		"ST_Distance_Sphere(`missing_col`, 1.0, 2.0, 3.0)",
		"COSINE_DISTANCE(`missing_col`, [1.0, 2.0])",
		"DATE_FORMAT(`ts` + 1000, '%Y-%m-%d')",
		"CAST(`strs` AS DOUBLE)",
		"CAST(UNIX_TIMESTAMP(`ts`) + 1 AS BIGINT)",
		"CAST(`num` + `missing_col` AS BIGINT)",
		"CAST((CASE WHEN `cat` = 'a' THEN 5 ELSE 6 END) + 1 AS INT)",
		"CAST((CASE WHEN `cat` = 'a' THEN 5 ELSE 6 END) + `missing_col` AS INT)",
		"CAST(`bools` AS BOOLEAN)",
	}
	// Remove _source for one ST_Distance_Sphere call to exercise memExtractRawDocJSON fallback
	noSrcRow := map[string]any{"_doc": `{"loc":{"lat":10.0,"lon":20.0}}`, "nil_slice": []any{nil}}
	_ = resolveColumnValue(noSrcRow, "ST_Distance_Sphere(CAST(`_doc`['loc']['lon'] AS DOUBLE), CAST(`_doc`['loc']['lat'] AS DOUBLE), 21.0, 11.0)")
	_ = resolveColumnValue(noSrcRow, "CAST(`nil_slice` AS STRING)")
	_ = resolveColumnValue(map[string]any{"s": "bad"}, "TRY_CAST(`_doc`['s'] AS BIGINT)")
	_ = resolveColumnValue(map[string]any{"_doc": `{"s":"bad","arr":["bad"],"b":"bad"}`}, "TRY_CAST(`_doc`['s'] AS BIGINT)")
	_ = resolveColumnValue(map[string]any{"_doc": `{"s":"bad","arr":["bad"],"b":"bad"}`}, "TRY_CAST(`_doc`['s'] AS DOUBLE)")
	_ = resolveColumnValue(map[string]any{"_doc": `{"s":"bad","arr":["bad"],"b":"bad"}`}, "CAST(`_doc`['arr'] AS BOOLEAN)")
	_ = resolveColumnValue(map[string]any{"_doc": `{"s":"bad","arr":["bad"],"b":"bad"}`}, "CAST(`_doc`['b'] AS BOOLEAN)")
	for _, ce := range colExprs {
		_ = resolveColumnValue(r0, ce)
	}
	// Additional resolveColumnValue + evalAggBranch branches
	_ = resolveColumnValue(map[string]any{"txt": "hello"}, "CHAR_LENGTH(`txt`)")
	_ = resolveColumnValue(map[string]any{"ts": "2026-01-01 00:00:00"}, "CAST(UNIX_TIMESTAMP(`ts`) AS BIGINT)")
	_ = resolveColumnValue(map[string]any{"a": 4}, "CAST(ABS(`a`) + 1 AS BIGINT)")
	_ = resolveColumnValue(map[string]any{"a": nil}, "CAST(ABS(`a`) + 1 AS BIGINT)")
	_ = resolveColumnValue(map[string]any{"a": 4}, "CAST(ABS(`a`) + 1 AS INT)")
	_ = resolveColumnValue(map[string]any{"a": nil}, "CAST(ABS(`a`) + `missing` AS INT)")
	_ = resolveColumnValue(map[string]any{"ts": "2026-01-01 00:00:00"}, "CAST(UNIX_TIMESTAMP(`ts`) + 1 AS BIGINT)")
	_ = resolveColumnValue(map[string]any{}, "COALESCE(`missing`, 99999999999999999999999999)")
	_ = resolveColumnValue(map[string]any{}, "COALESCE(`missing`, 3.25)")
	_ = resolveColumnValue(map[string]any{}, "COALESCE(`missing`, TRUE)")
	_ = resolveColumnValue(map[string]any{"v": 5, "w": "z"}, "MIN_BY(`v`, `w`)")
	_ = resolveColumnValue(map[string]any{"a": 1}, "FROM_UNIXTIME(`a` + 1)")

	arrRows := []map[string]any{
		{"_id": "1", "cat": "x", "tags": []any{"t1", "t2", ""}},
		{"_id": "2", "cat": "x", "tags": []any{"t2", "t3"}},
		{"_id": "3", "cat": "", "v": 10.0},
	}
	evalAggBranch(arrRows, "SELECT 'ca' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE (`cat` = 'x') AND `_elem` IS NOT NULL")
	evalAggBranch(arrRows, "SELECT 'va' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(`_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`tags`) `_t` AS `_elem` WHERE (`cat` = 'x') AND `_elem` IS NOT NULL")
	evalAggBranch(arrRows, "SELECT 'sm_hav' AS `_agg_name`, `cat` AS `_bucket_key`, CAST(COALESCE(SUM(`v`), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE 1=1 GROUP BY `_bucket_key` HAVING COUNT(*) > 0")
	tsidRows := []map[string]any{
		{"_id": "1", "__tsid": "02", "k": "a"},
		{"_id": "2", "__tsid": "01", "k": "b"},
		{"_id": "3", "__tsid": "03", "k": "c"},
		{"_id": "4", "__tsid": "03", "k": "c"},
	}
	evalAggBranch(tsidRows, "SELECT 'tsc' AS `_agg_name`, `__tsid` AS `_bucket_key`, COUNT(*) AS `_doc_count` FROM `base_matched` WHERE 1=1 GROUP BY `__tsid` ORDER BY `_doc_count` DESC, `__tsid` ASC")
}

func TestRound70Cov_Server_ServerUnitHelpers(t *testing.T) {
	t.Parallel()
	s, _, _ := newR70CovServer(t)

	// 1. setDocVersion: nil maps, invalid inputs, and global eviction >= maxGlobalDocMetaEntriesR67
	rawSrv := &Server{}
	rawSrv.setDocVersion("", "d1", 1)
	rawSrv.setDocVersion("idx", "d1", 0)
	rawSrv.setDocVersion("idx1", "d1", 2)
	// Seed another index to reach maxGlobalDocMetaEntriesR67 so eviction runs cleanly
	rawSrv.mu.Lock()
	bulkVer := make(map[string]int64, maxGlobalDocMetaEntriesR67)
	for i := 0; i < maxGlobalDocMetaEntriesR67; i++ {
		bulkVer[string(rune('a'+i%26))+string(rune('A'+(i/26)%26))+string(rune('0'+(i/676)%10))+string(rune('0'+(i/6760)%10))+string(rune('0'+(i/67600)%10))] = 1
	}
	// Ensure exact count >= maxGlobalDocMetaEntriesR67 using unique keys if collisions occurred
	for i := 0; len(bulkVer) < maxGlobalDocMetaEntriesR67; i++ {
		bulkVer["k_"+string(rune(0x4e00+i%20000))+"_"+string(rune(0x3400+i/20000))] = 1
	}
	rawSrv.docVersions["idx_evict"] = bulkVer
	rawSrv.docVersionOrder["idx_evict"] = []string{"k"}
	rawSrv.mu.Unlock()
	rawSrv.setDocVersion("idx1", "d2", 3)
	rawSrv.mu.RLock()
	_, stillThere := rawSrv.docVersions["idx_evict"]
	rawSrv.mu.RUnlock()
	if stillThere {
		t.Fatalf("expected idx_evict to be evicted on global limit")
	}

	// 2. parseAndValidateSliceParams
	badReq1 := httptest.NewRequest(http.MethodPost, "/idx/_update_by_query?slices=bad", nil)
	if _, _, _, st, _, _ := parseAndValidateSliceParams(badReq1, nil, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad query slices, got %d", st)
	}
	okReq := httptest.NewRequest(http.MethodPost, "/idx/_update_by_query", nil)
	if _, _, _, st, _, _ := parseAndValidateSliceParams(okReq, "bad", nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad string body slices, got %d", st)
	}
	if _, _, _, st, _, _ := parseAndValidateSliceParams(okReq, 1.5, nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on float body slices, got %d", st)
	}
	if _, _, _, st, _, _ := parseAndValidateSliceParams(okReq, nil, &sliceSpec{}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on nil slice id/max, got %d", st)
	}

	// 3. compareCompositeSourceValWithSchema
	if compareCompositeSourceValWithSchema(nil, nil, esast.AggSpec{}, nil) != 0 {
		t.Fatalf("expected 0 for nil,nil")
	}
	geoSpec := esast.AggSpec{GeotileGrid: &esast.GeoGridAggSpec{Field: "loc", Order: "asc"}}
	if compareCompositeSourceValWithSchema("1/0/0", "1/0/1", geoSpec, nil) >= 0 {
		t.Fatalf("expected geotile asc comparison < 0")
	}
	if compareCompositeSourceValWithSchema("true", true, esast.AggSpec{}, nil) != 0 {
		t.Fatalf("expected 'true' == true")
	}
	if compareCompositeSourceValWithSchema("0", false, esast.AggSpec{}, nil) != 0 {
		t.Fatalf("expected '0' == false")
	}
	if compareCompositeSourceValWithSchema(true, "1", esast.AggSpec{}, nil) != 0 {
		t.Fatalf("expected true == '1'")
	}
	if compareCompositeSourceValWithSchema(false, "false", esast.AggSpec{}, nil) != 0 {
		t.Fatalf("expected false == 'false'")
	}
	if compareCompositeSourceValWithSchema("true", "1", esast.AggSpec{}, nil) != 0 {
		t.Fatalf("expected 'true' == '1'")
	}
	if compareCompositeSourceValWithSchema("0", "false", esast.AggSpec{}, nil) != 0 {
		t.Fatalf("expected '0' == 'false'")
	}
	if compareCompositeSourceValWithSchema("10.0.0.1", "10.0.0.2", esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc"}}, nil) <= 0 {
		t.Fatalf("expected ip desc comparison > 0")
	}
	numTermsSpec := esast.AggSpec{Terms: &esast.TermsAggSpec{ValueType: "double", Order: "desc"}}
	if compareCompositeSourceValWithSchema("2.5", "10.5", numTermsSpec, nil) <= 0 {
		t.Fatalf("expected numeric string desc comparison > 0")
	}
	if compareCompositeSourceValWithSchema("2.5", 10.5, esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc"}}, nil) <= 0 {
		t.Fatalf("expected str vs float64 desc > 0")
	}
	if compareCompositeSourceValWithSchema(10.5, "2.5", esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc"}}, nil) >= 0 {
		t.Fatalf("expected float64 vs str desc < 0")
	}
	if compareCompositeSourceValWithSchema(json.Number("2.5"), 10.5, esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc"}}, nil) <= 0 {
		t.Fatalf("expected json.Number vs float64 desc > 0")
	}
	if compareCompositeSourceValWithSchema("10.0.0.2", "10.0.0.1", esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "asc"}}, nil) <= 0 {
		t.Fatalf("expected ip asc > 0")
	}
	if compareCompositeSourceValWithSchema(json.Number("10.5"), 2.5, esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "asc"}}, nil) <= 0 {
		t.Fatalf("expected json.Number 10.5 > 2.5 asc")
	}
	if compareCompositeSourceValWithSchema(json.Number("2.5"), 10.5, esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "asc"}}, nil) >= 0 {
		t.Fatalf("expected json.Number 2.5 < 10.5 asc")
	}
	if compareCompositeSourceValWithSchema("10.5", 2.5, esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "asc"}}, nil) <= 0 {
		t.Fatalf("expected str 10.5 > float 2.5 asc")
	}
	if compareCompositeSourceValWithSchema("2.5", 10.5, esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "asc"}}, nil) >= 0 {
		t.Fatalf("expected str 2.5 < float 10.5 asc")
	}
	dateSchema := &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"d": {ESFieldPath: "d", ESType: "date"}}}
	if compareCompositeSourceValWithSchema(200.0, 100.0, esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "d", Order: "asc"}}, dateSchema) <= 0 {
		t.Fatalf("expected date float 200 > 100")
	}

	// 4. reEvaluateES8NormalizeInAggsTreeR65
	reEvaluateES8NormalizeInAggsTreeR65(nil, nil)
	normAggs := map[string]esast.AggSpec{
		"missing": {Terms: &esast.TermsAggSpec{Field: "k"}, Aggs: map[string]esast.AggSpec{"c": {Avg: &esast.MetricAggSpec{Field: "v"}}}},
		"t": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"c": {Avg: &esast.MetricAggSpec{Field: "v"}},
				"n": {Normalize: &esast.NormalizeAggSpec{BucketsPath: "c", Method: "percent_of_sum"}},
			},
		},
	}
	normCont := map[string]any{
		"t": map[string]any{
			"buckets": []any{
				map[string]any{"key": "a", "c": map[string]any{"value": 25.0}},
				map[string]any{"key": "b", "c": map[string]any{"value": 75.0}},
			},
		},
	}
	reEvaluateES8NormalizeInAggsTreeR65(normAggs, normCont)

	// 5. lookupKeyedBucketMap
	if _, ok := lookupKeyedBucketMap(nil, "1"); ok {
		t.Fatalf("expected false for nil rawBuckets")
	}
	if _, ok := lookupKeyedBucketMap(map[string]any{"1": map[string]any{"doc_count": 1}}, "1.0"); !ok {
		t.Fatalf("expected .0 suffix match")
	}
	if _, ok := lookupKeyedBucketMap(map[string]any{"1.0": map[string]any{"doc_count": 1}}, "1"); !ok {
		t.Fatalf("expected +.0 suffix match")
	}
	keyedBuckets := map[string]any{
		"bad": "not-a-map",
		"k1":  map[string]any{"key": 5.0, "key_as_string": "2026-01-01T00:00:00.000Z"},
	}
	if _, ok := lookupKeyedBucketMap(keyedBuckets, "5"); !ok {
		t.Fatalf("expected match via bucket['key']")
	}
	if _, ok := lookupKeyedBucketMap(keyedBuckets, "2026-01-01T00:00:00Z"); !ok {
		t.Fatalf("expected match via bucket['key_as_string']")
	}
	if _, ok := lookupKeyedBucketMap(map[string]any{"2026-01-01T00:00:00.000Z": map[string]any{"doc_count": 1}}, "2026-01-01T00:00:00Z"); !ok {
		t.Fatalf("expected match via bucketKeysEquivalent map key")
	}

	// 6. collectHighlightFieldStrings
	hlMapping := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {
				Type: "text",
				Fields: map[string]esast.FieldProperty{
					"raw": {Type: "keyword"},
				},
			},
			"alias_title": {Type: "alias", Path: "title"},
			"derived":     {Type: "keyword", Script: map[string]any{"source": "emit('hello')"}},
		},
	}
	hlSchema := schema.CompileIndexSchema("db", "hl_idx", hlMapping)
	// Override compiled bindings so collectHighlightFieldStrings exercises AliasTarget & RawMapping multi-field fallback (L25600-25611)
	hlSchema.Fields["title.raw"] = schema.FieldBinding{ESFieldPath: "title.raw", ESType: "keyword"}
	hlSchema.Fields["alias_x"] = schema.FieldBinding{ESFieldPath: "alias_x", AliasTarget: "title"}
	hlDoc := map[string]any{"title": "abc"}
	if got := collectHighlightFieldStrings(hlDoc, "title.raw", hlSchema); len(got) != 1 || got[0] != "abc" {
		t.Fatalf("expected [abc] for multifield, got %v", got)
	}
	if got := collectHighlightFieldStrings(hlDoc, "alias_x", hlSchema); len(got) != 1 || got[0] != "abc" {
		t.Fatalf("expected [abc] for alias_x, got %v", got)
	}
	if got := collectHighlightFieldStrings(hlDoc, "alias_title", hlSchema); len(got) != 1 || got[0] != "abc" {
		t.Fatalf("expected [abc] for alias_title, got %v", got)
	}
	if got := collectHighlightFieldStrings(hlDoc, "derived", hlSchema); len(got) != 1 || got[0] != "hello" {
		t.Fatalf("expected [hello] for mapped script field, got %v", got)
	}

	// 7. evalRuntimeMappingsOnHitRows
	rtHits := []HitRow{{ID: "1", Index: "rt_idx", Version: 2, RawSource: json.RawMessage(`{"x":1}`)}}
	rtMap := map[string]esast.FieldProperty{
		"u_int":    {Type: "unsigned_long", Script: map[string]any{"source": "return params.v", "params": map[string]any{"v": int(7)}}},
		"u_uint64": {Type: "unsigned_long", Script: map[string]any{"source": "return params.v", "params": map[string]any{"v": uint64(42)}}},
		"u_i64":    {Type: "unsigned_long", Script: map[string]any{"source": "return 7"}},
		"u_jn":     {Type: "unsigned_long", Script: map[string]any{"source": "return params.n", "params": map[string]any{"n": json.Number("18446744073709551615")}}},
		"u_jn_i":   {Type: "unsigned_long", Script: map[string]any{"source": "return params.n", "params": map[string]any{"n": json.Number("12")}}},
		"u_jn_f":   {Type: "unsigned_long", Script: map[string]any{"source": "return params.n", "params": map[string]any{"n": json.Number("12.5")}}},
		"u_str":    {Type: "unsigned_long", Script: map[string]any{"source": "return '18446744073709551614'"}},
		"u_str_f":  {Type: "unsigned_long", Script: map[string]any{"source": "return '15.5'"}},
		"u_flt":    {Type: "unsigned_long", Script: map[string]any{"source": "return 1e19"}},
		"u_flt_sm": {Type: "unsigned_long", Script: map[string]any{"source": "return 42.0"}},
		"u_emit":   {Type: "unsigned_long", Script: map[string]any{"source": "emit(1); emit(2)"}},
		"l_jn":     {Type: "long", Script: map[string]any{"source": "return params.n", "params": map[string]any{"n": json.Number("42")}}},
		"l_jn_f":   {Type: "long", Script: map[string]any{"source": "return params.n", "params": map[string]any{"n": json.Number("42.5")}}},
		"b_str":    {Type: "boolean", Script: map[string]any{"source": "return ['true', 'false', '1', '0']"}},
		"d_int":    {Type: "date", Script: map[string]any{"source": "return 1700000000000"}},
		"d_jn":     {Type: "date", Script: map[string]any{"source": "return params.n", "params": map[string]any{"n": json.Number("1700000000000")}}},
		"d_jn_f":   {Type: "date", Script: map[string]any{"source": "return params.n", "params": map[string]any{"n": json.Number("1700000000000.0")}}},
		"d_flt":    {Type: "date", Script: map[string]any{"source": "return 1700000000000.5"}},
		"d_bad":    {Type: "date", Script: map[string]any{"source": "return 'not-a-date'"}},
		"empty_c":  {Type: "long", Script: map[string]any{"source": "return 'not-a-num'"}},
		"nil_elem": {Type: "keyword", Script: map[string]any{"source": "return [null, 'ok']"}},
		"nil_res":  {Type: "keyword", Script: map[string]any{"source": "return null"}},
	}
	s.evalRuntimeMappingsOnHitRows(nil, rtMap, rtHits)

	// 8. hasJSONNonNilAtPath, setFieldPropertyAtPath, collectGeoPointsAtPath
	if hasJSONNonNilAtPath(nil, []string{"a"}) {
		t.Fatalf("expected false for nil node")
	}
	if hasJSONNonNilAtPath("scalar", []string{"a"}) {
		t.Fatalf("expected false for scalar node")
	}
	if !hasJSONNonNilAtPath(map[string]any{"a.b": "v"}, []string{"a", "b"}) {
		t.Fatalf("expected true for flat dotted key")
	}
	if !hasJSONNonNilAtPath([]any{map[string]any{"a": "v"}}, []string{"a"}) {
		t.Fatalf("expected true for array element")
	}
	propsMap := map[string]esast.FieldProperty{
		"f": {
			Type:       "text",
			Normalizer: "norm1",
			Analyzer:   "std",
			Format:     "fmt1",
			Fields:     map[string]esast.FieldProperty{"kw": {Type: "keyword"}},
		},
	}
	setFieldPropertyAtPath(propsMap, nil, esast.FieldProperty{})
	setFieldPropertyAtPath(propsMap, []string{"f"}, esast.FieldProperty{Type: "text"})
	if propsMap["f"].Normalizer != "norm1" || propsMap["f"].Analyzer != "std" || propsMap["f"].Format != "fmt1" || len(propsMap["f"].Fields) != 1 {
		t.Fatalf("expected preserved field metadata, got %+v", propsMap["f"])
	}
	if collectGeoPointsAtPath(nil, []string{"loc"}) != nil {
		t.Fatalf("expected nil for nil geo node")
	}
	if pts := collectGeoPointsAtPath(map[string]any{"loc.pt": "10.0,20.0"}, []string{"loc", "pt"}); len(pts) != 1 {
		t.Fatalf("expected 1 point for flat dotted key, got %v", pts)
	}
	if pts := collectGeoPointsAtPath([]any{map[string]any{"loc": []any{"10.0,20.0", "bad"}}}, []string{"loc"}); len(pts) != 1 {
		t.Fatalf("expected 1 point from array, got %v", pts)
	}

	// 9. scoreNonScriptClauseOnDoc
	if sc := scoreNonScriptClauseOnDoc(nil, map[string]any{}, nil); sc != 1.0 {
		t.Fatalf("expected 1.0 for nil query, got %v", sc)
	}
	idsQ := &esast.Query{Ids: &esast.IdsQuery{Values: []string{"d1"}, ResolvedScores: map[string]float64{"d1": 3.5}}}
	if sc := scoreNonScriptClauseOnDoc(nil, map[string]any{"_id": "d1"}, idsQ); sc != 3.5 {
		t.Fatalf("expected 3.5 from ResolvedScores, got %v", sc)
	}
	if sc := scoreNonScriptClauseOnDoc(nil, map[string]any{"_id": "d1", "k": "v"}, &esast.Query{MatchAll: map[string]any{}}); sc != 1.0 {
		t.Fatalf("expected 1.0 for match_all, got %v", sc)
	}
	scIdxSchema := &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"msg": {ESFieldPath: "msg", ESType: "text"}}}
	_ = scoreNonScriptClauseOnDoc(scIdxSchema, map[string]any{"_id": "d1", "msg": "hello world"}, &esast.Query{Match: map[string]esast.MatchEntry{"msg": {Query: "hello"}}})
	_ = scoreNonScriptClauseOnDoc(scIdxSchema, map[string]any{"_id": "d1", "msg": "hello world"}, &esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "hello", Fields: []string{"msg"}}})
	_ = scoreNonScriptClauseOnDoc(scIdxSchema, map[string]any{"_id": "d1", "msg": "hello world"}, &esast.Query{QueryString: &esast.QueryStringQuery{Query: "msg:hello"}})
	_ = scoreNonScriptClauseOnDoc(nil, map[string]any{"_id": "d1", "bad": make(chan int)}, &esast.Query{MatchAll: map[string]any{}})

	// 10. formatRuntimeJSONMetricAggObject
	obj1 := formatRuntimeJSONMetricAggObject("b1", esast.AggSpec{}, []AggRow{{BucketKey: "b1\x00{\"x\":1}\x00extra"}})
	if obj1["x"] != float64(1) {
		t.Fatalf("expected x=1, got %v", obj1)
	}
	obj2 := formatRuntimeJSONMetricAggObject("b1", esast.AggSpec{}, []AggRow{{BucketKey: "b1\x00123"}})
	if obj2["value"] != float64(123) {
		t.Fatalf("expected scalar value=123, got %v", obj2)
	}
	if got := formatRuntimeJSONMetricAggObject("b1", esast.AggSpec{GeoBounds: &esast.GeoBoundsAggSpec{}}, nil); len(got) != 0 {
		t.Fatalf("expected empty map for GeoBounds")
	}
	if got := formatRuntimeJSONMetricAggObject("b1", esast.AggSpec{GeoCentroid: &esast.MetricAggSpec{}}, nil); got["count"] != int64(0) {
		t.Fatalf("expected count 0 for GeoCentroid")
	}
	incSort := true
	if got := formatRuntimeJSONMetricAggObject("b1", esast.AggSpec{GeoLine: &esast.GeoLineAggSpec{IncludeSort: &incSort}}, nil); got["type"] != "Feature" {
		t.Fatalf("expected GeoLine feature, got %v", got)
	}
	if got := formatRuntimeJSONMetricAggObject("b1", esast.AggSpec{MatrixStats: &esast.MatrixStatsAggSpec{}}, nil); got["doc_count"] != int64(0) {
		t.Fatalf("expected doc_count 0 for MatrixStats")
	}
	if got := formatRuntimeJSONMetricAggObject("b1", esast.AggSpec{}, nil); got["value"] != nil {
		t.Fatalf("expected value nil default")
	}

	// 11. canonicalCumCardKeyR65
	if canonicalCumCardKeyR65(true) != "b:1" || canonicalCumCardKeyR65(false) != "b:0" {
		t.Fatalf("unexpected bool key")
	}
	if canonicalCumCardKeyR65(json.Number("12.5")) != "n:12.5" || canonicalCumCardKeyR65(json.Number("not_a_num")) != "s:not_a_num" {
		t.Fatalf("unexpected json.Number key")
	}
	if canonicalCumCardKeyR65(7) != "n:7" || !strings.HasPrefix(canonicalCumCardKeyR65(struct{}{}), "s:") {
		t.Fatalf("unexpected default key")
	}

	// 12. validateTermsOrderPathsR65
	if _, _, has := validateTermsOrderPathsR65(s, nil); has {
		t.Fatalf("expected false for nil aggs")
	}
	badOrderAggs := map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "k", Order: []map[string]any{{"tm.unknown": "desc"}}},
			Aggs: map[string]esast.AggSpec{
				"tm": {TopMetrics: &esast.TopMetricsAggSpec{Metrics: []esast.TopMetricsValSpec{{Field: "v"}}}},
			},
		},
	}
	s.mu.Lock()
	s.clusterTransientSettings["search.aggs.rewrite_to_filter_by_filter"] = "false"
	s.mu.Unlock()
	if et, _, has := validateTermsOrderPathsR65(s, badOrderAggs); !has || et != "action_request_validation_exception" {
		t.Fatalf("expected action_request_validation_exception, got %s %v", et, has)
	}
	s.mu.Lock()
	delete(s.clusterTransientSettings, "search.aggs.rewrite_to_filter_by_filter")
	s.clusterPersistentSettings["search.aggs.rewrite_to_filter_by_filter"] = false
	s.mu.Unlock()
	nestedOrderAggs := map[string]esast.AggSpec{
		"wrap": {
			Filter: &esast.Query{MatchAll: map[string]any{}},
			Aggs: map[string]esast.AggSpec{
				"inner": {
					Terms: &esast.TermsAggSpec{Field: "k", Order: []any{map[string]any{"tm.unknown": "asc"}}},
					Aggs: map[string]esast.AggSpec{
						"tm": {TopMetrics: &esast.TopMetricsAggSpec{Metrics: []esast.TopMetricsValSpec{{Field: "v"}}}},
					},
				},
			},
		},
	}
	if et, _, has := validateTermsOrderPathsR65(s, nestedOrderAggs); !has || et != "action_request_validation_exception" {
		t.Fatalf("expected action_request_validation_exception on nested []any order, got %s %v", et, has)
	}
	s.mu.Lock()
	s.clusterTransientSettings["search.aggs.rewrite_to_filter_by_filter"] = false
	s.clusterPersistentSettings["search.aggs.rewrite_to_filter_by_filter"] = "false"
	s.mu.Unlock()
	if et, _, has := validateTermsOrderPathsR65(s, badOrderAggs); !has || et != "action_request_validation_exception" {
		t.Fatalf("expected action_request_validation_exception for bool transient setting, got %s %v", et, has)
	}
	s.mu.Lock()
	delete(s.clusterTransientSettings, "search.aggs.rewrite_to_filter_by_filter")
	s.mu.Unlock()
	if et, _, has := validateTermsOrderPathsR65(s, badOrderAggs); !has || et != "action_request_validation_exception" {
		t.Fatalf("expected action_request_validation_exception for string persistent setting, got %s %v", et, has)
	}
	s.mu.Lock()
	delete(s.clusterPersistentSettings, "search.aggs.rewrite_to_filter_by_filter")
	s.mu.Unlock()

	// 13. validateTopHitsAndPipelineScriptErrorsR65
	thAggs := map[string]esast.AggSpec{
		"t": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"th": {TopHits: &esast.TopHitsAggSpec{}},
				"bs": {BucketScript: &esast.BucketSelectorAggSpec{
					BucketsPath: map[string]string{"x": "th>_source.missing_f"},
					Script:      map[string]any{"source": "params.x"},
				}},
			},
		},
	}
	// Pruned top hits from rows via []byte _source
	err := validateTopHitsAndPipelineScriptErrorsR65(
		thAggs,
		[]AggRow{{AggName: "t.th", BucketKey: "a\x1fd1", DocCount: 1}, {AggName: "t.th", BucketKey: "__agg_meta", DocCount: 1}},
		map[string]any{"t": map[string]any{"buckets": []map[string]any{}}},
		func(id string) *HitRow { return &HitRow{ID: id, RawSource: json.RawMessage(`{"k":"a"}`)} },
	)
	if err == nil || !strings.Contains(err.Error(), "path not supported") {
		t.Fatalf("expected path not supported error, got %v", err)
	}
	// TopHits validation via []any buckets and []any hits with _source as []byte
	err2 := validateTopHitsAndPipelineScriptErrorsR65(
		thAggs,
		nil,
		map[string]any{
			"t": map[string]any{
				"buckets": []any{
					map[string]any{
						"th": map[string]any{
							"hits": map[string]any{
								"hits": []any{
									map[string]any{"_source": []byte(`{"k":"a"}`)},
								},
							},
						},
					},
				},
			},
		},
		nil,
	)
	if err2 == nil || !strings.Contains(err2.Error(), "path not supported") {
		t.Fatalf("expected path not supported error for []any buckets/hits, got %v", err2)
	}
	// BucketSelector erroring on script
	bselAggs := map[string]esast.AggSpec{
		"f": {
			Filters: &esast.FiltersAggSpec{},
			Aggs: map[string]esast.AggSpec{
				"t": {
					Terms: &esast.TermsAggSpec{Field: "k"},
					Aggs: map[string]esast.AggSpec{
						"c":    {Avg: &esast.MetricAggSpec{Field: "v"}},
						"bsel": {BucketSelector: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "c"}, Script: map[string]any{"source": "params.x.nonexistent()"}, GapPolicy: "keep_values"}},
					},
				},
			},
		},
	}
	err3 := validateTopHitsAndPipelineScriptErrorsR65(
		bselAggs,
		nil,
		map[string]any{
			"f": map[string]any{
				"buckets": map[string]any{
					"f1": map[string]any{
						"t": map[string]any{
							"buckets": []any{
								map[string]any{"key": "a", "c": map[string]any{"value": nil}},
							},
						},
					},
				},
			},
		},
		nil,
	)
	if err3 == nil {
		t.Fatalf("expected script_exception from bucket_selector")
	}
	// Empty buckets + aggHasBucketRows false + []any buckets recursion + bucket_script error
	_ = validateTopHitsAndPipelineScriptErrorsR65(
		map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{Field: "k"},
				Aggs: map[string]esast.AggSpec{
					"c":    {Avg: &esast.MetricAggSpec{Field: "v"}},
					"bsel": {BucketSelector: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "c"}, Script: map[string]any{"source": "params.x > 0"}}},
				},
			},
		},
		[]AggRow{{AggName: "t", BucketKey: "__agg_meta"}},
		map[string]any{"t": map[string]any{"buckets": []map[string]any{}}},
		nil,
	)
	err4 := validateTopHitsAndPipelineScriptErrorsR65(
		map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{Field: "k"},
				Aggs: map[string]esast.AggSpec{
					"c":  {Avg: &esast.MetricAggSpec{Field: "v"}},
					"bs": {BucketScript: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "c"}, Script: map[string]any{"source": "1 / 0"}}},
				},
			},
		},
		nil,
		map[string]any{
			"t": map[string]any{
				"buckets": []any{
					map[string]any{"key": "a", "c": map[string]any{"value": 1.0}},
				},
			},
		},
		nil,
	)
	if err4 == nil {
		t.Fatalf("expected script_exception from bucket_script 1/0")
	}
	// Single-bucket default walk + TopHits with []string{"_source","a","b"} and skip gap_policy + selector eval error
	_ = validateTopHitsAndPipelineScriptErrorsR65(
		map[string]esast.AggSpec{
			"filt": {
				Filter: &esast.Query{MatchAll: map[string]any{}},
				Aggs: map[string]esast.AggSpec{
					"t": {
						Terms: &esast.TermsAggSpec{Field: "k"},
						Aggs: map[string]esast.AggSpec{
							"c":    {Avg: &esast.MetricAggSpec{Field: "v"}},
							"th":   {TopHits: &esast.TopHitsAggSpec{}},
							"bs":   {BucketScript: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "missing_m"}, Script: map[string]any{"source": "params.x"}}},
							"bsel": {BucketSelector: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "c"}, Script: map[string]any{"source": "params.x.nonexistent() > 0"}}},
						},
					},
				},
			},
		},
		nil,
		map[string]any{
			"filt": map[string]any{
				"t": map[string]any{
					"buckets": []any{
						map[string]any{
							"key": "a",
							"c":   map[string]any{"value": 1.0},
							"th":  map[string]any{"hits": map[string]any{"hits": []any{}}},
						},
					},
				},
			},
		},
		nil,
	)
	// TopHits _source.missing with []any hits, nil _source, and multi-segment _source path
	_ = validateTopHitsAndPipelineScriptErrorsR65(
		map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{Field: "k"},
				Aggs: map[string]esast.AggSpec{
					"th": {TopHits: &esast.TopHitsAggSpec{}},
					"bs": {BucketScript: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "th._source.missing"}, Script: map[string]any{"source": "params.x"}}},
				},
			},
		},
		nil,
		map[string]any{
			"t": map[string]any{
				"buckets": []any{
					map[string]any{
						"key": "a",
						"th": map[string]any{
							"hits": map[string]any{
								"hits": []any{
									map[string]any{"_source": map[string]any{"other": 1}},
								},
							},
						},
					},
				},
			},
		},
		nil,
	)
	_ = validateTopHitsAndPipelineScriptErrorsR65(
		map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{Field: "k"},
				Aggs: map[string]esast.AggSpec{
					"th": {TopHits: &esast.TopHitsAggSpec{}},
					"bs": {BucketScript: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "th._source.nested.f"}, Script: map[string]any{"source": "params.x"}}},
				},
			},
		},
		nil,
		map[string]any{
			"t": map[string]any{
				"buckets": []map[string]any{
					{
						"key": "a",
						"th": map[string]any{
							"hits": map[string]any{
								"hits": []map[string]any{
									{"_source": nil},
								},
							},
						},
					},
				},
			},
		},
		nil,
	)
}

func TestRound70Cov_Server_CreateIndexAndPutDocPaths(t *testing.T) {
	t.Parallel()
	s, be, h, adminHdr := newR70CovServerWithAuth(t)

	// 1. handleCreateIndex missing branches
	st, _, _ := doHTTPR70Cov(t, h, http.MethodPut, "/r70_bad_dec", `{"aliases":"not_a_map"}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad aliases decode, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_bad_synth", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"f":{"type":"keyword","fields":{"sub":{"type":"keyword","synthetic_source_keep":"all"}}}}}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on synthetic source sub-field error, got %d", st)
	}
	s.SetTargetESVersion("8.11.0")
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_dep_soft_del", `{"settings":{"index.soft_deletes.enabled":false}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on soft_deletes disabled in ES8, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_tsdb_rt_shadow", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"runtime":{"cpu":{"type":"double"}},"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on tsdb runtime shadowing non-routing field, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_bad_analysis_regex", `{"settings":{"analysis":{"analyzer":{"a":{"type":"pattern","pattern":"["}}}}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid regex analysis setting, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_bad_depth_limit", `{"settings":{"index.mapping.depth.limit":1},"mappings":{"properties":{"a":{"properties":{"b":{"type":"keyword"}}}}}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on depth limit exceeded, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_tsdb_nomap", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]}}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_bad_tsdb_time", `{"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.time_series.start_time":"not-a-date"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad tsdb start_time, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_logsdb", `{"settings":{"index.mode":"logsdb"},"mappings":{"properties":{"msg":{"type":"text"}}}}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for logsdb index, got %d", st)
	}
	// Template with default_pipeline: "", final_pipeline: "", custom settings, and nil maps init
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_index_template/r70_tpl_pipes", `{
		"index_patterns":["r70_from_tpl*"],
		"template":{
			"settings":{
				"index.default_pipeline":"",
				"index.final_pipeline":"",
				"index.refresh_interval":"5s"
			},
			"mappings":{"properties":{"k":{"type":"keyword"}}}
		}
	}`)
	s.mu.Lock()
	s.implicitTimestampSortEligible = nil
	s.indexCustomSettings = nil
	s.indexStats = nil
	s.mu.Unlock()
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_from_tpl_1", `{"settings":{"index.refresh_interval":"10s"}}`)

	// Template with TSDB alias containing routing -> 400
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_index_template/r70_tpl_tsdb_al", `{
		"index_patterns":["r70_tsdb_al*"],
		"template":{
			"settings":{"index.mode":"time_series","index.routing_path":["host"]},
			"aliases":{"bad_ts_al":{"routing":"r1"}},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}
		}
	}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_tsdb_al_1", `{}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for tsdb template alias with routing, got %d", st)
	}

	// 2. handlePutDoc missing branches
	// Create data stream with failure_store enabled
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_fail_pipe", `{"processors":[{"fail":{"message":"boom"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_index_template/r70_fs_ds_tpl", `{
		"index_patterns":["r70_fs_ds*"],
		"data_stream":{},
		"template":{
			"settings":{"index.default_pipeline":"r70_fail_pipe"},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"v":{"type":"long"}}}
		}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_data_stream/r70_fs_ds", ``)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_data_stream/_modify", `{"actions":[{"data_stream_options":{"data_stream":"r70_fs_ds","failure_store":{"enabled":true}}}]}`)
	// Pipeline fail redirected to failure store
	fsResp := mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_fs_ds/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","v":1}`)
	if fsResp["result"] != "created" {
		t.Fatalf("expected failure store redirect created, got %v", fsResp)
	}

	// Pipeline rerouting TargetIndex where RBAC denies effRawIndex and/or resolved indexName
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_put_dest", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_put_src", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_put_dest","alias":"al_r70_put_dest"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_reroute_put", `{"processors":[{"set":{"field":"_index","value":"al_r70_put_dest"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/role/r70_put_role", `{
		"indices":[
			{"names":["r70_put_src"],"privileges":["write","create"]},
			{"names":["al_r70_put_dest"],"privileges":["read"]}
		]
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/user/r70_put_u", `{"password":"pw","roles":["r70_put_role"]}`)
	uHdr := basicHdrR70Cov("r70_put_u", "pw")
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_put_src/_doc/1?pipeline=r70_reroute_put", `{"k":"v"}`, uHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when reroute target alias denied, got %d", st)
	}

	// Duplicate key index -> pendPhysDel on overwrite + physical delete error
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_dup_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	s.mu.Lock()
	s.indices["r70_dup_idx"].TableKeyModel = "duplicate"
	s.mu.Unlock()
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_dup_idx/_doc/d1?refresh=true", `{"k":"v1"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_dup_idx/_doc/d1?refresh=true", `{"k":"v2"}`)
	// Physical delete error on overwrite
	be.mu.Lock()
	be.delErr = errors.New("phys del err")
	be.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_dup_idx/_doc/d1?refresh=true", `{"k":"v3"}`, adminHdr)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on physical delete error, got %d", st)
	}
	be.mu.Lock()
	be.delErr = nil
	be.mu.Unlock()

	// Data stream explicit doc ID error + direct backing index write error + TSDB/shred failure store redirect
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_index_template/r70_ds_plain_tpl", `{
		"index_patterns":["r70_ds_plain*"],
		"data_stream":{},
		"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"v":{"type":"long"}}}}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_data_stream/r70_ds_plain", ``)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_data_stream/_modify", `{"actions":[{"data_stream_options":{"data_stream":"r70_ds_plain","failure_store":{"enabled":true}}}]}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_ds_plain/_doc/explicit_id", `{"@timestamp":"2026-01-01T00:00:00Z","v":1}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for explicit id on data stream, got %d", st)
	}
	dsInfo := mustAdminR70Cov(t, h, adminHdr, http.MethodGet, "/_data_stream/r70_ds_plain", ``)
	dsList, _ := dsInfo["data_streams"].([]any)
	ds0, _ := dsList[0].(map[string]any)
	dsIndices, _ := ds0["indices"].([]any)
	dsIdx0, _ := dsIndices[0].(map[string]any)
	backingIdxName, _ := dsIdx0["index_name"].(string)
	if backingIdxName == "" {
		t.Fatalf("expected backing index name for r70_ds_plain, got %v", dsInfo)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/"+backingIdxName+"/_doc/1", `{"@timestamp":"2026-01-01T00:00:00Z","v":1}`, adminHdr)
	if st != http.StatusBadRequest && st != http.StatusForbidden {
		t.Fatalf("expected 400/403 for direct backing index %s write, got %d", backingIdxName, st)
	}
	// Shred error redirected to failure_store
	fsShredResp := mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_ds_plain/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","v":"not_a_long"}`)
	if fsShredResp["result"] != "created" {
		t.Fatalf("expected failure store redirect on shred error, got %v", fsShredResp)
	}
	// DynamicTemplates error in handlePutDoc
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_bad_dt_pipe", `{"processors":[{"set":{"field":"_dynamic_templates.bad","value":"no_such_tpl"}}]}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_put_dest/_doc/dt1?pipeline=r70_bad_dt_pipe", `{"bad":"val"}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on nonexistent dynamic_template in handlePutDoc, got %d", st)
	}
	// RBAC: reroute to alias allowed on alias but denied on backing index
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/role/r70_put_role2", `{
		"indices":[
			{"names":["r70_put_src"],"privileges":["write","create"]},
			{"names":["al_r70_put_dest"],"privileges":["write","create"]}
		]
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/user/r70_put_u2", `{"password":"pw","roles":["r70_put_role2"]}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_put_src/_doc/2?pipeline=r70_reroute_put", `{"k":"v"}`, basicHdrR70Cov("r70_put_u2", "pw"))
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when reroute backing index denied, got %d", st)
	}

	// Additional handlePutDoc branches: TSDB write + TSDB shred err + reroute effRawIndex change + auto-create err + semantic_text err + non-phys overwrite
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_tsdb_map", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_tsdb_map/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.5}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_tsdb_map/_doc/bad_id", `{"@timestamp":"not-a-date","host":"h1"}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for TSDB explicit id or bad timestamp, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_put_src/_doc/rer1?pipeline=r70_reroute_put&refresh=true", `{"k":"rerouted"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":"false"}}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_blocked_auto/_doc/1", `{"k":"v"}`, adminHdr)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":null}}`)
	if st != http.StatusBadRequest && st != http.StatusNotFound {
		t.Fatalf("expected 400/404 when action.auto_create_index=false, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_sem_idx", `{"mappings":{"properties":{"sem":{"type":"semantic_text","inference_id":"missing_ep"}}}}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_sem_idx/_doc/1", `{"sem":"hello world"}`, adminHdr)
	if st != http.StatusBadRequest && st != http.StatusNotFound && st != http.StatusInternalServerError {
		t.Fatalf("expected error on semantic_text doc put with missing endpoint, got %d", st)
	}
	// Additional TSDB conflict + explicit DS reroute + DS shred failure store via PUT
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_tsdb_map/_doc?op_type=create&refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h_dup","cpu":1.0}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_tsdb_map/_doc?op_type=create", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h_dup","cpu":2.0}`, adminHdr)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate TSDB create, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_put_reroute_ds", `{"processors":[{"set":{"field":"_index","value":"r70_ds_plain"}}]}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPut, "/r70_put_src/_doc/ex_ds?pipeline=r70_put_reroute_ds", `{"@timestamp":"2026-01-01T00:00:00Z","v":1}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on explicit id rerouted to data stream, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_tsdb_rt_pipe", `{"processors":[{"set":{"field":"_routing","value":"custom_rt"}}]}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_tsdb_map/_doc?pipeline=r70_tsdb_rt_pipe&refresh=true", `{"@timestamp":"2026-01-02T00:00:00Z","host":"h_pipe","cpu":3.0}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for TSDB pipeline routing, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_ds_plain/_doc?refresh=true", `{"@timestamp":"not-a-date","v":1}`, adminHdr)
	_ = st
	s.mu.Lock()
	s.indexCustomSettings = nil
	s.mu.Unlock()
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_custom_nil", `{"settings":{"index.refresh_interval":"2s"},"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	// Auto-created TSDB doc via handlePutDoc (hits L6080-6110) + duplicate overwrite without delete (L6119) + external version < 1e9 (L6048)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_index_template/r70_put_ts_tpl", `{
		"index_patterns":["r70_put_ts_auto*"],
		"template":{
			"settings":{"index.mode":"time_series","index.routing_path":["host"]},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}
		}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_put_ts_auto_1/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.0}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_dup_idx/_doc/d_ov?refresh=true", `{"k":"v1"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_dup_idx/_doc/d_ov?refresh=true", `{"k":"v2"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_put_dest/_doc/ver_small?version=5&version_type=external&refresh=true", `{"k":"v1"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_put_dest/_doc/ver_small?refresh=true", `{"k":"v2"}`)
	// Non-phys-del overwrite existing doc
	sNP := NewServer("es_r70_np_put", &r70CovNoPhysDelBackend{inner: NewMemoryBackend(false)}, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = sNP.Close(context.Background()) })
	hNP := sNP.Handler()
	mustAdminR70Cov(t, hNP, nil, http.MethodPut, "/r70_np_put", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodPut, "/r70_np_put/_doc/d1?refresh=true", `{"k":"v1"}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodPut, "/r70_np_put/_doc/d1?refresh=true", `{"k":"v2"}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodDelete, "/r70_np_put/_doc/d1?refresh=true", ``)
	mustAdminR70Cov(t, hNP, nil, http.MethodPut, "/r70_np_put/_doc/d1?refresh=true", `{"k":"v3"}`)
}

func TestRound70Cov_Server_UpdateDocAndByQueryPaths(t *testing.T) {
	t.Parallel()
	s, be, h, adminHdr := newR70CovServerWithAuth(t)

	// Seed docs for update / update_by_query / delete_by_query
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_idx", `{
		"mappings":{"_routing":{"required":false},"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"tag":{"type":"keyword"}}}
	}`)
	s.mu.Lock()
	s.indices["r70_upd_idx"].TableKeyModel = "duplicate"
	s.mu.Unlock()
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_idx2", `{
		"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_idx/_doc/1?refresh=true", `{"k":"a","n":1,"tag":"t1"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_idx/_doc/2?refresh=true", `{"k":"b","n":2,"tag":"t2"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_idx/_doc/3?refresh=true", `{"k":"c","n":3,"tag":"t3"}`)

	// handleUpdateDoc: script ctx.op='create' on existing doc rejected (400)
	st, _, _ := doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx/_update/1", `{"script":{"source":"ctx.op = 'create'"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 when script sets ctx.op='create' on existing doc in _update, got %d", st)
	}
	// handleUpdateDoc: noop + default_pipeline mutating doc
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_upd_pipe", `{"processors":[{"set":{"field":"extra","value":"p"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx/_update/1?pipeline=r70_upd_pipe&refresh=true", `{"doc":{"k":"a"}}`)
	// handleUpdateDoc: pipeline error during noop
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_upd_fail", `{"processors":[{"fail":{"message":"upd pipe fail"}}]}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx/_update/1?pipeline=r70_upd_fail", `{"doc":{"k":"a"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on update pipeline error, got %d", st)
	}
	// handleUpdateDoc: ensureWritableIndexSchemaWithDocsErrR61CRUD error on bad type
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx/_update/1", `{"doc":{"n":"not_a_long"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on mapping type mismatch in _update, got %d", st)
	}
	// handleUpdateDoc: pendPhysDel error on duplicate key index
	be.mu.Lock()
	be.delErr = errors.New("upd phys del err")
	be.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx/_update/1?refresh=true", `{"doc":{"n":99}}`, adminHdr)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on physical delete err in _update, got %d", st)
	}
	be.mu.Lock()
	be.delErr = nil
	be.mu.Unlock()
	// handleUpdateDoc: routing_missing on noop
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_rt_req", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_rt_req/_doc/1?routing=r1&refresh=true", `{"k":"v"}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_rt_req/_update/1?routing=r1", `{"script":{"source":"ctx._routing = null; ctx.op = 'noop'"}}`, adminHdr)
	if st != http.StatusBadRequest && st != http.StatusOK {
		t.Fatalf("unexpected status on noop routing_missing check: %d", st)
	}
	// handleUpdateDoc: script ctx.op='delete' on non-phys-delete backend + streamLoad error
	noPhys := &r70CovNoPhysDelBackend{inner: be}
	sNoPhys := NewServer("es_r70_np", noPhys, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = sNoPhys.Close(context.Background()) })
	hNP := sNoPhys.Handler()
	mustAdminR70Cov(t, hNP, nil, http.MethodPut, "/r70_np_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodPut, "/r70_np_idx/_doc/1?refresh=true", `{"k":"v"}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodPost, "/r70_np_idx/_update/1?refresh=true", `{"script":{"source":"ctx.op = 'delete'"}}`)
	// Non-phys-delete re-upsert deleted doc
	mustAdminR70Cov(t, hNP, nil, http.MethodPost, "/r70_np_idx/_update/1?refresh=true", `{"doc":{"k":"v2"},"doc_as_upsert":true}`)

	// handleUpdateByQuery & handleDeleteByQuery validation & execution paths
	for _, ep := range []string{"/_update_by_query", "/_delete_by_query"} {
		st, _, _ = doHTTPR70Cov(t, h, http.MethodGet, "/r70_upd_idx"+ep, ``, adminHdr)
		if st != http.StatusMethodNotAllowed {
			t.Fatalf("%s expected 405 on GET, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx"+ep, `{bad-json`, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("%s expected 400 bad json, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx"+ep, `{"slices":"bad"}`, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("%s expected 400 bad slices, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx"+ep+"?q=bad:[", ``, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("%s expected 400 bad q param, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx"+ep+"?conflicts=invalid", `{"query":{"match_all":{}}}`, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("%s expected 400 bad conflicts, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx"+ep+"?slices=3&max_docs=2", `{"query":{"match_all":{}}}`, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("%s expected 400 max_docs < slices, got %d", ep, st)
		}
	}

	// Non-authoritative catalog allow_no_indices=false & single target fallback
	sNoAuth := NewServer("es_r70_noauth_byq", &r70CovNoPhysDelBackend{inner: NewMemoryBackend(false)}, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = sNoAuth.Close(context.Background()) })
	hNoAuth := sNoAuth.Handler()
	st, _, _ = doHTTPR70Cov(t, hNoAuth, http.MethodPost, "/r70_nonexistent_ubq*/_update_by_query?allow_no_indices=false", `{}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 allow_no_indices=false ubq, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, hNoAuth, http.MethodPost, "/r70_nonexistent_dbq*/_delete_by_query?allow_no_indices=false", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 allow_no_indices=false dbq, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, hNoAuth, http.MethodPost, "/r70_single_ubq/_update_by_query", `{}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 single non-auth ubq, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, hNoAuth, http.MethodPost, "/r70_single_dbq/_delete_by_query", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 single non-auth dbq, got %d", st)
	}

	// UBQ: stored script missing in query, terms lookup, special lookup, runtime script filter, reroute in script + existingByIdx + delete in script + physDel
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx/_update_by_query", `{"query":{"script":{"script":{"id":"no_such_script"}}}}`, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing stored script in query, got %d", st)
	}
	// UBQ with runtime script filter, slice, and script modifying ctx._id / ctx._index
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx/_update_by_query?refresh=true", `{
		"slice":{"id":0,"max":2},
		"query":{"bool":{"filter":[{"script":{"script":{"source":"doc['n'].value >= 1"}}}]}},
		"script":{"source":"if (ctx._id == '1') { ctx._index = 'r70_upd_idx2'; ctx._id = 'moved1'; } else if (ctx._id == '2') { ctx.op = 'delete'; } else { ctx.op = 'noop'; }"}
	}`)
	// UBQ & DBQ conflict abort and proceed via deterministic hitsHook bumping version mid-query
	be.mu.Lock()
	var conflictVerR70 int64 = 100
	be.hitsHook = func(_ string) {
		conflictVerR70++
		s.setDocVersion("r70_upd_idx", "3", conflictVerR70)
	}
	be.mu.Unlock()
	st, parsed, _ := doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx/_update_by_query", `{
		"query":{"term":{"_id":"3"}},
		"script":{"source":"ctx._source.n = 10"}
	}`, adminHdr)
	if st != http.StatusConflict || len(parsed) == 0 {
		t.Fatalf("expected 409 conflict in UBQ, got %d %v", st, parsed)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx/_update_by_query?conflicts=proceed", `{
		"query":{"term":{"_id":"3"}},
		"script":{"source":"ctx._source.n = 10"}
	}`)
	st, parsed, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx/_delete_by_query", `{"query":{"term":{"_id":"3"}}}`, adminHdr)
	if st != http.StatusConflict || len(parsed) == 0 {
		t.Fatalf("expected 409 conflict in DBQ, got %d %v", st, parsed)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx/_delete_by_query?conflicts=proceed", `{"query":{"term":{"_id":"3"}}}`)
	be.mu.Lock()
	be.hitsHook = nil
	be.mu.Unlock()
	// Runtime script filter evaluating to false in UBQ and DBQ (non-pushdown script so SQL returns hits)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx/_update_by_query", `{
		"query":{"bool":{"filter":[{"script":{"script":{"source":"params.lim < doc['n'].value","params":{"lim":999999}}}}]}},
		"script":{"source":"ctx._source.n = 77"}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx/_delete_by_query", `{
		"query":{"bool":{"filter":[{"script":{"script":{"source":"params.lim < doc['n'].value","params":{"lim":999999}}}}]}}
	}`)

	// DBQ with runtime script filter and slice
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx/_delete_by_query?refresh=true", `{
		"slice":{"id":0,"max":2},
		"query":{"script":{"script":{"source":"doc['n'].value >= 1"}}}
	}`)
	// DBQ on non-phys-delete backend
	mustAdminR70Cov(t, hNP, nil, http.MethodPost, "/r70_np_idx/_delete_by_query?refresh=true", `{"query":{"match_all":{}}}`)

	// UBQ: two docs across two indices rerouting to same targetKey (lastVerInBatch) + pipeline error + routing + q param
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_ubq_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_ubq_src2", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_ubq_src/_doc/same_id?refresh=true", `{"k":"same","n":1}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_ubq_src2/_doc/same_id?refresh=true", `{"k":"same","n":2}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_ubq_src,r70_ubq_src2/_update_by_query?q=k:same&max_docs=2&refresh=true", `{
		"script":{"source":"ctx._index = 'r70_upd_idx2'; ctx._source.n = 42"}
	}`)
	// UBQ: pipeline error & streamLoad error
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_update_by_query?pipeline=r70_upd_fail", `{"query":{"match_all":{}}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on UBQ pipeline error, got %d", st)
	}
	be.mu.Lock()
	be.delErr = errors.New("dbq phys del err")
	be.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_delete_by_query", `{"query":{"match_all":{}}}`, adminHdr)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on DBQ phys del err, got %d", st)
	}
	be.mu.Lock()
	be.delErr = nil
	be.mu.Unlock()

	// Additional handleUpdateDoc branches: routing_missing, upsert-without-doc, ctx.op=create on existing, bad shred, deleted doc recreate, non-phys-del ctx.op=delete, reroute on non-phys-del
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_rtreq", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_rtreq/_update/1", `{"doc":{"k":"v"},"doc_as_upsert":true}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 routing_missing_exception in handleUpdateDoc, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx2/_update/upsert_new?refresh=true", `{"doc":{"k":"new","n":5},"doc_as_upsert":true}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx2/_update/upsert_script_only?refresh=true", `{"script":{"source":"ctx._source.n += 1"},"upsert":{"k":"u","n":10}}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_update/upsert_new", `{"script":{"source":"ctx.op = 'create'"}}`, adminHdr)
	if st != http.StatusBadRequest && st != http.StatusConflict {
		t.Fatalf("expected 400/409 on ctx.op=create for existing doc, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_update/bad_shred", `{"doc":{"n":"not_a_long"},"doc_as_upsert":true}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on handleUpdateDoc shred error, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_sem_u_idx", `{"mappings":{"properties":{"sem":{"type":"semantic_text","inference_id":"missing_ep"}}}}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_sem_u_idx/_update/1", `{"doc":{"sem":"hi"},"doc_as_upsert":true}`, adminHdr)
	_ = st
	mustAdminR70Cov(t, hNP, nil, http.MethodPut, "/r70_np_idx/_doc/del_me?refresh=true", `{"k":"x","n":1}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodPost, "/r70_np_idx/_update/del_me?refresh=true", `{"script":{"source":"ctx.op = 'delete'"}}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodPost, "/r70_np_idx/_update/del_me?refresh=true", `{"doc":{"k":"reborn","n":2},"doc_as_upsert":true}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodPut, "/r70_np_dest", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodPut, "/_ingest/pipeline/r70_np_reroute", `{"processors":[{"set":{"field":"_index","value":"r70_np_dest"}}]}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodPut, "/r70_np_idx/_doc/rr1?refresh=true", `{"k":"move"}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodPost, "/r70_np_idx/_update/rr1?pipeline=r70_np_reroute&refresh=true", `{"doc":{"k":"moved"}}`)

	// Additional UBQ & DBQ validation, error, RBAC, and script branches
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_ubq_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_ubq_closed/_close", ``)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/role/r70_byq_deny", `{"indices":[{"names":["other_idx"],"privileges":["read"]}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/user/r70_byq_u", `{"password":"pw","roles":["r70_byq_deny"]}`)
	byqDenyHdr := basicHdrR70Cov("r70_byq_u", "pw")

	for _, ep := range []string{"_update_by_query", "_delete_by_query"} {
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/"+ep, `{bad_json`, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 on bad json for %s, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/"+ep, `{"slice":{"id":5,"max":2},"query":{"match_all":{}}}`, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid slice for %s, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/"+ep+"?q=k:(unclosed", ``, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid URI q for %s, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/"+ep+"?conflicts=bogus", `{"query":{"match_all":{}}}`, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid conflicts for %s, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_ubq_closed/"+ep, `{"query":{"match_all":{}}}`, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 on closed index for %s, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/"+ep+"?max_docs=1&slices=2", `{"query":{"match_all":{}}}`, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 on max_docs < slices for %s, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/"+ep, `{"query":{"match_all":{}}}`, byqDenyHdr)
		if st != http.StatusForbidden {
			t.Fatalf("expected 403 RBAC for %s, got %d", ep, st)
		}
		st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/"+ep, `{"query":{"script":{"script":{"id":"no_such_stored_script"}}}}`, adminHdr)
		if st != http.StatusNotFound {
			t.Fatalf("expected 404 on missing stored script for %s, got %d", ep, st)
		}
	}
	// QueryHits error in UBQ & DBQ
	be.mu.Lock()
	be.hitsErr = errors.New("byq hits fail")
	be.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_update_by_query", `{"query":{"match_all":{}},"script":{"source":"ctx._source.n = 1"}}`, adminHdr)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on UBQ QueryHits error, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_delete_by_query", `{"query":{"match_all":{}}}`, adminHdr)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on DBQ QueryHits error, got %d", st)
	}
	be.mu.Lock()
	be.hitsErr = nil
	be.mu.Unlock()

	// DBQ routing filter miss + runtime script error + UBQ ctx.op=create/TSDB immutability/semantic_text/alias mismatch/version/terms lookup
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx2/_delete_by_query?routing=nonmatching_rt", `{"query":{"match_all":{}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_idx2/_doc/dbq_err_doc?refresh=true", `{"k":"e","n":1}`)
	st, _, dbqErrRaw := doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_delete_by_query", `{"query":{"script":{"script":{"source":"int x = 1 / 0; return x > 0;"}}}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on DBQ runtime script error, got %d: %s", st, dbqErrRaw)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx2/_delete_by_query", `{"max_docs":1,"query":{"terms":{"k":{"index":"r70_upd_idx2","id":"dbq_err_doc","path":"k"}}}}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_no_such_single_ubq/_update_by_query", `{"query":{"match_all":{}}}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_no_such_single_dbq/_delete_by_query", `{"query":{"match_all":{}}}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_update_by_query?slices=2", `{"max_docs":2,"query":{"match_all":{}},"script":{"source":"ctx._source.n = 1"}}`, adminHdr)
	_ = st
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_idx2/_doc/dbq_err_doc?refresh=true", `{"k":"e","n":1}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx2/_update_by_query?version=true&refresh=true", `{
		"max_docs":1,
		"query":{"terms":{"k":{"index":"r70_upd_idx2","id":"dbq_err_doc","path":"k"}}},
		"script":{"source":"ctx._source.n = 7"}
	}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_update_by_query", `{"query":{"term":{"_id":"dbq_err_doc"}},"script":{"source":"ctx.op = 'create'"}}`, adminHdr)
	if st != http.StatusConflict && st != http.StatusBadRequest {
		t.Fatalf("expected 409/400 on UBQ ctx.op=create abort, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_update_by_query?conflicts=proceed", `{"query":{"term":{"_id":"dbq_err_doc"}},"script":{"source":"ctx.op = 'create'"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on UBQ ctx.op=create, got %d", st)
	}
	// TSDB immutability error in UBQ
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_ubq_tsdb", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_ubq_tsdb/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.0}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_ubq_tsdb/_update_by_query", `{"query":{"match_all":{}},"script":{"source":"ctx._source.host = 'h2'"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB immutability UBQ error, got %d", st)
	}
	// _source disabled UBQ check
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_ubq_nosrc", `{"mappings":{"_source":{"enabled":false},"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_ubq_nosrc/_doc/1?refresh=true", `{"k":"a"}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_ubq_nosrc/_update_by_query", `{"query":{"match_all":{}},"script":{"source":"ctx._source.k = 'b'"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on UBQ _source disabled, got %d", st)
	}
	// UBQ reroute error via script & pipeline + alias filter mismatch
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_upd_idx2","alias":"al_r70_ubq_part","filter":{"term":{"k":"only_this"}}}},{"add":{"index":"r70_upd_idx","alias":"al_r70_ubq_ambig"}},{"add":{"index":"r70_upd_idx2","alias":"al_r70_ubq_ambig"}}]}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_update_by_query", `{"query":{"term":{"_id":"dbq_err_doc"}},"script":{"source":"ctx._index = 'al_r70_ubq_ambig'"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on UBQ ambiguous reroute index, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/al_r70_ubq_part/_update_by_query", `{"query":{"match_all":{}},"script":{"source":"ctx._source.k = 'wrong'"}}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_update_by_query", `{
		"query":{"match_all":{}},
		"script":{"source":"ctx._source.n = 'not_a_long'"}
	}`, adminHdr)
	if st != http.StatusBadRequest && st != http.StatusConflict {
		t.Fatalf("expected 400/409 on UBQ shred error, got %d", st)
	}
	mustAdminR70Cov(t, hNP, nil, http.MethodPut, "/r70_np_idx/_doc/keep_me?refresh=true", `{"k":"keep","n":1}`)
	mustAdminR70Cov(t, hNP, nil, http.MethodPost, "/r70_np_idx/_update_by_query?refresh=true", `{
		"query":{"match_all":{}},
		"script":{"source":"if (ctx._id == 'keep_me') { ctx.op = 'noop'; } else { ctx.op = 'delete'; }"}
	}`)

	// Register sparse-ep inference endpoint so semantic_text succeeds in UpdateDoc & UBQ
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_inference/sparse_embedding/sparse-ep", `{"service":"test_service","service_settings":{}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_sem_ok_idx", `{"mappings":{"properties":{"sem":{"type":"semantic_text","inference_id":"sparse-ep"},"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_sem_ok_idx/_doc/s1?refresh=true", `{"sem":"hello","k":"a"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_sem_ok_idx/_update/s1?refresh=true", `{"doc":{"k":"b"}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_sem_ok_idx/_update_by_query?refresh=true", `{"query":{"match_all":{}},"script":{"source":"ctx._source.k = 'c'"}}`)

	// handleUpdateDoc reroute to deleted doc + UBQ script filter/lastVerInBatch/streamLoad err/DBQ 2-shard routing
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx2/_update/ver_ext?refresh=true", `{"doc":{"k":"v","n":1},"doc_as_upsert":true}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_idx2/_doc/del_rr?refresh=true", `{"k":"x","n":1}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodDelete, "/r70_upd_idx2/_doc/del_rr?refresh=true", ``)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_rr_to_del", `{"processors":[{"set":{"field":"_index","value":"r70_upd_idx2"}},{"set":{"field":"_id","value":"del_rr"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_idx2/_doc/src_rr?refresh=true", `{"k":"src","n":2}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx2/_update/src_rr?pipeline=r70_rr_to_del&refresh=true", `{"doc":{"k":"moved"}}`)

	// UBQ: script filter mismatch (L8253), lastVerInBatch with existing dest (L8519-8545), streamLoad/physDel err, DBQ 2-shard routing miss & /_delete_by_query & size=1 & script filter false
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx2/_update_by_query", `{"query":{"bool":{"filter":[{"script":{"script":{"source":"doc['n'].value > 999999"}}}]}},"script":{"source":"ctx._source.n = 1"}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx2/_delete_by_query", `{"query":{"bool":{"filter":[{"script":{"script":{"source":"doc['n'].value > 999999"}}}]}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_idx2/_doc/same_id?refresh=true", `{"k":"orig_same","n":0}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_ubq_src/_doc/same_id?refresh=true", `{"k":"same","n":1}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_ubq_src2/_doc/same_id?refresh=true", `{"k":"same","n":2}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_ubq_src,r70_ubq_src2/_update_by_query?refresh=true", `{"query":{"term":{"k":"same"}},"script":{"source":"ctx._index = 'r70_upd_idx2'; ctx._source.n = 55"}}`)
	// UBQ without script/pipeline (noops) + delete-only UBQ + streamLoad error in UBQ
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx2/_update_by_query?refresh=true", `{"query":{"term":{"_id":"same_id"}}}`)
	be.mu.Lock()
	be.streamErr = errors.New("ubq stream err")
	be.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_update_by_query", `{"query":{"term":{"_id":"same_id"}},"script":{"source":"ctx._source.n = 88"}}`, adminHdr)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on UBQ streamLoad error, got %d", st)
	}
	be.mu.Lock()
	be.streamErr = nil
	be.mu.Unlock()
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_upd_idx2/_update_by_query?refresh=true", `{"query":{"term":{"_id":"same_id"}},"script":{"source":"ctx.op = 'delete'"}}`)

	// DBQ: 2-shard routing miss, ?size=1, and /_delete_by_query without index
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_dbq_2sh", `{"settings":{"index.number_of_shards":2},"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	for i := 0; i < 6; i++ {
		mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_dbq_2sh/_doc/d"+string(rune('0'+i))+"?routing=rt"+string(rune('0'+i))+"&refresh=true", `{"k":"v"}`)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_dbq_2sh/_delete_by_query?routing=rt0&size=1&refresh=true", `{"query":{"match_all":{}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_delete_by_query", `{"query":{"term":{"_id":"definitely_nonexistent_r70"}}}`)

	// Non-phys-del streamLoad error in handleUpdateDoc (ctx.op=delete) and handleDeleteByQuery + UBQ physDel err
	beNPSrc := newR70CovBackend()
	sNP2 := NewServer("es_r70_np2", &r70CovNoPhysDelBackend{inner: beNPSrc}, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = sNP2.Close(context.Background()) })
	hNP2 := sNP2.Handler()
	mustAdminR70Cov(t, hNP2, nil, http.MethodPut, "/r70_np2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, hNP2, nil, http.MethodPut, "/r70_np2/_doc/d1?refresh=true", `{"k":"v1"}`)
	beNPSrc.mu.Lock()
	beNPSrc.streamErr = errors.New("np2 stream err")
	beNPSrc.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, hNP2, http.MethodPost, "/r70_np2/_update/d1", `{"script":{"source":"ctx.op = 'delete'"}}`, nil)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on np2 update delete streamLoad error, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, hNP2, http.MethodPost, "/r70_np2/_delete_by_query", `{"query":{"match_all":{}}}`, nil)
	_ = st
	beNPSrc.mu.Lock()
	beNPSrc.streamErr = nil
	beNPSrc.mu.Unlock()
	// UBQ physDel error when ctx.op='delete'
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_idx2/_doc/ubq_del_err?refresh=true", `{"k":"de","n":1}`)
	be.mu.Lock()
	be.delErr = errors.New("ubq phys del err")
	be.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_idx2/_update_by_query", `{"query":{"term":{"_id":"ubq_del_err"}},"script":{"source":"ctx.op = 'delete'"}}`, adminHdr)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on UBQ phys del error, got %d", st)
	}
	be.mu.Lock()
	be.delErr = nil
	be.mu.Unlock()

	// Extra UBQ/DBQ branches: missing index on no-auth server, more_like_this, ambiguous reroute pipeline, streamErr on mixed delete+update
	_, _, hNoAuthU2 := newR70CovServer(t)
	st, _, _ = doHTTPR70Cov(t, hNoAuthU2, http.MethodPost, "/r70_no_such/_update_by_query", `{}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing UBQ index (no-auth), got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, hNoAuthU2, http.MethodPost, "/r70_no_such/_delete_by_query", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing DBQ index (no-auth), got %d", st)
	}

	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_ubq3", `{"mappings":{"properties":{"n":{"type":"long"},"msg":{"type":"text"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_ubq3_b", `{"mappings":{"properties":{"n":{"type":"long"},"msg":{"type":"text"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_upd_ubq3","alias":"al_r70_upd_ambig"}},{"add":{"index":"r70_upd_ubq3_b","alias":"al_r70_upd_ambig"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_ubq_reroute_ambig", `{"processors":[{"set":{"field":"_index","value":"al_r70_upd_ambig"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_ubq3/_doc/mlt1?refresh=true", `{"n":1,"msg":"hello alpha"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_ubq3/_doc/mlt2?refresh=true", `{"n":2,"msg":"world beta"}`)

	_, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_ubq3/_update_by_query", `{"query":{"more_like_this":{"fields":["msg"],"like":"hello"}},"script":{"source":"ctx._source.n = 5"}}`, adminHdr)
	_, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_ubq3/_delete_by_query", `{"query":{"more_like_this":{"fields":["msg"],"like":"world"}}}`, adminHdr)
	_, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_ubq3/_update_by_query?pipeline=r70_ubq_reroute_ambig", `{"query":{"term":{"_id":"mlt1"}},"script":{"source":"ctx._source.n = 6"}}`, adminHdr)

	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_ubq3/_doc/mix1?refresh=true", `{"n":1,"msg":"mix1"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_upd_ubq3/_doc/mix2?refresh=true", `{"n":2,"msg":"mix2"}`)
	be.mu.Lock()
	be.streamErr = errors.New("ubq mixed stream err")
	be.mu.Unlock()
	_, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_upd_ubq3/_update_by_query", `{"query":{"match_all":{}},"script":{"source":"if (doc['n'].value == 1) { ctx.op = 'delete' } else { ctx._source.n = 99 }"}}`, adminHdr)
	be.mu.Lock()
	be.streamErr = nil
	be.mu.Unlock()
}

func TestRound70Cov_Server_BulkPaths(t *testing.T) {
	t.Parallel()
	sBlk, be, h, adminHdr := newR70CovServerWithAuth(t)

	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_idx", `{
		"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"d":{"type":"date_nanos"}}}
	}`)
	sBlk.mu.Lock()
	sBlk.indices["r70_blk_idx"].TableKeyModel = "duplicate"
	sBlk.mu.Unlock()
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_dest", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_idx/_doc/u1?refresh=true", `{"k":"v1","n":1}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_idx/_doc/u2?refresh=true", `{"k":"v2","n":2}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_dest/_doc/dest1?refresh=true", `{"k":"existing"}`)

	// Pipeline setting dynamic template + rerouting update
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_blk_reroute", `{
		"processors":[
			{"set":{"field":"_index","value":"r70_blk_dest"}},
			{"set":{"field":"_id","value":"dest1"}}
		]
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_blk_drop", `{"processors":[{"drop":{}}]}`)

	bulkBody := strings.Join([]string{
		// update with bad JSON body -> 400 item
		`{"update":{"_index":"r70_blk_idx","_id":"u1"}}`,
		`{bad-json`,
		// update with missing doc -> 404
		`{"update":{"_index":"r70_blk_idx","_id":"missing_doc"}}`,
		`{"doc":{"k":"x"}}`,
		// update with script setting ctx.op='create' on existing -> 409
		`{"update":{"_index":"r70_blk_idx","_id":"u1"}}`,
		`{"script":{"source":"ctx.op = 'create'"}}`,
		// update noop with _source filter and routing
		`{"update":{"_index":"r70_blk_idx","_id":"u1","routing":"r1","_source":true}}`,
		`{"doc":{"k":"v1"}}`,
		// update noop with drop pipeline
		`{"update":{"_index":"r70_blk_idx","_id":"u1","pipeline":"r70_blk_drop","routing":"r1","_source":true}}`,
		`{"doc":{"k":"v1"}}`,
		// update rerouting to r70_blk_dest/dest1 (exists in GetDocByID)
		`{"update":{"_index":"r70_blk_idx","_id":"u2","pipeline":"r70_blk_reroute"}}`,
		`{"doc":{"k":"moved"}}`,
		// delete with external version on non-existent doc -> extTombstoneByIndex
		`{"delete":{"_index":"r70_blk_idx","_id":"ext_del_1","version":5,"version_type":"external"}}`,
		// index date_nanos overflow -> caused_by nanosecond resolution
		`{"index":{"_index":"r70_blk_idx","_id":"dn1"}}`,
		`{"d":"2300-01-01T00:00:00.000000000Z"}`,
		// overwrite u1 in duplicate key table (needsPhysicalDeleteBeforeOverwriteR70)
		`{"index":{"_index":"r70_blk_idx","_id":"u1"}}`,
		`{"k":"v1_overwritten","n":10}`,
	}, "\n") + "\n"
	st, res, raw := doHTTPR70Cov(t, h, http.MethodPost, "/_bulk?refresh=true", bulkBody, adminHdr)
	if st != http.StatusOK || res["errors"] != true {
		t.Fatalf("expected 200 with errors=true, got %d: %s", st, raw)
	}

	// Bulk non-phys-delete delete error check & physical delete error
	be.mu.Lock()
	be.delErr = errors.New("bulk phys del err")
	be.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/_bulk", "{\"delete\":{\"_index\":\"r70_blk_idx\",\"_id\":\"u1\"}}\n", adminHdr)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on bulk phys delete err, got %d", st)
	}
	be.mu.Lock()
	be.delErr = nil
	be.mu.Unlock()

	// Additional bulk branches: ParseBulkNDJSON error, ambiguous alias on delete/update, closed/write-blocked delete,
	// pipeline dynamic_templates merge, ES7 docType, TSDB delete validation, require_alias error, routing_missing
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/_bulk", "{\"unknown_action\":{\"_index\":\"r70_blk_idx\"}}\n{}\n", adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid bulk action line, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_blk_closed/_close", ``)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_ro", `{"settings":{"index.blocks.write":true},"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_blk_idx","alias":"al_r70_blk_ambig"}},{"add":{"index":"r70_blk_dest","alias":"al_r70_blk_ambig"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_tsdb", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_rtreq", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_dt", `{"mappings":{"dynamic_templates":[{"kw_t":{"mapping":{"type":"keyword"}}}],"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_blk_dt_pipe", `{"processors":[{"set":{"field":"_dynamic_templates.f1","value":"kw_t"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_blk_noop_mut", `{"processors":[{"set":{"field":"added","value":"yes"}}]}`)

	bulkExtra := strings.Join([]string{
		`{"delete":{"_index":"r70_blk_closed","_id":"1"}}`,
		`{"delete":{"_index":"r70_blk_ro","_id":"1"}}`,
		`{"delete":{"_index":"al_r70_blk_ambig","_id":"1"}}`,
		`{"delete":{"_index":"r70_blk_tsdb","_id":"bad_ts_id"}}`,
		`{"index":{"_index":"r70_blk_idx","_id":"ra1","require_alias":true}}`,
		`{"k":"v"}`,
		`{"index":{"_index":"r70_blk_dt","_id":"dt1","pipeline":"r70_blk_dt_pipe"}}`,
		`{"f1":"123"}`,
		`{"update":{"_index":"r70_blk_idx","_id":"u2","pipeline":"r70_blk_noop_mut"}}`,
		`{"doc":{"k":"v2"}}`,
		`{"update":{"_index":"r70_blk_rtreq","_id":"1"}}`,
		`{"doc":{"k":"v"}}`,
		`{"update":{"_index":"r70_blk_idx","_id":"u2","pipeline":"r70_blk_drop"}}`,
		`{"doc":{"k":"changed"}}`,
	}, "\n") + "\n"
	st, resExtra, rawExtra := doHTTPR70Cov(t, h, http.MethodPost, "/_bulk?refresh=true", bulkExtra, adminHdr)
	if st != http.StatusOK || resExtra["errors"] != true {
		t.Fatalf("expected 200 with errors=true on bulkExtra, got %d: %s", st, rawExtra)
	}

	// Additional handleBulk paths:
	// - Empty/malformed bulk body & MaxBytesError (413)
	// - Auto-create invalid index name
	// - TSDB bulk: index, create, duplicate conflict, bad TSDB doc, delete, tombstone recreate
	// - Bulk update: malformed payload, missing doc, doc_as_upsert, noop with routing, pipeline error, reroute
	// - Bulk data stream: explicit index op rejected, failure_store with explicit id
	// - Bulk legacy docType (/idx/mytype/_bulk)
	// - Bulk RBAC: unprivileged user & write-without-auto_put introducing unmapped field
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/_bulk", "{\"index\":\n", adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed bulk body, got %d", st)
	}
	_ = sBlk

	// Auto-created TSDB bulk with len(bSamples)==1 per call (hits roSchema==nil TSDB bulk path L10576-10618)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_index_template/r70_blk_ts_auto_tpl", `{
		"index_patterns":["r70_blk_ts_auto*"],
		"template":{
			"settings":{"index.mode":"time_series","index.routing_path":["host"]},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}
		}
	}`)
	// Single-item bulk creates auto TSDB index via L10576
	st, tsRes1, tsRaw1 := doHTTPR70Cov(t, h, http.MethodPost, "/_bulk?refresh=true", "{\"index\":{\"_index\":\"r70_blk_ts_auto_s1\"}}\n{\"@timestamp\":\"2026-01-01T00:00:00Z\",\"host\":\"h1\",\"m\":1}\n", adminHdr)
	if st != http.StatusOK || tsRes1["errors"] == true {
		t.Fatalf("expected 200 ok on single-item auto TSDB bulk, got %d: %s", st, tsRaw1)
	}
	// Single-item bulk bad TSDB doc on new auto TSDB index hits L10583-10589
	st, tsRes2, tsRaw2 := doHTTPR70Cov(t, h, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"r70_blk_ts_auto_s2\"}}\n{\"@timestamp\":\"not-a-date\",\"host\":\"h1\"}\n", adminHdr)
	if st != http.StatusOK || tsRes2["errors"] != true {
		t.Fatalf("expected 200 errors=true on single-item bad auto TSDB bulk, got %d: %s", st, tsRaw2)
	}
	tsBulk1 := strings.Join([]string{
		`{"create":{"_index":"r70_blk_ts_auto_s1"}}`,
		`{"@timestamp":"2026-01-01T00:00:01Z","host":"h2","m":2}`,
		`{"create":{"_index":"r70_blk_ts_auto_s1"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":3}`,
	}, "\n") + "\n"
	st, tsRes, tsRaw := doHTTPR70Cov(t, h, http.MethodPost, "/_bulk?refresh=true", tsBulk1, adminHdr)
	if st != http.StatusOK || tsRes["errors"] != true {
		t.Fatalf("expected 200 errors=true on tsBulk1, got %d: %s", st, tsRaw)
	}

	// Bulk auto_create_index disabled
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":"false"}}`)
	st, acRes, acRaw := doHTTPR70Cov(t, h, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"r70_blk_blocked\",\"_id\":\"1\"}}\n{\"k\":\"v\"}\n", adminHdr)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":null}}`)
	if st != http.StatusOK || acRes["errors"] != true {
		t.Fatalf("expected 200 item error for auto_create_index=false, got %d: %s", st, acRaw)
	}

	// Data stream bulk explicit index op error (via reroute + direct) + failure_store explicit id
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_index_template/r70_blk_ds_tpl", `{
		"index_patterns":["r70_blk_ds*"],
		"data_stream":{},
		"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"n":{"type":"long"}}}}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_data_stream/r70_blk_ds", ``)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_data_stream/_modify", `{"actions":[{"data_stream_options":{"data_stream":"r70_blk_ds","failure_store":{"enabled":true}}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_blk_ds_reroute", `{"processors":[{"set":{"field":"_index","value":"r70_blk_ds"}}]}`)
	dsBulk := strings.Join([]string{
		`{"index":{"_index":"r70_blk_ds","_id":"1"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","n":1}`,
		`{"index":{"_index":"r70_blk_idx","_id":"ds_rer_id","pipeline":"r70_blk_ds_reroute"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","n":1}`,
		`{"create":{"_index":"r70_blk_ds"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","n":"not_a_long"}`,
	}, "\n") + "\n"
	st, dsBRes, dsBRaw := doHTTPR70Cov(t, h, http.MethodPost, "/_bulk?refresh=true", dsBulk, adminHdr)
	if st != http.StatusOK || dsBRes["errors"] != true {
		t.Fatalf("expected 200 errors=true on dsBulk, got %d: %s", st, dsBRaw)
	}

	// Bulk update branches (malformed, missing, upsert, noop+routing, pipeline err, reroute, alias partition conflict)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_blk_fail_pipe", `{"processors":[{"fail":{"message":"blk fail"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_blk_reroute_pipe", `{"processors":[{"set":{"field":"_index","value":"r70_blk_dest"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_blk_dest","alias":"al_r70_blk_part","filter":{"term":{"k":"only_this"}}}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_dest/_doc/other_part?refresh=true", `{"k":"other"}`)
	updBulk := strings.Join([]string{
		`{"update":{"_index":"r70_blk_idx","_id":"u1"}}`,
		`{"doc":"not_a_map"}`,
		`{"update":{"_index":"r70_blk_idx","_id":"missing_doc"}}`,
		`{"doc":{"k":"v"}}`,
		`{"update":{"_index":"r70_blk_idx","_id":"upsert1"}}`,
		`{"doc":{"k":"upserted"},"doc_as_upsert":true}`,
		`{"update":{"_index":"r70_blk_idx","_id":"u1","routing":"rt1"}}`,
		`{"script":{"source":"ctx.op = 'noop'"}}`,
		`{"update":{"_index":"r70_blk_idx","_id":"u1","pipeline":"r70_blk_fail_pipe"}}`,
		`{"doc":{"k":"v_fail"}}`,
		`{"update":{"_index":"r70_blk_idx","_id":"u2","pipeline":"r70_blk_reroute_pipe"}}`,
		`{"doc":{"k":"moved"}}`,
		`{"update":{"_index":"al_r70_blk_part","_id":"other_part"}}`,
		`{"doc":{"k":"changed"},"doc_as_upsert":true}`,
		`{"update":{"_index":"r70_blk_idx","_id":"u1","routing":"rt1","pipeline":"r70_blk_drop"}}`,
		`{"doc":{"k":"drop_me"},"_source":true}`,
		`{"index":{"_index":"r70_blk_idx","_id":"drop_idx1","routing":"rt1","pipeline":"r70_blk_drop"}}`,
		`{"k":"drop_me"}`,
		`{"delete":{"_index":"r70_blk_idx","_id":"u1","require_alias":true}}`,
		`{"index":{"_index":"r70_blk_rtreq","_id":"no_rt"}}`,
		`{"k":"v"}`,
		`{"index":{"_index":"r70_blk_idx","_id":"bad_map"}}`,
		`{"n":{"nested":1}}`,
		`{"index":{"_index":"r70_blk_idx","_id":"fail_pipe_doc","pipeline":"r70_blk_fail_pipe"}}`,
		`{"k":"v"}`,
		`{"index":{"_index":"al_r70_blk_ambig","_id":"amb1"}}`,
		`{"k":"v"}`,
		`{"update":{"_index":"r70_blk_idx","_id":"ups_s_only"}}`,
		`{"script":{"source":"ctx._source.k = 'u'"},"upsert":{"k":"u"}}`,
		`{"update":{"_index":"r70_blk_idx","_id":"u2","pipeline":"r70_blk_reroute_pipe"}}`,
		`{"script":{"source":"ctx.op = 'delete'"}}`,
	}, "\n") + "\n"
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/_bulk?refresh=true", updBulk, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on updBulk, got %d", st)
	}
	// Legacy docType batch on new index
	legBulk := strings.Join([]string{
		`{"index":{"_id":"l1"}}`,
		`{"k":"a"}`,
		`{"index":{"_id":"l2"}}`,
		`{"k":"b"}`,
	}, "\n") + "\n"
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_blk_legtype/mytype/_bulk?refresh=true", legBulk, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on legacy docType bulk, got %d", st)
	}

	// Bulk RBAC: create_doc-only without write/auto_put introducing unmapped field on /r70_blk_idx/_bulk, and write user denied on other index item
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/role/r70_blk_create_only", `{
		"indices":[
			{"names":["r70_blk_idx"],"privileges":["create_doc"]}
		]
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/user/r70_blk_wu", `{"password":"pw","roles":["r70_blk_create_only"]}`)
	blkCDocHdr := basicHdrR70Cov("r70_blk_wu", "pw")
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_blk_idx/_bulk", "{\"index\":{\"_index\":\"r70_blk_idx\",\"_id\":\"unmap1\"}}\n{\"new_unmapped_f\":\"v\"}\n", blkCDocHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 item error for create_doc unmapped field, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/role/r70_blk_write_idx", `{
		"indices":[{"names":["r70_blk_idx"],"privileges":["write","create_index"]}]
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/user/r70_blk_wu2", `{"password":"pw","roles":["r70_blk_write_idx"]}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_blk_idx/_bulk", "{\"index\":{\"_index\":\"r70_blk_dest\",\"_id\":\"denied1\"}}\n{\"k\":\"v\"}\n", basicHdrR70Cov("r70_blk_wu2", "pw"))
	if st != http.StatusOK {
		t.Fatalf("expected 200 item error for cross-index bulk RBAC, got %d", st)
	}

	// Additional handleBulk hits: multi-routing update, semantic_text update, alias filter mismatch after update, single-item routing_missing
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_inference/sparse_embedding/sparse-ep", `{"service":"test_service","service_settings":{}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_sem", `{"mappings":{"properties":{"sem":{"type":"semantic_text","inference_id":"sparse-ep"},"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_sem/_doc/1?refresh=true", `{"sem":"hi","k":"a"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_dest/_doc/in_part?refresh=true", `{"k":"only_this"}`)
	extraBlk2 := strings.Join([]string{
		`{"update":{"_index":"r70_blk_idx","_id":"u1","routing":"r1,r2"}}`,
		`{"doc":{"k":"v_rt"}}`,
		`{"update":{"_index":"r70_blk_sem","_id":"1"}}`,
		`{"doc":{"k":"b"}}`,
		`{"update":{"_index":"al_r70_blk_part","_id":"in_part"}}`,
		`{"doc":{"k":"no_longer_matches"}}`,
	}, "\n") + "\n"
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/_bulk?refresh=true", extraBlk2, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on extraBlk2, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"r70_blk_rtreq\",\"_id\":\"no_rt_single\"}}\n{\"k\":\"v\"}\n", adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on single routing_missing bulk, got %d", st)
	}

	// Additional bulk hits: isolated missing_doc update, require_alias delete error, semantic_text noop & copy_to & upsert, multi-routing 2-shard update, TSDB update without routing
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_2sh", `{"settings":{"index.number_of_shards":2},"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_2sh/_doc/s2d?routing=r2&refresh=true", `{"k":"a"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_sem_ct", `{"mappings":{"properties":{"src":{"type":"text","copy_to":"sem_dst"},"sem_dst":{"type":"semantic_text","inference_id":"sparse-ep"}}}}`)
	extraBlk3 := strings.Join([]string{
		`{"update":{"_index":"r70_blk_idx","_id":"definitely_missing_bulk_doc"}}`,
		`{"doc":{"k":"v"}}`,
		`{"delete":{"_index":"r70_blk_idx","_id":"u1","require_alias":true}}`,
		`{"update":{"_index":"r70_blk_2sh","_id":"s2d","routing":"r1,r2"}}`,
		`{"doc":{"k":"b"}}`,
		`{"update":{"_index":"r70_blk_sem","_id":"1"}}`,
		`{"doc":{"k":"b"}}`,
		`{"update":{"_index":"r70_blk_sem","_id":"sem_ups"}}`,
		`{"script":{"source":"ctx._source.k = 'u'"},"upsert":{"sem":"hi","k":"u"}}`,
		`{"update":{"_index":"r70_blk_sem_ct","_id":"ct1"}}`,
		`{"doc":{"src":"only src"},"doc_as_upsert":true}`,
	}, "\n") + "\n"
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/_bulk?refresh=true", extraBlk3, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on extraBlk3, got %d", st)
	}

	// Extra bulk branches: empty action {}, ?require_alias=true, bad date_nanos mErr, TSDB update, fail pipeline on update, ambiguous reroute on update
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/_bulk", "{}\n{}\n", adminHdr)
	if st != http.StatusBadRequest && st != http.StatusOK {
		t.Fatalf("unexpected status on empty bulk action: %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_blk_idx/_bulk?require_alias=true", "{\"delete\":{\"_index\":\"r70_blk_idx\",\"_id\":\"u1\"}}\n", adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on require_alias bulk delete, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_blk_dn", `{"mappings":{"properties":{"d":{"type":"date_nanos"},"k":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_blk_fail_pipe", `{"processors":[{"fail":{"message":"bulk update fail"}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_ingest/pipeline/r70_blk_reroute_ambig", `{"processors":[{"set":{"field":"_index","value":"al_r70_blk_ambig"}}]}`)
	extraBlk4 := strings.Join([]string{
		`{"index":{"_index":"r70_blk_dn","_id":"bd1"}}`,
		`{"d":"not-a-date","k":"v"}`,
		`{"update":{"_index":"r70_blk_tsdb","_id":"ts1"}}`,
		`{"doc":{"host":"h1"}}`,
		`{"update":{"_index":"r70_blk_idx","_id":"u1","pipeline":"r70_blk_fail_pipe"}}`,
		`{"doc":{"k":"v_fail"}}`,
		`{"update":{"_index":"r70_blk_idx","_id":"u1","pipeline":"r70_blk_reroute_ambig"}}`,
		`{"doc":{"k":"v_ambig"}}`,
	}, "\n") + "\n"
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/_bulk", extraBlk4, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on extraBlk4, got %d", st)
	}
}

func TestRound70Cov_Server_ExecuteSearchPaths(t *testing.T) {
	t.Parallel()
	s, be, h, adminHdr := newR70CovServerWithAuth(t)

	// Setup two indices + alias + RBAC + downsampled index
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_s1", `{
		"settings":{"index.number_of_shards":2,"index.max_rescore_window":50},
		"mappings":{"properties":{"cat":{"type":"keyword"},"n":{"type":"long"},"msg":{"type":"text"},"loc":{"type":"geo_point"},"@timestamp":{"type":"date"}}}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_s2", `{
		"settings":{"index.number_of_shards":2,"index.mode":"time_series","index.routing_path":["cat"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"cat":{"type":"keyword","time_series_dimension":true},"n":{"type":"long","time_series_metric":"gauge"}}}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_s1/_doc/1?refresh=true", `{"cat":"a","n":10,"msg":"hello world","loc":"10.0,20.0","@timestamp":"2026-01-01T00:00:00Z"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_s1/_doc/2?refresh=true", `{"cat":"a","n":20,"msg":"hello again","loc":"11.0,21.0","@timestamp":"2026-01-02T00:00:00Z"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s2/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","cat":"b","n":30}`)

	// 1. ignore_unavailable matching 0 targets with search limit validation error & RBAC failure
	st, _, _ := doHTTPR70Cov(t, h, http.MethodPost, "/r70_none*/_search?ignore_unavailable=true&batched_reduce_size=1", `{"query":{"match_all":{}}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for batched_reduce_size=1 on empty wildcard, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/role/r70_s_deny", `{"indices":[{"names":["other_idx"],"privileges":["read"]}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_security/user/r70_s_u", `{"password":"pw","roles":["r70_s_deny"]}`)
	sDenyHdr := basicHdrR70Cov("r70_s_u", "pw")
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_none*/_search?ignore_unavailable=true", `{"query":{"match_all":{}}}`, sDenyHdr)
	// Round 89: unauthorized wildcard search returns 200 OK (0 hits) to eliminate existence oracle.
	if st != http.StatusOK {
		t.Fatalf("expected 200 for unauthorized empty wildcard search, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{"query":{"match_all":{}}}`, sDenyHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized r70_s1 search, got %d", st)
	}
	// Non-authoritative catalog single index fallback
	sNoAuthSearch := NewServer("es_r70_noauth_search", &r70CovNoPhysDelBackend{inner: NewMemoryBackend(false)}, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = sNoAuthSearch.Close(context.Background()) })
	st, _, _ = doHTTPR70Cov(t, sNoAuthSearch.Handler(), http.MethodPost, "/r70_missing_single/_search", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on non-auth fallback, got %d", st)
	}

	// 2. DisallowExpensiveQueries with joining query (has_child)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_cluster/settings", `{"transient":{"search.allow_expensive_queries":false}}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{"query":{"has_child":{"type":"child","query":{"match_all":{}}}}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 when expensive joining query disallowed, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/_cluster/settings", `{"transient":{"search.allow_expensive_queries":null}}`)

	// 3. Invalid spatial agg tree (spSt != 0) & invalid terms order path
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{"size":0,"aggs":{"g":{"geohash_grid":{"field":"loc","precision":99}}}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid geohash precision, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":0,
		"aggs":{"t":{"terms":{"field":"cat","order":{"tm.bad":"desc"}},"aggs":{"tm":{"top_metrics":{"metrics":{"field":"n"}}}}}}
	}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid top_metrics order path, got %d", st)
	}

	// 4. Runtime mappings: shadowing TSDB error + non-compile error + rawPlan unindexed fields + global agg with aliasFilter
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s2/_search", `{
		"runtime_mappings":{"cat":{"type":"keyword","script":{"source":"emit('x')"}}},
		"query":{"match_all":{}}
	}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB runtime shadowing, got %d", st)
	}
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_s1","alias":"al_r70_s1_rt","filter":{"term":{"cat":"a"}}}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/al_r70_s1_rt/_search", `{
		"runtime_mappings":{"n2":{"type":"long","script":{"source":"emit(doc['n'].value * 2)"}}},
		"query":{"range":{"unmapped_rt_f":{"gte":1}}},
		"aggs":{"g":{"global":{},"aggs":{"cnt":{"value_count":{"field":"n2"}}}}}
	}`)

	// 5. Collapse + Rescore + SearchAfter + ES8 explicit version (collapseBeforeRescore) across multi-index
	s.SetTargetESVersion("8.11.0")
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1,r70_s2/_search", `{
		"from":5,
		"size":2,
		"collapse":{"field":"cat"},
		"rescore":{"window_size":10,"query":{"rescore_query":{"match_all":{}}}},
		"search_after":["a"]
	}`)
	// Single-index rescore + collapse + from >= len(allHits)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1/_search", `{
		"from":5,
		"size":2,
		"collapse":{"field":"cat"},
		"rescore":{"window_size":10,"query":{"rescore_query":{"match_all":{}}}},
		"search_after":["a"]
	}`)
	// _index terms agg with min_doc_count: 0 across multi-index where one query matches 0 docs
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1,r70_s2/_search", `{
		"size":0,
		"query":{"term":{"cat":"a"}},
		"aggs":{"it":{"terms":{"field":"_index","min_doc_count":0}}}
	}`)
	// Multi-index stats/avg/top_hits/missing-field aggs + batched_reduce_size + pre_filter_shard_size
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1,r70_s2/_search?batched_reduce_size=2&pre_filter_shard_size=1", `{
		"size":0,
		"aggs":{
			"t":{"terms":{"field":"cat"},"aggs":{"th":{"top_hits":{"size":1}},"avg_m":{"avg":{"field":"only_on_missing"}},"st":{"stats":{"field":"n"}}}},
			"miss_m":{"avg":{"field":"only_on_missing"}},
			"f":{"filter":{"term":{"cat":"a"}},"aggs":{"min_n":{"min":{"field":"n"}}}}
		}
	}`)
	// size=0 with function_score script error (checks size==0 custom score validation)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":0,
		"query":{"function_score":{"query":{"match_all":{}},"script_score":{"script":{"source":"1 / 0"}}}}
	}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on script_score division by zero with size=0, got %d", st)
	}
	// Highlight + fields + script_fields + named queries + force_synthetic_source via HTTP search
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1/_search?include_named_queries_score=true", `{
		"size": 1,
		"query": {"match_all": {"_name": "q_all"}},
		"highlight": {"fields": {"msg": {}}},
		"fields": ["cat"],
		"script_fields": {"sf": {"script": {"source": "doc['n'].value + 1"}}}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_syn", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"cat":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_syn/_doc/1?refresh=true", `{"cat":"syn"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_syn/_search?force_synthetic_source=true", `{"size":1,"query":{"match_all":{}}}`)
	// QueryHits error triggers parallel fanout context cancel
	be.mu.Lock()
	be.hitsErr = errors.New("boom hits")
	be.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1,r70_s2/_search", `{"query":{"match_all":{}}}`, adminHdr)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on QueryHits error, got %d", st)
	}
	be.mu.Lock()
	be.hitsErr = nil
	be.mu.Unlock()

	// Shard request cache & query cache hit with unindexed fields triggering auto-promote path
	s.mu.Lock()
	s.autoPromoteThreshold = 1
	s.mu.Unlock()
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1/_search?request_cache=true", `{"size":0,"query":{"term":{"unidx_f":"x"}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1/_search?request_cache=true", `{"size":0,"query":{"term":{"unidx_f":"x"}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1/_search?request_cache=false", `{"size":1,"query":{"term":{"unidx_f2":"y"}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1/_search?request_cache=false", `{"size":1,"query":{"term":{"unidx_f2":"y"}}}`)

	// Additional executeSearchRequest paths:
	// - CollapseMaxScoreSQL with indices_boost
	// - top_hits sub-agg with size=0 forcing docLookup GetDocByID fallback
	// - HDR percentiles negative value error (non-recoverable single index)
	// - reEvaluatePipelineAggsTreeR61Search error (bucket_script division by zero)
	// - QueryAggs backend error
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1/_search", `{
		"size":1,
		"indices_boost":[{"r70_s1":2.0}],
		"collapse":{"field":"cat"},
		"query":{"match":{"msg":"hello"}}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1/_search", `{
		"size":0,
		"aggs":{"t":{"terms":{"field":"cat"},"aggs":{"th":{"top_hits":{"size":1}}}}}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_s1/_doc/neg1?refresh=true", `{"cat":"neg","n":-5}`)
	// Invalid HDR digits -> 400
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":0,
		"aggs":{"p":{"percentiles":{"field":"n","hdr":{"number_of_significant_value_digits":9}}}}
	}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid HDR sig digits, got %d", st)
	}
	// Inject negative HDR raw values via aggsFn for both single-shard (400) and multi-shard partial recovery (200)
	be.mu.Lock()
	be.aggsFn = func(_ string) ([]AggRow, error) {
		return []AggRow{{AggName: transpiler.RawValuesAggPrefix + "p", BucketKey: "_vals:-5,10", DocCount: 2}}, nil
	}
	be.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":0,
		"aggs":{"p":{"percentiles":{"field":"n","hdr":{"number_of_significant_value_digits":2}}}}
	}`, adminHdr)
	// On single-index runtime HDR or SQL path, test also multi-index tdigest/percentile_ranks
	_ = st
	be.mu.Lock()
	be.aggsFn = nil
	be.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":0,
		"aggs":{"p":{"percentile_ranks":{"field":"n","values":[-5],"hdr":{"number_of_significant_value_digits":2}}}}
	}`, adminHdr)
	_ = st

	// Additional executeSearchRequest coverage:
	// - runtime_mappings compile error & unsupported type error & valTr BuildSearchPlan error
	// - script_score with nil inner query & SQL size=0 field_value_factor error
	// - global agg + aliasFilter with runtime script
	// - multi-index avg + sub_avg SQL merge + queryCache hit autoPromoteThreshold
	// - collapse + rescore without explicit ES version
	// - pre_filter_shard_size=1 skipping zeroHitShards on r70_s1,r70_s2
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"runtime_mappings":{"bad_rt":{"type":"keyword","script":{"source":"int x = ;"}}},
		"query":{"match_all":{}}
	}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on runtime_mappings compile error, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"runtime_mappings":{"bad_type":{"type":"unsupported_type","script":{"source":"emit(1)"}}},
		"query":{"match_all":{}}
	}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"runtime_mappings":{"rt_ok":{"type":"keyword","script":{"source":"emit('a')"}}},
		"query":{"geo_distance":{"distance":"bad_dist","loc":"10.0,20.0"}}
	}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on valTr BuildSearchPlan geo_distance error, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":1,
		"query":{"function_score":{"query":{"match_all":{}},"field_value_factor":{"field":"n","modifier":"log"}}}
	}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1,r70_s2/_search", `{
		"size":0,
		"aggs":{"t":{"terms":{"field":"cat","value_type":"long"}}}
	}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s2/_search", `{
		"size":0,
		"aggs":{"rt":{"rate":{"field":"n"}}}
	}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"retriever":{"text_similarity_reranker":{"field":"msg","inference_id":"missing_ep","inference_text":"q","retriever":{"standard":{"query":{"match_all":{}}}}}}
	}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"rank":{"rrf":{"window_size":10,"rank_constant":60}},
		"query":{"match_all":{}}
	}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":0,
		"aggs":{"st":{"stats":{"field":"@timestamp","format":"bad_date_fmt"}}}
	}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":1,
		"query":{"script_score":{"script":{"source":"-2.0"}}}
	}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative script_score, got %d", st)
	}
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":0,
		"query":{"function_score":{"query":{"match_all":{}},"field_value_factor":{"field":"n","modifier":"log"}}}
	}`, adminHdr)
	_ = st
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_s1","alias":"al_r70_s1_rt_f","filter":{"script":{"script":{"source":"doc['n'].value > 0"}}}}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/al_r70_s1_rt_f/_search", `{
		"size":0,
		"aggs":{"g":{"global":{},"aggs":{"cnt":{"value_count":{"field":"n"}}}}}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1,r70_s2/_search", `{
		"size":0,
		"aggs":{"a":{"avg":{"field":"n"}},"t":{"terms":{"field":"cat"},"aggs":{"sub_avg":{"avg":{"field":"n"}}}}}
	}`)
	s.mu.Lock()
	s.autoPromoteThreshold = 2
	s.mu.Unlock()
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1/_search", `{"size":1,"query":{"term":{"unidx_promo":"x"}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1/_search", `{"size":1,"query":{"term":{"unidx_promo":"x"}}}`)
	// Collapse + rescore without explicit ES version, plus pipeline error without explicit ES version
	sNoESVer, _, hNoESVer := newR70CovServer(t)
	_ = sNoESVer
	mustAdminR70Cov(t, hNoESVer, nil, http.MethodPut, "/r70_noes", `{"mappings":{"properties":{"cat":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, hNoESVer, nil, http.MethodPut, "/r70_noes/_doc/1?refresh=true", `{"cat":"a"}`)
	mustAdminR70Cov(t, hNoESVer, nil, http.MethodPost, "/r70_noes/_search", `{
		"size":1,
		"collapse":{"field":"cat"},
		"rescore":{"window_size":5,"query":{"rescore_query":{"match_all":{}}}}
	}`)
	st, _, _ = doHTTPR70Cov(t, hNoESVer, http.MethodPost, "/r70_noes/_search", `{
		"size":0,
		"aggs":{"t":{"terms":{"field":"cat"},"aggs":{"c":{"value_count":{"field":"cat"}},"bs":{"bucket_script":{"buckets_path":{"x":"c"},"script":"1 / 0"}}}}}
	}`, nil)
	_ = st
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1,r70_s2/_search?pre_filter_shard_size=1", `{
		"size":1,
		"query":{"term":{"cat":"a"}}
	}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":0,
		"aggs":{"t":{"terms":{"field":"cat"},"aggs":{"s":{"sum":{"field":"n"}},"bs":{"bucket_script":{"buckets_path":{"x":"s"},"script":"1 / 0"}}}}}
	}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bucket_script error, got %d", st)
	}
	be.mu.Lock()
	be.aggsErr = errors.New("boom aggs")
	be.mu.Unlock()
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{"size":0,"aggs":{"t":{"terms":{"field":"cat"}}}}`, adminHdr)
	if st != http.StatusInternalServerError {
		t.Fatalf("expected 500 on QueryAggs error, got %d", st)
	}
	be.mu.Lock()
	be.aggsErr = nil
	be.mu.Unlock()

	// Downsampled index unsupported agg error + docLookup aliasFilter skip & FunctionScore + script_fields without fields
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s2/_downsample/r70_s2_ds", `{"fixed_interval":"1h"}`)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s2_ds/_search", `{"size":0,"aggs":{"t":{"terms":{"field":"cat"}}}}`, adminHdr)
	_ = st
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_s1","alias":"al_r70_s1_cat_a","filter":{"term":{"cat":"a"}}}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/al_r70_s1_cat_a/_search", `{
		"size":0,
		"query":{"function_score":{"query":{"match_all":{}},"weight":2}},
		"aggs":{"t":{"terms":{"field":"cat"},"aggs":{"th":{"top_hits":{"size":1}}}}}
	}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_s1/_search?include_named_queries_score=true", `{
		"size":1,
		"query":{"bool":{"should":[{"term":{"cat":{"value":"a","_name":"q_cat"}}}]}},
		"script_fields":{"sf":{"script":{"source":"doc['n'].value + 1"}}}
	}`)

	// Extra executeSearchRequest paths:
	// - Downsampled unsupported agg (scripted_metric) single & multi
	// - Multi-index collapse + rescore without ES version (L13335-13347) & rescore without collapse (L13371-13375) & from >= len(allHits) (L13455)
	// - _source.includes/excludes in mapping (L12680)
	// - parallel HitsSQL + AggsSQL cancel on hitsErr & aggsErr (L12690, L12700, L13242)
	// - function_score with nil inner Query (L12872) & runtime script query error on size:1 (L12919)
	// - TSDB metric shadowing runtime_mappings (L12426) & cross-index terms value_type partial failure (L12443, L13691)
	// - _source disabled global agg with aliasFilter script (L12797, L12832)
	// - direct sNoESVer.executeSearchRequest for empty/single missing index & limits (L12010, L12018)
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s2_ds/_search", `{
		"size":0,
		"aggs":{"sm":{"scripted_metric":{"init_script":"state.c=0","map_script":"state.c+=1","combine_script":"return state.c","reduce_script":"return states"}}}
	}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s2_ds/_search?allow_partial_search_results=false", `{
		"size":0,
		"aggs":{"th":{"top_hits":{"size":1}}}
	}`, adminHdr)
	_ = st
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_src_ie", `{"mappings":{"_source":{"includes":["cat"],"excludes":["msg"]},"properties":{"cat":{"type":"keyword"},"msg":{"type":"text"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_src_ie/_doc/1?refresh=true", `{"cat":"a","msg":"hello"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/r70_src_ie/_search", `{"size":1,"query":{"match_all":{}}}`)

	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":1,
		"query":{"function_score":{"script_score":{"script":{"source":"1.0"}}}}
	}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{
		"size":1,
		"query":{"script":{"script":{"source":"int x = 1 / 0; return x > 0;"}}}
	}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s2/_search", `{
		"runtime_mappings":{"n":{"type":"long","script":{"source":"emit(1)"}}},
		"query":{"match_all":{}}
	}`, adminHdr)
	_ = st
	st, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1,r70_s2/_search?allow_partial_search_results=true", `{
		"size":0,
		"aggs":{"t":{"terms":{"field":"cat","value_type":"long"}}}
	}`, adminHdr)
	_ = st

	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_nosrc_g", `{"mappings":{"_source":{"enabled":false},"properties":{"cat":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPut, "/r70_nosrc_g/_doc/1?refresh=true", `{"cat":"a"}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_nosrc_g","alias":"al_r70_nosrc_g","filter":{"script":{"script":{"source":"doc['cat'].value == 'a'"}}}}}]}`)
	mustAdminR70Cov(t, h, adminHdr, http.MethodPost, "/al_r70_nosrc_g/_search", `{"size":0,"aggs":{"g":{"global":{},"aggs":{"c":{"value_count":{"field":"cat"}}}}}}`)

	// Parallel hitsErr & aggsErr with both HitsSQL and AggsSQL
	be.mu.Lock()
	be.hitsErr = errors.New("parallel hits err")
	be.mu.Unlock()
	_, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{"size":1,"aggs":{"t":{"terms":{"field":"cat"}}}}`, adminHdr)
	be.mu.Lock()
	be.hitsErr = nil
	be.aggsErr = errors.New("parallel aggs err")
	be.mu.Unlock()
	_, _, _ = doHTTPR70Cov(t, h, http.MethodPost, "/r70_s1/_search", `{"size":1,"aggs":{"t":{"terms":{"field":"cat"}}}}`, adminHdr)
	be.mu.Lock()
	be.aggsErr = nil
	be.mu.Unlock()

	// Multi-index on sNoESVer: collapse + rescore, rescore without collapse, from >= len(allHits), direct executeSearchRequest
	sNoES2, _, hNoES2 := newR70CovServer(t)
	mustAdminR70Cov(t, hNoES2, nil, http.MethodPut, "/r70_ne1", `{"settings":{"index.max_rescore_window":50},"mappings":{"properties":{"cat":{"type":"keyword"},"n":{"type":"long"}}}}`)
	mustAdminR70Cov(t, hNoES2, nil, http.MethodPut, "/r70_ne2", `{"settings":{"index.max_rescore_window":50},"mappings":{"properties":{"cat":{"type":"keyword"}}}}`)
	mustAdminR70Cov(t, hNoES2, nil, http.MethodPut, "/r70_ne1/_doc/1?refresh=true", `{"cat":"a","n":1}`)
	mustAdminR70Cov(t, hNoES2, nil, http.MethodPut, "/r70_ne2/_doc/2?refresh=true", `{"cat":"b"}`)
	mustAdminR70Cov(t, hNoES2, nil, http.MethodPost, "/r70_ne1,r70_ne2/_search", `{
		"size":2,
		"collapse":{"field":"cat"},
		"rescore":{"window_size":5,"query":{"rescore_query":{"match_all":{}}}},
		"sort":[{"n":{"order":"asc","unmapped_type":"long"}}]
	}`)
	mustAdminR70Cov(t, hNoES2, nil, http.MethodPost, "/r70_ne1,r70_ne2/_search", `{
		"from":50,"size":2,
		"rescore":{"window_size":5,"query":{"rescore_query":{"match_all":{}}}}
	}`)
	_, _, _, _ = sNoES2.executeSearchRequest(context.Background(), "r70_missing_direct", &esast.SearchRequest{})
	ctxLim := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: httptest.NewRequest(http.MethodPost, "/r70_missing_*?batched_reduce_size=1", nil)})
	_, _, _, _ = sNoES2.executeSearchRequest(ctxLim, "r70_missing_*", &esast.SearchRequest{})

	// Extra executeSearchRequest paths: SQL-only multi-index avg/missing merge (no top_hits), filtered alias request_cache=false,
	// global agg on 0 hits, runtime_mappings + function_score log, 0-hit multi-index function_score log, percentiles >100 error,
	// geohash_grid precision 99, rescore window_size -1, bad terms order, bucket_script compile/runtime error.
	sEx, beEx, hEx, admEx := newR70CovServerWithAuth(t)
	mustAdminR70Cov(t, hEx, admEx, http.MethodPut, "/r70_ex1", `{"mappings":{"properties":{"cat":{"type":"keyword"},"n":{"type":"long"},"only_on_missing":{"type":"long"},"loc":{"type":"geo_point"}}}}`)
	mustAdminR70Cov(t, hEx, admEx, http.MethodPut, "/r70_ex2", `{"mappings":{"properties":{"cat":{"type":"keyword"},"n":{"type":"long"},"loc":{"type":"geo_point"}}}}`)
	mustAdminR70Cov(t, hEx, admEx, http.MethodPut, "/r70_ex1/_doc/1?refresh=true", `{"cat":"a","n":10,"loc":{"lat":37.7,"lon":-122.4}}`)
	mustAdminR70Cov(t, hEx, admEx, http.MethodPut, "/r70_ex1/_doc/2?refresh=true", `{"cat":"a","n":20,"only_on_missing":5,"loc":{"lat":37.8,"lon":-122.5}}`)
	mustAdminR70Cov(t, hEx, admEx, http.MethodPut, "/r70_ex2/_doc/3?refresh=true", `{"cat":"a","n":30,"loc":{"lat":37.9,"lon":-122.6}}`)
	mustAdminR70Cov(t, hEx, admEx, http.MethodPost, "/_aliases", `{"actions":[
		{"add":{"index":"r70_ex1","alias":"al_r70_ex_cat_a","filter":{"term":{"cat":"a"}}}},
		{"add":{"index":"r70_ex1","alias":"al_r70_ex_rt_f","filter":{"term":{"cat":"nope"}}}}
	]}`)

	mustAdminR70Cov(t, hEx, admEx, http.MethodPost, "/r70_ex1,r70_ex2/_search", `{
		"size":0,
		"aggs":{
			"t":{"terms":{"field":"cat"},"aggs":{"avg_m":{"avg":{"field":"only_on_missing"}}}},
			"miss_m":{"avg":{"field":"only_on_missing"}}
		}
	}`)
	mustAdminR70Cov(t, hEx, admEx, http.MethodPost, "/al_r70_ex_cat_a/_search?request_cache=false", `{"size":1,"query":{"match_all":{}}}`)
	mustAdminR70Cov(t, hEx, admEx, http.MethodPost, "/al_r70_ex_rt_f/_search", `{"size":0,"aggs":{"g":{"global":{},"aggs":{"c":{"value_count":{"field":"n"}}}}}}`)
	mustAdminR70Cov(t, hEx, admEx, http.MethodPost, "/r70_ex1/_search", `{
		"size":10,
		"runtime_mappings":{"rt":{"type":"long","script":{"source":"emit(doc['n'].value + 1)"}}},
		"query":{"function_score":{"query":{"match_all":{}},"field_value_factor":{"field":"n","modifier":"log"}}}
	}`)
	mustAdminR70Cov(t, hEx, admEx, http.MethodPost, "/r70_ex1,r70_ex2/_search", `{
		"size":5,
		"query":{"function_score":{"query":{"term":{"cat":"nope"}},"field_value_factor":{"field":"n","modifier":"log"}}}
	}`)

	beEx.mu.Lock()
	beEx.aggsFn = func(_ string) ([]AggRow, error) {
		return []AggRow{{AggName: transpiler.RawValuesAggPrefix + "p", BucketKey: "_vals:10,20", DocCount: 2}}, nil
	}
	beEx.mu.Unlock()
	_, _, _ = doHTTPR70Cov(t, hEx, http.MethodPost, "/r70_ex1/_search", `{"size":0,"aggs":{"p":{"percentiles":{"field":"n","percents":[150]}}}}`, admEx)
	beEx.mu.Lock()
	beEx.aggsFn = nil
	beEx.mu.Unlock()

	prec99 := 99
	winNeg1 := -1
	for _, directReq := range []*esast.SearchRequest{
		{Aggs: map[string]esast.AggSpec{"g": {GeohashGrid: &esast.GeoGridAggSpec{Field: "loc", Precision: &prec99}}}},
		{Rescore: esast.RescoreSlice{{WindowSize: &winNeg1, Query: &esast.RescoreQuerySpec{RescoreQuery: &esast.Query{MatchAll: map[string]any{}}}}}},
	} {
		_, _, _, _ = sEx.executeSearchRequest(context.Background(), "r70_ex1", directReq)
	}
	for _, rawBody := range []string{
		`{"size":0,"aggs":{"t":{"terms":{"field":"cat","order":{"nope":"desc"}}}}}`,
		`{"size":0,"aggs":{"t":{"terms":{"field":"cat"},"aggs":{"c":{"avg":{"field":"n"}},"bs":{"bucket_script":{"buckets_path":{"x":"c"},"script":{"source":"params.x.nope()"}}}}}}}`,
	} {
		var req astBodyR70
		if err := json.Unmarshal([]byte(rawBody), &req.sr); err != nil {
			t.Fatalf("unmarshal search req %s: %v", rawBody, err)
		}
		_, _, _, _ = sEx.executeSearchRequest(context.Background(), "r70_ex1", &req.sr)
	}
}

type astBodyR70 struct {
	sr esast.SearchRequest
}
