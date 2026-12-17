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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound80_QueryTimeoutHintAndVariantCapNonPoisoning(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	rawSQL := "SELECT `_id` FROM `es_db`.`t1` WHERE `__DORIS_DELETE_SIGN__` = 0"
	hinted := injectDorisQueryTimeoutHintR80(ctx, rawSQL)
	if !strings.Contains(hinted, "/*+ SET_VAR(query_timeout=") || !strings.HasPrefix(hinted, "SELECT /*+ SET_VAR(query_timeout=") {
		t.Fatalf("expected SET_VAR(query_timeout=...) hint in SELECT, got: %q", hinted)
	}
	// With CTE prefix
	cteSQL := "WITH `base_matched` AS (SELECT * FROM `t1`) SELECT `_agg_name` FROM `base_matched`"
	hintedCTE := injectDorisQueryTimeoutHintR80(ctx, cteSQL)
	if !strings.Contains(hintedCTE, "SELECT /*+ SET_VAR(query_timeout=") {
		t.Fatalf("expected SET_VAR hint inside trailing SELECT of CTE, got: %q", hintedCTE)
	}
	// Without deadline: unchanged
	if same := injectDorisQueryTimeoutHintR80(context.Background(), rawSQL); same != rawSQL {
		t.Fatalf("expected no hint without deadline, got: %q", same)
	}

	// E-7412 / subcolumn VARIANT error must NOT classify as missing column and must allow ClearTableColCaps.
	sqlB := &DorisSQLBackend{tableColCaps: make(map[string]uint8)}
	err7412 := errors.New("Error 1105 (HY000): [E-7412] Invalid type for variant column")
	if !isDorisVariantRawDocProjectionError(err7412) {
		t.Fatalf("expected E-7412 error to classify as variant raw doc projection error")
	}
	if isMissingColumnSQLError(err7412) {
		t.Fatalf("E-7412 variant error must not classify as missing column error")
	}
	sqlB.tableColCaps["es_db\x00t1"] = tableColCapSkipRawDoc
	sqlB.ClearTableColCaps("es_db", "t1")
	if len(sqlB.tableColCaps) != 0 {
		t.Fatalf("expected ClearTableColCaps to evict cached caps")
	}
}

func TestRound80_BackfillDedupAndCutoffHelpers(t *testing.T) {
	t.Parallel()

	hits := []HitRow{
		{ID: "d1", Version: 1, Index: "i1"},
		{ID: "d2", Version: 1, Index: "i1"},
		{ID: "d1", Version: 2, Index: "i1"},
	}
	deduped := dedupBackfillHitsByIDR80(hits)
	if len(deduped) != 2 || deduped[0].ID != "d1" || deduped[1].ID != "d2" {
		t.Fatalf("unexpected deduped hits: %+v", deduped)
	}
	if deduped[0].Version != 2 {
		t.Fatalf("expected latest duplicate row preserved for d1, got version %d", deduped[0].Version)
	}

	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = srv.Close(context.Background()) }()
	tCut, cutLit := srv.nextBackfillCutoffR80(context.Background(), nil)
	if tCut.IsZero() || cutLit == "" {
		t.Fatalf("expected non-empty backfill cutoff, got %v %q", tCut, cutLit)
	}
}

func TestRound80_QueryCacheDigestReuseAndAuthEpochMemo(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = srv.Close(context.Background()) }()

	req1 := httptest.NewRequest(http.MethodGet, "/idx/_search", nil)
	req1.Header.Set("Authorization", "Basic dXNlcjE6cGFzcw==")
	d1 := srv.computeAuthPrincipalDigestHexR80(req1)
	d2 := srv.computeAuthPrincipalDigestHexR80(req1)
	if d1 == "" || d1 != d2 {
		t.Fatalf("expected deterministic memoized auth digest, got %q vs %q", d1, d2)
	}
	srv.bumpSecurityEpoch()
	d3 := srv.computeAuthPrincipalDigestHexR80(req1)
	if d3 == "" || d3 == d1 {
		t.Fatalf("expected security epoch bump to invalidate auth digest memo (%q vs %q)", d1, d3)
	}

	qc := srv.queryCache
	qc.Configure(30*time.Second, 64)
	var sr esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"size":2,"query":{"match_all":{}}}`), &sr)
	dk := qc.BuildKeyDigestForAuthWithParams([]string{"idx"}, &sr, d3, nil)
	if !dk.Valid {
		t.Fatalf("expected valid cache digest key")
	}
	qc.PutWithMetaByDigest(dk, []string{"idx"}, map[string]any{"hits": map[string]any{"total": map[string]any{"value": 1}}}, []string{"dyn_f"})
	raw, unindexed, hit := qc.GetRawByDigestWithMeta(dk)
	if !hit || len(raw) == 0 || len(unindexed) != 1 || unindexed[0] != "dyn_f" {
		t.Fatalf("expected cache hit by precomputed digest, got hit=%v unindexed=%v", hit, unindexed)
	}
}

func TestRound80_SelectTargetBaseFastPath(t *testing.T) {
	t.Parallel()

	cl := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "http://127.0.0.1:8030",
		Database:       "es_db",
	})
	cl.SetDiscoveredBEs([]string{"http://127.0.0.1:8040"})
	base, direct := cl.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)
	if !direct || base != "http://127.0.0.1:8040" {
		t.Fatalf("expected direct BE fast path http://127.0.0.1:8040, got base=%q direct=%v", base, direct)
	}
	cl.evictBEBase("http://127.0.0.1:8040")
	base2, direct2 := cl.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)
	if direct2 || base2 != "http://127.0.0.1:8030" {
		t.Fatalf("expected fallback to FE after BE eviction, got base=%q direct=%v", base2, direct2)
	}
}
