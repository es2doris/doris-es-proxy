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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound96_StrictNereidsGuards(t *testing.T) {
	t.Parallel()
	// 1. array_median( rejected by strict pre-normalization check.
	if err := checkStrictNereidsSQLTypesR63Mem("SELECT array_median(`vals`) FROM `db`.`t`"); err == nil {
		t.Fatalf("expected checkStrictNereidsSQLTypesR63Mem to reject array_median(")
	}
	// 2. MATCH_* / SEARCH with CHAR( rejected post-normalization.
	if err := CheckStrictNereidsNormalizedSQLR94("SELECT * FROM t WHERE `msg` MATCH_ALL CHAR(31)"); err == nil {
		t.Fatalf("expected CheckStrictNereidsNormalizedSQLR94 to reject MATCH_ALL CHAR(")
	}
	if err := CheckStrictNereidsNormalizedSQLR94("SELECT * FROM t WHERE SEARCH(CHAR(31))"); err == nil {
		t.Fatalf("expected CheckStrictNereidsNormalizedSQLR94 to reject SEARCH(CHAR(")
	}
	// 3. LATERAL VIEW EXPLODE(`_nel`) before INNER JOIN rejected when _nel not defined earlier on LHS.
	badLV := "SELECT * FROM `base_matched` LATERAL VIEW EXPLODE(`_nel`) _t AS `_el` INNER JOIN (SELECT `_id` FROM t) j ON `base_matched`.`_id` = j.`_id`"
	if err := CheckStrictNereidsNormalizedSQLR94(badLV); err == nil {
		t.Fatalf("expected CheckStrictNereidsNormalizedSQLR94 to reject unbound `_nel` before INNER JOIN")
	}
	goodLV := "SELECT * FROM `base_matched` LATERAL VIEW EXPLODE(`items`) _t1 AS `_nel` LATERAL VIEW EXPLODE(`_nel`.`sub`) _t2 AS `_el` INNER JOIN (SELECT `_id` FROM t) j ON `base_matched`.`_id` = j.`_id`"
	if err := CheckStrictNereidsNormalizedSQLR94(goodLV); err != nil {
		t.Fatalf("unexpected error for valid chained LATERAL VIEW: %v", err)
	}
}

func TestRound96_MemBackendArrayFilterSortElementAtAndRnScope(t *testing.T) {
	t.Parallel()
	row := map[string]any{
		"nums": []any{30.0, nil, 10.0, 20.0},
	}
	filtered := resolveColumnValue(row, "ARRAY_FILTER(_m -> _m IS NOT NULL, `nums`)")
	arrF, okF := filtered.([]any)
	if !okF || len(arrF) != 3 {
		t.Fatalf("expected 3 filtered elements, got %#v", filtered)
	}
	sorted := resolveColumnValue(row, "ARRAY_SORT(ARRAY_FILTER(_m -> _m IS NOT NULL, `nums`))")
	arrS, okS := sorted.([]any)
	if !okS || len(arrS) != 3 || arrS[0] != 10.0 || arrS[1] != 20.0 || arrS[2] != 30.0 {
		t.Fatalf("expected sorted [10 20 30], got %#v", sorted)
	}
	elem := resolveColumnValue(row, "ELEMENT_AT(ARRAY_SORT(ARRAY_FILTER(_m -> _m IS NOT NULL, `nums`)), 2)")
	if elem != 20.0 {
		t.Fatalf("expected ELEMENT_AT(..., 2) = 20, got %#v", elem)
	}

	// _rn_scope_0 unwrapping.
	base := []map[string]any{{"_id": "d1", "k": "a"}, {"_id": "d2", "k": "b"}}
	scopedFrom := "(SELECT `base_matched`.*, `_rn_dedup_0`.`_rn_bkey_0` FROM `base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_0`, `k` AS `_rn_bkey_0` FROM `base_matched` WHERE `k` = 'a') `_rn_dedup_0` ON `base_matched`.`_id` = `_rn_dedup_0`.`_rn_id_0`) `_rn_scope_0`"
	gotRows := expandFromClauseRows(base, scopedFrom, "")
	if len(gotRows) != 1 || gotRows[0]["_id"] != "d1" || gotRows[0]["_rn_bkey_0"] != "a" {
		t.Fatalf("unexpected _rn_scope_0 rows: %#v", gotRows)
	}
}

func TestRound96_BM25UnicodeSQLAndBackfillCutoffPruning(t *testing.T) {
	t.Parallel()
	// Unicode Turkish dotless/dotted I must not panic or mis-align WHERE slicing.
	sqlStr := "SELECT * FROM t WHERE `title` = 'İıß' AND (`__DORIS_DELETE_SIGN__` = 0) LIMIT 10"
	pred := extractOuterWherePredicateR67(sqlStr)
	if !strings.Contains(pred, "İıß") {
		t.Fatalf("expected unicode literal preserved in extracted predicate, got %q", pred)
	}

	// Backfill cutoff pruning on Server.Close().
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	srv.lastBackfillCutoffByTbl.Store("es_db\x00tbl_a", int64(123))
	_ = srv.Close(context.Background())
	if _, exists := srv.lastBackfillCutoffByTbl.Load("es_db\x00tbl_a"); exists {
		t.Fatalf("expected lastBackfillCutoffByTbl cleared on Server.Close()")
	}
}
