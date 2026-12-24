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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound91Doris41_RE2BackrefAndBM25ScoreWalk(t *testing.T) {
	t.Parallel()

	if got := dorisRE2ReplToGoR91(`\1-$foo-\\2`); got != `$1-$$foo-\2` {
		t.Fatalf("dorisRE2ReplToGoR91 = %q, want %q", got, `$1-$$foo-\2`)
	}
	row := map[string]any{"ts": "2024-01-15T12:00:00.123456789Z"}
	val, ok := evalColumnFuncR63MemMemoR85(row, `REGEXP_REPLACE(ts, '(\.[0-9]{6})[0-9]+', '\\1')`, 0, nil)
	if !ok || val != "2024-01-15T12:00:00.123456Z" {
		t.Fatalf("REGEXP_REPLACE with RE2 \\1 = %#v (ok=%v)", val, ok)
	}

	if !scriptFieldsUseScoreR91(map[string]any{"s": map[string]any{"script": map[string]any{"source": "_score * 2"}}}) {
		t.Fatal("expected scriptFieldsUseScoreR91 true")
	}
	compAgg := map[string]esast.AggSpec{
		"c": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"k": {Terms: &esast.TermsAggSpec{Field: "a", Script: map[string]any{"source": "_score"}}}},
				},
			},
		},
	}
	if !aggsNeedBM25ScoreR81(compAgg) {
		t.Fatal("expected composite _score script to trigger BM25 stats")
	}
	adhAgg := map[string]esast.AggSpec{
		"a": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts", Script: map[string]any{"source": "_score"}}},
	}
	if !aggsNeedBM25ScoreR81(adhAgg) {
		t.Fatal("expected auto_date_histogram _score script to trigger BM25 stats")
	}
}

func TestRound91Doris41_ScoreTopNOrderByGuard(t *testing.T) {
	t.Parallel()

	bad := "SELECT `_id`, `_version`, `_source`, score() AS `_score`, CAST(-1 AS BIGINT) AS `_total_hits` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 ORDER BY `_score` DESC, `_id` ASC LIMIT 1 OFFSET 0"
	if err := checkStrictNereidsSQLTypesR63Mem(bad); err == nil || !strings.Contains(err.Error(), "TopN must have exactly one ordering expression for score() push down optimization") {
		t.Fatalf("expected Doris 4.1.3 score() TopN error, got: %v", err)
	}

	good := "SELECT `_id`, `_version`, `_source`, score() AS `_score`, CAST(-1 AS BIGINT) AS `_total_hits` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 ORDER BY `_score` DESC LIMIT 1 OFFSET 0"
	if err := checkStrictNereidsSQLTypesR63Mem(good); err != nil {
		t.Fatalf("expected single-expression score() ORDER BY to pass, got: %v", err)
	}

	nonScore := "SELECT `_id`, `_version`, `_source`, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 ORDER BY `_score` DESC, `_id` ASC LIMIT 1 OFFSET 0"
	if err := checkStrictNereidsSQLTypesR63Mem(nonScore); err != nil {
		t.Fatalf("expected non-score() multi-column ORDER BY to pass, got: %v", err)
	}
}
