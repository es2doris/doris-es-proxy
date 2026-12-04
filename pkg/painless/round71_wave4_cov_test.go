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

package painless

import (
	"encoding/json"
	"testing"
)

func TestRound71Wave4_TemporalAndCollectionCoverage(t *testing.T) {
	t.Parallel()
	scripts := []string{
		`def d = DayOfWeek.MONDAY; return d.plus(2).toString() + ":" + d.minus(1).toString();`,
		`def m = Month.JANUARY; return m.plus(3).toString() + ":" + m.minus(2).toString();`,
		`def y = Year.of(2024); return y.plus(Period.ofYears(2)).getValue();`,
		`def p1 = Period.of(1, 2, 3); def p2 = Period.of(0, 1, 2); return p1.plus(p2).getDays() + p1.minus(p2).getMonths();`,
		`def md = MonthDay.of(3, 15); return md.withMonth(5).withDayOfMonth(20).toString();`,
		`def m = ['a': 10, 'b': 'x']; return m.containsValue('x') && !m.containsValue('y');`,
		`def bs = new BitSet(); bs.set(1, 4); def sub = bs.get(0, 5); return sub.cardinality() + (bs.get(1) ? 1 : 0);`,
		`def l = ['a', 'c']; l.add(1, 'b'); return l.size();`,
	}
	for _, src := range scripts {
		doc := map[string]any{"items": []any{"x", "y"}}
		if _, err := Eval(doc, src, nil); err != nil {
			t.Fatalf("script %q failed: %v", src, err)
		}
	}

	// Update script List.add(idx, val) & List.add(val) on ctx._source & params
	updScripts := []string{
		`ctx._source.tags.add(1, 'mid'); ctx._source.tags.add('end');`,
		`def localTags = ctx._source.tags; localTags.add(0, 'first');`,
	}
	for _, src := range updScripts {
		rawDoc := json.RawMessage(`{"tags":["a","b"]}`)
		if _, err := ApplyUpdate(rawDoc, &UpdateRequest{Script: &ScriptSpec{Source: src}}); err != nil {
			t.Fatalf("update script %q failed: %v", src, err)
		}
	}

	// MonthDay validation error branch
	if _, err := Eval(map[string]any{}, `return MonthDay.of(2, 10).withMonth(13);`, nil); err == nil {
		t.Fatal("expected error for MonthDay.withMonth(13)")
	}
	if _, err := Eval(map[string]any{}, `return MonthDay.of(2, 10).withDayOfMonth(31);`, nil); err == nil {
		t.Fatal("expected error for MonthDay.withDayOfMonth(31) in Feb")
	}
}
