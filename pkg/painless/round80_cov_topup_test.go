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
	"testing"
)

func TestRound80TopUp_EvalOptionalSummaryAndAssignErrors(t *testing.T) {
	t.Parallel()

	// Explicit return with params tracking + implicit trailing condition + painlessExceptionError panic recovery
	res, err := Eval(map[string]any{"x": 5}, `int y = doc['x'].value + 1; return y;`, map[string]any{})
	if err != nil || res != int64(6) {
		t.Fatalf("expected 6, got %v err=%v", res, err)
	}
	resCond, err := Eval(map[string]any{"x": 5}, `int y = doc['x'].value; y > 2 && y < 10`, map[string]any{})
	if err != nil || resCond != true {
		t.Fatalf("expected true condition, got %v err=%v", resCond, err)
	}
	if _, err := Eval(map[string]any{}, `throw new IllegalArgumentException("bad_arg");`, nil); err == nil {
		t.Fatalf("expected exception error")
	}

	// SummaryStatistics.toString(), Optional.stream()/empty/non-empty & toArray(), empty list mutation
	doc := map[string]any{
		"xs":  []any{int64(1), int64(2), int64(3)},
		"bad": nil,
	}
	stRes, err := Eval(doc, `
		DoubleSummaryStatistics dss = new DoubleSummaryStatistics();
		dss.accept(2.5);
		Optional opt = Optional.of("v");
		Optional emptyOpt = Optional.empty();
		def arr1 = opt.stream().collect(Collectors.toList());
		def arr2 = emptyOpt.stream().collect(Collectors.toList());
		Object[] typed = arr1.toArray();
		return dss.toString() + "|" + typed.length + "|" + arr2.size();
	`, nil)
	if err != nil || stRes == nil {
		t.Fatalf("summary statistics & optional eval failed: %v err=%v", stRes, err)
	}

	// NPE on null list .clear() and BigDecimal divide error
	if _, err := Eval(doc, `doc['bad'].clear(); return 1;`, nil); err == nil {
		t.Fatalf("expected NPE on null list clear")
	}
	if _, err := Eval(doc, `return BigDecimal.valueOf(1).divide(BigDecimal.valueOf(0));`, nil); err == nil {
		t.Fatalf("expected ArithmeticException on BigDecimal divide by zero")
	}
}

func TestRound80TopUp_DayOfWeekAddListAssignAndBigDecimal(t *testing.T) {
	t.Parallel()

	// DayOfWeek & Month .getValue() on string literals (eval.go:6781-6806)
	resDOW, err := Eval(map[string]any{}, `
		int sum = "MONDAY".getValue() + "TUESDAY".getValue() + "WEDNESDAY".getValue() +
			"THURSDAY".getValue() + "FRIDAY".getValue() + "SATURDAY".getValue() + "SUNDAY".getValue() +
			"JANUARY".getValue() + "FEBRUARY".getValue() + "MARCH".getValue() + "APRIL".getValue() +
			"MAY".getValue() + "JUNE".getValue() + "JULY".getValue() + "AUGUST".getValue() +
			"SEPTEMBER".getValue() + "OCTOBER".getValue() + "NOVEMBER".getValue() + "DECEMBER".getValue();
		return sum;
	`, nil)
	if err != nil || resDOW != int64(28+78) {
		t.Fatalf("expected 106, got %v err=%v", resDOW, err)
	}

	// return(expr) without space + trailing _agg state mutation (eval.go:4163-4181)
	resRet, err := Eval(map[string]any{}, `int x = 3; return(x + 4)`, map[string]any{})
	if err != nil || resRet != int64(7) {
		t.Fatalf("expected 7, got %v err=%v", resRet, err)
	}
	aggParams := map[string]any{"_agg": map[string]any{"total": int64(0)}, "state": map[string]any{"sum": int64(0)}}
	if _, err := Eval(map[string]any{}, `state.sum = 5`, aggParams); err != nil {
		t.Fatalf("expected state.sum mutation to succeed, got %v", err)
	}
	if _, err := Eval(map[string]any{}, `params._agg['k'] = 9`, aggParams); err != nil {
		t.Fatalf("expected params._agg mutation to succeed, got %v", err)
	}

	// 2-arg List.add(idx, val) & 1-arg List.add(val) on ctx._source, params, and local array (eval.go:8035-8120)
	srcMut := map[string]any{"tags": []any{"b"}}
	pMut := map[string]any{"arr": []any{"y"}}
	resAdd, err := Eval(srcMut, `
		ctx._source.tags.add(0, "a");
		ctx._source.tags.add("c");
		params.arr.add(0, "x");
		params.arr.add("z");
		def loc = ["one", "two"];
		loc.add(1, "mid");
		return ctx._source.tags.size() + params.arr.size() + loc.size();
	`, pMut)
	if err != nil || resAdd != int64(9) {
		t.Fatalf("expected 9, got %v err=%v", resAdd, err)
	}

	// ParseIPAddressVal coverage in round61.go:2182-2215
	if ip4, err := ParseIPAddressVal("192.0.2.10"); err != nil || ip4 == nil {
		t.Fatalf("ParseIPAddressVal ipv4 failed: %v", err)
	}
	if ip6, err := ParseIPAddressVal("2001:db8::1"); err != nil || ip6 == nil {
		t.Fatalf("ParseIPAddressVal ipv6 failed: %v", err)
	}
	if ipMapped, err := ParseIPAddressVal("::ffff:192.0.2.10"); err != nil || ipMapped == nil {
		t.Fatalf("ParseIPAddressVal mapped ipv6 failed: %v", err)
	}
	if _, err := ParseIPAddressVal("not-an-ip-literal"); err == nil {
		t.Fatalf("expected error for invalid IP")
	}

	// BigDecimal divide & divideAndRemainder (eval.go:2043-2100)
	bdRes, err := Eval(map[string]any{}, `
		BigDecimal a = BigDecimal.valueOf(100, -2);
		BigDecimal b = BigDecimal.valueOf(3, 1);
		BigDecimal q = a.divide(b, 4, RoundingMode.HALF_UP);
		BigDecimal[] dr = a.divideAndRemainder(BigDecimal.valueOf(7, 0));
		return q.toString() + "|" + dr[0].toString() + "|" + dr[1].toString();
	`, nil)
	if err != nil || bdRes == nil {
		t.Fatalf("BigDecimal ops failed: %v err=%v", bdRes, err)
	}

	// Update ctx compound assign error when __is_update_doc=true (eval_stmt.go:2306-2355)
	if _, err := Eval(map[string]any{"n": int64(1)}, `ctx.unknown += 2;`, map[string]any{"__is_update_doc": true}); err == nil {
		t.Fatalf("expected unsupported ctx.unknown compound assign error")
	}
	updMeta := &UpdateMetadataVal{}
	if _, err := Eval(map[string]any{"n": int64(1)}, `ctx._source.n += 4; ctx._routing = "r1"; return ctx._source.n;`, map[string]any{"__is_update_doc": true, "_update_meta": updMeta}); err != nil {
		t.Fatalf("ctx._source compound assign failed: %v", err)
	}
}
