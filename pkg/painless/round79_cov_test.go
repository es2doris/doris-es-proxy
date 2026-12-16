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
	"math/big"
	"strings"
	"testing"
)

func TestPainlessDayOfWeekMonthPlusMinusAndGetValueR79(t *testing.T) {
	t.Parallel()

	// DayOfWeek / Month string .plus() and .minus()
	cases := []struct {
		src  string
		want any
	}{
		{`'MONDAY'.plus(2)`, DayOfWeekEnum{Value: 3, NameStr: "WEDNESDAY"}},
		{`'MONDAY'.minus(2)`, DayOfWeekEnum{Value: 6, NameStr: "SATURDAY"}},
		{`'JANUARY'.plus(3)`, MonthEnum{Value: 4, NameStr: "APRIL"}},
		{`'JANUARY'.minus(2)`, MonthEnum{Value: 11, NameStr: "NOVEMBER"}},
	}
	for _, tc := range cases {
		got, err := Eval(nil, tc.src, nil)
		if err != nil {
			t.Fatalf("Eval(%s) failed: %v", tc.src, err)
		}
		if got != tc.want {
			t.Fatalf("Eval(%s) = %#v, want %#v", tc.src, got, tc.want)
		}
	}
	for _, badSrc := range []string{`'MONDAY'.plus("bad")`, `'JANUARY'.plus("bad")`} {
		if _, err := Eval(nil, badSrc, nil); err == nil {
			t.Fatalf("expected ClassCastException for %s", badSrc)
		}
	}

	// eval.go:L6522-6545: .getValue() across all DayOfWeek and Month string names
	days := []string{"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY"}
	for i, d := range days {
		got, err := Eval(nil, `'`+d+`'.getValue()`, nil)
		if err != nil || got != int64(i+1) {
			t.Fatalf("'%s'.getValue() = %v, err=%v, want %d", d, got, err, i+1)
		}
	}
	months := []string{"JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE", "JULY", "AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER"}
	for i, m := range months {
		got, err := Eval(nil, `'`+m+`'.getValue()`, nil)
		if err != nil || got != int64(i+1) {
			t.Fatalf("'%s'.getValue() = %v, err=%v, want %d", m, got, err, i+1)
		}
	}
}

func TestPainlessEvalChronoIsoFieldsFormatterAndAddInsertR79(t *testing.T) {
	t.Parallel()

	// eval.go:L9582-9596: ZonedDateTime / LocalDate .get(IsoFields.*) and ChronoField
	gotQ, err := Eval(nil, `ZonedDateTime.parse('2024-07-15T10:15:30Z').get(IsoFields.QUARTER_OF_YEAR)`, nil)
	if err != nil || gotQ != int64(3) {
		t.Fatalf("ZDT IsoFields.QUARTER_OF_YEAR = %v, err=%v", gotQ, err)
	}
	gotW, err := Eval(nil, `LocalDate.of(2024, 3, 15).get(IsoFields.WEEK_OF_WEEK_BASED_YEAR)`, nil)
	if err != nil || gotW == nil {
		t.Fatalf("LocalDate IsoFields.WEEK_OF_WEEK_BASED_YEAR = %v, err=%v", gotW, err)
	}
	gotY, err := Eval(nil, `ZonedDateTime.parse('2024-07-15T10:15:30Z').get(ChronoField.YEAR)`, nil)
	if err != nil || gotY != int64(2024) {
		t.Fatalf("ZDT ChronoField.YEAR = %v, err=%v", gotY, err)
	}
	// Non-int-value ChronoField on .get() -> UnsupportedTemporalTypeException
	if _, err := Eval(nil, `ZonedDateTime.parse('2024-07-15T10:15:30Z').get(ChronoField.EPOCH_DAY)`, nil); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException for EPOCH_DAY on .get()")
	}

	// eval.go:L9341-9346: formatter.format(dt)
	fmtGot, err := Eval(nil, `DateTimeFormatter.ofPattern('yyyy-MM-dd').withZone(ZoneId.of('UTC')).format(ZonedDateTime.parse('2024-07-15T10:15:30Z'))`, nil)
	if err != nil || fmtGot != "2024-07-15" {
		t.Fatalf("formatter.format(ZDT) = %v, err=%v", fmtGot, err)
	}

	// eval.go:L7767-7856: list .add(idx, val) on ctx._source, local var, and expression receiver
	src := map[string]any{"arr": []any{"b", "c"}}
	if _, err := Eval(src, `ctx._source.arr.add(0, 'a')`, nil); err != nil {
		t.Fatalf("ctx._source.arr.add(0, 'a') failed: %v", err)
	}
	if got := src["arr"].([]any); len(got) != 3 || got[0] != "a" {
		t.Fatalf("unexpected ctx._source.arr after insert: %v", got)
	}
	_, _ = Eval(src, `ctx._source.arr.add(ctx._source.missing.foo(), 'x')`, nil)
	if _, err := Eval(src, `ctx._source.arr.add(1/0, 'x')`, nil); err == nil {
		t.Fatalf("expected error for 1/0 index in ctx._source.arr.add")
	}
	if _, err := Eval(src, `ctx._source.arr.add(0, 1/0)`, nil); err == nil {
		t.Fatalf("expected error for 1/0 val in ctx._source.arr.add")
	}
	if _, err := Eval(src, `ctx._source.arr.add(1/0)`, nil); err == nil {
		t.Fatalf("expected error for 1/0 val in single-arg add")
	}

	// Local var list .add(idx, val) and error cases
	localRes, err := Eval(nil, `def a = ['y', 'z']; a.add(0, 'x'); return a.get(0);`, nil)
	if err != nil || localRes != "x" {
		t.Fatalf("local list add(0, 'x') = %v, err=%v", localRes, err)
	}
	if _, err := Eval(nil, `def a = ['y']; a.add(1/0, 'x')`, nil); err == nil {
		t.Fatalf("expected error on bad index in local list add")
	}
	if _, err := Eval(nil, `def a = ['y']; a.add(0, 1/0)`, nil); err == nil {
		t.Fatalf("expected error on bad val in local list add")
	}
	if _, err := Eval(nil, `def a = ['y']; a.add(1/0)`, nil); err == nil {
		t.Fatalf("expected error on bad single arg in local list add")
	}

	// Expression receiver list .add(idx, val) + preWriteBack (eval.go:L7833-7856)
	exprRes, err := Eval(nil, `def m = ['arr': ['b']]; m.get('arr').add(0, 'a'); return m.get('arr').get(0);`, nil)
	if err != nil || exprRes != "a" {
		t.Fatalf("expr receiver list add(0, 'a') = %v, err=%v", exprRes, err)
	}
	if _, err := Eval(nil, `def m = ['arr': ['b']]; m.get('arr').add(1/0, 'a')`, nil); err == nil {
		t.Fatalf("expected error on bad index in expr receiver add")
	}
	if _, err := Eval(nil, `def m = ['arr': ['b']]; m.get('arr').add(0, 1/0)`, nil); err == nil {
		t.Fatalf("expected error on bad val in expr receiver add")
	}
	if _, err := Eval(nil, `def m = ['arr': ['b']]; m.get('arr').add(1/0)`, nil); err == nil {
		t.Fatalf("expected error on bad single arg in expr receiver add")
	}

	// eval.go:L8021-8043: expression receiver .put and .putIfAbsent errors
	putRes, err := Eval(nil, `def m = ['sub': ['k': 'v1']]; m.get('sub').put('k', 'v2'); return m.get('sub').get('k');`, nil)
	if err != nil || putRes != "v2" {
		t.Fatalf("expr receiver map put = %v, err=%v", putRes, err)
	}
	if _, err := Eval(nil, `def m = ['k': 'v']; m.putIfAbsent(1/0, 'x')`, nil); err == nil {
		t.Fatalf("expected error on bad key in putIfAbsent")
	}
	if _, err := Eval(nil, `def m = ['k': 'v']; m.putIfAbsent('k2', 1/0)`, nil); err == nil {
		t.Fatalf("expected error on bad val in putIfAbsent")
	}

	// eval.go:L5495-5503: painlessEquals with *painlessBigInteger on left and right
	eq1, err := Eval(nil, `BigInteger.valueOf(5) == 5`, nil)
	if err != nil || eq1 != true {
		t.Fatalf("BigInteger == 5 failed: %v, err=%v", eq1, err)
	}
	eq2, err := Eval(nil, `5 == BigInteger.valueOf(5)`, nil)
	if err != nil || eq2 != true {
		t.Fatalf("5 == BigInteger failed: %v, err=%v", eq2, err)
	}

	// eval.go:L11104-11114: ctx with __is_update_doc and _source with raw source
	params := map[string]any{"__is_update_doc": true}
	ctxVal, err := Eval(map[string]any{"a": 1}, `def c = ctx; return c._source.a;`, params)
	if err != nil || ctxVal != 1 {
		t.Fatalf("ctx under update guard = %v, err=%v", ctxVal, err)
	}
	rawSrcMap := map[string]any{"__raw_source_map": map[string]any{"x": 42}, "x": 99}
	srcVal, err := Eval(rawSrcMap, `def s = _source; return s.x;`, nil)
	if err != nil || srcVal == nil {
		t.Fatalf("_source lookup failed: %v, err=%v", srcVal, err)
	}
}

func TestPainlessBigDecimalBoundsIPGrokAndRound60R79(t *testing.T) {
	t.Parallel()

	// BigDecimal setScale / div / divideAndRemainder bounds (eval.go:L1874-1893, L2039-2065, L2079-2098)
	hugeInt := new(big.Int).Exp(big.NewInt(10), big.NewInt(15000), nil)
	bdHuge := &painlessBigDecimal{unscaled: hugeInt, scale: 0}
	if _, err := bdHuge.setScale(9000, "HALF_UP"); err == nil {
		t.Fatalf("expected setScale bit-length overflow error")
	}
	bdSmall := &painlessBigDecimal{unscaled: big.NewInt(12345), scale: 5}
	if res, err := bdSmall.setScale(2, "HALF_UP"); err != nil || res.scale != 2 {
		t.Fatalf("downward setScale failed: res=%+v err=%v", res, err)
	}

	bdOne := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	if _, err := bdHuge.div(bdOne, 9000, "HALF_UP"); err == nil {
		t.Fatalf("expected div numerator bit-length overflow")
	}
	if _, err := bdOne.div(bdHuge, -9000, "HALF_UP"); err == nil {
		t.Fatalf("expected div denominator bit-length overflow")
	}
	if _, err := bdOne.div(bdOne, 5000, "UNNECESSARY"); err != nil {
		t.Fatalf("div with positive shift failed: %v", err)
	}
	if _, err := bdSmall.div(bdOne, 0, "HALF_UP"); err != nil {
		t.Fatalf("div with negative shift failed: %v", err)
	}

	bdBigScale := &painlessBigDecimal{unscaled: big.NewInt(10), scale: 9000}
	bdNegScale := &painlessBigDecimal{unscaled: big.NewInt(2), scale: -9000}
	if _, _, err := bdBigScale.divideAndRemainder(bdNegScale); err == nil {
		t.Fatalf("expected divideAndRemainder scale overflow error")
	}
	if qRem, rRem, err := (&painlessBigDecimal{unscaled: big.NewInt(12345), scale: 3}).divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(2), scale: 1}); err != nil || qRem.scale != 2 || rRem == nil {
		t.Fatalf("divideAndRemainder prefScale>0 failed: q=%+v r=%+v err=%v", qRem, rRem, err)
	}

	// divideExactBigDecimalPainless (round57.go:1408-1430)
	qExact, err := divideExactBigDecimalPainless(
		&painlessBigDecimal{unscaled: big.NewInt(-25), scale: 0},
		&painlessBigDecimal{unscaled: big.NewInt(2), scale: 0},
	)
	if err != nil || qExact.scale != 1 {
		t.Fatalf("divideExactBigDecimalPainless failed: q=%+v err=%v", qExact, err)
	}
	qExact2, err := divideExactBigDecimalPainless(
		&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0},
		&painlessBigDecimal{unscaled: big.NewInt(5), scale: 0},
	)
	if err != nil || qExact2.scale != 1 {
		t.Fatalf("divideExactBigDecimalPainless c5>c2 failed: q=%+v err=%v", qExact2, err)
	}

	// round61.go:L2194-2205: ParseIPAddressVal
	if ipVal, err := ParseIPAddressVal("::ffff:192.0.2.1"); err != nil || !ipVal.Addr.Is4() {
		t.Fatalf("ParseIPAddressVal ipv4-mapped failed: ip=%+v err=%v", ipVal, err)
	}
	if _, err := ParseIPAddressVal("not-an-ip"); err == nil {
		t.Fatalf("expected error on invalid IP string")
	}

	// round62.go:L1428-1445: expandGrokPatternRecursiveRound62 escaped \%{ and unclosed %{
	var caps []grokCaptureSpec
	if pat, err := expandGrokPatternRecursiveRound62(`\%{WORD}`, `\%{WORD}`, &caps, 0); err != nil || !strings.Contains(pat, "%{WORD}") {
		t.Fatalf("escaped grok macro failed: pat=%q err=%v", pat, err)
	}
	if _, err := expandGrokPatternRecursiveRound62(`%{WORD`, `%{WORD`, &caps, 0); err == nil {
		t.Fatalf("expected error for unclosed grok macro")
	}
	if _, err := expandGrokPatternRecursiveRound62(`\q%{WORD}`, `\q%{WORD}`, &caps, 0); err == nil {
		t.Fatalf("expected error for invalid raw regex segment before macro")
	}
	longPrefix := strings.Repeat("a", MaxExpandedGrokRegexLen+1)
	if _, err := expandGrokPatternRecursiveRound62(longPrefix+`\%{WORD}`, longPrefix+`\%{WORD}`, &caps, 0); err == nil {
		t.Fatalf("expected MaxExpandedGrokRegexLen error on escaped macro")
	}
	if _, err := expandGrokPatternRecursiveRound62(longPrefix+`%{WORD}`, longPrefix+`%{WORD}`, &caps, 0); err == nil {
		t.Fatalf("expected MaxExpandedGrokRegexLen error before macro")
	}

	// round60.go:L7338-7346: null-safe Round60 field methods
	_, err = Eval(map[string]any{"a": "hi"}, `field('missing')?.set('x')`, nil)
	if err != nil {
		t.Fatalf("null-safe field('missing')?.set('x') failed: %v", err)
	}

	// eval_stmt.go:L2810-2816 and eval.go:L3902-3951: condition / return stmt fallback
	if got, err := Eval(map[string]any{"s": "hello"}, `def s = ctx._source.s; return s.startsWith("he");`, nil); err != nil || got != true {
		t.Fatalf("return s.startsWith('he') = %v, err=%v", got, err)
	}
}
