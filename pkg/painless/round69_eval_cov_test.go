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
	"math"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRound69CovPainless_JsonAndNormalizeNumbers(t *testing.T) {
	t.Parallel()
	// Direct normalizeJSONNumbersBoundedR87 coverage across all types.
	normIn := map[string]any{
		"int":   json.Number("42"),
		"float": json.Number("3.14"),
		"huge":  json.Number(strings.Repeat("9", 400)),
		"arr":   []any{json.Number("7"), json.Number("2.5"), "txt", true, nil},
		"nested": map[string]any{
			"k": json.Number("-99"),
		},
	}
	normRes, normErr := normalizeJSONNumbersBoundedR87(normIn, newWalkBudgetR83(), nil, "test")
	if normErr != nil {
		t.Fatalf("normalizeJSONNumbersBoundedR87 failed: %v", normErr)
	}
	normOut := normRes.(map[string]any)
	if normOut["int"] != int64(42) || normOut["float"] != float64(3.14) {
		t.Fatalf("unexpected normalized numbers: %#v", normOut)
	}
	if _, ok := normOut["huge"].(string); !ok {
		t.Fatalf("expected unparseable json.Number fallback to string, got %T", normOut["huge"])
	}
	if normOut["arr"].([]any)[0] != int64(7) || normOut["nested"].(map[string]any)["k"] != int64(-99) {
		t.Fatalf("unexpected nested normalize: %#v", normOut)
	}

	// Json.dump and Json.load via Eval.
	gotDump, err := Eval(nil, `Json.dump(['a': 1, 'b': [2, 3]])`, nil)
	if err != nil {
		t.Fatalf("Json.dump failed: %v", err)
	}
	if !strings.Contains(gotDump.(string), `"a":1`) {
		t.Fatalf("unexpected Json.dump output: %v", gotDump)
	}
	gotDumpEmpty, err := Eval(nil, `Json.dump()`, nil)
	if err != nil || gotDumpEmpty != "null" {
		t.Fatalf("Json.dump() = %v, %v", gotDumpEmpty, err)
	}
	// Exercise missing variable evaluation in Json.dump argument
	_, _ = Eval(nil, `Json.dump(missingVar.boom())`, nil)
	if _, err := Eval(nil, `Json.dump(1 / 0)`, nil); err == nil {
		t.Fatalf("expected Json.dump arg error on 1/0")
	}
	// Cyclic container error in Json.dump -> CloneValueCycleSafe.
	cyc := map[string]any{}
	cyc["self"] = cyc
	if _, err := Eval(nil, `Json.dump(params.c)`, map[string]any{"c": cyc}); err == nil {
		t.Fatalf("expected Json.dump cycle error")
	}

	gotLoad, err := Eval(nil, `def m = Json.load('{"x": 10, "y": 1.5, "z": [1, "a"]}'); return m.x + m.y + m.z[0]`, nil)
	if err != nil {
		t.Fatalf("Json.load failed: %v", err)
	}
	if gotLoad != float64(12.5) {
		t.Fatalf("Json.load math = %#v, want 12.5", gotLoad)
	}
	gotLoadEmpty, err := Eval(nil, `Json.load()`, nil)
	if err != nil || gotLoadEmpty != nil {
		t.Fatalf("Json.load() = %#v, %v", gotLoadEmpty, err)
	}
	if _, err := Eval(nil, `Json.load('{bad json')`, nil); err == nil {
		t.Fatalf("expected JsonParseException for invalid JSON")
	}
	if _, err := Eval(nil, `Json.load(1 / 0)`, nil); err == nil {
		t.Fatalf("expected Json.load arg error")
	}
}

func TestRound69CovPainless_DayMonthValueHashesAndIterators(t *testing.T) {
	t.Parallel()
	// L9242-9265: DayOfWeek / Month .getValue()
	monthsAndDays := []struct {
		expr string
		want int64
	}{
		{"'MONDAY'.getValue()", 1},
		{"'TUESDAY'.getValue()", 2},
		{"'WEDNESDAY'.getValue()", 3},
		{"'THURSDAY'.getValue()", 4},
		{"'FRIDAY'.getValue()", 5},
		{"'SATURDAY'.getValue()", 6},
		{"'SUNDAY'.getValue()", 7},
		{"'JANUARY'.getValue()", 1},
		{"'FEBRUARY'.getValue()", 2},
		{"'MARCH'.getValue()", 3},
		{"'APRIL'.getValue()", 4},
		{"'MAY'.getValue()", 5},
		{"'JUNE'.getValue()", 6},
		{"'JULY'.getValue()", 7},
		{"'AUGUST'.getValue()", 8},
		{"'SEPTEMBER'.getValue()", 9},
		{"'OCTOBER'.getValue()", 10},
		{"'NOVEMBER'.getValue()", 11},
		{"'DECEMBER'.getValue()", 12},
		{"'OTHER'.getValue()", 0}, // returns nil
	}
	for _, tc := range monthsAndDays {
		got, err := Eval(nil, tc.expr, nil)
		if err != nil {
			t.Fatalf("%s failed: %v", tc.expr, err)
		}
		if tc.expr == "'OTHER'.getValue()" {
			if got != nil {
				t.Fatalf("%s = %#v, want nil", tc.expr, got)
			}
		} else if got != tc.want {
			t.Fatalf("%s = %#v, want %d", tc.expr, got, tc.want)
		}
	}

	// Numeric .getValue() and map entry .getValue()
	gotNumVal, err := Eval(nil, `def x = 42.9; x.getValue()`, nil)
	if err != nil || gotNumVal != int64(42) {
		t.Fatalf("42.9.getValue() = %#v, %v", gotNumVal, err)
	}

	// L9269-9287: .sha1(), .sha256(), .md5(), .sha384(), .sha512()
	for _, m := range []string{"sha1", "sha256", "md5", "sha384", "sha512"} {
		got, err := Eval(nil, `'abc'.`+m+`()`, nil)
		if err != nil {
			t.Fatalf("'abc'.%s() failed: %v", m, err)
		}
		if s, ok := got.(string); !ok || len(s) < 32 {
			t.Fatalf("'abc'.%s() = %#v", m, got)
		}
	}

	// L9288-9316: .iterator(), .hasNext(), .next() on []any, []string, *painlessIterator, non-iterator, exhaustion
	gotIter, err := Eval(nil, `
		def it = [10, 20].iterator();
		def it2 = it.iterator();
		int sum = 0;
		while (it2.hasNext()) {
			sum += it2.next();
		}
		return sum;
	`, nil)
	if err != nil || gotIter != int64(30) {
		t.Fatalf("list iterator sum = %#v, %v", gotIter, err)
	}
	gotStrIter, err := Eval(nil, `
		def it = params.strs.iterator();
		def out = [];
		while (it.hasNext()) { out.add(it.next()); }
		return out.size();
	`, map[string]any{"strs": []string{"a", "b"}})
	if err != nil || gotStrIter != int64(2) {
		t.Fatalf("[]string iterator = %#v, %v", gotStrIter, err)
	}
	gotEmptyIter, err := Eval(nil, `def it = 123.iterator(); return it.hasNext() || 'x'.hasNext();`, nil)
	if err != nil || gotEmptyIter != false {
		t.Fatalf("non-list iterator hasNext = %#v, %v", gotEmptyIter, err)
	}
	if _, err := Eval(nil, `def it = [1].iterator(); it.next(); it.next();`, nil); err == nil {
		t.Fatalf("expected NoSuchElementException on exhausted iterator")
	}
	if _, err := Eval(nil, `'not_iter'.next()`, nil); err == nil {
		t.Fatalf("expected NoSuchElementException on non-iterator")
	}
}

func TestRound69CovPainless_RegexSplitDayPlusZoneMath(t *testing.T) {
	t.Parallel()
	// L12508-12525: split with float limit, raw regex receiver, empty pattern, null arg, bad pattern.
	gotSplit, err := Eval(nil, `
		def p = /[,;]/;
		def a = p.split('x,y;z', 2.0);
		def e = Pattern.compile('').split('ab', 0);
		def b = 'a:b:c'.split(':', 2.0);
		return a.length + e.length + b.length;
	`, nil)
	if err != nil || gotSplit != int64(6) {
		t.Fatalf("regex split = %#v, %v", gotSplit, err)
	}
	if _, err := Eval(nil, `def p = /,/; p.split(null)`, nil); err == nil {
		t.Fatalf("expected NPE on raw regex split(null)")
	}
	if _, err := Eval(nil, `params.badPat.split('abc')`, map[string]any{"badPat": "/a(b/"}); err == nil {
		t.Fatalf("expected regex compile error on raw regex receiver")
	}
	if _, err := Eval(nil, `'abc'.split(null)`, nil); err == nil {
		t.Fatalf("expected NPE on string.split(null)")
	}
	if _, err := Eval(nil, `'abc'.split('[unclosed')`, nil); err == nil {
		t.Fatalf("expected regex compile error on string.split")
	}

	// L12688-12708: DayOfWeek and Month .plus() / .minus()
	gotDowMo, err := Eval(nil, `
		def d1 = 'MONDAY'.plus(2);
		def d2 = 'MONDAY'.minus(2);
		def m1 = 'JANUARY'.plus(3);
		def m2 = 'JANUARY'.minus(2);
		return d1 + '|' + d2 + '|' + m1 + '|' + m2;
	`, nil)
	if err != nil || gotDowMo != "WEDNESDAY|SATURDAY|APRIL|NOVEMBER" {
		t.Fatalf("DayOfWeek/Month plus/minus = %#v, %v", gotDowMo, err)
	}
	if _, err := Eval(nil, `'MONDAY'.plus('bad')`, nil); err == nil {
		t.Fatalf("expected ClassCastException for MONDAY.plus('bad')")
	}
	if _, err := Eval(nil, `'JANUARY'.minus('bad')`, nil); err == nil {
		t.Fatalf("expected error for JANUARY.minus('bad')")
	}

	// L16391-16404: Math.floorDiv & Math.getExponent
	gotMath, err := Eval(nil, `
		return [
			Math.floorDiv(7, 3),
			Math.floorMod(-7, 3),
			Math.getExponent(0.0),
			Math.getExponent(Double.NaN),
			Math.getExponent(Double.POSITIVE_INFINITY),
			Math.getExponent(1024.0),
			Math.getExponent()
		];
	`, nil)
	if err != nil {
		t.Fatalf("Math ops failed: %v", err)
	}
	wantMath := []any{int64(2), int64(2), int64(-1023), int64(1024), int64(1024), int64(10), int64(0)}
	if !reflect.DeepEqual(gotMath, wantMath) {
		t.Fatalf("Math ops = %#v, want %#v", gotMath, wantMath)
	}

	// L18431-18529: ZoneOffset.ofHours, Year.of/parse/isLeap/from, MonthDay.of/parse/from
	gotTime, err := Eval(nil, `
		def z0 = ZoneOffset.ofHours(0);
		def zp = ZoneOffset.ofHours(5);
		def zn = ZoneOffset.ofHours(-4);
		def ze = ZoneOffset.ofHours();
		def y1 = Year.of(2024);
		def y2 = Year.from(y1);
		def y3 = Year.from('2025-05-01T00:00:00Z');
		def md1 = MonthDay.of('MARCH', 15);
		def md2 = MonthDay.parse('--07-04');
		def md3 = MonthDay.from(md2);
		return z0 + ',' + zp + ',' + zn + ',' + ze + ',' + Year.isLeap(2024) + ',' + y2.getValue() + ',' + y3.getValue() + ',' + md1.toString() + ',' + md3.toString();
	`, nil)
	if err != nil {
		t.Fatalf("Temporal statics failed: %v", err)
	}
	if gotTime != "Z,+05:00,-04:00,Z,true,2024,2025,--03-15,--07-04" {
		t.Fatalf("Temporal statics = %#v", gotTime)
	}
	// Extra temporal methods: Year.atDay, Year.atMonth, Year.atMonthDay, MonthDay.atYear, MonthDay.isValidYear, Year.plus/minus/withYear, MonthDay.withMonth/withDayOfMonth
	gotTemMeth, err := Eval(nil, `
		def y = Year.of(2024);
		def md = MonthDay.of(2, 29);
		def d1 = y.atDay(60);
		def d2 = y.atMonth('MARCH');
		def d3 = y.atMonthDay(md);
		def d4 = md.atYear(2024);
		def v1 = md.isValidYear(2023);
		def yPlus = y.plus(2, ChronoUnit.DECADES).plus(1, ChronoUnit.CENTURIES).minus(1, ChronoUnit.MILLENNIA).plus(Period.ofYears(5));
		def md2 = md.withMonth('APRIL').withDayOfMonth(10);
		return d1 + '|' + d2 + '|' + d3 + '|' + d4 + '|' + v1 + '|' + yPlus.getValue() + '|' + md2.toString();
	`, nil)
	if err != nil {
		t.Fatalf("Year/MonthDay methods failed: %v", err)
	}
	if !strings.Contains(gotTemMeth.(string), "2024-02-29|false|1149|--04-10") {
		t.Fatalf("Year/MonthDay methods = %#v", gotTemMeth)
	}
	// Error cases on Year / MonthDay bounds
	for _, badExpr := range []string{
		`Year.of(2023).atDay(366)`,
		`Year.of(2023).atMonth(13)`,
		`Year.of(2023).atMonth(null)`,
		`Year.of(2023).atMonthDay(null)`,
		`MonthDay.of(2, 29).atYear(1000000000)`,
		`MonthDay.of(2, 29).withMonth(13)`,
		`MonthDay.of(2, 29).withDayOfMonth(30)`,
	} {
		if _, err := Eval(nil, badExpr, nil); err == nil {
			t.Fatalf("expected error for %s", badExpr)
		}
	}
}

func TestRound69CovPainless_UserClassesStreamReduceAndEvalTail(t *testing.T) {
	t.Parallel()
	// L8570-8584: super.run() & MyCls.run() zero-arg static/super dispatch in user classes
	clsSrc := `
		class BaseR69 {
			int x = 10;
			int run() { return this.x + 1; }
		}
		class SubR69 extends BaseR69 {
			int run() { return super.run() + 5; }
			static int size() { return 77; }
		}
		def s = new SubR69();
		return s.run() + SubR69.size();
	`
	gotCls, err := Eval(nil, clsSrc, nil)
	if err != nil || gotCls != int64(93) {
		t.Fatalf("user class super/static zero-arg = %#v, %v", gotCls, err)
	}

	// L26005-26007: constructor taking lambda predicate arg
	ctorPredSrc := `
		class FilterHolderR69 {
			def fn;
			FilterHolderR69(def f) { this.fn = f; }
			boolean check(def v) { return this.fn.test(v); }
		}
		def h = new FilterHolderR69(x -> x > 5);
		return h.check(10);
	`
	gotCtor, err := Eval(nil, ctorPredSrc, nil)
	if err != nil || gotCtor != true {
		t.Fatalf("user class constructor lambda arg = %#v, %v", gotCtor, err)
	}

	// L20789-20800: stream.reduce where upstream curIter errors (both with and without pre-existing p1/p2 params)
	p := map[string]any{"a": int64(100), "b": int64(200)}
	if _, err := Eval(nil, `[1, 2, 3].stream().map(x -> { if (x == 2) throw new IllegalStateException('stop'); return x; }).reduce((a, b) -> a + b)`, p); err == nil {
		t.Fatalf("expected reduce upstream error")
	}
	if p["a"] != int64(100) || p["b"] != int64(200) {
		t.Fatalf("expected params a/b restored after reduce error, got %#v", p)
	}
	if _, err := Eval(nil, `[1, 2].stream().map(x -> 1 / 0).reduce((p1, p2) -> p1 + p2)`, map[string]any{}); err == nil {
		t.Fatalf("expected reduce upstream error without pre-existing params")
	}

	// L3840-3864: Eval tail expression panic recovery, return(...) tail, null ternary tail, condition tail
	if _, err := Eval(nil, `throw new IllegalArgumentException('boom')`, nil); err == nil {
		t.Fatalf("expected thrown exception")
	}
	if got, err := Eval(nil, `def x = 5; return(x * 2)`, nil); err != nil || got != int64(10) {
		t.Fatalf("return(expr) tail = %#v, %v", got, err)
	}
	if got, err := Eval(nil, `def x = null; x != null ? x : null`, nil); err != nil || got != nil {
		t.Fatalf("ternary nil tail = %#v, %v", got, err)
	}
	if got, err := Eval(nil, `def a = 'hello'; a.equals('hello')`, nil); err != nil || got != true {
		t.Fatalf("implicit equals tail = %#v, %v", got, err)
	}
	if _, err := Eval(nil, `def a = 1; (1 / 0) > 0`, nil); err == nil {
		t.Fatalf("expected condition tail error")
	}

	// L7671-7677: non-last statement condition expression
	if got, err := Eval(nil, `def a = 'hi'; a.equals('hi'); a.startsWith('h'); return 42;`, nil); err != nil || got != int64(42) {
		t.Fatalf("non-last cond stmt = %#v, %v", got, err)
	}
	if _, err := Eval(nil, `(1 / 0) == 0; return 1;`, nil); err == nil {
		t.Fatalf("expected non-last cond stmt error")
	}
}

func TestRound69CovPainless_BigDecimalBitSetMatcherFormatter(t *testing.T) {
	t.Parallel()
	// L2036-2058, L2247-2267, L1595-1645: BigDecimal divide/toBigIntegerExact bounds
	bdHugeNegScale := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), 40000), scale: -maxBigDecimalScale}
	bdOne := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	if _, err := bdHugeNegScale.div(bdOne, 0, "HALF_UP"); err == nil {
		t.Fatalf("expected BigDecimal divide numerator bit length overflow")
	}
	if _, err := bdOne.div(bdHugeNegScale, 0, "HALF_UP"); err == nil {
		t.Fatalf("expected BigDecimal divide denominator bit length overflow")
	}
	if _, err := divideBigDecimalWithMathContextPainless(bdHugeNegScale, bdOne, painlessMathContext{precision: 5, roundingMode: "HALF_UP"}); err == nil {
		t.Fatalf("expected BigDecimal divide with MC bit length overflow")
	}
	if _, err := bdHugeNegScale.toBigIntChecked(); err == nil {
		t.Fatalf("expected toBigIntChecked bit length overflow")
	}
	if _, err := bdHugeNegScale.bigIntExact(); err == nil {
		t.Fatalf("expected bigIntExact bit length overflow")
	}
	if _, err := (&painlessBigDecimal{unscaled: big.NewInt(15), scale: 1}).bigIntExact(); err == nil {
		t.Fatalf("expected Rounding necessary from bigIntExact")
	}

	// L10087-10189, L11635-11665, L24532-24559: BitSet set/or/xor/andNot/clear & non-path remove
	gotBS, err := Eval(nil, `
		def b1 = new BitSet();
		b1.set(1);
		b1.set(3, 6);
		b1.set(4, 7, false);
		def b2 = new BitSet();
		b2.set(10);
		b1.or(b2);
		b1.xor(b2);
		b1.andNot(b2);
		b1.clear(1);
		b1.clear();
		def bi1 = BigInteger.valueOf(5);
		def bi2 = BigInteger.valueOf(3);
		def biOr = bi1.or(bi2);
		return b1.cardinality() + biOr.intValue();
	`, nil)
	if err != nil || gotBS != int64(7) {
		t.Fatalf("BitSet/BigInteger.or = %#v, %v", gotBS, err)
	}
	for _, bsBad := range []string{
		`def b = new BitSet(); b.set(10000000)`,
		`def b = new BitSet(); b.set(0, 10000000)`,
		`def b = new BitSet(); b.set(0, 10000000, true)`,
		`def b = new BitSet(); b.clear(10000000)`,
		`def b = new BitSet(); b.set(1/0)`,
		`def b = new BitSet(); b.set(0, 1/0, true)`,
		`def b = new BitSet(); b.or(1/0)`,
		`def b = new BitSet(); b.andNot(1/0)`,
		`def b = new BitSet(); b.clear(1/0)`,
	} {
		if _, err := Eval(nil, bsBad, nil); err == nil {
			t.Fatalf("expected error for %s", bsBad)
		}
	}

	// Non-path container remove (L10087-10105) and removeIf/removeAll (L9860-9910)
	gotCont, err := Eval(nil, `
		def wrap = ['arr': [1, 2, 3, 4], 'mp': ['k1': 10, 'k2': 20]];
		wrap['arr'].remove(0);
		wrap['mp'].remove('k1');
		wrap['arr'].removeIf(x -> x == 3);
		wrap['arr'].removeAll([2]);
		return wrap['arr'].size() + wrap['mp'].size();
	`, nil)
	if err != nil || gotCont != int64(2) {
		t.Fatalf("bracket container mutations = %#v, %v", gotCont, err)
	}

	// L11110-11335, L11896-11905: Matcher replaceAll(lambda), appendReplacement, appendTail, region, zero-width find
	gotMatcher, err := Eval(nil, `
		def p = Pattern.compile('(\\w+)');
		def m = p.matcher('one two three');
		def r1 = m.replaceAll(mr -> mr.group(1).toUpperCase());
		def m2 = Pattern.compile('a*').matcher('b');
		def f1 = m2.find();
		def f2 = m2.find();
		def f3 = m2.find();
		def m3 = Pattern.compile('(\\d+)').matcher('xx 12 yy 34 zz');
		m3.region(0, 10);
		def sb = new StringBuilder();
		while (m3.find()) {
			m3.appendReplacement(sb, '[$1]');
		}
		m3.appendTail(sb);
		sb.setCharAt(0, 'Y');
		sb.ensureCapacity(64);
		sb.append('!!', 0, 2);
		sb.insert(0, 'A');
		return r1 + '|' + f1 + ',' + f2 + ',' + f3 + '|' + sb.toString();
	`, nil)
	if err != nil {
		t.Fatalf("Matcher/StringBuilder failed: %v", err)
	}
	if !strings.Contains(gotMatcher.(string), "ONE TWO THREE|true,true,false|AYx [12] yy [3]4 zz!!") {
		t.Fatalf("Matcher/StringBuilder = %#v", gotMatcher)
	}
	for _, mBad := range []string{
		`Pattern.compile('a').matcher('a').replaceAll(mr -> null)`,
		`Pattern.compile('a').matcher('a').replaceAll(mr -> { throw new IllegalStateException('x'); })`,
		`Pattern.compile('a').matcher('a').replaceAll(mr -> '$9')`,
		`def sb = new StringBuilder(); Pattern.compile('a').matcher('a').appendReplacement(sb, 'x')`,
		`Pattern.compile('a').matcher('a').region(5, 2)`,
		`new StringBuilder().append('!!', -1, 10)`,
	} {
		if _, err := Eval(nil, mBad, nil); err == nil {
			t.Fatalf("expected error for %s", mBad)
		}
	}

	// L12024-12031, L21775-21785, L11668-11704: DateTimeFormatter, escaped quotes in pattern, contentEquals, formatted
	gotFmt, err := Eval(nil, `
		def dtf = DateTimeFormatter.ofPattern("yyyy''MM'text''s'");
		def s1 = dtf.format(ZonedDateTime.parse('2024-03-15T10:00:00Z'));
		def sb = new StringBuilder('hello');
		def eq = 'hello'.contentEquals(sb);
		def fm = '%s-%d'.formatted('ok', 7);
		return s1 + '|' + eq + '|' + fm;
	`, nil)
	if err != nil {
		t.Fatalf("Formatter/contentEquals/formatted failed: %v", err)
	}
	if gotFmt != "2024'03text's|true|ok-7" {
		t.Fatalf("Formatter/contentEquals/formatted = %#v", gotFmt)
	}
}

func TestRound69CovPainless_MiscEvalAndRound60(t *testing.T) {
	t.Parallel()
	// L5640-5654, L5964-5974: ctx.get(...) rewrites & params._source++ rewrites
	updSrc := `
		def idx = ctx.get('_index');
		def src = ctx.get('_source');
		def v = ctx.get('count');
		params._source.count++;
		++params._source.count;
		--params._source.count;
		ctx._source.sub.put('k', idx + ':' + v + ':' + src.count);
	`
	updRes, opRes, err := ApplyUpdateWithResult(json.RawMessage(`{"count":5,"sub":{"k":"old"}}`), &UpdateRequest{
		Script: &ScriptSpec{Source: updSrc},
	}, true)
	if err != nil || opRes != "updated" {
		t.Fatalf("ApplyUpdateWithResult failed: op=%s err=%v", opRes, err)
	}
	if !strings.Contains(string(updRes), `"count":6`) {
		t.Fatalf("expected count=6 in %s", string(updRes))
	}

	// L7917-7933: bitwise/shift ops vs compound/logical ops in expressions
	gotBits, err := Eval(nil, `
		int a = 8;
		a |= 1;
		a &= 15;
		a ^= 2;
		a >>= 1;
		a <<= 2;
		a >>>= 1;
		return (a | 4) & (15 ^ 1) | ((16 >> 2) << 1) | (32 >>> 3);
	`, nil)
	if err != nil {
		t.Fatalf("bitwise ops failed: %v", err)
	}
	if gotBits != int64(14) {
		t.Fatalf("bitwise ops = %#v, want 14", gotBits)
	}

	// L14570-14630: multi-dim array allocation & brace initializer
	gotArr, err := Eval(nil, `
		int[][] a = new int[2][3];
		int[][] b = new int[2][];
		int[][] c = new int[][]{{1, 2}, {3, 4}};
		double[] d = new double[]{1.5, 2.5};
		return a.length + b.length + c[1][1] + d[0];
	`, nil)
	if err != nil || gotArr != float64(9.5) {
		t.Fatalf("array init = %#v, %v", gotArr, err)
	}

	// L19285-19393: negative hex/binary literals, lambda block bodies & predicates
	gotHexLam, err := Eval(nil, `
		def negHex = -0x10L;
		def posBin = 0b10_10L;
		def xs = [1, 2, 3, 4];
		def res = xs.stream().filter(x -> { int y = x * 2; return y > 4; }).map(x -> { int z = x; z + 10; }).collect(Collectors.toList());
		return negHex + posBin + res.size();
	`, nil)
	if err != nil || gotHexLam != int64(-4) {
		t.Fatalf("hex/lambda block = %#v, %v", gotHexLam, err)
	}

	// L795-840: MonthDay.with(ChronoField), ZonedDateTime.with(INSTANT_SECONDS / OFFSET_SECONDS)
	gotWith, err := Eval(nil, `
		def md = MonthDay.of(3, 15).with(ChronoField.MONTH_OF_YEAR, 4).with(ChronoField.DAY_OF_MONTH, 20);
		def zdt = ZonedDateTime.parse('2024-01-01T00:00:00Z[America/New_York]');
		def z1 = zdt.with(ChronoField.INSTANT_SECONDS, 1704153600L);
		def z2 = ZonedDateTime.parse('2024-01-01T00:00:00Z').with(ChronoField.OFFSET_SECONDS, 3600);
		return md.toString() + '|' + (z1 != null) + '|' + (z2 != null);
	`, nil)
	if err != nil || gotWith != "--04-20|true|true" {
		t.Fatalf("temporal.with = %#v, %v", gotWith, err)
	}
	if _, err := Eval(nil, `MonthDay.of(2, 10).with(ChronoField.DAY_OF_MONTH, 31)`, nil); err == nil {
		t.Fatalf("expected DateTimeException on MonthDay Feb 31")
	}
	if _, err := Eval(nil, `MonthDay.of(2, 10).with(ChronoField.YEAR, 2024)`, nil); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException on MonthDay.with(YEAR)")
	}

	// L11416-11455: ChronoField .getLong, .range, .isSupported on Year / MonthDay
	gotCF, err := Eval(nil, `
		def y = Year.of(2024);
		def md = MonthDay.of(3, 15);
		return [
			y.getLong(ChronoField.YEAR),
			md.range(ChronoField.DAY_OF_MONTH).getMaximum(),
			y.isSupported(ChronoField.YEAR),
			y.isSupported(ChronoUnit.YEARS)
		];
	`, nil)
	if err != nil {
		t.Fatalf("ChronoField methods = %v", err)
	}
	if !reflect.DeepEqual(gotCF, []any{int64(2024), int64(31), true, true}) {
		t.Fatalf("ChronoField methods = %#v", gotCF)
	}
	if _, err := Eval(nil, `Year.of(2024).range('UNKNOWN_FIELD')`, nil); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException")
	}

	// round60.go coverage: method references, randomScore(), DenseVectorVal similarity, emit, GeoPoint, hashCode, field('x').set(...)
	gotR60, err := Eval(map[string]any{"_id": "doc-1", "title": "HELLO"}, `
		def s = String::toLowerCase.apply('WORLD');
		def sb = StringBuilder::new.get();
		sb.append(s);
		def r1 = randomScore(42, '_id');
		def r2 = randomScore(42, 'title');
		def r3 = randomScore(42);
		def gp1 = new GeoPoint('40.71,-74.00');
		def gp2 = new GeoPoint(40.71, -74.00);
		return sb.toString() + '|' + (r1 >= 0 && r1 < 1) + '|' + (r2 >= 0 && r2 < 1) + '|' + (r3 >= 0 && r3 < 1) + '|' + gp1.getLat() + ',' + gp2.getLon();
	`, nil)
	if err != nil {
		t.Fatalf("round60 misc failed: %v", err)
	}
	if gotR60 != "world|true|true|true|40.71,-74" {
		t.Fatalf("round60 misc = %#v", gotR60)
	}
	if _, err := Eval(nil, `new GeoPoint('not_a_geopoint')`, nil); err == nil {
		t.Fatalf("expected invalid GeoPoint error")
	}
	if _, err := Eval(nil, `new GeoPoint('bad', 1.0)`, nil); err == nil {
		t.Fatalf("expected GeoPoint(lat,lon) error")
	}

	// round60.go DenseVectorVal similarity (bit, byte, hamming, dimension mismatch)
	dvByte1 := &DenseVectorVal{ElemType: "byte", Bytes: []int8{1, 2, 3}, Present: true}
	dvByte2 := &DenseVectorVal{ElemType: "byte", Bytes: []int8{1, 2, 4}, Present: true}
	simVal, err := evalVectorSimilarityRound60("hamming", dvByte1, dvByte2, nil, nil)
	if err != nil || simVal != 3.0 {
		t.Fatalf("DenseVectorVal byte hamming = %v, %v", simVal, err)
	}
	if _, err := evalVectorSimilarityRound60("dotProduct", []float64{1, 2}, []float64{1, 2, 3}, nil, nil); err == nil {
		t.Fatalf("expected vector dimension mismatch")
	}
	if _, err := evalVectorSimilarityRound60("cosineSimilarity", []float64{0, 0}, []float64{1, 2}, nil, nil); err == nil {
		t.Fatalf("expected zero-magnitude cosineSimilarity error")
	}

	// round60.go emit(lat, lon) outside geo_point context + hashCode scalar wrappers
	emitted, err := EvalEmitContext(`emit(12.34, 56.78);`, "keyword", nil, nil, nil, nil)
	if err != nil || len(emitted) != 1 || emitted[0] != "12.34,56.78" {
		t.Fatalf("emit(lat, lon) non-geo context = %#v, %v", emitted, err)
	}
	if _, err := EvalEmitContext(`emit(95.0, 0.0);`, "geo_point", nil, nil, nil, nil); err == nil {
		t.Fatalf("expected illegal geo_point coordinates error")
	}

	// computeJavaHashCodeScalarRound60 coverage on Round-60 wrapper types
	if _, err := Eval(nil, `Objects.hash(
		URI.create('https://example.com'),
		new URL('https://example.com'),
		Clock.systemUTC(),
		OffsetTime.parse('10:30:00Z'),
		Optional.of(9),
		ZonedDateTime.parse('2024-01-01T00:00:00Z'),
		DayOfWeek.MONDAY,
		Month.MARCH
	)`, nil); err != nil {
		t.Fatalf("Objects.hash on Round-60 types failed: %v", err)
	}
	zdtObj := &ZonedDateTimeVal{Time: time.Unix(1700000000, 0).UTC()}
	for _, obj := range []any{
		DayOfWeekEnum{Value: 1, NameStr: "MONDAY"}, (*DayOfWeekEnum)(nil),
		MonthEnum{Value: 3, NameStr: "MARCH"}, (*MonthEnum)(nil),
		zdtObj, (*ZonedDateTimeVal)(nil),
	} {
		_ = computeJavaHashCodeScalarRound60(obj)
	}

	// round60.go metadata map builder with routing/version/version_type
	metaMap := getOrInitMetadataMapRound60(
		map[string]any{"_index": "idx", "_id": "1"},
		map[string]any{"_ctx_routing": "r1", "_ctx_version": int64(3), "_ctx_version_type": "external"},
	)
	if metaMap["routing"] != "r1" || metaMap["version"] != int64(3) || metaMap["versionType"] != "external" {
		t.Fatalf("unexpected metadata map: %#v", metaMap)
	}
}

func TestRound69CovPainless_Wave2_ContainersArraysAndRound54To63(t *testing.T) {
	t.Parallel()
	// 1. eval.go L10494-10543, L10290-10316, L9760-9775: list.add(idx, v), list.addAll(idx, xs), non-path writeback, user static/super with args, containsKey
	gotMut, err := Eval(map[string]any{"k": "v"}, `
		def m = ['xs': [1, 3]];
		m.xs.add(1, 2);
		m.xs.addAll(1, [9, 8]);
		def m2 = ['xs': [10, 20]];
		m2['xs'].add(1, 15);
		m2['xs'].addAll(1, [11, 12]);
		return m.xs.size() + m2['xs'].size() + (doc.containsKey('k') ? 1 : 0);
	`, nil)
	if err != nil || gotMut != int64(11) {
		t.Fatalf("list add/addAll = %#v, %v", gotMut, err)
	}
	if _, err := Eval(nil, `def m = ['xs': [1]]; m.xs.add(1/0, 2)`, nil); err == nil {
		t.Fatalf("expected add index error")
	}
	if _, err := Eval(nil, `def m = ['xs': [1]]; m.xs.add(0, 1/0)`, nil); err == nil {
		t.Fatalf("expected add val error")
	}
	if _, err := Eval(nil, `doc.containsKey(1/0)`, nil); err == nil {
		t.Fatalf("expected doc.containsKey arg error")
	}

	// User class static/super method WITH arguments (eval.go L9755-9764) + null user cast receiver (round57 L1915-1935)
	gotUserArgs, err := Eval(nil, `
		class BaseA {
			int calc(int v) { return v + 10; }
		}
		class SubA extends BaseA {
			int calc(int v) { return super.calc(v) + 5; }
			static int mul(int a, int b) { return a * b; }
		}
		def s = new SubA();
		def nilHit = false;
		try { ((SubA) null).calc(1); } catch (NullPointerException e) { nilHit = true; }
		return s.calc(2) + SubA.mul(3, 4) + (nilHit ? 100 : 0);
	`, nil)
	if err != nil || gotUserArgs != int64(129) {
		t.Fatalf("user class args = %#v, %v", gotUserArgs, err)
	}

	// 2. eval.go L17765-17805: Arrays.parallelPrefix, Arrays.compare, Arrays.mismatch
	gotArrOps, err := Eval(nil, `
		def xs = [1, 2, 3, 4];
		Arrays.parallelPrefix(xs, (a, b) -> a + b);
		def ys = [1, 2, 3, 4];
		Arrays.parallelPrefix(ys, 1, 4, (a, b) -> a + b);
		def cmp = Arrays.compare([1, 2], [1, 3]);
		def mm = Arrays.mismatch([1, 2, 3], [1, 2, 9]);
		return xs[3] + ys[3] + cmp + mm;
	`, nil)
	if err != nil || gotArrOps != int64(20) {
		t.Fatalf("Arrays ops = %#v, %v", gotArrOps, err)
	}
	pPre := map[string]any{"a": int64(7), "b": int64(8)}
	if _, err := Eval(nil, `def xs = [1, 2, 3]; Arrays.parallelPrefix(xs, (a, b) -> { throw new IllegalStateException('stop'); });`, pPre); err == nil {
		t.Fatalf("expected parallelPrefix lambda error")
	}
	if pPre["a"] != int64(7) || pPre["b"] != int64(8) {
		t.Fatalf("expected parallelPrefix restore params, got %#v", pPre)
	}

	// 3. eval.go L18681-18701 & L15920-15950 & L2080-2104 & L11154-11190 & L11857-11880
	gotPeriods, err := Eval(nil, `
		def p0 = Period.of();
		def p1 = Period.ofYears();
		def p2 = Period.ofMonths();
		def p3 = Period.ofWeeks();
		def p4 = Period.ofDays();
		def xs = ['a', 'b', 'c'];
		xs.remove('b');
		def ts = new TreeSet();
		ts.add('x');
		ts.add('x');
		def m = 'a1'.matcher('a1');
		def f1 = m.find(0);
		return p0.getYears() + p1.getYears() + p2.getMonths() + p3.getDays() + p4.getDays() + xs.size() + ts.size() + (f1 ? 1 : 0);
	`, nil)
	if err != nil || gotPeriods != int64(4) {
		t.Fatalf("Period/remove/TreeSet = %#v, %v", gotPeriods, err)
	}
	for _, bad := range []string{
		`'a'.matcher('abc').find(9)`,
		`'a'.matcher('abc').find(-1)`,
		`'a'.matcher('abc').replaceFirst(null)`,
		`'abc'.replaceAll(null, 'x')`,
		`'abc'.replaceAll('[bad', 'x')`,
		`Pattern.compile('a').matcher('a').replaceAll(1/0)`,
	} {
		if _, err := Eval(nil, bad, nil); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}

	// BigDecimal divideAndRemainder scale overflow & quotient bitlen overflow (eval.go L2080-2104)
	bdHuge := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), 40000), scale: maxBigDecimalScale}
	bdNegHuge := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale}
	if _, _, err := bdHuge.divideAndRemainder(bdNegHuge); err == nil {
		t.Fatalf("expected divideAndRemainder scale overflow")
	}
	_, _, _ = (&painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), 65535), scale: 100}).divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0})

	// 4. round58.go L2011-2195: subList, substring, charAt, repeat, nCopies
	gotSub, err := Eval(nil, `
		def u = List.of(10, 20, 30, 40);
		def s1 = u.subList(1, 3);
		def s2 = u.subList(2, 2);
		def str = 'abcdef'.substring(2, 4);
		def rp = 'ab'.repeat(0);
		def nc = Collections.nCopies(2);
		return s1.size() + s2.size() + str.length() + rp.length() + nc.size();
	`, nil)
	if err != nil || gotSub != int64(4) {
		t.Fatalf("subList/substring/repeat/nCopies = %#v, %v", gotSub, err)
	}
	for _, bad := range []string{
		`[1, 2].subList(-1, 2)`,
		`[1, 2].subList(2, 1)`,
		`'ab'.substring(0, 5)`,
		`'ab'.substring(-1)`,
		`'ab'.charAt(null)`,
		`'ab'.charAt('bad')`,
		`'ab'.charAt(9)`,
		`'ab'.repeat(null)`,
		`'ab'.repeat(-1)`,
		`Collections.nCopies(null, 'a')`,
		`Collections.nCopies(-1, 'a')`,
	} {
		if _, err := Eval(nil, bad, nil); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}

	// 5. round59.go L2905-2945 & L1585-1595 & round57.go L1030-1048
	gotChar, err := Eval(nil, `
		def hi = Character.highSurrogate(0x1F600);
		def lo = Character.lowSurrogate(0x1F600);
		def mir = Character.isMirrored('(');
		def hc = Character.hashCode('A');
		def nm1 = Character.getName('a');
		def nm2 = Character.getName('Z');
		char c = 'a';
		c += 1.5;
		c -= 0.5;
		c *= 1.0;
		c /= 1.0;
		c %= 200.0;
		return hi.length() + lo.length() + (mir ? 1 : 0) + hc + nm1.length() + nm2.length() + (int) c;
	`, nil)
	if err != nil || gotChar == nil {
		t.Fatalf("Character/char compound ops failed: %v", err)
	}
	if _, err := Eval(nil, `Character.getName(-1)`, nil); err == nil {
		t.Fatalf("expected error for Character.getName(-1)")
	}
	if _, err := Eval(nil, `Pattern fn(Pattern p) { return p; } fn(123);`, nil); err == nil {
		t.Fatalf("expected ClassCastException for Pattern param signature mismatch")
	}

	// 6. round56.go L50-80 & L1155-1188: toFloat64WithRawPainless & parseISO8601DurationStrictPainless
	for _, num := range []any{
		uint(1), uint64(2), uint32(3), uint16(4), uint8(5),
		json.Number("bad"), json.Number("1.5"),
		(*painlessBigDecimal)(nil), &painlessBigDecimal{unscaled: big.NewInt(12), scale: 1},
		(*painlessBigInteger)(nil), newPainlessBigInteger(big.NewInt(7)),
		(*big.Int)(nil), big.NewInt(9),
	} {
		_, _ = toFloat64WithRawPainless(num)
	}
	for _, durStr := range []string{"PT1.5S", "-PT1S", "PT1.1234567890S", "PTbadS", "PT1X", "P"} {
		_, _ = parseISO8601DurationStrictPainless(durStr)
	}

	// 7. round54.go L515-540 & L1919-1950: mapToDouble.summaryStatistics errors & URI normalize/resolve
	if _, err := Eval(nil, `[1, 2].stream().mapToDouble(x -> { if (x == 2) throw new IllegalStateException('boom'); return x; }).summaryStatistics()`, map[string]any{"x": 1}); err == nil {
		t.Fatalf("expected summaryStatistics lambda error")
	}
	if _, err := Eval(nil, `[1, 2].stream().mapToDouble(x -> 'not-a-num').summaryStatistics()`, map[string]any{}); err == nil {
		t.Fatalf("expected summaryStatistics accept error")
	}
	gotURI, err := Eval(nil, `
		def u1 = URI.create('http://example.com/a/b/../c/').normalize();
		def u2 = URI.create('http://example.com/a/b/').resolve(URI.create('d'));
		def u3 = URI.create('mailto:user@example.com').normalize();
		return u1.toString() + '|' + u2.toString() + '|' + u3.toString();
	`, nil)
	if err != nil || !strings.Contains(gotURI.(string), "/a/c/") {
		t.Fatalf("URI normalize/resolve = %#v, %v", gotURI, err)
	}

	// 8. round63.go L215-385: CompareSemverStringsES, VersionVal, lookupConstantKeywordValueRound63, coerceToBigIntegerRound63
	for _, pair := range [][2]string{
		{"1.0.0-1", "1.0.0-2"},
		{"1.0.0-1", "1.0.0-alpha"},
		{"1.0.0-alpha", "1.0.0-1"},
		{"1.0.0-alpha", "1.0.0-beta"},
		{"1.0.0-alpha", "1.0.0-alpha.1"},
		{"1.0.0-alpha.1", "1.0.0-alpha"},
		{"1.0.0-alpha", "1.0.0"},
		{"1.0.0", "1.0.0-alpha"},
	} {
		_ = CompareSemverStringsES(pair[0], pair[1])
	}
	vv := &VersionVal{Raw: "1.2.3"}
	_ = vv.CompareTo(&VersionVal{Raw: "1.2.4"})
	_ = vv.CompareTo("1.2.3")
	_ = vv.CompareTo(123)
	_ = vv.Equals(&VersionVal{Raw: "1.2.3"})
	_ = vv.Equals("1.2.3")
	_ = vv.Equals(123)
	_, _ = lookupConstantKeywordValueRound63(
		map[string]any{"__constant_keyword_values": map[string]any{"ck": "val"}},
		map[string]any{"__constant_keyword_values": map[string]string{"ck2": "val2"}},
		"ck",
	)
	for _, biIn := range []any{
		nil, newPainlessBigInteger(big.NewInt(1)), uint64(2), uint(3), uint32(4), int64(5), int(6), int32(7),
		json.Number("123"), json.Number(strings.Repeat("9", 20005)),
		"456", strings.Repeat("9", 20005),
		math.NaN(), math.Inf(1), float64(7.0),
	} {
		_, _ = coerceToBigIntegerRound63(biIn, "f")
	}

	// 9. round61.go L2185-2215 & L3290-3320: IPAddress IPv4-mapped/IPv6/bad & DenseVectorVal get
	if _, err := Eval(nil, `def ip = new IPAddress('::ffff:192.0.2.1'); def ip6 = new IPAddress('2001:db8::1'); return ip.isIPv4() + '|' + ip6.isIPv6();`, nil); err != nil {
		t.Fatalf("IPAddress eval failed: %v", err)
	}
	if _, err := Eval(nil, `new IPAddress('not-an-ip')`, nil); err == nil {
		t.Fatalf("expected IPAddress parse error")
	}
	// DenseVectorVal field() methods
	dvDoc := map[string]any{"vec": []any{0.5, 1.5}}
	dvParams := map[string]any{"__field_types": map[string]string{"vec": "dense_vector"}}
	gotDV, err := Eval(dvDoc, `return field('vec').get(1, 9.0) + field('vec').get(99, 4.0) + field('missing_v').get(0, 2.0);`, dvParams)
	if err != nil || gotDV != float64(7.5) {
		t.Fatalf("DenseVector field().get = %#v, %v", gotDV, err)
	}
}

func TestRound69CovPainless_Wave3_TargetedEvalAndSubPackages(t *testing.T) {
	t.Parallel()
	// 1. eval.go L10458-10482: ctx._source.arr.add(idx, val) & ctx._source.arr.add(val) in ApplyUpdateWithResult
	updRes, opRes, err := ApplyUpdateWithResult(json.RawMessage(`{"arr":["a","c"]}`), &UpdateRequest{
		Script: &ScriptSpec{Source: `ctx._source.arr.add(1, 'b'); ctx._source.arr.add('d');`},
	}, true)
	if err != nil || opRes != "updated" || !strings.Contains(string(updRes), `"a","b","c","d"`) {
		t.Fatalf("ApplyUpdateWithResult arr.add = %s op=%s err=%v", string(updRes), opRes, err)
	}
	for _, badSrc := range []string{
		`ctx._source.arr.add(1/0, 'x')`,
		`ctx._source.arr.add(0, 1/0)`,
		`ctx._source.arr.add(1/0)`,
	} {
		if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"arr":["a"]}`), &UpdateRequest{Script: &ScriptSpec{Source: badSrc}}, true); err == nil {
			t.Fatalf("expected error for %s", badSrc)
		}
	}

	// 2. eval.go L11896-11905: zero-width Matcher.find(start)
	gotFindStart, err := Eval(nil, `
		def m = Pattern.compile('a*').matcher('b');
		def f0 = m.find(0);
		def f1 = m.find(1);
		def f2 = m.find();
		return [f0, f1, f2];
	`, nil)
	if err != nil || !reflect.DeepEqual(gotFindStart, []any{true, true, false}) {
		t.Fatalf("Matcher.find(start) = %#v, %v", gotFindStart, err)
	}

	// 3. eval.go L25130-25163: LocalDate.datesUntil with Period/string step & errors
	gotDatesUntil, err := Eval(nil, `
		def d1 = LocalDate.parse('2024-01-01');
		def d2 = LocalDate.parse('2024-03-02');
		def u1 = d1.datesUntil(d2, Period.ofMonths(1));
		def u2 = d1.datesUntil(LocalDate.parse('2024-01-04'), 'P1D');
		return u1.size() + u2.size();
	`, nil)
	if err != nil || gotDatesUntil != int64(6) {
		t.Fatalf("datesUntil = %#v, %v", gotDatesUntil, err)
	}
	for _, bad := range []string{
		`LocalDate.parse('2024-03-01').datesUntil(LocalDate.parse('2024-01-01'))`,
		`LocalDate.parse('2024-01-01').datesUntil(LocalDate.parse('2024-02-01'), Period.ofDays(0))`,
	} {
		if _, err := Eval(nil, bad, nil); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}

	// 4. eval.go L11532-11625: ChronoUnit.between, atTime, atStartOfDay, atOffset
	gotTimeChain, err := Eval(nil, `
		def ld = LocalDate.parse('2024-03-15');
		def dt1 = ld.atTime(LocalTime.of(10, 20));
		def dt2 = ld.atTime(10, 20, 30, 40);
		def sod1 = ld.atStartOfDay();
		def sod2 = ld.atStartOfDay('America/New_York');
		def ot = LocalTime.of(10, 20).atOffset('+02:00');
		def bt = ChronoUnit.DAYS.between('2024-03-01', '2024-03-10');
		return dt1 + '|' + dt2 + '|' + sod1 + '|' + (sod2 != null) + '|' + (ot != null) + '|' + bt;
	`, nil)
	if err != nil || !strings.Contains(gotTimeChain.(string), "|9") {
		t.Fatalf("temporal chain = %#v, %v", gotTimeChain, err)
	}
	for _, bad := range []string{
		`ChronoUnit.DAYS.between(1/0, '2024-03-01')`,
		`ChronoUnit.DAYS.between('2024-03-01', 1/0)`,
		`LocalDate.parse('2024-03-15').atTime(1/0)`,
		`LocalDate.parse('2024-03-15').atStartOfDay(1/0)`,
		`LocalTime.of(10, 20).atOffset(1/0)`,
		`LocalTime.of(10, 20).atOffset('bad-offset')`,
	} {
		if _, err := Eval(nil, bad, nil); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}

	// 5. eval.go L22650-22658, L18972-19175, L18550-18568, L12293-12315
	gotUUIDCmp, err := Eval(nil, `
		def u0 = UUID.fromString('00000000-0000-4000-0000-000000000000').variant();
		def u7 = UUID.fromString('00000000-0000-4000-e000-000000000000').variant();
		def cmp = Comparator.naturalOrder();
		def xs = [3, 1, 2];
		xs.sort(cmp.reversed());
		def cRes = Collections.max(xs, cmp.reversed());
		return [u0, u7, xs[0], cRes];
	`, nil)
	if err != nil {
		t.Fatalf("UUID/Comparator/DayOfWeek failed: %v", err)
	}
	if !reflect.DeepEqual(gotUUIDCmp, []any{int64(0), int64(7), int64(3), int64(1)}) {
		t.Fatalf("UUID/Comparator/DayOfWeek = %#v", gotUUIDCmp)
	}
	for _, bad := range []string{
		`DayOfWeek.of('INVALID')`,
		`Month.of('INVALID')`,
		`DayOfWeek.of(1/0)`,
		`Month.of(1/0)`,
		`def b = new BitSet(); b.get(1/0, 2)`,
		`def b = new BitSet(); b.get(0, 1/0)`,
		`def b = new BitSet(); b.get(0, 10000000)`,
	} {
		if _, err := Eval(nil, bad, nil); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}

	// 6. eval.go L3366-3380, L8176-8206, L5832-5846, L1297-1312 (ApplyUpdateWithResult ctx guards, BigDecimal/BigInteger helpers)
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), &UpdateRequest{
		Script: &ScriptSpec{Source: `ctx.op = 'noop';`},
	}, true); err != nil {
		t.Fatalf("ApplyUpdateWithResult noop failed: %v", err)
	}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), &UpdateRequest{
		Script: &ScriptSpec{Source: `ctx._id = 'new-id';`},
	}, true); err == nil {
		t.Fatalf("expected error for modifying ctx._id")
	}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), &UpdateRequest{
		Script: &ScriptSpec{Source: `ctx.op = 'bad_op';`},
	}, true); err == nil {
		t.Fatalf("expected error for invalid ctx.op")
	}

	// 7. round60.go L3055-3062, L3527-3542, L4433-4443, L5616-5625, L6494-6501, L7013-7021, L7202-7211, L7338-7346
	_, _ = Eval(map[string]any{"x": 1}, `field('x')?.set(2)`, nil)
	_, _ = EvalEmitContext(`emit(10);`, "long", nil, nil, nil, nil)
	_, _ = EvalEmitContext(`emit('bad');`, "boolean", nil, nil, nil, nil)
	_, _ = EvalEmitContext(`emit(null);`, "keyword", nil, nil, nil, nil)
	if _, err := Eval(nil, `new BytesRef('abc').utf8ToString()`, nil); err != nil {
		t.Fatalf("BytesRef failed: %v", err)
	}
	if _, err := Eval(nil, `new BytesRef()`, nil); err != nil {
		t.Fatalf("new BytesRef() failed: %v", err)
	}
	// null-safe lambda / field wrapper tail
	_, _ = Eval(nil, `def f = null; f?.set(1)`, nil)
	_, _ = Eval(nil, `def p = Pattern.compile('a'); p.asPredicate().test('a')`, nil)
	_, _ = Eval(nil, `def fn = x -> { def a = 1; a = x + 1; return a; }; fn.apply(5)`, nil)
}

func TestRound69CovPainless_Wave4_EdgeSweep(t *testing.T) {
	t.Parallel()
	// 1. round54.go L98-116, L591-606, L1775-1789, L2094-2104, L3390-3414
	for _, lt := range []string{"10:20:30.", "10:20:30.1234567890", "10:20:30.abc", "10:20:3", "10:20:ab"} {
		if _, _, _, _, ok := parseLocalTimeComponentsPainless(lt); ok {
			t.Fatalf("expected parseLocalTimeComponentsPainless(%q) false", lt)
		}
	}
	for _, zo := range []any{"+02:30:15", "+02", "+bad:00", "+02:bad", "+02:30:bad", "+1:2:3:4"} {
		_, _ = parseZoneOffsetSecondsPainless(zo)
	}
	gotURIAuth, err := Eval(nil, `
		def u1 = URI.create('http://user@example.com:8080/p?q=1');
		def u2 = URI.create('http://example.com/p');
		return u1.getRawAuthority() + '|' + u1.compareTo(u2);
	`, nil)
	if err != nil || !strings.Contains(gotURIAuth.(string), "user@example.com:8080") {
		t.Fatalf("URI authority/compareTo = %#v, %v", gotURIAuth, err)
	}
	for _, badURI := range []string{
		`new URI('http', 'host', 'relpath', 'q', 'f')`,
		`new URI(1/0, 'host', '/p', 'q', 'f')`,
		`new URI('http', 1/0, '/p', 'q', 'f')`,
		`new URI('http', 'host', 1/0, 'q', 'f')`,
		`new URI('http', 'host', '/p', 1/0, 'f')`,
		`new URI('http', 'host', '/p', 'q', 1/0)`,
	} {
		if _, err := Eval(nil, badURI, nil); err == nil {
			t.Fatalf("expected error for %s", badURI)
		}
	}

	// User object toString() / hashCode() / equals() overrides (round54 L2094-2104, round58 L218-239)
	gotUO, err := Eval(nil, `
		class CustomObjR69 {
			int id;
			CustomObjR69(int i) { this.id = i; }
			String toString() { return 'CO:' + this.id; }
			int hashCode() { return this.id * 31; }
			boolean equals(Object o) { return o instanceof CustomObjR69 && ((CustomObjR69) o).id == this.id; }
		}
		class PlainObjR69 { int v = 7; }
		def a = new CustomObjR69(3);
		def b = new CustomObjR69(3);
		def p = new PlainObjR69();
		return a.toString() + '|' + a.hashCode() + '|' + a.equals(b) + '|' + (p.hashCode() != 0);
	`, nil)
	if err != nil || gotUO != "CO:3|93|true|true" {
		t.Fatalf("user object overrides = %#v, %v", gotUO, err)
	}
	u1, _ := newPainlessURLFromString("https://a.com")
	u2, _ := newPainlessURLFromString("https://b.com")
	vr1 := &painlessValueRange{}
	vr2 := &painlessValueRange{}
	bs1 := &painlessBitSet{}
	bs2 := &painlessBitSet{}
	_ = painlessJavaObjectEquals(u1, u2)
	_ = painlessJavaObjectEquals(u1, "x")
	_ = painlessJavaObjectEquals(vr1, vr2)
	_ = painlessJavaObjectEquals(vr1, "x")
	_ = painlessJavaObjectEquals(bs1, bs2)
	_ = painlessJavaObjectEquals(bs1, "x")

	// round58.go L1300-1325: evalRegexMatchPainlessErr with *painlessPattern & max len
	if _, err := Eval(nil, `def p = Pattern.compile('a+'); return 'aaa' ==~ p || 'aaa' =~ p;`, nil); err != nil {
		t.Fatalf("regex match with Pattern failed: %v", err)
	}
	if _, err := evalRegexMatchPainlessErr("abc", strings.Repeat("a", MaxRegexPatternLen+1), false, false); err == nil {
		t.Fatalf("expected MaxRegexPatternLen error")
	}

	// eval.go L1290-1307: extractInt64BoundArgPainless across types
	for _, iv := range []any{
		float32(5.0), float32(math.NaN()), float32(1e30),
		json.Number("12"), float64(1e30), math.NaN(), "bad-int",
		newPainlessBigInteger(big.NewInt(9)),
	} {
		_, _ = extractInt64BoundArgPainless(iv)
	}

	// eval.go L10166-10184, L11162-11178, L11414-11439, L11695-11700
	for _, bad := range []string{
		`def b = new BitSet(); b.set(1/0, 2, true)`,
		`def b = new BitSet(); b.set(0, 1/0, true)`,
		`def b = new BitSet(); b.set(0, 2, 1/0)`,
		`Pattern.compile('a').matcher('a').replaceFirst('$9')`,
		`'abc'.replaceAll(1/0, 'x')`,
		`'abc'.replaceAll('a', 1/0)`,
		`MonthDay.of(2, 29).atYear(1/0)`,
		`MonthDay.of(2, 29).isValidYear(1/0)`,
		`Year.of(2024).getLong(1/0)`,
		`Year.of(2024).range(1/0)`,
	} {
		if _, err := Eval(nil, bad, nil); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
	gotFmtJN, err := Eval(nil, `'%d-%.1f'.formatted(params.j1, params.j2)`, map[string]any{
		"j1": json.Number("42"),
		"j2": json.Number("3.5"),
	})
	if err != nil || gotFmtJN != "42-3.5" {
		t.Fatalf("formatted json.Number = %#v, %v", gotFmtJN, err)
	}
}
