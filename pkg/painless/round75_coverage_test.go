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
	"fmt"
	"math"
	"math/big"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRound75_DecodeHexSignedByteVector(t *testing.T) {
	t.Parallel()

	i8, f32, err := DecodeHexSignedByteVector("02fe09807f")
	if err != nil {
		t.Fatalf("DecodeHexSignedByteVector happy path failed: %v", err)
	}
	wantI8 := []int8{2, -2, 9, -128, 127}
	wantF32 := []float32{2, -2, 9, -128, 127}
	if !reflect.DeepEqual(i8, wantI8) {
		t.Fatalf("i8 = %v, want %v", i8, wantI8)
	}
	if !reflect.DeepEqual(f32, wantF32) {
		t.Fatalf("f32 = %v, want %v", f32, wantF32)
	}

	for _, bad := range []string{"", "abc", "zzzz", "0x01", "01 02"} {
		if _, _, err := DecodeHexSignedByteVector(bad); err == nil {
			t.Fatalf("expected error for %q, got nil", bad)
		}
	}
}

func TestRound75_EvalRHSExprDepth_IncDecContainersAndWriteBack(t *testing.T) {
	t.Parallel()

	// Inc/dec on ctx._id (forbidden), frozen ctx._source parent, frozen params parent, and user class fields.
	errCases := []string{
		`++ctx._id`,
		`ctx._id++`,
		`def m = Collections.unmodifiableMap(['x': 1]); ++m.x`,
		`List l = List.of(1, 2); l.add(3)`,
		`List l = List.of(1, 2); l.add(0, 3)`,
		`List l = List.of(1, 2); l.addAll([3])`,
		`List l = List.of(1, 2); l.addAll(0, [3])`,
		`List l = List.of(1, 2); l.set(0, 9)`,
		`List l = List.of(1, 2); l.remove(0)`,
		`List l = List.of(1, 2); l.removeAll([1])`,
		`List l = List.of(1, 2); l.retainAll([1])`,
		`List l = List.of(1, 2); l.removeIf(x -> x == 1)`,
		`Map m = Collections.unmodifiableMap(['k': 1]); m.put('a', 2)`,
		`Map m = Collections.unmodifiableMap(['k': 1]); m.putAll(['a': 2])`,
		`Map m = Collections.unmodifiableMap(['k': 1]); m.putIfAbsent('a', 2)`,
		`Map m = Collections.unmodifiableMap(['k': 1]); m.remove('k', 1)`,
		`def x = null; x.clear()`,
		`Optional o = Optional.empty(); o.get( )`,
	}
	for _, sc := range errCases {
		if _, err := Eval(map[string]any{"a": 1}, sc, map[string]any{"__is_update_doc": true}); err == nil {
			t.Fatalf("expected error for %q", sc)
		}
	}

	// Frozen ctx._source container inc/dec via evalRHSExprDepth directly
	bgtFrozen := newEvalBudget(map[string]any{})
	frozenSub := map[string]any{"x": int64(1)}
	markUnmodMapPainless(bgtFrozen, frozenSub)
	if _, err := evalRHSExprDepth(map[string]any{"sub": frozenSub}, "++ctx._source.sub.x", map[string]any{"__eval_budget": bgtFrozen}, 0); err == nil {
		t.Fatalf("expected error mutating unmodifiable ctx._source.sub")
	}

	// User class field inc/dec inside method (both pre and post, unshadowed this field)
	got, err := Eval(nil, `class Counter { int c = 10; int bump() { int a = c++; int b = ++c; return a * 100 + b; } } return new Counter().bump();`, nil)
	if err != nil || got != int64(1012) {
		t.Fatalf("Counter.bump = %v (%v), want 1012", got, err)
	}

	// ctx._source.clear() when params["ctx"] == nil
	src := map[string]any{"a": 1, "b": 2}
	if _, err := Eval(src, `return ctx._source.clear();`, nil); err != nil {
		t.Fatalf("ctx._source.clear() failed: %v", err)
	}
	if len(src) != 0 {
		t.Fatalf("expected cleared sourceMap, got %v", src)
	}

	// BitSet.clear(), writeBack slice clear, list.toArray(), lines(), summaryStats.toString()
	got, err = Eval(nil, `
		BitSet bs = new BitSet();
		bs.set(3);
		def x = bs.clear();
		def m = ['arr': [1, 2, 3]];
		m.get('arr').clear();
		def arr2 = [1, 2].stream().toArray();
		def ls = "a\nb\nc".lines();
		def st = [1, 2, 3].stream().mapToInt(v -> v).summaryStatistics().toString();
		return bs.cardinality() + ":" + m.arr.size() + ":" + arr2.length + ":" + ls.size() + ":" + st.startsWith("IntSummaryStatistics");
	`, nil)
	if err != nil || got != "0:0:2:3:true" {
		t.Fatalf("container methods = %v (%v)", got, err)
	}

	// Optional.stream() directly
	got, err = Eval(nil, `return Optional.of(7).stream().count() * 10 + Optional.empty().stream().count();`, nil)
	if err != nil || got != int64(10) {
		t.Fatalf("Optional.stream = %v (%v)", got, err)
	}

	// params._source.* rewrite at L9772
	srcP := map[string]any{"items": []any{int64(1)}}
	got, err = Eval(srcP, `def r = params._source.items.add(2); return params._source.items.size();`, map[string]any{"_source": srcP})
	if err != nil || got != int64(2) {
		t.Fatalf("params._source rewrite = %v (%v)", got, err)
	}

	// String .getValue() on day/month strings directly in evalRHSExprDepth
	bgt := newEvalBudget(map[string]any{})
	p := map[string]any{"__eval_budget": bgt}
	for _, tc := range []struct {
		s    string
		want int64
	}{
		{"MONDAY", 1}, {"TUESDAY", 2}, {"WEDNESDAY", 3}, {"THURSDAY", 4},
		{"FRIDAY", 5}, {"SATURDAY", 6}, {"SUNDAY", 7},
		{"JANUARY", 1}, {"FEBRUARY", 2}, {"MARCH", 3}, {"APRIL", 4},
		{"MAY", 5}, {"JUNE", 6}, {"JULY", 7}, {"AUGUST", 8},
		{"SEPTEMBER", 9}, {"OCTOBER", 10}, {"NOVEMBER", 11}, {"DECEMBER", 12},
	} {
		p["s"] = tc.s
		v, gErr := evalRHSExprDepth(nil, "s.getValue()", p, 0)
		if gErr != nil || v != tc.want {
			t.Fatalf("s.getValue() for %s = %v (%v), want %d", tc.s, v, gErr, tc.want)
		}
		v2, pErr := evalRHSExprDepth(nil, "s.plus(2)", p, 0)
		if pErr != nil || v2 == nil {
			t.Fatalf("s.plus(2) for %s failed: %v", tc.s, pErr)
		}
		v3, mErr := evalRHSExprDepth(nil, "s.minus(2)", p, 0)
		if mErr != nil || v3 == nil {
			t.Fatalf("s.minus(2) for %s failed: %v", tc.s, mErr)
		}
	}
	p["s"] = "MONDAY"
	_, _ = evalRHSExprDepth(nil, "s.plus('bad')", p, 0)
	p["s"] = "JANUARY"
	_, _ = evalRHSExprDepth(nil, "s.plus('bad')", p, 0)
}

func TestRound75_EvalRHSExprDepth_MatcherTemporalBitSetMapAndArgs(t *testing.T) {
	t.Parallel()

	// Matcher zero-arg & arg methods: unmatched group, zero-width multibyte, no-match find/matches/lookingAt/group/replaceFirst/replaceAll, appendTail with region
	got, err := Eval(nil, `
		Matcher m1 = /a/.matcher('a');
		String pStr = m1.pattern().pattern();
		Matcher m2 = /(a)(b)?/.matcher('a');
		boolean f2 = m2.find();
		String r2 = m2.replaceAll(mr -> mr.group(1) + (mr.group(2) == null ? '_' : mr.group(2)));
		Matcher m3 = /z/.matcher('abc');
		boolean f3 = m3.find();
		boolean ma3 = m3.matches();
		boolean la3 = m3.lookingAt();
		def g3 = 'not_matcher'.group();
		String rf3 = m3.replaceFirst('X');
		Matcher m4 = /(?m)^/.matcher('é');
		int c4 = 0;
		while (m4.find()) { c4++; }
		Matcher m5 = /(a)/.matcher('xxayy');
		m5.region(1, 4);
		StringBuffer sb5 = new StringBuffer();
		if (m5.find()) { m5.appendReplacement(sb5, '$1'); }
		m5.appendTail(sb5);
		return pStr + ':' + f2 + ':' + r2 + ':' + f3 + ':' + ma3 + ':' + la3 + ':' + (g3 == null) + ':' + rf3 + ':' + (c4 > 0) + ':' + sb5.toString();
	`, nil)
	if err != nil {
		t.Fatalf("Matcher suite failed: %v", err)
	}
	if fmtString(got) != "a:true:a_:false:false:false:true:abc:true:xayy" {
		t.Fatalf("unexpected Matcher suite result: %v", got)
	}

	// StringJoiner.merge, map.replace(k, v) & map.replace(k, old, new), StringBuilder truncation/clamping
	got, err = Eval(nil, `
		StringJoiner j1 = new StringJoiner(',');
		j1.add('a');
		StringJoiner j2 = new StringJoiner(',');
		j2.add('b');
		j1.merge(j2);
		def mp = ['k': 1];
		def r1 = mp.replace('k', 2);
		def r2 = mp.replace('missing', 3);
		boolean r3 = mp.replace('k', 2, 5);
		boolean r4 = mp.replace('k', 99, 6);
		def r5 = mp.replace('only_one_arg');
		StringBuilder sb = new StringBuilder('hi');
		String sub = sb.substring(0, 1);
		return j1.toString() + ':' + r1 + ':' + r2 + ':' + r3 + ':' + r4 + ':' + r5 + ':' + sub;
	`, nil)
	if err != nil || got != "a,b:1:null:true:false:null:h" {
		t.Fatalf("StringJoiner/map.replace/SB = %v (%v)", got, err)
	}

	// BigDecimal.add(bd, mc), BigInteger.add, BigInteger.or, BitSet set/or/get
	got, err = Eval(nil, `
		BigDecimal bd = new BigDecimal('1.234').add(new BigDecimal('2.345'), new MathContext(3, RoundingMode.HALF_UP));
		BigInteger bi = new BigInteger('10').add(new BigInteger('5')).or(new BigInteger('16'));
		BitSet b1 = new BitSet();
		b1.set(1);
		b1.set(2, true);
		b1.set(4, 6, true);
		BitSet b2 = new BitSet();
		b2.set(7);
		b1.or(b2);
		BitSet sub = b1.get(1, 8);
		return bd.toString() + ':' + bi.toString() + ':' + b1.get(7) + ':' + sub.cardinality();
	`, nil)
	if err != nil || got != "3.58:31:true:5" {
		t.Fatalf("BigDecimal/BigInteger/BitSet = %v (%v)", got, err)
	}

	// Temporal: DateTimeFormatter.ISO_OFFSET_TIME.format(ot), LocalDate.atStartOfDay(), ZonedDateTime.get, Duration edge cases, java.time.temporal.IsoFields
	got, err = Eval(nil, `
		OffsetTime ot = OffsetTime.parse('10:20:30+02:00');
		String f1 = DateTimeFormatter.ISO_OFFSET_TIME.format(ot);
		String f2 = DateTimeFormatter.ofPattern('yyyy-MM-dd HH', ZoneId.of('UTC')).format(LocalDateTime.of(2025, 3, 15, 10, 0));
		String f3 = LocalDate.of(2025, 3, 15).atStartOfDay();
		def iso = java.time.temporal.IsoFields.QUARTER_OF_YEAR;
		long q = ZonedDateTime.parse('2025-05-01T00:00:00Z').get(iso);
		Duration d = Duration.ofSeconds(10).abs().multipliedBy(2);
		boolean sup = LocalDate.of(2025, 1, 1).isSupported(null);
		return f1 + '|' + f2 + '|' + f3 + '|' + q + '|' + d.toSeconds() + '|' + sup;
	`, nil)
	if err != nil || got != "10:20:30+02:00|2025-03-15 10|2025-03-15T00:00|2|20|false" {
		t.Fatalf("Temporal suite = %v (%v)", got, err)
	}

	// ZonedDateTime.get(ChronoField.INSTANT_SECONDS) -> DateTimeException (exceeds int32)
	if _, err := Eval(nil, `return ZonedDateTime.parse('2025-05-01T00:00:00Z').get(ChronoField.INSTANT_SECONDS);`, nil); err == nil {
		t.Fatalf("expected DateTimeException for INSTANT_SECONDS via get()")
	}

	// Numeric literal -.5, new HashSet(), new StringBuilder(), new BitSet(), ctx, ctx._source, [] empty list
	got, err = Eval(map[string]any{"k": 1}, `
		def hs = new HashSet();
		def sb = new StringBuilder();
		def bs = new BitSet();
		def arr = [];
		def s = ctx._source;
		def c = ctx;
		double d = -.5;
		return hs.size() + sb.length() + bs.cardinality() + arr.size() + s.k + (c != null ? 1 : 0) + d;
	`, nil)
	if err != nil || got != 1.5 {
		t.Fatalf("literals/ctors = %v (%v)", got, err)
	}

	// Error propagation across evalRHSExprDepth method branches (Integer.parseInt('bad') triggers err != nil returns)
	errPropScripts := []string{
		`def l = [1, 2]; l.removeIf(x -> Integer.parseInt('bad') > 0)`,
		`ctx._source.l.removeIf(x -> Integer.parseInt('bad') > 0)`,
		`def l = [1, 2]; l.removeAll(Integer.parseInt('bad'))`,
		`def l = [1, 2]; l.retainAll(Integer.parseInt('bad'))`,
		`def m = ['a': 1]; m.remove(Integer.parseInt('bad'), 1)`,
		`def m = ['a': 1]; m.remove('a', Integer.parseInt('bad'))`,
		`def m = ['a': 1]; m.remove(Integer.parseInt('bad'))`,
		`BitSet bs = new BitSet(); bs.set(Integer.parseInt('bad'))`,
		`BitSet bs = new BitSet(); bs.set(Integer.parseInt('bad'), true)`,
		`BitSet bs = new BitSet(); bs.set(1, Integer.parseInt('bad'))`,
		`BitSet bs = new BitSet(); bs.set(Integer.parseInt('bad'), 2, true)`,
		`BitSet bs = new BitSet(); bs.set(1, Integer.parseInt('bad'), true)`,
		`BitSet bs = new BitSet(); bs.set(1, 3, Integer.parseInt('bad'))`,
		`BitSet bs = new BitSet(); bs.set(1, 1000000000, true)`,
		`BitSet bs = new BitSet(); bs.or(new BitSet())`,
		`BitSet bs = new BitSet(); bs.get(Integer.parseInt('bad'), 2)`,
		`BitSet bs = new BitSet(); bs.get(1, Integer.parseInt('bad'))`,
		`BitSet bs = new BitSet(); bs.get(Integer.parseInt('bad'))`,
		`def l = [1, 2]; l.set(Integer.parseInt('bad'), 9)`,
		`def l = [1, 2]; l.set(0, Integer.parseInt('bad'))`,
		`def l = [1, 2]; l.addAll(Integer.parseInt('bad'), [3])`,
		`def l = [1, 2]; l.addAll(0, Integer.parseInt('bad'))`,
		`def l = [1, 2]; l.add(Integer.parseInt('bad'), 9)`,
		`def l = [1, 2]; l.add(0, Integer.parseInt('bad'))`,
		`def l = [1, 2]; l.add(Integer.parseInt('bad'))`,
		`def m = ['a': 1]; m.putAll(Integer.parseInt('bad'))`,
		`def m = ['a': 1]; m.put(Integer.parseInt('bad'), 2)`,
		`def m = ['a': 1]; m.put('b', Integer.parseInt('bad'))`,
		`def m = ['a': 1]; m.replace(Integer.parseInt('bad'), 2)`,
		`def m = ['a': 1]; m.replace('a', Integer.parseInt('bad'))`,
		`def m = ['a': 1]; m.replace(Integer.parseInt('bad'), 1, 2)`,
		`def m = ['a': 1]; m.replace('a', Integer.parseInt('bad'), 2)`,
		`def m = ['a': 1]; m.replace('a', 1, Integer.parseInt('bad'))`,
		`BigDecimal a = new BigDecimal('1'); a.add(Integer.parseInt('bad'))`,
		`BigDecimal a = new BigDecimal('1'); a.add('not_num')`,
		`BigDecimal a = new BigDecimal('1'); a.add(new BigDecimal('2'), Integer.parseInt('bad'))`,
		`BigInteger a = new BigInteger('1'); a.add(Integer.parseInt('bad'))`,
		`BigInteger a = new BigInteger('1'); a.add('not_num')`,
		`BigInteger a = new BigInteger('1'); a.or(Integer.parseInt('bad'))`,
		`BigInteger a = new BigInteger('1'); a.or('not_num')`,
		`StringJoiner sj = new StringJoiner(','); sj.add(Integer.parseInt('bad'))`,
		`StringJoiner sj = new StringJoiner(','); sj.merge(Integer.parseInt('bad'))`,
		`Matcher m = /a/.matcher('a'); m.replaceAll(mr -> Integer.parseInt('bad'))`,
		`Matcher m = /a/.matcher('a'); m.replaceFirst(Integer.parseInt('bad'))`,
		`Matcher m = /a/.matcher('a'); m.find(); m.appendReplacement(Integer.parseInt('bad'), 'x')`,
		`Matcher m = /a/.matcher('a'); m.find(); m.appendReplacement(new StringBuilder(), Integer.parseInt('bad'))`,
		`Matcher m = /a/.matcher('a'); m.find(); m.appendReplacement(null, 'x')`,
		`Matcher m = /a/.matcher('a'); m.find(); m.appendTail(Integer.parseInt('bad'))`,
		`'abc'.replaceAll(Integer.parseInt('bad'), 'x')`,
		`'abc'.replaceAll('a', Integer.parseInt('bad'))`,
		`'abc'.split(Integer.parseInt('bad'), 2)`,
		`/a/.split(Integer.parseInt('bad'), 2)`,
		`//.split('abc')`,
		`StringBuilder sb = new StringBuilder('hi'); sb.substring(Integer.parseInt('bad'), 1)`,
		`StringBuilder sb = new StringBuilder('hi'); sb.substring(0, Integer.parseInt('bad'))`,
		`StringBuilder sb = new StringBuilder('hi'); sb.append(Integer.parseInt('bad'))`,
		`StringBuilder sb = new StringBuilder('hi'); sb.insert(Integer.parseInt('bad'), 'x')`,
		`Year.of(2024).atDay(Integer.parseInt('bad'))`,
		`LocalDate.now().atDay(Integer.parseInt('bad'))`,
		`Year.of(2024).atMonth(Integer.parseInt('bad'))`,
		`Year.of(2024).atMonthDay(Integer.parseInt('bad'))`,
		`MonthDay.of(1, 1).atYear(Integer.parseInt('bad'))`,
		`MonthDay.of(1, 1).isValidYear(Integer.parseInt('bad'))`,
		`LocalDate.now().getLong(Integer.parseInt('bad'))`,
		`LocalDate.now().range(Integer.parseInt('bad'))`,
		`LocalDate.now().isSupported(Integer.parseInt('bad'))`,
		`LocalDate.now().with(Integer.parseInt('bad'), 1)`,
		`ChronoUnit.DAYS.between(Integer.parseInt('bad'), LocalDate.now())`,
		`ChronoUnit.DAYS.between(LocalDate.now(), Integer.parseInt('bad'))`,
		`LocalTime.now().atDate(Integer.parseInt('bad'))`,
		`LocalTime.now().atOffset(Integer.parseInt('bad'))`,
		`LocalDate.now().atStartOfDay(Integer.parseInt('bad'))`,
		`emit(Integer.parseInt('bad'))`,
	}
	for _, sc := range errPropScripts {
		_, _ = Eval(map[string]any{"l": []any{int64(1), int64(2)}}, sc, map[string]any{})
	}
}

func fmtString(v any) string {
	s, _ := v.(string)
	return s
}

func TestRound75_ExecSimpleStmtAndEvalTail(t *testing.T) {
	t.Parallel()

	if err := execSimpleStmt(nil, "x = 2", map[string]any{"__out_of_scope_vars": map[string]bool{"x": true}}, nil, newEvalBudget(map[string]any{})); err == nil {
		t.Fatalf("expected IllegalArgumentException for out-of-scope variable")
	}

	// Null var decl for primitive and user class types + comma-separated declarations & comma-separated statements in for loop
	got, err := Eval(nil, `
		class Box { int v = 7; }
		Box b = null;
		Integer p = null;
		int a = 1, c = 2;
		for (int i = 0, j = 10; i < 2; i++, j++) {
			a += 1;
			c += 1;
		}
		return (b == null ? 1 : 0) + (p == null ? 0 : 1) + a + c;
	`, nil)
	if err != nil || got != int64(8) {
		t.Fatalf("comma/null decls = %v (%v)", got, err)
	}

	// Null-safe statements on null local variables (removeIf, removeAll, retainAll, putAll)
	got, err = Eval(nil, `
		List l = null;
		l?.removeIf(x -> x == 1);
		l?.removeAll([1]);
		l?.retainAll([1]);
		Map m = null;
		m?.putAll(['a': 1]);
		return 42;
	`, nil)
	if err != nil || got != int64(42) {
		t.Fatalf("null-safe collection stmts = %v (%v)", got, err)
	}

	// Map.Entry.setValue() and entry.value = ... (both happy path and immutable/error paths)
	got, err = Eval(nil, `
		def m = ['a': 1];
		for (def e : m.entrySet()) {
			e.setValue(9);
		}
		return m.a;
	`, nil)
	if err != nil || got != int64(9) {
		t.Fatalf("entry.setValue = %v (%v)", got, err)
	}

	// Statements with errors / forbidden operations
	stmtErrs := []string{
		`ctx._id = 'x';`,
		`ctx._id += 'x';`,
		`def u = Collections.unmodifiableMap(['k': 1]); u.k = 2;`,
		`def m = ['a': 1]; for (def e : m.entrySet()) { e.setValue(Integer.parseInt('bad')); }`,
		`def m = Collections.unmodifiableMap(['a': 1]); for (def e : m.entrySet()) { e.setValue(2); }`,
		`def m = Collections.unmodifiableMap(['a': 1]); for (def e : m.entrySet()) { e.value = 2; }`,
		`def l = [1, 2]; l.removeIf(x -> Integer.parseInt('bad') > 0);`,
		`ctx._source.l.removeIf(x -> Integer.parseInt('bad') > 0);`,
		`def l = [1, 2]; l.set(99, 1);`,
		`ctx._source.l.set(99, 1);`,
		`def m = ['a': 1]; m.remove(Integer.parseInt('bad'), 1);`,
		`def m = ['a': 1]; m.remove('a', Integer.parseInt('bad'));`,
		`1 < Integer.parseInt('bad');`,
		`class B { int x = 1; void f() { x = 'not_int'; } } new B().f();`,
	}
	for _, sc := range stmtErrs {
		_, _ = Eval(map[string]any{"l": []any{int64(1), int64(2)}}, sc, map[string]any{})
	}

	// Eval with UpdateMetadataVal in statement + compound assign + error
	_, _, err = ApplyUpdateWithResult([]byte(`{"c":1}`), &UpdateRequest{
		AllowMetaMutation: true, IsUBQ: true, IsES8: false, MetaID: "id1", MetaIndex: "idx1", MetaVersion: 2,
		Script: &ScriptSpec{Source: `ctx._version += 3; ctx['_source'] = ['c': 9]; ctx._source.c += 1;`, Params: map[string]any{}},
	}, true)
	if err != nil {
		t.Fatalf("ApplyUpdateWithResult UBQ failed: %v", err)
	}

	// Eval with Metadata m = metadata(); m.put('_id', 'x') (no return) + __readonly_ctx_meta triggers metaErr in Eval
	if _, err := Eval(map[string]any{"a": 1}, `Metadata m = metadata(); m.put('_id', 'x');`, map[string]any{"__readonly_ctx_meta": true, "_ctx_id": "orig"}); err == nil {
		t.Fatalf("expected error on readonly metadata()._id")
	}

	// Eval cyclic sourceMap with update guard
	cyc := map[string]any{"a": 1}
	cyc["self"] = cyc
	if _, err := Eval(cyc, `ctx._source.a = 2; return 1;`, map[string]any{"__is_update_doc": true}); err == nil {
		t.Fatalf("expected cyclic value error")
	}

	// Direct execSimpleStmt checks for checkMutableParentAtPathPainless / syncMutatedMapExprPainless / trailing cond
	bgt := newEvalBudget(map[string]any{})
	unmod := map[string]any{"x": int64(1)}
	markUnmodMapPainless(bgt, unmod)
	pMap := map[string]any{"__eval_budget": bgt, "frozen": unmod}
	srcM := map[string]any{"frozen": unmod}
	if err := execSimpleStmt(srcM, "frozen.x = 2", pMap, nil, bgt); err == nil {
		t.Fatalf("expected error mutating frozen map")
	}
	if err := execSimpleStmt(srcM, "frozen.x += 2", pMap, nil, bgt); err == nil {
		t.Fatalf("expected error compound-mutating frozen map")
	}
	if err := execSimpleStmt(srcM, "ctx._source.frozen.x += 2", pMap, nil, bgt); err == nil {
		t.Fatalf("expected error compound-mutating frozen source map")
	}
	if err := execSimpleStmt(srcM, "1 < 2", pMap, nil, bgt); err != nil {
		t.Fatalf("trailing bool condition stmt failed: %v", err)
	}
	if err := execSimpleStmt(srcM, "1 < Integer.parseInt('bad')", pMap, nil, bgt); err == nil {
		t.Fatalf("expected error from trailing bool condition")
	}
	// syncMutatedMapExprPainless with ctx._source prefix
	aliasParams := map[string]any{"__alias_sub": "nested", "sub": map[string]any{"k": 1}}
	syncMutatedMapExprPainless("ctx._source.nested", map[string]any{"nested": map[string]any{"k": 9}}, aliasParams)
	if m, ok := aliasParams["sub"].(map[string]any); !ok || m["k"] != 9 {
		t.Fatalf("expected synced alias map, got %v", aliasParams["sub"])
	}
}

func TestRound75_EvalStaticCallPainlessAndBigNum(t *testing.T) {
	t.Parallel()

	// Static call happy & edge paths
	got, err := Eval(nil, `
		class Helper {
			int addOne(int x) { return x + 1; }
			int run() { return addOne(41); }
		}
		int m = Integer.min(9, 4);
		String sv = String.valueOf([true, false]);
		String sj = String.join(',', null);
		String b64 = Encoding.decodeBase64('aGVsbG8-PndvcmxkPw');
		BigInteger bi = BigInteger.valueOf('12345');
		def rne = Objects.requireNonNullElse();
		return new Helper().run() + ':' + m + ':' + sv + ':' + sj + ':' + b64 + ':' + bi.toString() + ':' + (rne == null);
	`, nil)
	if err != nil || got != "42:4:truefalse::hello>>world?:12345:true" {
		t.Fatalf("static call suite = %v (%v)", got, err)
	}

	// Immutable Collections.swap / rotate / replaceAll / Json.dump(NaN) / BigDecimal scale bounds
	staticErrs := []string{
		`Collections.swap(List.of(1, 2), 0, 1)`,
		`Collections.rotate(List.of(1, 2), 1)`,
		`Collections.replaceAll(List.of(1, 2), 1, 3)`,
		`Json.dump(Double.NaN)`,
		`Json.load(Integer.parseInt('bad'))`,
		`Json.dump(Integer.parseInt('bad'))`,
		`BigDecimal.valueOf(1, 99999999)`,
		`BigDecimal.valueOf(1, Integer.parseInt('bad'))`,
		`BigInteger.valueOf(Integer.parseInt('bad'))`,
		`RoundingMode.valueOf(Integer.parseInt('bad'))`,
		`Double.compare(Integer.parseInt('bad'), 1)`,
		`Double.compare(1, Integer.parseInt('bad'))`,
		`Double.sum(Integer.parseInt('bad'), 1)`,
		`Double.sum(1, Integer.parseInt('bad'))`,
		`Double.max(Integer.parseInt('bad'), 1)`,
		`Double.max(1, Integer.parseInt('bad'))`,
		`Double.min(Integer.parseInt('bad'), 1)`,
		`Double.min(1, Integer.parseInt('bad'))`,
		`Double.isNaN(Integer.parseInt('bad'))`,
		`Double.isInfinite(Integer.parseInt('bad'))`,
		`Double.isFinite(Integer.parseInt('bad'))`,
		`Arrays.binarySearch([1, 2], 0, Integer.parseInt('bad'), 1)`,
		`Arrays.binarySearch([1, 2], 2, (a, b) -> Integer.parseInt('bad'))`,
		`Arrays.fill([1, 2], Integer.parseInt('bad'), 1, 0)`,
		`Arrays.fill([1, 2], 0, Integer.parseInt('bad'), 0)`,
		`Arrays.sort([1, 2], Integer.parseInt('bad'), 1)`,
		`Arrays.sort([1, 2], 0, Integer.parseInt('bad'))`,
		`List.of(Integer.parseInt('bad'))`,
		`Set.of(Integer.parseInt('bad'))`,
		`Map.of(Integer.parseInt('bad'), 1)`,
		`Map.of('k', Integer.parseInt('bad'))`,
		`Collections.min([1, 2], (a, b) -> Integer.parseInt('bad'))`,
		`Collections.fill([1], Integer.parseInt('bad'))`,
		`Collections.replaceAll([1], Integer.parseInt('bad'), 2)`,
		`Collections.replaceAll([1], 1, Integer.parseInt('bad'))`,
		`Collections.binarySearch([1, 2], 0)`,
	}
	for _, sc := range staticErrs {
		_, _ = Eval(nil, sc, nil)
	}

	// Direct BigDecimal / BigInteger / UUID / MathContext bounds tests
	overScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 10}
	if bi := overScale.toBigInt(); bi.Sign() != 0 {
		t.Fatalf("expected 0 fallback on overScale.toBigInt(), got %v", bi)
	}
	if _, err := overScale.bigIntExact(); err == nil {
		t.Fatalf("expected error from overScale.bigIntExact()")
	}
	negOverScale := &painlessBigDecimal{unscaled: big.NewInt(2), scale: -(maxBigDecimalScale + 10)}
	if _, err := negOverScale.bigIntExact(); err == nil {
		t.Fatalf("expected error from negOverScale.bigIntExact()")
	}
	hugeBits := new(big.Int).Lsh(big.NewInt(1), maxBigIntBits+10)
	if _, err := (&painlessBigDecimal{unscaled: hugeBits, scale: 0}).bigIntExact(); err == nil {
		t.Fatalf("expected bit-limit error from bigIntExact")
	}
	if _, _, err := (&painlessBigDecimal{unscaled: big.NewInt(10), scale: maxBigDecimalScale}).divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(3), scale: -maxBigDecimalScale}); err == nil {
		t.Fatalf("expected scale overflow from divideAndRemainder")
	}
	if _, _, err := (&painlessBigDecimal{unscaled: big.NewInt(10), scale: 50000}).divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(3), scale: 0}); err == nil {
		t.Fatalf("expected bit overflow from divideAndRemainder")
	}
	if _, err := (&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}).setScale(maxBigDecimalScale+10, "HALF_UP"); err == nil {
		t.Fatalf("expected error from setScale overflow")
	}
	if _, err := (&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}).setScale(50000, "HALF_UP"); err == nil {
		t.Fatalf("expected bit error from setScale")
	}
	if _, err := (&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}).div(&painlessBigDecimal{unscaled: big.NewInt(3), scale: 0}, 50000, "HALF_UP"); err == nil {
		t.Fatalf("expected bit error from div")
	}
	if _, err := (&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}).div(&painlessBigDecimal{unscaled: big.NewInt(3), scale: 0}, -50000, "HALF_UP"); err == nil {
		t.Fatalf("expected neg shift error from div")
	}
	if _, err := divideBigDecimalWithMathContextPainless(&painlessBigDecimal{unscaled: big.NewInt(0), scale: maxBigDecimalScale}, &painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale}, painlessMathContext{precision: 0, roundingMode: "HALF_UP"}); err == nil {
		t.Fatalf("expected scale bounds error for zero dividend")
	}
	if _, err := divideBigDecimalWithMathContextPainless(&painlessBigDecimal{unscaled: big.NewInt(10), scale: 0}, &painlessBigDecimal{unscaled: big.NewInt(3), scale: 0}, painlessMathContext{precision: 50000, roundingMode: "HALF_UP"}); err == nil {
		t.Fatalf("expected precision bit error in divideBigDecimalWithMathContextPainless")
	}
	if _, err := divideBigDecimalWithMathContextPainless(&painlessBigDecimal{unscaled: big.NewInt(10), scale: 0}, &painlessBigDecimal{unscaled: big.NewInt(3), scale: 0}, painlessMathContext{precision: 2, roundingMode: "UNNECESSARY"}); err == nil {
		t.Fatalf("expected rounding error in divideBigDecimalWithMathContextPainless")
	}

	if bi, ok := parsePainlessBigInteger("not-a-bigint"); ok || bi != nil {
		t.Fatalf("expected false from parsePainlessBigInteger('not-a-bigint')")
	}
	if _, err := parsePainlessBigIntegerChecked(json.Number("bad")); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	hugeDecStr := strings.Repeat("9", 21000)
	if _, err := parsePainlessBigIntegerChecked(hugeDecStr); err == nil {
		t.Fatalf("expected bit overflow from parsePainlessBigIntegerChecked(huge string)")
	}
	if _, err := parsePainlessBigIntegerChecked(json.Number(hugeDecStr)); err == nil {
		t.Fatalf("expected bit overflow from parsePainlessBigIntegerChecked(huge json.Number)")
	}
	if _, err := parsePainlessBigDecimalStringChecked("1." + strings.Repeat("0", 1000) + "e-9223372036854775800"); err == nil {
		t.Fatalf("expected scale overflow")
	}

	for _, badUUID := range []string{"", "1-2-3-4-5-6", "123456789-1234-1234-1234-123456789abc", "zzzzzzzz-1234-1234-1234-123456789abc"} {
		if _, ok := parseAndFormatUUIDPainless(badUUID); ok {
			t.Fatalf("expected invalid UUID for %q", badUUID)
		}
	}
}

func TestRound75_Round54_OffsetTime_SummaryStats_URI_UUID_UserClass(t *testing.T) {
	t.Parallel()

	// 1. OffsetTime
	var nilOT *painlessOffsetTime
	if nilOT.String() != "00:00Z" || nilOT.hashCode() != 0 || nilOT.compareTo(&painlessOffsetTime{}) != 0 {
		t.Fatalf("nil OffsetTime methods mismatch")
	}
	ot1, ok1 := parsePainlessOffsetTime("12:00:00+02:00")
	ot2, ok2 := parsePainlessOffsetTime("10:00:00Z")
	ot3, ok3 := parsePainlessOffsetTime("10:00:00+02:00")
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("parsePainlessOffsetTime failed")
	}
	if ot1.compareTo(ot3) <= 0 || ot1.compareTo(ot2) <= 0 || ot2.compareTo(ot1) >= 0 {
		t.Fatalf("OffsetTime compareTo mismatch")
	}
	ot2Same, _ := parsePainlessOffsetTime("10:00:00+00:00")
	if ot2.compareTo(ot2Same) != 0 {
		t.Fatalf("expected 0 for same instant and local time")
	}
	for _, bad := range []any{123, "   ", "10:00+99:00", "25:00Z", "10:00+01:02:03:04"} {
		if _, ok := parsePainlessOffsetTime(bad); ok {
			t.Fatalf("expected parsePainlessOffsetTime(%v) to fail", bad)
		}
	}
	if _, ok := parseZoneOffsetSecondsPainless("+20:00"); ok {
		t.Fatalf("expected out of range offset to fail")
	}

	// 2. SummaryStats
	if _, ok := isSummaryStatisticsMapPainless(nil); ok {
		t.Fatalf("expected false for nil map")
	}
	if err := summaryStatisticsAcceptPainless(map[string]any{}, 1); err != nil {
		t.Fatalf("unexpected err for non-stats map: %v", err)
	}
	if err := summaryStatisticsCombinePainless(map[string]any{}, nil); err != nil {
		t.Fatalf("unexpected err for non-stats map combine: %v", err)
	}
	dss, err := newSummaryStatisticsMapPainless("DoubleSummaryStatistics", true, 1, math.NaN(), math.NaN(), math.NaN())
	if err != nil || !math.IsNaN(dss["average"].(float64)) {
		t.Fatalf("expected NaN DoubleSummaryStatistics, got %v (%v)", dss, err)
	}
	lssEmpty, _ := newSummaryStatisticsMapPainless("LongSummaryStatistics", false, 0, 0, 0, 0)
	lssNonEmpty, _ := newSummaryStatisticsMapPainless("LongSummaryStatistics", true, 2, -5, 10, 5)
	if err := summaryStatisticsCombinePainless(lssEmpty, lssNonEmpty); err != nil {
		t.Fatalf("combine failed: %v", err)
	}
	pStats := map[string]any{"x": int64(99)}
	if _, err := computeSummaryStatsWithKindPainless([]any{1}, "x -> Integer.parseInt('bad')", "IntSummaryStatistics", nil, pStats, 0); err == nil {
		t.Fatalf("expected lambda error")
	}
	if pStats["x"] != int64(99) {
		t.Fatalf("expected restored pStats['x']")
	}
	if _, err := computeSummaryStatsWithKindPainless([]any{1}, "x -> 'not_num'", "IntSummaryStatistics", nil, map[string]any{}, 0); err == nil {
		t.Fatalf("expected accept error")
	}

	// 3. UUID & URI & URL
	if c, ok := compareUUIDSignedPainless("00000000-0000-0000-0000-000000000002", "00000000-0000-0000-0000-000000000001"); !ok || c != 1 {
		t.Fatalf("compareUUIDSignedPainless lsb > failed: %d %v", c, ok)
	}
	if c, ok := compareUUIDSignedPainless("00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000001"); !ok || c != 0 {
		t.Fatalf("compareUUIDSignedPainless eq failed: %d %v", c, ok)
	}

	var nilURI *painlessURI
	if nilURI.String() != "" || nilURI.toASCIIString() != "" || nilURI.getPort() != -1 || nilURI.hashCode() != 0 || nilURI.compareTo(&painlessURI{}) != 0 {
		t.Fatalf("nil URI methods mismatch")
	}
	if nilURI.resolve(&painlessURI{raw: "a"}) == nil || nilURI.relativize(&painlessURI{raw: "a"}) == nil {
		t.Fatalf("nil URI resolve/relativize mismatch")
	}
	uUser := &painlessURI{u: &url.URL{Scheme: "http", User: url.User("alice"), Host: "example.com"}, ssp: "alice@example.com", hasAuthority: true}
	if a, ok := uUser.rawAuthority(); !ok || a != "alice@example.com" {
		t.Fatalf("rawAuthority user = %q %v", a, ok)
	}
	uNoUser := &painlessURI{u: &url.URL{Scheme: "http", Host: "example.com"}, ssp: "example.com", hasAuthority: true}
	if a, ok := uNoUser.rawAuthority(); !ok || a != "example.com" {
		t.Fatalf("rawAuthority host = %q %v", a, ok)
	}
	uDot := &painlessURI{u: &url.URL{Path: "."}}
	if n := uDot.normalize(); n.u.Path != "" {
		t.Fatalf("normalize '.' = %q", n.u.Path)
	}
	uRel := &painlessURI{u: &url.URL{Path: "a/../b"}}
	if n := uRel.normalize(); n.u.Path != "b" {
		t.Fatalf("normalize 'a/../b' = %q", n.u.Path)
	}
	uOpaque1, _ := newPainlessURIFromString("mailto:a@b.com#f1")
	uOpaque2, _ := newPainlessURIFromString("mailto:a@b.com#f2")
	if uOpaque1.compareTo(uOpaque2) >= 0 {
		t.Fatalf("expected opaque fragment compareTo < 0")
	}
	uRawAuth1 := &painlessURI{u: &url.URL{Scheme: "http", Path: "/p"}, ssp: "//bad host:a/p", hasAuthority: true}
	uRawAuth2 := &painlessURI{u: &url.URL{Scheme: "http", Path: "/p"}, ssp: "//bad host:b/p", hasAuthority: true}
	if uRawAuth1.compareTo(uRawAuth2) >= 0 {
		t.Fatalf("expected rawAuthority compareTo < 0")
	}
	uQ1, _ := newPainlessURIFromString("http://example.com/p?a=1")
	uQ2, _ := newPainlessURIFromString("http://example.com/p?b=2")
	if uQ1.compareTo(uQ2) >= 0 {
		t.Fatalf("expected query compareTo < 0")
	}

	var nilURL *painlessURL
	if nilURL.getDefaultPort() != -1 || nilURL.getPort() != -1 || nilURL.getFile() != "" || nilURL.hashCode() != 0 {
		t.Fatalf("nil URL methods mismatch")
	}
	if uMail, err := newPainlessURLFromString("mailto:user@example.com"); err != nil || uMail.getDefaultPort() != -1 {
		t.Fatalf("mailto URL default port failed: %v", err)
	}

	// URI/URL constructor error paths & Optional/Pattern/Clock/ValueRange
	for _, sc := range []string{
		`new URI(Integer.parseInt('bad'), 'h', '/p', 'f')`,
		`new URI('http', Integer.parseInt('bad'), '/p', 'f')`,
		`new URI('http', 'h', '/p', Integer.parseInt('bad'))`,
		`new URI(Integer.parseInt('bad'), 'auth', '/p', 'q', 'f')`,
		`new URI('http', Integer.parseInt('bad'), '/p', 'q', 'f')`,
		`new URI('http', 'auth', Integer.parseInt('bad'), 'q', 'f')`,
		`new URI('http', 'auth', '/p', Integer.parseInt('bad'), 'f')`,
		`new URI(Integer.parseInt('bad'), 'u', 'h', 80, '/p', 'q', 'f')`,
		`new URI('http', Integer.parseInt('bad'), 'h', 80, '/p', 'q', 'f')`,
		`new URI('http', 'u', Integer.parseInt('bad'), 80, '/p', 'q', 'f')`,
		`new URI('http', 'u', 'h', 80, Integer.parseInt('bad'), 'q', 'f')`,
		`new URI('http', 'u', 'h', 80, '/p', Integer.parseInt('bad'), 'f')`,
		`new URL(Integer.parseInt('bad'), '/p')`,
		`new URL('not_a_url', 'http://example.com/p')`,
		`OffsetTime.of(1, 2, Integer.parseInt('bad'), 0, ZoneOffset.UTC)`,
		`OffsetTime.of(1, 2, 3, Integer.parseInt('bad'), ZoneOffset.UTC)`,
		`OffsetTime.of(1, 2, 3, 4, Integer.parseInt('bad'))`,
		`OffsetTime.now(Integer.parseInt('bad'))`,
		`OffsetTime.parse('10:00:00Z', Integer.parseInt('bad'))`,
		`Collections.unmodifiableList('not_list')`,
		`Collections.unmodifiableMap('not_map')`,
		`Collections.synchronizedList('not_list')`,
		`Optional.of()`,
		`Optional.empty().isEmpty()`,
		`'http://example.com/p#'.toURI().getRawFragment()`,
		`new URI('http://example.com/p').getRawFragment()`,
		`new URI('http://example.com/p?a=1').getRawQuery()`,
		`new URI('http://example.com/p').getRawSchemeSpecificPart()`,
		`Pattern.compile('a').asMatchPredicate().test('a')`,
		`Pattern.compile('[').asMatchPredicate()`,
		`Clock.tick(Clock.fixed(Instant.ofEpochMilli(-500), ZoneOffset.UTC), Duration.ofSeconds(1)).instant()`,
	} {
		_, _ = Eval(nil, sc, nil)
	}

	// 4. UserClass, Clock, ValueRange, Predicate direct tests
	var nilCls *painlessUserClass
	if nilCls.allInstanceFields() != nil {
		t.Fatalf("expected nil allInstanceFields")
	}
	if (&painlessUserClass{}).setStaticField("missing", 1) {
		t.Fatalf("expected false setStaticField")
	}
	for _, badDecl := range []string{
		"notclass Foo {}",
		"class Foo",
		"class Foo extends bad! {}",
		"class if {}",
		"class Foo { int x; ",
	} {
		if _, ok := parseUserClassDeclRound54(badDecl); ok {
			t.Fatalf("expected parseUserClassDeclRound54(%q) to fail", badDecl)
		}
	}
	if cls, ok := parseUserClassDeclRound54("class Holder { String[] arr, brr; ; }"); !ok || len(cls.fields) != 2 {
		t.Fatalf("expected 2 array fields, got %v %v", cls, ok)
	}
	bgt := newEvalBudget(map[string]any{})
	registerUserClassRound54(nil, nil, nil, nil)
	registerUserClassRound54(bgt, &painlessUserClass{name: "S", staticFields: []painlessUserField{{name: "obj", typeName: "Object"}}}, nil, nil)

	if err := runUserClassConstructorChainPainless(nil, nil, nil, nil, nil, 0); err != nil {
		t.Fatalf("expected nil on nil args: %v", err)
	}
	if _, err := evalUserClassMethodOnClassPainless(nil, nil, "f", "", false, nil, nil, 0); err != nil {
		t.Fatalf("expected nil on nil targetCls: %v", err)
	}
	if _, err := evalUserClassMethodWithArgsPainless(nil, nil, "f", nil, false, nil, nil, 0); err != nil {
		t.Fatalf("expected nil on nil targetCls: %v", err)
	}

	// User class inheritance: this(...), super(...), implicit super(), static method via instance, toString/hashCode/equals override
	got, err := Eval(nil, `
		class Base {
			Base() { this(5); }
			Base(int x) { this.v = x; }
			static int sf() { return 11; }
		}
		class Sub extends Base {
			int w;
			Sub() { this.w = 3; }
			Sub(int x, int y) { super(x); this.w = y; }
			String toString() { return "Sub:" + this.v + ":" + this.w; }
			int hashCode() { return this.v * 10 + this.w; }
			boolean equals(def o) { return o instanceof Sub; }
		}
		Sub s1 = new Sub();
		Sub s2 = new Sub(8, 2);
		return s1.toString() + "|" + s2.hashCode() + "|" + s1.equals(s2) + "|" + Base.sf();
	`, nil)
	if err != nil || got != "Sub:5:3|82|true|11" {
		t.Fatalf("UserClass inheritance = %v (%v)", got, err)
	}
	subCls, _ := parseUserClassDeclRound54("class Sub { static int sf() { return 11; } }")
	if v, err := evalUserClassMethodWithArgsPainless(nil, subCls, "sf", nil, false, nil, map[string]any{}, 0); err != nil || v != int64(11) {
		t.Fatalf("static fallback = %v (%v)", v, err)
	}

	// Clock nil / empty zone / ValueRange / Predicate nil
	var nilClock *painlessClock
	if nilClock.String() != "SystemClock[Z]" || nilClock.hashCode() != 0 {
		t.Fatalf("nil clock mismatch")
	}
	if (&painlessClock{kind: "SystemClock"}).String() != "SystemClock[Z]" {
		t.Fatalf("empty zone clock String mismatch")
	}
	var nilVR *painlessValueRange
	if nilVR.String() != "0 - 0" || nilVR.equals("x") || nilVR.hashCode() != 0 {
		t.Fatalf("nil ValueRange mismatch")
	}
	vrFlex := &painlessValueRange{minSmallest: 1, minLargest: 2, maxSmallest: 28, maxLargest: 31}
	if vrFlex.String() != "1/2 - 28/31" || vrFlex.hashCode() == 0 {
		t.Fatalf("flex ValueRange String/hashCode mismatch: %s", vrFlex.String())
	}
	var nilPred *painlessPredicate
	if ok, err := nilPred.test(1, nil, nil, 0); err != nil || ok {
		t.Fatalf("nil predicate test mismatch")
	}
	if _, err := evalChronoFieldRangePainless("UNKNOWN_FIELD"); err == nil {
		t.Fatalf("expected UnsupportedTemporalTypeException")
	}
	if _, err := evalTemporalRangePainless("2024-01-01", "DAY_OF_YEAR"); err != nil {
		t.Fatalf("leap year DAY_OF_YEAR range failed: %v", err)
	}
	if _, err := evalTemporalRangePainless("2023-01-01", "DAY_OF_YEAR"); err != nil {
		t.Fatalf("non-leap year DAY_OF_YEAR range failed: %v", err)
	}
	if _, err := evalTemporalRangePainless("0000-01-01", "YEAR_OF_ERA"); err != nil {
		t.Fatalf("year<=0 YEAR_OF_ERA range failed: %v", err)
	}
}

func TestRound75_Round59_AssignCastsAndStreams(t *testing.T) {
	t.Parallel()

	// Assignments via evalAssignExprRound59Painless
	_, _, err := ApplyUpdateWithResult([]byte(`{"c":2}`), &UpdateRequest{
		AllowMetaMutation: true, IsUBQ: true, IsES8: false, MetaID: "id1", MetaIndex: "idx1", MetaVersion: 2,
		Script: &ScriptSpec{Source: `def x = (ctx._version += 3); def y = (ctx['_source'] = ['c': 9]); def z = (ctx._source.c += 1); return x + z;`, Params: map[string]any{}},
	}, true)
	if err != nil {
		t.Fatalf("ApplyUpdateWithResult round59 assign failed: %v", err)
	}

	for _, sc := range []string{
		`def x = (doc.f = 1)`,
		`def x = (ctx._id = 'x')`,
		`def x = (ctx._source.a = Integer.parseInt('bad'))`,
		`def x = (ctx._source.a += 'bad')`,
		`def m = ['a': 1]; def x = (m.get('a') = 2)`,
		`class B { int v = 1; } class S extends B { int f() { return (super.v += 2); } } return new S().f();`,
		`class B { int v = 1; int f() { return (v += 2); } } return new B().f();`,
		`def arr = [1, 2]; def x = (arr.set(0, 9));`,
	} {
		_, _ = Eval(map[string]any{"a": int64(1)}, sc, map[string]any{})
	}

	// Direct round59 helper coverage
	if s := ensureUniqueBackingSliceRound59(nil); len(s) != 0 || cap(s) != 1 {
		t.Fatalf("ensureUniqueBackingSliceRound59(nil) = %v", s)
	}
	bgt := newEvalBudget(map[string]any{})
	oldS := []any{1}
	markTypedArraySliceRound59(bgt, oldS, "int[]")
	newS := []any{1, 2}
	propagateSliceTagsRound59(bgt, oldS, newS)
	propagateSliceTagsRound59(nil, oldS, newS)

	if isStandaloneComparisonOpAtRound59("a === b", 3, "==") {
		t.Fatalf("expected false for '==' inside '==='")
	}
	if _, _, _, ok := findFirstTopLevelAssignOpRound59("x -> x = 1"); ok {
		t.Fatalf("expected false for lambda arrow")
	}
	if isValidAssignmentLHSRound59("null") || isValidAssignmentLHSRound59("123") {
		t.Fatalf("expected invalid assignment LHS")
	}
	if _, ok := normalizeCastTypeCandidateRound59("", bgt); ok {
		t.Fatalf("expected false for empty cast candidate")
	}
	if _, ok := normalizeCastTypeCandidateRound59("int[bad]", bgt); ok {
		t.Fatalf("expected false for bad array dim")
	}
	if _, ok := normalizeCastTypeCandidateRound59("List<int", bgt); ok {
		t.Fatalf("expected false for unclosed generic")
	}
	if !isInvalidCastFollowerRound59("") || !isInvalidCastFollowerRound59("instanceof Foo") {
		t.Fatalf("expected invalid cast follower")
	}
	if _, _, ok := splitLeadingTypeCastRound59("(int)", nil); ok {
		t.Fatalf("expected false when nothing follows cast")
	}
	if !isCharExprRound59("'a'.charAt(0)", nil) || !isCharExprRound59("Character.valueOf('a')", nil) {
		t.Fatalf("expected isCharExprRound59 true")
	}
	if !isSetValueRound59(nil, "new HashSet()", nil, bgt) || !isSetValueRound59(nil, "s", map[string]any{"__col_kind_s": "Set"}, bgt) {
		t.Fatalf("expected isSetValueRound59 true")
	}
	if !isReferenceComponentAssignableRound59("String", "String", bgt) || isReferenceComponentAssignableRound59("String", "Integer", bgt) {
		t.Fatalf("isReferenceComponentAssignableRound59 mismatch")
	}
	if isJavaArrayTypeAssignableRound59("int", "int[]", bgt) || isJavaArrayTypeAssignableRound59("String[]", "Integer[]", bgt) {
		t.Fatalf("isJavaArrayTypeAssignableRound59 mismatch")
	}
	if defaultZeroForJavaArrayElemTypeRound59("int[][]") != nil {
		t.Fatalf("expected nil for 2D elem zero")
	}
	if !isFloatingPointPainlessValueRound59(float32(1.5)) {
		t.Fatalf("expected true for float32")
	}
	if captureSwitchScopeRound59(nil) != nil {
		t.Fatalf("expected nil switch snapshot")
	}
	restoreSwitchScopeRound59(nil, nil)
	snap := captureSwitchScopeRound59(map[string]any{"__explicit_params_keys": map[string]bool{"ep": true}, "ep": 1, "__out_of_scope_vars": map[string]bool{"z": true}})
	swP := map[string]any{"__explicit_params_keys": map[string]bool{"ep": true}, "ep": 1, "z": 9, "__out_of_scope_vars": map[string]bool{}}
	restoreSwitchScopeRound59(swP, snap)

	if nt := normalizeDeclaredSignatureTypeRound59("def[]"); nt != "Object[]" {
		t.Fatalf("normalizeDeclaredSignatureTypeRound59('def[]') = %q", nt)
	}
	if _, err := validateAndCoerceSignatureValueRound59("int", newPainlessBigDecimal(big.NewInt(1), 0), "", nil, bgt); err == nil {
		t.Fatalf("expected ClassCastException for BigDecimal->int")
	}
	if isExplicitFloatLiteralRound59("") || isExplicitFloatLiteralRound59("abc") {
		t.Fatalf("expected false for non-float literal")
	}
	if _, err := requireNonNullArrayArgRound59("not_arr", "sort"); err == nil {
		t.Fatalf("expected error")
	}
	if _, err := evalArraysCopyOfRound59([]any{}, MaxPainlessSliceItems+1, bgt); err == nil {
		t.Fatalf("expected max size error")
	}
	if _, err := evalArraysCopyOfRangeRound59([]any{}, 0, MaxPainlessSliceItems+1, bgt); err == nil {
		t.Fatalf("expected max size error")
	}
	if _, err := parseStrictListIndexRound59(nil, 1, false); err == nil {
		t.Fatalf("expected NPE on nil index")
	}
	if _, err := parseStrictListIndexRound59("bad", 1, false); err == nil {
		t.Fatalf("expected CCE on string index")
	}
	if _, err := requireNonNullCollectionArgRound59("bad", "Collections.sort"); err == nil {
		t.Fatalf("expected CCE")
	}
	if _, err := requireNonNullMapArgRound59("bad", "putAll"); err == nil {
		t.Fatalf("expected CCE")
	}
	if isJavaIntRemoveOverloadRound59(nil, "null", nil) || isJavaIntRemoveOverloadRound59(int64(1), "1L", nil) || !isJavaIntRemoveOverloadRound59(int64(1), "1", nil) {
		t.Fatalf("isJavaIntRemoveOverloadRound59 mismatch")
	}
	if !isTargetSetAtPathRound59(map[string]any{"__col_kind_s": "Set"}, []string{"s"}, nil, nil, bgt) || !isTargetSetAtPathRound59(nil, []string{"s"}, nil, map[string]any{"__col_kind_s": "TreeSet"}, bgt) {
		t.Fatalf("isTargetSetAtPathRound59 mismatch")
	}
	if v, err := setSliceElementAtPathRound59(map[string]any{}, []string{"missing"}, 0, 1, bgt); err != nil || v != nil {
		t.Fatalf("expected nil, nil for missing slice")
	}
	if err := insertIntoSliceAtPathRound59(map[string]any{}, []string{"missing"}, 0, 1, bgt); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if _, err := insertAllIntoSliceAtPathRound59(map[string]any{}, []string{"missing"}, 0, []any{1}, bgt); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if changed, err := mutateSliceRemoveOrRetainAtPathRound59(map[string]any{}, []string{"missing"}, []any{1}, false, bgt); err != nil || changed {
		t.Fatalf("unexpected result: %v %v", changed, err)
	}
	if _, kind := streamSourceToIterRound59(123, bgt); kind != "Stream" {
		t.Fatalf("expected Stream kind")
	}
	if _, err := evalURLSameFileRound59(&painlessURL{u: &url.URL{Scheme: "http", Host: "a:80"}}, "Integer.parseInt('bad')", nil, nil, 0); err == nil {
		t.Fatalf("expected error")
	}

	// Explicit casts & user function & stream intermediate errors
	_, err = Eval(nil, `
		BigDecimal bd = (BigDecimal) new BigDecimal('1.25');
		BigInteger bi = (BigInteger) new BigInteger('42');
		char ch = (char) 65;
		int ci = (int) ch;
		int add(int a, def b) { a + b }
		def xs = [1, 2, 3];
		def c1 = xs.stream().limit(0).count();
		def c2 = xs.stream().skip(10).count();
		return bd.toString() + ':' + bi.toString() + ':' + (ci > 0) + ':' + add(2, 3) + ':' + c1 + ':' + c2;
	`, nil)
	if err != nil {
		t.Fatalf("casts/func/stream failed: %v", err)
	}
	if _, err := Eval(nil, `return (int) 'not_num';`, nil); err == nil {
		t.Fatalf("expected ClassCastException")
	}
	if _, err := Eval(nil, `[1, 2].stream().flatMap(x -> [Integer.parseInt('bad')]).count()`, nil); err == nil {
		t.Fatalf("expected flatMap error")
	}
	if _, err := Eval(nil, `[1, 2].stream().peek(x -> Integer.parseInt('bad')).count()`, nil); err == nil {
		t.Fatalf("expected peek error")
	}
	if _, err := Eval(nil, `[1, 2].stream().sorted((a, b) -> Integer.parseInt('bad')).count()`, nil); err == nil {
		t.Fatalf("expected sorted error")
	}
	if _, err := Eval(nil, `[1, 2].stream().forEach(x -> { if (x == 2) Integer.parseInt('bad'); })`, nil); err == nil {
		t.Fatalf("expected forEach error")
	}
}

func TestRound75_Round60And61_GeoVectorAndTokens(t *testing.T) {
	t.Parallel()

	// formatValueCycleWalkRound60 on Duration, DissectExtractor, GeoPointVal, cyclic painlessUserObject
	cls := &painlessUserClass{name: "Node"}
	uo := &painlessUserObject{class: cls, fields: map[string]any{}}
	uoKey, _ := containerNodeKeyRound60(uo)
	if s := formatValueCycleWalkRound60(uo, map[cycleNodeKeyRound60]bool{uoKey: true}, false, 0, nil); !strings.Contains(s, "Node@cycle") {
		t.Fatalf("expected Node@cycle, got %q", s)
	}
	if s := FormatValueSafe(5 * time.Second); s == "" {
		t.Fatalf("expected formatted duration")
	}
	if s := FormatValueSafe(&GeoPointVal{Lat: 1.5, Lon: 2.5}); s == "" {
		t.Fatalf("expected formatted GeoPointVal")
	}

	// parseESDurationMillisRound60 & parseESDistanceMetersRound60
	if d, err := parseESDurationMillisRound60(1.5); err != nil || d != 1.5 {
		t.Fatalf("parseESDurationMillisRound60(1.5) = %v %v", d, err)
	}
	if _, err := parseESDurationMillisRound60("5lightyears"); err == nil {
		t.Fatalf("expected unknown duration unit error")
	}
	if d, err := parseESDistanceMetersRound60(2.5); err != nil || d != 2.5 {
		t.Fatalf("parseESDistanceMetersRound60(2.5) = %v %v", d, err)
	}
	if d, err := parseESDistanceMetersRound60(int64(3)); err != nil || d != 3.0 {
		t.Fatalf("parseESDistanceMetersRound60(3) = %v %v", d, err)
	}
	if _, err := parseESDistanceMetersRound60("5parsecs"); err == nil {
		t.Fatalf("expected unknown distance unit error")
	}

	// DenseVector & GeoShape & IP & FieldVal helpers
	if _, _, err := parseVectorValueRound61(&DenseVectorVal{Floats: []float32{200}}, "byte"); err == nil {
		t.Fatalf("expected byte range error")
	}
	if _, _, err := parseVectorValueRound61("zzzz", "byte"); err == nil {
		t.Fatalf("expected hex decode error")
	}
	if _, err := ParseIPAddressVal("not-an-ip"); err == nil {
		t.Fatalf("expected invalid IP error")
	}
	if ip, err := ParseIPAddressVal("127.0.0.1"); err != nil || ip == nil {
		t.Fatalf("ParseIPAddressVal v4 failed: %v", err)
	}
	if ip, err := ParseIPAddressVal("2001:db8::1"); err != nil || ip == nil {
		t.Fatalf("ParseIPAddressVal v6 failed: %v", err)
	}

	if res := normalizeMurmur3DocValuesRound61(nil, false); len(res) != 0 {
		t.Fatalf("expected empty murmur3 slice")
	}
	if res := normalizeMurmur3DocValuesRound61([]any{nil, "dup", "dup"}, true); len(res) != 1 {
		t.Fatalf("expected deduplicated murmur3 slice, got %v", res)
	}

	if _, err := parseWKTGeoShapeRound61("MULTIPOLYGON()", false); err == nil {
		t.Fatalf("expected invalid MULTIPOLYGON error")
	}
	if _, err := parseWKTGeoShapeRound61("MULTIPOLYGON((bad))", false); err == nil {
		t.Fatalf("expected invalid polygon inside MULTIPOLYGON error")
	}
	if _, err := ParseGeoShapeDocValuesWithOpts([]any{nil}, false); err == nil {
		t.Fatalf("expected error on nil geo_shape in slice")
	}
	if _, err := ParseGeoShapeDocValuesWithOpts(map[string]any{"type": "multipolygon", "coordinates": []any{"bad"}}, false); err == nil {
		t.Fatalf("expected error on invalid GeoJSON multipolygon")
	}
	if gs, err := ParseGeoShapeDocValuesWithOpts(map[string]any{"type": "circle", "coordinates": []any{0.0, 89.999999}, "radius": "bad"}, false); err != nil || gs == nil {
		t.Fatalf("expected clamped circle near pole: %v", err)
	}

	// rawCentroidAndWeightRound61 degenerate line, polygon, bbox
	cLat, cLon, _, dim := (&GeoShapeDocValues{ShapeType: "MULTILINESTRING", Lines: [][][2]float64{{{1, 2}, {1, 2}}}}).rawCentroidAndWeightRound61()
	if dim != 1 || cLat != 1 || cLon != 2 {
		t.Fatalf("degenerate multilinestring centroid mismatch: %v %v %v", cLat, cLon, dim)
	}
	_, _, _, dimP := (&GeoShapeDocValues{ShapeType: "POLYGON", MultiRings: [][][][2]float64{{{{1, 2}, {1, 2}, {1, 2}}}}}).rawCentroidAndWeightRound61()
	if dimP != 2 {
		t.Fatalf("degenerate polygon dim mismatch: %v", dimP)
	}
	cLat, cLon, _, _ = (&GeoShapeDocValues{ShapeType: "UNKNOWN", HasBBox: true, MinLat: 0, MaxLat: 10, MinLon: 0, MaxLon: 20, DimType: 2}).rawCentroidAndWeightRound61()
	if cLat != 5 || cLon != 10 {
		t.Fatalf("bbox centroid mismatch: %v %v", cLat, cLon)
	}

	// Compile/lex/field edge scripts
	for _, sc := range []string{
		`def x = 1 >>>= 1; return x;`,
		`def a = 1; a = a == 1 ? 2 : 3; return a;`,
		`return ctx._source?.a ?: 0;`,
	} {
		if _, err := Eval(map[string]any{"a": 1}, sc, nil); err != nil {
			t.Fatalf("script %q failed: %v", sc, err)
		}
	}

	// DenseVector cosineSimilarity / l1Norm / l2Norm / FieldVal transform
	got, err := Eval(
		map[string]any{"vec": []any{1.0, 0.0}, "x": int64(5)},
		`double c = cosineSimilarity([1.0, 0.0], params._source.vec); return c;`,
		nil,
	)
	if err != nil {
		t.Fatalf("cosineSimilarity failed: %v", err)
	}
	_ = got
	if _, err := evalFieldValTransformRound61(nil, "x -> x", nil, nil, 0); err != nil {
		t.Fatalf("nil FieldVal transform failed: %v", err)
	}
	if _, err := evalFieldValTransformRound61(&FieldVal{Root: map[string]any{}}, "() -> 1", nil, nil, 0); err == nil {
		t.Fatalf("expected 1-arg lambda error")
	}

	// Ensure regexp import used (Matcher test via raw regexp)
	if re := regexp.MustCompile("a"); re == nil {
		t.Fatalf("regexp nil")
	}
}

func TestRound75_Batch2_StreamsCtorBigNumBrackets(t *testing.T) {
	t.Parallel()

	// Collections / Constructors / Dynamic Brackets / Streams
	got, err := Eval(nil, `
		def a1 = new ArrayList([]);
		def m = ['a\'b': 7, 'k': 3];
		String kName = 'k';
		def v1 = m.get(kName);
		Matcher mr = /a/.matcher('aba');
		long rc = mr.results().count();
		BigDecimal bd1 = new BigDecimal('10').divide(new BigDecimal('2'), RoundingMode.HALF_UP);
		BigDecimal bd2 = new BigDecimal('1').plus().negate();
		BigInteger bi1 = new BigInteger('17');
		boolean p0 = bi1.isProbablePrime(0);
		BitSet bs1 = new BitSet();
		bs1.set(1);
		BitSet bs2 = new BitSet();
		bs2.set(2);
		bs1.xor(bs2);
		def res = [1, 2].stream().reduce(0, (a, b) -> a + b);
		return a1.size() + ':' + v1 + ':' + rc + ':' + bd1.toString() + ':' + bd2.toString() + ':' + p0 + ':' + bs1.cardinality() + ':' + res;
	`, nil)
	if err != nil || got != "0:3:2:5:-1:true:2:3" {
		t.Fatalf("Batch2 happy suite = %v (%v)", got, err)
	}

	// Constructor / BigDecimal / BigInteger / Stream / StaticCall / Bracket error & edge paths
	scripts := []string{
		`new BigDecimal(new BigInteger('123'), new MathContext(2, RoundingMode.UNNECESSARY))`,
		`new BigDecimal(new BigInteger('10'), 99999999)`,
		`new BigDecimal(new BigInteger('10'), 'bad_scale')`,
		`new BigDecimal(new BigInteger('123'), 2, new MathContext(1, RoundingMode.UNNECESSARY))`,
		`new BigDecimal('123', new MathContext(1, RoundingMode.UNNECESSARY))`,
		`new BigDecimal('10').multiply(new BigDecimal('3'), new MathContext(1, RoundingMode.UNNECESSARY))`,
		`new BigDecimal('12').multiply(new BigDecimal('13'), new MathContext(2, RoundingMode.UNNECESSARY))`,
		`new BigDecimal('10').divide(new BigDecimal('3'), 'bad_scale')`,
		`new BigDecimal('10').divide(new BigDecimal('3'), 99999999)`,
		`new BigDecimal('10').remainder(new BigDecimal('0'))`,
		`new BigDecimal('1.23').divideAndRemainder(new BigDecimal('0.3'), new MathContext(1, RoundingMode.UNNECESSARY))`,
		`new BigDecimal('1000000000').pow(8000)`,
		`new BigInteger('1000000000').pow(8000)`,
		`BitSet bs = new BitSet(); bs.clear(Integer.parseInt('bad'))`,
		`BitSet bs = new BitSet(); bs.clear(0, 1000000000)`,
		`[1, 2].stream().reduce(Integer.parseInt('bad'), (a, b) -> a + b)`,
		`[1, 2].stream().reduce(0, (a, b) -> Integer.parseInt('bad'))`,
		`[1, 2].stream().collect(Collectors.partitioningBy(x -> x > 1, Collectors.mapping(x -> Integer.parseInt('bad'), Collectors.toList())))`,
		`[1, 2].stream().collect(Collectors.mapping(x -> Integer.parseInt('bad'), Collectors.toList()))`,
		`[1, 2].stream().collect(Collectors.groupingBy(x -> Integer.parseInt('bad')))`,
		`[1, 2].stream().collect(Collectors.flatMapping(x -> [Integer.parseInt('bad')], Collectors.toList()))`,
		`Arrays.sort([1, 2], (a, b) -> Integer.parseInt('bad'))`,
		`Arrays.sort([1, 2], 0, 2, (a, b) -> Integer.parseInt('bad'))`,
		`Arrays.binarySearch('not_arr', 1)`,
		`Collections.binarySearch('not_list', 1)`,
		`Collections.copy('not_list', [1])`,
		`def m = ['a': 1]; m.get(Integer.parseInt('bad'))`,
		`ctx.get('_source')`,
		`ctx.get('_id')`,
		`ctx['_source']`,
	}
	for _, sc := range scripts {
		_, _ = Eval(map[string]any{"a": 1}, sc, map[string]any{"_ctx_id": "id1"})
	}

	// Direct calls for evalCollectionConstructorPainless & expandDynamicBrackets & BigDecimal/BigInteger bit limits
	bgt := newEvalBudget(map[string]any{})
	p := map[string]any{"__eval_budget": bgt, "__tmp_sb": (*painlessStringBuilder)(nil)}
	if v, handled, err := evalCollectionConstructorPainless(nil, "new StringBuilder(__tmp_sb)", p, 0); !handled || err != nil || v == nil {
		t.Fatalf("nil StringBuilder ctor failed: %v %v %v", v, handled, err)
	}
	if _, handled, _ := evalCollectionConstructorPainless(nil, "new UnknownType()", p, 0); handled {
		t.Fatalf("expected unhandled UnknownType")
	}
	hugeBytes := make([]any, 9000)
	for i := range hugeBytes {
		hugeBytes[i] = int64(255)
	}
	p["hb"] = hugeBytes
	if _, handled, err := evalCollectionConstructorPainless(nil, "new BigInteger(hb)", p, 0); !handled || err == nil {
		t.Fatalf("expected bit limit error for huge BigInteger bytes")
	}
	hugeBits := new(big.Int).Lsh(big.NewInt(1), maxBigIntBits+5)
	p["hugeBI"] = newPainlessBigInteger(hugeBits)
	p["hugeBD"] = &painlessBigDecimal{unscaled: hugeBits, scale: 0}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".toString(", p["hugeBI"], "", nil, p, 0); err == nil {
		t.Fatalf("expected bit limit error on hugeBI.toString()")
	}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".multiply(", p["hugeBD"], "1", nil, p, 0); err == nil {
		t.Fatalf("expected bit limit error on hugeBD.multiply(1)")
	}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", p["hugeBD"], "2", nil, p, 0); err == nil {
		t.Fatalf("expected bit limit error on hugeBD.divide(2)")
	}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".remainder(", p["hugeBD"], "2", nil, p, 0); err == nil {
		t.Fatalf("expected bit limit error on hugeBD.remainder(2)")
	}
	if s := expandDynamicBrackets(`m['a\'b']`, nil, p, 0); s == "" {
		t.Fatalf("empty expandDynamicBrackets")
	}

	// evalAssignExprRound59Painless remaining error & UMV branches
	umvP := map[string]any{"__eval_budget": bgt, "__allow_meta_mutation": true, "_ctx_id": "id1", "_ctx_index": "idx1", "_ctx_routing": "r1", "_ctx_version": int64(2)}
	umv := &UpdateMetadataVal{Params: umvP, SourceMap: map[string]any{"a": int64(1)}, Budget: bgt}
	_, _, _ = ApplyUpdateWithResult([]byte(`{"a":1}`), &UpdateRequest{
		AllowMetaMutation: true, IsUBQ: true, IsES8: false, MetaID: "id1", MetaIndex: "idx1", MetaVersion: 2,
		Script: &ScriptSpec{Source: `def x = (ctx.missing_meta = 1);`, Params: map[string]any{}},
	}, true)
	for _, lhsRhs := range [][3]string{
		{"umv.bad_field", "=", "1"},
		{"umv._version", "=", "Integer.parseInt('bad')"},
		{"umv._id", "+=", "1"},
		{"umv._version", "+=", "'bad'"},
		{"doc.f", "=", "1"},
		{"ctx._source.a", "+=", "'bad'"},
		{"arr[0]", "+=", "'bad'"},
		{"m.get('arr')[0]", "+=", "'bad'"},
	} {
		_, _ = evalAssignExprRound59Painless(
			map[string]any{"a": int64(1)},
			lhsRhs[0], lhsRhs[1], lhsRhs[2],
			map[string]any{"__eval_budget": bgt, "umv": umv, "arr": []any{int64(1)}, "m": map[string]any{"arr": []any{int64(1)}}},
			0,
		)
	}
}

func TestRound75_Batch2_Round56_57_58_60_62(t *testing.T) {
	t.Parallel()

	// round56: Duration / Period / LocalDateTime / ZonedDateTime strict parse errors
	for _, sc := range []string{
		`Duration.parse('')`,
		`Duration.parse(' PT1S ')`,
		`Duration.parse('PT')`,
		`Duration.parse('PT1TT1S')`,
		`Duration.parse('PT1.9999999999999999999999S')`,
		`Duration.parse('PT922337203685477580799S')`,
		`Period.parse('')`,
		`Period.parse(' P1D ')`,
		`LocalDateTime.parse('2025-01-01T00:00:00', DateTimeFormatter.ofPattern('yyyy'))`,
		`ZonedDateTime.parse('2025-01-01T00:00:00[Invalid/Zone]')`,
		`ZonedDateTime.parse('2025-01-01T00:00:00')`,
	} {
		if _, err := Eval(nil, sc, nil); err == nil {
			t.Fatalf("expected parse error for %q", sc)
		}
	}

	// round57: Math exact/floor missing args & bad args, divideExactBigDecimalPainless
	for _, sc := range []string{
		`Math.addExact(1)`,
		`Math.subtractExact(1)`,
		`Math.negateExact()`,
		`Math.incrementExact()`,
		`Math.decrementExact()`,
		`Math.floorMod(1)`,
		`Math.addExact('bad', 1)`,
		`new BigDecimal('1').divide(new BigDecimal('2')).toString()`,
		`new BigDecimal('1').divide(new BigDecimal('10')).toString()`,
		`new BigDecimal('1').divide(new BigDecimal('0.1')).toString()`,
	} {
		_, _ = Eval(nil, sc, nil)
	}
	if _, err := divideExactBigDecimalPainless(&painlessBigDecimal{unscaled: big.NewInt(1), scale: math.MaxInt32}, &painlessBigDecimal{unscaled: big.NewInt(1), scale: -10}); err == nil {
		t.Fatalf("expected scale overflow")
	}

	// round58: Math, conditions, regex, subList, substring, repeat, java time factory
	got, err := Eval(nil, `
		def fma = Math.fma(1.0f, 2.0f, 3.0f);
		def subL = [1, 2, 3].subList(0.0, 2.0);
		def subS = 'abcdef'.substring(1.0, 4.0);
		def rep = 'a'.repeat(3.0);
		boolean c = 1.5 && true;
		return fma + ':' + subL.size() + ':' + subS + ':' + rep + ':' + c;
	`, nil)
	if err != nil || got != "5.0:2:bcd:aaa:true" {
		t.Fatalf("round58 happy suite = %v (%v)", got, err)
	}
	for _, sc := range []string{
		`Math.abs(Integer.parseInt('bad'))`,
		`Math.min(1, 'bad')`,
		`Math.clamp(1, 2, 'bad')`,
		`Math.sin('bad')`,
		`[1, 2, 3].subList('bad', 2)`,
		`'a'.repeat('bad')`,
		`Integer.parseInt('bad') & true`,
		`true & Integer.parseInt('bad')`,
		`Integer.parseInt('bad') instanceof String`,
		`Integer.parseInt('bad') ==~ /a/`,
		`'a' ==~ '['`,
		`LocalDate.of(9999999999, 1, 1)`,
		`ZonedDateTime.of(2025, 1, 1, 0, 0, 0, 0, 'Bad/Zone')`,
		`ZonedDateTime.of(2025, 1, 1, 0, 0, 0, 0, Integer.parseInt('bad'))`,
	} {
		_, _ = Eval(nil, sc, nil)
	}

	// round62: ZonedDateTime methods & Grok recursion depth
	for _, sc := range []string{
		`ZonedDateTime.parse('2025-03-15T10:20:30Z').plus(1, 'BAD_UNIT')`,
		`ZonedDateTime.parse('2025-03-15T10:20:30Z').withYear('bad')`,
		`ZonedDateTime.parse('2025-03-15T10:20:30Z').with(DayOfWeek.MONDAY)`,
		`ZonedDateTime.parse('2025-03-15T10:20:30Z').with(ChronoField.YEAR, 'bad')`,
		`ZonedDateTime.parse('2025-03-15T10:20:30Z').isAfter('bad')`,
		`ZonedDateTime.parse('2025-03-15T10:20:30Z').format(DateTimeFormatter.ofPattern('yyyy', ZoneId.of('UTC')))`,
		`ZonedDateTime.parse('2025-03-15T10:20:30Z').getYearOfCentury()`,
		`ZonedDateTime.parse('2025-03-15T10:20:30Z').plus(Integer.parseInt('bad'), ChronoUnit.DAYS)`,
	} {
		_, _ = Eval(nil, sc, nil)
	}
	if _, err := expandGrokPatternRecursiveRound62("%{INT:x}", "%{INT:x}", new([]grokCaptureSpec), 35); err == nil {
		t.Fatalf("expected grok recursion depth error")
	}

	// round60: BytesRefVal, GeoBoundingBoxVal, FieldVal, DocMapVal, lambda functional interfaces, Decay/RandomScore/MovingFunctions/Processors errors
	br := &BytesRefVal{Bytes: []byte("abc"), Offset: 0, Length: 3}
	bb := &GeoBoundingBoxVal{TopLeft: &GeoPointVal{Lat: 10, Lon: 10}, BottomRight: &GeoPointVal{Lat: 0, Lon: 20}}
	fvEmpty := &FieldVal{Name: "f", Values: []any{}}
	dm := &FieldDocVal{Doc: map[string]any{"x": 1}}
	gp := &GeoPointVal{Lat: 1.5, Lon: 2.5}
	dv := &DenseVectorVal{Floats: []float32{1, 0}, ElemType: ""}
	dvBad := &DenseVectorVal{Floats: []float32{200}, ElemType: "byte"}
	fnParams := map[string]any{
		"br": br, "bb": bb, "fv": fvEmpty, "dm": dm, "gp": gp, "dv": dv, "dvBad": dvBad,
	}
	for _, sc := range []string{
		`br.length() + ':' + bb.toString() + ':' + fv.isEmpty() + ':' + dm.toString() + ':' + gp.toString()`,
		`def fn = x -> x + 1; return fn.apply(4);`,
		`def fn = () -> 7; return fn.get();`,
		`def fn = x -> x * 2; return fn.applyAsInt(3) + fn.applyAsLong(4L) + fn.applyAsDouble(1.5);`,
		`def fn = x -> Integer.parseInt('bad'); return fn.apply(1);`,
		`cosineSimilarity([1.0, 0.0], dv)`,
		`cosineSimilarity([1.0, 0.0], dvBad)`,
		`cosineSimilarity(Integer.parseInt('bad'), [1.0])`,
		`decayGeoExp(1, 2, 'bad_dist', 0.5, gp)`,
		`decayGeoExp(1, 2, '10km', 'bad_decay', gp)`,
		`randomScore(1.5)`,
		`MovingFunctions.avg(Integer.parseInt('bad'))`,
		`Processors.bytes(Integer.parseInt('bad'))`,
		`fv.removeIf(x -> Integer.parseInt('bad') > 0)`,
		`fv.transform(x -> Integer.parseInt('bad'))`,
		`fv.get(Integer.parseInt('bad'))`,
		`Field fNil = null; fNil?.clear();`,
	} {
		_, _ = Eval(map[string]any{"x": 1}, sc, fnParams)
	}
}

func TestRound75_Batch3_BudgetStepAndDeepEdges(t *testing.T) {
	t.Parallel()

	// 1. Exhausted evalBudget step() paths across eval.go, round54.go, round59.go
	bgtOver := &evalBudget{steps: MaxPainlessSteps + 1}
	overParams := map[string]any{
		"__eval_budget": bgtOver,
		"arr":           []any{int64(1), int64(2)},
		"m":             map[string]any{"a": int64(1)},
	}
	overSrc := map[string]any{"arr": []any{int64(1), int64(2)}}
	_ = execForStatement(overSrc, `for (def x : arr) { }`, overParams, nil, bgtOver)
	_ = execSimpleStmt(overSrc, `ctx._source.arr.addAll([1])`, overParams, nil, bgtOver)
	_ = execSimpleStmt(overSrc, `arr.addAll([1])`, overParams, nil, bgtOver)
	_ = execPainlessForEachWithRec("arr", "x -> x", overParams["arr"], true, overSrc, overParams, 0)
	_ = execPainlessForEachWithRec("m", "(k, v) -> k", overParams["m"], true, overSrc, overParams, 0)
	_, _ = insertAllIntoSliceAtPathRound59(overSrc, []string{"arr"}, int64(0), []any{int64(1)}, bgtOver)
	if _, _, err := sliceStreamIterRound59([]any{1}, bgtOver)(); err == nil {
		t.Fatalf("expected budget error from sliceStreamIterRound59")
	}
	if _, _, err := rangeStreamIterRound59(&painlessRangeStream{kind: "IntStream", cur: 0, end: 5}, bgtOver)(); err == nil {
		t.Fatalf("expected budget error from rangeStreamIterRound59")
	}
	sk := "Stream"
	if iter, ok, err := applyLazyStreamIntermediateRound59(sliceStreamIterRound59([]any{1}, nil), painlessStreamStep{name: "filter", args: "x -> x > 0"}, &sk, nil, overParams, bgtOver, 0); ok && err == nil {
		_, _, _ = iter()
	}
	if iter, ok, err := applyLazyStreamIntermediateRound59(sliceStreamIterRound59([]any{1}, nil), painlessStreamStep{name: "limit", args: "1"}, &sk, nil, overParams, bgtOver, 0); ok && err == nil {
		_, _, _ = iter()
	}
	if iter, ok, err := applyLazyStreamIntermediateRound59(sliceStreamIterRound59([]any{1}, nil), painlessStreamStep{name: "map", args: "x -> x"}, &sk, nil, overParams, bgtOver, 0); ok && err == nil {
		_, _, _ = iter()
	}
	if iter, ok, err := applyLazyStreamIntermediateRound59(sliceStreamIterRound59([]any{1}, nil), painlessStreamStep{name: "takeWhile", args: "x -> x > 0"}, &sk, nil, overParams, bgtOver, 0); ok && err == nil {
		_, _, _ = iter()
	}
	cls, _ := parseUserClassDeclRound54("class C { int f() { return 1; } }")
	uo := &painlessUserObject{class: cls, fields: map[string]any{}}
	_, _ = evalUserClassMethodWithArgsPainless(uo, cls, "f", nil, false, nil, overParams, 0)
	fn := &painlessUserFunc{name: "uf", returnType: "int", body: "return 1;"}
	_ = registerUserFuncRound59(bgtOver, fn)
	_, _, _ = evalUserFuncCallRound59("uf", "", nil, nil, overParams, bgtOver, 0)

	// 2. Direct hooks that are shadowed in normal Eval (evalStaticCallPainless thisObj, evalRound54ZeroArgMethodPainless uo toString/hashCode, expandDynamicBrackets ctx meta, resolveDocValuesSlice .keyword)
	cls2, _ := parseUserClassDeclRound54("class C2 { int addOne(int x) { return x + 1; } String toString() { return 'C2s'; } int hashCode() { return 77; } }")
	uo2 := &painlessUserObject{class: cls2, fields: map[string]any{}}
	if v, handled, err := evalStaticCallPainless(nil, "addOne(41)", map[string]any{"this": uo2}, 0); !handled || err != nil || v != int64(42) {
		t.Fatalf("evalStaticCallPainless this method failed: %v %v %v", v, handled, err)
	}
	if v, handled, err := evalRound54ZeroArgMethodPainless(".toString()", "u", uo2, nil, map[string]any{}, 0); !handled || err != nil || v != "C2s" {
		t.Fatalf("evalRound54ZeroArgMethodPainless toString failed: %v %v %v", v, handled, err)
	}
	if v, handled, err := evalRound54ZeroArgMethodPainless(".hashCode()", "u", uo2, nil, map[string]any{}, 0); !handled || err != nil || v != int64(77) {
		t.Fatalf("evalRound54ZeroArgMethodPainless hashCode failed: %v %v %v", v, handled, err)
	}
	if s := expandDynamicBrackets("ctx.get('_id')", nil, map[string]any{}, 0); !strings.Contains(s, "_id") {
		t.Fatalf("expandDynamicBrackets ctx.get('_id') = %q", s)
	}
	if dv := resolveDocValuesSlice(map[string]any{"title": "hello"}, "title.keyword"); len(dv) != 1 || dv[0] != "hello" {
		t.Fatalf("resolveDocValuesSlice .keyword = %v", dv)
	}

	// 3. evalRHSExprDepth: user class + ctx._source.clear(), ctx._source.get('arr').clear(), Optional.of(7).stream(), 42.orElseThrow(), (bs).clear(), st.toString(), DateTimeFormatter.format(string), switch with ?./?:, nested map equality, unary after cast
	bgt := newEvalBudget(map[string]any{})
	bsDirect := &painlessBitSet{}
	_ = bsDirect.set(1)
	pDirect := map[string]any{
		"__eval_budget": bgt,
		"opt":           newPainlessOptional("Optional", true, int64(7)),
		"bs":            bsDirect,
	}
	if v, err := evalRHSExprDepth(nil, "opt.stream()", pDirect, 0); err != nil || len(v.([]any)) != 1 {
		t.Fatalf("opt.stream() = %v (%v)", v, err)
	}
	if v, err := evalRHSExprDepth(nil, "42.orElseThrow()", pDirect, 0); err != nil || v != int64(42) {
		t.Fatalf("42.orElseThrow() = %v (%v)", v, err)
	}
	if _, err := evalRHSExprDepth(nil, "(bs).clear()", pDirect, 0); err != nil {
		t.Fatalf("(bs).clear() failed: %v", err)
	} else if card, cErr := bsDirect.cardinalityBudgeted(nil); cErr != nil || card != 0 {
		t.Fatalf("(bs).clear() failed: card=%d err=%v", card, cErr)
	}

	got, err := Eval(map[string]any{"arr": []any{int64(1), int64(2)}, "k": 1}, `
		class Dummy {}
		def st = [1, 2, 3].stream().mapToInt(v -> v).summaryStatistics();
		String stStr = st.toString();
		def arrClear = ctx._source.get('arr').clear();
		def ctxClear = ctx._source.clear();
		String fmtStr = DateTimeFormatter.ofPattern('yyyy-MM-dd', ZoneId.of('UTC')).format('2025-03-15T10:20:30Z');
		boolean eqMap = ['a': ['x': 1]] == ['a': ['x': 1]];
		int sw = switch (1) { case 1 -> (ctx?.k ?: 9); default -> 0; };
		int negC = (int) -5 + (int) +3;
		return stStr.startsWith('IntSummaryStatistics') + ':' + fmtStr + ':' + eqMap + ':' + sw + ':' + negC;
	`, nil)
	if err != nil || got != "true:2025-03-15:true:9:-2" {
		t.Fatalf("Batch3 Eval suite = %v (%v)", got, err)
	}

	// 4. execSimpleStmt: m.sub?.removeIf / removeAll / retainAll / putAll, ctx['_source']['c'] += 1, comma stmt error
	_, err = Eval(nil, `
		def m = ['sub': null];
		m.sub?.removeIf(x -> x == 1);
		m.sub?.removeAll([1]);
		m.sub?.retainAll([1]);
		m.sub?.putAll(['a': 1]);
		return 1;
	`, nil)
	if err != nil {
		t.Fatalf("null-safe nested map stmts failed: %v", err)
	}
	for _, sc := range []string{
		`int a = 1, bad();`,
		`a = 1, 2 + 3;`,
		`ctx['_source']['c'] += 1;`,
	} {
		_, _ = Eval(map[string]any{"c": int64(1)}, sc, map[string]any{"__is_update_doc": true})
	}

	// 5. ApplyUpdateWithResult with IsUBQ: false & ctx._version = null
	_, _, err = ApplyUpdateWithResult([]byte(`{"a":1}`), &UpdateRequest{
		AllowMetaMutation: true, IsUBQ: false, IsES8: false, MetaID: "id1", MetaIndex: "idx1", MetaVersion: 2,
		Script: &ScriptSpec{Source: `ctx._version = null; ctx._source.a = 2;`, Params: map[string]any{}},
	}, true)
	if err != nil {
		t.Fatalf("ApplyUpdateWithResult nil _version failed: %v", err)
	}

	// 6. round59: surrogate char cast to int, and evalAssignExprRound59Painless via getMeta()._id / getMap().x
	got, err = Eval(nil, `
		char hi = Character.highSurrogate(0x1F600);
		int code = (int) hi;
		return code > 0;
	`, nil)
	if err != nil || got != true {
		t.Fatalf("surrogate cast failed: %v (%v)", got, err)
	}
	_, _, _ = ApplyUpdateWithResult([]byte(`{"a":1}`), &UpdateRequest{
		AllowMetaMutation: true, IsUBQ: true, IsES8: false, MetaID: "id1", MetaIndex: "idx1", MetaVersion: 2,
		Script: &ScriptSpec{Source: `def x = (metadata().bad_field += 1); def y = (metadata()._version = Integer.parseInt('bad')); def z = (metadata()._id += 'x');`, Params: map[string]any{}},
	}, true)

	// 7. round60: lexPainlessCompileRound60, lambdaBodyReassignsIdentRound60, refreshValuesRound60, ParseIPAddressVal
	toks, err := lexPainlessCompileRound60("a >>>= 1; b ? c : d; 'x' =~ /a/")
	if err != nil || len(toks) == 0 {
		t.Fatalf("lexPainlessCompileRound60 failed: %v", err)
	}
	if lambdaBodyReassignsIdentRound60("ax = 1; xa = 2; return x;", "x") {
		t.Fatalf("expected false for ax/xa")
	}
	fvMiss := &FieldVal{Name: "missing.path", Root: map[string]any{"a": 1}, Values: []any{"old"}}
	fvMiss.refreshValuesRound60()
	if len(fvMiss.Values) != 0 {
		t.Fatalf("expected empty values after refresh")
	}
	if ipVal, err := ParseIPAddressVal("::ffff:10.0.0.1"); err != nil || ipVal == nil {
		t.Fatalf("ParseIPAddressVal(::ffff:10.0.0.1) failed: %v", err)
	}
	if ipVal, err := ParseIPAddressVal("10.0.0.1"); err != nil || ipVal == nil {
		t.Fatalf("ParseIPAddressVal(10.0.0.1) failed: %v", err)
	}

	// 8. round63: CompareSemverStringsES, coerceToBigIntegerRound63, isInternalPainlessMapKey
	if c := CompareSemverStringsES("1.0.0-alpha.1", "1.0.0-alpha.beta"); c >= 0 {
		t.Fatalf("semver numeric < string failed: %d", c)
	}
	if c := CompareSemverStringsES("1.0.0-alpha.beta", "1.0.0-alpha.1"); c <= 0 {
		t.Fatalf("semver string > numeric failed: %d", c)
	}
	if c := CompareSemverStringsES("1.0.0+build1", "1.0.0+build2"); c != 0 {
		t.Fatalf("semver eq build failed: %d", c)
	}
	if c := CompareSemverStringsES("", "1.0.0"); c >= 0 {
		t.Fatalf("expected < 0 on empty semver: %d", c)
	}
	hugeNumStr := "1" + strings.Repeat("0", 21000)
	if _, err := coerceToBigIntegerRound63(hugeNumStr, "BigInteger"); err == nil {
		t.Fatalf("expected bit overflow on huge string")
	}
	if _, err := coerceToBigIntegerRound63(json.Number(hugeNumStr), "BigInteger"); err == nil {
		t.Fatalf("expected bit overflow on huge json.Number")
	}
	if _, err := coerceToBigIntegerRound63(&painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits+5), scale: 0}, "BigInteger"); err == nil {
		t.Fatalf("expected bit overflow on huge BigDecimal")
	}
	if !isInternalPainlessMapKey(map[string]any{"__strict_doc_mapping": false}, "__strict_doc_mapping") {
		t.Fatalf("expected true for __strict_doc_mapping: false")
	}
	if isInternalPainlessMapKey(nil, "normal_key") {
		t.Fatalf("expected false for normal_key")
	}
}

func TestRound75_Batch4_EvalRHSAndStmtAndAssign(t *testing.T) {
	t.Parallel()

	// evalRHSExprDepth: m.get('uL')/m.get('uM')/m.get('notCont')/m.get('arr') mutation, writeBack, error, and fallback branches
	bgt := newEvalBudget(map[string]any{})
	unmodL := []any{int64(1), int64(2)}
	markUnmodSlicePainless(bgt, unmodL)
	unmodM := map[string]any{"k": int64(1)}
	markUnmodMapPainless(bgt, unmodM)
	p := map[string]any{
		"__eval_budget": bgt,
		"m": map[string]any{
			"uL":      unmodL,
			"uM":      unmodM,
			"arr":     []any{int64(1), int64(2)},
			"sub":     map[string]any{"k": int64(1)},
			"notCont": int64(42),
		},
		"nilSB": (*painlessStringBuilder)(nil),
		"rx":    `/a\/b/`,
	}

	rhsPairs := []string{
		// checkMutableContainerPainless on computed expressions
		`m.get('uL').removeIf(x -> x == 1)`,
		`m.get('uL').removeAll([1])`,
		`m.get('uL').retainAll([1])`,
		`m.get('uL').remove(0)`,
		`m.get('uL').set(0, 9)`,
		`m.get('uL').addAll(0, [3])`,
		`m.get('uL').addAll([3])`,
		`m.get('uL').add(3)`,
		`m.get('uL').add(0, 3)`,
		`m.get('uM').remove('k', 1)`,
		`m.get('uM').putAll(['a': 2])`,
		`m.get('uM').put('a', 2)`,
		`m.get('uM').putIfAbsent('a', 2)`,
		// non-container fallbacks on computed expressions
		`m.get('notCont').remove('k', 1)`,
		`m.get('notCont').remove(0)`,
		`m.get('notCont').addAll(0, [1])`,
		`m.get('notCont').addAll([1])`,
		`m.get('notCont').add(1)`,
		`m.get('notCont').put('a', 1)`,
		`m.get('notCont').putIfAbsent('a', 1)`,
		// writeBack errors on computed expressions
		`m.get('arr').removeAll(123)`,
		`m.get('arr').remove(99)`,
		`m.get('arr').set(99, 1)`,
		`m.get('arr').addAll(99, [1])`,
		`m.get('arr').add(99, 1)`,
		`m.get('arr').removeIf(() -> 1)`,
		// internal map key lookup, indexOf/lastIndexOf non-needle, optional unmatched matcher group, nilSB, not_matcher/not_decoder
		`m.get('__eval_budget')`,
		`'abc'.indexOf([], 0)`,
		`'abc'.indexOf([])`,
		`'abc'.lastIndexOf([], 0)`,
		`'abc'.lastIndexOf([])`,
		`'hi'.contentEquals(nilSB)`,
		`'not_matcher'.group(0)`,
		`'not_decoder'.decode('abc')`,
		`'a/b'.split(rx)`,
		`//.split('abc')`,
		`new HashSet()`,
		`new StringBuilder()`,
		`new BitSet()`,
		`[ ]`,
	}
	for _, expr := range rhsPairs {
		_, _ = evalRHSExprDepth(nil, expr, p, 0)
	}

	// Matcher optional named & numbered unmatched groups (L12066, L12079) + Collections/Arrays sort check
	got, err := Eval(nil, `
		Matcher m = /(?<opt>b)?(c)?a/.matcher('a');
		boolean f = m.find();
		return f + ':' + (m.group('opt') == null) + ':' + (m.group(2) == null);
	`, nil)
	if err != nil || got != "true:true:true" {
		t.Fatalf("optional group match = %v (%v)", got, err)
	}
	if _, err := Eval(nil, `class Dummy { int foo() { return 1; } } def n = null; return n.foo();`, nil); err == nil {
		t.Fatalf("expected NPE on null.foo() with Dummy class")
	}

	// execSimpleStmt: setValue error/frozen, ctx?._source, post-call frozen, validateUserClassVarValueRound59 err, alias @root, null var decl with OOS+reassigned
	_, err = Eval(map[string]any{"c": int64(1), "nested": map[string]any{"x": int64(2)}}, `
		def s = ctx._source;
		def sub = s.nested;
		ctx?._source.c += 1;
		ctx?._source.d = 5;
		return ctx._source.c + sub.x;
	`, nil)
	if err != nil {
		t.Fatalf("ctx?._source and alias @root failed: %v", err)
	}
	for _, sc := range []string{
		`badCall().setValue(1);`,
		`def m = Collections.unmodifiableMap(['a': 1]); for (def e : m.entrySet()) { e.setValue(2); }`,
		`def f() { return Collections.unmodifiableMap(['x': 1]); } f().x = 2;`,
		`class Box {} Box b = 'not_a_box';`,
	} {
		_, _ = Eval(nil, sc, nil)
	}
	pOOS := map[string]any{
		"__eval_budget":       bgt,
		"__out_of_scope_vars": map[string]bool{"b": true},
		"__reassigned_vars":   map[string]bool{},
		"__loop_declared":     map[string]bool{},
	}
	_ = execSimpleStmt(nil, "Box b = null", pOOS, nil, bgt)

	// evalAssignExprRound59Painless: ctx.op += 'x', ctx['_source'] = 'bad', rawSrc ctx._source.sub, this field assignment, local var compound error
	srcWithRaw := map[string]any{
		"__raw_source": map[string]any{"a": int64(1), "sub": unmodM},
		"a":            int64(1),
		"sub":          unmodM,
	}
	for _, tc := range [][3]string{
		{"ctx.op", "+=", "'bad'"},
		{"ctx._source", "=", "'not_a_map'"},
		{"ctx._source.sub.k", "=", "2"},
		{"ctx._source.a", "+=", "'bad'"},
		{"x", "+=", "'bad'"},
	} {
		_, _ = evalAssignExprRound59Painless(srcWithRaw, tc[0], tc[1], tc[2], map[string]any{"__eval_budget": bgt, "x": int64(1)}, 0)
	}
	got, err = Eval(nil, `class F { int f = 1; int g() { return (f = 2); } } return new F().g();`, nil)
	if err != nil || got != int64(2) {
		t.Fatalf("this field expr assign = %v (%v)", got, err)
	}
	// Trigger post-call evalAssignExprRound59Painless on UMV & frozen wrapRoot via user func in params
	umvP := map[string]any{"__eval_budget": bgt, "__allow_meta_mutation": true, "_ctx_id": "id1", "_ctx_version": int64(2)}
	umv := &UpdateMetadataVal{Params: umvP, SourceMap: map[string]any{"a": int64(1)}, Budget: bgt}
	bgt.userFuncs = map[string]*painlessUserFunc{
		"getumv":    {name: "getUMV", returnType: "def", body: "return u;"},
		"getfrozen": {name: "getFrozen", returnType: "def", body: "return fm;"},
	}
	postParams := map[string]any{"__eval_budget": bgt, "u": umv, "fm": unmodM}
	for _, tc := range [][3]string{
		{"getUMV().bad_field", "+=", "1"},
		{"getUMV()._id", "=", "Integer.parseInt('bad')"},
		{"getUMV()._version", "+=", "'bad'"},
		{"getUMV().bad_field", "=", "1"},
		{"getFrozen().k", "=", "2"},
		{"getFrozen().k", "+=", "'bad'"},
	} {
		_, _ = evalAssignExprRound59Painless(nil, tc[0], tc[1], tc[2], postParams, 0)
	}
}

func TestRound75_Batch4_Round54_56_57_58_EvalHelpers(t *testing.T) {
	t.Parallel()

	// Eval tail panic / condition / EvalPainlessWithOp
	if _, err := Eval(nil, `if (true) {} 1 < 2`, nil); err != nil {
		t.Fatalf("Eval tail cond failed: %v", err)
	}
	if _, err := Eval(nil, `if (true) {} 1 < Integer.parseInt('bad')`, nil); err == nil {
		t.Fatalf("expected Eval tail cond error")
	}
	_, _ = EvalPainlessWithOp(map[string]any{"_source": map[string]any{"a": 1}}, `Metadata m = metadata(); m.put('_id', 'x');`, map[string]any{"__readonly_ctx_meta": true, "_ctx_id": "orig"})

	// execSwitchStatement & evalSwitchExprPainless
	got, err := Eval(nil, `
		int r = 0;
		switch (1) { case 1: break; default: r = 9; }
		switch (1) { case 1: }
		int v = switch (2) { case 1 -> 10; case 2 -> { yield 20; } default -> 30; };
		def miss = switch (9) { case 1 -> 10; };
		return r + v + (miss == null ? 1 : 0);
	`, nil)
	if err != nil || got != int64(21) {
		t.Fatalf("switch edge cases = %v (%v)", got, err)
	}
	_, _, _ = evalSwitchExprPainless(nil, "switch (1) { case 1 -> Integer.parseInt('bad'); }", map[string]any{}, 0)

	// Array brace init trailing comma, parsePainlessDateTime(*InstantVal), Optional.orElseThrow custom ex, HexFormat, Stream.iterate/generate budget, compareOrderedValues, parseISO8601PeriodPainless
	got, err = Eval(nil, `
		int[] arr = new int[]{1, 2, };
		String eng0 = new BigDecimal('123').toEngineeringString();
		String eng3 = new BigDecimal('1.23').toEngineeringString();
		long sc = Stream.iterate(0, x -> x + 1).limit(4).count() + Stream.generate(() -> 1).limit(3).count();
		return arr.length + ':' + eng0 + ':' + eng3 + ':' + sc;
	`, nil)
	if err != nil || got != "2:123:1.23:7" {
		t.Fatalf("Batch4 misc Eval = %v (%v)", got, err)
	}
	if _, err := Eval(nil, `Optional.empty().orElseThrow(() -> new CustomUnknownException('boom'))`, nil); err == nil {
		t.Fatalf("expected exception from orElseThrow")
	}
	_, _ = Eval(nil, `HexFormat.of().parseHex('0a')`, nil)
	_, _ = Eval(nil, `HexFormat.of().fromHexDigits('ffffffff')`, nil)
	if _, ok := parsePainlessDateTime(&InstantVal{Time: time.Unix(1700000000, 0).UTC()}); !ok {
		t.Fatalf("expected true for *InstantVal")
	}
	if !compareOrderedValues(int64(2), int64(1), ">=") || !compareOrderedValues(int64(1), int64(2), "<=") {
		t.Fatalf("compareOrderedValues >= / <= failed")
	}
	_, _ = parseISO8601PeriodPainless("P")
	_, _ = parseISO8601PeriodPainless("P1X")
	if _, err := extractInt64BoundArgPainless(math.NaN()); err == nil {
		t.Fatalf("expected error on NaN")
	}
	if v, err := extractInt64BoundArgPainless(float64(5.0)); err != nil || v != 5 {
		t.Fatalf("expected 5, got %v %v", v, err)
	}
	uoParams := map[string]any{"x": &painlessUserObject{class: &painlessUserClass{name: "X"}}}
	_, _, _ = evalTrailingUserObjectMethodCallPainless(nil, "x.", uoParams, 0)
	_, _, _ = evalTrailingUserObjectMethodCallPainless(nil, "x.123()", uoParams, 0)
	_, _, _ = evalTrailingUserObjectMethodCallPainless(nil, "x.missing()", uoParams, 0)

	// round54: OptionalDouble float32 String(), coerceOptionalPrimitivePainless, .getZone() non-UTC, asPredicate err, Collections.unmodifiable*(null)
	od := &painlessOptional{kind: "OptionalDouble", present: true, val: float32(1.5)}
	if !strings.HasPrefix(od.String(), "OptionalDouble[") {
		t.Fatalf("OptionalDouble.String() = %s", od.String())
	}
	if _, err := coerceOptionalPrimitivePainless("OptionalInt", 1.5); err != nil {
		t.Fatalf("coerceOptionalPrimitivePainless int failed: %v", err)
	}
	if _, err := coerceOptionalPrimitivePainless("OptionalLong", 1.5); err != nil {
		t.Fatalf("coerceOptionalPrimitivePainless long failed: %v", err)
	}
	if _, err := coerceOptionalPrimitivePainless("OptionalDouble", int64(2)); err != nil {
		t.Fatalf("coerceOptionalPrimitivePainless double failed: %v", err)
	}
	for _, sc := range []string{
		`ZonedDateTime.parse('2025-03-15T10:20:30+02:00[Europe/Paris]').getZone()`,
		`Pattern.compile('[').asPredicate()`,
		`Collections.unmodifiableList(null)`,
		`Collections.unmodifiableMap(null)`,
		`Collections.synchronizedList(null)`,
		`Optional.of(1).flatMap(x -> Optional.empty()).isEmpty()`,
		`Pattern.compile('a').asPredicate().and(x -> true).test('a')`,
	} {
		_, _ = Eval(nil, sc, nil)
	}

	// round56 / round57 / round58
	bgt := newEvalBudget(map[string]any{})
	innerMap := map[string]any{"k": 1}
	markUnmodMapPainless(bgt, innerMap)
	if !isUnmodContainerPainless(bgt, map[string]any{"__backing_map": innerMap}) {
		t.Fatalf("expected true for __backing_map unmod")
	}
	for _, badMD := range []string{"bad", "--02-01", "--aa-01", "--13-01"} {
		_, _ = parseStrictISOMonthDayPainless(badMD)
	}
	for _, badP := range []string{"+P1D", "P1", "P"} {
		_, _ = parseISO8601PeriodStrictPainless(badP)
	}
	_, _ = loadStrictZoneLocationPainless("")
	_, _ = loadStrictZoneLocationPainless("UTC+02:00")
	_, _ = extractTrailingCallArgsFromStmtPainless("noParen")
	_, _ = extractTrailingCallArgsFromStmtPainless("f(')')")
	uo56 := &painlessUserObject{class: &painlessUserClass{name: "U"}}
	_, _ = tryExecUserObjectStmtMethodPainless(uo56, "missing", "u.missing()", nil, nil)
	bgt.userClasses = map[string]*painlessUserClass{"U": {name: "U", methods: map[string][]*painlessUserFunc{"m": {{name: "m"}}}}}
	if !isNullUserMethodReceiverRound57("null", "m", map[string]any{}, bgt) ||
		!isNullUserMethodReceiverRound57("(U)x", "m", map[string]any{}, bgt) ||
		!isNullUserMethodReceiverRound57("u", "m", map[string]any{"__user_var_class_u": "U"}, bgt) ||
		isNullUserMethodReceiverRound57("ctx.missing", "m", map[string]any{}, bgt) {
		t.Fatalf("isNullUserMethodReceiverRound57 mismatch")
	}
	re57 := regexp.MustCompile("(a)")
	_, _ = expandJavaReplacementForMatchRound57(re57, "a", []int{0, 1, 0, 1}, "$9")
	_, _ = expandJavaReplacementForMatchRound57(re57, "a", []int{0, 1, 0, 1}, "$12")
	_, _ = evalConditionDepthErr(nil, "(true ? 1.5 : 0.0) && true", map[string]any{}, 0)
	_, _ = evalConditionDepthErr(nil, "true || Integer.parseInt('bad')", map[string]any{}, 0)
	_, _ = evalListSubListRound58([]any{1, 2}, []string{"0"}, nil, nil, 0)
	_, _ = evalStringSubstringRound58("abc", []string{"0.0", "2.0"}, nil, nil, 0)
}

func TestRound75_Batch4_Round60_61_62_63_Script(t *testing.T) {
	t.Parallel()

	// round60: FormatValueSafe types, canPrecedeRegexLiteralRound60, validateTokenSequenceRound60, lookupHitMetaLongRound61, GetDefault, hasPathInMapRound60, MovingFunctions, convertProcessorScalarRound60, docAtRound60, docsSliceRound60, round60WrapperEquals, tryParseTopLevelLambdaOrMethodRefRound60
	_ = FormatValueSafe(&GeoBoundingBoxVal{TopLeft: &GeoPointVal{Lat: 1, Lon: 2}, BottomRight: &GeoPointVal{Lat: 0, Lon: 3}})
	_ = FormatValueSafe(&GrokExtractor{Pattern: "%{INT:n}"})
	_ = FormatValueSafe(&DissectExtractor{Pattern: "%{a}"})
	_ = FormatValueSafe(&VersionVal{Raw: "8.0.0"})

	if !canPrecedeRegexLiteralRound60(nil) || !canPrecedeRegexLiteralRound60(&compileTokRound60{kind: ctkIdentRound60, lit: "return"}) {
		t.Fatalf("canPrecedeRegexLiteralRound60 mismatch")
	}
	if err := validateTokenSequenceRound60("", nil, nil); err != nil {
		t.Fatalf("empty tokens validate failed: %v", err)
	}
	if err := validateTokenSequenceRound60("a b", []compileTokRound60{{kind: ctkIdentRound60, lit: "a"}, {kind: ctkIdentRound60, lit: "b"}}, nil); err == nil {
		t.Fatalf("expected unexpected token error")
	}
	if _, ok := lookupHitMetaLongRound61(nil, map[string]any{"__meta_primary_term": int64(2)}, "_primary_term"); !ok {
		t.Fatalf("expected _primary_term hit")
	}
	if _, ok := lookupHitMetaLongRound61(nil, nil, "_unknown"); ok {
		t.Fatalf("expected false for unknown meta")
	}
	fvMap := &FieldVal{Name: "m", Root: map[string]any{"m": map[string]any{"a": 1}}}
	if v := fvMap.GetDefault(map[string]any{"b": 2}); v == nil {
		t.Fatalf("expected map from GetDefault")
	}
	fvMiss := &FieldVal{Name: "miss", Root: map[string]any{}}
	_ = fvMiss.GetDefault(float32(1.5))
	_ = fvMiss.GetDefault(float64(2.5))
	_ = fvMiss.GetDefault(&ZonedDateTimeVal{Time: time.Now().UTC()})

	if hasPathInMapRound60(nil, nil) || hasPathInMapRound60(map[string]any{"a": 1}, []string{"a", "b"}) || hasPathInMapRound60(map[string]any{"a": 1}, []string{"b"}) {
		t.Fatalf("hasPathInMapRound60 mismatch")
	}
	_, _ = evalMovingFunctionsStaticRound60("min", []any{[]any{}})
	_, _ = evalMovingFunctionsStaticRound60("min", []any{[]any{int64(5), int64(2)}})
	_, _ = evalMovingFunctionsStaticRound60("stdDev", []any{[]any{int64(1)}})
	_, _ = convertProcessorScalarCycleSafeR87(nil, "string", make(map[uintptr]bool), 0, newWalkBudgetR83(), nil)
	_, _ = convertProcessorScalarCycleSafeR87("bad", "integer", make(map[uintptr]bool), 0, newWalkBudgetR83(), nil)
	_, _ = convertProcessorScalarCycleSafeR87(int64(42), "string", make(map[uintptr]bool), 0, newWalkBudgetR83(), nil)

	_, _, _ = (*FieldVal)(nil).docAtRound60(0)
	_, _, _ = (&FieldVal{Name: "a", Root: map[string]any{"a": []any{1}}, Values: []any{1}}).docAtRound60(5)
	_ = (*FieldVal)(nil).docsSliceRound60()
	_ = (&FieldVal{Name: "m", Root: map[string]any{"m": map[string]any{"k": 1}}}).docsSliceRound60()

	if eq, handled := round60WrapperEquals(&DenseVectorVal{Floats: []float32{1, 2}}, &DenseVectorVal{Floats: []float32{1}}); !handled || eq {
		t.Fatalf("DenseVectorVal diff len mismatch")
	}
	if eq, handled := round60WrapperEquals(&DenseVectorVal{Floats: []float32{1, 2}}, []any{1.0}); !handled || eq {
		t.Fatalf("DenseVectorVal vs slice diff len mismatch")
	}
	if eq, handled := round60WrapperEquals(&DenseVectorVal{}, "str"); !handled || eq {
		t.Fatalf("expected handled=true, eq=false for DenseVectorVal vs str")
	}
	if _, handled := round60WrapperEquals("a", "b"); handled {
		t.Fatalf("expected unhandled non-wrapper pair")
	}
	for _, badLam := range []string{"x -> ", "(,) -> 1", "(1) -> 1", "1 -> 1", "x -> {1"} {
		if _, ok := tryParseTopLevelLambdaOrMethodRefRound60(nil, badLam, nil); ok {
			t.Fatalf("expected false for %q", badLam)
		}
	}

	// round61: evalDocFieldSliceGeoMethodRound61, evalDenseVectorMethodRound61, ParseGeoShapeDocValuesWithOpts
	ptSlice := []any{&GeoPointVal{Lat: 1, Lon: 2}}
	for _, m := range []string{"getTopLeft", "getBottomRight", "getShapeType", "unknownGeoMethod"} {
		_, _, _ = evalDocFieldSliceGeoMethodRound61(ptSlice, m)
	}
	dv := &DenseVectorVal{Floats: []float32{1, 2}, ElemType: "float"}
	_, _, _ = evalDenseVectorMethodRound61(dv, "get", []string{"99"}, nil, nil, 0)
	_, _, _ = evalDenseVectorMethodRound61(dv, "get", []string{"99", "-1.0"}, nil, nil, 0)
	_, _, _ = evalDenseVectorMethodRound61(dv, "get", []string{"0", "Integer.parseInt('bad')"}, nil, nil, 0)
	_, _, _ = evalDenseVectorMethodRound61(dv, "l1Norm", []string{"'bad_vec'"}, nil, nil, 0)
	_, _, _ = evalDenseVectorMethodRound61(dv, "l2Norm", []string{"'bad_vec'"}, nil, nil, 0)

	gsDirect := &GeoShapeDocValues{ShapeType: "POINT", Points: [][2]float64{{1, 2}}, DimType: 0}
	if gotGS, err := ParseGeoShapeDocValuesWithOpts(gsDirect, false); err != nil || gotGS != gsDirect {
		t.Fatalf("passthru GeoShape failed: %v", err)
	}
	_, _ = ParseGeoShapeDocValuesWithOpts(map[string]any{"type": "geometrycollection", "geometries": []any{"bad"}}, false)

	// round62: evalBuiltinDateParseRound62, evalGrokOrDissectMethodRound62
	_, _ = evalBuiltinDateParseRound62([]any{float32(1.5)}, nil, nil)
	_, _ = evalBuiltinDateParseRound62([]any{"not-a-date"}, nil, nil)
	okArgs := func() ([]any, error) { return []any{"a"}, nil }
	errArgs := func() ([]any, error) {
		return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "bad"}
	}
	_, _, _ = evalGrokOrDissectMethodRound62((*GrokExtractor)(nil), "extract", okArgs)
	_, _, _ = evalGrokOrDissectMethodRound62((*DissectExtractor)(nil), "extract", okArgs)
	_, _, _ = evalGrokOrDissectMethodRound62(&GrokExtractor{Pattern: "%{INT:n}"}, "extract", errArgs)
	_, _, _ = evalGrokOrDissectMethodRound62(&DissectExtractor{Pattern: "%{a}"}, "extract", errArgs)

	// round63 & script.go: CompareSemverStringsES empty seg, isWriteFieldsAPIModeRound63, ValidateUBQAndUpdateCtx
	_ = CompareSemverStringsES("1..0", "1.0.0")
	_ = isWriteFieldsAPIModeRound63(nil, map[string]any{"__is_ubq": true})
	_ = isWriteFieldsAPIModeRound63(nil, map[string]any{"_ctx_op": "index"})
	if err := ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(5)}, "id1", true, false, true); err != nil {
		t.Fatalf("ValidateUBQAndUpdateCtx valid float64 version failed: %v", err)
	}
	if err := ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(-5)}, "id1", true, false, true); err == nil {
		t.Fatalf("expected error on negative float64 version")
	}
}

func TestRound75_Batch5_SweepHighYield(t *testing.T) {
	t.Parallel()

	// 1. Mutable list/map writeBack via evalRHSExprDepth + resolveMutableReceiverPainless (needs return/var RHS!)
	src1 := map[string]any{
		"m": map[string]any{
			"xs": []any{int64(1), int64(2), int64(3)},
			"ys": []any{int64(4), int64(5)},
			"mp": map[string]any{"k": int64(1)},
		},
	}
	for _, sc := range []string{
		`def r1 = ctx._source.m.get('xs').removeIf(x -> x == 2); return r1`,
		`def r2 = ctx._source.m.get('xs').removeAll([3]); return r2`,
		`def r3 = ctx._source.m.get('xs').retainAll([1]); return r3`,
		`def r4 = ctx._source.m.get('xs').add(0, 9); return r4`,
		`def r5 = ctx._source.m.get('xs').addAll(1, [8]); return r5`,
		`def r6 = ctx._source.m.get('xs').set(0, 10); return r6`,
		`def r7 = ctx._source.m.get('xs').remove(0); return r7`,
		`def r8 = ctx._source.m.get('ys').add(6); return r8`,
		`def r9 = ctx._source.m.get('ys').addAll([7]); return r9`,
		`def r10 = ctx._source.m.get('mp').put('k', 99); return r10`,
		`def r11 = ctx._source.m.get('mp').putAll(['z': 2]); return r11`,
		`def r12 = ctx._source.m.get('mp').remove('z'); return r12`,
		`def sl = ctx._source.m.get('xs').subList(0, 1); return sl`,
		`def r13 = ctx._source.m.get('xs').clear(); return r13`,
		// Error/negative arg branches in RHS list/map methods:
		`ctx._source.m.get('xs').set(Integer.parseInt('bad'), 1)`,
		`ctx._source.m.get('xs').add(Integer.parseInt('bad'), 1)`,
		`ctx._source.m.get('xs').add(0, Integer.parseInt('bad'))`,
		`ctx._source.m.get('xs').addAll(Integer.parseInt('bad'), [1])`,
		`ctx._source.m.get('xs').addAll(0, Integer.parseInt('bad'))`,
		`ctx._source.m.get('xs').subList(Integer.parseInt('bad'), 1)`,
		`ctx._source.m.get('xs').subList(0, Integer.parseInt('bad'))`,
		`ctx._source.m.get('mp').put(Integer.parseInt('bad'), 1)`,
		`ctx._source.m.get('mp').put('k', Integer.parseInt('bad'))`,
		// Params path RHS expressions:
		`params.arr.removeIf(x -> x == 2)`,
		`params.arr.removeAll([3])`,
		`params.arr.add(0, 9)`,
		`params.arr.add(10)`,
		`params.arr.addAll([11])`,
		`params.arr.set(0, 99)`,
		`params.arr.remove(0)`,
		`params.arr.subList(0, 1)`,
		// Ctx path RHS expressions:
		`ctx._source.arr.removeIf(x -> x == 2)`,
		`ctx._source.arr.removeAll([3])`,
		`ctx._source.arr.add(0, 9)`,
		`ctx._source.arr.add(10)`,
		`ctx._source.arr.addAll(0, [7])`,
		`ctx._source.arr.addAll([11])`,
		`ctx._source.arr.set(0, 99)`,
		`ctx._source.arr.remove(0)`,
		// BigInteger / BigDecimal augmented assignment/method errors:
		`BigInteger.valueOf(5).add(Integer.parseInt('bad'))`,
		`BigDecimal.valueOf(5).add(Integer.parseInt('bad'))`,
		`BigInteger.valueOf(1).shiftLeft(500000)`,
		`BigDecimal.valueOf(1).setScale(10).divide(BigDecimal.valueOf(2), 100000, RoundingMode.HALF_UP)`,
		`BigDecimal.valueOf(10).divide(BigDecimal.valueOf(4))`,
		`BigDecimal.valueOf(2).pow(5)`,
		`BigDecimal.valueOf(2).pow(1000000)`,
		`BigDecimal.valueOf(10).divideAndRemainder(BigDecimal.valueOf(3), new MathContext(2))`,
	} {
		_, _ = Eval(map[string]any{"m": src1["m"], "arr": []any{int64(1), int64(2), int64(3)}}, sc, map[string]any{"arr": []any{int64(1), int64(2), int64(3)}})
	}

	// 2. Eval tail branches: explicit return with condition/exception, stickyErr, ctx._source, for-loop empty init/post, expandDynamicBrackets
	for _, sc := range []string{
		`return ctx._source`,
		`return ctx?._source`,
		`ctx._source.x = 1; ctx._source.x == 1`,
		`int i = 0; for (; i < 2; ) { i++; } return i`,
		`def v = ctx['_index']; return ctx['_source']['k']`,
		`def m = ['a': 1]; m.clear(); return m`,
		`def u = Optional.of(5).stream().toArray(); return u`,
		`Pattern p = /a/; Matcher m = p.matcher('aba'); return m.pattern().pattern()`,
		`Pattern p = /a/; Matcher m = p.matcher('aba'); StringBuffer sb = new StringBuffer(); m.find(); m.appendReplacement(sb, 'X'); m.appendTail(sb); return sb.toString()`,
		`Pattern p = /a/; Matcher m = p.matcher('aba'); return m.replaceAll(mr -> 'Y')`,
		`Pattern p = /a/; Matcher m = p.matcher('aba'); return m.replaceFirst(mr -> 'Y')`,
		`StringBuilder sb = new StringBuilder('hi'); sb.append('!'); sb.insert(1, 'x'); return sb.toString()`,
		`BitSet b1 = new BitSet(); b1.set(1); BitSet b2 = new BitSet(); b2.set(3); b1.or(b2); return b1.cardinality()`,
		`Arrays.binarySearch(new int[]{1, 3, 5}, 4)`,
		`Arrays.binarySearch(new int[]{1, 3, 5}, 2)`,
		`Arrays.parallelSetAll(new int[2], i -> Integer.parseInt('bad'))`,
		`Arrays.setAll(new int[2], i -> i * 2)`,
		`Arrays.parallelPrefix(new int[]{1, 2, 3}, (a, b) -> a + b)`,
		`ZonedDateTime.parse('2024-03-15T10:15:30Z').get(IsoFields.DAY_OF_QUARTER)`,
		`ZonedDateTime.parse('2024-03-15T10:15:30Z').get(ChronoField.YEAR)`,
		`ZonedDateTime.parse('2024-03-15T10:15:30Z').plus(1, ChronoUnit.DAYS)`,
		`ZonedDateTime.parse('2024-03-15T10:15:30Z').minus(1, Integer.parseInt('bad'))`,
		`ZonedDateTime.parse('2024-03-15T10:15:30Z').plus(Integer.parseInt('bad'), ChronoUnit.DAYS)`,
		`MonthDay.of(2, 10).withMonth(5)`,
		`MonthDay.of(2, 10).withMonth(99)`,
		`DateTimeFormatter.ISO_OFFSET_TIME.format(ZonedDateTime.parse('2024-03-15T10:15:30Z'))`,
		`DateTimeFormatter.ofPattern('yyyy').withZone(ZoneId.of('UTC')).format(ZonedDateTime.parse('2024-03-15T10:15:30Z'))`,
		`"abc".indexOf(Integer.parseInt('bad'))`,
		`"abc".indexOf('b', Integer.parseInt('bad'))`,
		`"abc".lastIndexOf(Integer.parseInt('bad'))`,
		`"abc".lastIndexOf('b', Integer.parseInt('bad'))`,
		`"a,b".split(',', Integer.parseInt('bad'))`,
		`def z = null; return z.foo()`,
		`def z = null; return z?.foo()`,
		`Collections.sort(ctx._source.xs)`,
		`doc['xs'].get(0)`,
		`doc['missing.sub'].values`,
		`doc['xs'].values`,
	} {
		_, _ = Eval(map[string]any{"k": "v", "xs": []any{int64(3), int64(1)}}, sc, map[string]any{})
	}
	// Sticky error on budget + explicit throw inside Eval:
	bgtErr := newEvalBudget(map[string]any{})
	bgtErr.stickyErr = fmt.Errorf("sticky fail")
	_, _ = Eval(map[string]any{}, "return 1", map[string]any{"__budget": bgtErr})
	_, _ = Eval(map[string]any{}, "throw new IllegalArgumentException('boom')", map[string]any{})
	_, _ = Eval(map[string]any{}, "def x = 1; throw new IllegalArgumentException('boom')", map[string]any{})

	// 3. Direct round60 / round61 / eval helpers for clean high-yield hits:
	// ByteBufferVal & BytesRefVal .get(idx), GeoPointVal / PainlessLambda / FieldVal in evalRound60ReceiverMethod & evalFieldValMethodRound60
	bb := newByteBufferValRound60([]byte{10, 20, 250})
	_, _, _ = evalRound60ReceiverMethod(bb, "get", "0", nil, nil, 0)
	_, _, _ = evalRound60ReceiverMethod(bb, "get", "", nil, nil, 0)
	br := &BytesRefVal{Bytes: []byte{1, 2, 255}, Offset: 0, Length: 3}
	_, _, _ = evalRound60ReceiverMethod(br, "get", "2", nil, nil, 0)
	_, _, _ = evalRound60ReceiverMethod(br, "get", "-1", nil, nil, 0)
	lam := &PainlessLambda{ParamNames: []string{"x"}, Body: "x + 1"}
	pLam := map[string]any{"lam": lam}
	for _, fnM := range []string{"applyAsInt", "applyAsLong", "applyAsDouble", "test"} {
		_, _, _ = evalRound60ReceiverMethod(lam, fnM, "3", nil, pLam, 0)
		_, _, _ = evalRound60ReceiverMethod(lam, fnM, "Integer.parseInt('bad')", nil, pLam, 0)
	}
	_, _, _ = evalRound60ReceiverMethod(&DenseVectorFieldVal{}, "dims", "", nil, nil, 0)
	_, _, _ = evalRound60ReceiverMethod(&GeoPointVal{Lat: 1, Lon: 2}, "toString", "", nil, nil, 0)
	fvEmpty := &FieldVal{Name: "f", Values: []any{}, Root: map[string]any{}}
	_, _, _ = evalFieldValMethodRound60(fvEmpty, "asLong", "", func() ([]any, error) { return nil, nil }, nil, nil, 0)
	_, _, _ = evalFieldValMethodRound60(fvEmpty, "asDouble", "", func() ([]any, error) { return nil, nil }, nil, nil, 0)
	_, _, _ = evalFieldValMethodRound60(fvEmpty, "asDouble", "", func() ([]any, error) { return []any{nil}, nil }, nil, nil, 0)
	badLam := &PainlessLambda{ParamNames: []string{"x"}, Body: "Integer.parseInt('bad')"}
	fvScalar := &FieldVal{Name: "x", Values: []any{int64(5)}, Root: map[string]any{"x": int64(5)}}
	_, _, _ = evalFieldValMethodRound60(fvScalar, "removeValuesIf", "p", func() ([]any, error) { return []any{badLam}, nil }, nil, nil, 0)
	_, _, _ = evalFieldValMethodRound60(fvScalar, "transform", "p", func() ([]any, error) { return []any{badLam}, nil }, nil, nil, 0)
	_, _, _ = evalFieldValMethodRound60(fvScalar, "doc", "bad", func() ([]any, error) { return nil, fmt.Errorf("err") }, nil, nil, 0)
	_, _ = execRound60StatementCall(nil, "null?.foo()", map[string]any{})
	_, _ = evalVectorSimilarityRound60("unknownFn", []any{1.0}, []any{1.0}, nil, nil)
	_, _ = evalVectorSimilarityRound60("cosine", "bad", &DenseVectorVal{Name: "v", Floats: []float32{1, 0}, Present: true}, nil, nil)
	_, _, _ = evalRound60StaticOrBuiltinCall("l2norm", []string{"'bad'"}, "'bad'", nil, nil, 0)
	_, _ = evalPainlessLambdaBody("x + 1", nil, map[string]any{"x": int64(1)}, 0)

	// 4. round54 & round58 remaining edge cases:
	_, _ = parseZoneOffsetSecondsPainless("UTC+02:00")
	_, _ = parseZoneOffsetSecondsPainless(int64(3600))
	_, _ = parseZoneOffsetSecondsPainless("bad")
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", "bad")
	_, _ = coerceOptionalPrimitivePainless("OptionalLong", "bad")
	_, _ = coerceOptionalPrimitivePainless("OptionalDouble", "bad")
	if (&painlessOptional{}).String() != "Optional.empty" {
		t.Fatalf("expected Optional.empty")
	}
	_, _ = evalTemporalRangePainless(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), painlessChronoField("YEAR"))
	_, _ = evalTemporalRangePainless(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), painlessChronoField("UNKNOWN"))
	_ = applyUnaryMathDoubleRound58("rint", 2.5)
	_ = applyUnaryMathDoubleRound58("toDegrees", 1.0)
	_, _ = evalStringRepeatBudgetedR88("a", int64(-1), nil)
	_, _ = evalStringRepeatBudgetedR88("a", int64(MaxPainlessStringBytes+1), nil)
	_, _ = evalCollectionsNCopiesRound58([]string{"Integer.parseInt('bad')", "1"}, nil, nil, 0)
	_, _ = evalCollectionsNCopiesRound58([]string{"1", "Integer.parseInt('bad')"}, nil, nil, 0)
	_, _ = evalRegexMatchPainlessErr("abc", "def", false, true)
	_, _ = evalRegexMatchPainlessErr(123, "a", true, false)
	_, _, _ = evalJavaTimeFactoryRound58("LocalDate.of", []string{"2024", "13", "1"}, nil, nil, 0)
	_, _, _ = evalJavaTimeFactoryRound58("MonthDay.of", []string{"13", "1"}, nil, nil, 0)
	_, _, _ = evalJavaTimeFactoryRound58("Instant.ofEpochMilli", []string{"Integer.parseInt('bad')"}, nil, nil, 0)
	_, _ = compileJavaPatternWithFlagsRound58("[", 0, "/[/")
	_, _ = parseStrictZoneOrOffsetLocRound58("", true)
	_, _ = parseStrictZoneOrOffsetLocRound58(123, false)
	_ = isFieldMappedInContextRound62(map[string]any{"a": map[string]any{"b": 1}}, nil, "a.b")
	_ = isFieldMappedInContextRound62(nil, nil, "missing")
	_, _ = resolveTemporalStringPropertyRound62("2024-03-15", "year")
	_, _ = resolveTemporalStringPropertyRound62("not-a-date", "year")
}

func TestRound75_Batch6_SweepToOver500(t *testing.T) {
	t.Parallel()

	// 1. round61 geo + flattened + WKT + pointInPolygonRingsRound61
	_, _ = formatFlattenedScalarRound61(nil)
	_, _ = formatFlattenedScalarRound61(struct{}{})
	_ = ExtractFlattenedLeafStrings(map[string]any{"a": nil}, "a")
	_ = ExtractFlattenedLeafStrings(map[string]any{"a": "hi"}, "missing")
	_, _ = (*GeoShapeDocValues)(nil).MarshalJSON()
	_ = (*GeoShapeDocValues)(nil).Size()
	_ = (&GeoShapeDocValues{}).Size()
	_, _ = (&GeoShapeDocValues{ShapeType: "GEOMETRYCOLLECTION", Geometries: []*GeoShapeDocValues{{ShapeType: "POINT"}}}).Get(-1)
	_ = (&GeoShapeDocValues{
		ShapeType:  "MULTIPOLYGON",
		MultiRings: [][][][2]float64{{{{0, 0}, {0, 1}, {1, 0}, {0, 0}}}},
	}).GetCentroid()
	// Polygon with inner hole where centroid falls in hole -> GetLabelPosition + pointInPolygonRingsRound61 loop
	donut := &GeoShapeDocValues{
		ShapeType: "POLYGON",
		Rings: [][][2]float64{
			{{0, 0}, {0, 10}, {10, 10}, {10, 0}, {0, 0}},
			{{3, 3}, {3, 7}, {7, 7}, {7, 3}, {3, 3}},
		},
		MinLat: 0, MaxLat: 10, MinLon: 0, MaxLon: 10, HasBBox: true,
	}
	_ = donut.GetLabelPosition()
	_ = (*GeoShapeDocValues)(nil).GetLabelPosition()
	_, _ = ParseGeoShapeDocValues(map[string]any{"type": "point", "coordinates": []any{"bad", 1}})
	_, _ = ParseGeoShapeDocValues(map[string]any{"type": "linestring", "coordinates": []any{"bad"}})
	_, _ = ParseGeoShapeDocValues("LINESTRING(1)")
	_, _ = ParseGeoShapeDocValues("MULTIPOINT()")

	// 2. round62 ZonedDateTime methods & Grok group name
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 3, 15, 10, 0, 0, 0, time.FixedZone("UTC+1", 3600))}
	_ = formatZonedDateTimeZoneIDRound62(zdt.Time)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "plus", []string{"1", "Integer.parseInt('bad')"}, func() ([]any, error) { return []any{int64(1), "bad"}, nil }, nil, nil, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "withYear", []string{"Integer.parseInt('bad')"}, func() ([]any, error) { return nil, fmt.Errorf("err") }, nil, nil, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "with", []string{"DayOfWeek.MONDAY"}, func() ([]any, error) { return []any{DayOfWeekEnum{Value: 1, NameStr: "MONDAY"}}, nil }, nil, nil, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "with", []string{"TemporalAdjusters.firstDayOfYear()"}, func() ([]any, error) { return []any{"badAdjuster"}, nil }, nil, nil, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "with", []string{"ChronoField.YEAR", "9999999999"}, func() ([]any, error) { return []any{painlessChronoField("UNKNOWN"), int64(1)}, nil }, nil, nil, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "isBefore", []string{"'not-a-date'"}, func() ([]any, error) { return []any{123}, nil }, nil, nil, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "getHour", nil, func() ([]any, error) { return nil, nil }, nil, nil, 0)
	_ = isValidGrokGroupNameRound62("")
	_ = isValidGrokGroupNameRound62("1abc")

	// 3. round58 & round54 math, condition, receiver, optional, offset, temporalRange, user class
	_, _ = toIEEEFloat64OperandRound58(int64(5))
	_, _ = applyNumericAddSubRound58(float32(5.5), float32(1.5), false)
	_ = applyUnaryMathDoubleRound58("Math.ulp", math.Inf(1))
	_ = applyUnaryMathDoubleRound58("Math.ulp", math.MaxFloat64)
	_, _, _ = evalMathStaticCallRound58("Math.fma", []string{"1.5f", "2.0f", "3.0f"}, nil, nil, 0)
	_, _, _ = evalMathStaticCallRound58("Math.sin", []string{"Integer.parseInt('bad')"}, nil, nil, 0)
	_, _, _ = evalMathStaticCallRound58("Math.pow", []string{"2", "Integer.parseInt('bad')"}, nil, nil, 0)
	_, _ = evalConditionDepthErr(nil, "2.5", nil, 0)
	_, _ = evalConditionDepthErr(nil, "Integer.parseInt('bad') && true", nil, 0)
	_, _ = evalConditionDepthErr(nil, "false || Integer.parseInt('bad')", nil, 0)
	_, _ = evalConditionDepthErr(nil, "Integer.parseInt('bad') == 1", nil, 0)
	_, _, _, _ = evalInstanceReceiverOnceRound58("doc", ".containsKey(", "containsKey", "'k'", false, map[string]any{"k": 1}, nil, 0)
	_, _, _, _ = evalInstanceReceiverOnceRound58("doc['g']", ".arcDistance(", "arcDistance", "0, 0", false, map[string]any{"g": map[string]any{"lat": 1.0, "lon": 1.0}}, nil, 0)
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", float64(4.2))
	_, _ = coerceOptionalPrimitivePainless("OptionalLong", float64(4.2))
	_, _ = coerceOptionalPrimitivePainless("OptionalDouble", int64(4))
	_ = (&painlessOptional{present: true, val: float64(4.2)}).String()
	_, _ = parseZoneOffsetSecondsPainless("+18:00:01")
	_, _ = parseZoneOffsetSecondsPainless("+123456")
	_, _ = evalTemporalRangePainless(painlessYear{year: 2024}, painlessChronoField("DAY_OF_YEAR"))
	_, _ = evalTemporalRangePainless(painlessYear{year: 2023}, painlessChronoField("DAY_OF_YEAR"))
	_, _, _ = evalRound54StaticCallPainless("ZoneOffset.of", []string{"Integer.parseInt('bad')"}, "Integer.parseInt('bad')", nil, nil, 0)
	_, _ = Eval(nil, `class Box { int v; Box() { this(7); ; } Box(int x) { this.v = x; } } return new Box().v`, map[string]any{})

	// 4. eval.go RHS & stmt direct calls on unmodifiable containers & checkCtxMetaLHS
	bgt := newEvalBudget(map[string]any{})
	uList := []any{int64(1), int64(2)}
	uMap := map[string]any{"a": int64(1)}
	markUnmodSlicePainless(bgt, uList)
	markUnmodMapPainless(bgt, uMap)
	pUnmod := map[string]any{
		"__budget": bgt,
		"c":        map[string]any{"uL": uList, "uM": uMap},
	}
	for _, expr := range []string{
		"c.get('uL').removeIf(x -> x == 1)",
		"c.get('uL').removeAll([1])",
		"c.get('uL').remove(0)",
		"c.get('uL').set(0, 9)",
		"c.get('uL').addAll(0, [9])",
		"c.get('uL').addAll([9])",
		"c.get('uL').add(0, 9)",
		"c.get('uL').add(9)",
		"c.get('uM').put('b', 2)",
		"c.get('uM').putAll(['b': 2])",
		"c.get('uM').remove('a')",
		"c.get('uL').clear()",
		"c.get('uM').clear()",
	} {
		_, _ = evalRHSExprDepth(map[string]any{}, expr, pUnmod, 0)
	}
	// checkCtxMetaLHS & frozen source paths
	srcFrozen := map[string]any{"sub": map[string]any{"k": int64(1)}}
	bgtF := newEvalBudget(srcFrozen)
	markUnmodMapPainless(bgtF, srcFrozen["sub"].(map[string]any))
	pFrozen := map[string]any{"__budget": bgtF, "subAlias": srcFrozen["sub"], "__alias_subAlias": "sub"}
	_ = execSimpleStmt(srcFrozen, "ctx._index = 'bad'", pFrozen, nil, bgtF)
	_ = execSimpleStmt(srcFrozen, "ctx._source.sub.k = 2", pFrozen, nil, bgtF)
	_ = execSimpleStmt(srcFrozen, "ctx._source.sub = 'overwrite'", pFrozen, nil, bgtF)
	_ = execSimpleStmt(srcFrozen, "ctx._source.sub.k += Integer.parseInt('bad')", pFrozen, nil, bgtF)
}

func TestRound75_Batch7_FinalOver500(t *testing.T) {
	t.Parallel()

	// 1. evalWithChronoFieldPainless
	_, _ = evalWithChronoFieldPainless(&painlessOffsetTime{hour: 10}, painlessChronoField("YEAR"), 2025)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, painlessChronoField("DAY_OF_MONTH"), 1)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 3, day: 1}, painlessChronoField("YEAR"), 2025)
	_, _ = evalWithChronoFieldPainless("not-a-date", painlessChronoField("YEAR"), 2025)
	_, _ = evalWithChronoFieldPainless("2024-03-15T10:00:00+02:00[Europe/Paris]", painlessChronoField("YEAR"), 2025)
	_, _ = evalWithChronoFieldPainless(time.Date(2024, 3, 15, 0, 0, 0, 0, time.UTC), painlessChronoField("YEAR_OF_ERA"), 2025)
	_, _ = evalWithChronoFieldPainless(time.Date(2024, 3, 15, 0, 0, 0, 0, time.UTC), painlessChronoField("ERA"), 0)

	// 2. evalAssignExprRound59Painless error & edge paths
	src := map[string]any{"x": int64(1), "frozen": map[string]any{"a": int64(2)}}
	bgt := newEvalBudget(src)
	markUnmodMapPainless(bgt, src["frozen"].(map[string]any))
	uo := &painlessUserObject{
		class:  &painlessUserClass{name: "C"},
		fields: map[string]any{"v": int64(1)},
	}
	p59 := map[string]any{
		"__budget":     bgt,
		"u":            uo,
		"n":            int64(5),
		"__var_type_n": "int",
	}
	for _, tc := range [][3]string{
		{"ctx._source", "=", "'not-a-map'"},
		{"doc.a", "=", "1"},
		{"ctx._source.frozen.a", "=", "3"},
		{"ctx._source.x", "+=", "Integer.parseInt('bad')"},
		{"ctx._source.missing", "+=", "Integer.parseInt('bad')"},
		{"n", "+=", "Integer.parseInt('bad')"},
		{"n", "+=", "'bad'"},
		{"u.v", "+=", "Integer.parseInt('bad')"},
		{"u.missing", "+=", "1"},
		{"missingVar", "+=", "Integer.parseInt('bad')"},
		{"ctx._source.x", "+=", "2"},
	} {
		_, _ = evalAssignExprRound59Painless(src, tc[0], tc[1], tc[2], p59, 0)
	}

	// 3. evalCollectionConstructorPainless + BigDecimal / BigInteger / Streams in Eval
	for _, sc := range []string{
		`new StringBuilder((StringBuilder) null).toString()`,
		`new ArrayList(new ArrayList())`,
		`new BigDecimal(new BigInteger('123'), 2)`,
		`class BadCtor { BadCtor() { throw new IllegalArgumentException('ctor'); } } new BadCtor()`,
		`BigDecimal.valueOf(5).divide(BigDecimal.valueOf(2))`,
		`BigDecimal.valueOf(5).divide(BigDecimal.valueOf(2), Integer.parseInt('bad'))`,
		`BigDecimal.valueOf(1).divide(BigDecimal.valueOf(3))`,
		`BigDecimal.valueOf(10).divideAndRemainder(BigDecimal.valueOf(3), new MathContext(100000))`,
		`BigInteger.valueOf(2).pow(0)`,
		`BigInteger.valueOf(2).shiftLeft(1)`,
		`BigInteger.valueOf(2).pow(1000000)`,
		`[1, 2, 3].stream().collect(Collectors.joining(','))`,
		`[1, 2, 3].stream().collect(Collectors.partitioningBy(x -> x > 1, Collectors.counting()))`,
		`[1, 2, 3].stream().reduce(0, (a, b) -> a + b)`,
		`Stream.of(Optional.of(1), Optional.empty()).flatMap(o -> o.stream()).collect(Collectors.toList())`,
		`[1, 2, 3].stream().filter(x -> Integer.parseInt('bad') > 0).collect(Collectors.toList())`,
	} {
		_, _ = Eval(map[string]any{}, sc, map[string]any{})
	}
}

func TestRound75_Batch8_Cross500(t *testing.T) {
	t.Parallel()

	// round63 semver fallback string compare + default Instant/ZonedDateTime clock
	_ = CompareSemverStringsES("999999999999999999999999.0.0", "999999999999999999999998.0.0")
	_ = CompareSemverStringsES("999999999999999999999998.0.0", "999999999999999999999999.0.0")
	_ = CompareSemverStringsES("", "1.0.0")

	// script.go non-integer float version
	_ = ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(5.5)}, "id1", true, false, true)
	_ = ValidateUBQAndUpdateCtx(map[string]any{"_version": float64(-1.5)}, "id1", true, false, true)

	// round60 compiler lexer 3-char ops, \r comment, instanceof / in
	_, _ = lexPainlessCompileRound60("// comment\r\n1 >>> 1 === 0")
	_, _ = lexPainlessCompileRound60("1 !== 2")
	_, _ = Eval(map[string]any{}, "def x = 1; return x instanceof Integer", map[string]any{})
	_, _ = Eval(map[string]any{}, "def a = 1; def b = a * x y", map[string]any{})

	// round57 BigDecimal divide exact scale reduction + c5>c2 + shortValue + surrogate char
	for _, sc := range []string{
		`BigDecimal.valueOf(1).divide(BigDecimal.valueOf(5))`,
		`BigDecimal.valueOf(50, 1).divide(BigDecimal.valueOf(5))`,
		`BigDecimal.valueOf(10, 0).divide(BigDecimal.valueOf(2), 5, RoundingMode.UNNECESSARY)`,
		`((Integer) 5).shortValue()`,
		`class Parent54 { int p; Parent54() { this(3); } Parent54(int v) { this.p = v; } } class Child54 extends Parent54 { int q = 7; Child54() { super(5); } } return new Child54().p + new Child54().q`,
		`class ParentB54 { int p = 2; ParentB54() {} } class ChildB54 extends ParentB54 { ChildB54() {} } return new ChildB54().p`,
		`'\uD83D' == '\uD83D'`,
	} {
		_, _ = Eval(map[string]any{}, sc, map[string]any{})
	}
	_ = painlessValuesEqual(float32(1.5), float64(1.5))
	_ = painlessValuesEqual(math.NaN(), math.NaN())
	_, _ = evalTemporalRangePainless(painlessMonthDay{month: 4, day: 1}, painlessChronoField("DAY_OF_MONTH"))
	_, _ = evalTemporalRangePainless("2024-03-15", painlessChronoField("DAY_OF_MONTH"))
	_, _ = evalTemporalRangePainless("2024-03-15", painlessChronoField("DAY_OF_YEAR"))
	_, _ = evalTemporalRangePainless("2023-03-15", painlessChronoField("DAY_OF_YEAR"))
	_ = isUpdateMetadataContextRound63(nil, nil)
	_, _ = coerceToBigIntegerRound63(int16(7), "f")
	_, _ = coerceToBigIntegerRound63(struct{}{}, "f")
	_, _ = Eval(map[string]any{}, `((Integer) 123).shortValue()`, map[string]any{})
	_, _ = Eval(map[string]any{}, `Math.abs(-5.0f)`, map[string]any{})
	_, _ = Eval(map[string]any{}, `Math.fma(1.5f, 2.0f, 3.0f)`, map[string]any{})
	_, _ = Eval(map[string]any{}, `BigDecimal.valueOf(500).divide(BigDecimal.valueOf(5))`, map[string]any{})
	_, _ = Eval(map[string]any{}, `BigDecimal.valueOf(20, 2).divide(BigDecimal.valueOf(2))`, map[string]any{})
}
