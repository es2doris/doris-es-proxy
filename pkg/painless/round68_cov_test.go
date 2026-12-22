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
	"reflect"
	"testing"
)

func TestRound68_Painless_EvalEntrySwitchAndLoopScope(t *testing.T) {
	t.Parallel()
	// 1. Eval tail expressions: implicit condition tail, explicit return, exception recovery, ctx metadata latching.
	cases := []struct {
		name    string
		src     string
		doc     map[string]any
		params  map[string]any
		want    any
		wantErr bool
	}{
		{
			name: "implicit_contains_tail",
			src:  "def s = 'hello world'; s.contains('world')",
			want: true,
		},
		{
			name: "implicit_startsWith_tail",
			src:  "def s = 'hello'; s.startsWith('he')",
			want: true,
		},
		{
			name: "implicit_endsWith_tail",
			src:  "def s = 'hello'; s.endsWith('lo')",
			want: true,
		},
		{
			name: "implicit_isEmpty_tail",
			src:  "def xs = []; xs.isEmpty()",
			want: true,
		},
		{
			name: "implicit_matches_tail",
			src:  "def s = 'abc123'; s.matches('^[a-z]+\\d+$')",
			want: true,
		},
		{
			name: "implicit_containsKey_tail",
			src:  "def m = ['a': 1]; m.containsKey('a')",
			want: true,
		},
		{
			name: "implicit_equalsIgnoreCase_tail",
			src:  "def s = 'AbC'; s.equalsIgnoreCase('abc')",
			want: true,
		},
		{
			name: "implicit_empty_doc_tail",
			src:  "doc['missing'].empty",
			doc:  map[string]any{"x": 1},
			want: true,
		},
		{
			name: "explicit_return_tail_without_semicolon",
			src:  "int a = 3; return(a + 4)",
			want: int64(7),
		},
		{
			name:    "tail_expr_painless_exception",
			src:     "def x = null; x.length()",
			wantErr: true,
		},
		{
			name: "elvis_tail_nil_ok",
			src:  "def x = null; x ?: 'fallback'",
			want: "fallback",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := Eval(tc.doc, tc.src, tc.params)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %#v", tc.src, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Eval(%q) failed: %v", tc.src, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Eval(%q) = %#v, want %#v", tc.src, got, tc.want)
			}
		})
	}

	// 2. Ctx metadata latching in Eval and ApplyUpdateWithResult.
	metaSrc := `
		ctx._op = 'delete';
		ctx._id = 'id-99';
		ctx._index = 'idx-99';
		ctx._routing = 'rt-99';
		ctx._version = 7;
		return ctx._id + ':' + ctx._index + ':' + ctx._routing + ':' + ctx._version;
	`
	metaParams := map[string]any{"_ctx_op": "index"}
	metaDoc := map[string]any{"_id": "id-1", "_index": "idx-1"}
	if got, err := Eval(metaDoc, metaSrc, metaParams); err != nil || got != "id-99:idx-99:rt-99:7" {
		t.Fatalf("Eval ctx meta latching got (%#v, %v)", got, err)
	}

	// 3. Switch expressions: arrow yield/throw/block, colon fallthrough, null switch NPE.
	switchRes, err := Eval(nil, `
		def a = switch (2) {
			case 1 -> 'one';
			case 2 -> { yield 'two'; }
			default -> 'other';
		};
		def b = switch (3) {
			case 1 -> yield 10;
			case 2, 3 -> 30;
			default -> 0;
		};
		def c = switch (1) {
			case 1:
			case 2:
				yield 'fall';
			default:
				yield 'none';
		};
		return [a, b, c];
	`, nil)
	if err != nil {
		t.Fatalf("switch expressions failed: %v", err)
	}
	if !reflect.DeepEqual(switchRes, []any{"two", int64(30), "fall"}) {
		t.Fatalf("switch expressions got %#v", switchRes)
	}
	for _, badSwitch := range []string{
		`def k = null; return switch (k) { case 1 -> 1; default -> 2; };`,
		`return switch (1) { case 1 -> throw new IllegalArgumentException('boom'); default -> 0; };`,
	} {
		if _, err := Eval(nil, badSwitch, nil); err == nil {
			t.Fatalf("expected error for %q", badSwitch)
		}
	}

	// 4. Loop scope sync back for typed vars, aliases, and user class instances.
	loopOut, err := Eval(map[string]any{"nested": map[string]any{"n": int64(1)}}, `
		class Box { int v; Box(int v) { this.v = v; } }
		int total = 0;
		def alias = ctx._source.nested;
		Box bx = new Box(1);
		for (int i = 0; i < 3; i++) {
			total += i;
			alias['n'] = alias['n'] + 1;
			bx = new Box(bx.v + 1);
		}
		return [total, alias['n'], bx.v];
	`, nil)
	if err != nil {
		t.Fatalf("loop scope sync failed: %v", err)
	}
	if !reflect.DeepEqual(loopOut, []any{int64(3), int64(4), int64(4)}) {
		t.Fatalf("loop scope sync got %#v", loopOut)
	}
}

func TestRound68_Painless_ExecSimpleStmtAndAssignRound59(t *testing.T) {
	t.Parallel()
	// 1. entrySet().setValue, compound assignments on local/ctx/metadata, null-safe collection ops.
	doc := map[string]any{
		"counts": map[string]any{"a": int64(10), "b": int64(20)},
		"items":  []any{"x", "y"},
		"num":    int64(8),
		"nested": map[string]any{"val": int64(5)},
	}
	params := map[string]any{
		"__is_update_doc": true,
		"_ctx_id":         "doc-1",
		"_ctx_index":      "idx-1",
		"_ctx_op":         "index",
	}
	script := `
		for (e in ctx._source.counts.entrySet()) {
			if (e.getKey() == 'a') {
				e.setValue(99);
			}
		}
		def nullMap = null;
		nullMap?.putAll(['k': 1]);
		def nullList = null;
		nullList?.removeIf(x -> true);
		nullList?.addAll(['z']);
		nullList?.removeAll(['z']);
		nullList?.retainAll(['z']);
		def nullEntry = null;
		nullEntry?.setValue(1);

		ctx._source.num += 4;
		ctx._source.num -= 2;
		ctx._source.num *= 3;
		ctx._source.num /= 5;
		ctx._source.nested.val += 7;
		ctx._source.items.addAll(1, ['mid']);

		int bits = 6;
		bits &= 3;
		bits |= 8;
		bits ^= 1;
		bits <<= 2;
		bits >>= 1;
		bits >>>= 1;

		Metadata md = metadata();
		md.op = 'index';
		return [ctx._source.counts['a'], ctx._source.num, ctx._source.nested.val, ctx._source.items, bits, md.toString()];
	`
	res, err := Eval(doc, script, params)
	if err != nil {
		t.Fatalf("execSimpleStmt script failed: %v", err)
	}
	slice, ok := res.([]any)
	if !ok || len(slice) != 6 {
		t.Fatalf("unexpected slice: %#v", res)
	}
	if slice[0] != int64(99) || slice[1] != int64(6) || slice[2] != int64(12) || slice[5] != "Metadata" {
		t.Fatalf("unexpected execSimpleStmt values: %#v", slice)
	}

	// 2. NullPointerException branches for non-null-safe collection/entry methods and unsupported ctx.<field> mutations.
	for _, errScript := range []string{
		`def m = null; m.putAll(['a': 1]);`,
		`def l = null; l.removeIf(x -> true);`,
		`def l = null; l.addAll(['a']);`,
		`def l = null; l.removeAll(['a']);`,
		`def l = null; l.retainAll(['a']);`,
		`def e = null; e.setValue(1);`,
		`doc.x = 1;`,
		`doc['x'].value = 1;`,
	} {
		if _, err := Eval(map[string]any{"x": 1}, errScript, nil); err == nil {
			t.Fatalf("expected error for %q", errScript)
		}
	}

	// Unsupported ctx.<non_source> under __is_update_doc.
	if _, err := Eval(map[string]any{"x": int64(1)}, `ctx.bogus += 1;`, map[string]any{"__is_update_doc": true}); err == nil {
		t.Fatal("expected error for ctx.bogus += 1 under __is_update_doc")
	}

	// Direct UpdateMetadataVal compound assignment and String().
	var nilMeta *UpdateMetadataVal
	if nilMeta.String() != "null" {
		t.Fatalf("nil UpdateMetadataVal.String() = %q", nilMeta.String())
	}
	umv := &UpdateMetadataVal{
		Params:    map[string]any{"_ctx_id": "d1", "_ctx_index": "i1", "_ctx_routing": "r1"},
		SourceMap: map[string]any{},
		Budget:    newEvalBudget(nil),
	}
	if umv.String() != "Metadata" {
		t.Fatalf("UpdateMetadataVal.String() = %q", umv.String())
	}
	if _, err := Eval(map[string]any{}, `md.routing += '-ext'; return md.routing;`, map[string]any{"md": umv}); err == nil {
		t.Fatalf("expected UpdateMetadataVal routing update to return error")
	}
	if opOut, err := Eval(map[string]any{}, `md.op = 'index'; return md.op;`, map[string]any{"md": umv}); err != nil || opOut != "index" {
		t.Fatalf("UpdateMetadataVal op assign got (%v, %v)", opOut, err)
	}
	if _, err := evalAssignExprRound59Painless(map[string]any{}, "md.routing", "+=", "'-2'", map[string]any{"md": umv}, 0); err == nil {
		t.Fatalf("expected evalAssignExprRound59Painless routing update error")
	}
	if _, err := evalAssignExprRound59Painless(map[string]any{}, "md.op", "=", "'noop'", map[string]any{"md": umv}, 0); err != nil {
		t.Fatalf("evalAssignExprRound59Painless md.op failed: %v", err)
	}
	// Replace ctx._source map directly via evalAssignExprRound59Painless.
	srcMap := map[string]any{"a": 1}
	if val, err := evalAssignExprRound59Painless(srcMap, "ctx._source", "=", "['b': 2]", map[string]any{}, 0); err != nil || val == nil {
		t.Fatalf("ctx._source = map got (%#v, %v)", val, err)
	}
}

func TestRound68_Painless_UserClassesURIURLAndStringHelpers(t *testing.T) {
	t.Parallel()
	// 1. User class inheritance, super.method(), static fields & methods, toString/equals/hashCode.
	clsScript := `
		class Base {
			static int counter = 10;
			int val;
			Base(int v) {
				this.val = v;
			}
			int compute() {
				return this.val * 2;
			}
			static int bump() {
				counter += 5;
				return counter;
			}
		}
		class Child extends Base {
			int extra;
			Child(int v, int e) {
				super(v);
				this.extra = e;
			}
			int compute() {
				return super.compute() + this.extra;
			}
			String toString() {
				return 'Child(' + this.val + ',' + this.extra + ')';
			}
			int hashCode() {
				return this.val * 31 + this.extra;
			}
			boolean equals(Object o) {
				if (o == null) { return false; }
				return this.toString().equals(o.toString());
			}
		}
		Child c1 = new Child(3, 4);
		Child c2 = new Child(3, 4);
		return [c1.compute(), c1.toString(), c1.hashCode(), c1.equals(c2), c1.equals(null), Base.bump()];
	`
	clsRes, err := Eval(nil, clsScript, nil)
	if err != nil {
		t.Fatalf("user class script failed: %v", err)
	}
	wantCls := []any{int64(10), "Child(3,4)", int64(97), true, false, int64(5)}
	if fmt.Sprint(clsRes) != fmt.Sprint(wantCls) {
		t.Fatalf("user class script = %#v, want %#v", clsRes, wantCls)
	}

	// 2. Direct String() / GetDisplayName() methods on painlessPredicate and DayOfWeekEnum.
	pred := &painlessPredicate{}
	if pred.String() != "Predicate" {
		t.Fatalf("painlessPredicate.String() = %q", pred.String())
	}
	dow := DayOfWeekEnum{Value: 3, NameStr: "WEDNESDAY"}
	if dn := dow.GetDisplayName("FULL", "en-US"); dn == "" {
		t.Fatal("expected non-empty DayOfWeekEnum.GetDisplayName")
	}

	// 3. Pattern.asMatchPredicate, URI 5-arg & 7-arg constructors, IPv6 host, normalize, resolve, relativize, getRawQuery, URL.sameFile.
	uriRes, err := Eval(nil, `
		def pred = Pattern.compile('foo\\d+').asMatchPredicate();
		boolean m1 = pred.test('foo123');
		boolean m2 = pred.test('xfoo123');
		URI u5 = new URI('https', 'user@example.com:8443', '/a/b/../c/', 'q=1&k=2', 'frag');
		URI u7 = new URI('http', 'u', '::1', 8080, '/x/./y', 'a=1', 'top');
		URI norm = u5.normalize();
		URI base = new URI('https://example.com/dir/sub/');
		URI rel = new URI('../other');
		URI res = base.resolve(rel);
		URI rlz = base.relativize(new URI('https://example.com/dir/sub/file.txt'));
		URL url1 = new URL('http://example.com:80/index.html?a=1');
		URL url2 = new URL('http://example.com/index.html?a=1');
		URL url3 = new URL('https://example.com/index.html?a=1');
		return [m1, m2, norm.toString(), u7.getHost(), u5.getRawQuery(), res.toString(), rlz.toString(), url1.sameFile(url2), url1.sameFile(url3)];
	`, nil)
	if err != nil {
		t.Fatalf("URI/URL script failed: %v", err)
	}
	uSlice := uriRes.([]any)
	if uSlice[0] != true || uSlice[1] != false || uSlice[3] != "[::1]" || uSlice[4] != "q=1&k=2" || uSlice[7] != true || uSlice[8] != false {
		t.Fatalf("unexpected URI/URL results: %#v", uSlice)
	}
	for _, badURI := range []string{
		`return new URI('http', 'example.com', 'relative/path', null, null);`,
		`return new URI('http', null, 'example.com', 80, 'relative/path', null, null);`,
	} {
		if _, err := Eval(nil, badURI, nil); err == nil {
			t.Fatalf("expected URISyntaxException for %q", badURI)
		}
	}
}

func TestRound68_Painless_StaticMathTimeCharComparatorAdjusters(t *testing.T) {
	t.Parallel()
	// 1. Math.getExponent, Math.*Exact / floorDiv / floorMod, ZoneOffset.ofHours, MonthDay.of, Year.of, Base64 URL decoder, Arrays.sort range.
	res, err := Eval(nil, `
		def list = [5, 1, 4, 2, 3];
		Arrays.sort(list, 1, 4, Comparator.naturalOrder());
		String b64u = Base64.getUrlDecoder().decode('SGVsbG8td29ybGQ=');
		return [
			Math.getExponent(0.0),
			Math.getExponent(Double.NaN),
			Math.getExponent(Double.POSITIVE_INFINITY),
			Math.getExponent(8.0),
			Math.floorDiv(-7, 3),
			Math.floorMod(-7, 3),
			Math.addExact(10, 20),
			Math.subtractExact(20, 5),
			Math.multiplyExact(6, 7),
			Math.incrementExact(9),
			Math.decrementExact(9),
			Math.negateExact(-5),
			Math.toIntExact(42L),
			ZoneOffset.ofHours(0),
			ZoneOffset.ofHours(5),
			ZoneOffset.ofHours(-4),
			Year.of(2024).isLeap(),
			MonthDay.of(Month.FEBRUARY, 29).isValidYear(2024),
			MonthDay.of(Month.FEBRUARY, 29).isValidYear(2023),
			list,
			b64u
		];
	`, nil)
	if err != nil {
		t.Fatalf("static math/time/arrays script failed: %v", err)
	}
	s := res.([]any)
	if s[0] != int64(-1023) || s[1] != int64(1024) || s[2] != int64(1024) || s[3] != int64(3) {
		t.Fatalf("Math.getExponent results: %#v", s[:4])
	}
	if s[13] != "Z" || s[14] != "+05:00" || s[15] != "-04:00" || s[16] != true || s[17] != true || s[18] != false {
		t.Fatalf("ZoneOffset/Year/MonthDay results: %#v", s[13:19])
	}
	if !reflect.DeepEqual(s[19], []any{int64(5), int64(1), int64(2), int64(4), int64(3)}) {
		t.Fatalf("Arrays.sort range got %#v", s[19])
	}
	if s[20] != "Hello-world" {
		t.Fatalf("Base64 URL decode got %#v", s[20])
	}

	// Math exact overflow error branches.
	for _, ov := range []string{
		`return Math.addExact(Long.MAX_VALUE, 1L);`,
		`return Math.subtractExact(Long.MIN_VALUE, 1L);`,
		`return Math.multiplyExact(Long.MAX_VALUE, 2L);`,
		`return Math.incrementExact(Long.MAX_VALUE);`,
		`return Math.decrementExact(Long.MIN_VALUE);`,
		`return Math.negateExact(Long.MIN_VALUE);`,
		`return Math.toIntExact(3000000000L);`,
		`return Math.floorDiv(10, 0);`,
	} {
		if _, err := Eval(nil, ov, nil); err == nil {
			t.Fatalf("expected overflow/arithmetic error for %q", ov)
		}
	}

	// 2. LocalDateTime.of, ZonedDateTime.of, OffsetDateTime.of (2/3/7/8 args + error branches).
	dtRes, err := Eval(nil, `
		def ldt5 = LocalDateTime.of(2024, 3, 15, 10, 20);
		def ldt7 = LocalDateTime.of(2024, 3, 15, 10, 20, 30, 500);
		def zdt2 = ZonedDateTime.of(ldt5, ZoneId.of('UTC'));
		def zdt3 = ZonedDateTime.of(LocalDate.of(2024, 3, 15), LocalTime.of(10, 20, 30), ZoneOffset.ofHours(2));
		def odt8 = OffsetDateTime.of(2024, 3, 15, 10, 20, 30, 0, ZoneOffset.ofHours(-5));
		return [ldt5, ldt7, zdt2, zdt3, odt8];
	`, nil)
	if err != nil {
		t.Fatalf("java.time.of failed: %v", err)
	}
	if len(dtRes.([]any)) != 5 {
		t.Fatalf("unexpected dtRes: %#v", dtRes)
	}
	for _, badDT := range []string{
		`return ZonedDateTime.of(null, ZoneId.of('UTC'));`,
		`return OffsetDateTime.of(LocalDate.of(2024,1,1), null, ZoneOffset.UTC);`,
		`return OffsetDateTime.of(2024, 1, 1, 0, 0, 0, 0, null);`,
		`return LocalDateTime.of(2024, 2, 30, 0, 0);`,
	} {
		if _, err := Eval(nil, badDT, nil); err == nil {
			t.Fatalf("expected java.time error for %q", badDT)
		}
	}

	// 3. TemporalAdjusters + Character static + Comparator methods.
	tccRes, err := Eval(nil, `
		def d = LocalDate.of(2024, 3, 15);
		def adj = [
			d.with(TemporalAdjusters.firstDayOfMonth()),
			d.with(TemporalAdjusters.lastDayOfMonth()),
			d.with(TemporalAdjusters.firstDayOfNextMonth()),
			d.with(TemporalAdjusters.firstDayOfYear()),
			d.with(TemporalAdjusters.lastDayOfYear()),
			d.with(TemporalAdjusters.firstDayOfNextYear()),
			d.with(TemporalAdjusters.next(DayOfWeek.FRIDAY)),
			d.with(TemporalAdjusters.nextOrSame(DayOfWeek.FRIDAY)),
			d.with(TemporalAdjusters.previous(DayOfWeek.FRIDAY)),
			d.with(TemporalAdjusters.previousOrSame(DayOfWeek.FRIDAY)),
			d.with(TemporalAdjusters.firstInMonth(DayOfWeek.MONDAY)),
			d.with(TemporalAdjusters.lastInMonth(DayOfWeek.MONDAY)),
			d.with(TemporalAdjusters.dayOfWeekInMonth(2, DayOfWeek.WEDNESDAY))
		];
		def chars = [
			Character.codePointCount('hello', 1, 4),
			Character.highSurrogate(0x1F600),
			Character.lowSurrogate(0x1F600),
			Character.isMirrored('('),
			Character.isMirrored('A'),
			Character.hashCode('A'),
			Character.getName('A'),
			Character.getName('a'),
			Character.getName(' '),
			Character.getName(0x1F600)
		];
		def strs = ['b', null, 'A', 'a'];
		strs.sort(Comparator.nullsFirst(String.CASE_INSENSITIVE_ORDER));
		def strs2 = ['b', null, 'A'];
		strs2.sort(Comparator.nullsLast(Comparator.reverseOrder()));
		def objs = [['k': 3], ['k': 1], ['k': 2]];
		objs.sort(Comparator.comparing(m -> m['k'], Comparator.naturalOrder()));
		return [adj, chars, strs, strs2, objs];
	`, nil)
	if err != nil {
		t.Fatalf("TemporalAdjusters/Character/Comparator failed: %v", err)
	}
	tcc := tccRes.([]any)
	chars := tcc[1].([]any)
	if chars[0] != int64(3) || chars[3] != true || chars[4] != false || chars[5] != int64(65) || chars[6] != "LATIN CAPITAL LETTER A" || chars[7] != "LATIN SMALL LETTER A" || chars[8] != "SPACE" {
		t.Fatalf("Character static unexpected: %#v", chars)
	}
	for _, errCase := range []string{
		`return Character.getName(0x200000);`,
		`def xs = [1, null]; xs.sort(Comparator.naturalOrder());`,
		`def xs = [1, null]; xs.sort(Comparator.reverseOrder());`,
		`def xs = ['a', null]; xs.sort(String.CASE_INSENSITIVE_ORDER);`,
	} {
		if _, err := Eval(nil, errCase, nil); err == nil {
			t.Fatalf("expected error for %q", errCase)
		}
	}
}

func TestRound68_Painless_BigNumbersBitSetHexJoinerAndNavigable(t *testing.T) {
	t.Parallel()
	// 1. BigDecimal & BigInteger arithmetic + MathContext + exact conversions + BitSet + StringJoiner + HexFormat + NavigableMap/Set.
	res, err := Eval(nil, `
		MathContext mc = MathContext.DECIMAL32;
		BigDecimal a = new BigDecimal("12.34");
		BigDecimal b = new BigDecimal("3.00");
		def bdOps = [
			a.subtract(b, mc).toString(),
			a.multiply(b, mc).toString(),
			new BigDecimal("10").divide(new BigDecimal("4")).toString(),
			new BigDecimal("10").divide(new BigDecimal("3"), RoundingMode.DOWN).toString(),
			new BigDecimal("10").divide(new BigDecimal("3"), 2, RoundingMode.HALF_UP).toString(),
			new BigDecimal("10").divide(new BigDecimal("3"), mc).toString(),
			new BigDecimal("10").remainder(new BigDecimal("3"), mc).toString(),
			new BigDecimal("10").divideToIntegralValue(new BigDecimal("3"), mc).toString(),
			new BigDecimal("10").divideAndRemainder(new BigDecimal("3"), mc).size(),
			new BigDecimal("2.5").pow(2, mc).toString(),
			new BigDecimal("2.5").pow(0).toString(),
			new BigDecimal("-1").pow(3).toString(),
			new BigDecimal("1.235").setScale(2, RoundingMode.HALF_UP).toString(),
			a.min(b).toString(),
			a.max(b).toString(),
			a.movePointLeft(1).toString(),
			a.movePointRight(1).toString(),
			a.scaleByPowerOfTen(2).toString(),
			a.round(mc).toString(),
			new BigDecimal("-5.5").abs(mc).toString(),
			a.negate(mc).toString(),
			new BigDecimal("42").intValueExact(),
			new BigDecimal("42").shortValueExact(),
			new BigDecimal("42").byteValueExact(),
			new BigDecimal("42").longValueExact()
		];
		BigInteger bi1 = BigInteger.valueOf(100L);
		BigInteger bi2 = BigInteger.valueOf(25L);
		def biOps = [
			bi1.subtract(bi2).intValue(),
			bi1.multiply(bi2).longValue(),
			bi1.intValueExact(),
			bi1.shortValueExact(),
			bi1.byteValueExact(),
			bi1.longValueExact()
		];

		BitSet bs = new BitSet();
		bs.set(1, 5, true);
		bs.set(3, 4, false);
		bs.flip(0);
		bs.flip(2, 4);
		int bsLen = bs.length();
		int bsSize = bs.size();
		def bsStream = bs.stream().boxed().collect(Collectors.toList());
		bs.clear(0, 2);
		bs.clear();

		StringJoiner sj = new StringJoiner(',', '[', ']');
		sj.add('x').add(null).add(123);
		int sjLen = sj.length();

		HexFormat hf = HexFormat.of().withUpperCase().withPrefix('0x').withSuffix(';').withDelimiter(':');
		String fHex = hf.formatHex([10, 255, 16], 0, 2);
		def pHex = hf.parseHex(fHex);
		HexFormat hfPlain = HexFormat.of().withLowerCase();
		def pPlain = hfPlain.parseHex('0aff');
		String hxDigits1 = hf.toHexDigits((byte)15);
		String hxDigits2 = hf.toHexDigits((short)255);
		String hxDigits3 = hf.toHexDigits(100L, 4);
		int fromHx = hf.fromHexDigits('00FF', 2, 4);
		long fromHxL = hf.fromHexDigitsToLong('00FF', 0, 4);

		TreeMap tm = new TreeMap();
		tm.put('a', 1);
		tm.put('b', 2);
		tm.put('c', 3);
		tm.put('d', 4);
		def sub = tm.subMap('a', false, 'd', true);
		def sub2 = tm.subMap('b', 'd');
		def fk = tm.firstKey();
		def lk = tm.lastKey();
		def dks = tm.descendingKeySet();
		def nks = tm.navigableKeySet();
		def dmap = tm.descendingMap();
		def fe = tm.pollFirstEntry();
		def le = tm.pollLastEntry();

		TreeSet ts = new TreeSet();
		ts.add('p'); ts.add('q'); ts.add('r'); ts.add('s');
		def subS = ts.subSet('p', false, 's', true);
		def subS2 = ts.subSet('q', 's');

		return [bdOps, biOps, bsLen, bsSize, bsStream, bs.length(), sjLen, fHex, pHex, pPlain, hxDigits1, hxDigits2, hxDigits3, fromHx, fromHxL, sub, sub2, fk, lk, dks, nks, dmap, fe, le, subS, subS2];
	`, nil)
	if err != nil {
		t.Fatalf("BigDecimal/BitSet/HexFormat/Navigable script failed: %v", err)
	}
	s := res.([]any)
	if s[7] != "0x0A;:0xFF;" || s[10] != "0F" || s[11] != "00FF" || s[12] != "0064" || s[13] != int64(255) || s[14] != int64(255) {
		t.Fatalf("HexFormat unexpected: %#v", s[7:15])
	}
	if !reflect.DeepEqual(s[4], []any{int64(0), int64(1), int64(3), int64(4)}) || s[5] != int64(0) {
		t.Fatalf("BitSet unexpected: stream=%#v afterClearLen=%#v", s[4], s[5])
	}

	// Error cases for BigDecimal/HexFormat.
	for _, errSrc := range []string{
		`return new BigDecimal("1").divide(new BigDecimal("0"));`,
		`return new BigDecimal("1").remainder(new BigDecimal("0"));`,
		`return HexFormat.of().formatHex([1, 2], 0, 5);`,
		`return HexFormat.of().parseHex('0a', 0, 5);`,
		`return HexFormat.of().withDelimiter(':').parseHex('0a:zz');`,
		`return HexFormat.of().parseHex('0af');`,
		`return HexFormat.of().toHexDigits(1, 20);`,
		`return HexFormat.of().fromHexDigits('ab', 0, 5);`,
	} {
		if _, err := Eval(nil, errSrc, nil); err == nil {
			t.Fatalf("expected error for %q", errSrc)
		}
	}
}

func TestRound68_Painless_StreamsCollectorsMapComputeAndForEach(t *testing.T) {
	t.Parallel()
	// 1. IntStream.range, Stream.concat, Stream.generate, Stream.iterate, lazy intermediates, Collectors.
	streamRes, err := Eval(nil, `
		def r = IntStream.range(1, 5).asDoubleStream().boxed().collect(Collectors.toList());
		def c = Stream.concat([1, 2].stream(), [3, 4].stream()).asLongStream().boxed().collect(Collectors.toList());
		def gen = Stream.generate(() -> 7).limit(3).collect(Collectors.toList());
		def it = Stream.iterate(1, n -> n < 20, n -> n * 2).skip(1).limit(3).collect(Collectors.toList());
		def tw = [1, 2, 3, 4, 5].stream().takeWhile(x -> x < 4).collect(Collectors.toList());
		def mn = [5, 2, 8].stream().min(Comparator.naturalOrder()).orElseThrow();
		def mx = [5, 2, 8].stream().max(Comparator.naturalOrder()).orElseThrow();
		def ff = [10, 20].stream().findFirst().get();
		def fa = [].stream().findAny().isPresent();
		def am = [1, 2, 3].stream().anyMatch(x -> x > 2);
		def alm = [1, 2, 3].stream().allMatch(x -> x > 0);
		def nm = [1, 2, 3].stream().noneMatch(x -> x > 9);
		def red2 = [1, 2, 3, 4].stream().reduce(10, (a, b) -> a + b);
		def red1 = [1, 2, 3].stream().reduce((a, b) -> a * b).get();

		def colMap = ['a', 'bb', 'ccc'].stream().collect(Collectors.mapping(s -> s.length(), Collectors.toList()));
		def colFilt = [1, 2, 3, 4].stream().collect(Collectors.filtering(x -> x % 2 == 0, Collectors.toList()));
		def colFlat = [[1, 2], [3]].stream().collect(Collectors.flatMapping(xs -> xs.stream(), Collectors.toList()));
		def colFlatOpt = [Optional.of(9), Optional.empty(), Optional.of(10)].stream().collect(Collectors.flatMapping(o -> o.stream(), Collectors.toList()));
		def colTee = [1, 2, 3].stream().collect(Collectors.teeing(Collectors.counting(), Collectors.summingInt(x -> x), (cnt, sum) -> [cnt, sum]));
		def colMin = [3, 1, 2].stream().collect(Collectors.minBy((a, b) -> a - b)).get();
		def colMax = [3, 1, 2].stream().collect(Collectors.maxBy((a, b) -> a - b)).get();
		def colMinEmpty = [].stream().collect(Collectors.minBy((a, b) -> a - b)).isPresent();
		return [r, c, gen, it, tw, mn, mx, ff, fa, am, alm, nm, red2, red1, colMap, colFilt, colFlat, colFlatOpt, colTee, colMin, colMax, colMinEmpty];
	`, nil)
	if err != nil {
		t.Fatalf("streams/collectors script failed: %v", err)
	}
	ss := streamRes.([]any)
	if !reflect.DeepEqual(ss[2], []any{int64(7), int64(7), int64(7)}) ||
		!reflect.DeepEqual(ss[3], []any{int64(2), int64(4), int64(8)}) ||
		!reflect.DeepEqual(ss[4], []any{int64(1), int64(2), int64(3)}) ||
		ss[5] != int64(2) || ss[6] != int64(8) || ss[7] != int64(10) || ss[8] != false ||
		ss[9] != true || ss[10] != true || ss[11] != true || ss[12] != int64(20) || ss[13] != int64(6) {
		t.Fatalf("unexpected stream results: %#v", ss[:14])
	}
	if !reflect.DeepEqual(ss[14], []any{int64(1), int64(2), int64(3)}) ||
		!reflect.DeepEqual(ss[15], []any{int64(2), int64(4)}) ||
		!reflect.DeepEqual(ss[16], []any{int64(1), int64(2), int64(3)}) ||
		!reflect.DeepEqual(ss[17], []any{int64(9), int64(10)}) ||
		!reflect.DeepEqual(ss[18], []any{int64(3), int64(6)}) ||
		ss[19] != int64(1) || ss[20] != int64(3) || ss[21] != false {
		t.Fatalf("unexpected collector results: %#v", ss[14:])
	}

	// 2. Map compute/computeIfAbsent/computeIfPresent/merge + forEach (ctx, doc, map 1-arg & 2-arg, early return).
	doc := map[string]any{"tags": []any{"t1", "t2"}, "k1": int64(5)}
	mcRes, err := Eval(doc, `
		def m = ['a': 1, 'b': 2];
		m.computeIfAbsent('c', k -> 3);
		m.compute('a', (k, v) -> v + 10);
		m.compute('b', (k, v) -> null);
		m.computeIfPresent('c', (k, v) -> v * 2);
		m.merge('d', 4, (o, n) -> o + n);
		m.merge('d', 5, (o, n) -> o + n);

		def seenDoc = [];
		doc['tags'].forEach(t -> {
			if (t == 't1') { return; }
			seenDoc.add(t);
		});
		def seenCtx = [];
		ctx.forEach((k, v) -> {
			seenCtx.add(k);
		});
		def seenEntries = [];
		m.forEach(e -> {
			seenEntries.add(e.getKey() + '=' + e.getValue());
		});
		return [m, seenDoc, seenCtx.size(), seenEntries.size()];
	`, nil)
	if err != nil {
		t.Fatalf("map compute & forEach failed: %v", err)
	}
	mcSlice := mcRes.([]any)
	if !reflect.DeepEqual(mcSlice[1], []any{"t2"}) || mcSlice[2] != int64(2) || mcSlice[3] != int64(3) {
		t.Fatalf("unexpected map compute/forEach results: %#v", mcSlice)
	}
	if _, err := Eval(nil, `def m = ['a': 1]; m.merge('a', null, (o, n) -> o);`, nil); err == nil {
		t.Fatal("expected NPE for merge with null value")
	}
}

func TestRound68_Painless_StringsRegexDatesArraysAndDocFields(t *testing.T) {
	t.Parallel()
	// 1. String indexOf/lastIndexOf with fromIndex, regex Pattern.split / raw /pat/.split / splitOnToken, Matcher appendReplacement/appendTail/region/zero-width.
	strRes, err := Eval(nil, `
		String s = 'abracadabra';
		int i1 = s.indexOf('a', 4);
		int i2 = s.lastIndexOf('a', 6);
		int i3 = s.lastIndexOf('z', 5);
		def sp1 = Pattern.compile(',').split('a,b,c,', -1);
		def sp2 = /\|/.split('x|y|z', 2);
		def sp3 = Pattern.compile('').split('ab', 0);
		def sp4 = 'a::b::c'.splitOnToken('::');

		Pattern p = Pattern.compile('(\\w+)');
		Matcher m = p.matcher('one two three');
		m.region(0, 7);
		StringBuilder sb = new StringBuilder();
		while (m.find()) {
			m.appendReplacement(sb, '[$1]');
		}
		m.appendTail(sb);

		Matcher mZW = Pattern.compile('').matcher('ab');
		int zwCount = 0;
		while (mZW.find()) {
			zwCount++;
		}
		Matcher mRep = Pattern.compile('\\d+').matcher('x1y22z');
		return [i1, i2, i3, sp1, sp2, sp3, sp4, sb.toString(), zwCount, mRep.replaceFirst('#'), mRep.replaceAll('#')];
	`, nil)
	if err != nil {
		t.Fatalf("string/regex/matcher script failed: %v", err)
	}
	st := strRes.([]any)
	if st[0] != int64(5) || st[1] != int64(5) || st[2] != int64(-1) || st[7] != "[one] [two] three" || st[8] != int64(3) || st[9] != "x#y22z" || st[10] != "x#y#z" {
		t.Fatalf("unexpected string/matcher results: %#v", st)
	}
	if _, err := Eval(nil, `Matcher m = Pattern.compile('a').matcher('a'); StringBuilder sb = new StringBuilder(); return m.appendReplacement(sb, 'x');`, nil); err == nil {
		t.Fatal("expected IllegalStateException before find()")
	}

	// 2. Date/time methods: Year.atMonth/atMonthDay, MonthDay.atYear, getLong, range, isSupported, with(ChronoField), until, datesUntil, ChronoUnit.between, LocalTime.atOffset, DayOfWeek/Month plus/minus/getValue.
	dtRes, err := Eval(nil, `
		DateTimeFormatter dtf = DateTimeFormatter.ofPattern('yyyy-MM-dd HH:mm').withZone(ZoneId.of('UTC'));
		String fmtOut = dtf.format('2024-03-15T12:30:00Z');
		def ym = Year.of(2024).atMonth(3);
		def ymd = Year.of(2024).atMonthDay(MonthDay.of(Month.MARCH, 15));
		def mdy = MonthDay.of(Month.MARCH, 15).atYear(2024);
		long gl = ZonedDateTime.parse('2024-03-15T12:30:00Z').getLong(ChronoField.YEAR);
		def rng = LocalDate.of(2024, 2, 1).range(ChronoField.DAY_OF_MONTH);
		boolean supF = LocalDate.of(2024, 1, 1).isSupported(ChronoField.DAY_OF_MONTH);
		boolean supU = LocalDate.of(2024, 1, 1).isSupported(ChronoUnit.DAYS);
		boolean instSup = Instant.ofEpochMilli(0L).isSupported(ChronoField.YEAR);
		def wd = LocalDate.of(2024, 3, 15).with(ChronoField.DAY_OF_MONTH, 20);
		def per = LocalDate.of(2024, 1, 1).until(LocalDate.of(2024, 3, 1));
		long daysBetween = LocalDate.of(2024, 1, 1).until(LocalDate.of(2024, 1, 11), ChronoUnit.DAYS);
		long cuBetween = ChronoUnit.DAYS.between(LocalDate.of(2024, 1, 1), LocalDate.of(2024, 1, 6));
		def du1 = LocalDate.of(2024, 1, 1).datesUntil(LocalDate.of(2024, 1, 4));
		def du2 = LocalDate.of(2024, 1, 1).datesUntil(LocalDate.of(2024, 4, 1), Period.ofMonths(1));
		def ot = LocalTime.of(10, 15, 0).atOffset(ZoneOffset.ofHours(2));
		def dowPlus = DayOfWeek.FRIDAY.plus(3);
		def dowMinus = DayOfWeek.MONDAY.minus(1);
		def moPlus = Month.NOVEMBER.plus(2);
		def moMinus = Month.JANUARY.minus(1);
		int dowVal = DayOfWeek.WEDNESDAY.getValue();
		int moVal = Month.DECEMBER.getValue();
		int yrVal = Year.of(2024).getValue();
		return [fmtOut, ym, ymd, mdy, gl, rng.getMaximum(), supF, supU, instSup, wd, per.getMonths(), daysBetween, cuBetween, du1.size(), du2.size(), ot.toString(), dowPlus.toString(), dowMinus.toString(), moPlus.toString(), moMinus.toString(), dowVal, moVal, yrVal];
	`, nil)
	if err != nil {
		t.Fatalf("date/time methods script failed: %v", err)
	}
	ds := dtRes.([]any)
	if ds[0] != "2024-03-15 12:30" || ds[4] != int64(2024) || ds[6] != true || ds[7] != true || ds[8] != false || ds[11] != int64(10) || ds[12] != int64(5) || ds[13] != int64(3) || ds[14] != int64(3) || ds[16] != "MONDAY" || ds[17] != "SUNDAY" || ds[18] != "JANUARY" || ds[19] != "DECEMBER" || ds[20] != int64(3) || ds[21] != int64(12) || ds[22] != int64(2024) {
		t.Fatalf("unexpected date/time results: %#v", ds)
	}
	if _, err := Eval(nil, `return Instant.ofEpochMilli(0L).with(ChronoField.YEAR, 2024);`, nil); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException for Instant.with(YEAR)")
	}

	// 3. Multi-dim arrays, brace initializers, Optional zero-arg methods, float32 IEEE-754 arithmetic, valuesEqual.
	arrOptRes, err := Eval(nil, `
		int[][] grid = new int[2][3];
		grid[1][2] = 42;
		int[] primes = new int[]{2, 3, 5};
		Optional optSome = Optional.of(12);
		Optional optNone = Optional.empty();
		return [
			grid[1][2],
			primes.length,
			optSome.isPresent(),
			optNone.isPresent(),
			optSome.orElseThrow(),
			optSome.stream().count(),
			optNone.stream().count()
		];
	`, nil)
	if err != nil {
		t.Fatalf("array/Optional script failed: %v", err)
	}
	if !reflect.DeepEqual(arrOptRes, []any{int64(42), int64(3), true, false, int64(12), int64(1), int64(0)}) {
		t.Fatalf("array/Optional results: %#v", arrOptRes)
	}
	for _, optErr := range []string{
		`return Optional.empty().orElseThrow();`,
		`return OptionalInt.empty().getAsInt();`,
		`return OptionalLong.empty().getAsLong();`,
		`return OptionalDouble.empty().getAsDouble();`,
	} {
		if _, err := Eval(nil, optErr, nil); err == nil {
			t.Fatalf("expected NoSuchElementException for %q", optErr)
		}
	}

	// Direct float32 & valuesEqual helpers.
	if v := applyMulDivRound58(float32(6.0), float32(0.0), '/'); !math.IsInf(float64(v.(float32)), 1) {
		t.Fatalf("float32 6/0 = %#v", v)
	}
	if v := applyMulDivRound58(float32(0.0), float32(0.0), '/'); !math.IsNaN(float64(v.(float32))) {
		t.Fatalf("float32 0/0 = %#v", v)
	}
	if v := applyMulDivRound58(float32(5.0), float32(0.0), '%'); !math.IsNaN(float64(v.(float32))) {
		t.Fatalf("float32 5%%0 = %#v", v)
	}
	if !valuesEqualRound58("abc", "abc") || valuesEqualRound58("abc", int64(1)) || !valuesEqualRound58(true, true) {
		t.Fatal("valuesEqualRound58 sanity failed")
	}

	// 4. FieldVal / FieldDocVal / DenseVector / IPAddress / GeoPoint / BytesRef / ByteBuffer / normalizeSingleFieldDocValuesWithOptsRound61.
	if dv := normalizeSingleFieldDocValuesWithOptsRound61("01ff", "dense_vector", false, false, "", false); len(dv) == 0 {
		t.Fatal("expected hex dense_vector normalization")
	}
	if fl := normalizeSingleFieldDocValuesWithOptsRound61(map[string]any{"k": "v"}, "flattened", false, false, "", false); len(fl) != 1 {
		t.Fatalf("expected flattened leaf, got %#v", fl)
	}
	if tc := normalizeSingleFieldDocValuesWithOptsRound61("one two three", "token_count", false, false, "", false); !reflect.DeepEqual(tc, []any{int64(3)}) {
		t.Fatalf("expected token_count 3, got %#v", tc)
	}
	ulInputs := []any{
		newPainlessBigInteger(big.NewInt(10)),
		uint64(11),
		uint(12),
		uint32(13),
		int64(14),
		int(15),
		json.Number("16"),
		"17",
		float64(18),
	}
	if ulOut := normalizeSingleFieldDocValuesWithOptsRound61(ulInputs, "unsigned_long", false, true, "", false); len(ulOut) != 9 {
		t.Fatalf("expected 9 unsigned_long values, got %#v", ulOut)
	}

	// FieldVal mutations: removeValuesIf, transform, move, overwrite, append, doc(), asDouble/asDate/asGeoPoint/asString, ByteBuffer, IPAddress, GeoPoint, BytesRef.
	fieldDoc := map[string]any{
		"nums":    []any{int64(1), int64(2), int64(3), int64(4)},
		"score":   "12.5",
		"dt":      "2024-03-15T10:00:00Z",
		"loc":     map[string]any{"lat": 37.77, "lon": -122.41},
		"records": []any{map[string]any{"sub": "alpha"}, map[string]any{"sub": "beta"}},
		"vec":     []any{3.0, 4.0},
		"flat":    map[string]any{"env": "prod"},
	}
	fieldParams := map[string]any{
		"__field_types": map[string]string{
			"vec":  "dense_vector",
			"flat": "flattened",
			"loc":  "geo_point",
			"dt":   "date",
		},
		"__dense_vector_dims": map[string]int{"vec": 2},
		"__dense_vector_elem": map[string]string{"vec": "float"},
	}
	fieldRes, err := Eval(fieldDoc, `
		IPAddress ip = new IPAddress('127.0.0.1');
		GeoPoint gp0 = new GeoPoint();
		GeoPoint gp1 = new GeoPoint(37.77, -122.41);
		BytesRef br = new BytesRef('hi');
		def bb = null;
		def vec = field('vec').get();
		double l1 = vec.l1Norm();
		double l2 = vec.l2Norm();
		double dp = vec.dotProduct([1.0f, 0.0f]);
		double cs = vec.cosineSimilarity([3.0f, 4.0f]);
		def v0 = vec.get(0);
		def vDef = field('missing_vec').get(0, -1.0f);
		def subDoc = field('records').doc(1).$('sub');
		double asD = field('score').asDouble();
		def asDt = field('dt').asDate();
		def asGp = field('loc').asGeoPoint();
		String asS = field('score').asString();
		int vLen = doc['vec'].length;
		return [ip.toString(), gp0.toString(), gp1.getLat(), br.get(0), l1, l2, dp, cs, v0, vDef, subDoc, asD, asDt != null, asGp != null, asS, vLen, doc['flat.env'].values];
	`, fieldParams)
	if err != nil {
		t.Fatalf("field/vector/types script failed: %v", err)
	}
	fs := fieldRes.([]any)
	if fs[0] != "127.0.0.1" || fs[3] != int64('h') || fs[4] != 7.0 || fs[5] != 5.0 || fs[10] != "beta" || fs[11] != 12.5 || fs[12] != true || fs[13] != true || fs[14] != "12.5" || fs[15] != int64(2) {
		t.Fatalf("unexpected field/vector results: %#v", fs)
	}

	// FieldVal write-mode mutations (set, append, move, overwrite, removeValuesIf, transform) via ingest/write FieldDocVal.
	writeRoot := map[string]any{
		"nums":   []any{int64(1), int64(2), int64(3)},
		"single": "dropme",
		"src":    "moved_val",
	}
	wfdv := &FieldDocVal{Doc: writeRoot, Params: map[string]any{}, WriteMode: true}
	wRes, err := Eval(writeRoot, `
		w.field('nums').removeValuesIf(x -> x == 2);
		w.field('nums').transform(x -> x * 10);
		w.field('nums').append(99);
		w.field('single').removeValuesIf(x -> x == 'dropme');
		w.field('src').move('dst');
		w.field('dst').overwrite('dst2');
		return [w.field('nums').get(), w.field('single').exists(), w.field('dst2').get()];
	`, map[string]any{"w": wfdv})
	if err != nil {
		t.Fatalf("FieldVal write-mode mutations failed: %v", err)
	}
	if !reflect.DeepEqual(wRes, []any{int64(10), false, "moved_val"}) {
		t.Fatalf("FieldVal write-mode results: %#v (doc=%#v)", wRes, writeRoot)
	}

	// ByteBufferVal direct coverage.
	bb := newByteBufferValRound60([]byte{10, 20})
	if b0, err := bb.Get(0); err != nil || b0 != 10 || bb.Limit() != 2 {
		t.Fatalf("ByteBufferVal Get/Limit failed: (%v, %v, limit=%d)", b0, err, bb.Limit())
	}
	if _, err := bb.Get(5); err == nil {
		t.Fatal("expected OOB error on ByteBufferVal.Get(5)")
	}
}

func TestRound68_Painless_Round56TemporalParsingAndExtraCollections(t *testing.T) {
	t.Parallel()
	// 1. Strict temporal parsing, ISO8601 Duration/Period, DateTimeFormatter bracket zones.
	tpRes, err := Eval(nil, `
		def ldt = LocalDateTime.parse('2024-03-15T10:20:30.123');
		def inst = Instant.parse('2024-03-15T10:20:30Z');
		def odt = OffsetDateTime.parse('2024-03-15T10:20:30+02:00');
		def zdt = ZonedDateTime.parse('2024-03-15T10:20:30+02:00[UTC+02:00]');
		def zdtFmt = ZonedDateTime.parse('2024-03-15 10:20:30[UTC]', DateTimeFormatter.ofPattern('yyyy-MM-dd HH:mm:ss'));
		def dur1 = Duration.parse('P2DT3H4M5.125S');
		def dur2 = Duration.parse('-PT1H30M');
		def per1 = Period.parse('P1Y2M3D');
		return [
			ldt.toString(),
			inst.toString(),
			odt.toString(),
			zdt.toString(),
			zdtFmt.toString(),
			dur1.toSeconds(),
			dur1.getNano(),
			dur2.isNegative(),
			per1.toTotalMonths(),
			per1.normalized().getYears()
		];
	`, nil)
	if err != nil {
		t.Fatalf("strict temporal parse failed: %v", err)
	}
	ts := tpRes.([]any)
	if ts[5] != int64(2*86400+3*3600+4*60+5) || ts[6] != int64(125000000) || ts[7] != true || ts[8] != int64(14) || ts[9] != int64(1) {
		t.Fatalf("unexpected duration/period results: %#v", ts)
	}
	for _, badTP := range []string{
		`return LocalDateTime.parse('2024-03-15T10:20:30Z');`,
		`return Instant.parse('2024-03-15');`,
		`return Instant.parse('2024-03-15T10:20:30Z[UTC]');`,
		`return OffsetDateTime.parse('2024-03-15T10:20:30Z[UTC]');`,
		`return ZonedDateTime.parse('2024-03-15T10:20:30Z[Bad/Zone]');`,
		`return Duration.parse('P1.5D');`,
		`return Duration.parse('PT1S2M');`,
		`return Period.parse('PT1H');`,
	} {
		if _, err := Eval(nil, badTP, nil); err == nil {
			t.Fatalf("expected parse error for %q", badTP)
		}
	}

	// 2. Additional Collectors (partitioningBy, summarizing*, collectingAndThen, reducing), TreeMap/Set head/tail, Collection constructors, StringBuilder setCharAt/ensureCapacity.
	colRes, err := Eval(nil, `
		def part = [1, 2, 3, 4].stream().collect(Collectors.partitioningBy(x -> x % 2 == 0, Collectors.counting()));
		def sumI = [1, 2, 3].stream().collect(Collectors.summarizingInt(x -> x));
		def sumL = [10L, 20L].stream().collect(Collectors.summarizingLong(x -> x));
		def sumD = [1.5, 2.5].stream().collect(Collectors.summarizingDouble(x -> x));
		def cat = [1, 2, 3].stream().collect(Collectors.collectingAndThen(Collectors.toList(), xs -> xs.size()));
		def red3 = ['a', 'bb', 'ccc'].stream().collect(Collectors.reducing(0, s -> s.length(), (a, b) -> a + b));

		TreeMap tm = new TreeMap();
		tm.put('a', 1); tm.put('b', 2); tm.put('c', 3);
		def hm = tm.headMap('b', true);
		def tlm = tm.tailMap('b', false);
		def fe = tm.firstEntry();
		def le = tm.lastEntry();

		TreeSet ts = new TreeSet();
		ts.add('a'); ts.add('b'); ts.add('c');
		def hs = ts.headSet('b', true);
		def tls = ts.tailSet('b', false);

		ArrayList al = new ArrayList([1, 2]);
		HashSet hset = new HashSet([1, 2, 2]);
		HashMap hmap = new HashMap(['x': 9]);
		StringBuilder sb = new StringBuilder('abc');
		sb.ensureCapacity(32);
		sb.setCharAt(1, 'X');
		return [part, sumI.toString(), sumL.getSum(), sumD.getAverage(), cat, red3, hm, tlm, fe.getKey(), le.getValue(), hs, tls, al.size(), hset.size(), hmap.get('x'), sb.toString()];
	`, nil)
	if err != nil {
		t.Fatalf("extra collectors/collections failed: %v", err)
	}
	cs := colRes.([]any)
	if cs[2] != int64(30) || cs[3] != 2.0 || cs[4] != int64(3) || cs[5] != int64(6) || cs[8] != "a" || cs[9] != int64(3) || cs[12] != int64(2) || cs[13] != int64(2) || cs[14] != int64(9) || cs[15] != "aXc" {
		t.Fatalf("unexpected extra collector/collection results: %#v", cs)
	}
}
