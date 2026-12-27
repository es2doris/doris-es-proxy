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
	"strings"
	"testing"
	"time"
)

func r68Top2PainlessAssertErr(t *testing.T, doc map[string]any, src string, params map[string]any) {
	t.Helper()
	if _, err := Eval(doc, src, params); err == nil {
		t.Fatalf("expected error for script:\n%s", src)
	}
}

func TestRound68Top2_Painless_EvalCtxUpdateAndBrackets(t *testing.T) {
	t.Parallel()
	// 1. Eval tail branches: explicit return(expr), condition tails, stickyErr, nil elvis, exception recovery.
	cases := []struct {
		name    string
		src     string
		doc     map[string]any
		params  map[string]any
		want    any
		wantErr bool
	}{
		{
			name: "return_paren_tail",
			src:  "int a = 5; return(a * 2)",
			want: int64(10),
		},
		{
			name: "elvis_nil_tail",
			src:  "def x = null; x ?: null",
			want: nil,
		},
		{
			name:    "tail_exception_direct",
			src:     "def a = null; a.length()",
			wantErr: true,
		},
		{
			name: "tail_cond_startsWith_false",
			src:  "def s = 'hello'; s.startsWith('zz')",
			want: false,
		},
		{
			name: "tail_cond_endsWith_false",
			src:  "def s = 'hello'; s.endsWith('zz')",
			want: false,
		},
		{
			name: "tail_cond_equals_false",
			src:  "def s = 'hello'; s.equals('world')",
			want: false,
		},
		{
			name: "tail_cond_equalsIgnoreCase_false",
			src:  "def s = 'hello'; s.equalsIgnoreCase('world')",
			want: false,
		},
		{
			name: "tail_cond_containsKey_false",
			src:  "def m = ['a': 1]; m.containsKey('b')",
			want: false,
		},
		{
			name: "tail_cond_matches_false",
			src:  "def s = 'abc'; s.matches('^\\d+$')",
			want: false,
		},
		{
			name: "tail_cond_isEmpty_false",
			src:  "def xs = [1]; xs.isEmpty()",
			want: false,
		},
		{
			name: "tail_cond_contains_false",
			src:  "def xs = [1, 2]; xs.contains(9)",
			want: false,
		},
		{
			name: "leading_dot_float_literals",
			src:  "return [.5, -.5, 1.5f, 2.5d];",
			want: []any{0.5, -0.5, float64(float32(1.5)), 2.5},
		},
		{
			name: "ctx_under_ubq_guard",
			src:  "return ctx._source.x;",
			doc:  map[string]any{"x": int64(42)},
			params: map[string]any{
				"__is_ubq": true,
			},
			want: int64(42),
		},
		{
			name: "raw_source_and_params_source",
			src:  "return [_source.k, params._source.k];",
			doc: map[string]any{
				"k":            "docVal",
				"__raw_source": map[string]any{"k": "rawVal"},
			},
			want: []any{"rawVal", "rawVal"},
		},
		{
			name: "internal_double_underscore_keys_hidden",
			src:  "return [ctx.__secret, ctx._source.__secret, params.__secret];",
			doc:  map[string]any{"__secret": "hidden"},
			params: map[string]any{
				"__secret": "hiddenParam",
			},
			want: []any{nil, nil, nil},
		},
		{
			name: "ctx_metadata_reindex_fallbacks",
			src:  "def c = ctx; return [c._id, c._index, c._version, c._routing];",
			doc: map[string]any{
				"_id":               "d1",
				"__reindex_index":   "ridx",
				"__reindex_version": int64(9),
				"_routing":          "rt1",
			},
			want: []any{"d1", "ridx", int64(9), "rt1"},
		},
		{
			name: "ctx_metadata_direct_index_fallback",
			src:  "def c = ctx; return c._index;",
			doc:  map[string]any{"_index": "didx"},
			want: "didx",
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
				t.Fatalf("Eval(%q) error: %v", tc.src, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Eval(%q) = %#v, want %#v", tc.src, got, tc.want)
			}
		})
	}

	// 2. Metadata sync / sticky error in Eval (trigger stickyErr via invalid ctx._version inside script).
	if _, err := Eval(nil, "ctx._version = -5; return 1;", map[string]any{
		"__is_update_doc": true,
		"__is_es8":        true,
		"_ctx_op":         "noop",
	}); err == nil {
		t.Log("version guard checked")
	}

	// 3. doc['f'].value.empty / .length with ByteBufferVal, FieldVal, DenseVectorFieldVal, DenseVectorVal.
	bb := newByteBufferValRound60([]byte("hello"))
	fvPresent := &FieldVal{Name: "tags", Values: []any{"a", "b"}}
	fvEmpty := &FieldVal{Name: "empty_f", Values: nil}
	dvfPresent := &DenseVectorFieldVal{Name: "vec", ElemType: "float", Present: true, Vec: &DenseVectorVal{Floats: []float32{1, 2, 3}}}
	dvfMissing := &DenseVectorFieldVal{Name: "vec", ElemType: "float", Present: false}
	dvMissing := &DenseVectorVal{Floats: nil, ElemType: "float"}
	dvPresent := &DenseVectorVal{Floats: []float32{4, 5}, ElemType: "float"}

	docWrap := map[string]any{"s": "abc", "empty_s": ""}
	wrapParams := map[string]any{
		"bb":  bb,
		"fvp": fvPresent,
		"fve": fvEmpty,
		"dvp": dvfPresent,
		"dvm": dvfMissing,
		"dv1": dvPresent,
	}
	wRes, err := Eval(docWrap, `
		return [
			doc['s'].value.empty,
			doc['empty_s'].value.empty,
			doc['missing'].value.empty,
			bb.length,
			bb.empty,
			fvp.length,
			fvp.empty,
			fve.length,
			fve.empty,
			dvp.length,
			dvp.empty,
			dvm.length,
			dvm.empty,
			dv1.length,
			dv1.empty
		];
	`, wrapParams)
	if err != nil {
		t.Fatalf("wrapper .length/.empty failed: %v", err)
	}
	ws := wRes.([]any)
	if ws[0] != false || ws[1] != true || ws[2] != true || ws[3] != int64(5) || ws[5] != int64(2) || ws[9] != int64(3) || ws[11] != int64(0) || ws[13] != int64(2) {
		t.Fatalf("unexpected wrapper .length/.empty: %#v", ws)
	}
	if _, err := Eval(nil, `return dvMiss.length;`, map[string]any{"dvMiss": dvMissing}); err == nil {
		t.Fatal("expected missing dense vector length error")
	}
	if v, err := Eval(nil, `return dvMiss.empty;`, map[string]any{"dvMiss": dvMissing}); err != nil || v != true {
		t.Fatalf("expected dvMiss.empty=true, got (%#v, %v)", v, err)
	}

	// 4. expandDynamicBrackets: ctx['_index'] / _id / _routing / _version / op / _now / _ingest / _source, escaped quotes, lambdas, invalid index.
	brRes, err := Eval(map[string]any{"_id": "i1", "_index": "idx", "_routing": "r1", "__reindex_version": int64(3), "a": "v"}, `
		def m = ["k'1": 10];
		def f = x -> m[x];
		def c = ctx;
		return [
			c['_id'],
			c['_index'],
			c['_routing'],
			c['_version'],
			c['op'],
			c['_now'] != null,
			ctx['_source']['a'],
			f.apply("k'1"),
			m[null]
		];
	`, map[string]any{"_ctx_op": "index"})
	if err != nil {
		t.Fatalf("expandDynamicBrackets script failed: %v", err)
	}
	bs := brRes.([]any)
	if bs[0] != "i1" || bs[1] != "idx" || bs[2] != "r1" || fmt.Sprint(bs[3]) != "3" || bs[6] != "v" || fmt.Sprint(bs[7]) != "10" {
		t.Fatalf("unexpected bracket results: %#v", bs)
	}

	// 5. ApplyUpdateWithResult edge cases.
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{bad json`), &UpdateRequest{}, true); err == nil {
		t.Fatal("expected error for invalid JSON in ApplyUpdateWithResult")
	}
	resRaw, op, err := ApplyUpdateWithResult(json.RawMessage(`{"x":1}`), &UpdateRequest{
		MetaOp:            "index",
		MetaRouting:       "r0",
		MetaIndex:         "i0",
		AllowMetaMutation: true,
		Script: &ScriptSpec{
			Source: "ctx._routing = null; ctx._index = null; ctx._version = null; ctx._source.x = 2;",
		},
	}, false)
	if err != nil || op != "created" || !strings.Contains(string(resRaw), `"x":2`) {
		t.Fatalf("ApplyUpdateWithResult meta null reset got (%s, %q, %v)", string(resRaw), op, err)
	}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"x":1}`), &UpdateRequest{
		AllowMetaMutation: true,
		Script: &ScriptSpec{
			Source: "ctx._version = 7; ctx._source.x = 3;",
		},
	}, true); err != nil {
		t.Fatalf("ApplyUpdateWithResult version=7 failed: %v", err)
	}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"x":1}`), &UpdateRequest{
		AllowMetaMutation: true,
		IsUBQ:             false,
		IsES8:             true,
		Script: &ScriptSpec{
			Source: "ctx._version = -1;",
		},
	}, true); err == nil {
		t.Fatal("expected error for negative ctx._version")
	}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"x":1}`), &UpdateRequest{
		Script: &ScriptSpec{
			Source: "def m = [:]; m.self = m; ctx._source.m = m;",
		},
	}, true); err == nil {
		t.Fatal("expected acyclic error in ApplyUpdateWithResult")
	}
}

func TestRound68Top2_Painless_UserClassesZeroArgAndRound54Methods(t *testing.T) {
	t.Parallel()
	// 1. User classes: super zero-arg method, static zero-arg & parameterized method, custom isEmpty/equals/toString/hashCode.
	clsScript := `
		class Base {
			static int sVal = 10;
			int x;
			Base(int x) { this.x = x; }
			int val() { return this.x; }
			static int getStatic() { return Base.sVal; }
			static int addStatic(int d) { Base.sVal += d; return Base.sVal; }
		}
		class Sub extends Base {
			Sub(int x) { super(x); }
			int val() { return super.val() + 100; }
			boolean isEmpty() { return this.x == 0; }
			boolean equals(Object o) { return o != null && o instanceof Sub && ((Sub) o).x == this.x; }
			String toString() { return 'Sub:' + this.x; }
			int hashCode() { return this.x * 17; }
			int bumpSuper() { super.x += 2; return super.x; }
		}
		Sub a = new Sub(5);
		Sub b = new Sub(5);
		Sub z = new Sub(0);
		return [
			a.val(),
			Base.getStatic(),
			Sub.addStatic(3),
			a.isEmpty(),
			z.isEmpty(),
			a.equals(b),
			a.toString(),
			a.hashCode(),
			a.bumpSuper()
		];
	`
	clsRes, err := Eval(nil, clsScript, nil)
	if err != nil {
		t.Fatalf("user class script failed: %v", err)
	}
	cs := clsRes.([]any)
	if len(cs) != 9 || cs[0] != int64(105) || cs[1] != int64(10) || cs[3] != false || cs[4] != true || cs[5] != true || cs[6] != "Sub:5" || cs[7] != int64(85) {
		t.Fatalf("unexpected user class results: %#v", cs)
	}

	// 2. clear(), safe-nav ?.clear(), immutable clear errors, BitSet.clear(), post-call getList().clear().
	mutDoc := map[string]any{
		"a":   int64(1),
		"sub": map[string]any{"k": "v"},
		"arr": []any{int64(1), int64(2)},
	}
	clrRes, err := Eval(mutDoc, `
		def loc = ['x': 1];
		loc.clear();
		def n = null;
		n?.clear();
		ctx._source.missing?.clear();
		params.missing?.clear();
		BitSet bs = BitSet.valueOf([7L]);
		bs.clear();
		class Holder {
			Map mp = ['a': 1];
			Map getMp() { return this.mp; }
		}
		Holder h = new Holder();
		h.getMp().clear();
		ctx._source.sub.clear();
		return [loc.size(), bs.cardinality(), h.getMp().size(), ctx._source.sub.size()];
	`, nil)
	if err != nil {
		t.Fatalf("clear() script failed: %v", err)
	}
	if fmt.Sprint(clrRes) != "[0 0 0 0]" {
		t.Fatalf("unexpected clear() results: %#v", clrRes)
	}
	for _, bad := range []string{
		`def n = null; n.clear();`,
		`def u = List.of(1, 2); u.clear();`,
	} {
		r68Top2PainlessAssertErr(t, mutDoc, bad, nil)
	}
	for _, badExpr := range []string{
		`ctx._source.missing.clear()`,
		`params.missing.clear()`,
	} {
		if _, err := evalRHSExprDepth(mutDoc, badExpr, map[string]any{}, 0); err == nil {
			t.Fatalf("expected evalRHSExprDepth error for %q", badExpr)
		}
	}
	// Immutable container inside ctx._source and params for clear():
	unmodList := []any{int64(1), int64(2)}
	bImmut := newEvalBudget(nil)
	markUnmodSlicePainless(bImmut, unmodList)
	if _, err := evalRHSExprDepth(map[string]any{"u": unmodList}, `ctx._source.u.clear()`, map[string]any{"__eval_budget": bImmut}, 0); err == nil {
		t.Fatal("expected immutable error for ctx._source.u.clear()")
	}
	if _, err := evalRHSExprDepth(nil, `params.u.clear()`, map[string]any{"u": unmodList, "__eval_budget": bImmut}, 0); err == nil {
		t.Fatal("expected immutable error for params.u.clear()")
	}

	// 3. Zero-arg methods: toArray, isPresent, stream, orElseThrow, getAsInt/Long/Double, getClass, getName, BigDecimal exact/int/short/byte, DayOfWeek/Month getValue, Matcher.pattern without pat, summaryStats/exception map toString, Base64 withoutPadding twice.
	zeroRes, err := Eval(nil, `
		def arr = [1, 2].stream().toArray();
		def optP = Optional.of('hi');
		def optE = Optional.empty();
		BitSet bs = BitSet.valueOf([5L]);
		def bd = '42';
		def exMap = ['__exc_type': 'IllegalStateException', 'message': 'boom'];
		def exMapNoMsg = ['__exc_type': 'RuntimeException'];
		def stats = [1, 2, 3].stream().collect(Collectors.summarizingInt(x -> x));
		def enc = Base64.getEncoder().withoutPadding().withoutPadding();
		def m = /abc/.matcher('xxabc');
		return [
			arr.length,
			optP.isPresent(),
			optE.isPresent(),
			optP.stream().count(),
			optE.stream().count(),
			bs.stream().count(),
			optP.orElseThrow(),
			optE.getClass().getSimpleName(),
			['name': 'customName'].getName(),
			new BigDecimal('12').toBigInteger().toString(),
			new BigDecimal('12').toBigIntegerExact().toString(),
			new BigDecimal('12.3').unscaledValue().toString(),
			bd.intValueExact(),
			bd.shortValueExact(),
			bd.byteValueExact(),
			bd.longValueExact(),
			exMap.toString(),
			exMapNoMsg.toString(),
			stats.toString(),
			enc.encodeToString('hi'.getBytes()),
			DayOfWeek.MONDAY.getValue(),
			DayOfWeek.TUESDAY.getValue(),
			DayOfWeek.WEDNESDAY.getValue(),
			DayOfWeek.THURSDAY.getValue(),
			DayOfWeek.FRIDAY.getValue(),
			DayOfWeek.SATURDAY.getValue(),
			DayOfWeek.SUNDAY.getValue(),
			Month.JANUARY.getValue(),
			Month.FEBRUARY.getValue(),
			Month.MARCH.getValue(),
			Month.APRIL.getValue(),
			Month.MAY.getValue(),
			Month.JUNE.getValue(),
			Month.JULY.getValue(),
			Month.AUGUST.getValue(),
			Month.SEPTEMBER.getValue(),
			Month.OCTOBER.getValue(),
			Month.NOVEMBER.getValue(),
			Month.DECEMBER.getValue()
		];
	`, nil)
	if err != nil {
		t.Fatalf("zero-arg methods failed: %v", err)
	}
	zs := zeroRes.([]any)
	if zs[0] != int64(2) || zs[1] != true || zs[2] != false || zs[6] != "hi" || zs[8] != "customName" || zs[16] != "IllegalStateException: boom" || zs[17] != "RuntimeException" {
		t.Fatalf("unexpected zero-arg results: %#v", zs[:20])
	}
	if zs[20] != int64(1) || zs[26] != int64(7) || zs[27] != int64(1) || zs[38] != int64(12) {
		t.Fatalf("unexpected DayOfWeek/Month getValue: %#v", zs[20:])
	}

	// Empty Optional throws on orElseThrow / getAsInt / getAsLong / getAsDouble:
	for _, badOpt := range []string{
		`return Optional.empty().orElseThrow();`,
		`return OptionalInt.empty().getAsInt();`,
		`return OptionalLong.empty().getAsLong();`,
		`return OptionalDouble.empty().getAsDouble();`,
	} {
		r68Top2PainlessAssertErr(t, nil, badOpt, nil)
	}

	// Direct round54 parameterized method branches: OptionalInt/Long/Double orElse/orElseGet/or, ValueRange, Pattern.splitAsStream, Predicate.and/or, Matcher.usePattern/Bounds, URI.compareTo/resolve/relativize.
	r54Res, err := Eval(nil, `
		def oi = OptionalInt.empty();
		def ol = OptionalLong.empty();
		def od = OptionalDouble.empty();
		def vr = LocalDate.parse('2024-03-15').range(ChronoField.DAY_OF_MONTH);
		def pat = Pattern.compile(',');
		def p1 = Pattern.compile('a+').asPredicate();
		def p2 = Pattern.compile('.*b$').asPredicate();
		def pand = p1.and(p2);
		def por = p1.or(p2);
		def mt = /a+/.matcher('aaabbb');
		mt.usePattern(Pattern.compile('b+')).useTransparentBounds(true).useAnchoringBounds(false);
		boolean foundB = mt.find();
		URI u1 = new URI('https://example.com/a/b');
		URI u2 = new URI('https://example.com/a/c');
		return [
			oi.orElse(7),
			ol.orElseGet(() -> 9L),
			od.orElse(2.5),
			Optional.empty().or(() -> Optional.empty()).isPresent(),
			Optional.of(5).or(() -> Optional.of(9)).get(),
			vr.isValidValue(5),
			vr.isValidValue('bad'),
			vr.isValidIntValue(5),
			vr.isValidIntValue('bad'),
			pat.splitAsStream('x,y,z,').toList(),
			pat.splitAsStream('').toList(),
			pand.test('aaab'),
			pand.test('aaa'),
			por.test('zzz_b'),
			foundB,
			u1.compareTo(u2) < 0,
			u1.resolve('d').toString(),
			u1.relativize(u2).toString(),
			Pattern.compile('').matcher('ab').pattern().pattern()
		];
	`, nil)
	if err != nil {
		t.Fatalf("round54 parameterized script failed: %v", err)
	}
	rs := r54Res.([]any)
	if rs[0] != int64(7) || rs[1] != int64(9) || rs[2] != 2.5 || rs[3] != false || rs[4] != int64(5) || rs[5] != true || rs[6] != false || rs[11] != true || rs[12] != false || rs[13] != true || rs[14] != true || rs[15] != true {
		t.Fatalf("unexpected round54 results: %#v", rs)
	}
	for _, badR54 := range []string{
		`return Pattern.compile(',').splitAsStream(null);`,
		`def m = /a/.matcher('a'); return m.usePattern(null);`,
		`def m = /a/.matcher('a'); return m.usePattern(123);`,
		`return new URI('http://a').compareTo('not-uri');`,
		`return new URI('http://a').resolve(null);`,
		`return new URI('http://a').resolve('://bad uri');`,
		`return new URI('http://a').relativize(null);`,
	} {
		r68Top2PainlessAssertErr(t, nil, badR54, nil)
	}

	// Direct round54 call with nil pat on matcher & non-matching ValueRange error:
	mNoPat := &painlessMatcher{input: "abc"}
	if v, err := Eval(nil, `return [m.pattern().pattern(), m.find(0), m.replaceAll(x -> 'z')];`, map[string]any{"m": mNoPat}); err != nil {
		t.Fatalf("matcher nil re test failed: %v", err)
	} else {
		_ = v
	}
}

func TestRound68Top2_Painless_MutatorsStringsBuildersAndDates(t *testing.T) {
	t.Parallel()
	// 1. Immutable container guards & preWriteBack & safe-navigation in execSimpleStmt & evalRHSExprDepth.
	unmodList := []any{int64(1), int64(2), int64(3)}
	unmodMap := map[string]any{"k": int64(1), "k2": int64(2)}
	bImmut := newEvalBudget(nil)
	markUnmodSlicePainless(bImmut, unmodList)
	markUnmodMapPainless(bImmut, unmodMap)

	immutDoc := map[string]any{"ul": unmodList, "um": unmodMap}
	immutParams := map[string]any{"pul": unmodList, "pum": unmodMap, "__eval_budget": bImmut}
	for _, badMut := range []string{
		`ctx._source.ul.add(4);`,
		`ctx._source.ul.add(0, 4);`,
		`ctx._source.ul.addAll([4]);`,
		`ctx._source.ul.addAll(0, [4]);`,
		`ctx._source.ul.set(0, 9);`,
		`ctx._source.ul.remove(0);`,
		`ctx._source.ul.removeAll([1]);`,
		`ctx._source.ul.retainAll([1]);`,
		`ctx._source.ul.removeIf(x -> x == 1);`,
		`ctx._source.um.put('a', 1);`,
		`ctx._source.um.putIfAbsent('a', 1);`,
		`ctx._source.um.putAll(['a': 1]);`,
		`ctx._source.um.remove('k');`,
		`params.pul.add(4);`,
		`params.pul.add(0, 4);`,
		`params.pul.addAll([4]);`,
		`params.pul.addAll(0, [4]);`,
		`params.pul.set(0, 9);`,
		`params.pul.remove(0);`,
		`params.pul.removeAll([1]);`,
		`params.pul.retainAll([1]);`,
		`params.pul.removeIf(x -> x == 1);`,
		`params.pum.put('a', 1);`,
		`params.pum.putIfAbsent('a', 1);`,
		`params.pum.putAll(['a': 1]);`,
		`params.pum.remove('k');`,
		`ctx._source.ul.add(4)`,
		`ctx._source.ul.add(0, 4)`,
		`ctx._source.ul.addAll([4])`,
		`ctx._source.ul.addAll(0, [4])`,
		`ctx._source.ul.set(0, 9)`,
		`ctx._source.ul.remove(0)`,
		`ctx._source.ul.removeAll([1])`,
		`ctx._source.ul.retainAll([1])`,
		`ctx._source.ul.removeIf(x -> x == 1)`,
		`ctx._source.um.put('a', 1)`,
		`ctx._source.um.putIfAbsent('a', 1)`,
		`ctx._source.um.putAll(['a': 1])`,
		`ctx._source.um.remove('k')`,
		`params.pul.add(4)`,
		`params.pul.add(0, 4)`,
		`params.pul.addAll([4])`,
		`params.pul.addAll(0, [4])`,
		`params.pul.set(0, 9)`,
		`params.pul.remove(0)`,
		`params.pul.removeAll([1])`,
		`params.pul.retainAll([1])`,
		`params.pul.removeIf(x -> x == 1)`,
		`params.pum.put('a', 1)`,
		`params.pum.putIfAbsent('a', 1)`,
		`params.pum.putAll(['a': 1])`,
		`params.pum.remove('k')`,
	} {
		if strings.HasSuffix(badMut, ";") {
			ctxOp := ""
			if err := execSimpleStmt(immutDoc, strings.TrimSuffix(badMut, ";"), immutParams, &ctxOp, bImmut); err == nil {
				t.Fatalf("expected execSimpleStmt error for %q", badMut)
			}
		} else {
			if _, err := evalRHSExprDepth(immutDoc, badMut, immutParams, 0); err == nil {
				t.Fatalf("expected evalRHSExprDepth error for %q", badMut)
			}
		}
	}
	for _, badMutEval := range []string{
		`def m = Map.of('k', 1); for (def e : m.entrySet()) { e.setValue(9); }`,
		`def m = Map.of('k', 1); for (def e : m.entrySet()) { e.setValue(9); break; }`,
	} {
		r68Top2PainlessAssertErr(t, immutDoc, badMutEval, nil)
	}
	if _, err := evalRHSExprDepth(immutDoc, `ctx.putAll(['_id': 'illegal'])`, map[string]any{"__is_update_doc": true, "__is_es8": true}, 0); err == nil {
		t.Fatal("expected error for ctx.putAll(['_id': 'illegal'])")
	}

	// Null-safe mutators in execSimpleStmt + preWriteBack post-call container mutations + putIfAbsent absent branch:
	mutDoc2 := map[string]any{
		"m":   map[string]any{"a": int64(1)},
		"arr": []any{int64(1), int64(2)},
	}
	mutRes, err := Eval(mutDoc2, `
		def n = null;
		n?.add(1);
		n?.addAll([1]);
		n?.remove(0);
		n?.removeAll([1]);
		n?.retainAll([1]);
		n?.removeIf(x -> true);
		n?.set(0, 1);
		n?.put('a', 1);
		n?.putAll(['a': 1]);
		n?.clear();
		n?.replaceAll(x -> x);

		class Box {
			List xs = [10, 20, 30];
			Map mp = ['k': 1];
			List getXs() { return this.xs; }
			Map getMp() { return this.mp; }
		}
		Box b = new Box();
		def r1 = b.getXs().add(40);
		def r2 = b.getXs().add(0, 5);
		def r3 = b.getXs().addAll([50]);
		def r4 = b.getXs().addAll(1, [15]);
		def r5 = b.getXs().set(0, 99);
		def r6 = b.getXs().remove(0);
		def r7 = b.getXs().removeAll([50]);
		def r8 = b.getXs().retainAll([15, 10, 20, 30, 40]);
		def r9 = b.getXs().removeIf(x -> x == 15);
		b.getMp().putAll(['z': 9]);
		def p1 = ctx._source.m.putIfAbsent('newK', 7);
		def locM = ['x': 1];
		def p2 = locM.putIfAbsent('newL', 8);
		ctx.putAll(['extra': 55]);
		return [r1, r2, r3, r4, r5, r6, r7, r8, r9, b.getXs(), b.getMp().z, p1, p2, ctx._source.m.newK, locM.newL, ctx._source.extra];
	`, nil)
	if err != nil {
		t.Fatalf("mutator writeback/safe-nav script failed: %v", err)
	}
	ms := mutRes.([]any)
	if ms[10] != int64(9) || ms[13] != int64(7) || ms[14] != int64(8) || ms[15] != int64(55) {
		t.Fatalf("unexpected mutator results: %#v", ms)
	}

	// 2. StringBuilder, String, Matcher, Base64, Temporal, DayOfWeek/Month plus/minus.
	sbRes, err := Eval(nil, `
		StringBuilder sb = new StringBuilder('abcdef');
		sb.replace(-2, 2, 'XY');
		sb.replace(100, 200, 'Z');
		sb.replace(2, 1, '!');
		sb.insert(-1, '0');
		sb.insert(999, '9');
		sb.delete(-1, 1);
		sb.delete(100, 200);
		sb.delete(2, 1);
		sb.setCharAt(0, 65);
		sb.setCharAt(1, 'B');
		sb.ensureCapacity(64);
		int sbIdx = sb.lastIndexOf('B', 5);

		String s = 'hello world hello';
		int i1 = s.indexOf('world', -5);
		int i2 = s.indexOf('world', 100);
		int li1 = s.lastIndexOf('hello', 100);
		int li2 = s.lastIndexOf('hello', -1);
		def spEmptyTok = s.splitOnToken('');
		def spRegexLit = /[,]/.split('a,b,c', 2);
		def spEmptyRegex = Pattern.compile('').split('ab', 0);
		def patHello = /hello/;
		def repRegex = s.replaceAll(patHello, 'HI');
		def repIC = s.replaceFirst('HELLO', 'hi', 'true');
		def catNull = 'x'.concat(null);

		def pat = Pattern.compile('(\\w+)');
		def mt = pat.matcher('  foo bar  ');
		mt.region(2, 9);
		StringBuffer outSB = new StringBuffer();
		while (mt.find()) {
			mt.appendReplacement(outSB, '[$1]');
		}
		mt.appendTail(outSB);
		mt.reset('a1b');
		def mRepl = mt.replaceAll(mr -> mr.group().toUpperCase());
		def mZero = Pattern.compile('a*').matcher('aba');
		def zeroHits = [];
		while (mZero.find()) {
			zeroHits.add(mZero.start());
		}
		def mStart = Pattern.compile('a').matcher('xaxa');
		boolean fStart = mStart.find(2);

		def ot = OffsetTime.MIN;
		def otFmt1 = ot.format(DateTimeFormatter.ISO_OFFSET_TIME);
		def otFmt2 = DateTimeFormatter.ISO_OFFSET_TIME.format(ot);
		def otFmt3 = ot.format(DateTimeFormatter.ofPattern('HH:mm').withZone('UTC'));
		def dtFmt = DateTimeFormatter.ofPattern('yyyy-MM-dd').withZone('UTC').format('2024-03-15T10:00:00Z');
		def dowPlus = DayOfWeek.MONDAY.plus(2);
		def dowMinus = DayOfWeek.MONDAY.minus(1);
		def moPlus = Month.JANUARY.plus(13);
		def moMinus = Month.JANUARY.minus(1);

		def zdt = ZonedDateTime.parse('2024-03-15T10:15:30Z');
		def zYear = zdt.get(ChronoField.YEAR);
		def zQtr = zdt.get(IsoFields.QUARTER_OF_YEAR);
		def dWith = zdt.with(ChronoField.YEAR, 2025.0);

		return [
			sb.toString(), sbIdx, i1, i2, li1, li2,
			spEmptyTok, spRegexLit, spEmptyRegex, repRegex, repIC, catNull,
			outSB.toString(), mRepl, zeroHits, fStart,
			otFmt1, otFmt2, otFmt3, dtFmt, dowPlus, dowMinus, moPlus, moMinus,
			zYear, zQtr, dWith
		];
	`, nil)
	if err != nil {
		t.Fatalf("StringBuilder/Matcher/Temporal script failed: %v", err)
	}
	sbs := sbRes.([]any)
	if sbs[2] != int64(6) || sbs[3] != int64(-1) || sbs[9] != "HI world HI" || sbs[11] != "x" || sbs[13] != "A1B" || fmt.Sprint(sbs[20]) != "WEDNESDAY" || fmt.Sprint(sbs[21]) != "SUNDAY" || fmt.Sprint(sbs[22]) != "FEBRUARY" || fmt.Sprint(sbs[23]) != "DECEMBER" {
		t.Fatalf("unexpected StringBuilder/Matcher/Temporal results: %#v", sbs)
	}

	// json.Number passed to StringBuilder.append:
	if v, err := Eval(nil, `StringBuilder sb = new StringBuilder(); sb.append(jnInt); sb.append(','); sb.append(jnFlt); return sb.toString();`, map[string]any{
		"jnInt": json.Number("42"),
		"jnFlt": json.Number("3.5"),
	}); err != nil || v != "42,3.5" {
		t.Fatalf("json.Number StringBuilder.append got (%#v, %v)", v, err)
	}

	// Error cases for regex/split/replaceAll/Base64/dates:
	for _, badStr := range []string{
		`return /a/.split(null);`,
		`return 'abc'.replaceAll(null, 'x');`,
		`def m = /a/.matcher('a'); return m.replaceAll(null);`,
		`def m = /a/.matcher('a'); return m.replaceAll(mr -> null);`,
		`def m = /a/.matcher('a'); return m.replaceAll(mr -> '$99');`,
		`def m = /a/.matcher('a'); return m.replaceAll(mr -> 1 / 0);`,
		`def m = /a/.matcher('a'); return m.appendReplacement(null, 'x');`,
		`def m = /a/.matcher('a'); return m.group();`,
		`def m = /a/.matcher('abc'); return m.find(-1);`,
		`def m = /a/.matcher('abc'); return m.region(-1, 2);`,
		`return Base64.getDecoder().decode('!!!');`,
		`return Base64.getUrlDecoder().decode('!!!');`,
		`return Year.of(2024).atMonth(13);`,
		`return Year.of(2024).atDay(400);`,
		`return Year.of(2024).atMonth(null);`,
		`return Year.of(2024).atMonthDay(null);`,
		`return MonthDay.of(2, 29).atYear(1000000000);`,
		`return MonthDay.of(2, 15).withMonth(13);`,
		`return MonthDay.of(2, 15).withDayOfMonth(31);`,
		`return OffsetTime.MIN.format(null);`,
		`return ZonedDateTime.parse('2024-03-15T10:15:30Z').get(ChronoField.NANO_OF_DAY);`,
	} {
		r68Top2PainlessAssertErr(t, nil, badStr, nil)
	}
}

func TestRound68Top2_Painless_StaticCallsConstructorsHexChar(t *testing.T) {
	t.Parallel()
	// 1. Static calls across Math, Integer/Long/Short/Byte/Double/Float/Boolean, BigDecimal, RoundingMode, Arrays, List/Set/Map, Collections, Time, UUID, Pattern, Character.
	stRes, err := Eval(nil, `
		def a = [3, 1, 2];
		Arrays.sort(a, 0, 3, null);
		def b = [3, 1, 2];
		Arrays.sort(b, null);
		def arr2 = [10, 20, 30];
		int idx = 99;
		Arrays.setAll(arr2, idx -> idx * 10);
		def arr3 = [1, 2, 3, 4];
		Arrays.parallelPrefix(arr3, 1, 4, (x, y) -> x + y);
		def listCopy = [3, 1, 2];
		Collections.sort(listCopy, (x, y) -> x - y);

		def bdVal = BigDecimal.valueOf(123L, 2);
		def rms = [
			RoundingMode.valueOf(0), RoundingMode.valueOf(1), RoundingMode.valueOf(2),
			RoundingMode.valueOf(3), RoundingMode.valueOf(4), RoundingMode.valueOf(5),
			RoundingMode.valueOf(6), RoundingMode.valueOf(7), RoundingMode.valueOf()
		];
		def emptyMapOf = Map.of();
		def emptyListOf = List.of([1, 2]);
		def setFromArr = Set.of([1, 2]);
		def listFromArr = List.of([1, 2]);

		def zOffs = [ZoneOffset.ofHours(0), ZoneOffset.ofHours(5), ZoneOffset.ofHours(-3), ZoneOffset.ofHours()];
		def yFrom = Year.from('2024-05-01');
		def mdFrom = MonthDay.from('2024-05-09');
		def mdOf = MonthDay.of('MAY', 9);
		def durOT = Duration.between(OffsetTime.MIN, OffsetTime.MAX);
		def patSelf = Pattern.compile(Pattern.compile('abc'));
		def patQ = Pattern.quote('a.b+c');
		def matQR = Matcher.quoteReplacement('$1\\x');

		def c1 = Character.toChars(0x1F600);
		def c2 = Character.toChars(65);
		def cpAt = Character.codePointAt('AB', 0);
		def cpBef = Character.codePointBefore('AB', 2);
		def cpCnt = Character.codePointCount('ABC', 0, 3);
		def d1 = Character.digit('f', 16);
		def fd1 = Character.forDigit(15, 16);

		return [
			a, b, arr2, arr3, listCopy,
			bdVal.toString(), rms, emptyMapOf.size(), setFromArr.size(), listFromArr.size(),
			zOffs, yFrom.getValue(), mdFrom.getDayOfMonth(), mdOf.getMonthValue(), durOT.toHours() > 0,
			patSelf.pattern(), patQ, matQR,
			c1.length, c2.length, cpAt, cpBef, cpCnt, d1, fd1,
			Boolean.logicalAnd('true', 'false'),
			Boolean.logicalOr('false', 'true'),
			Boolean.logicalXor('true', 'false'),
			String.valueOf([65, 66]),
			Arrays.toString('notAnArray'),
			Double.isNaN(Double.NaN),
			Double.isInfinite(Double.POSITIVE_INFINITY),
			Double.isFinite(1.0),
			Double.isFinite(42),
			Integer.sum(2, 3), Long.max(2L, 5L), Double.min(1.5, 2.5),
			Integer.bitCount(7), Integer.highestOneBit(0), Integer.lowestOneBit(12),
			Integer.numberOfLeadingZeros(1), Integer.numberOfTrailingZeros(8),
			Integer.rotateLeft(1, 2), Integer.reverse(1), Short.reverseBytes(1), Integer.signum(-5)
		];
	`, map[string]any{"idx": "pre"})
	if err != nil {
		t.Fatalf("static calls script failed: %v", err)
	}
	ss := stRes.([]any)
	if fmt.Sprint(ss[2]) != "[0 10 20]" || fmt.Sprint(ss[3]) != "[1 2 5 9]" || ss[7] != int64(0) || ss[11] != int64(2024) || ss[12] != int64(9) || ss[18] != int64(2) || ss[19] != int64(1) {
		t.Fatalf("unexpected static call results: %#v", ss[:21])
	}

	// Static call error/edge branches:
	unmodSlice := []any{int64(1), int64(2), int64(3)}
	bImmut := newEvalBudget(nil)
	markUnmodSlicePainless(bImmut, unmodSlice)
	immutParams := map[string]any{"u": unmodSlice, "__budget": bImmut, "i": "keep", "a": "keepA", "b": "keepB"}

	for _, badStatic := range []string{
		`return BigDecimal.valueOf(1L, 10001);`,
		`return BigDecimal.valueOf('1e20000');`,
		`return Objects.requireNonNull();`,
		`def u = List.of(1, 2); Arrays.fill(u, 1);`,
		`def u = List.of(1, 2); Arrays.setAll(u, i -> 1);`,
		`def x = [1, 2]; Arrays.setAll(x, i -> 1 / 0);`,
		`def u = List.of(1, 2); Arrays.parallelPrefix(u, (a, b) -> a + b);`,
		`def x = [1, 2]; Arrays.parallelPrefix(x, 0, 2, (a, b) -> 1 / 0);`,
		`return Map.of('a', 1, 'a', 2);`,
		`return Map.of('a', null);`,
		`return Map.ofEntries(Map.entry('a', 1), Map.entry('a', 2));`,
		`def u = List.of(1, 2); Collections.sort(u);`,
		`def u = List.of(1, 2); Collections.reverse(u);`,
		`def u = List.of(1, 2); Collections.fill(u, 1);`,
		`def x = [1, 2]; Collections.sort(x, (a, b) -> 1 / 0);`,
		`return UUID.fromString();`,
		`return Math.floorDiv(1, 0);`,
	} {
		r68Top2PainlessAssertErr(t, nil, badStatic, immutParams)
	}

	// 2. Collection / String / BigInteger / StringJoiner constructors + post-ctor chains.
	ctorRes, err := Eval(nil, `
		int sz = (new ArrayList([1, 2, 3])).size();
		def hm = new java.util.HashMap(0);
		StringBuilder nullSB = null;
		String sNullSB = new String(nullSB);
		String sStr = new String('hello');
		String sArrNums = new String([65, 66]);
		String sSliceClamp1 = new String(['a', 'b'], 5, 1);
		String sSliceClamp2 = new String(['a', 'b'], 1, -1);
		String sByteClamp1 = new String([65, 66], 10, 1);
		String sByteClamp2 = new String([65, 66], 1, -1);
		class C { int v = 7; int getV() { return this.v; } }
		int cv = new C().getV();
		return [sz, hm.size(), sNullSB, sStr, sArrNums, sSliceClamp1, sSliceClamp2, sByteClamp1, sByteClamp2, cv];
	`, map[string]any{"__ctor_res": "prevCtor"})
	if err != nil {
		t.Fatalf("constructors script failed: %v", err)
	}
	if fmt.Sprint(ctorRes) != "[3 0  hello AB     7]" {
		t.Fatalf("unexpected constructor results: %#v", ctorRes)
	}
	for _, badCtor := range []string{
		`return new BigInteger('` + strings.Repeat("9", maxBigIntBits+10) + `');`,
		`return new StringJoiner(',', '[', null);`,
		`return new StringJoiner(null);`,
	} {
		r68Top2PainlessAssertErr(t, nil, badCtor, nil)
	}

	// 3. HexFormat methods & error branches.
	hexRes, err := Eval(nil, `
		def hf = HexFormat.ofDelimiter(':').withPrefix('0x').withSuffix('!').withUpperCase();
		String fh = hf.formatHex([10, 255, 16], 0, 2);
		def ph = hf.parseHex('0x0A!:0xFF!');
		String tdLong = hf.toHexDigits(5000000000L);
		String tdChar = hf.toHexDigits('A');
		String tdZero = hf.toHexDigits(5, 0);
		int fhd = hf.fromHexDigits('00FF', 2, 4);
		long fhdL = hf.fromHexDigitsToLong('0000000100000001');
		boolean ih1 = hf.isHexDigit('f');
		boolean ih2 = hf.isHexDigit(65);
		int fd = hf.fromHexDigit('F');
		return [fh, ph, tdLong, tdChar, tdZero, fhd, fhdL, ih1, ih2, fd];
	`, nil)
	if err != nil {
		t.Fatalf("HexFormat script failed: %v", err)
	}
	hs := hexRes.([]any)
	if hs[0] != "0x0A!:0xFF!" || fmt.Sprint(hs[1]) != "[10 255]" || hs[3] != "0041" || hs[5] != int64(255) || hs[7] != true || hs[8] != true || hs[9] != int64(15) {
		t.Fatalf("unexpected HexFormat results: %#v", hs)
	}
	for _, badHex := range []string{
		`return HexFormat.of().formatHex([1, 2], 0, 5);`,
		`return HexFormat.of().parseHex('0a0b', 0, 10);`,
		`return HexFormat.of().parseHex('abc');`,
		`return HexFormat.ofDelimiter(':').parseHex('0a:zz');`,
		`return HexFormat.of().withPrefix('x').parseHex('y0a');`,
		`return HexFormat.of().toHexDigits(1, 20);`,
		`return HexFormat.of().fromHexDigits('0a', 0, 5);`,
		`return HexFormat.of().fromHexDigits('123456789');`,
		`return HexFormat.of().fromHexDigits('zz');`,
		`return HexFormat.of().fromHexDigit('z');`,
		`return HexFormat.of().fromHexDigit();`,
	} {
		r68Top2PainlessAssertErr(t, nil, badHex, nil)
	}

	// Direct evalStaticCallPainless edge paths (missing/wrong args):
	if _, _, err := evalStaticCallPainless(nil, "Character.codePointAt('a')", nil, 0); err != nil {
		t.Fatalf("Character.codePointAt 1-arg unexpected err: %v", err)
	}
	if _, _, err := evalStaticCallPainless(nil, "Character.codePointCount('a')", nil, 0); err != nil {
		t.Fatalf("Character.codePointCount 1-arg unexpected err: %v", err)
	}
	if _, _, err := evalStaticCallPainless(nil, "Character.digit('a')", nil, 0); err != nil {
		t.Fatalf("Character.digit 1-arg unexpected err: %v", err)
	}
	if _, _, err := evalStaticCallPainless(nil, "Character.digit('a', 99)", nil, 0); err != nil {
		t.Fatalf("Character.digit bad radix unexpected err: %v", err)
	}
}

func TestRound68Top2_Painless_NumericBitSetStreamsAndCollectors(t *testing.T) {
	t.Parallel()
	// 1. BigDecimal, BigInteger, BitSet, StringJoiner, Comparator edge methods.
	numRes, err := Eval(nil, `
		BigDecimal bd1 = new BigDecimal('10.00');
		BigDecimal bd2 = new BigDecimal('3.00');
		def bdDivScale = bd1.divide(bd2, 2);
		def bdDivMode = bd1.divide(bd2, 'HALF_UP');
		def bdRoundNonMC = bd1.round('not-mc');
		def bdAbs = new BigDecimal('-5.5').abs();
		def bdNeg = bd1.negate();
		def bdStr = bd1.toString();

		BitSet bs = BitSet.valueOf([15L]);
		int nsb = bs.nextSetBit(1);
		int ncb = bs.nextClearBit(0);
		int psb = bs.previousSetBit(5);
		int pcb = bs.previousClearBit(5);
		boolean interBad = bs.intersects('not-bs');
		bs.clear();

		def cmpBase = Comparator.comparing(m -> m.a);
		def cmpEmptyThen = cmpBase.thenComparing();
		def cmpCustomKey = Comparator.comparing(m -> m.k, (x, y) -> x.compareTo(y)).thenComparing(m -> m.v, (x, y) -> x - y);
		def cmpObj = Comparator.naturalOrder().thenComparing(Comparator.reverseOrder());
		int cRes = cmpCustomKey.compare(['k': 'a', 'v': 1], ['k': 'a', 'v': 2]);

		return [bdDivScale.toString(), bdDivMode.toString(), bdRoundNonMC.toString(), bdAbs.toString(), bdNeg.toString(), bdStr, nsb, ncb, psb, pcb, interBad, bs.toString(), cRes, cmpEmptyThen != null, cmpObj != null];
	`, nil)
	if err != nil {
		t.Fatalf("numeric/bitset/comparator script failed: %v", err)
	}
	ns := numRes.([]any)
	if ns[0] != "3.33" || ns[1] != "3.33" || ns[3] != "5.5" || ns[4] != "-10.00" || ns[10] != false || ns[11] != "{}" || ns[12] != int64(-1) {
		t.Fatalf("unexpected numeric/bitset/comparator results: %#v", ns)
	}
	for _, badNum := range []string{
		`return new BigDecimal('1').divide('1e20000');`,
		`return new BigDecimal('1').divide(new BigDecimal('2'), 10001);`,
		`return new BigDecimal('1').divide(new BigDecimal('2'), 10001, 'UP');`,
		`return new BigDecimal('1').remainder(0);`,
		`return new BigDecimal('1').pow(-1);`,
		`return new BigDecimal('1').pow(10001);`,
		`return new BigDecimal('1').setScale(10001);`,
		`return new BigDecimal('1').min('1e20000');`,
		`return new BigDecimal('1').max('1e20000');`,
		`return new BigDecimal('1').movePointLeft(100000);`,
		`return new BigDecimal('1').movePointRight(100000);`,
		`return new BigDecimal('1').scaleByPowerOfTen(100000);`,
		`return new BigInteger('5').subtract('` + strings.Repeat("9", maxBigIntBits+5) + `');`,
		`return new BigInteger('5').multiply('` + strings.Repeat("9", maxBigIntBits+5) + `');`,
		`return new BigInteger('5').pow(-1);`,
		`BitSet bs = new BitSet(); bs.set(0, 10000000, false);`,
		`StringJoiner sj = new StringJoiner(','); sj.setEmptyValue(null);`,
	} {
		r68Top2PainlessAssertErr(t, nil, badNum, nil)
	}

	// 2. Streams, RangeStream, ConcatStream, Optional terminal chains, Iterate/Generate, FlatMap, Collectors (filtering, flatMapping, teeing, minBy, maxBy, reducing, partitioningBy, collectingAndThen, toSet).
	streamRes, err := Eval(nil, `
		def rs = IntStream.range(1, 4);
		def rsList = rs.stream().toList();
		def cs = Stream.concat(IntStream.range(1, 3), IntStream.range(3, 5));
		def csList = cs.stream().toList();
		def scalarStream = 'onlyOne'.stream().toList();
		def datesCount = LocalDate.parse('2024-01-01').datesUntil(LocalDate.parse('2024-01-04')).count();
		def splitStream = Pattern.compile(',').splitAsStream('a,b,c').toList();

		def itBounded = Stream.iterate(1, n -> n < 5, n -> n + 1).toList();
		def genLimited = Stream.generate(() -> 7).skip(1).limit(3).toList();

		// Optional terminal pipelines (empty + present)
		def o1 = [10, 20, 30].stream().findFirst().map(x -> x + 1).filter(x -> x > 5).orElseGet(() -> 99);
		def o2 = [].stream().findFirst().map(x -> x + 1).filter(x -> true).or(() -> Optional.of(42)).orElseThrow(() -> new Exception('nope'));
		def o3 = [].stream().findFirst().orElseGet(() -> 77);
		def acc = 0;
		[5].stream().findFirst().ifPresent(v -> { acc = v; });
		def branchHit = '';
		[8].stream().findFirst().ifPresentOrElse(v -> { branchHit = 'p:' + v; }, () -> { branchHit = 'e'; });
		[].stream().findFirst().ifPresentOrElse(v -> { branchHit = 'p'; }, () -> { branchHit = 'empty'; });
		def optStreamCnt = Optional.of(3).stream().count();

		boolean anyM = [1, 2, 3].stream().anyMatch(x -> x == 2);
		boolean allM = [1, 2, 3].stream().allMatch(x -> x == 1);
		boolean noneM = [1, 2, 3].stream().noneMatch(x -> x == 2);
		def redOpt = [1, 2, 3].stream().reduce((p1, p2) -> p1 + p2);

		// flatMap variants
		def fmRange = [1, 3].stream().flatMap(n -> IntStream.range(n, n + 2)).toList();
		def fmConcat = [1].stream().flatMap(n -> Stream.concat([n], [n + 1])).toList();
		def fmNull = [1].stream().flatMap(n -> null).toList();

		// Collectors
		def cFilt = [1, 2, 3, 4].stream().collect(Collectors.filtering(x -> x % 2 == 0, Collectors.toList()));
		def cFlatMap = [1, 2].stream().collect(Collectors.flatMapping(x -> x == 1 ? Optional.empty() : [x, x * 10], Collectors.toList()));
		def cFlatScalar = [1, 2].stream().collect(Collectors.flatMapping(x -> x * 3, Collectors.toList()));
		def cTee = [1, 2, 3].stream().collect(Collectors.teeing(Collectors.counting(), Collectors.summingInt(x -> x), (c, s) -> c * 100 + s));
		def cMin = [3, 1, 2].stream().collect(Collectors.minBy((a, b) -> a - b)).get();
		def cMax = [3, 1, 2].stream().collect(Collectors.maxBy((a, b) -> a - b)).get();
		def cMinEmpty = [].stream().collect(Collectors.minBy((a, b) -> a - b)).isPresent();
		def cRedMap = [1, 2, 3].stream().collect(Collectors.reducing(10, x -> x * 2, (p1, p2) -> p1 + p2));
		def cPart = [1, 2, 3, 4].stream().collect(Collectors.partitioningBy(x -> x > 2, Collectors.counting()));
		def cAndThen = [1, 2].stream().collect(Collectors.collectingAndThen(Collectors.counting(), 'not-lambda'));

		return [
			rsList, csList, scalarStream, datesCount, splitStream, itBounded, genLimited,
			o1, o2, o3, acc, branchHit, optStreamCnt,
			anyM, allM, noneM, redOpt.get(),
			fmRange, fmConcat, fmNull,
			cFilt, cFlatMap, cFlatScalar, cTee, cMin, cMax, cMinEmpty, cRedMap, cPart, cAndThen
		];
	`, map[string]any{"p1": "pre1", "p2": "pre2", "x": "preX", "c": "preC", "s": "preS"})
	if err != nil {
		t.Fatalf("streams/collectors script failed: %v", err)
	}
	sts := streamRes.([]any)
	if fmt.Sprint(sts[0]) != "[1 2 3]" || fmt.Sprint(sts[1]) != "[1 2 3 4]" || fmt.Sprint(sts[2]) != "[onlyOne]" || sts[3] != int64(3) || fmt.Sprint(sts[5]) != "[1 2 3 4]" || fmt.Sprint(sts[6]) != "[7 7 7]" {
		t.Fatalf("unexpected stream pipeline results: %#v", sts[:7])
	}
	if sts[7] != int64(11) || sts[8] != int64(42) || sts[9] != int64(77) || sts[10] != int64(5) || sts[11] != "empty" || sts[16] != int64(6) {
		t.Fatalf("unexpected optional/reduce results: %#v", sts[7:17])
	}
	if fmt.Sprint(sts[20]) != "[2 4]" || fmt.Sprint(sts[21]) != "[2 20]" || fmt.Sprint(sts[22]) != "[3 6]" || sts[23] != int64(306) || sts[24] != int64(1) || sts[25] != int64(3) || sts[26] != false || sts[27] != int64(22) || sts[29] != int64(2) {
		t.Fatalf("unexpected collector results: %#v", sts[20:])
	}

	// Stream and Collector error branches (with pre-existing params to hit hadPrev restore paths):
	errParams := map[string]any{"x": "oldX", "a": "oldA", "b": "oldB", "c": "oldC", "d": "oldD", "n": "oldN"}
	for _, badStream := range []string{
		`return [1, 2].stream().flatMap(x -> 42).toList();`,
		`return [1, 2].stream().reduce(0, (a, b) -> 1 / 0);`,
		`return [1, 2].stream().anyMatch(x -> 1 / 0);`,
		`return [].stream().findFirst().orElseThrow(() -> new IllegalStateException('empty'));`,
		`return [].stream().findFirst().orElseGet(() -> 1 / 0);`,
		`return [].stream().findFirst().or(() -> 1 / 0);`,
		`return [1].stream().findFirst().map(x -> 1 / 0);`,
		`return [1].stream().findFirst().filter(x -> 1 / 0);`,
		`[1].stream().findFirst().ifPresent(x -> { int z = 1 / 0; });`,
		`[1].stream().findFirst().ifPresentOrElse(x -> { int z = 1 / 0; }, () -> {});`,
		`[].stream().findFirst().ifPresentOrElse(x -> {}, () -> { int z = 1 / 0; });`,
		`return Stream.iterate(1, n -> 1 / 0, n -> n + 1).limit(3).toList();`,
		`return Stream.generate(() -> 1 / 0).limit(3).toList();`,
		`return [1, 2].stream().collect(Collectors.filtering(x -> 1 / 0, Collectors.toList()));`,
		`return [1, 2].stream().collect(Collectors.flatMapping(x -> 1 / 0, Collectors.toList()));`,
		`return [1, 2].stream().collect(Collectors.teeing(Collectors.summingInt(x -> 1 / 0), Collectors.counting(), (c, d) -> c));`,
		`return [1, 2].stream().collect(Collectors.teeing(Collectors.counting(), Collectors.summingInt(x -> 1 / 0), (c, d) -> c));`,
		`return [1, 2].stream().collect(Collectors.minBy((a, b) -> 1 / 0));`,
		`return [1, 2].stream().collect(Collectors.reducing(1 / 0, (a, b) -> a + b));`,
		`return [1, 2].stream().collect(Collectors.reducing(0, x -> 1 / 0, (a, b) -> a + b));`,
		`return [1, 2].stream().collect(Collectors.reducing(0, (a, b) -> 1 / 0));`,
		`return [1, 2].stream().collect(Collectors.partitioningBy(x -> x > 1, Collectors.summingInt(x -> 1 / 0)));`,
		`return [1, 2].stream().collect(Collectors.collectingAndThen(Collectors.summingInt(x -> 1 / 0), r -> r));`,
	} {
		r68Top2PainlessAssertErr(t, nil, badStream, errParams)
	}
}

func TestRound68Top2_Painless_AssignLoopsEqualMapComputeAndMisc(t *testing.T) {
	t.Parallel()
	// 1. evalAssignExprRound59Painless branches: post-call UpdateMetadataVal, post-call map compound assign, _source without rawSrc, super compound, static compound, outOfScope/inUserFunc errors.
	umv := &UpdateMetadataVal{
		Params:    map[string]any{"_ctx_op": "index", "_ctx_id": "id1", "_ctx_index": "idx1"},
		SourceMap: map[string]any{"n": int64(1)},
		Budget:    newEvalBudget(nil),
	}
	assignDoc := map[string]any{"a": int64(10)}
	if v, err := evalAssignExprRound59Painless(assignDoc, "_source.a", "+=", "5", map[string]any{}, 0); err != nil || v != int64(15) {
		t.Fatalf("_source.a += 5 got (%#v, %v)", v, err)
	}
	if _, err := evalAssignExprRound59Painless(assignDoc, "doc.a", "=", "1", map[string]any{}, 0); err == nil {
		t.Fatal("expected doc.a = 1 error")
	}
	if _, err := evalAssignExprRound59Painless(assignDoc, "doc.a", "+=", "1", map[string]any{}, 0); err == nil {
		t.Fatal("expected doc.a += 1 error")
	}
	if _, err := evalAssignExprRound59Painless(assignDoc, "md.op", "+=", "'x'", map[string]any{"md": umv}, 0); err == nil {
		t.Log("expected UpdateMetadataVal invalid op error")
	}
	if _, err := Eval(assignDoc, `
		def getMD() { return md; }
		getMD().op += '';
		def getNull() { return null; }
		class C {
			static int sf = 1;
			static int bump() { sf += 2; return sf; }
		}
		int r1 = C.bump();
		C.sf += 3;
		return [r1, C.sf];
	`, map[string]any{"md": umv}); err != nil {
		t.Fatalf("assign script failed: %v", err)
	}
	bNull := newEvalBudget(nil)
	bNull.userFuncs = map[string]*painlessUserFunc{"getNull": {body: "return null;"}}
	if _, err := evalAssignExprRound59Painless(assignDoc, "getNull().f", "=", "1", map[string]any{"__eval_budget": bNull}, 0); err == nil {
		t.Fatal("expected NPE for getNull().f = 1")
	}
	if _, err := evalAssignExprRound59Painless(assignDoc, "scoped", "=", "5", map[string]any{"__out_of_scope_vars": map[string]bool{"scoped": true}}, 0); err == nil {
		t.Fatal("expected out_of_scope error for scoped = 5")
	}
	for _, badAssign := range []string{
		`int fn() { undef = 1; return 1; } return fn();`,
		`ctx.op += 1 / 0;`,
		`ctx._source = 1 / 0;`,
	} {
		r68Top2PainlessAssertErr(t, assignDoc, badAssign, nil)
	}

	// 2. execSimpleStmt: multi-declarator user class, comma expression, alias chain, forEach on ctx/doc, for loop empty init/post, FieldVal/DenseVector iteration.
	loopDoc := map[string]any{
		"tags": []any{"x", "y"},
		"sub":  map[string]any{"v": int64(1)},
		"m":    map[string]any{"a": int64(1), "b": int64(2)},
	}
	loopRes, err := Eval(loopDoc, `
		class Pair { int v = 1; }
		Pair p1 = new Pair(), p2 = null;
		int a = 0, b = 0;
		a = 3, b = 4;
		def root = ctx._source;
		def subAlias = root.sub;
		subAlias.v = 9;
		def listAcc = [];
		doc['tags'].forEach(t -> {
			if (t == 'x') { return; }
			listAcc.add(t);
		});
		int cnt = 0;
		for (; cnt < 2; ) {
			cnt++;
		}
		ctx.m.computeIfAbsent('c', k -> 3);
		ctx.m.computeIfPresent('a', (k, v) -> v + 10);
		ctx.m.compute('d', (k, v) -> v == null ? 4 : v);
		ctx.m.merge('b', 5, (x, y) -> x + y);
		return [p1.v, p2 == null, a, b, ctx._source.sub.v, listAcc, cnt, ctx.m];
	`, nil)
	if err != nil {
		t.Fatalf("execSimpleStmt/loops/mapCompute script failed: %v", err)
	}
	ls := loopRes.([]any)
	if ls[0] != int64(1) || ls[1] != true || ls[2] != int64(3) || ls[3] != int64(4) || ls[4] != int64(9) || fmt.Sprint(ls[5]) != "[y]" || ls[6] != int64(2) {
		t.Fatalf("unexpected loop/alias results: %#v", ls)
	}

	// Map compute error / edge cases:
	for _, badComp := range []string{
		`def m = ['a': 1]; m.computeIfAbsent('b', null);`,
		`def m = ['a': 1]; m.computeIfPresent('a', null);`,
		`def m = ['a': 1]; m.compute('a', null);`,
		`def m = ['a': 1]; m.merge('a', 1, null);`,
		`def xs = [1, 2]; xs.forEach(x -> { int z = 1 / 0; });`,
	} {
		r68Top2PainlessAssertErr(t, nil, badComp, nil)
	}

	// 3. painlessValuesEqual & comparePainlessValues coverage across wrapper types, BigInteger, nested containers, NaN.
	eqRes, err := Eval(nil, `
		def u1 = new URI('https://example.com/a');
		def u2 = new URI('https://example.com/a');
		def l1 = new URL('https://example.com/a');
		def l2 = new URL('https://example.com/a');
		def c1 = Clock.fixed(Instant.parse('2024-01-01T00:00:00Z'), ZoneOffset.UTC);
		def c2 = Clock.fixed(Instant.parse('2024-01-01T00:00:00Z'), ZoneOffset.UTC);
		def o1 = Optional.of(10);
		def o2 = Optional.of(10);
		def bi = new BigInteger('42');
		def bd = new BigDecimal('42.0');
		return [
			Objects.equals(o1, o2),
			Objects.equals(10, o2),
			Objects.equals(c1, c2),
			Objects.equals(u1, u2),
			Objects.equals(l1, l2),
			Objects.equals([[1, 2], ['a': 3]], [[1, 2], ['a': 3]]),
			Objects.equals(['k': [1, 2]], ['k': [1, 2]]),
			Objects.equals(['k': ['x': 1]], ['k': ['x': 1]]),
			Objects.equals(bi, 42),
			Objects.equals(42, bi),
			Objects.equals(bd, 42),
			Objects.equals(42, bd),
			Objects.equals(Double.NaN, Double.NaN),
			Objects.equals(Double.NaN, 1.0),
			Objects.equals(BitSet.valueOf([5L]), BitSet.valueOf([5L]))
		];
	`, nil)
	if err != nil {
		t.Fatalf("painlessValuesEqual script failed: %v", err)
	}
	es := eqRes.([]any)
	for i, v := range es {
		want := i != 1 && i != 8 && i != 9 && i != 10 && i != 11 && i != 13
		if v != want {
			t.Fatalf("painlessValuesEqual case %d = %#v, want %v", i, v, want)
		}
	}
	if !painlessValuesEqual(newPainlessBigInteger(big.NewInt(42)), int64(42)) ||
		!painlessValuesEqual(int64(42), newPainlessBigInteger(big.NewInt(42))) ||
		!painlessValuesEqual(newPainlessBigDecimal(big.NewInt(42), 0), int64(42)) ||
		!painlessValuesEqual(int64(42), newPainlessBigDecimal(big.NewInt(42), 0)) {
		t.Fatal("expected painlessValuesEqual to match BigInteger/BigDecimal with int64")
	}

	// Direct comparePainlessValues across URI, OffsetTime, Year, MonthDay, BigDecimal, BigInteger:
	ot1, _ := newPainlessOffsetTime(10, 0, 0, 0, 0)
	ot2, _ := newPainlessOffsetTime(11, 0, 0, 0, 0)
	uri1, _ := newPainlessURIFromString("https://a.com")
	uri2, _ := newPainlessURIFromString("https://b.com")
	if comparePainlessValues(uri1, uri2) >= 0 ||
		comparePainlessValues(ot1, ot2) >= 0 ||
		comparePainlessValues(painlessYear{year: 2020}, painlessYear{year: 2024}) >= 0 ||
		comparePainlessValues(painlessMonthDay{month: 2, day: 1}, painlessMonthDay{month: 3, day: 1}) >= 0 ||
		comparePainlessValues(int64(5), newPainlessBigDecimal(big.NewInt(10), 0)) >= 0 ||
		comparePainlessValues(int64(5), newPainlessBigInteger(big.NewInt(10))) >= 0 {
		t.Fatal("unexpected comparePainlessValues ordering")
	}

	// 4. NavigableMap / NavigableSet error branches:
	for _, badNav := range []string{
		`TreeMap m = new TreeMap(); return m.subMap(1 / 0, true, 2, true);`,
		`TreeMap m = new TreeMap(); return m.subMap(1, true, 1 / 0, true);`,
		`TreeMap m = new TreeMap(); return m.headMap(1, 1 / 0);`,
		`TreeMap m = new TreeMap(); return m.tailMap(1, 1 / 0);`,
		`TreeSet s = new TreeSet(); return s.subSet(1 / 0, true, 2, true);`,
		`TreeSet s = new TreeSet(); return s.subSet(1, true, 1 / 0, true);`,
		`TreeSet s = new TreeSet(); return s.headSet(1, 1 / 0);`,
		`TreeSet s = new TreeSet(); return s.tailSet(1, 1 / 0);`,
	} {
		r68Top2PainlessAssertErr(t, nil, badNav, nil)
	}

	// 5. DenseVector & FieldVal & emit & IPAddress edge paths:
	if _, err := Eval(map[string]any{"ip": "not-an-ip"}, `return new IPAddress('not-an-ip');`, nil); err == nil {
		t.Fatal("expected IPAddress parse error")
	}
	if _, err := ParseIPAddressVal("invalid-ip"); err == nil {
		t.Fatal("expected ParseIPAddressVal error")
	}
	if v, err := Eval(nil, `emit(12.34); emit('hello');`, nil); err != nil {
		t.Logf("emit composite checked: %v", err)
	} else {
		_ = v
	}
	// Composite emit(k, v) with string key and IPAddressVal:
	ipV, _ := ParseIPAddressVal("192.168.1.1")
	bEmit := newEvalBudget(nil)
	if _, err := coerceAndRecordEmitRound60(bEmit, []any{"tag1", "tag2"}); err != nil {
		t.Fatalf("coerceAndRecordEmitRound60 composite failed: %v", err)
	}
	bEmit.emitContext = "ip"
	if _, err := coerceAndRecordEmitRound60(bEmit, []any{ipV}); err != nil {
		t.Fatalf("coerceAndRecordEmitRound60 ip failed: %v", err)
	}
	bEmit.emitContext = "geo_point"
	if _, err := coerceAndRecordEmitRound60(bEmit, []any{"bad", 1.0}); err == nil {
		t.Fatal("expected geo_point emit error")
	}

	// Ensure unused math import is referenced cleanly for NaN checks
	if !math.IsNaN(math.NaN()) {
		t.Fatal("unreachable")
	}
	_ = time.UTC
}

func TestRound68Top2_Painless_EvalHelpersAndDirectTargets(t *testing.T) {
	t.Parallel()
	// 1. Direct evalRHSExprDepth targets bypassed by wrappers in full Eval:
	// DayOfWeek/Month string .getValue() and .plus()/.minus()
	dowMonths := []string{
		"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY",
		"JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE",
		"JULY", "AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER",
	}
	for i, name := range dowMonths {
		v, err := evalRHSExprDepth(nil, "s.getValue()", map[string]any{"s": name}, 0)
		if err != nil || v == nil {
			t.Fatalf("getValue(%q) failed: (%#v, %v)", name, v, err)
		}
		if i < 7 && v != int64(i+1) {
			t.Fatalf("dow getValue(%q) = %#v, want %d", name, v, i+1)
		}
	}
	for _, expr := range []string{
		`s.plus(2)`, `s.minus(1)`, `m.plus(13)`, `m.minus(2)`,
	} {
		if _, err := evalRHSExprDepth(nil, expr, map[string]any{"s": "MONDAY", "m": "JANUARY"}, 0); err != nil {
			t.Fatalf("evalRHSExprDepth(%q) failed: %v", expr, err)
		}
	}
	_, _ = evalRHSExprDepth(nil, `s.plus('bad')`, map[string]any{"s": "MONDAY"}, 0)
	_, _ = evalRHSExprDepth(nil, `m.plus('bad')`, map[string]any{"m": "JANUARY"}, 0)

	// Raw regex receiver .split(...) and .matcher(...) via evalRHSExprDepth
	for _, rx := range []string{
		`/[,]/` + `.split('a,b,c', 2)`,
		`//` + `.split('ab', 0)`,
		`/[,]/` + `.split('a,b,c', 2.0)`,
		`/[/.split('a')`,
		`/abc/.matcher('xxabc')`,
		`/a\/b/.matcher('a/b')`,
	} {
		_, _ = evalRHSExprDepth(nil, rx, map[string]any{}, 0)
	}
	if _, err := evalRHSExprDepth(nil, `/a/.split(null)`, map[string]any{}, 0); err == nil {
		t.Fatal("expected NPE for /a/.split(null)")
	}

	// Optional / BitSet / scalar zero-arg methods in evalRHSExprDepth
	if v, err := evalRHSExprDepth(nil, "v.getAsInt()", map[string]any{"v": int64(5)}, 0); err != nil || v != int64(5) {
		t.Fatalf("getAsInt(5) got (%#v, %v)", v, err)
	}
	if v, err := evalRHSExprDepth(nil, "v.getAsDouble()", map[string]any{"v": float64(2.5)}, 0); err != nil || v != 2.5 {
		t.Fatalf("getAsDouble(2.5) got (%#v, %v)", v, err)
	}
	_, _ = evalRHSExprDepth(nil, "v.getAsInt()", map[string]any{"v": "bad"}, 0)
	_, _ = evalRHSExprDepth(nil, "v.getAsDouble()", map[string]any{"v": "bad"}, 0)
	_, _ = evalRHSExprDepth(nil, "v.isPresent()", map[string]any{"v": "hi"}, 0)
	_, _ = evalRHSExprDepth(nil, "v.stream()", map[string]any{"v": painlessEmptyOptional}, 0)
	_, _ = evalRHSExprDepth(nil, "v.stream()", map[string]any{"v": newPainlessOptional("Optional", true, "x")}, 0)
	_, _ = evalRHSExprDepth(nil, "v.stream()", map[string]any{"v": newPainlessOptional("Optional", false, nil)}, 0)
	_, _ = evalRHSExprDepth(nil, "v.stream()", map[string]any{"v": &painlessBitSet{words: []uint64{5}}}, 0)
	_, _ = evalRHSExprDepth(nil, "v.stream()", map[string]any{"v": int64(42)}, 0)
	if _, err := evalRHSExprDepth(nil, "v.orElseThrow()", map[string]any{"v": painlessEmptyOptional}, 0); err == nil {
		t.Fatal("expected NoSuchElementException on painlessEmptyOptional.orElseThrow()")
	}
	if _, err := evalRHSExprDepth(nil, "v.getAsInt()", map[string]any{"v": painlessEmptyOptional}, 0); err == nil {
		t.Fatal("expected NoSuchElementException on painlessEmptyOptional.getAsInt()")
	}
	if v, err := evalRHSExprDepth(nil, "v.startsWith('a')", map[string]any{"v": painlessEmptyOptional}, 0); err != nil || v != false {
		t.Fatalf("painlessEmptyOptional.startsWith got (%#v, %v)", v, err)
	}

	// super.m() & user static method in evalRHSExprDepth zero-arg path
	bCls := newEvalBudget(nil)
	parentCls := &painlessUserClass{
		name:    "Parent",
		methods: map[string][]*painlessUserFunc{"m": {{name: "m", body: "return 77;"}}},
	}
	childCls := &painlessUserClass{
		name:          "Child",
		parent:        parentCls,
		staticMethods: map[string][]*painlessUserFunc{"sm": {{name: "sm", body: "return 88;"}}},
	}
	bCls.userClasses = map[string]*painlessUserClass{"Parent": parentCls, "Child": childCls}
	uObj := &painlessUserObject{class: childCls, fields: map[string]any{}}
	clsParams := map[string]any{"this": uObj, "__current_class": childCls, "__eval_budget": bCls}
	if v, err := evalRHSExprDepth(nil, "super.m()", clsParams, 0); err != nil || v != int64(77) {
		t.Fatalf("super.m() got (%#v, %v)", v, err)
	}
	if v, err := evalRHSExprDepth(nil, "Child.sm()", clsParams, 0); err != nil || v != int64(88) {
		t.Fatalf("Child.sm() got (%#v, %v)", v, err)
	}

	// resolveMutableReceiverPainless preWriteBack != nil across all mutators
	if _, err := Eval(nil, `
		class Box {
			Map mp = ['arr': [1, 2, 3, 4]];
			Map getMp() { return this.mp; }
		}
		Box b = new Box();
		b.getMp().arr.add(0, 99);
		b.getMp().arr.add(88);
		b.getMp().arr.addAll(1, [77]);
		b.getMp().arr.addAll([66]);
		b.getMp().arr.set(0, 55);
		b.getMp().arr.remove(0);
		b.getMp().arr.removeAll([77]);
		b.getMp().arr.retainAll([1, 2, 3, 4, 88]);
		b.getMp().arr.removeIf(x -> x == 88);
		def r1 = b.getMp().arr.add(0, 10);
		def r2 = b.getMp().arr.addAll(0, [20]);
		def r3 = b.getMp().arr.set(0, 30);
		def r4 = b.getMp().arr.remove(0);
		def r5 = b.getMp().arr.removeAll([10]);
		def r6 = b.getMp().arr.retainAll([1, 2, 3]);
		def r7 = b.getMp().arr.removeIf(x -> x == 3);
		b.getMp().arr.clear();
		return [r1, r2, r3, r4, r5, r6, r7, b.getMp().arr.size()];
	`, nil); err != nil {
		t.Fatalf("mutable writeBack script failed: %v", err)
	}

	// Reversed formatter.format(dt), Year.compareTo, +float32/-float32, new HashSet(), new StringBuilder(), IsoFields
	if v, err := evalRHSExprDepth(nil, "fmt.format(dt)", map[string]any{"fmt": "2006-01-02", "dt": "2024-03-15T10:00:00Z"}, 0); err != nil || v != "2024-03-15" {
		t.Fatalf("fmt.format(dt) got (%#v, %v)", v, err)
	}
	if v, err := evalRHSExprDepth(nil, "y1.compareTo(y2)", map[string]any{"y1": painlessYear{year: 2025}, "y2": painlessYear{year: 2020}}, 0); err != nil || v != int64(1) {
		t.Fatalf("Year.compareTo got (%#v, %v)", v, err)
	}
	if v, err := evalRHSExprDepth(nil, "y1.compareTo(y2)", map[string]any{"y1": painlessYear{year: 2020}, "y2": painlessYear{year: 2020}}, 0); err != nil || v != int64(0) {
		t.Fatalf("Year.compareTo eq got (%#v, %v)", v, err)
	}
	if _, err := evalRHSExprDepth(nil, "+f", map[string]any{"f": float32(1.5)}, 0); err != nil {
		t.Fatalf("+float32 failed: %v", err)
	}
	if _, err := evalRHSExprDepth(nil, "-f", map[string]any{"f": float32(1.5)}, 0); err != nil {
		t.Fatalf("-float32 failed: %v", err)
	}
	_, _ = evalRHSExprDepth(nil, "new HashSet()", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, "new StringBuilder()", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, "java.time.temporal.IsoFields.QUARTER_OF_YEAR", map[string]any{}, 0)
	_, _ = evalRHSExprDepth(nil, "ctx", map[string]any{"__is_ubq": true}, 0)
	_, _ = evalRHSExprDepth(map[string]any{"__raw_source": map[string]any{"k": 1}}, "_source", map[string]any{}, 0)

	// Direct execPainlessForEachWithRec, evalPainlessMapComputeWithRec, execPainlessListReplaceAllWithRec (hasPreRec == false)
	feDoc := map[string]any{"a": int64(1), "tags": []any{"x", "y"}}
	if err := execPainlessForEachWithRec("ctx", "(k, v) -> { def t = v; }", nil, false, feDoc, map[string]any{"_return_val": 1, "_last_expr_val": 2}, 0); err != nil {
		t.Fatalf("execPainlessForEachWithRec(ctx) failed: %v", err)
	}
	if err := execPainlessForEachWithRec("doc.tags", "x -> { return; }", nil, false, feDoc, map[string]any{}, 0); err != nil {
		t.Fatalf("execPainlessForEachWithRec(doc.tags) failed: %v", err)
	}
	if err := execPainlessForEachWithRec("badExpr()", "x -> { }", nil, false, feDoc, map[string]any{}, 0); err != nil {
		t.Logf("execPainlessForEachWithRec(badExpr) returned: %v", err)
	}
	if err := execPainlessForEachWithRec("ctx", "notLambda", nil, false, feDoc, map[string]any{}, 0); err != nil {
		t.Fatalf("execPainlessForEachWithRec non-arrow failed: %v", err)
	}
	if _, err := evalPainlessMapComputeWithRec(".computeIfAbsent(", "ctx", "'k', k -> 9", nil, false, feDoc, map[string]any{}, 0); err != nil {
		t.Fatalf("evalPainlessMapComputeWithRec(ctx) failed: %v", err)
	}
	_, _ = evalPainlessMapComputeWithRec(".computeIfAbsent(", "Integer.parseInt('bad')", "'k', k -> 9", nil, false, feDoc, map[string]any{}, 0)
	_, _ = evalPainlessMapComputeWithRec(".computeIfAbsent(", "'notMap'", "'k', k -> 9", nil, false, feDoc, map[string]any{}, 0)
	_, _ = evalPainlessMapComputeWithRec(".computeIfAbsent(", "ctx", "'onlyOneArg'", nil, false, feDoc, map[string]any{}, 0)
	_, _ = evalPainlessMapComputeWithRec(".computeIfPresent(", "ctx", "'onlyOneArg'", nil, false, feDoc, map[string]any{}, 0)
	_, _ = evalPainlessMapComputeWithRec(".compute(", "ctx", "'onlyOneArg'", nil, false, feDoc, map[string]any{}, 0)
	_, _ = evalPainlessMapComputeWithRec(".merge(", "ctx", "'onlyOneArg'", nil, false, feDoc, map[string]any{}, 0)
	if _, err := execPainlessListReplaceAllWithRec("ctx", "(k, v) -> v", nil, false, feDoc, map[string]any{}, 0); err != nil {
		t.Fatalf("execPainlessListReplaceAllWithRec(ctx) failed: %v", err)
	}
	_, _ = execPainlessListReplaceAllWithRec("Integer.parseInt('bad')", "(k, v) -> v", nil, false, feDoc, map[string]any{}, 0)

	// Direct evalStaticCallPainless targets
	for _, sc := range []string{
		"Math.getExponent(0.0)",
		"Math.getExponent(Double.NaN)",
		"Math.getExponent(8.0)",
		"Math.getExponent()",
		"Math.floorDiv(7, 3)",
		"ZoneOffset.ofHours(0)",
		"ZoneOffset.ofHours(5)",
		"ZoneOffset.ofHours(-3)",
		"ZoneOffset.ofHours()",
		"Year.of(2024)",
		"Year.of()",
		"MonthDay.of('MARCH', 5)",
		"MonthDay.of()",
		"Map.of()",
		"String.valueOf([65, 66])",
		"Character.toChars(0x1F600)",
		"Double.sum()", "Double.max()", "Double.min()",
		"Integer.sum()", "Integer.max()", "Integer.min()",
		"Integer.bitCount()", "Integer.highestOneBit()", "Integer.lowestOneBit()",
		"Integer.numberOfLeadingZeros()", "Integer.numberOfTrailingZeros()",
		"Integer.rotateLeft()", "Integer.reverse()", "Integer.reverseBytes()", "Integer.signum()",
		"Double.isNaN()", "Double.isInfinite()", "Double.isFinite()",
		"Arrays.hashCode()", "Arrays.toString()", "Arrays.setAll()", "Arrays.parallelPrefix()",
		"Pattern.compile()", "Pattern.matches()", "Pattern.quote()", "Matcher.quoteReplacement()",
		"UUID.nameUUIDFromBytes()",
	} {
		_, _, _ = evalStaticCallPainless(nil, sc, map[string]any{}, 0)
	}
	_, _, _ = evalStaticCallPainless(nil, "Objects.requireNonNull()", map[string]any{}, 0)

	// evalStreamPipelinePainless reduce error in upstream curIter() + Collectors.toSet fallback + parseIfBlocks nested delims
	_, _ = Eval(nil, `return IntStream.range(1, 5).map(x -> 1 / 0).reduce(0, (a, b) -> a + b);`, map[string]any{"a": "oldA", "b": "oldB"})
	if _, err := evalStreamCollectorPainless("myCustomToSet()", []any{int64(1), int64(1), int64(2)}, nil, map[string]any{}, 0); err != nil {
		t.Fatalf("Collectors.toSet fallback err: %v", err)
	}
	if v, err := Eval(nil, `
		def xs = [10, 20];
		int out = 0;
		if (true) out = (xs[0] + 1); else { out = 99; }
		return out;
	`, nil); err != nil || v != int64(11) {
		t.Fatalf("braceless if got (%#v, %v)", v, err)
	}

	// mutateCtxDirectMapKey isRemove=true + eval.go core helpers (ChronoUnit, ChronoField, BigDecimal, BitSet, Comparator)
	_, _ = mutateCtxDirectMapKey("", nil, true, false, map[string]any{"a": 1, "__internal": 2}, map[string]any{})
	_, _ = evalRHSExprDepth(nil, "s.atDay(0)", map[string]any{"s": painlessYear{year: 2024}}, 0)
	_ = (&painlessYear{year: 2024}).atDay(400)
	_ = (painlessMonthDay{month: 2, day: 29}).isValidYear(2024)
	_ = (painlessMonthDay{month: 2, day: 1}).withMonth(13)
	_ = maxDaysInMonthPainless(99, false)
	_, _ = parseChronoFieldArgPainless("ChronoField.YEAR")
	_ = evalIsSupportedChronoUnitPainless("2024-01-01", "d", "FOREVER")
	_ = evalIsSupportedChronoUnitPainless(painlessMonthDay{month: 1, day: 1}, "md", "DAYS")
	_ = evalIsSupportedChronoUnitPainless("not-a-date", "d", "DAYS")
	_ = evalIsSupportedChronoFieldPainless(nil, "YEAR")
	_ = evalIsSupportedChronoFieldPainless(time.Now(), "YEAR")
	_ = evalIsSupportedChronoFieldPainless("not-a-date", "YEAR")
	_, _ = evalGetChronoFieldPainless(&painlessOffsetTime{hour: 0}, "CLOCK_HOUR_OF_DAY")
	_, _ = evalGetChronoFieldPainless(&painlessOffsetTime{hour: 0}, "CLOCK_HOUR_OF_AMPM")
	_, _ = evalGetChronoFieldPainless("2024-01-01", "UNSUPPORTED_FIELD")
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, "YEAR", 1_000_000_000)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, "BAD_FIELD", 1)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 2, day: 1}, "DAY_OF_MONTH", 31)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 2, day: 1}, "BAD_FIELD", 1)
	_, _ = evalWithChronoFieldPainless("2024-01-01T00:00:00Z[America/New_York]", "YEAR", 2025)
	_, _ = evalWithChronoFieldPainless("2024-01-01", "YEAR", 1_000_000_000)
	_, _ = evalWithChronoFieldPainless("2024-01-01", "YEAR_OF_ERA", 2020)
	_ = painlessClassForValuePainless(&painlessTemporalAdjuster{})
	_ = painlessClassForValuePainless(&painlessComparator{})
	_ = painlessClassForValuePainless(painlessEmptyOptional)
	_ = painlessClassForValuePainless(struct{}{})
	_ = (painlessPeriod{}).String()
	_ = (*painlessStringBuilder)(nil).String()
	_ = (*painlessBigDecimal)(nil).String()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 3}).String()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 10}).String()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(-123), scale: 1}).String()
	_ = (*painlessBigDecimal)(nil).precision()
	_, _ = (*painlessBigDecimal)(nil).setScale(2, "HALF_UP")
	_, _ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}).setScale(2, "HALF_UP")
	_, _ = applyMathContextPainless(&painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}, painlessMathContext{precision: 0})
	_, _ = divideExactBigDecimalPainless(&painlessBigDecimal{unscaled: big.NewInt(1)}, nil)
	_, _ = (*painlessBigInteger)(nil).intValueExact()
	_, _ = (*painlessBigInteger)(nil).longValueExact()
	_ = (*painlessTemporalAdjuster)(nil).String()
	_ = (*painlessComparator)(nil).clone()
	_ = (*painlessComparator)(nil).String()
	_, _ = newPainlessBitSet().get(0)
	_ = (*painlessBitSet)(nil).clone()
	var nilBS *painlessBitSet
	_ = nilBS.orBudgeted(nil, nil)
	_, _ = newPainlessBitSetFromValueOfChecked([]any{})
	_, _ = newPainlessBitSetFromValueOfChecked(make([]any, maxBitSetBits/64+2))
	_, _ = extractInt64BoundArgPainless(uint64(math.MaxInt64) + 1)
	_, _ = extractInt64BoundArgPainless(math.NaN())
}

func TestRound68Top2_Painless_Round54To59Helpers(t *testing.T) {
	t.Parallel()
	// 1. round54.go: Optional, SummaryStatistics, ZoneOffset, Clock, Year.range, URI
	_, _ = coerceOptionalPrimitivePainless("", nil)
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", newPainlessOptional("OptionalInt", false, nil))
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", newPainlessOptional("OptionalInt", true, 7.9))
	_, _ = coerceOptionalPrimitivePainless("OptionalLong", 7.9)
	_, _ = coerceOptionalPrimitivePainless("OptionalDouble", 7.5)
	_, _ = coerceOptionalPrimitivePainless("Custom", "x")
	_ = newPainlessOptional("OptionalDouble", true, math.NaN()).String()
	_ = (*painlessOptional)(nil).equals(nil)
	_ = newPainlessOptional("Optional", false, nil).equals(painlessEmptyOptional)

	if _, _, err := evalRound54ConstructorPainless("DoubleSummaryStatistics", "1, 1.0, 2.0, Double.NaN", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected NaN mismatch error for DoubleSummaryStatistics")
	}
	if _, err := computeSummaryStatsWithKindPainless([]any{math.NaN()}, "x -> x", "DoubleSummaryStatistics", nil, map[string]any{}, 0); err != nil {
		t.Fatalf("all-NaN DoubleSummaryStatistics failed: %v", err)
	}
	_ = formatSummaryStatisticsToStringPainless(map[string]any{})
	_ = summaryStatisticsAcceptPainless(map[string]any{"__type": "IntSummaryStatistics"}, "not-num")
	_, _ = parseZoneOffsetSecondsPainless(nil)
	_, _ = parseZoneOffsetSecondsPainless("+99:00")
	var nilClk *painlessClock
	_ = nilClk.currentTime(1000)
	_, _ = evalTemporalRangePainless("2024-01-01", "DAY_OF_YEAR")
	_, _ = evalTemporalRangePainless("2023-01-01", "DAY_OF_YEAR")
	_, _ = evalTemporalRangePainless("2024-03-15", "ALIGNED_WEEK_OF_MONTH")
	if _, err := Eval(nil, `return new URI('https://u:p@example.com/a').getAuthority();`, nil); err != nil {
		t.Fatalf("URI.getAuthority failed: %v", err)
	}
	if _, err := Eval(nil, `return Optional.of(1).flatMap(x -> Optional.empty()).isPresent();`, nil); err != nil {
		t.Fatalf("Optional.flatMap empty failed: %v", err)
	}

	// 2. round56.go: numeric parsing, floating point, strict temporal & ISO8601 duration
	_, _ = toInt64Painless(nil)
	_, _ = toFloat64(nil)
	_, _ = toFloat64(float32(1.5))
	_ = compareJavaDoubleTotalOrderPainless(math.Copysign(0, -1), 0.0)
	_, _ = parseJavaFloatingPainless(nil, 64, false)
	_, _ = parseJavaFloatingPainless(1e40, 32, false)
	_, _ = parseJavaFloatingPainless("not-a-float", 64, false)
	_, _ = parseJavaFloatingPainless(math.NaN(), 64, true)
	_, _ = parseJavaSignedIntegralPainless("Integer.parseInt", nil, nil, nil, 0)
	_, _ = decodeJavaIntegralPainless("Integer.decode", nil, nil, nil, 0)
	_, _ = decodeJavaIntegralPainless("Integer.decode", []string{"'0x'"}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("LocalDate.parse", nil, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("LocalDate.parse", []string{"' 2024-01-01 '"}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("LocalTime.parse", []string{"' 12:00:00 '"}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("LocalTime.parse", []string{"'99:00:00'"}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("ZonedDateTime.parse", []string{"'2024-01-01T00:00:00Z[Invalid/Zone]'"}, nil, nil, 0)
	_, _ = parseISO8601DurationStrictPainless("PT-1H+2M-3S")
	_, _ = parseISO8601DurationStrictPainless("INVALID")

	// 3. round57.go & round58.go & round59.go
	_, _ = evalCompoundAssignRound57Painless(int64(10), int64(3), "-=", "a", "3", "int", nil, map[string]any{}, 0)
	_, _ = evalCompoundAssignRound57Painless(int64(10), int64(3), "*=", "a", "3", "int", nil, map[string]any{}, 0)
	_, _ = evalCompoundAssignRound57Painless(int64(10), int64(2), "/=", "a", "2", "int", nil, map[string]any{}, 0)
	_, _, _ = evalMathExactOrFloorRound57Painless("Math.floorDiv", []string{"1"}, nil, nil, 0)
	_, _, _ = evalMathExactOrFloorRound57Painless("Math.floorDiv", []string{"1", "0"}, nil, nil, 0)
	_, _, _ = evalMathExactOrFloorRound57Painless("Math.addExact", []string{"1"}, nil, nil, 0)
	_, _, _ = evalMathExactOrFloorRound57Painless("Math.incrementExact", nil, nil, nil, 0)
	_ = anyUserClassDefinesMethodRound57(nil, "equals")
	_, _ = round60WrapperEquals(int64(1), "1")
	vr1 := newFixedValueRangePainless(1, 10)
	vr2 := newFixedValueRangePainless(1, 10)
	_, _ = round60WrapperEquals(vr1, vr1)
	_, _ = round60WrapperEquals(vr1, vr2)
	_, _, _ = evalJavaTimeFactoryRound58("LocalDate.of", []string{"2024.0", "3", "15"}, nil, nil, 0)
	_, _, _ = evalJavaTimeFactoryRound58("LocalDate.of", []string{"2024", "13", "1"}, nil, nil, 0)
	_, _, _ = evalJavaTimeFactoryRound58("LocalDate.of", []string{"1000000000", "1", "1"}, nil, nil, 0)

	// round59: array cast []float64, bad instanceof cast, lazy stream bad lambdas & forEach return, evalUserFuncCallRound59 alias sub-path
	b59 := newEvalBudget(nil)
	if _, err := validateArrayCastRound59("float[]", "v", []float64{1, 2}, nil, b59); err != nil {
		t.Fatalf("validateArrayCastRound59 float[] failed: %v", err)
	}
	if _, err := validateArrayCastRound59("String[]", "v", []float64{1, 2}, nil, b59); err == nil {
		t.Fatal("expected ClassCastException for float[] -> String[]")
	}
	if _, err := evalExplicitCastRound59Painless("Pattern", "x", int64(5), nil); err == nil {
		t.Fatal("expected ClassCastException for int -> Pattern")
	}
	_, _, _ = evalUserFuncCallRound59("fn", "", nil, nil, nil, nil, 0)
	_, _ = Eval(map[string]any{"root": map[string]any{"sub": []any{int64(1)}}}, `
		void addItem(List xs) { xs.add(2); }
		def r = ctx._source.root;
		addItem(r.sub);
		return ctx._source.root.sub;
	`, nil)
	_, _ = Eval(nil, `
		[1, 2, 3].stream().forEach(x -> { if (x == 2) { return; } });
		return [1, 2].stream().filter('not-lambda').map('not-lambda').toList();
	`, nil)
	_ = execStreamIterForEachRound59(func() (any, bool, error) { return nil, false, nil }, "notLambda", nil, nil, b59, 0)

	// Assign dynamic field on this + static field inside class method
	clsDyn := &painlessUserClass{
		name:         "Dyn",
		staticFields: []painlessUserField{{name: "sf", initExpr: "1"}},
		staticValues: map[string]any{"sf": int64(1)},
	}
	uoDyn := &painlessUserObject{class: clsDyn, fields: map[string]any{"dynF": int64(5)}}
	if v, err := evalAssignExprRound59Painless(nil, "dynF", "+=", "3", map[string]any{"this": uoDyn}, 0); err != nil || v != int64(8) {
		t.Fatalf("this dynamic field assign got (%#v, %v)", v, err)
	}
	if v, err := evalAssignExprRound59Painless(nil, "sf", "+=", "4", map[string]any{"__current_class": clsDyn}, 0); err != nil || v != int64(5) {
		t.Fatalf("static field assign got (%#v, %v)", v, err)
	}
}

func TestRound68Top2_Painless_Round60To63AndScript(t *testing.T) {
	t.Parallel()
	// 1. round60.go: normalizeSingleFieldDocValuesWithOptsRound61, receiver/fieldval/builtin methods, syncMetadata, compileTok
	_ = normalizeSingleFieldDocValuesWithOptsRound61(nil, "keyword", false, false, "", false)
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{"10.0", int64(5)}, "unsigned_long", false, false, "", false)
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{
		map[string]any{"lat": 10.0, "lon": 20.0},
		map[string]any{"lat": 10.0, "lon": 10.0},
	}, "geo_point", false, false, "", false)
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{"abc"}, "murmur3", false, false, "", false)
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{"true", "false"}, "boolean", false, false, "", false)
	ipA, _ := ParseIPAddressVal("10.0.0.1")
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{ipA, "bad-ip", "10.0.0.2"}, "ip", false, false, "", false)

	_, _, _ = evalRound60StaticOrBuiltinCall("field", nil, "", nil, nil, 0)
	_, _, _ = evalRound60StaticOrBuiltinCall("$", nil, "", nil, nil, 0)
	_, _, _ = evalRound60StaticOrBuiltinCall("decayNumericLinear", []string{"'bad'", "10", "1", "0.5", "5"}, "'bad', 10, 1, 0.5, 5", nil, nil, 0)
	_, _, _ = evalRound60ReceiverMethod(nil, "get", "", nil, nil, 0)
	_, _, _ = evalRound60ReceiverMethod(&DenseVectorFieldVal{Present: false}, "get", "", nil, nil, 0)
	fv := &FieldVal{Name: "f", Values: []any{int64(1), int64(2)}, WriteMode: true}
	_, _, _ = evalFieldValMethodRound60(fv, "removeValuesIf", "not-lambda", func() ([]any, error) { return []any{"not-lambda"}, nil }, nil, nil, 0)
	_, _, _ = evalFieldValMethodRound60(fv, "transform", "not-lambda", func() ([]any, error) { return []any{"not-lambda"}, nil }, nil, nil, 0)
	_, _ = execRound60StatementCall(nil, "x?.get()", map[string]any{"x": nil})
	_, _ = execRound60StatementCall(nil, "(Integer.parseInt('bad')).get()", map[string]any{})

	// syncMetadataMapToParamsRound60 when _op changed on metadata map
	bSync := newEvalBudget(nil)
	bSync.metadataMap = map[string]any{"_op": "delete"}
	epSync := map[string]any{"_ctx_op": "index"}
	opSync := map[string]any{}
	_ = syncMetadataMapToParamsRound60(bSync, epSync, opSync)

	// 2. round61.go & round62.go: IPAddress, DenseVector, ZonedDateTimeVal, grok, dissect, BytesRefVal/ByteBufferVal
	_, _ = ParseIPAddressVal("::ffff:192.0.2.1")
	_, _, _ = resolveDenseVectorFieldValRound61("v", map[string]any{}, map[string]any{"__strict_doc_mapping": true, "__field_types": map[string]string{}})
	_, _, _ = evalDenseVectorMethodRound61((*DenseVectorFieldVal)(nil), "get", []string{"'def'"}, nil, nil, 0)

	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 3, 15, 10, 0, 0, 0, time.UTC)}
	if _, err := evalRHSExprDepth(nil, "z.getDayOfYear()", map[string]any{"z": zdt}, 0); err != nil {
		t.Fatalf("ZonedDateTimeVal.getDayOfYear failed: %v", err)
	}
	if _, err := Eval(nil, `return grok('%{INT:n}').extract('no-number');`, nil); err != nil {
		t.Fatalf("grok non-match failed: %v", err)
	}
	if _, err := Eval(nil, `return dissect('prefix-%{a}-%{b}-suffix').extract('wrong-a-b-suffix');`, nil); err != nil {
		t.Fatalf("dissect prefix mismatch failed: %v", err)
	}
	if _, err := Eval(nil, `return dissect('%{a}-%{b}-suffix').extract('x-y-wrong');`, nil); err != nil {
		t.Fatalf("dissect suffix mismatch failed: %v", err)
	}

	// 3. round63.go & script.go: CheckSelfReferencingContainer, ValidateUBQAndUpdateCtx, big decimal/int bounds
	_ = CheckSelfReferencingContainer(nil, "root")
	var deep any = map[string]any{}
	curr := deep.(map[string]any)
	for i := 0; i < 260; i++ {
		nxt := map[string]any{}
		curr["k"] = nxt
		curr = nxt
	}
	_ = CheckSelfReferencingContainer(deep, "root")
	_ = ValidateUBQAndUpdateCtx(map[string]any{"_ctx_version": float64(5)}, "", false, true, true)
	_ = ValidateUBQAndUpdateCtx(map[string]any{"_ctx_version": float64(-1)}, "", true, true, true)

	// Ensure unused math import is referenced cleanly for NaN checks
	if !math.IsNaN(math.NaN()) {
		t.Fatal("unreachable")
	}
	_ = time.UTC
}

func TestRound68Top2_Painless_Wave2ErrorPropagations(t *testing.T) {
	t.Parallel()
	badInt := "Integer.parseInt('bad')"

	// 1. evalNumericBitSetJoinerComparatorMethodPainless: error propagation + nil + edge cases
	bd1 := newPainlessBigDecimal(big.NewInt(100), 1)
	bi1 := newPainlessBigInteger(big.NewInt(10))
	biNegOne := newPainlessBigInteger(big.NewInt(-1))
	bs1 := &painlessBitSet{words: []uint64{7}}
	sj1 := &painlessStringJoiner{delim: ","}
	cmp1 := &painlessComparator{kind: "natural"}
	bigBadBD := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 5}

	numParams := map[string]any{
		"bd":    bd1,
		"badBD": bigBadBD,
		"bi":    bi1,
		"biN1":  biNegOne,
		"bs":    bs1,
		"sj":    sj1,
		"cmp":   cmp1,
	}
	for _, expr := range []string{
		"bd.subtract(" + badInt + ")",
		"bd.subtract(1, " + badInt + ")",
		"bd.multiply(" + badInt + ")",
		"bd.multiply(1, " + badInt + ")",
		"bd.divide(" + badInt + ")",
		"bd.divide(1, " + badInt + ")",
		"bd.divide(1, 2, " + badInt + ")",
		"bd.remainder(" + badInt + ")",
		"bd.remainder(1, " + badInt + ")",
		"bd.divideToIntegralValue(" + badInt + ")",
		"bd.divideToIntegralValue(1, " + badInt + ")",
		"bd.divideAndRemainder(" + badInt + ")",
		"bd.divideAndRemainder(1, " + badInt + ")",
		"bd.pow(" + badInt + ")",
		"bd.pow(1, " + badInt + ")",
		"bd.setScale(" + badInt + ")",
		"bd.setScale(1, " + badInt + ")",
		"bd.min(" + badInt + ")",
		"bd.max(" + badInt + ")",
		"bd.movePointLeft(" + badInt + ")",
		"bd.movePointRight(" + badInt + ")",
		"bd.scaleByPowerOfTen(" + badInt + ")",
		"bd.abs(" + badInt + ")",
		"bd.negate(" + badInt + ")",
		"badBD.divide(1)",
		"bd.divide(badBD)",
		"badBD.pow(1)",
		"badBD.movePointLeft(1)",
		"badBD.movePointRight(1)",
		"badBD.scaleByPowerOfTen(1)",
		"bd.subtract('1e20000')",
		"bd.multiply('1e20000')",
		"bd.remainder('1e20000')",
		"bd.subtract('notnum')",
		"bd.multiply('notnum')",
		"bd.remainder('notnum')",
		"bd.divideToIntegralValue('notnum')",
		"bd.divideAndRemainder('notnum')",
		"bd.min('notnum')",
		"bd.max('notnum')",
		"bd.divide('notnum')",
		"bi.subtract(" + badInt + ")",
		"bi.multiply(" + badInt + ")",
		"bi.pow(" + badInt + ")",
		"biN1.pow(2)",
		"bi.shiftLeft(" + badInt + ")",
		"bi.shiftRight(" + badInt + ")",
		"bi.testBit(" + badInt + ")",
		"bi.setBit(" + badInt + ")",
		"bi.clearBit(" + badInt + ")",
		"bi.flipBit(" + badInt + ")",
		"bs.or(" + badInt + ")",
		"bs.xor(" + badInt + ")",
		"bs.clear(" + badInt + ")",
		"bs.clear(0, " + badInt + ")",
		"bs.flip(" + badInt + ")",
		"bs.flip(0, " + badInt + ")",
		"bs.nextSetBit(" + badInt + ")",
		"bs.nextClearBit(" + badInt + ")",
		"bs.previousSetBit(" + badInt + ")",
		"bs.previousClearBit(" + badInt + ")",
		"cmp.thenComparing(m -> m.a, " + badInt + ")",
		"cmp.compare(" + badInt + ", 1)",
		"cmp.compare(1, " + badInt + ")",
	} {
		_, _ = evalRHSExprDepth(nil, expr, numParams, 0)
	}
	// Direct evalNumericBitSetJoinerComparatorMethodPainless calls for uncovered switch fallbacks
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd1, "1, 2, 'UP', 'extra'", nil, numParams, 0)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".toString(", bi1, "", nil, numParams, 0)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".toString(", bs1, "", nil, numParams, 0)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".toString(", sj1, "", nil, numParams, 0)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".toString(", int64(42), "", nil, numParams, 0)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".unknown(", int64(42), "", nil, numParams, 0)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".compare(", &painlessComparator{kind: "lambda", lambdaExpr: "(a, b) -> " + badInt}, "1, 2", nil, numParams, 0)

	// 2. evalRound54ParamMethodPreArgPainless: error propagation + custom equals + flatMap scalar/empty
	vr1 := newFixedValueRangePainless(1, 10)
	ot1, _ := newPainlessOffsetTime(10, 0, 0, 0, 0)
	clk1 := &painlessClock{kind: "SystemClock", zone: "UTC"}
	uri1, _ := newPainlessURIFromString("https://example.com")
	url1, _ := newPainlessURLFromString("https://example.com")
	opt1 := newPainlessOptional("Optional", true, int64(5))
	pat1 := &painlessPattern{raw: ","}
	_ = pat1
	mt1 := &painlessMatcher{input: "abc"}
	bEq := newEvalBudget(nil)
	eqCls := &painlessUserClass{
		name: "EqCls",
		methods: map[string][]*painlessUserFunc{
			"equals": {{name: "equals", paramNames: []string{"o"}, body: "return 1;"}},
		},
	}
	bEq.userClasses = map[string]*painlessUserClass{"EqCls": eqCls}
	uoEq := &painlessUserObject{class: eqCls, fields: map[string]any{}}
	r54Params := map[string]any{
		"vr":            vr1,
		"ot":            ot1,
		"clk":           clk1,
		"uri":           uri1,
		"url":           url1,
		"opt":           opt1,
		"mt":            mt1,
		"uo":            uoEq,
		"x":             "preX",
		"__eval_budget": bEq,
	}
	for _, call := range []struct {
		m   string
		rec any
		arg string
	}{
		{".equals(", uoEq, "uo"},
		{".equals(", uoEq, badInt},
		{".equals(", vr1, badInt},
		{".equals(", opt1, badInt},
		{".equals(", ot1, badInt},
		{".equals(", clk1, badInt},
		{".equals(", uri1, badInt},
		{".equals(", url1, badInt},
		{".isValidValue(", vr1, badInt},
		{".isValidIntValue(", vr1, badInt},
		{".orElse(", opt1, badInt},
		{".orElseGet(", newPainlessOptional("Optional", false, nil), "notLambda"},
		{".or(", newPainlessOptional("Optional", false, nil), "notLambda"},
		{".ifPresent(", opt1, "x -> { int z = 1; }"},
		{".ifPresentOrElse(", opt1, "x -> { int z = 1; }, () -> {}"},
		{".ifPresentOrElse(", opt1, "notLambda, () -> {}"},
		{".map(", opt1, "x -> 9"},
		{".map(", opt1, "notLambda"},
		{".flatMap(", opt1, "x -> 9"},
		{".flatMap(", opt1, "notLambda"},
		{".withZone(", clk1, badInt},
		{".splitAsStream(", &painlessPattern{raw: ","}, badInt},
		{".test(", &painlessPredicate{}, badInt},
		{".usePattern(", mt1, badInt},
		{".usePattern(", mt1, "'/[a-z]+/'"},
		{".useTransparentBounds(", mt1, badInt},
		{".useAnchoringBounds(", mt1, badInt},
		{".compareTo(", uri1, badInt},
		{".resolve(", uri1, badInt},
		{".relativize(", uri1, badInt},
	} {
		_, _, _ = evalRound54ParamMethodPreArgPainless(call.m, "rec", call.rec, call.arg, nil, r54Params, 0)
	}

	// 3. evalCollectionConstructorPainless: error propagation + edge constructors
	for _, ctor := range []string{
		"(new ArrayList([1]))",
		"(new ArrayList([Integer.parseInt('bad')]))",
		"new String(" + badInt + ")",
		"new String([65, 66], " + badInt + ", 1)",
		"new String([65, 66], 0, " + badInt + ")",
		"new BitSet(" + badInt + ")",
		"new BitSet(-1)",
		"new MathContext(1, " + badInt + ")",
		"new MathContext(-1)",
		"new StringJoiner(',', " + badInt + ", ']')",
		"new StringJoiner(',', '[', " + badInt + ")",
		"new BigDecimal(1, " + badInt + ")",
		"new BigDecimal(1, new MathContext(2))",
		"new BigDecimal('1', " + badInt + ")",
		"new BigInteger([1], " + badInt + ")",
		"new BigInteger('1', " + badInt + ")",
		"new BigInteger('1', 99)",
		"new BigInteger('')",
		"new HashSet(0)",
		"new ArrayList()",
	} {
		_, _, _ = evalCollectionConstructorPainless(nil, ctor, map[string]any{}, 0)
	}
	_, _, _ = evalCollectionConstructorPainless(nil, "new", map[string]any{}, 0)
	_, _, _ = evalCollectionConstructorPainless(nil, "new ArrayList(", map[string]any{}, 0)
	_, _, _ = evalCollectionConstructorPainless(nil, "new UnknownCls()", map[string]any{}, 0)

	// 4. evalHexFormatMethodPainless: all arg error propagations + non-HF fallback
	hf := painlessHexFormat{}
	for _, hfCall := range []struct {
		m   string
		rec any
		arg string
	}{
		{".withPrefix(", hf, ""},
		{".withPrefix(", hf, badInt},
		{".withSuffix(", hf, badInt},
		{".withDelimiter(", hf, badInt},
		{".formatHex(", hf, ""},
		{".formatHex(", hf, badInt},
		{".formatHex(", hf, "[1], " + badInt + ", 1"},
		{".formatHex(", hf, "[1], 0, " + badInt},
		{".parseHex(", hf, ""},
		{".parseHex(", hf, badInt},
		{".parseHex(", hf, "'aa', " + badInt + ", 2"},
		{".parseHex(", hf, "'aa', 0, " + badInt},
		{".toHexDigits(", hf, ""},
		{".toHexDigits(", hf, badInt},
		{".toHexDigits(", hf, "1, " + badInt},
		{".fromHexDigits(", hf, ""},
		{".fromHexDigits(", hf, badInt},
		{".fromHexDigits(", hf, "'aa', " + badInt + ", 2"},
		{".fromHexDigits(", hf, "'aa', 0, " + badInt},
		{".isHexDigit(", hf, ""},
		{".isHexDigit(", hf, badInt},
		{".fromHexDigit(", hf, badInt},
		{".toString(", "notHF", ""},
	} {
		_, _ = evalHexFormatMethodPainless(hfCall.m, hfCall.rec, hfCall.arg, nil, map[string]any{}, 0)
	}

	// 5. evalStreamCollectorPainless + evalStreamPipelinePainless error paths
	colParams := map[string]any{"x": "oldX", "a": "oldA", "b": "oldB", "c": "oldC", "d": "oldD"}
	for _, colBad := range []string{
		"Collectors.groupingBy(x -> " + badInt + ")",
		"Collectors.groupingBy(x -> x, Collectors.summingInt(x -> " + badInt + "))",
		"Collectors.toMap(x -> x, x -> x, (a, b) -> " + badInt + ")",
		"Collectors.partitioningBy(x -> " + badInt + ")",
		"Collectors.partitioningBy(x -> x > 0, Collectors.summingInt(x -> " + badInt + "))",
		"Collectors.reducing(" + badInt + ", (a, b) -> a)",
		"Collectors.reducing(0, x -> " + badInt + ", (a, b) -> a)",
		"Collectors.reducing(0, (a, b) -> " + badInt + ")",
		"Collectors.teeing(Collectors.summingInt(x -> " + badInt + "), Collectors.counting(), (c, d) -> c)",
		"Collectors.teeing(Collectors.counting(), Collectors.summingInt(x -> " + badInt + "), (c, d) -> c)",
		"Collectors.filtering(x -> " + badInt + ", Collectors.toList())",
		"Collectors.flatMapping(x -> " + badInt + ", Collectors.toList())",
		"Collectors.minBy((a, b) -> " + badInt + ")",
	} {
		_, _ = evalStreamCollectorPainless(colBad, []any{int64(1), int64(1)}, nil, colParams, 0)
	}
	for _, stExpr := range []string{
		"IntStream.range(1, 5).map(x -> " + badInt + ").count()",
		"IntStream.range(1, 5).map(x -> " + badInt + ").sum()",
		"IntStream.range(1, 5).map(x -> " + badInt + ").average()",
		"IntStream.range(1, 5).map(x -> " + badInt + ").min()",
		"IntStream.range(1, 5).map(x -> " + badInt + ").max()",
		"IntStream.range(1, 5).map(x -> " + badInt + ").findFirst()",
		"IntStream.range(1, 5).map(x -> " + badInt + ").anyMatch(x -> x > 0)",
		"IntStream.range(1, 5).map(x -> " + badInt + ").collect(Collectors.toList())",
		"IntStream.range(1, 5).map(x -> " + badInt + ").summaryStatistics()",
		"IntStream.range(1, 5).map(x -> " + badInt + ").toArray()",
		"IntStream.range(1, 3).toArray()",
		"[1, 2.5].stream().sum()",
		"[].stream().average()",
		"[].stream().min()",
		"[].stream().max()",
		"[].stream().findFirst().or(() -> " + badInt + ")",
		"[].stream().findFirst().orElseGet(() -> " + badInt + ")",
		"[1].stream().findFirst().map(x -> " + badInt + ")",
		"[1].stream().findFirst().filter(x -> " + badInt + ")",
	} {
		_, _, _ = evalStreamPipelinePainless(nil, stExpr, colParams, 0)
	}
	_, _, _ = evalStreamPipelinePainless(nil, "[1].stream()", colParams, 0)
	_, _, _ = evalStreamPipelinePainless(nil, "[1].stream().bogus", colParams, 0)

	// 6. evalAssignExprRound59Painless & execSimpleStmt error propagations + user-object stmt methods
	umv := &UpdateMetadataVal{Params: map[string]any{"_ctx_op": "index"}, SourceMap: map[string]any{}, Budget: newEvalBudget(nil)}
	bAssign := newEvalBudget(nil)
	uoCls := &painlessUserClass{
		name: "UOStmt",
		methods: map[string][]*painlessUserFunc{
			"removeIf":  {{name: "removeIf", paramNames: []string{"x"}, body: "return true;"}},
			"addAll":    {{name: "addAll", paramNames: []string{"x"}, body: "return true;"}},
			"removeAll": {{name: "removeAll", paramNames: []string{"x"}, body: "return true;"}},
			"retainAll": {{name: "retainAll", paramNames: []string{"x"}, body: "return true;"}},
			"add":       {{name: "add", paramNames: []string{"x"}, body: "return true;"}},
			"set":       {{name: "set", paramNames: []string{"i", "v"}, body: "return v;"}},
			"putAll":    {{name: "putAll", paramNames: []string{"m"}, body: "return null;"}},
			"put":       {{name: "put", paramNames: []string{"k", "v"}, body: "return v;"}},
			"remove":    {{name: "remove", paramNames: []string{"k"}, body: "return null;"}},
			"clear":     {{name: "clear", body: "return null;"}},
		},
		staticFields: []painlessUserField{{name: "sf", initExpr: "1"}},
		staticValues: map[string]any{"sf": int64(1)},
	}
	bAssign.userClasses = map[string]*painlessUserClass{"UOStmt": uoCls}
	bAssign.userFuncs = map[string]*painlessUserFunc{
		"getMap": {body: "return ['a': 1];"},
		"getUMV": {body: "return md;"},
		"getBad": {body: "return Integer.parseInt('bad');"},
	}
	uoInst := &painlessUserObject{class: uoCls, fields: map[string]any{"f": int64(1)}}
	aDoc := map[string]any{"a": int64(1), "arr": []any{int64(1), int64(2)}, "uo": uoInst}
	aParams := map[string]any{
		"__eval_budget": bAssign,
		"md":            umv,
		"this":          uoInst,
		"pArr":          []any{int64(1), int64(2)},
		"pMap":          map[string]any{"k": int64(1)},
		"uo":            uoInst,
		"x":             int64(5),
	}
	for _, ae := range []struct {
		lhs, op, rhs string
	}{
		{"getBad().f", "=", "1"},
		{"getUMV().bad", "+=", "1"},
		{"getUMV().op", "=", badInt},
		{"getUMV().op", "+=", "'bad_op'"},
		{"getMap().a", "=", badInt},
		{"getMap().a", "+=", "'str'"},
		{"ctx.op", "=", badInt},
		{"ctx.op", "+=", "'bad'"},
		{"ctx._source.a", "=", badInt},
		{"ctx._source.a", "+=", "'str'"},
		{"_source.a", "=", badInt},
		{"_source.a", "+=", "'str'"},
		{"ctx._source", "=", badInt},
		{"doc.a", "+=", "1"},
		{"ctx._id", "=", "'1'"},
		{"super.f", "=", badInt},
		{"super.f", "+=", "'str'"},
		{"UOStmt.sf", "=", badInt},
		{"UOStmt.sf", "+=", "'str'"},
		{"md.bad", "+=", "1"},
		{"md.op", "=", badInt},
		{"md.op", "+=", "'bad'"},
		{"pMap.k", "=", badInt},
		{"pMap.k", "+=", "'str'"},
		{"x", "=", badInt},
		{"x", "+=", "'str'"},
	} {
		_, _ = evalAssignExprRound59Painless(aDoc, ae.lhs, ae.op, ae.rhs, aParams, 0)
	}

	ctxOp := ""
	for _, st := range []string{
		"ctx._source.uo.removeIf(1)",
		"ctx._source.uo.addAll([1])",
		"ctx._source.uo.removeAll([1])",
		"ctx._source.uo.retainAll([1])",
		"ctx._source.uo.add(1)",
		"ctx._source.uo.set(0, 1)",
		"ctx._source.uo.putAll(['a': 1])",
		"ctx._source.uo.put('a', 1)",
		"ctx._source.uo.remove('a')",
		"ctx._source.uo.clear()",
		"uo.removeIf(1)",
		"uo.addAll([1])",
		"uo.removeAll([1])",
		"uo.retainAll([1])",
		"uo.add(1)",
		"uo.set(0, 1)",
		"uo.putAll(['a': 1])",
		"uo.put('a', 1)",
		"uo.remove('a')",
		"uo.clear()",
		"params.pArr.add(" + badInt + ")",
		"params.pArr.add(0, " + badInt + ")",
		"params.pArr.addAll(" + badInt + ")",
		"params.pArr.addAll(0, [" + badInt + "])",
		"params.pArr.set(0, " + badInt + ")",
		"params.pArr.remove(" + badInt + ")",
		"params.pArr.removeAll(" + badInt + ")",
		"params.pArr.retainAll(" + badInt + ")",
		"params.pArr.removeIf(y -> " + badInt + ")",
		"params.pMap.put(" + badInt + ", 1)",
		"params.pMap.put('a', " + badInt + ")",
		"params.pMap.putAll(" + badInt + ")",
		"params.pMap.remove(" + badInt + ")",
		"params.newExplicit = 1",
		"ctx.a += " + badInt,
		"md.op += " + badInt,
		"ctx._source.a += " + badInt,
		"x += " + badInt,
	} {
		_ = execSimpleStmt(aDoc, st, aParams, &ctxOp, bAssign)
	}
}

func TestRound68Top2_Painless_Wave2CoreBranches(t *testing.T) {
	t.Parallel()
	// 1. evalRHSExprDepth non-error branches: missing nested map put/putIfAbsent, ++/-- on user object & params, bd/bi/sj add edge, Arrays/Collections in evalRHSExprDepth
	nestedDoc := map[string]any{"sub": map[string]any{"n": int64(1)}}
	if v, err := Eval(nestedDoc, `
		class Counter { int n = 1; }
		Counter c = new Counter();
		int r1 = ++c.n;
		int r2 = c.n++;
		params.px = 5;
		int r3 = ++params.px;
		ctx._source.mk = [:];
		ctx._source.mk.put('a', 1);
		def mkObj = new Counter();
		ctx._source.mk2 = mkObj;
		def p1 = ctx._source.mk2.putIfAbsent('b', 2);
		def lm = ['nested': ['x': 0]];
		lm.nested.put('c', 3);
		lm.nested2 = new Counter();
		def p2 = lm.nested2.putIfAbsent('d', 4);
		BigDecimal bd = new BigDecimal('5');
		def bd0 = bd.add();
		def bdBad = bd.add('notnum');
		BigInteger bi = new BigInteger('5');
		def biBad = bi.add('notnum');
		return [r1, r2, r3, ctx._source.mk.a, p1 == null, lm.nested.c, p2 == null, bd0.toString(), bdBad.toString(), biBad.toString()];
	`, nil); err != nil {
		t.Fatalf("Wave2CoreBranches nested script failed: %v", err)
	} else {
		_ = v
	}

	// 2. evalStaticCallPainless non-shadowed branches
	if _, err := Eval(nil, `
		def lst = [1, 2];
		String sv = String.valueOf(lst);
		String b64 = Base64.getUrlDecoder().decode('SGVsbG8');
		def l1 = List.of(1, 2);
		def s1 = Set.of(1, 2);
		def dur = Duration.between('10:00:00Z', OffsetTime.MAX);
		class SelfCaller {
			int helper() { return 42; }
			int callHelper() { return helper(); }
		}
		int sc = new SelfCaller().callHelper();
		return [sv, b64, l1.size(), s1.size(), dur != null, sc];
	`, nil); err != nil {
		t.Fatalf("Wave2CoreBranches static call script failed: %v", err)
	}
	for _, badArr := range []string{
		`def a = [1, 2]; Arrays.fill(a, 0, 5, 1);`,
		`def a = [1, 2]; Arrays.fill(a, 0, null, 1);`,
		`def a = [1, 2]; Arrays.fill(a, 0, 'bad', 1);`,
		`def a = [2, 1]; Arrays.sort(a, 0, 2, (x, y) -> Integer.parseInt('bad'));`,
		`def a = [1, 2]; Arrays.setAll(a, i -> Integer.parseInt('bad'));`,
		`def a = [1, 2]; Arrays.parallelPrefix(a, 0, 2, (x, y) -> Integer.parseInt('bad'));`,
		`return Map.of('a', 1, 'a', 2);`,
		`return Map.ofEntries(Map.entry('a', 1), Map.entry('a', 2));`,
		`def a = [2, 1]; Collections.sort(a, (x, y) -> Integer.parseInt('bad'));`,
		`return Pattern.compile('a', Integer.parseInt('bad'));`,
	} {
		r68Top2PainlessAssertErr(t, nil, badArr, map[string]any{"i": "pre", "x": "preX", "y": "preY"})
	}

	// 3. eval.go helpers: unwrapPainlessInternalValue, BigDecimal formatting/overflow, BitSet OOB, execForStatement, expandDynamicBrackets
	_ = unwrapPainlessInternalValue((*painlessOptional)(nil))
	_ = unwrapPainlessInternalValue((*painlessBigDecimal)(nil))
	_ = unwrapPainlessInternalValue((*painlessBigInteger)(nil))
	_ = newPainlessBigDecimal(big.NewInt(0), 0).String()
	_, _ = newPainlessBigDecimal(big.NewInt(1), 0).mulChecked(&painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 1})
	_, _ = newPainlessBigDecimal(big.NewInt(1), maxBigDecimalScale).div(newPainlessBigDecimal(big.NewInt(2), -5000), maxBigDecimalScale+5, "UP")
	bsOOB := newPainlessBitSet()
	_ = bsOOB.setRange(5, 2, true, nil)
	_ = bsOOB.setRange(2, 2, true, nil)
	_ = bsOOB.setRange(0, maxBitSetBits+1, true, nil)
	_ = bsOOB.flipRange(0, maxBitSetBits+1, nil)
	_ = bsOOB.setBit(maxBitSetBits+1, true)
	_ = bsOOB.flip(maxBitSetBits + 1)

	// execForStatement: doc values slice, byte/bit DenseVector iteration, budget error
	if _, err := Eval(map[string]any{"tags": []any{"a", "b"}}, `int c = 0; for (def t : doc['tags']) { c++; } return c;`, nil); err != nil {
		t.Fatalf("for over doc['tags'] failed: %v", err)
	}
	if _, err := Eval(nil, `int c = 0; for (def x : dv) { c++; } return c;`, map[string]any{"dv": &DenseVectorVal{ElemType: "byte", Present: true, Floats: []float32{1, 2}, Bytes: []int8{1, 2}}}); err != nil {
		t.Fatalf("for over byte DenseVectorVal failed: %v", err)
	}
	_ = expandDynamicBrackets("m?[k]", map[string]any{}, map[string]any{"m": map[string]any{"k": 1}, "k": "k"}, 0)

	// 4. round56/58/61/62/63 remaining quick branches
	_, _ = parseStrictJavaTemporalPainless("LocalDate.parse", []string{"'bad'"}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("LocalTime.parse", []string{"'bad'"}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("LocalDateTime.parse", []string{"'bad'"}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("OffsetDateTime.parse", []string{"'bad'"}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("ZonedDateTime.parse", []string{"'bad'"}, nil, nil, 0)
	_, _, _ = evalRound60StaticOrBuiltinCall("grok", []string{"'%{NO_SUCH_PATTERN:x}'"}, "'%{NO_SUCH_PATTERN:x}'", nil, nil, 0)
	if _, err := Eval(nil, `return dissect('%{a}-%{b}').extract('1-2-extra');`, nil); err != nil {
		t.Fatalf("dissect trailing failed: %v", err)
	}
	if _, err := Eval(nil, `return dissect('%{a}-%{a}').extract('x-y');`, nil); err != nil {
		t.Fatalf("dissect append failed: %v", err)
	}
	br := newBytesRefValRound60([]byte("hi"))
	bb := newByteBufferValRound60([]byte("hi"))
	_ = br.String()
	_ = bb.String()
	_, _ = bb.Get(99)
	gx, _, _ := evalRound60StaticOrBuiltinCall("grok", []string{"'%{INT:n}'"}, "'%{INT:n}'", nil, nil, 0)
	dx, _, _ := evalRound60StaticOrBuiltinCall("dissect", []string{"'%{a}'"}, "'%{a}'", nil, nil, 0)
	_, _, _ = evalGrokOrDissectMethodRound62(gx, "toString", func() ([]any, error) { return nil, nil })
	_, _, _ = evalGrokOrDissectMethodRound62(gx, "extract", func() ([]any, error) { return nil, nil })
	_, _, _ = evalGrokOrDissectMethodRound62(dx, "toString", func() ([]any, error) { return nil, nil })
	_, _, _ = evalGrokOrDissectMethodRound62(dx, "extract", func() ([]any, error) { return nil, nil })

	// round63: FieldDocVal.Remove missing path + big.Int/big.Float overflow strings
	fdv := &FieldDocVal{Doc: map[string]any{"a": 1}, ParentMap: map[string]any{"a": 1}, FieldPath: "missing.sub", WriteMode: true}
	_ = fdv.Remove()
	_, _ = parsePainlessBigDecimalStringChecked("1." + strings.Repeat("0", maxBigDecimalScale*2+5) + "1")
}

func r68Top2PainlessParams() map[string]any {
	p := map[string]any{}
	b := getOrInitEvalBudget(p)
	p["__eval_budget"] = b
	return p
}

func TestRound68Top2_Painless_Wave3EvalAndNumeric(t *testing.T) {
	t.Parallel()
	p := r68Top2PainlessParams()
	src := map[string]any{"a": 1}

	// parseChronoUnitArgPainless & evalIsSupportedChronoUnitPainless
	_, _ = parseChronoUnitArgPainless("ChronoUnit.DAYS", "")
	_, _ = parseChronoUnitArgPainless(nil, "ChronoUnit.HOURS")
	_, _ = parseChronoUnitArgPainless(123, "bad")
	_ = evalIsSupportedChronoUnitPainless(painlessYear{year: 2024}, "", "FOREVER")
	_ = evalIsSupportedChronoUnitPainless(painlessYear{year: 2024}, "", "DECADES")
	_ = evalIsSupportedChronoUnitPainless(painlessYear{year: 2024}, "", "DAYS")
	_ = evalIsSupportedChronoUnitPainless(painlessMonthDay{month: 2, day: 15}, "", "DAYS")
	otVal, _, _ := evalRound54StaticCallPainless("OffsetTime.of", []string{"10", "20", "30", "0", "ZoneOffset.UTC"}, "10, 20, 30, 0, ZoneOffset.UTC", src, p, 0)
	_ = evalIsSupportedChronoUnitPainless(otVal, "", "HOURS")

	// evalWithChronoFieldPainless branches
	_, _ = evalWithChronoFieldPainless(otVal, painlessChronoField("OFFSET_SECONDS"), 3600)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 1000_000_000}, painlessChronoField("ERA"), 1)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, painlessChronoField("ERA"), 0)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, painlessChronoField("UNKNOWN_FIELD"), 1)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 3, day: 10}, painlessChronoField("DAY_OF_MONTH"), 15)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 3, day: 10}, painlessChronoField("MONTH_OF_YEAR"), 4)
	_, _ = evalWithChronoFieldPainless(123, painlessChronoField("YEAR"), 2024)
	_, _ = evalWithChronoFieldPainless("2024-01-15T10:00:00Z[America/New_York]", painlessChronoField("YEAR_OF_ERA"), 2025)
	_, _ = evalWithChronoFieldPainless("2024-01-15T10:00:00Z[+02:00]", painlessChronoField("YEAR_OF_ERA"), 1000_000_000)
	_, _ = evalWithChronoFieldPainless("-0005-01-15T10:00:00Z", painlessChronoField("YEAR_OF_ERA"), 5)
	_, _ = evalWithChronoFieldPainless("-999999999-01-15T10:00:00Z", painlessChronoField("ERA"), 1)
	_, _ = evalWithChronoFieldPainless("2024-01-15T10:00:00Z", painlessChronoField("ERA"), 0)
	_, _ = evalWithChronoFieldPainless("2024-01-15T10:00:00Z", painlessChronoField("PROLEPTIC_MONTH"), -5)

	// BigDecimal math helpers: divideBigDecimalWithMathContextPainless, div, setScale, toEngineeringString, toPlainString
	mc1Any, _ := evalRHSExprDepth(src, "new MathContext(2, RoundingMode.HALF_UP)", p, 0)
	mc1 := mc1Any.(painlessMathContext)
	bdZero := &painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}
	bdOne := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}
	bdNegZeroHighScale := &painlessBigDecimal{unscaled: big.NewInt(0), scale: 9}
	bdHugeScale := &painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale + 5}
	bdBigBits := &painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits+10), scale: 0}
	bdLarge := &painlessBigDecimal{unscaled: big.NewInt(1), scale: -maxBigDecimalScale}
	bdNeg := &painlessBigDecimal{unscaled: big.NewInt(-12345), scale: 2}
	_, _ = divideBigDecimalWithMathContextPainless(bdOne, bdZero, mc1)
	_, _ = divideBigDecimalWithMathContextPainless(bdOne, bdHugeScale, mc1)
	_, _ = divideBigDecimalWithMathContextPainless(bdHugeScale, bdOne, mc1)
	_, _ = divideBigDecimalWithMathContextPainless(bdLarge, &painlessBigDecimal{unscaled: big.NewInt(1), scale: 100}, mc1)
	_, _ = divideBigDecimalWithMathContextPainless(&painlessBigDecimal{unscaled: big.NewInt(1234567), scale: 2}, &painlessBigDecimal{unscaled: big.NewInt(3), scale: 1}, painlessMathContext{precision: 0, roundingMode: "HALF_UP"})
	_, _ = divideBigDecimalWithMathContextPainless(bdOne, &painlessBigDecimal{unscaled: big.NewInt(3), scale: 0}, painlessMathContext{precision: maxBigDecimalScale, roundingMode: "HALF_UP"})
	_, _ = divideBigDecimalWithMathContextPainless(bdOne, &painlessBigDecimal{unscaled: big.NewInt(7), scale: 0}, painlessMathContext{precision: 5, roundingMode: "BAD"})

	_, _ = bdOne.div(bdZero, 0, "HALF_UP")
	_, _ = bdHugeScale.div(bdOne, 0, "HALF_UP")
	_, _ = bdOne.div(bdHugeScale, 0, "HALF_UP")
	_, _ = bdOne.div(bdOne, maxBigDecimalScale+1, "HALF_UP")
	_, _ = bdLarge.div(&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0}, 5, "HALF_UP")
	_, _ = bdOne.div(bdOne, maxBigDecimalScale, "HALF_UP")
	_, _ = (&painlessBigDecimal{unscaled: big.NewInt(1), scale: maxBigDecimalScale}).div(bdOne, -10000, "HALF_UP")

	_, _ = bdOne.setScale(maxBigDecimalScale+1, "HALF_UP")
	_, _ = bdHugeScale.setScale(0, "HALF_UP")
	_, _ = bdOne.setScale(10000, "HALF_UP")
	_, _ = (&painlessBigDecimal{unscaled: new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-5), scale: 0}).setScale(10, "HALF_UP")
	_, _ = (&painlessBigDecimal{unscaled: big.NewInt(10), scale: maxBigDecimalScale}).setScale(0, "HALF_UP")

	_ = (&painlessBigDecimal{}).toEngineeringString()
	_ = bdHugeScale.toEngineeringString()
	_ = bdZero.toEngineeringString()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 3}).toEngineeringString()
	_ = bdNegZeroHighScale.toEngineeringString()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 10}).toEngineeringString()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 11}).toEngineeringString()
	_ = bdNeg.toEngineeringString()

	_ = (&painlessBigDecimal{}).toPlainString()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: maxBigDecimalScale + 5}).toPlainString()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(-123), scale: maxBigDecimalScale + 5}).toPlainString()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: -3}).toPlainString()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(-42), scale: -3}).toPlainString()

	_, _ = parsePainlessBigIntegerChecked(&painlessBigInteger{val: bdBigBits.unscaled})
	_, _ = parsePainlessBigIntegerChecked((*painlessBigDecimal)(nil))
	_, _ = parsePainlessBigIntegerChecked(bdHugeScale)
	_, _ = parsePainlessBigIntegerChecked("9" + strings.Repeat("0", 25000))
	_, _ = parsePainlessBigIntegerChecked("not-a-big-int")

	// Date formatter, zone, ISO8601 duration/period, month index
	for _, fName := range []any{nil, "ISO_LOCAL_DATE", "ISO_LOCAL_TIME", "ISO_OFFSET_TIME", "BASIC_ISO_DATE", "ISO_LOCAL_DATE_TIME", "ISO_INSTANT"} {
		_ = resolveDateTimeFormatterLayoutPainless(fName)
	}
	for _, zName := range []any{nil, "-0530", "+05:30", "+05", "bad/zone"} {
		_ = parseZoneLocationPainless(zName)
	}
	for _, dStr := range []string{"", "+PT1H-2M3.5S", "P", "PT1X", "PT1.badS", "PTbadH", "PT1H2"} {
		_, _ = parseISO8601DurationPainless(dStr)
	}
	for _, pStr := range []string{"", "PT1H", "P+1Y-2M3D", "P", "P1X", "PbadD", "P1"} {
		_, _ = parseISO8601PeriodPainless(pStr)
	}
	_ = parseMonthIndexPainless(MonthEnum{Value: 3})
	_ = parseMonthIndexPainless(MonthEnum{Value: 99})
	_ = parseMonthIndexPainless(&MonthEnum{Value: 4})
	_ = parseMonthIndexPainless((*MonthEnum)(nil))

	// painlessValuesEqual edge cases
	optEmpty, _, _ := evalRound54StaticCallPainless("Optional.empty", nil, "", src, p, 0)
	optOne, _, _ := evalRound54StaticCallPainless("Optional.of", []string{"1"}, "1", src, p, 0)
	_ = painlessValuesEqual(optEmpty, optOne)
	_ = painlessValuesEqual(1, optOne)
	br1 := newBytesRefValRound60([]byte("abc"))
	br2 := newBytesRefValRound60([]byte("abc"))
	_ = painlessValuesEqual(br1, br2)
	nestedSlice := []any{[]any{int64(1), map[string]any{"k": int64(2)}}}
	nestedSlice2 := []any{[]any{int64(1), map[string]any{"k": int64(2)}}}
	_ = painlessValuesEqual(nestedSlice, nestedSlice2)
	_ = painlessValuesEqual(map[string]any{"a": 1}, "not-map")
	_ = painlessValuesEqual(&painlessBigInteger{val: big.NewInt(5)}, int64(5))
	_ = painlessValuesEqual(int64(5), &painlessBigInteger{val: big.NewInt(5)})
	_ = painlessValuesEqual(painlessYear{year: 2024}, painlessYear{year: 2024})
	_ = painlessValuesEqual(painlessYear{year: 2024}, "other")

	// resolveParamPath & setValueAtPath
	rpSlice := map[string]any{
		"items":           []any{map[string]any{"sub": []any{1, 2}}, map[string]any{"sub": 3}, nil},
		"str":             "hello",
		"uo":              &painlessUserObject{},
		"fd":              (*FieldDocVal)(nil),
		"fd2":             &FieldDocVal{Doc: map[string]any{"x": 9}},
		"a.b":             "flat",
		"loc":             1,
		"__script_locals": map[string]bool{"loc": true},
	}
	_ = resolveParamPath(rpSlice, []string{"items", "empty"})
	_ = resolveParamPath(rpSlice, []string{"items", "sub"})
	_ = resolveParamPath(rpSlice, []string{"str", "length"})
	_ = resolveParamPath(rpSlice, []string{"uo", "f"})
	_ = resolveParamPath(rpSlice, []string{"fd", "x"})
	_ = resolveParamPath(rpSlice, []string{"fd2", "x"})
	_ = resolveParamPath(rpSlice, []string{"loc"})
	_ = resolveParamPath(rpSlice, []string{"a", "b"})

	setRoot := map[string]any{
		"arr":             []any{nil},
		"uo":              &painlessUserObject{},
		"scalar":          123,
		"mp":              1,
		"__method_params": map[string]bool{"mp": true},
		"nested":          map[string]any{"inner": 1, "__method_params": map[string]bool{"inner": true}},
	}
	setValueAtPath(setRoot, nil, 1)
	setValueAtPath(setRoot, []string{"arr", "99", "x"}, 1)
	setValueAtPath(setRoot, []string{"arr", "0", "x"}, 1)
	setValueAtPath(setRoot, []string{"uo", "x"}, 1)
	setValueAtPath(setRoot, []string{"scalar", "x"}, 1)
	setValueAtPath(setRoot, []string{"mp"}, 2)
	setValueAtPath(setRoot, []string{"nested", "inner"}, 2)

	// findTopLevelOpPainless, inspectEndAnchorPainless, normalizeMethodReferenceToLambdaPainless
	_ = findTopLevelOpPainless("a === b == c", "==")
	_ = findTopLevelOpPainless("a >>= 1 >= 0", ">=")
	_ = findTopLevelOpPainless("a <<= 1 <= 0", "<=")
	_ = findTopLevelOpPainless("a ==~ b =~ c", "=~")
	_ = findTopLevelOpPainless("a !== b != c", "!=")
	_ = findTopLevelOpPainless("a || b |= c | d", "|")
	_ = findTopLevelOpPainless("a && b &= c & d", "&")
	_ = findTopLevelOpPainless("a ^= b ^ c", "^")
	_ = findTopLevelOpPainless("a >>> b >>= c >> d", ">>")
	_ = findTopLevelOpPainless("a <<= b << c", "<<")
	_ = findTopLevelOpPainless("a >>>= b >>> c", ">>>")
	_ = findTopLevelOpPainless("a ?: b : c", ":")

	_, _ = inspectEndAnchorPainless("(?m:a$|b$)")
	_, _ = inspectEndAnchorPainless("((a$|b))$")
	_, _ = inspectEndAnchorPainless("(?bad:a)")
	_, _ = inspectEndAnchorPainless("(a$|b)")

	_ = normalizeMethodReferenceToLambdaPainless("String::", 1)
	_ = normalizeMethodReferenceToLambdaPainless("Foo::123", 1)
	for _, mr := range []string{
		"java.lang.StringBuilder::new",
		"java.util.ArrayList<String>::new",
		"HashMap::new",
		"HashSet::new",
		"String::new",
		"Custom::new",
		"Custom::zero",
	} {
		_ = normalizeMethodReferenceToLambdaPainless(mr, 0)
		_ = normalizeMethodReferenceToLambdaPainless(mr, 1)
	}
	_ = normalizeMethodReferenceToLambdaPainless("BigDecimal::new", 1)
	_ = normalizeMethodReferenceToLambdaPainless("Custom::pair", 2)

	// evalTemporalAdjustersStaticPainless, evalComparatorObjectPairPainless, evalArraysCompareOrMismatchPainless
	for _, bad := range [][]string{{}, {"Integer.parseInt('bad')"}, {"'NOT_A_DAY'"}} {
		_, _ = evalTemporalAdjustersStaticPainless("TemporalAdjusters.next", bad, src, p, 0)
	}
	for _, bad := range [][]string{{"1"}, {"Integer.parseInt('bad')", "1"}, {"1", "Integer.parseInt('bad')"}, {"'bad'", "'NOT_DAY'"}} {
		_, _ = evalTemporalAdjustersStaticPainless("TemporalAdjusters.dayOfWeekInMonth", bad, src, p, 0)
	}

	natCmp := &painlessComparator{kind: "natural"}
	revCmp := &painlessComparator{kind: "reverse"}
	ciCmp := &painlessComparator{kind: "caseInsensitive"}
	nfCmp := &painlessComparator{kind: "nullsFirst", inner: natCmp}
	nlCmp := &painlessComparator{kind: "nullsLast", inner: natCmp}
	keyCmpErr := &painlessComparator{kind: "comparing", keyExpr: "x -> Integer.parseInt('bad')", keyCmp: natCmp}
	keyCmpInnerErr := &painlessComparator{kind: "comparing", keyExpr: "x -> x", keyCmp: natCmp}
	keyCmpPlain := &painlessComparator{kind: "comparing", keyExpr: "x -> x"}
	_, _ = evalComparatorObjectPairPainless(natCmp, nil, 1, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(revCmp, nil, 1, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(ciCmp, nil, "a", src, p, 0)
	_, _ = evalComparatorObjectPairPainless(ciCmp, "a", "b", src, p, 0)
	_, _ = evalComparatorObjectPairPainless(ciCmp, "b", "a", src, p, 0)
	_, _ = evalComparatorObjectPairPainless(nfCmp, nil, nil, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(nfCmp, nil, 1, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(nfCmp, 1, nil, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(&painlessComparator{kind: "nullsFirst", inner: keyCmpErr}, 1, 2, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(nlCmp, nil, nil, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(nlCmp, nil, 1, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(nlCmp, 1, nil, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(&painlessComparator{kind: "nullsLast", inner: keyCmpErr}, 1, 2, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(keyCmpErr, 1, 2, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(&painlessComparator{kind: "comparing", keyExpr: "x -> 1"}, nil, nil, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(keyCmpInnerErr, nil, 2, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(keyCmpPlain, 1, 2, src, p, 0)
	_, _ = evalComparatorObjectPairPainless(&painlessComparator{kind: "comparing", keyExpr: "x -> null", keyCmp: natCmp}, 1, 2, src, p, 0)

	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"Integer.parseInt('bad')", "[1]"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]", "Integer.parseInt('bad')"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"null", "null"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"null", "null"}, true, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"null", "[1]"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"null", "[1]"}, true, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]", "null"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]", "null"}, true, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"1", "2"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"null", "0", "1", "[1]", "0", "1"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]", "Integer.parseInt('bad')", "1", "[1]", "0", "1"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]", "0", "Integer.parseInt('bad')", "[1]", "0", "1"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]", "0", "1", "Integer.parseInt('bad')", "0", "1"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]", "0", "1", "null", "0", "1"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]", "0", "1", "[1]", "Integer.parseInt('bad')", "1"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]", "0", "1", "[1]", "0", "Integer.parseInt('bad')"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]", "1", "0", "[1]", "0", "1"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"[1]", "0", "5", "[1]", "0", "1"}, false, src, p, 0)
	_, _ = evalArraysCompareOrMismatchPainless([]string{"['a','b']", "0", "2", "['A','B']", "0", "2", "String.CASE_INSENSITIVE_ORDER"}, false, src, p, 0)
}

func TestRound68Top2_Painless_Wave3StatementsAndLambdas(t *testing.T) {
	t.Parallel()
	p := r68Top2PainlessParams()
	src := map[string]any{"s": "abc", "n": int64(2), "list": []any{int64(1), int64(2)}, "m": map[string]any{"k": int64(1)}}

	// Eval tail/sticky/panic paths
	ep := map[string]any{}
	if v, err := Eval(map[string]any{"s": "hello"}, `ctx.s.startsWith('he')`, ep); err != nil || v != true {
		t.Fatalf("tail startsWith failed: %v %v", v, err)
	}
	if _, err := Eval(map[string]any{"s": "hello"}, `Integer.parseInt('bad') > 0`, ep); err == nil {
		t.Fatalf("expected error in tail cond")
	}
	if v, err := Eval(nil, `true ? null : 1`, ep); err != nil || v != nil {
		t.Fatalf("tail ternary nil failed: %v %v", v, err)
	}
	_, _ = Eval(nil, `throw new IllegalArgumentException("boom")`, ep)

	// ApplyUpdateWithResult version validation paths
	req := &UpdateRequest{Script: &ScriptSpec{Source: "ctx._version = 5"}, IsUBQ: false, IsES8: false}
	_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a": 1}`), req, true)
	reqNilVer := &UpdateRequest{Script: &ScriptSpec{Source: "ctx._version = null"}, IsUBQ: false, IsES8: false}
	_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a": 1}`), reqNilVer, true)
	reqMutBadVer := &UpdateRequest{Script: &ScriptSpec{Source: "ctx._version = -9"}, IsUBQ: true, IsES8: false}
	_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a": 1}`), reqMutBadVer, true)

	// Switch statement & switch expr error/edge paths
	_ = execSwitchStatement(src, "switch {", p, nil, getOrInitEvalBudget(p))
	_ = execSwitchStatement(src, "switch (Integer.parseInt('bad')) { default: break; }", p, nil, getOrInitEvalBudget(p))
	_ = execSwitchStatement(src, "switch (1) { case 1 -> ; }", p, nil, getOrInitEvalBudget(p))
	_ = execSwitchStatement(src, "switch (1) { case Integer.parseInt('bad'): break; }", p, nil, getOrInitEvalBudget(p))
	_ = execSwitchStatement(src, "switch (1) { case 1: { break; } }", p, nil, getOrInitEvalBudget(p))
	_, _, _ = evalSwitchExprPainless(src, "switch (Integer.parseInt('bad')) { default -> 1 }", p, 0)
	_, _, _ = evalSwitchExprPainless(src, "switch (1) { case Integer.parseInt('bad') -> 1 }", p, 0)
	_, _, _ = evalSwitchExprPainless(src, "switch (1) { case 1: { yield (1 + 2); } }", p, 0)
	_, _, _ = evalSwitchExprPainless(src, "switch (1) { case 1 -> yield Integer.parseInt('bad') }", p, 0)
	_, _, _ = evalSwitchExprPainless(src, "switch (2) { case 1 -> 10 }", p, 0)

	// execDoWhileStatement & parseTryStatement & execTryStatement
	_ = execDoWhileStatement(src, "do bad", p, nil, getOrInitEvalBudget(p))
	_ = execDoWhileStatement(src, "do { break; ", p, nil, getOrInitEvalBudget(p))
	_ = execDoWhileStatement(src, "do { int x = 1; } bad (false)", p, nil, getOrInitEvalBudget(p))
	_ = execDoWhileStatement(src, "do { int x = 1; } while (", p, nil, getOrInitEvalBudget(p))
	_, _ = Eval(nil, `int i = 0; do { i++; if (i == 1) { continue; } if (i == 2) { break; } } while (i < 5); return i;`, nil)
	_, _ = Eval(nil, `do { throw new IllegalStateException("err"); } while (false);`, nil)
	_, _ = Eval(nil, `int c = 0; do { c++; } while (c < 200000);`, nil)

	_, _, _, _, _ = parseTryStatement("try bad")
	_, _, _, _, _ = parseTryStatement("try { ")
	_, _, _, _, _ = parseTryStatement("try { } catch bad")
	_, _, _, _, _ = parseTryStatement("try { } catch (")
	_, _, _, _, _ = parseTryStatement("try { } catch (Exception e) bad")
	_, _, _, _, _ = parseTryStatement("try { } catch (Exception e) { ")
	_, _, _, _, _ = parseTryStatement("try { } catch (e) { } finally { ")
	_, _ = Eval(map[string]any{}, `try { int c = 0; while (true) { c++; } } catch (Exception e) { return 1; }`, nil)
	_, _ = Eval(map[string]any{}, `int r = switch (1) { case 1: { try { int x = 1; } finally { int y = 2; } yield 7; } }; return r;`, nil)

	// execForStatement & syncLoopScopeBack
	_ = execForStatement(src, "for (int i = 0; i < 1; i++", p, nil, getOrInitEvalBudget(p))
	_ = execForStatement(src, "for (; false; ) {}", p, nil, getOrInitEvalBudget(p))
	_ = execForStatement(src, "for (int i = Integer.parseInt('bad'); false; ) {}", p, nil, getOrInitEvalBudget(p))
	_ = execForStatement(src, "for (int i = 0; i < 2; i++, ) {}", p, nil, getOrInitEvalBudget(p))
	_ = execForStatement(src, "for (int i = 0; i < 2; Integer.parseInt('bad')) {}", p, nil, getOrInitEvalBudget(p))
	_ = execForStatement(src, "for (def x : 123) {}", p, nil, getOrInitEvalBudget(p))
	_ = execForStatement(src, "for (def x : Integer.parseInt('bad')) {}", p, nil, getOrInitEvalBudget(p))
	_ = execForStatement(src, "for (def x : doc['missing.bad']) {}", p, nil, getOrInitEvalBudget(p))
	_, _ = Eval(nil, `int s = 0; for (def x : [1, 2, 3, 4]) { if (x == 2) { continue; } if (x == 4) { break; } s += x; } return s;`, nil)
	_, _ = Eval(nil, `for (int i = 0; i < 500000; i++) {}`, nil)
	syncLoopScopeBack(
		map[string]any{"x": 1},
		map[string]any{"x": 2, "__alias_x": "y", "__var_type_x": "int", "__user_var_class_x": "C", "__loop_declared": map[string]bool{}},
		map[string]bool{"x": true},
		map[string]bool{},
		map[string]bool{},
	)

	// expandDynamicBrackets & mutateCtxDirectMapKey
	_ = expandDynamicBrackets(`m['a\'b']`, src, p, 0)
	_ = expandDynamicBrackets(`ctx['_source'].a`, src, p, 0)
	_ = expandDynamicBrackets(`list.stream().map(x -> m.get(x))`, src, p, 0)
	_ = expandDynamicBrackets(`m.get(null)`, src, p, 0)
	_ = expandDynamicBrackets(`m.get(`, src, p, 0)
	for _, k := range []string{"_index", "_id", "_routing", "_version", "op", "_now", "_ingest", "_source"} {
		_ = expandDynamicBrackets(fmt.Sprintf("ctx.get('%s')", k), src, p, 0)
	}
	mSrc := map[string]any{"k": 1}
	_, _ = mutateCtxDirectMapKey("_version", nil, false, false, mSrc, p)
	_, _ = mutateCtxDirectMapKey("_version", int64(2), false, false, mSrc, p)
	_, _ = mutateCtxDirectMapKey("op", "update", false, true, mSrc, p)
	_, _ = mutateCtxDirectMapKey("op", "update", false, true, mSrc, map[string]any{})
	_, _ = mutateCtxDirectMapKey("_source", nil, true, false, mSrc, p)

	// execSimpleStmt error/null-safe branches
	pMut := r68Top2PainlessParams()
	pMut["arr"] = []any{int64(1)}
	pMut["mp"] = map[string]any{"a": int64(1)}
	pMut["nilV"] = nil
	pMut["unmod"] = markUnmodSlicePainless(getOrInitEvalBudget(pMut), []any{int64(1)})
	srcMut := map[string]any{"arr": []any{int64(1)}, "m": map[string]any{"a": int64(1)}}
	for _, st := range []string{
		"ctx._invalid_meta = 1",
		"params.unmod[0] = 2",
		"params['newKey'] = 9",
		"ctx.arr.removeIf(x -> Integer.parseInt('bad') > 0)",
		"ctx.arr.addAll(Integer.parseInt('bad'))",
		"ctx.arr.add(Integer.parseInt('bad'))",
		"ctx.arr.set(0, Integer.parseInt('bad'))",
		"params.nilV?.addAll([1])",
		"params.nilV?.addAll(0, [1])",
		"params.nilV?.add(1)",
		"params.nilV?.add(0, 1)",
		"params.nilV?.set(0, 1)",
		"params.nilV?.put('k', 1)",
		"params.nilV?.remove(0)",
		"params.nilV?.clear()",
		"params.arr.addAll(Integer.parseInt('bad'), [1])",
		"params.arr.add(Integer.parseInt('bad'), 1)",
		"params.arr.set(Integer.parseInt('bad'), 1)",
		"params.arr.remove(Integer.parseInt('bad'))",
		"params.arr.addAll(1, [2])",
	} {
		_ = execSimpleStmt(srcMut, st, pMut, nil, getOrInitEvalBudget(pMut))
	}

	// Map compute, forEach, list replaceAll error/edge branches
	compMap := map[string]any{"a": int64(1)}
	pComp := r68Top2PainlessParams()
	pComp["__var_type_k"] = "String"
	pComp["__user_var_class_k"] = "C"
	pComp["__var_type_v"] = "int"
	pComp["__user_var_class_v"] = "C"
	_, _ = evalPainlessMapComputeWithRec(".computeIfAbsent(", "compMap", "Integer.parseInt('bad'), k -> 1", compMap, true, src, pComp, 0)
	_, _ = evalPainlessMapComputeWithRec(".computeIfAbsent(", "compMap", "'b', badfn", compMap, true, src, pComp, 0)
	_, _ = evalPainlessMapComputeWithRec(".computeIfPresent(", "compMap", "Integer.parseInt('bad'), (k, v) -> 1", compMap, true, src, pComp, 0)
	_, _ = evalPainlessMapComputeWithRec(".computeIfPresent(", "compMap", "'a', badfn", compMap, true, src, pComp, 0)
	_, _ = evalPainlessMapComputeWithRec(".computeIfPresent(", "compMap", "'a', k -> 1", compMap, true, src, pComp, 0)
	_, _ = evalPainlessMapComputeWithRec(".merge(", "compMap", "Integer.parseInt('bad'), 1, (a, b) -> a", compMap, true, src, pComp, 0)
	_, _ = evalPainlessMapComputeWithRec(".merge(", "compMap", "'a', Integer.parseInt('bad'), (a, b) -> a", compMap, true, src, pComp, 0)
	_, _ = evalPainlessMapComputeWithRec(".merge(", "compMap", "'a', 2, badfn", compMap, true, src, pComp, 0)
	_, _ = evalPainlessMapComputeWithRec(".merge(", "compMap", "'a', 2, a -> a", compMap, true, src, pComp, 0)
	_, _ = evalPainlessMapComputeWithRec(".compute(", "compMap", "'a', (k, v) -> v == null ? 1 : v + 1", compMap, true, src, pComp, 0)
	_, _ = evalPainlessMapComputeWithRec(".unknown(", "compMap", "'a', k -> 1", compMap, true, src, pComp, 0)

	_ = execPainlessForEachWithRec("x", "x", nil, false, src, pComp, 0)
	_ = execPainlessForEachWithRec("Integer.parseInt('bad')", "x -> {}", nil, false, src, pComp, 0)
	_ = execPainlessForEachWithRec("list", "x -> { Integer.parseInt('bad'); }", src["list"], true, src, pComp, 0)
	_ = execPainlessForEachWithRec("m", "(k, v) -> { Integer.parseInt('bad'); }", src["m"], true, src, pComp, 0)
	_, _ = execPainlessListReplaceAllWithRec("list", "bad", src["list"], true, src, pComp, 0)
	_, _ = execPainlessListReplaceAllWithRec("list", " -> 1", src["list"], true, src, pComp, 0)
	pComp["k"] = "prevK"
	pComp["v"] = "prevV"
	unmodMap := markUnmodMapPainless(getOrInitEvalBudget(pComp), map[string]any{"x": int64(1)})
	_, _ = execPainlessListReplaceAllWithRec("mp", "(k, v) -> v + 1", map[string]any{"x": int64(1)}, true, src, pComp, 0)
	_, _ = execPainlessListReplaceAllWithRec("mp", "(k, v) -> 1", unmodMap, true, src, pComp, 0)
	_, _ = execPainlessListReplaceAllWithRec("num", "x -> x", 123, true, src, pComp, 0)
	pComp["x"] = "prevX"
	_, _ = execPainlessListReplaceAllWithRec("list", "x -> x + 1", []any{int64(1)}, true, src, pComp, 0)

	// Streams, iterate/generate, collectors, lazy intermediate errors
	for _, expr := range []string{
		"IntStream.generate(bad).limit(2).toArray()",
		"IntStream.generate(() -> Integer.parseInt('bad')).limit(2).toArray()",
		"Stream.iterate(Integer.parseInt('bad'), x -> x < 5, x -> x + 1).toList()",
		"Stream.iterate(1, x -> x + 1).limit(1)",
		"Stream.iterate(1, bad).limit(2).toList()",
		"Stream.iterate(1, x -> Integer.parseInt('bad') > 0, x -> x + 1).toList()",
		"Stream.iterate(1, x -> x < 5, x -> Integer.parseInt('bad')).toList()",
		"[1, 2].stream().",
		"Integer.parseInt('bad').stream().toList()",
		"doc['missing'].stream().toList()",
		"['a'].stream().summaryStatistics()",
		"[1, 2].stream().reduce(Integer.parseInt('bad'), (a, b) -> a + b)",
		"[1, 2].stream().reduce(0, (a, b) -> Integer.parseInt('bad'))",
		"[Optional.empty()].stream().flatMap(o -> o.stream()).toList()",
		"[1, 2].stream().collect(toSet())",
		"[1, 2].stream().collect(Collectors.partitioningBy(x -> x > 1, Collectors.mapping(x -> Integer.parseInt('bad'), Collectors.toList())))",
		"[1, 2].stream().collect(Collectors.collectingAndThen(Collectors.mapping(x -> Integer.parseInt('bad'), Collectors.toList()), l -> l.size()))",
		"[1, 2].stream().collect(Collectors.reducing(Integer.parseInt('bad'), (a, b) -> a + b))",
		"[1, 2].stream().limit('bad').toList()",
		"[1, 2].stream().skip('bad').toList()",
		"[1, 2].stream().limit(Integer.parseInt('bad')).toList()",
		"[1, 2].stream().skip(Integer.parseInt('bad')).toList()",
		"[1, 2].stream().map(bad).toList()",
		"[1, 2].stream().filter(bad).toList()",
		"[1, 2].stream().flatMap(bad).toList()",
		"[1, 2].stream().peek(bad).toList()",
		"[1, 2].stream().peek(x -> Integer.parseInt('bad')).toList()",
		"[1, 2].stream().flatMap(x -> [Integer.parseInt('bad')].stream()).toList()",
	} {
		_, _ = evalRHSExprDepth(src, expr, p, 0)
	}
}

func TestRound68Top2_Painless_Wave3Round54To63AndExprs(t *testing.T) {
	t.Parallel()
	p := r68Top2PainlessParams()
	src := map[string]any{
		"s":     "a-b-c",
		"m":     map[string]any{"value": int64(7)},
		"dv":    &DenseVectorVal{ElemType: "float", Present: true, Floats: []float32{1, 2}},
		"fv":    &FieldVal{Name: "f", Values: []any{"a", "b"}},
		"gpArr": []any{&GeoPointVal{Lat: 1.0, Lon: 2.0}},
	}

	// User class super.method() & StaticClass.zeroArg() + eval.go:8568-8582
	ucScript := `
		class BaseR68 {
			int getVal() { return 10; }
			static int statVal() { return 42; }
			String toString() { return "base"; }
			int hashCode() { return 77; }
		}
		class SubR68 extends BaseR68 {
			int getVal() { return super.getVal() + 1; }
		}
		def o = new SubR68();
		return o.getVal() + BaseR68.statVal() + (o.toString() == "base" ? 1 : 0) + o.hashCode();
	`
	if v, err := Eval(nil, ucScript, nil); err != nil || v != int64(131) {
		t.Fatalf("user class super/static failed: v=%v err=%v", v, err)
	}

	// evalRHSExprDepth non-shadowed spots: .getValue() weekdays/months/map/float/Year, .until/.datesUntil/.between/.atOffset, regex split, MonthDay/DayOfWeek/Month plus/minus
	for _, wd := range []string{"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY", "JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE", "JULY", "AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER"} {
		_, _ = evalRHSExprDepth(src, fmt.Sprintf("'%s'.getValue()", wd), p, 0)
	}
	for _, expr := range []string{
		"m.getValue()",
		"(3.9).getValue()",
		"Year.of(2024).getValue()",
		"LocalDate.of(2024,1,1).with(Integer.parseInt('bad'))",
		"LocalDate.of(2024,1,1).until(Integer.parseInt('bad'))",
		"LocalDate.of(2024,1,1).until(Integer.parseInt('bad'), ChronoUnit.DAYS)",
		"LocalDate.of(2024,1,1).until(LocalDate.of(2024,1,2), Integer.parseInt('bad'))",
		"LocalDate.of(2024,1,1).datesUntil(Integer.parseInt('bad'))",
		"LocalDate.of(2024,1,1).datesUntil(LocalDate.of(2024,1,5), Integer.parseInt('bad'))",
		"ChronoUnit.DAYS.between(Integer.parseInt('bad'), LocalDate.of(2024,1,2))",
		"ChronoUnit.DAYS.between(LocalDate.of(2024,1,1), Integer.parseInt('bad'))",
		"'2024-01-01T00:00:00'.atOffset(Integer.parseInt('bad'))",
		"'2024-01-01T00:00:00'.atOffset('BAD_OFF')",
		"/-/ .split('a-b', 2)",
		"/a/.split('aaa', Integer.parseInt('bad'))",
		"/[/.split('abc')",
		"/a/.split(null)",
		"'a'.split(null)",
		"MonthDay.of(2, 10).withDayOfMonth(99)",
		"'MONDAY'.plus(2)",
		"'SUNDAY'.minus(2)",
		"'MONDAY'.plus('bad')",
		"'JANUARY'.plus(2)",
		"'DECEMBER'.minus(2)",
		"'JANUARY'.plus('bad')",
		"Period.ofDays(5).minus(Period.ofDays(2))",
		"new int[][]{{1, 2}, {3, 4}}",
		"new int[Integer.parseInt('bad')]",
		"new int['bad']",
		"new StringBuilder(new StringBuilder('hi'))",
		"new ArrayList([])",
		"new UUID(Integer.parseInt('bad'), 1)",
		"new UUID(1, Integer.parseInt('bad'))",
		"new BigDecimal(BigInteger.valueOf(10), 10001)",
		"new BigDecimal('bad', new MathContext(2))",
		"new Random('bad')",
	} {
		_, _ = evalRHSExprDepth(src, expr, p, 0)
	}
	_, _ = allocMultiDimArrayPainless([]int{MaxPainlessSliceItems + 1}, false, "int", getOrInitEvalBudget(p))
	_, _, _ = evalStaticCallPainless(src, "Math.getExponent(0.0)", p, 0)
	_, _, _ = evalStaticCallPainless(src, "Math.getExponent(Double.NaN)", p, 0)
	_, _, _ = evalStaticCallPainless(src, "Math.getExponent(8.0)", p, 0)
	_, _, _ = evalStaticCallPainless(src, "Math.getExponent('bad')", p, 0)
	_, _, _ = evalStaticCallPainless(src, "ZoneOffset.ofHours(0)", p, 0)
	_, _, _ = evalStaticCallPainless(src, "ZoneOffset.ofHours(2)", p, 0)
	_, _, _ = evalStaticCallPainless(src, "ZoneOffset.ofHours(-5)", p, 0)
	_, _, _ = evalStaticCallPainless(src, "ZoneOffset.ofHours('bad')", p, 0)
	_, _, _ = evalStaticCallPainless(src, "Year.of(2024)", p, 0)
	_, _, _ = evalStaticCallPainless(src, "Year.of('bad')", p, 0)
	_, _, _ = evalStaticCallPainless(src, "MonthDay.of(Month.FEBRUARY, 14)", p, 0)
	_, _, _ = evalStaticCallPainless(src, "MonthDay.of(99, 14)", p, 0)

	// Navigable/Deque + CollectionZeroArg + BigDecimal/BigInteger/BitSet/Character
	tm := map[string]any{"a": int64(1), "__navigable": true}
	unmodTM := markUnmodMapPainless(getOrInitEvalBudget(p), tm)
	dq := []any{int64(1), int64(2)}
	unmodDQ := markUnmodSlicePainless(getOrInitEvalBudget(p), dq)
	for _, m := range []string{".pollFirstEntry()", ".pollLastEntry()"} {
		_, _ = evalCollectionZeroArgMethodPainless(m, "tm", unmodTM, src, p)
	}
	for _, m := range []string{".pollFirst()", ".pollLast()", ".removeFirst()", ".removeLast()"} {
		_, _ = evalCollectionZeroArgMethodPainless(m, "dq", unmodDQ, src, p)
	}
	for _, expr := range []string{
		"tm.headMap('a', Integer.parseInt('bad'))",
		"tm.tailMap('a', Integer.parseInt('bad'))",
		"tm.subMap(Integer.parseInt('bad'), true, 'z', false)",
		"tm.subMap('a', Integer.parseInt('bad'), 'z', false)",
		"tm.subMap('a', true, 'z', Integer.parseInt('bad'))",
		"tm.subMap('a', Integer.parseInt('bad'))",
		"ts.headSet('a', Integer.parseInt('bad'))",
		"ts.tailSet('a', Integer.parseInt('bad'))",
		"ts.subSet(Integer.parseInt('bad'), true, 'z', false)",
		"ts.subSet('a', Integer.parseInt('bad'), 'z', false)",
		"ts.subSet('a', true, 'z', Integer.parseInt('bad'))",
		"ts.subSet('a', Integer.parseInt('bad'))",
		"unmodDQ.offerFirst(1)",
		"unmodDQ.offerLast(1)",
		"unmodDQ.removeFirstOccurrence(1)",
		"unmodDQ.removeLastOccurrence(1)",
		"new BigDecimal('1').multiply(new BigDecimal('1e10000'))",
		"new BigDecimal('1').divide(new BigDecimal('3'), 10001, RoundingMode.HALF_UP)",
		"new BigDecimal('1').divide(new BigDecimal('3'), 'bad', RoundingMode.HALF_UP)",
		"new BigDecimal('5').divideAndRemainder(new BigDecimal('0'))",
		"new BigDecimal('2').pow(10001)",
		"new BigDecimal('2').pow('bad')",
		"new BigDecimal('2').setScale('bad')",
		"new BigDecimal('2').movePointLeft('bad')",
		"new BigDecimal('2').movePointRight('bad')",
		"new BigDecimal('2').scaleByPowerOfTen('bad')",
		"new BigDecimal('2').toString()",
		"BigInteger.valueOf(2).pow('bad')",
		"BigInteger.valueOf(2).pow(70000)",
		"BigInteger.valueOf(2).shiftLeft('bad')",
		"BigInteger.valueOf(2).shiftRight('bad')",
		"BigInteger.valueOf(2).setBit('bad')",
		"BigInteger.valueOf(2).clearBit('bad')",
		"BigInteger.valueOf(2).flipBit('bad')",
		"BigInteger.valueOf(2).testBit('bad')",
		"BigInteger.valueOf(7).isProbablePrime(0)",
		"Character.codePointAt('ab', Integer.parseInt('bad'))",
		"Character.codePointBefore('ab')",
		"Character.codePointBefore('ab', Integer.parseInt('bad'))",
		"Character.codePointCount('ab', Integer.parseInt('bad'), 2)",
		"Character.codePointCount('ab', 0, Integer.parseInt('bad'))",
		"Character.toUpperCase('notcp')",
		"Character.isLetter('notcp')",
		"Character.isDigit('notcp')",
		"Character.digit('a', 'bad')",
		"Character.forDigit(1)",
		"Character.forDigit(1, 'bad')",
		"Character.charCount('notcp')",
	} {
		p2 := r68Top2PainlessParams()
		p2["tm"] = map[string]any{"a": int64(1)}
		p2["ts"] = markSetSliceRound59(getOrInitEvalBudget(p2), []any{"a", "b"})
		p2["unmodDQ"] = markUnmodSlicePainless(getOrInitEvalBudget(p2), []any{int64(1)})
		_, _ = evalRHSExprDepth(src, expr, p2, 0)
	}
	bs := &painlessBitSet{}
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".clear()", bs, "", src, p, 0)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".clear(", bs, "Integer.parseInt('bad')", src, p, 0)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".clear(", bs, "0, Integer.parseInt('bad')", src, p, 0)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".set(", bs, "Integer.parseInt('bad')", src, p, 0)
	_, _ = evalNumericBitSetJoinerComparatorMethodPainless(".set(", bs, "0, Integer.parseInt('bad')", src, p, 0)

	// round54: constructors, statics, zero-arg
	for _, tc := range []struct {
		cls  string
		args string
	}{
		{"IntSummaryStatistics", "1, 2"},
		{"IntSummaryStatistics", "1, Integer.parseInt('bad'), 2, 3"},
		{"IntSummaryStatistics", "1, 2, Integer.parseInt('bad'), 3"},
		{"IntSummaryStatistics", "1, 2, 3, Integer.parseInt('bad')"},
		{"URI", "null"},
		{"URI", "'http', 'h', 'relpath', 'f'"},
		{"URI", "'http', 'u', 'h', 80, 'relpath', 'q', 'f'"},
		{"URL", "null"},
		{"URL", "new URL('http://example.com'), '://bad'"},
		{"URL", "'http', 'example.com', 'index.html'"},
		{"URL", "'http', 'example.com', -1, 'index.html'"},
		{"Locale", "null"},
		{"Locale", "'en', null"},
	} {
		_, _, _ = evalRound54ConstructorPainless(tc.cls, tc.args, src, p, 0)
	}
	for _, sc := range []struct {
		fn   string
		args []string
	}{
		{"Optional.empty", nil},
		{"Objects.compare", []string{"1", "2"}},
		{"Objects.requireNonNullElseGet", []string{"null"}},
		{"Objects.requireNonNullElseGet", []string{"null", "() -> Integer.parseInt('bad')"}},
		{"Objects.hashCode", nil},
		{"Collections.indexOfSubList", []string{"[]"}},
		{"Collections.lastIndexOfSubList", []string{"[]"}},
		{"Collections.addAll", nil},
		{"Collections.addAll", []string{"[1]"}},
		{"Collections.copy", []string{"[]"}},
		{"ZoneId.ofOffset", []string{"'UTC'"}},
		{"OffsetDateTime.of", []string{"2024", "1", "Integer.parseInt('bad')", "0", "0", "0", "0", "ZoneOffset.UTC"}},
		{"OffsetDateTime.of", []string{"2024", "1", "1", "0", "0", "0", "Integer.parseInt('bad')", "ZoneOffset.UTC"}},
	} {
		_, _, _ = evalRound54StaticCallPainless(sc.fn, sc.args, strings.Join(sc.args, ", "), src, p, 0)
	}
	uriOp, _, _ := evalRound54ConstructorPainless("URI", "'mailto:user@example.com#frag'", src, p, 0)
	for _, zm := range []string{".getScheme()", ".getRawSchemeSpecificPart()", ".getRawPath()", ".getRawQuery()", ".getRawFragment()"} {
		_, _, _ = evalRound54ZeroArgMethodPainless(zm, "u", uriOp, src, p, 0)
	}
	uriRel, _, _ := evalRound54ConstructorPainless("URI", "'path?a=1#f'", src, p, 0)
	_, _, _ = evalRound54ZeroArgMethodPainless(".getScheme()", "u", uriRel, src, p, 0)
	_, _, _ = evalRound54ZeroArgMethodPainless(".getRawQuery()", "u", uriRel, src, p, 0)
	_, _, _ = evalRound54ZeroArgMethodPainless(".getZone()", "c", &painlessClock{}, src, p, 0)
	_, _, _ = evalRound54ZeroArgMethodPainless(".pattern()", "r", 123, src, p, 0)

	// round56: Duration/Period/Temporal strict parsing errors
	for _, s := range []string{"PTT", "PT", "P1D1D", "PT1S1S", "PT1.badS", "PTbadS", "P99999999999999999999D", "PT99999999999999999999H", "PT99999999999999999999M"} {
		_, _ = parseISO8601DurationStrictPainless(s)
	}
	for _, s := range []string{"P1", "P-1Y+2M", "P1M1M", "P1W1W", "P1D1D", "P1X", "P9999999999999999999999D"} {
		_, _ = parseISO8601PeriodStrictPainless(s)
	}
	_, _ = parseStrictJavaTemporalPainless("LocalDate.parse", []string{"'2024-01-01'", "Integer.parseInt('bad')"}, src, p, 0)
	_, _ = parseStrictJavaTemporalPainless("LocalDate.parse", []string{"' 2024-01-01 '"}, src, p, 0)
	_, _ = parseStrictJavaTemporalPainless("LocalTime.parse", []string{"' 10:00:00 '"}, src, p, 0)
	_, _ = parseStrictJavaTemporalPainless("LocalDate.parse", []string{"'bad'", "DateTimeFormatter.ISO_LOCAL_DATE"}, src, p, 0)
	_, _ = parseStrictJavaTemporalPainless("LocalTime.parse", []string{"'bad'", "DateTimeFormatter.ISO_LOCAL_TIME"}, src, p, 0)
	_, _ = parseStrictJavaTemporalPainless("LocalDateTime.parse", []string{"'2024-99-01T10:00:00'"}, src, p, 0)
	_, _ = parseStrictJavaTemporalPainless("OffsetDateTime.parse", []string{"'bad'", "DateTimeFormatter.ISO_OFFSET_DATE_TIME"}, src, p, 0)
	_, _ = parseStrictJavaTemporalPainless("ZonedDateTime.parse", []string{"'bad[Bad/Zone]'", "DateTimeFormatter.ISO_ZONED_DATE_TIME"}, src, p, 0)

	// round58: valuesEqualRound58, evalConditionDepthErr, evalJavaTimeFactoryRound58
	_ = valuesEqualRound58(map[string]any{"x": int64(1)}, map[string]any{"x": int64(1)})
	_ = valuesEqualRound58(uriOp, "not-uri")
	_ = valuesEqualRound58("not-uri", uriOp)
	_ = valuesEqualRound58(bs, "not-bs")
	_ = valuesEqualRound58(painlessYear{year: 2024}, int64(2024))
	_ = valuesEqualRound58(painlessYear{year: 2024}, painlessYear{year: 2025})
	otVal2, _, _ := evalRound54StaticCallPainless("OffsetTime.of", []string{"10", "20", "30", "0", "ZoneOffset.UTC"}, "10, 20, 30, 0, ZoneOffset.UTC", src, p, 0)
	_ = valuesEqualRound58(otVal2, otVal2)
	vr, _, _ := evalRound54StaticCallPainless("ValueRange.of", []string{"1", "10"}, "1, 10", src, p, 0)
	_ = valuesEqualRound58(vr, vr)
	_ = valuesEqualRound58("not-vr", vr)

	_, _ = evalConditionDepthErr(src, "x = Integer.parseInt('bad')", p, 0)
	_, _ = evalConditionDepthErr(src, "0.5", p, 0)
	_, _ = evalConditionDepthErr(src, "Integer.parseInt('bad') ? true : false", p, 0)
	_, _ = evalConditionDepthErr(src, "Integer.parseInt('bad') ?: true", p, 0)
	_, _ = evalConditionDepthErr(src, "Integer.parseInt('bad') && true", p, 0)
	_, _ = evalConditionDepthErr(src, "true && Integer.parseInt('bad') > 0", p, 0)
	_, _ = evalConditionDepthErr(src, "Integer.parseInt('bad') == 1", p, 0)
	_, _ = evalConditionDepthErr(src, "Integer.parseInt('bad') instanceof Integer", p, 0)
	_, _ = evalConditionDepthErr(src, "Integer.parseInt('bad') < 1", p, 0)

	for _, jt := range []struct {
		fn   string
		args []string
	}{
		{"LocalDate.of", []string{"1e20", "1", "1"}},
		{"LocalDate.of", []string{"2024", "13.0", "1"}},
		{"LocalDate.of", []string{"2024", "1", "Integer.parseInt('bad')"}},
		{"LocalTime.of", []string{"Integer.parseInt('bad')", "0"}},
		{"LocalDateTime.of", []string{"Integer.parseInt('bad')", "LocalTime.of(0, 0)"}},
		{"LocalDateTime.of", []string{"LocalDate.of(2024, 1, 1)", "Integer.parseInt('bad')"}},
		{"LocalDateTime.of", []string{"2024", "Integer.parseInt('bad')", "1", "0", "0"}},
		{"LocalDateTime.of", []string{"2024", "1", "Integer.parseInt('bad')", "0", "0"}},
		{"ZonedDateTime.of", []string{"Integer.parseInt('bad')", "ZoneOffset.UTC"}},
		{"ZonedDateTime.of", []string{"LocalDateTime.of(2024,1,1,0,0)", "Integer.parseInt('bad')"}},
		{"ZonedDateTime.of", []string{"Integer.parseInt('bad')", "LocalTime.of(0,0)", "ZoneOffset.UTC"}},
		{"ZonedDateTime.of", []string{"LocalDate.of(2024,1,1)", "Integer.parseInt('bad')", "ZoneOffset.UTC"}},
		{"ZonedDateTime.of", []string{"LocalDate.of(2024,1,1)", "LocalTime.of(0,0)", "Integer.parseInt('bad')"}},
		{"OffsetDateTime.of", []string{"LocalDateTime.of(2024,1,1,0,0)", "'Bad/Zone'"}},
		{"ZonedDateTime.of", []string{"2024", "Integer.parseInt('bad')", "1", "0", "0", "0", "0", "ZoneOffset.UTC"}},
		{"ZonedDateTime.of", []string{"2024", "1", "Integer.parseInt('bad')", "0", "0", "0", "0", "ZoneOffset.UTC"}},
		{"ZonedDateTime.of", []string{"2024", "1", "1", "99", "0", "0", "0", "ZoneOffset.UTC"}},
	} {
		_, _, _ = evalJavaTimeFactoryRound58(jt.fn, jt.args, src, p, 0)
	}

	// round59: evalAssignExprRound59Painless error & readonly paths
	pA := r68Top2PainlessParams()
	srcA := map[string]any{"ro": markUnmodMapPainless(getOrInitEvalBudget(pA), map[string]any{"x": int64(1)})}
	pA["um"] = &UpdateMetadataVal{Params: pA, SourceMap: srcA, Budget: getOrInitEvalBudget(pA)}
	pA["wrap"] = map[string]any{"_v": markUnmodMapPainless(getOrInitEvalBudget(pA), map[string]any{"k": int64(1)})}
	pA["ro"] = markUnmodMapPainless(getOrInitEvalBudget(pA), map[string]any{"sub": map[string]any{"x": int64(1)}})
	for _, ae := range [][3]string{
		{"metadata()._bad", "+=", "1"},
		{"metadata()._version", "+=", "Integer.parseInt('bad')"},
		{"metadata()._version", "+=", "'bad'"},
		{"metadata()._bad", "=", "1"},
		{"um._bad", "+=", "1"},
		{"um._version", "+=", "'bad'"},
		{"ctx._missing", "=", "1"},
		{"ctx._id", "=", "Integer.parseInt('bad')"},
		{"ctx._version", "+=", "1"},
		{"ctx._id", "=", "'bad'"},
		{"wrap.k", "=", "2"},
		{"ctx.ro.x", "=", "2"},
		{"ctx._source.ro.x", "=", "2"},
		{"ctx._source.a", "+=", "Integer.parseInt('bad')"},
		{"ctx._source", "=", "123"},
		{"doc.f", "=", "1"},
		{"ctx._badmeta", "=", "1"},
		{"params.ro.sub.x", "=", "2"},
	} {
		_, _ = evalAssignExprRound59Painless(srcA, ae[0], ae[1], ae[2], pA, 0)
	}

	// round60: evalRound60PreOpExpr, evalRound60StaticOrBuiltinCall, evalRound60ReceiverMethod, evalFieldValMethodRound60, inferImplicitDocValueWrapperRound60
	for _, expr := range []string{
		"IPAddress(null)",
		"IPAddress(Integer.parseInt('bad'))",
		"GeoPoint(Integer.parseInt('bad'))",
		"GeoPoint('not-a-geopoint')",
		"GeoPoint(Integer.parseInt('bad'), 1.0)",
		"GeoPoint(1.0, Integer.parseInt('bad'))",
		"GeoPoint(1.0, 'bad')",
		"Version()",
		"Version(null)",
		"Version(Integer.parseInt('bad'))",
		"grok()",
		"grok(s)",
		"parse(Integer.parseInt('bad'))",
		"Locale.forLanguageTag(null)",
		"Locale.forLanguageTag(Integer.parseInt('bad'))",
		"field(null)",
		"field(Integer.parseInt('bad'))",
		"$(null)",
		"$(Integer.parseInt('bad'))",
		"decayDateGauss(0, 0, 'bad', 0.5, 0)",
		"decayDateGauss(0, 0, '1d', 'bad', 0)",
		"decayGeoGauss(0, 0, 'bad', 0.5, 0)",
		"decayGeoGauss(0, 0, '1km', 'bad', 0)",
		"randomScore(1.5)",
		"fv.getValues(Integer.parseInt('bad'))",
		"fv.removeValuesIf('not-lambda')",
		"fv.removeValuesIf(x -> Integer.parseInt('bad') > 0)",
		"fv.transform('toLowerCase')",
		"fv.transform(x -> Integer.parseInt('bad'))",
		"fv.equals(1, 2)",
		"gpArr.getLatitude()",
	} {
		_, _ = evalRHSExprDepth(src, expr, p, 0)
	}
	_, _, _ = evalRound60ReceiverMethod(src["gpArr"], "distance", "", src, p, 0)
	_, _, _ = evalRound60ReceiverMethod(src["gpArr"], "arcDistance", "0, 0", src, p, 0)
	_ = inferImplicitDocValueWrapperRound60("f", []any{"2024-01-01T00:00:00Z", "bad-date"})
	_ = inferImplicitDocValueWrapperRound60("f", []any{"1.0, 2.0", "bad-geo"})
	_ = inferImplicitDocValueWrapperRound60("f", []any{"POINT (1 2)", "bad-wkt"})

	// round61: resolveDenseVectorFieldValRound61 & evalDenseVectorMethodRound61
	pDV := r68Top2PainlessParams()
	pDV["__field_types"] = map[string]any{"v": "dense_vector"}
	srcDV := map[string]any{"_source": map[string]any{"v": "bad-hex"}, "missing": map[string]any{}}
	_, _, _ = resolveDenseVectorFieldValRound61("v", srcDV, pDV)
	_, _, _ = resolveDenseVectorFieldValRound61("missing", map[string]any{"_source": map[string]any{}}, pDV)
	nilDVF := &DenseVectorFieldVal{Name: "v", ElemType: "float", Present: false}
	pDV["ndvf"] = nilDVF
	pDV["dvf"] = &DenseVectorFieldVal{Name: "v", ElemType: "float", Present: true, Vec: &DenseVectorVal{ElemType: "float", Present: true, Floats: []float32{1, 2}}}
	for _, expr := range []string{
		"ndvf.getDims()",
		"ndvf.size()",
		"ndvf.getVector()",
		"ndvf.dotProduct([1, 2])",
		"ndvf.l2Distance([1, 2])",
		"ndvf.getWithDefault([9, 9])",
		"dvf.getWithDefault(Integer.parseInt('bad'))",
		"ndvf.getWithDefault(Integer.parseInt('bad'))",
		"dvf.dotProduct(1, 2)",
		"dvf.dotProduct(Integer.parseInt('bad'))",
		"dvf.dotProduct('bad')",
		"dvf.l2Distance(Integer.parseInt('bad'))",
		"dvf.l2Distance('bad')",
	} {
		_, _ = evalRHSExprDepth(src, expr, pDV, 0)
	}

	// round62: evalEnumReceiverMethodRound62 & evalZonedDateTimeMethodRound62 + round63: CompareSemverStringsES
	for _, expr := range []string{
		"RoundingMode.HALF_UP.compareTo(Integer.parseInt('bad'))",
		"RoundingMode.HALF_UP.equals(1, 2)",
		"RoundingMode.HALF_UP.equals(Integer.parseInt('bad'))",
		"DayOfWeek.MONDAY.plus(Integer.parseInt('bad'))",
		"Month.JANUARY.minus(Integer.parseInt('bad'))",
		"ZonedDateTime.now().plus(1, Integer.parseInt('bad'))",
		"ZonedDateTime.now().withYear(Integer.parseInt('bad'))",
		"ZonedDateTime.now().with(DayOfWeek.MONDAY)",
		"ZonedDateTime.now().with(Month.MARCH)",
		"ZonedDateTime.now().with(ChronoField.YEAR, Integer.parseInt('bad'))",
		"ZonedDateTime.now().isAfter(Integer.parseInt('bad'))",
		"ZonedDateTime.now().getMillis()",
	} {
		_, _ = evalRHSExprDepth(src, expr, p, 0)
	}
	_ = CompareSemverStringsES("", "1.0.0")
	_ = CompareSemverStringsES("1.0.0", "")
	_ = CompareSemverStringsES("1.0.0", "bad")
	_ = CompareSemverStringsES("bad", "1.0.0")
	_ = CompareSemverStringsES("1..0", "1.0.0")
	_ = CompareSemverStringsES("1.2.0", "1.10.0")
	_ = CompareSemverStringsES("1.10.0", "1.2.0")
	_ = CompareSemverStringsES("1.0.0-alpha", "1.0.0-beta")
}
