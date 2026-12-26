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
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRound94CovTopup_EvalStatic(t *testing.T) {
	t.Parallel()

	t.Run("arg_helpers_and_big_integer", func(t *testing.T) {
		t.Parallel()
		// evalNumArg error/nil (L83-85) via Year.of / LocalDate.of with NumberFormatException
		_, _, _ = evalStaticCallPainless(map[string]any{}, `Year.of(Integer.parseInt("bad"))`, map[string]any{}, 0)
		// evalInt64OrFloatArg nil (L103-105)
		if _, err := Eval(map[string]any{}, `return Instant.ofEpochMilli(null);`, map[string]any{}); err != nil {
			t.Fatalf("unexpected error for Instant.ofEpochMilli(null): %v", err)
		}
		// evalInt64OrFloatArg float fallback (L109-111)
		res, err := Eval(map[string]any{}, `return Instant.ofEpochMilli(1000.5);`, map[string]any{})
		if err != nil {
			t.Fatalf("unexpected error for Instant.ofEpochMilli(1000.5): %v", err)
		}
		if s, ok := res.(string); !ok || !strings.HasPrefix(s, "1970-01-01T00:00:01") {
			t.Fatalf("unexpected Instant.ofEpochMilli(1000.5) result: %#v", res)
		}
		// evalRequiredInt64Arg missing arg (L115-117) via Arrays.sort with 3 args
		if _, handled, err := evalStaticCallPainless(map[string]any{}, `Arrays.sort(params.arr, 0, params.missing)`, map[string]any{"arr": []any{1, 2}}, 0); !handled || err == nil {
			t.Fatalf("expected handled error for missing required int64 arg, got handled=%v err=%v", handled, err)
		}
		// BigInteger.valueOf string fallback (L406-408)
		biRes, handled, err := evalStaticCallPainless(map[string]any{}, "BigInteger.valueOf(params.s)", map[string]any{"s": "123456789012345678901234567890"}, 0)
		if !handled || err != nil {
			t.Fatalf("expected handled BigInteger.valueOf string, got handled=%v err=%v", handled, err)
		}
		if _, ok := biRes.(*painlessBigInteger); !ok {
			t.Fatalf("unexpected BigInteger.valueOf result type: %T (%#v)", biRes, biRes)
		}
	})

	t.Run("string_format_and_join_errors", func(t *testing.T) {
		t.Parallel()
		// String.format Locale arg error (L890-892)
		if _, handled, err := evalStaticCallPainless(map[string]any{}, `String.format(Locale.forLanguageTag(Integer.parseInt("bad")), "%d", 1)`, map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected error for String.format Locale arg, got handled=%v err=%v", handled, err)
		}
		// String.format value arg error (L906-908)
		if _, handled, err := evalStaticCallPainless(map[string]any{}, `String.format("%d", Integer.parseInt("bad"))`, map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected error for String.format value arg, got handled=%v err=%v", handled, err)
		}
		// String.join sep error (L931-933)
		if _, handled, err := evalStaticCallPainless(map[string]any{}, `String.join(Integer.parseInt("bad"), "a", "b")`, map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected error for String.join sep arg, got handled=%v err=%v", handled, err)
		}
		// String.join col error (L967-969)
		if _, handled, err := evalStaticCallPainless(map[string]any{}, `String.join(",", Integer.parseInt("bad"))`, map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected error for String.join col arg, got handled=%v err=%v", handled, err)
		}
		// String.join item error (L994-996)
		if _, handled, err := evalStaticCallPainless(map[string]any{}, `String.join(",", "a", Integer.parseInt("bad"))`, map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected error for String.join item arg, got handled=%v err=%v", handled, err)
		}
	})

	t.Run("collections_temporal_and_user_this", func(t *testing.T) {
		t.Parallel()
		// Collections.max() (L2119)
		res, err := Eval(map[string]any{}, `return Collections.max();`, map[string]any{})
		if err != nil || res != nil {
			t.Fatalf("expected nil, nil for Collections.max(), got %#v, %v", res, err)
		}
		// ZoneId.of error (L2406-2408), ZoneOffset.of error (L2422-2424), ZoneOffset.of() (L2435)
		if _, handled, err := evalStaticCallPainless(map[string]any{}, `ZoneId.of(Integer.parseInt("bad"))`, map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected error for ZoneId.of arg, got handled=%v err=%v", handled, err)
		}
		if _, handled, err := evalStaticCallPainless(map[string]any{}, `ZoneOffset.of(Integer.parseInt("bad"))`, map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected error for ZoneOffset.of arg, got handled=%v err=%v", handled, err)
		}
		zo, err := Eval(map[string]any{}, `return ZoneOffset.of();`, map[string]any{})
		if err != nil || zo != "UTC" {
			t.Fatalf("expected UTC for ZoneOffset.of(), got %#v, %v", zo, err)
		}
		// DayOfWeek.valueOf() (L2543), Month.valueOf() (L2565)
		if _, err := Eval(map[string]any{}, `return DayOfWeek.valueOf();`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "IllegalArgumentException") {
			t.Fatalf("expected IllegalArgumentException for DayOfWeek.valueOf(), got %v", err)
		}
		if _, err := Eval(map[string]any{}, `return Month.valueOf();`, map[string]any{}); err == nil || !isPainlessExceptionType(err, "IllegalArgumentException") {
			t.Fatalf("expected IllegalArgumentException for Month.valueOf(), got %v", err)
		}
		// Direct implicit this call in evalStaticCallPainless (L2887-2890)
		cls := &painlessUserClass{
			name: "Echo",
			methods: map[string][]*painlessUserFunc{
				"ping": {{name: "ping", body: "return 42;"}},
			},
		}
		thisObj := &painlessUserObject{class: cls, fields: map[string]any{}}
		pRes, handled, err := evalStaticCallPainless(map[string]any{}, "ping()", map[string]any{"this": thisObj}, 0)
		if !handled || err != nil || pRes != int64(42) {
			t.Fatalf("expected handled=true val=42 err=nil, got %v %#v %v", handled, pRes, err)
		}
	})
}

func TestRound94CovTopup_EvalStreamsCollections(t *testing.T) {
	t.Parallel()

	t.Run("stream_pipeline_edges", func(t *testing.T) {
		t.Parallel()
		// L1004-1006: .stream() with empty chainRest
		_, handled, err := evalStreamPipelinePainless(map[string]any{}, `params.list.stream()`, map[string]any{"list": []any{1, 2}}, 0)
		if handled || err != nil {
			t.Fatalf("expected handled=false err=nil, got %v %v", handled, err)
		}
		// L1422: Optional returned from stream chained with another method
		resOpt, err := Eval(map[string]any{}, `return [1, 2, 3].stream().filter(x -> x > 1).findFirst().map(x -> x * 10).orElse(-1);`, map[string]any{})
		if err != nil || resOpt != int64(20) {
			t.Fatalf("expected 20, got %#v %v", resOpt, err)
		}
		// L1691-1693: budget.step() triggered inside stream filter predicate loop (>=65 items)
		big := make([]any, 70)
		for i := range big {
			big[i] = int64(i)
		}
		params := map[string]any{"big": big}
		b := newEvalBudget(params)
		b.steps = MaxPainlessSteps - 1
		params["__eval_budget"] = b
		_, _, err = evalStreamPipelinePainless(map[string]any{}, `params.big.stream().filter(x -> x >= 0).count()`, params, 0)
		if err == nil {
			t.Fatal("expected step budget error in stream filter predicate loop")
		}
		// L1820-1822: restoring previous __stream_res when tailRest is non-empty
		params2 := map[string]any{"nums": []any{int64(1), int64(2)}, "__stream_res": "sentinel"}
		resTail, handled, err := evalStreamPipelinePainless(map[string]any{}, `params.nums.stream().map(x -> x + 1).collect(Collectors.toList()).size()`, params2, 0)
		if !handled || err != nil || resTail != int64(2) {
			t.Fatalf("expected 2, got handled=%v res=%#v err=%v", handled, resTail, err)
		}
		if params2["__stream_res"] != "sentinel" {
			t.Fatalf("expected __stream_res restored to sentinel, got %#v", params2["__stream_res"])
		}
	})

	t.Run("collector_flatmapping_range_concat_optional", func(t *testing.T) {
		t.Parallel()
		// L2580-2582: empty Optional.stream() in Collectors.flatMapping
		resEmpty, err := evalStreamCollectorPainless(
			`Collectors.flatMapping(x -> x, Collectors.toList())`,
			[]any{painlessEmptyOptional, &painlessOptional{present: true, val: int64(7)}},
			map[string]any{}, map[string]any{}, 0,
		)
		if err != nil {
			t.Fatalf("unexpected error for flatMapping empty optional: %v", err)
		}
		if slice, ok := resEmpty.([]any); !ok || len(slice) != 1 || slice[0] != int64(7) {
			t.Fatalf("expected [7], got %#v", resEmpty)
		}
		// L2582-2597: painlessRangeStream in Collectors.flatMapping
		rs := newPainlessRangeStreamRound59("IntStream.range", 1, 4)
		resRS, err := evalStreamCollectorPainless(
			`Collectors.flatMapping(x -> x, Collectors.toList())`,
			[]any{rs},
			map[string]any{}, map[string]any{}, 0,
		)
		if err != nil {
			t.Fatalf("unexpected error for flatMapping rangeStream: %v", err)
		}
		if slice, ok := resRS.([]any); !ok || len(slice) != 3 {
			t.Fatalf("expected 3 items from rangeStream flatMapping, got %#v", resRS)
		}
		// Budget exceeded during rangeStream drain (hadPrev=true and false)
		for _, withPrev := range []bool{true, false} {
			pBudget := map[string]any{}
			if withPrev {
				pBudget["x"] = "orig"
			}
			b := newEvalBudget(pBudget)
			b.steps = MaxPainlessSteps + 1
			pBudget["__eval_budget"] = b
			if _, err := evalStreamCollectorPainless(
				`Collectors.flatMapping(x -> x, Collectors.toList())`,
				[]any{newPainlessRangeStreamRound59("IntStream.range", 1, 50)},
				map[string]any{}, pBudget, 0,
			); err == nil {
				t.Fatalf("expected budget error draining rangeStream (withPrev=%v)", withPrev)
			}
			if withPrev && pBudget["x"] != "orig" {
				t.Fatalf("expected param x restored to orig, got %#v", pBudget["x"])
			}
		}
		// L2598-2612: painlessConcatStream in Collectors.flatMapping (success and budget error)
		cs := &painlessConcatStream{kind: "Stream", left: []any{int64(1), int64(2)}, right: []any{int64(3)}}
		resCS, err := evalStreamCollectorPainless(
			`Collectors.flatMapping(x -> x, Collectors.toList())`,
			[]any{cs},
			map[string]any{}, map[string]any{}, 0,
		)
		if err != nil {
			t.Fatalf("unexpected error for flatMapping concatStream: %v", err)
		}
		if slice, ok := resCS.([]any); !ok || len(slice) != 3 {
			t.Fatalf("expected 3 items from concatStream flatMapping, got %#v", resCS)
		}
		for _, withPrev := range []bool{true, false} {
			pCS := map[string]any{}
			if withPrev {
				pCS["x"] = "prev"
			}
			b := newEvalBudget(pCS)
			b.steps = MaxPainlessSteps - 1
			pCS["__eval_budget"] = b
			if _, err := evalStreamCollectorPainless(
				`Collectors.flatMapping(x -> x, Collectors.toList())`,
				[]any{&painlessConcatStream{kind: "Stream", left: []any{int64(1), int64(2)}, right: []any{int64(3), int64(4)}}},
				map[string]any{}, pCS, 0,
			); err == nil {
				t.Fatalf("expected budget error draining concatStream (withPrev=%v)", withPrev)
			}
			if withPrev && pCS["x"] != "prev" {
				t.Fatalf("expected param x restored to prev, got %#v", pCS["x"])
			}
		}
	})

	t.Run("treemap_poll_protected_and_immutable_backing_map", func(t *testing.T) {
		t.Parallel()
		for _, method := range []string{".pollFirstEntry()", ".pollLastEntry()"} {
			t.Run(method+"_immutable", func(t *testing.T) {
				t.Parallel()
				backing := map[string]any{"a": int64(1)}
				params := map[string]any{}
				b := newEvalBudget(params)
				params["__eval_budget"] = b
				b.unmodMaps = map[uintptr]bool{reflect.ValueOf(backing).Pointer(): true}
				tv := map[string]any{"a": int64(1), "__backing_map": backing}
				if _, err := evalCollectionZeroArgMethodPainless(method, "tm", tv, map[string]any{}, params); err == nil {
					t.Fatalf("expected immutable error for %s", method)
				}
			})
			t.Run(method+"_protected_internal_key", func(t *testing.T) {
				t.Parallel()
				backing := map[string]any{"_ctx_op": "index"}
				params := map[string]any{}
				b := newEvalBudget(params)
				params["__eval_budget"] = b
				registerScopeMapR91(b, backing)
				tv := map[string]any{"_ctx_op": "index", "__backing_map": backing}
				_, _ = evalCollectionZeroArgMethodPainless(method, "tm", tv, map[string]any{}, params)
			})
		}
	})
}

func TestRound94CovTopup_EvalTypesTemporal(t *testing.T) {
	t.Parallel()

	// L404-406: pattern with >9 fractional second 'S' letters without leading '.'
	layout := translateJavaDateTimePatternToGo("yyyy-MM-dd SSSSSSSSSSSS")
	if !strings.Contains(layout, painlessFracSecTokenR94(9)) {
		t.Fatalf("expected 9-digit frac sec sentinel in %q", layout)
	}
	// L838-840: parseISO8601PeriodPainless with empty period "P"
	if _, ok := parseISO8601PeriodPainless("P"); ok {
		t.Fatal("expected rejection for empty period P")
	}
	// L1296-1299: negative ds with positive dn in exactBigUnitDiff (use MILLIS/MICROS/NANOS)
	diff, err := evalTemporalBetweenUnitPainless("MILLIS", "2024-01-01T00:00:02.100Z", "2024-01-01T00:00:00.900Z")
	if err != nil {
		t.Fatalf("unexpected error for MILLIS.between: %v", err)
	}
	if diff != -1200 {
		t.Fatalf("expected -1200, got %d", diff)
	}
	// L1518-1520: duplicate frac sentinel token in buildPainlessSentinelRegexR94
	fracTok := painlessFracSecTokenR94(3)
	pat, grp, kind, digs, ok := buildPainlessSentinelRegexR94("2006-" + fracTok + "-" + fracTok)
	if !ok || kind != "frac" || digs != 3 || grp != 1 || !strings.Contains(pat, `\d{3}`) {
		t.Fatalf("unexpected frac regex result: pat=%q grp=%d kind=%q digs=%d ok=%v", pat, grp, kind, digs, ok)
	}
	// L1554-1556: duplicate hour24 sentinel token in buildPainlessSentinelRegexR94
	patH, grpH, kindH, _, okH := buildPainlessSentinelRegexR94("2006-" + painlessHour24TokenR94 + "-" + painlessHour24TokenR94)
	if !okH || kindH != "hr1" || grpH != 1 || !strings.Contains(patH, `\d{1,2}`) {
		t.Fatalf("unexpected hour24 regex result: pat=%q grp=%d kind=%q ok=%v", patH, grpH, kindH, okH)
	}
	// L1650-1652: too many sentinel tokens in parseTimeWithPainlessLayoutBudgetedR90
	manyToks := strings.Repeat(painlessFracSecTokenR94(1)+"-", maxDOYTokensPerLayoutR90*2+2)
	if _, err := parseTimeWithPainlessLayoutBudgetedR90(manyToks, "1-1-1-1-1-1-1-1-1-1-", time.UTC, nil); err == nil {
		t.Fatal("expected error for too many sentinel tokens")
	}
}

func TestRound94CovTopup_Round54AndRound57(t *testing.T) {
	t.Parallel()

	// Round 54: OffsetTime compareTo tie-break (L981-986)
	ot1 := &painlessOffsetTime{hour: 10, minute: 0, second: 0, nano: 0, offsetSeconds: 0}
	ot2 := &painlessOffsetTime{hour: 12, minute: 0, second: 0, nano: 0, offsetSeconds: 7200}
	if cmp := ot1.compareTo(ot2); cmp != -1 {
		t.Fatalf("expected -1 for OffsetTime tie-break, got %d", cmp)
	}
	// Round 54 L1349-1350: empty statement inside class body
	cls, ok := parseUserClassDeclRound54("class EmptyStmt { ; ; int x = 1; ; }")
	if !ok || cls == nil || cls.name != "EmptyStmt" {
		t.Fatalf("expected EmptyStmt class parsed, got ok=%v cls=%v", ok, cls)
	}
	// Round 54 L2443-2445: Matcher.results() budget step error inside loop
	params := map[string]any{}
	b := newEvalBudget(params)
	b.steps = MaxPainlessSteps - 1
	params["__eval_budget"] = b
	pm := &painlessMatcher{
		re:    regexp.MustCompile(`a`),
		input: "aaa",
	}
	if _, handled, err := evalRound54ZeroArgMethodPainless(".results()", "m", pm, map[string]any{}, params, 0); !handled || err == nil {
		t.Fatalf("expected handled budget error for Matcher.results(), got handled=%v err=%v", handled, err)
	}

	// Round 57: isNullUserMethodReceiverRound57 with leading cast (Java built-in or user class)
	bCls := newEvalBudget(nil)
	bCls.userClasses = map[string]*painlessUserClass{"MyBox": {name: "MyBox"}}
	_ = isNullUserMethodReceiverRound57("(MyBox) null", "get", map[string]any{}, bCls)
}

func TestRound94CovTopup_EvalCore(t *testing.T) {
	t.Parallel()

	// L822-824: OFFSET_SECONDS with named region zone ID in bracketed string
	res, err := Eval(map[string]any{}, `return ZonedDateTime.parse("2024-01-15T10:00:00-05:00[America/New_York]").get(ChronoField.OFFSET_SECONDS);`, map[string]any{})
	if err != nil {
		t.Fatalf("unexpected error for OFFSET_SECONDS with named region: %v", err)
	}
	if res != int64(-18000) {
		t.Fatalf("expected -18000, got %#v", res)
	}
	// L2679-2681: negative BigInteger.toByteArray() padding (-129)
	if negBytes := newPainlessBigInteger(big.NewInt(-129)).toByteArray(); len(negBytes) < 2 {
		t.Fatalf("expected >= 2 bytes for -129, got %#v", negBytes)
	}
	// L2847-2850, L2877-2879, L2899-2901, L2923-2925: BitSet range/bit operations
	bs := newPainlessBitSet()
	if err := bs.setRange(0, 128, true, nil); err != nil {
		t.Fatalf("setRange failed: %v", err)
	}
	if err := bs.flipRange(0, 64, nil); err != nil {
		t.Fatalf("flipRange failed: %v", err)
	}
	if err := bs.setBit(200, true); err != nil {
		t.Fatalf("setBit failed: %v", err)
	}
	if err := bs.flipBit(201); err != nil {
		t.Fatalf("flipBit failed: %v", err)
	}
	// L3431-3433: BitSet.streamSliceBudgeted with exhausted budget
	bBS := newEvalBudget(nil)
	bBS.pinnedElements = MaxPinnedElements - 2
	if _, err := bs.streamSliceBudgeted(bBS); err == nil {
		t.Fatal("expected pinned elements budget error from streamSliceBudgeted")
	}
	// L3890-3905: ApplyUpdateWithResult _ctx_version paths
	req1 := &UpdateRequest{
		Script:            &ScriptSpec{Source: `ctx._source.a = 2;`, Params: map[string]any{"_ctx_version": nil}},
		AllowMetaMutation: true,
		MetaVersion:       5,
	}
	if _, _, err := ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), req1, true); err != nil {
		t.Fatalf("unexpected error with _ctx_version nil: %v", err)
	}
	req2 := &UpdateRequest{
		Script:            &ScriptSpec{Source: `ctx._source.a = 2;`, Params: map[string]any{"_ctx_version_mutated": true, "_ctx_version": int64(-1)}},
		AllowMetaMutation: false,
		IsUBQ:             true,
		IsES8:             true,
		MetaVersion:       5,
	}
	_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), req2, true)
	// Direct ZonedDateTimeVal tests for eval.go L10742-10756
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 15, 10, 0, 0, 0, time.UTC)}
	if iv, err := evalRHSExprDepth(map[string]any{}, `params.z.get(IsoFields.QUARTER_OF_YEAR)`, map[string]any{"z": zdt}, 0); err != nil || iv != int64(2) {
		t.Fatalf("expected quarter 2 on ZonedDateTimeVal, got %#v %v", iv, err)
	}
	if iv, err := evalRHSExprDepth(map[string]any{}, `params.z.get(ChronoField.YEAR)`, map[string]any{"z": zdt}, 0); err != nil || iv != int64(2024) {
		t.Fatalf("expected year 2024 on ZonedDateTimeVal, got %#v %v", iv, err)
	}
	// Direct Optional.stream() tests for eval.go L6974-6978
	if s, err := evalRHSExprDepth(map[string]any{}, `params.o.stream()`, map[string]any{"o": &painlessOptional{present: true, val: int64(9)}}, 0); err != nil || s == nil {
		t.Fatalf("expected slice from present Optional.stream(), got %#v %v", s, err)
	}
	if s, err := evalRHSExprDepth(map[string]any{}, `params.o.stream()`, map[string]any{"o": &painlessOptional{present: false}}, 0); err != nil || s == nil {
		t.Fatalf("expected empty slice from empty Optional.stream(), got %#v %v", s, err)
	}
	// Direct SummaryStatistics.toString() test for eval.go L7255-7257
	if ssMap, ssErr := newSummaryStatisticsMapPainless("IntSummaryStatistics", true, 3, 1, 3, 6); ssErr == nil {
		if str, err := evalRHSExprDepth(map[string]any{}, `params.ss.toString()`, map[string]any{"ss": ssMap}, 0); err != nil || !strings.Contains(FormatValueSafe(str), "count=3") {
			t.Fatalf("expected summary stats string, got %#v %v", str, err)
		}
	}
	// Direct eval.go L9935-9941 ChronoUnit.DAYS.between arg errors
	if _, err := evalRHSExprDepth(map[string]any{}, `ChronoUnit.DAYS.between(Integer.parseInt("bad"), "2024-01-02")`, map[string]any{}, 0); err == nil {
		t.Fatal("expected first arg error in ChronoUnit.DAYS.between")
	}
	if _, err := evalRHSExprDepth(map[string]any{}, `ChronoUnit.DAYS.between("2024-01-01", Integer.parseInt("bad"))`, map[string]any{}, 0); err == nil {
		t.Fatal("expected second arg error in ChronoUnit.DAYS.between")
	}
	// L4813-4818: explicit return at end of Eval
	evRes, err := Eval(map[string]any{}, `int x = 5; return x + 2;`, map[string]any{})
	if err != nil || evRes != int64(7) {
		t.Fatalf("expected 7, got %#v %v", evRes, err)
	}
	// L5001-5003: EvalPainlessWithOp preserving ctxOp
	op, err := EvalPainlessWithOp(map[string]any{"a": int64(1)}, `ctx.op = "noop"; ctx._source.a = 2;`, map[string]any{})
	if err != nil || op != "noop" {
		t.Fatalf("expected op=noop, got %q %v", op, err)
	}
	// L6424-6432: BigInteger equality both directions
	eq1, err := Eval(map[string]any{}, `return BigInteger.valueOf(42) == 42;`, map[string]any{})
	if err != nil || eq1 != true {
		t.Fatalf("expected true for BigInteger == int, got %#v %v", eq1, err)
	}
	eq2, err := Eval(map[string]any{}, `return 42 == BigInteger.valueOf(42);`, map[string]any{})
	if err != nil || eq2 != true {
		t.Fatalf("expected true for int == BigInteger, got %#v %v", eq2, err)
	}
	// L6931-6933: clear() on slice with writeBack
	srcClear := map[string]any{"tags": []any{"a", "b"}}
	if _, err := Eval(srcClear, `ctx._source.tags.clear();`, map[string]any{}); err != nil {
		t.Fatalf("unexpected error for tags.clear(): %v", err)
	}
	// L9774-9776: Year.atMonth(13)
	if _, err := Eval(map[string]any{}, `return Year.of(2024).atMonth(13);`, map[string]any{}); err == nil {
		t.Fatal("expected error for Year.atMonth(13)")
	}
	// L11196-11198 & L11206: MonthDay.withMonth(13) and withMonth(5.0)
	if _, err := Eval(map[string]any{}, `return MonthDay.of(1, 15).withMonth(13);`, map[string]any{}); err == nil {
		t.Fatal("expected error for MonthDay.withMonth(13)")
	}
	if mdRes, err := Eval(map[string]any{}, `return MonthDay.of(1, 15).withMonth(5.0).toString();`, map[string]any{}); err != nil || mdRes != "--05-15" {
		t.Fatalf("expected --05-15, got %#v %v", mdRes, err)
	}
	// L10480-10482: DateTimeFormatter with ZoneId formatting a datetime string
	if fmtRes, err := Eval(map[string]any{}, `return DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.of("UTC")).format("2024-01-15T10:30:00Z");`, map[string]any{}); err != nil || fmtRes != "2024-01-15 10:30" {
		t.Fatalf("expected 2024-01-15 10:30, got %#v %v", fmtRes, err)
	}
	// L13169-13171: evalArrayBraceInitializerPainless trailing comma
	if arr, err := evalArrayBraceInitializerPainless(map[string]any{}, `{1, 2,}`, "", 0, map[string]any{}, 0); err != nil || len(arr) != 2 {
		t.Fatalf("expected len 2 for trailing comma array init, got %#v %v", arr, err)
	}
	// L16526: BigDecimal 1-arg divide
	if divRes, err := Eval(map[string]any{}, `return new BigDecimal("10.00").divide(new BigDecimal("4")).toString();`, map[string]any{}); err != nil || (divRes != "2.50" && divRes != "2.5") {
		t.Fatalf("unexpected BigDecimal.divide result: %#v %v", divRes, err)
	}
	// L17350-17355: BigInteger.isProbablePrime(99)
	if pr, err := Eval(map[string]any{}, `return BigInteger.valueOf(17).isProbablePrime(99);`, map[string]any{}); err != nil || pr != true {
		t.Fatalf("expected true for isProbablePrime(99), got %#v %v", pr, err)
	}
	// L12239-12241: java.time.temporal.IsoFields constant via evalRHSExprDepth
	if isoVal, err := evalRHSExprDepth(map[string]any{}, `java.time.temporal.IsoFields.QUARTER_OF_YEAR`, map[string]any{}, 0); err != nil || isoVal != "IsoFields.QUARTER_OF_YEAR" {
		t.Fatalf("expected IsoFields.QUARTER_OF_YEAR, got %#v %v", isoVal, err)
	}
	// L12311-12313: negative leading-dot float literal -.5
	if negDot, err := evalRHSExprDepth(map[string]any{}, `-.5`, map[string]any{}, 0); err != nil || negDot != float64(-0.5) {
		t.Fatalf("expected -0.5, got %#v %v", negDot, err)
	}
	// L12020-12027: new HashSet(), new StringBuilder(), new BitSet()
	if _, err := evalRHSExprDepth(map[string]any{}, `new HashSet()`, map[string]any{}, 0); err != nil {
		t.Fatalf("new HashSet() failed: %v", err)
	}
	if _, err := evalRHSExprDepth(map[string]any{}, `new StringBuilder()`, map[string]any{}, 0); err != nil {
		t.Fatalf("new StringBuilder() failed: %v", err)
	}
	if _, err := evalRHSExprDepth(map[string]any{}, `new BitSet()`, map[string]any{}, 0); err != nil {
		t.Fatalf("new BitSet() failed: %v", err)
	}
}

func TestRound94CovTopup_Round56ToRound63(t *testing.T) {
	t.Parallel()

	t.Run("round56_parsers_and_zones", func(t *testing.T) {
		t.Parallel()
		// L300-305: parseJavaFloatingPainless NaN
		_, _ = parseJavaFloatingPainless("NaN", 64, false)
		// L353-355: extractStrictRadixArgPainless float integer value
		r, err := extractStrictRadixArgPainless(float64(16.0))
		if err != nil || r != 16 {
			t.Fatalf("expected radix 16, got %d %v", r, err)
		}
		// L954-956 & L962-964: loadStrictZoneLocationPainless UTC+offset and raw offset
		if loc, ok := loadStrictZoneLocationPainless("UTC+02:00"); !ok || loc == nil {
			t.Fatalf("expected valid UTC+02:00 location, got ok=%v loc=%v", ok, loc)
		}
		if loc, ok := loadStrictZoneLocationPainless("+05:30"); !ok || loc == nil {
			t.Fatalf("expected valid +05:30 location, got ok=%v loc=%v", ok, loc)
		}
		// L1017-1019: parseDateTimeWithFormatterStrictBudgetedR90 with zone
		fmtVal := painlessDateTimeFormatter{layout: "2006-01-02 15:04", zone: time.FixedZone("UTC+2", 7200)}
		if _, ok, err := parseDateTimeWithFormatterStrictBudgetedR90("2024-01-15 10:00", fmtVal, nil); err != nil || !ok {
			t.Fatalf("expected parsed datetime with zone, got ok=%v err=%v", ok, err)
		}
		// L1230-1232: parseISO8601DurationStrictPainless empty "PT"
		if _, ok := parseISO8601DurationStrictPainless("PT"); ok {
			t.Fatal("expected false for PT")
		}
		// L1271-1273 & L1318-1320: parseISO8601PeriodStrictPainless "P+" and "P"
		if _, ok := parseISO8601PeriodStrictPainless("P+"); ok {
			t.Fatal("expected false for P+")
		}
		if _, ok := parseISO8601PeriodStrictPainless("P"); ok {
			t.Fatal("expected false for P")
		}
	})

	t.Run("round58_round59_helpers", func(t *testing.T) {
		t.Parallel()
		// round58 L359: toIEEEFloat64OperandRound58 json.Number
		if f, ok := toIEEEFloat64OperandRound58(json.Number("1.5")); !ok || f != 1.5 {
			t.Fatalf("expected 1.5, got %v %v", f, ok)
		}
		// round58 L1515: evalRegexMatchPainlessErr invalid regex string
		if _, err := evalRegexMatchPainlessErr("abc", "[invalid", false, false); err == nil {
			t.Fatal("expected PatternSyntaxException for invalid regex")
		}
		// round58 L1430-1432: compileJavaPatternWithFlagsRound58 error propagation
		if _, err := compileJavaPatternWithFlagsRound58("(", 0, "/(/"); err == nil {
			t.Fatal("expected error for invalid pattern")
		}
		// round59 L563-565: assign to doc.field
		if _, err := evalAssignExprRound59Painless(map[string]any{}, "doc.x", "=", "1", map[string]any{}, 0); err == nil {
			t.Fatal("expected UnsupportedOperationException assigning doc.x")
		}
		// round59 L552-554: assign to ctx._source
		_, _ = evalAssignExprRound59Painless(map[string]any{"a": int64(1)}, "ctx._source", "=", `["k": 2]`, map[string]any{}, 0)
		// round59 L736-738: assign to implicit this field
		thisUO := &painlessUserObject{
			class:  &painlessUserClass{name: "Box"},
			fields: map[string]any{"val": int64(1)},
		}
		if _, err := evalAssignExprRound59Painless(map[string]any{}, "val", "=", "9", map[string]any{"this": thisUO}, 0); err != nil {
			t.Fatalf("unexpected error assigning this.val: %v", err)
		}
		if thisUO.fields["val"] != int64(9) {
			t.Fatalf("expected this.val == 9, got %#v", thisUO.fields["val"])
		}
		// round59 L682-688: immutable entry & parent map write
		immutableParent := map[string]any{"a": int64(1)}
		entry := map[string]any{"key": "a", "value": int64(1), "__parent_map": immutableParent}
		pEntry := map[string]any{"e": entry}
		bE := newEvalBudget(pEntry)
		pEntry["__eval_budget"] = bE
		bE.unmodMaps = map[uintptr]bool{reflect.ValueOf(entry).Pointer(): true}
		if _, err := evalAssignExprRound59Painless(map[string]any{}, "e.value", "=", "2", pEntry, 0); err == nil {
			t.Fatal("expected immutable error on entry")
		}
		bE2 := newEvalBudget(pEntry)
		pEntry["__eval_budget"] = bE2
		bE2.unmodMaps = map[uintptr]bool{reflect.ValueOf(immutableParent).Pointer(): true}
		if _, err := evalAssignExprRound59Painless(map[string]any{}, "e.value", "=", "2", pEntry, 0); err == nil {
			t.Fatal("expected immutable error on parent map")
		}
		// round59 L3077-3079: coerceStreamIntegralPainlessR85(NaN)
		_, _ = coerceStreamIntegralPainlessR85(math.NaN())
	})

	t.Run("round60_round61_round62_round63_helpers", func(t *testing.T) {
		t.Parallel()
		// round60 L103-105 & L114-116: typed nil map and slice
		var nilMap map[string]any
		if _, ok := containerNodeKeyRound60(nilMap); ok {
			t.Fatal("expected false for nil map")
		}
		var nilSlice []any
		if _, ok := containerNodeKeyRound60(nilSlice); ok {
			t.Fatal("expected false for nil slice")
		}
		// round60 L2909-2910: version doc value with nil element
		vs := normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "1.0"}, "version", false, false, "", false)
		if len(vs) != 1 {
			t.Fatalf("expected 1 version value, got %#v", vs)
		}
		// round60 L3742: hasPathInMapRound60 non-existent deeper path
		if hasPathInMapRound60(map[string]any{"a": "scalar"}, []string{"a", "b"}) {
			t.Fatal("expected false for scalar parent path")
		}
		// round60 L4178-4179 & L4220-4221: unknown duration/distance units
		if _, err := parseESDurationMillisRound60("5q"); err == nil {
			t.Fatal("expected error for unknown duration unit")
		}
		if _, err := parseESDistanceMetersRound60("5lightyears"); err == nil {
			t.Fatal("expected error for unknown distance unit")
		}
		// round60 L4600-4602: coerceAndRecordEmitRound60 date context with float64
		bDate := newEvalBudget(nil)
		bDate.emitContext = "date"
		if _, err := coerceAndRecordEmitRound60(bDate, []any{float64(1700000000000)}); err != nil {
			t.Fatalf("unexpected error emitting float64 date: %v", err)
		}
		// round60 L5814-5816: replaceAllStringBoundedR84 budget error
		bRep := newEvalBudget(nil)
		bRep.steps = MaxPainlessSteps + 1
		if _, err := replaceAllStringBoundedR84(regexp.MustCompile(`a`), "aaa", "b", bRep); err == nil {
			t.Fatal("expected budget error from replaceAllStringBoundedR84")
		}

		// round61 L362 & L403: FormatJavaFloat32 / FormatJavaFloat64
		if s := FormatJavaFloat32(float32(1.5)); s == "" {
			t.Fatal("expected non-empty float32 string")
		}
		if s := FormatJavaFloat64(1.5); s == "" {
			t.Fatal("expected non-empty float64 string")
		}
		// round61 L1434-1436: empty WKT coordinate sequence
		if _, err := parseWKTPointSeqRound61(""); err == nil {
			t.Fatal("expected error for empty WKT point seq")
		}
		// round61 L2006: unknown geo method
		if _, handled, err := evalDocFieldSliceGeoMethodRound61([]any{}, "noSuchGeoMethod"); handled || err != nil {
			t.Fatalf("expected unhandled nil error, got handled=%v err=%v", handled, err)
		}
		// round61 L2128-2129: murmur3 with nil item
		if ms := normalizeMurmur3DocValuesRound61([]any{nil, "hi"}, true); len(ms) != 1 {
			t.Fatalf("expected 1 murmur3 hash, got %#v", ms)
		}

		// round62 L1885-1887: DissectExtractor trailing unmatched remainder
		dx, err := CompileDissectPattern("%{a} %{b}")
		if err != nil {
			t.Fatalf("CompileDissectPattern failed: %v", err)
		}
		_ = dx.Extract("one two")
		// round62 L2247: javaQueryVectorClassNameRound62 fallback %T
		if cls := javaQueryVectorClassNameRound62(struct{}{}); cls == "" {
			t.Fatal("expected non-empty class name")
		}
		// round62 L2348: resolveTemporalStringPropertyRound62 unknown property
		if _, ok := resolveTemporalStringPropertyRound62("2024-01-15T10:00:00Z", "unknownProp"); ok {
			t.Fatal("expected false for unknown temporal string property")
		}

		// round63 L471: resolveNowZonedDateTimeRound63 with zeroed nowMillis
		if z := resolveNowZonedDateTimeRound63(map[string]any{}, map[string]any{"__eval_budget": &evalBudget{nowMillis: 0}}); z == nil {
			t.Fatal("expected non-nil ZonedDateTimeVal")
		}
		// round63 L616: FieldDocVal.Remove() returning false on pointer mismatch
		if (&FieldDocVal{Doc: map[string]any{}, ParentMap: map[string]any{"x": map[string]any{"y": int64(1)}}, FieldPath: "x"}).Remove() {
			t.Fatal("expected false from mismatched FieldDocVal.Remove()")
		}
		// round56 L353: extractStrictRadixArgPainless with json.Number float
		_, _ = extractStrictRadixArgPainless(json.Number("16.0"))
		// round61: ParseIPAddressVal IPv6 and invalid
		if ip, err := ParseIPAddressVal("::1"); err != nil || ip == nil {
			t.Fatalf("expected valid IPv6 ::1, got %v %v", ip, err)
		}
		if _, err := ParseIPAddressVal("not-an-ip"); err == nil {
			t.Fatal("expected error for invalid IP")
		}
	})

	t.Run("eval_stmt_edges", func(t *testing.T) {
		t.Parallel()
		// L48-49: execBlock with empty statement
		b := newEvalBudget(nil)
		if err := execBlock(map[string]any{}, "; ; ;", map[string]any{}, nil, b); err != nil {
			t.Fatalf("unexpected error for empty execBlock: %v", err)
		}
		// L409: switch expression returning nil for block case
		if _, _, err := evalSwitchExprPainless(map[string]any{}, `switch (1) { case 1 -> { int x = 1; } default -> 0 }`, map[string]any{}, 0); err != nil {
			t.Fatalf("unexpected error for void switch block: %v", err)
		}
		// L2505-2507: execSimpleStmt ctx._source assignment
		_ = execSimpleStmt(map[string]any{"a": int64(1)}, `ctx._source = ["b": 2]`, map[string]any{}, nil, newEvalBudget(nil))
	})
}
