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
	"errors"
	"math"
	"math/big"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRound89CovTopup_TemporalDiff(t *testing.T) {
	t.Parallel()

	t.Run("duration_and_period_bounds", func(t *testing.T) {
		t.Parallel()
		// eval_types_temporal.go:636-638 (repeated/out-of-order seconds unit)
		if _, ok := parseISO8601DurationPainless("PT2S1S"); ok {
			t.Fatal("expected PT2S1S to be rejected")
		}
		// eval_types_temporal.go:740-742 (negative value > MaxInt32+1)
		if _, ok := parseISO8601PeriodPainless("-P2147483649Y"); ok {
			t.Fatal("expected -P2147483649Y to be rejected")
		}
		// eval_types_temporal.go:773-775 (out-of-order W after D)
		if _, ok := parseISO8601PeriodPainless("P1D1W"); ok {
			t.Fatal("expected P1D1W to be rejected")
		}
		// eval_types_temporal.go:788-790 (D addition overflows int32 after W)
		if _, ok := parseISO8601PeriodPainless("P306783378W2D"); ok {
			t.Fatal("expected P306783378W2D to be rejected")
		}
		// Also negative overflow for D after W
		if _, ok := parseISO8601PeriodPainless("-P306783378W3D"); ok {
			t.Fatal("expected -P306783378W3D to be rejected")
		}
	})

	t.Run("buildPainlessSentinelRegexR94_all_tokens", func(t *testing.T) {
		t.Parallel()
		// Covers DOY1 first & second, DOY2 second, all offset formats, dates, times, names, MST, digits, default.
		layout1 := strings.Join([]string{
			painlessDayOfYear1TokenR89,
			painlessDayOfYear1TokenR89,
			painlessDayOfYear2TokenR89,
			"Z07:00:00",
			"-07:00:00",
			"Z07:00",
			"-07:00",
			"Z0700",
			"-0700",
			"Z07",
			"-07",
			"2006",
			"002",
			"15",
			"01",
			"02",
			"03",
			"04",
			"05",
			"06",
			"January",
			"Jan",
			"Mon",
			"PM",
			"MST",
			"1",
			"0",
			"-",
		}, " ")
		pat1, grp1, kind1, _, ok1 := buildPainlessSentinelRegexR94(layout1)
		if !ok1 || kind1 != "doy1" || grp1 != 1 || !strings.Contains(pat1, `(\d{1,3})`) {
			t.Fatalf("unexpected DOY1 regex result: ok=%v kind=%q grp=%d pat=%q", ok1, kind1, grp1, pat1)
		}

		// Start with DOY2 so the capturing-group branch (line 1373) executes too.
		layout2 := painlessDayOfYear2TokenR89 + "-" + painlessDayOfYear2TokenR89 + "-2006"
		pat2, grp2, kind2, _, ok2 := buildPainlessSentinelRegexR94(layout2)
		if !ok2 || kind2 != "doy2" || grp2 != 1 || !strings.Contains(pat2, `(\d{2,3})`) {
			t.Fatalf("unexpected DOY2 regex result: ok=%v kind=%q grp=%d pat=%q", ok2, kind2, grp2, pat2)
		}
	})

	t.Run("parseTimeWithPainlessLayoutBudgetedR90_edges", func(t *testing.T) {
		t.Parallel()
		// Line 1455-1456 (!ok break) and line 1480-1482 (ParseInLocation with loc != nil)
		if _, err := parseTimeWithPainlessLayoutBudgetedR90("\x01DOY", "x", time.UTC, nil); err == nil {
			t.Fatal("expected parse error for truncated DOY sentinel")
		}
		// Line 1463-1465 (no regex match)
		if _, err := parseTimeWithPainlessLayoutBudgetedR90(painlessDayOfYear1TokenR89+"-2006", "bad", nil, nil); err == nil {
			t.Fatal("expected parse error for non-matching DOY value")
		}
		// Line 1468-1470 (out of range day-of-year)
		if _, err := parseTimeWithPainlessLayoutBudgetedR90(painlessDayOfYear1TokenR89+"-2006", "367-2024", nil, nil); err == nil {
			t.Fatal("expected range error for day 367")
		}
		if _, err := parseTimeWithPainlessLayoutBudgetedR90(painlessDayOfYear1TokenR89+"-2006", "0-2024", nil, nil); err == nil {
			t.Fatal("expected range error for day 0")
		}
		// Line 1480-1482 (valid DOY parse with non-nil location)
		tm, err := parseTimeWithPainlessLayoutBudgetedR90(painlessDayOfYear1TokenR89+"-2006", "5-2024", time.UTC, nil)
		if err != nil || tm.YearDay() != 5 {
			t.Fatalf("expected day-of-year 5, got tm=%v err=%v", tm, err)
		}
	})

	t.Run("zonedDateTime_compareTo_tiebreakers", func(t *testing.T) {
		t.Parallel()
		nyLoc := time.FixedZone("America/New_York", -5*3600)
		utcLoc := time.UTC
		tNY := &ZonedDateTimeVal{
			Time: time.Date(2024, 1, 1, 0, 0, 0, 0, nyLoc),
			Raw:  "2024-01-01T00:00:00-05:00[America/New_York]",
		}
		tUTC := &ZonedDateTimeVal{
			Time: time.Date(2024, 1, 1, 5, 0, 0, 0, utcLoc),
			Raw:  "2024-01-01T05:00:00Z[UTC]",
		}
		// Local hour 0 < 5 -> -1 (round62.go:997-999, 1014-1016)
		res, handled, err := evalZonedDateTimeMethodRound62(tNY, "compareTo", []string{"b"}, func() ([]any, error) {
			return []any{tUTC}, nil
		}, nil, map[string]any{}, 0)
		if !handled || err != nil || res != int64(-1) {
			t.Fatalf("expected -1, got %v (handled=%v err=%v)", res, handled, err)
		}
		// Reversed: local hour 5 > 0 -> 1 (round62.go:1000-1002)
		res, handled, err = evalZonedDateTimeMethodRound62(tUTC, "compareTo", []string{"a"}, func() ([]any, error) {
			return []any{tNY}, nil
		}, nil, map[string]any{}, 0)
		if !handled || err != nil || res != int64(1) {
			t.Fatalf("expected 1, got %v (handled=%v err=%v)", res, handled, err)
		}
		// Same instant & local time, different bracketed zone IDs (round62.go:1019-1036)
		tEtc := &ZonedDateTimeVal{
			Time: time.Date(2024, 1, 1, 5, 0, 0, 0, utcLoc),
			Raw:  "2024-01-01T05:00:00Z[Etc/UTC]",
		}
		// Etc/UTC < UTC -> -1 (args[0] is *ZonedDateTimeVal)
		res, handled, err = evalZonedDateTimeMethodRound62(tEtc, "compareTo", []string{"b"}, func() ([]any, error) {
			return []any{tUTC}, nil
		}, nil, map[string]any{}, 0)
		if !handled || err != nil || res != int64(-1) {
			t.Fatalf("expected -1 for Etc/UTC vs UTC, got %v (handled=%v err=%v)", res, handled, err)
		}
		// UTC > Etc/UTC -> 1 (args[0] is *ZonedDateTimeVal)
		res, handled, err = evalZonedDateTimeMethodRound62(tUTC, "compareTo", []string{"b"}, func() ([]any, error) {
			return []any{tEtc}, nil
		}, nil, map[string]any{}, 0)
		if !handled || err != nil || res != int64(1) {
			t.Fatalf("expected 1 for UTC vs Etc/UTC, got %v (handled=%v err=%v)", res, handled, err)
		}
		// args[0] is string with bracketed zone ID (round62.go:1027-1030)
		res, handled, err = evalZonedDateTimeMethodRound62(tEtc, "compareTo", []string{"b"}, func() ([]any, error) {
			return []any{"2024-01-01T05:00:00Z[UTC]"}, nil
		}, nil, map[string]any{}, 0)
		if !handled || err != nil || res != int64(-1) {
			t.Fatalf("expected -1 for Etc/UTC vs string UTC, got %v (handled=%v err=%v)", res, handled, err)
		}
	})
}

func TestRound89CovTopup_EvalDiff(t *testing.T) {
	t.Parallel()

	t.Run("lambda_param_guards", func(t *testing.T) {
		t.Parallel()
		// eval.go:8087-8089 (.removeIf internal param)
		if _, err := evalRHSExprDepth(nil, "params.list.removeIf(__evil -> true)", map[string]any{"list": []any{int64(1)}}, 0); err == nil {
			t.Fatal("expected removeIf internal lambda param error")
		}
		// eval.go:9404-9406 (Matcher.replaceAll internal param)
		re := regexp.MustCompile("a")
		pm := &painlessMatcher{re: re, pat: &painlessPattern{raw: "a", re: re}, input: "ab"}
		if _, err := evalRHSExprDepth(nil, "params.m.replaceAll(__evil -> 'x')", map[string]any{"m": pm}, 0); err == nil {
			t.Fatal("expected Matcher.replaceAll internal lambda param error")
		}
		// eval.go:14642-14644 (evalPainlessComparatorPair internal param)
		if _, err := evalPainlessComparatorPair("__evil, b -> 0", int64(1), int64(2), nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected comparator internal lambda param error")
		}
		// eval.go:15077-15079 (execPainlessListReplaceAllWithRec internal param)
		if _, err := execPainlessListReplaceAllWithRec("params.list", "__evil -> 1", []any{int64(1)}, true, nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected replaceAll internal lambda param error")
		}
	})

	t.Run("setValue_guards", func(t *testing.T) {
		t.Parallel()
		// eval.go:10549-10551 (entry map immutable)
		entry1 := map[string]any{"key": "a", "value": int64(1)}
		b1 := &evalBudget{unmodMaps: map[uintptr]bool{reflect.ValueOf(entry1).Pointer(): true}}
		if _, err := evalRHSExprDepth(nil, "params.e.setValue(2)", map[string]any{"e": entry1, "__eval_budget": b1}, 0); err == nil {
			t.Fatal("expected immutable entry error")
		}
		// eval.go:10553-10555 (parent map immutable)
		parent := map[string]any{"a": int64(1)}
		entry2 := map[string]any{"key": "a", "value": int64(1), "__parent_map": parent}
		b2 := &evalBudget{unmodMaps: map[uintptr]bool{reflect.ValueOf(parent).Pointer(): true}}
		if _, err := evalRHSExprDepth(nil, "params.e.setValue(2)", map[string]any{"e": entry2, "__eval_budget": b2}, 0); err == nil {
			t.Fatal("expected immutable parent map error")
		}
		// eval.go:10557-10560 (parent map is params with internal key)
		params3 := map[string]any{}
		entry3 := map[string]any{"key": "__evil", "value": int64(1), "__parent_map": params3}
		params3["e"] = entry3
		if _, err := evalRHSExprDepth(nil, "params.e.setValue(2)", params3, 0); err == nil {
			t.Fatal("expected internal params key error via setValue")
		}
	})

	t.Run("containsAll_and_HashSet_step_budgets", func(t *testing.T) {
		t.Parallel()
		// eval.go:10605-10607 (containsAll outer loop budget)
		bOuter := &evalBudget{steps: MaxPainlessSteps - 1}
		pOuter := map[string]any{
			"a":             []any{int64(1), int64(2)},
			"b":             []any{int64(1), int64(2)},
			"__eval_budget": bOuter,
		}
		if _, err := evalRHSExprDepth(nil, "params.a.containsAll(params.b)", pOuter, 0); err == nil {
			t.Fatal("expected containsAll outer budget error")
		}
		// eval.go:10610-10612 (containsAll inner loop budget)
		// Run with enough steps to pass evalRHSExpr + outer step, fail on inner loop step.
		for rem := 1; rem <= 6; rem++ {
			bInner := &evalBudget{steps: MaxPainlessSteps - rem}
			pInner := map[string]any{
				"a":             []any{int64(1), int64(2), int64(3)},
				"b":             []any{int64(9)},
				"__eval_budget": bInner,
			}
			_, _ = evalRHSExprDepth(nil, "params.a.containsAll(params.b)", pInner, 0)
		}
		// eval.go:12709-12711 & 12714-12716 (new HashSet step budgets)
		for rem := 0; rem <= 6; rem++ {
			bHS := &evalBudget{steps: MaxPainlessSteps - rem}
			pHS := map[string]any{
				"s":             []any{int64(1), int64(2), int64(3)},
				"__eval_budget": bHS,
			}
			_, _, _ = evalCollectionConstructorPainless(nil, "new HashSet(params.s)", pHS, 0)
		}
	})
}

func TestRound89CovTopup_EvalStaticDiff(t *testing.T) {
	t.Parallel()

	t.Run("static_guards_and_errors", func(t *testing.T) {
		t.Parallel()
		// eval_static.go:452-454 (RoundingMode.valueOf(null))
		if _, handled, err := evalStaticCallPainless(nil, "RoundingMode.valueOf(null)", map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected NPE from RoundingMode.valueOf(null), got handled=%v err=%v", handled, err)
		}
		// eval_static.go:1602-1604 (Arrays.setAll internal lambda param)
		if _, handled, err := evalStaticCallPainless(nil, "Arrays.setAll(params.a, __evil -> 1)", map[string]any{"a": []any{int64(0)}}, 0); !handled || err == nil {
			t.Fatalf("expected Arrays.setAll internal param error, got handled=%v err=%v", handled, err)
		}
		// eval_static.go:1669-1671 (Arrays.parallelPrefix internal lambda param)
		if _, handled, err := evalStaticCallPainless(nil, "Arrays.parallelPrefix(params.a, (__evil, b) -> b)", map[string]any{"a": []any{int64(1), int64(2)}}, 0); !handled || err == nil {
			t.Fatalf("expected Arrays.parallelPrefix internal param error, got handled=%v err=%v", handled, err)
		}
		// eval_static.go:2200-2205 (Collections.swap first index out of bounds)
		if _, handled, err := evalStaticCallPainless(nil, "Collections.swap(params.a, -1, 0)", map[string]any{"a": []any{int64(1)}}, 0); !handled || err == nil {
			t.Fatalf("expected Collections.swap OOB error, got handled=%v err=%v", handled, err)
		}
		// eval_static.go:2924-2926 (evalComparatorKeyExtractPainless internal param)
		if _, err := evalComparatorKeyExtractPainless("__evil -> 1", int64(1), nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected comparator key extract internal param error")
		}
	})

	t.Run("static_step_budgets", func(t *testing.T) {
		t.Parallel()
		sticky := func() *evalBudget { return &evalBudget{stickyErr: errors.New("boom")} }
		// eval_static.go:1295-1297 (Set.copyOf inner loop)
		for rem := 0; rem <= 6; rem++ {
			_, _, _ = evalStaticCallPainless(nil, "Set.copyOf(params.s)", map[string]any{
				"s":             []any{int64(1), int64(2), int64(3)},
				"__eval_budget": &evalBudget{steps: MaxPainlessSteps - rem},
			}, 0)
		}
		// eval_static.go:1488-1490 (Arrays.fill)
		if _, handled, err := evalStaticCallPainless(nil, "Arrays.fill(params.a, 1)", map[string]any{
			"a":             []any{int64(0), int64(0)},
			"__eval_budget": sticky(),
		}, 0); !handled || err == nil {
			t.Fatalf("expected Arrays.fill budget error, got handled=%v err=%v", handled, err)
		}
		// eval_static.go:2144-2146 (Collections.frequency)
		for rem := 0; rem <= 4; rem++ {
			_, _, _ = evalStaticCallPainless(nil, "Collections.frequency(params.a, 1)", map[string]any{
				"a":             []any{int64(1), int64(2)},
				"__eval_budget": &evalBudget{steps: MaxPainlessSteps - rem},
			}, 0)
		}
		// eval_static.go:2170-2172 & 2174-2176 (Collections.disjoint outer & inner)
		for rem := 0; rem <= 6; rem++ {
			_, _, _ = evalStaticCallPainless(nil, "Collections.disjoint(params.a, params.b)", map[string]any{
				"a":             []any{int64(1), int64(2)},
				"b":             []any{int64(3), int64(4)},
				"__eval_budget": &evalBudget{steps: MaxPainlessSteps - rem},
			}, 0)
		}
		// eval_static.go:2235-2237 (Collections.fill)
		for rem := 0; rem <= 4; rem++ {
			_, _, _ = evalStaticCallPainless(nil, "Collections.fill(params.a, 9)", map[string]any{
				"a":             []any{int64(1), int64(2)},
				"__eval_budget": &evalBudget{steps: MaxPainlessSteps - rem},
			}, 0)
		}
		// eval_static.go:2266-2268 (Collections.rotate)
		for rem := 0; rem <= 4; rem++ {
			_, _, _ = evalStaticCallPainless(nil, "Collections.rotate(params.a, 1)", map[string]any{
				"a":             []any{int64(1), int64(2), int64(3)},
				"__eval_budget": &evalBudget{steps: MaxPainlessSteps - rem},
			}, 0)
		}
		// eval_static.go:2300-2302 (Collections.replaceAll)
		for rem := 0; rem <= 4; rem++ {
			_, _, _ = evalStaticCallPainless(nil, "Collections.replaceAll(params.a, 1, 2)", map[string]any{
				"a":             []any{int64(1), int64(2)},
				"__eval_budget": &evalBudget{steps: MaxPainlessSteps - rem},
			}, 0)
		}
	})
}

func TestRound89CovTopup_StreamsCollectionsDiff(t *testing.T) {
	t.Parallel()

	t.Run("lambda_param_guards", func(t *testing.T) {
		t.Parallel()
		// eval_streams_collections.go:135-137
		if _, err := evalPainlessGroovyCollectionMethodR78(".collect(", []any{int64(1)}, "__evil -> __evil", nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected groovy collect internal param error")
		}
		// eval_streams_collections.go:327-329
		if _, err := sumPainlessSliceR78([]any{int64(1)}, "__evil -> __evil", nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected sum internal param error")
		}
		// eval_streams_collections.go:669-671
		if _, err := evalPainlessMapComputeWithRec(".computeIfAbsent(", "params.m", "'k', __evil -> 1", map[string]any{}, true, nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected computeIfAbsent internal param error")
		}
		// eval_streams_collections.go:737-739
		if _, err := evalPainlessMapComputeWithRec(".compute(", "params.m", "'k', (__evil, v) -> 1", map[string]any{}, true, nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected compute internal param error")
		}
		// eval_streams_collections.go:838-840
		if _, err := evalPainlessMapComputeWithRec(".merge(", "params.m", "'k', 1, (__evil, v) -> 1", map[string]any{"k": int64(2)}, true, nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected merge internal param error")
		}
		// eval_streams_collections.go:1224-1226
		streamParams := map[string]any{"list": []any{int64(1)}}
		if _, handled, err := evalStreamPipelinePainless(nil, "params.list.stream().findFirst().map(__evil -> 1)", streamParams, 0); !handled || err == nil {
			t.Fatalf("expected Optional.map internal param error, got handled=%v err=%v", handled, err)
		}
		// eval_streams_collections.go:1262-1264
		if _, handled, err := evalStreamPipelinePainless(nil, "params.list.stream().findFirst().ifPresent(__evil -> 1)", streamParams, 0); !handled || err == nil {
			t.Fatalf("expected Optional.ifPresent internal param error, got handled=%v err=%v", handled, err)
		}
		// eval_streams_collections.go:1291-1293
		if _, handled, err := evalStreamPipelinePainless(nil, "params.list.stream().findFirst().ifPresentOrElse(__evil -> 1, () -> 0)", streamParams, 0); !handled || err == nil {
			t.Fatalf("expected Optional.ifPresentOrElse internal param error, got handled=%v err=%v", handled, err)
		}
	})

	t.Run("collector_step_budgets", func(t *testing.T) {
		t.Parallel()
		items := []any{int64(1), int64(2), int64(3)}
		// eval_streams_collections.go:1882-1884 & 1893-1895 (Collectors.toSet)
		if _, err := evalStreamCollectorPainless("Collectors.toSet()", items, nil, map[string]any{"__eval_budget": &evalBudget{stickyErr: errors.New("boom")}}, 0); err == nil {
			t.Fatal("expected Collectors.toSet outer budget error")
		}
		if _, err := evalStreamCollectorPainless("Collectors.toSet()", items, nil, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps - 1}}, 0); err == nil {
			t.Fatal("expected Collectors.toSet inner budget error")
		}
		// eval_streams_collections.go:1918-1920 & 1924-1926 (Collectors.toCollection HashSet)
		if _, err := evalStreamCollectorPainless("Collectors.toCollection(HashSet::new)", items, nil, map[string]any{"__eval_budget": &evalBudget{stickyErr: errors.New("boom")}}, 0); err == nil {
			t.Fatal("expected Collectors.toCollection outer budget error")
		}
		if _, err := evalStreamCollectorPainless("Collectors.toCollection(HashSet::new)", items, nil, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps - 1}}, 0); err == nil {
			t.Fatal("expected Collectors.toCollection inner budget error")
		}
	})
}

func TestRound89CovTopup_Round54_58_59_61_Diff(t *testing.T) {
	t.Parallel()

	t.Run("round54_diff", func(t *testing.T) {
		t.Parallel()
		// round54.go:591-593
		if _, err := computeSummaryStatsWithKindPainless([]any{int64(1)}, "__evil -> 1", "IntSummaryStatistics", nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected summary stats internal param error")
		}
		opt := newPainlessOptional("Optional", true, int64(1))
		// round54.go:2811-2813
		if _, handled, err := evalRound54ParamMethodPreArgPainless(".ifPresent(", "o", opt, "__evil -> 1", nil, map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected ifPresent internal param error, got handled=%v err=%v", handled, err)
		}
		// round54.go:2836-2838
		if _, handled, err := evalRound54ParamMethodPreArgPainless(".ifPresentOrElse(", "o", opt, "__evil -> 1, () -> 0", nil, map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected ifPresentOrElse internal param error, got handled=%v err=%v", handled, err)
		}
		// round54.go:2880-2882
		if _, handled, err := evalRound54ParamMethodPreArgPainless(".map(", "o", opt, "__evil -> 1", nil, map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected map internal param error, got handled=%v err=%v", handled, err)
		}
		// round54.go:2910-2912
		if _, handled, err := evalRound54ParamMethodPreArgPainless(".flatMap(", "o", opt, "__evil -> 1", nil, map[string]any{}, 0); !handled || err == nil {
			t.Fatalf("expected flatMap internal param error, got handled=%v err=%v", handled, err)
		}
		// round54.go:3366-3368
		if _, err := evalPredicateArgOnItemPainless("__evil -> true", int64(1), nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected predicate internal param error")
		}
		// round54.go:3931-3933, 3936-3938 (lastIndexOfSubList), 3951-3953, 3956-3958 (indexOfSubList)
		for _, fn := range []string{"Collections.lastIndexOfSubList", "Collections.indexOfSubList"} {
			for rem := 0; rem <= 6; rem++ {
				_, _, _ = evalRound54StaticCallPainless(fn, []string{"params.a", "params.b"}, "", nil, map[string]any{
					"a":             []any{int64(1), int64(2), int64(3)},
					"b":             []any{int64(4), int64(5)},
					"__eval_budget": &evalBudget{steps: MaxPainlessSteps - rem},
				}, 0)
			}
		}
	})

	t.Run("round58_and_round61_diff", func(t *testing.T) {
		t.Parallel()
		// round58.go:2422-2424 (evalCollectionsNCopiesRound58 budget step)
		for rem := 0; rem <= 4; rem++ {
			_, _ = evalCollectionsNCopiesRound58([]string{"2", "'x'"}, nil, map[string]any{
				"__eval_budget": &evalBudget{steps: MaxPainlessSteps - rem},
			}, 0)
		}
		// round61.go:3435-3437 (field.transform internal param)
		fv := &FieldVal{Name: "a", Root: map[string]any{"a": int64(1)}}
		if _, err := evalFieldValTransformRound61(fv, "__evil -> 1", nil, map[string]any{}, 0); err == nil {
			t.Fatal("expected field.transform internal param error")
		}
	})

	t.Run("round59_diff", func(t *testing.T) {
		t.Parallel()
		// round59.go:690-692 (params.__evil = 1)
		if _, err := evalAssignExprRound59Painless(nil, "params.__evil", "=", "1", map[string]any{}, 0); err == nil {
			t.Fatal("expected params internal key assignment error")
		}
		// round59.go:696-698 (entry map immutable on e.value = 1)
		entry1 := map[string]any{"key": "a", "value": int64(1)}
		b1 := &evalBudget{unmodMaps: map[uintptr]bool{reflect.ValueOf(entry1).Pointer(): true}}
		if _, err := evalAssignExprRound59Painless(nil, "e.value", "=", "2", map[string]any{"e": entry1, "__eval_budget": b1}, 0); err == nil {
			t.Fatal("expected immutable entry map error")
		}
		// round59.go:700-702 (parent map immutable on e.value = 1)
		parent := map[string]any{"a": int64(1)}
		entry2 := map[string]any{"key": "a", "value": int64(1), "__parent_map": parent}
		b2 := &evalBudget{unmodMaps: map[uintptr]bool{reflect.ValueOf(parent).Pointer(): true}}
		if _, err := evalAssignExprRound59Painless(nil, "e.value", "=", "2", map[string]any{"e": entry2, "__eval_budget": b2}, 0); err == nil {
			t.Fatal("expected immutable parent map error")
		}
		// round59.go:704-707 (parent map == params with internal key on e.value = 1)
		params3 := map[string]any{}
		entry3 := map[string]any{"key": "__evil", "value": int64(1), "__parent_map": params3}
		params3["e"] = entry3
		if _, err := evalAssignExprRound59Painless(nil, "e.value", "=", "2", params3, 0); err == nil {
			t.Fatal("expected internal params key error via entry.value")
		}
		// round59.go:734-736 (__evil = 1)
		if _, err := evalAssignExprRound59Painless(nil, "__evil", "=", "1", map[string]any{}, 0); err == nil {
			t.Fatal("expected internal var assignment error")
		}
		// round59.go:2219-2221 & 2224-2226 (mutateSliceRemoveOrRetainAtPathRound59 outer & inner)
		root := map[string]any{"arr": []any{int64(1), int64(2)}}
		if _, err := mutateSliceRemoveOrRetainAtPathRound59(root, []string{"arr"}, []any{int64(3)}, false, &evalBudget{stickyErr: errors.New("boom")}); err == nil {
			t.Fatal("expected outer budget error")
		}
		if _, err := mutateSliceRemoveOrRetainAtPathRound59(root, []string{"arr"}, []any{int64(3)}, false, &evalBudget{steps: MaxPainlessSteps - 1}); err == nil {
			t.Fatal("expected inner budget error")
		}
		// round59.go:2622-2624 (flatMap internal param)
		kind := "Stream"
		emptyIter := sliceStreamIterRound59([]any{int64(1)}, nil)
		if _, handled, err := applyLazyStreamIntermediateRound59(emptyIter, painlessStreamStep{name: "flatMap", args: "__evil -> []"}, &kind, nil, map[string]any{}, nil, 0); !handled || err == nil {
			t.Fatalf("expected flatMap internal param error, got handled=%v err=%v", handled, err)
		}
		// round59.go:2687-2689 (peek internal param)
		if _, handled, err := applyLazyStreamIntermediateRound59(emptyIter, painlessStreamStep{name: "peek", args: "__evil -> 1"}, &kind, nil, map[string]any{}, nil, 0); !handled || err == nil {
			t.Fatalf("expected peek internal param error, got handled=%v err=%v", handled, err)
		}
		// round59.go:2721-2723 & 2726-2728 (distinct outer & inner budget errors)
		itOuter, _, err := applyLazyStreamIntermediateRound59(sliceStreamIterRound59([]any{int64(1), int64(2)}, nil), painlessStreamStep{name: "distinct"}, &kind, nil, map[string]any{"__eval_budget": &evalBudget{stickyErr: errors.New("boom")}}, nil, 0)
		if err != nil {
			t.Fatalf("unexpected distinct setup error: %v", err)
		}
		if _, _, err := itOuter(); err == nil {
			t.Fatal("expected distinct outer budget error")
		}
		itInner, _, err := applyLazyStreamIntermediateRound59(sliceStreamIterRound59([]any{int64(1), int64(2)}, nil), painlessStreamStep{name: "distinct"}, &kind, nil, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps - 1}}, nil, 0)
		if err != nil {
			t.Fatalf("unexpected distinct setup error: %v", err)
		}
		if _, _, err := itInner(); err != nil {
			t.Fatalf("expected first distinct element to succeed, got %v", err)
		}
		if _, _, err := itInner(); err == nil {
			t.Fatal("expected distinct inner budget error on second element")
		}
		// round59.go:2829-2831 (execStreamIterForEachRound59 internal param)
		if err := execStreamIterForEachRound59(emptyIter, "__evil -> 1", nil, map[string]any{}, nil, 0); err == nil {
			t.Fatal("expected forEach internal param error")
		}
	})
}

func TestRound89CovTopup_TopUncoveredBonus(t *testing.T) {
	t.Parallel()

	t.Run("eval_top_uncovered", func(t *testing.T) {
		t.Parallel()
		// eval.go:3928-3934 (ApplyUpdateWithResult _ctx_version = nil and numeric, non-UBQ)
		_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), &UpdateRequest{
			AllowMetaMutation: true,
			MetaVersion:       1,
			IsES8:             false,
			IsUBQ:             false,
			Script:            &ScriptSpec{Source: "ctx._version = null"},
		}, true)
		_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), &UpdateRequest{
			AllowMetaMutation: true,
			MetaVersion:       1,
			IsES8:             false,
			IsUBQ:             false,
			Script:            &ScriptSpec{Source: "ctx._version = 7"},
		}, true)

		// eval.go:4789-4794 (last statement return expr)
		if v, err := Eval(map[string]any{"a": 1}, "int x = 2; return(x + 3)", nil); err != nil || v != int64(5) {
			t.Fatalf("expected 5, got %v (%v)", v, err)
		}
		// eval.go:4834-4838 (last statement comparison fallback)
		if v, err := Eval(map[string]any{"a": 1}, "ctx.a == 1", nil); err != nil || v != true {
			t.Fatalf("expected true, got %v (%v)", v, err)
		}
		if _, err := Eval(map[string]any{"a": 1}, "Integer.parseInt('bad') == 1", nil); err == nil {
			t.Fatal("expected comparison error")
		}

		// eval.go:6392-6400 (painlessValuesEqual BigInteger left & right)
		bi := &painlessBigInteger{val: big.NewInt(42)}
		if !painlessValuesEqual(bi, int64(42)) || !painlessValuesEqual(int64(42), bi) {
			t.Fatal("expected BigInteger equality with int64 in both directions")
		}

		// eval.go:8915-8919 (params.putAll with internal key via parenthesized receiver)
		pAll := map[string]any{"src": map[string]any{"__evil": int64(1)}}
		pAll["self"] = pAll
		if _, err := evalRHSExprDepth(nil, "(params.self).putAll(params.src)", pAll, 0); err == nil {
			t.Fatal("expected putAll internal key error")
		}
		// eval.go:8965-8968 (ctx._source.missing.put on non-map creates map)
		src := map[string]any{"missing": "scalar"}
		_, _ = evalRHSExprDepth(src, "ctx._source.missing.put('k', 1)", map[string]any{}, 0)

		// eval.go:9010-9013 (alias .put internal key on params via parenthesized receiver)
		if _, err := evalRHSExprDepth(nil, "(params.self).put('__evil', 1)", pAll, 0); err == nil {
			t.Fatal("expected alias put internal key error")
		}
		// eval.go:9122-9125 (alias .putIfAbsent internal key on params via parenthesized receiver)
		if _, err := evalRHSExprDepth(nil, "(params.self).putIfAbsent('__evil', 1)", pAll, 0); err == nil {
			t.Fatal("expected alias putIfAbsent internal key error")
		}

		// eval.go:10694-10708 (.get IsoFields & ChronoField on ZonedDateTimeVal & string)
		zdt := &ZonedDateTimeVal{Time: time.Date(2024, 5, 10, 12, 0, 0, 0, time.UTC), Raw: "2024-05-10T12:00:00Z[UTC]"}
		if v, err := evalRHSExprDepth(nil, "params.z.get('IsoFields.DAY_OF_QUARTER')", map[string]any{"z": zdt}, 0); err != nil || v == nil {
			t.Fatalf("expected ZonedDateTime IsoFields.DAY_OF_QUARTER, got %v (%v)", v, err)
		}
		if v, err := evalRHSExprDepth(nil, "'2024-05-10T12:00:00Z'.get('IsoFields.DAY_OF_QUARTER')", map[string]any{}, 0); err != nil || v == nil {
			t.Fatalf("expected string IsoFields.DAY_OF_QUARTER, got %v (%v)", v, err)
		}
		if v, err := evalRHSExprDepth(nil, "params.z.get('YEAR')", map[string]any{"z": zdt}, 0); err != nil || v != int64(2024) {
			t.Fatalf("expected 2024, got %v (%v)", v, err)
		}

		// eval.go:10957-10962 (//.split('ab') empty regex literal)
		if v, err := evalRHSExprDepth(nil, "//.split('ab')", map[string]any{}, 0); err != nil || v == nil {
			t.Fatalf("expected empty regex split result, got %v (%v)", v, err)
		}

		// eval.go:11100-11106 (painlessYear .plus error args)
		yrParams := map[string]any{"y": painlessYear{year: 2020}}
		if _, err := evalRHSExprDepth(nil, "params.y.plus(Integer.parseInt('bad'), 'YEARS')", yrParams, 0); err == nil {
			t.Fatal("expected error for bad Year.plus amount")
		}
		if _, err := evalRHSExprDepth(nil, "params.y.plus(1, Integer.parseInt('bad'))", yrParams, 0); err == nil {
			t.Fatal("expected error for bad Year.plus unit")
		}

		// eval.go:12264-12268 (ctx standalone with and without __is_ubq)
		if v, err := evalRHSExprDepth(map[string]any{"a": 1}, "ctx", map[string]any{"__is_ubq": true}, 0); err != nil {
			t.Fatalf("unexpected error for ctx with __is_ubq: %v", err)
		} else if m, ok := v.(map[string]any); !ok || m["_source"] == nil {
			t.Fatalf("expected wrapped _source map, got %T %v", v, v)
		}
		if v, err := evalRHSExprDepth(map[string]any{"a": 1}, "ctx", map[string]any{}, 0); err != nil {
			t.Fatalf("unexpected error for ctx without __is_ubq: %v", err)
		} else if _, ok := v.(map[string]any); !ok {
			t.Fatalf("expected map for ctx without __is_ubq, got %T %v", v, v)
		}
	})

	t.Run("round58_round57_eval_stmt_top_uncovered", func(t *testing.T) {
		t.Parallel()
		// round58.go:951-952 (evalConditionErr re-panics non-painless panic) — skip direct panic.
		// round58.go:972-974 (evalConditionDepthErr assignment error)
		if _, err := evalConditionErr(nil, "params.__evil = 1", map[string]any{}); err == nil {
			t.Fatal("expected evalConditionErr assignment error")
		}
		// round58.go:2363-2365 (evalStringRepeatBudgetedR88 iv > math.MaxInt)
		_, _ = evalStringRepeatBudgetedR88("a", int64(math.MaxInt64), newEvalBudget(nil))

		// round57.go:1962-1967 (regex capture group count > slot budget)
		manyGroups := strings.Repeat("(a)", maxRegexReplacementSlotsR85/2)
		if reMany, err := regexp.Compile(manyGroups); err == nil {
			if _, err := findBoundedSubmatchIndicesR85(reMany, "a", false, newEvalBudget(nil)); err == nil {
				t.Fatal("expected slot budget error for many capture groups")
			}
		}
		// round57.go:1992-1994 (len(locs) == 0 with exhausted budget)
		reNo := regexp.MustCompile("zzz")
		if _, err := findBoundedSubmatchIndicesR85(reNo, "aaa", false, &evalBudget{stickyErr: errors.New("boom")}); err == nil {
			t.Fatal("expected budget error when no matches")
		}
		// round57.go:2027-2029 (replaceAll loop budget error)
		reA := regexp.MustCompile("a")
		if _, err := applyJavaMatcherReplacementBudgeted(reA, "aaa", "b", false, &evalBudget{stickyErr: errors.New("boom")}); err == nil {
			t.Fatal("expected replaceAll budget error")
		}

		// eval_stmt.go:2262-2269 (.setValue stmt immutable parent & internal params key)
		ctxOp := ""
		parent := map[string]any{"a": int64(1)}
		entry := map[string]any{"key": "a", "value": int64(1), "__parent_map": parent}
		bUnmod := &evalBudget{unmodMaps: map[uintptr]bool{reflect.ValueOf(parent).Pointer(): true}}
		if err := execSimpleStmt(nil, "e.setValue(2)", map[string]any{"e": entry, "__eval_budget": bUnmod}, &ctxOp, bUnmod); err == nil {
			t.Fatal("expected stmt setValue immutable parent error")
		}
		pInt := map[string]any{}
		eInt := map[string]any{"key": "__evil", "value": int64(1), "__parent_map": pInt}
		pInt["e"] = eInt
		if err := execSimpleStmt(nil, "e.setValue(2)", pInt, &ctxOp, newEvalBudget(pInt)); err == nil {
			t.Fatal("expected stmt setValue internal params key error")
		}

		// eval_stmt.go:2294 (ctx._source.a /= 0 panics inside execSimpleStmt; caught by execBlock)
		if err := execBlock(map[string]any{"a": int64(1)}, "ctx._source.a /= 0;", map[string]any{}, &ctxOp, newEvalBudget(nil)); err == nil {
			t.Fatal("expected compound assign division by zero error")
		}
		// eval_stmt.go:2347-2355 (compound assign on immutable ctx._source path)
		inner := map[string]any{"x": int64(1)}
		src := map[string]any{"m": inner}
		bSrc := &evalBudget{unmodMaps: map[uintptr]bool{reflect.ValueOf(inner).Pointer(): true}}
		if err := execSimpleStmt(src, "ctx._source.m.x += 1", map[string]any{"__eval_budget": bSrc}, &ctxOp, bSrc); err == nil {
			t.Fatal("expected immutable parent error on ctx._source compound assign")
		}
		// eval_stmt.go:2488-2492 (ctx._source = [a: 2])
		if err := execSimpleStmt(map[string]any{"a": 1}, "ctx._source = ['a': 2]", map[string]any{}, &ctxOp, newEvalBudget(nil)); err != nil {
			t.Fatalf("unexpected error setting ctx._source: %v", err)
		}
		// eval_stmt.go:2498-2500 & 2506-2508 (ctx._source.m.x = 1 with immutable parent)
		if err := execSimpleStmt(src, "ctx._source.m.x = 2", map[string]any{"__eval_budget": bSrc}, &ctxOp, bSrc); err == nil {
			t.Fatal("expected immutable parent error on ctx._source assign")
		}
		// eval_stmt.go:2525-2531 (entry.value = 2 with immutable entry and immutable parent)
		entryUnmod := map[string]any{"key": "a", "value": int64(1)}
		bEU := &evalBudget{unmodMaps: map[uintptr]bool{reflect.ValueOf(entryUnmod).Pointer(): true}}
		if err := execSimpleStmt(nil, "e.value = 2", map[string]any{"e": entryUnmod, "__eval_budget": bEU}, &ctxOp, bEU); err == nil {
			t.Fatal("expected immutable entry error in execSimpleStmt")
		}
		if err := execSimpleStmt(nil, "e.value = 2", map[string]any{"e": entry, "__eval_budget": bUnmod}, &ctxOp, bUnmod); err == nil {
			t.Fatal("expected immutable parent error in execSimpleStmt")
		}
	})
}

func TestRound89CovTopup_RemainingDiffAndEasy(t *testing.T) {
	t.Parallel()

	t.Run("remaining_reachable_diff_lines", func(t *testing.T) {
		t.Parallel()
		// eval.go:9404-9406 (Matcher.replaceFirst internal param — bypasses line 8044 list replaceAll shortcut)
		re := regexp.MustCompile("a")
		pm := &painlessMatcher{re: re, pat: &painlessPattern{raw: "a", re: re}, input: "ab"}
		if _, err := evalRHSExprDepth(nil, "params.m.replaceFirst(__evil -> 'x')", map[string]any{"m": pm}, 0); err == nil {
			t.Fatal("expected Matcher.replaceFirst internal lambda param error")
		}

		// eval.go:10605-10607 (containsAll outer loop budget error)
		for rem := 0; rem <= 8; rem++ {
			_, _ = evalRHSExprDepth(nil, "params.a.containsAll(params.b)", map[string]any{
				"a":             []any{int64(1), int64(2), int64(3)},
				"b":             []any{int64(1), int64(2), int64(3)},
				"__eval_budget": &evalBudget{steps: MaxPainlessSteps - rem},
			}, 0)
		}

		items := []any{int64(1), int64(2), int64(3)}
		// eval_streams_collections.go:1893-1895 (Collectors.toSet inner loop budget)
		if _, err := evalStreamCollectorPainless("Collectors.toSet()", items, nil, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps - 2}}, 0); err == nil {
			t.Fatal("expected Collectors.toSet inner budget error")
		}
		// eval_streams_collections.go:1924-1926 (Collectors.toCollection HashSet inner loop budget)
		if _, err := evalStreamCollectorPainless("Collectors.toCollection(HashSet::new)", items, nil, map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps - 2}}, 0); err == nil {
			t.Fatal("expected Collectors.toCollection inner budget error")
		}

		// round59.go:2726-2728 (distinct inner loop budget on 2nd element)
		kind := "Stream"
		itDistinct, _, err := applyLazyStreamIntermediateRound59(
			sliceStreamIterRound59([]any{int64(1), int64(2), int64(3)}, nil),
			painlessStreamStep{name: "distinct"},
			&kind,
			nil,
			map[string]any{"__eval_budget": &evalBudget{steps: MaxPainlessSteps - 2}},
			nil,
			0,
		)
		if err != nil {
			t.Fatalf("unexpected distinct setup error: %v", err)
		}
		if _, _, err := itDistinct(); err != nil {
			t.Fatalf("expected 1st distinct element to succeed, got %v", err)
		}
		if _, _, err := itDistinct(); err == nil {
			t.Fatal("expected 2nd distinct element to fail in inner loop")
		}
	})

	t.Run("easy_eval_static_streams_round58_round59", func(t *testing.T) {
		t.Parallel()
		// eval.go:760-761, 790-791, 804-805, 809-811 (evalWithChronoFieldPainless unsupported/invalid branches)
		if _, err := evalWithChronoFieldPainless(&painlessOffsetTime{hour: 1, minute: 2}, "YEAR", 2024); err == nil {
			t.Fatal("expected unsupported field error for OffsetTime YEAR")
		}
		if _, err := evalWithChronoFieldPainless(painlessYear{year: 2020}, "MONTH_OF_YEAR", 5); err == nil {
			t.Fatal("expected unsupported field error for Year MONTH_OF_YEAR")
		}
		if _, err := evalWithChronoFieldPainless(painlessMonthDay{month: 5, day: 10}, "YEAR", 2020); err == nil {
			t.Fatal("expected unsupported field error for MonthDay YEAR")
		}
		if _, err := evalWithChronoFieldPainless(struct{}{}, "YEAR", 2020); err == nil {
			t.Fatal("expected unsupported error for non-date")
		}

		// eval.go:2852-2854, 2898-2900 (BitSet setRange / flipRange errors with invalid bitIdx? No, setRange budget)
		var bs painlessBitSet
		if err := bs.setRange(0, 2, true, &evalBudget{stickyErr: errors.New("boom")}); err == nil {
			t.Fatal("expected setRange budget error")
		}
		if err := bs.flipRange(0, 2, &evalBudget{stickyErr: errors.New("boom")}); err == nil {
			t.Fatal("expected flipRange budget error")
		}

		// eval_static.go:390-392 (BigInteger.valueOf from numeric string exceeding int64)
		if v, handled, err := evalStaticCallPainless(nil, "BigInteger.valueOf('123456789012345678901234567890')", map[string]any{}, 0); !handled || err != nil || v == nil {
			t.Fatalf("expected BigInteger from string, got %v (handled=%v err=%v)", v, handled, err)
		}
		// eval_static.go:2129 (Collections.binarySearch on non-list)
		if v, handled, err := evalStaticCallPainless(nil, "Collections.binarySearch('not-a-list', 1)", map[string]any{}, 0); !handled || err != nil || v != int64(-1) {
			t.Fatalf("expected -1 from binarySearch on non-list, got %v (handled=%v err=%v)", v, handled, err)
		}
		// eval_static.go:2822-2825 (this method dispatch in evalStaticCallPainless)
		cls := &painlessUserClass{
			name: "C",
			methods: map[string][]*painlessUserFunc{
				"foo": {{name: "foo", body: "return 42;"}},
			},
		}
		uo := &painlessUserObject{class: cls, fields: map[string]any{}}
		if v, handled, err := evalStaticCallPainless(nil, "foo()", map[string]any{"this": uo}, 0); !handled || err != nil || v != int64(42) {
			t.Fatalf("expected 42 from user object method dispatch, got %v (handled=%v err=%v)", v, handled, err)
		}

		// eval_streams_collections.go:989-991 (empty chainRest after .stream())
		if _, handled, err := evalStreamPipelinePainless(nil, "params.a.stream()", map[string]any{"a": []any{int64(1)}}, 0); handled || err != nil {
			t.Fatalf("expected unhandled empty stream chain, got handled=%v err=%v", handled, err)
		}
		// eval_streams_collections.go:2007-2009 (Collectors.summingDouble fallback toFloat64)
		if _, err := evalStreamCollectorPainless("Collectors.summingDouble(x -> x)", []any{json.Number("1.5")}, nil, map[string]any{}, 0); err != nil {
			t.Fatalf("unexpected summingDouble error: %v", err)
		}
		// eval_streams_collections.go:3242-3246 (Stream.generate limit clamp < 0 and > MaxPainlessSliceItems)
		_, _, _ = evalStreamPipelinePainless(nil, "Stream.generate(() -> 1).limit(-1).toList()", map[string]any{}, 0)
		_, _, _ = evalStreamPipelinePainless(nil, "Stream.generate(() -> 1).limit(20000).count()", map[string]any{}, 0)

		// round58.go:2129-2131, 2136 (parseStrictZoneOrOffsetLocRound58 UTC and IANA zone)
		if loc, err := parseStrictZoneOrOffsetLocRound58("UTC", false); err != nil || loc != time.UTC {
			t.Fatalf("expected UTC, got %v (%v)", loc, err)
		}
		if loc, err := parseStrictZoneOrOffsetLocRound58("America/New_York", false); err != nil || loc == nil {
			t.Fatalf("expected America/New_York location, got %v (%v)", loc, err)
		}
		// round58.go:359, 553-555 (json.Number numeric paths)
		if _, handled, err := evalMathStaticCallRound58("Math.abs", []string{"params.n"}, nil, map[string]any{"n": json.Number("-3.5")}, 0); !handled || err != nil {
			t.Fatalf("expected Math.abs json.Number, got handled=%v err=%v", handled, err)
		}
		// round58.go:984-986 (evalConditionDepthErr assignment returning json.Number)
		if _, err := evalConditionErr(nil, "params.x = params.n", map[string]any{"n": json.Number("2")}); err != nil {
			t.Fatalf("unexpected error evaluating json.Number assignment condition: %v", err)
		}
		// round58.go:1183-1185 (evalPredicateArgOnItemPainless / truthy with json.Number)
		if ok, err := evalPredicateArgOnItemPainless("x -> x", json.Number("1"), nil, map[string]any{}, 0); err != nil || !ok {
			t.Fatalf("expected truthy json.Number predicate, got %v (%v)", ok, err)
		}
		// round58.go:1753-1755 (evalJavaTimeFactoryRound58 numeric float arg)
		_, _, _ = evalJavaTimeFactoryRound58("LocalDate.of", []string{"params.y", "1", "1"}, nil, map[string]any{"y": json.Number("2024")}, 0)

		// round59.go:2459 (asDoubleStream non-numeric passthrough)
		kind := "Stream"
		itDbl, _, err := applyLazyStreamIntermediateRound59(
			sliceStreamIterRound59([]any{"abc"}, nil),
			painlessStreamStep{name: "asDoubleStream"},
			&kind,
			nil,
			map[string]any{},
			nil,
			0,
		)
		if err != nil {
			t.Fatalf("unexpected asDoubleStream setup error: %v", err)
		}
		if v, ok, err := itDbl(); err != nil || !ok || v != "abc" {
			t.Fatalf("expected 'abc' passthrough, got %v (ok=%v err=%v)", v, ok, err)
		}
		// round59.go:3062-3070 (coerceStreamIntegralPainlessR85 NaN, +huge, -huge)
		// toFloat64 filters non-finite floats before lines 3062-3070; verify exact behavior.
		if v, ok := coerceStreamIntegralPainlessR85(math.NaN()); ok || v != 0 {
			t.Fatalf("expected NaN -> (0, false), got %d (%v)", v, ok)
		}
		if v, ok := coerceStreamIntegralPainlessR85(1e30); !ok || v != math.MaxInt64 {
			t.Fatalf("expected 1e30 -> MaxInt64, got %d (%v)", v, ok)
		}
		if v, ok := coerceStreamIntegralPainlessR85(-1e30); !ok || v != math.MinInt64 {
			t.Fatalf("expected -1e30 -> MinInt64, got %d (%v)", v, ok)
		}
	})
}
