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
	"errors"
	"math"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestRound90_LocalAliasSandboxEscapesBlocked(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		script string
	}{
		{"alias_remove_kv", `def p = params; p.remove('__eval_budget', params['__eval_budget']); return 1;`},
		{"alias_remove_k", `def p = params; p.remove('__eval_budget'); return 1;`},
		{"alias_putAll", `def p = params; p.putAll(['__eval_budget': null]); return 1;`},
		{"alias_put", `def p = params; p.put('__eval_budget', null); return 1;`},
		{"alias_putIfAbsent", `def p = params; p.putIfAbsent('__eval_budget', 1); return 1;`},
		{"alias_putIfAbsent_absent", `def p = params; p.putIfAbsent('__script_locals', 1); return 1;`},
		{"alias_expr_post_inc", `def p = params; return p.__eval_budget++;`},
		{"alias_expr_pre_dec", `def p = params; return --p.__eval_budget;`},
		{"alias_stmt_post_inc", `def p = params; p.__eval_budget++; return 1;`},
		{"alias_stmt_pre_dec", `def p = params; --p.__eval_budget; return 1;`},
		{"alias_stmt_compound_add", `def p = params; p.__eval_budget += 1; return 1;`},
		{"nested_alias_put", `def m = ['a': params]; m.a.put('__eval_budget', null); return 1;`},
		{"nested_alias_putAll", `def m = ['a': params]; m.a.putAll(['__eval_budget': null]); return 1;`},
		{"nested_alias_remove_k", `def m = ['a': params]; m.a.remove('__eval_budget'); return 1;`},
		{"nested_alias_remove_kv", `def m = ['a': params]; m.a.remove('__eval_budget', null); return 1;`},
		{"nested_alias_putIfAbsent", `def m = ['a': params]; m.a.putIfAbsent('__script_locals', 1); return 1;`},
		{"nested_alias_stmt_inc", `def m = ['a': params]; m.a.__eval_budget++; return 1;`},
		{"nested_alias_stmt_compound", `def m = ['a': params]; m.a.__eval_budget += 1; return 1;`},
		{"nested_alias_expr_inc", `def m = ['a': params]; return m.a.__eval_budget++;`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			params := map[string]any{"ok": int64(1)}
			_, err := Eval(map[string]any{}, tc.script, params)
			if err == nil {
				t.Fatalf("expected sandbox escape %s (%q) to fail, got nil error", tc.name, tc.script)
			}
			var pe *painlessExceptionError
			if !errors.As(err, &pe) || pe.exType != "IllegalArgumentException" {
				t.Fatalf("expected IllegalArgumentException for %s, got %v", tc.name, err)
			}
		})
	}

	// Non-internal keys on a local map alias remain mutable as normal.
	t.Run("alias_allows_normal_key", func(t *testing.T) {
		t.Parallel()
		params := map[string]any{"counter": int64(5)}
		got, err := Eval(map[string]any{}, `def p = params; p.put('x', 2); p.putIfAbsent('y', 3); p.putAll(['z': 4]); p.counter += 1; p.counter++; p.remove('x', 2); p.remove('z'); return [p.counter, p.y];`, params)
		if err != nil {
			t.Fatalf("unexpected error on normal alias mutations: %v", err)
		}
		arr, ok := got.([]any)
		if !ok || len(arr) != 2 || arr[0] != int64(7) || arr[1] != int64(3) {
			t.Fatalf("unexpected result: %#v", got)
		}
	})
}

func TestRound90_DateTimeFormatterBoundsAndBudget(t *testing.T) {
	t.Parallel()

	t.Run("pattern_length_cap", func(t *testing.T) {
		t.Parallel()
		tooLong := strings.Repeat("y", maxDateTimePatternLen+1)
		if err := validateJavaDateTimePatternRound58(tooLong); err == nil {
			t.Fatalf("expected pattern length > %d to be rejected", maxDateTimePatternLen)
		}
		if _, err := Eval(nil, `return DateTimeFormatter.ofPattern(params.p);`, map[string]any{"p": tooLong}); err == nil {
			t.Fatal("expected DateTimeFormatter.ofPattern with oversized pattern to fail")
		}
		atLimit := strings.Repeat("y", maxDateTimePatternLen)
		if err := validateJavaDateTimePatternRound58(atLimit); err != nil {
			t.Fatalf("expected pattern length == %d to be accepted, got %v", maxDateTimePatternLen, err)
		}
	})

	t.Run("reject_soh_control_char", func(t *testing.T) {
		t.Parallel()
		for _, pat := range []string{"yyyy\x01DOY1", "'\x01DOY1'yyyy", "yyyy-MM-dd\x01"} {
			if err := validateJavaDateTimePatternRound58(pat); err == nil {
				t.Fatalf("expected pattern %q containing \\x01 to be rejected", pat)
			}
		}
	})

	t.Run("doy_token_loop_cap", func(t *testing.T) {
		t.Parallel()
		manyDOY := strings.Repeat(painlessDayOfYear1TokenR89+"-", maxDOYTokensPerLayoutR90+1) + "2006"
		val := strings.Repeat("1-", maxDOYTokensPerLayoutR90+1) + "2024"
		if _, err := parseTimeWithPainlessLayoutBudgetedR90(manyDOY, val, time.UTC, nil); err == nil {
			t.Fatal("expected > 4 DOY tokens to be rejected")
		}
	})

	t.Run("budget_charged_per_parse_attempt", func(t *testing.T) {
		t.Parallel()
		b := &evalBudget{steps: MaxPainlessSteps - 1}
		_, _, err := parseDateTimeWithFormatterStrictBudgetedR90("not-a-date", "2006-01-02", b)
		if err == nil {
			t.Fatal("expected budget exhaustion error when only 1 step remains")
		}
		b2 := newEvalBudget(nil)
		before := b2.steps
		_, _, err = parseDateTimeWithFormatterStrictBudgetedR90("2024-05-10", "2006-01-02", b2)
		if err != nil {
			t.Fatalf("unexpected error on valid parse: %v", err)
		}
		if b2.steps <= before {
			t.Fatalf("expected budget steps to increase after parse (before=%d after=%d)", before, b2.steps)
		}
	})
}

func TestRound90_BigIntegerIsProbablePrimeHardening(t *testing.T) {
	t.Parallel()

	t.Run("reject_over_4096_bits", func(t *testing.T) {
		t.Parallel()
		huge := new(big.Int).Lsh(big.NewInt(1), 4096) // BitLen() == 4097
		params := map[string]any{"bi": newPainlessBigInteger(huge)}
		_, err := Eval(nil, `return params.bi.isProbablePrime(10);`, params)
		if err == nil {
			t.Fatal("expected 4097-bit isProbablePrime to fail")
		}
		var pe *painlessExceptionError
		if !errors.As(err, &pe) || pe.exType != "IllegalArgumentException" {
			t.Fatalf("expected IllegalArgumentException, got %v", err)
		}
	})

	t.Run("reject_nan_and_clamp_large_certainty", func(t *testing.T) {
		t.Parallel()
		prime := newPainlessBigInteger(big.NewInt(104729))
		if _, err := Eval(nil, `return params.bi.isProbablePrime(Double.NaN);`, map[string]any{"bi": prime}); err == nil {
			t.Fatal("expected NaN certainty to fail")
		}
		for _, tc := range []struct {
			name string
			cert any
		}{
			{"1e20", float64(1e20)},
			{"pos_inf", math.Inf(1)},
			{"large_int", int64(1_000_000)},
		} {
			got, err := Eval(nil, `return params.bi.isProbablePrime(params.c);`, map[string]any{"bi": prime, "c": tc.cert})
			if err != nil || got != true {
				t.Fatalf("%s: expected (true, nil), got (%#v, %v)", tc.name, got, err)
			}
		}
		got, err := Eval(nil, `return params.bi.isProbablePrime(-5);`, map[string]any{"bi": newPainlessBigInteger(big.NewInt(4))})
		if err != nil || got != true {
			t.Fatalf("negative certainty should return true per Java spec, got (%#v, %v)", got, err)
		}
		got, err = Eval(nil, `return params.bi.isProbablePrime(0.5);`, map[string]any{"bi": newPainlessBigInteger(big.NewInt(4))})
		if err != nil || got != true {
			t.Fatalf("fractional certainty < 1 should return true per int truncation, got (%#v, %v)", got, err)
		}
	})

	t.Run("charges_eval_budget", func(t *testing.T) {
		t.Parallel()
		// 2048-bit integer with certainty=100 (reps=50): charges 50 * (1 + 2048/64) = 1650 steps.
		bigVal := new(big.Int).SetBit(big.NewInt(1), 2047, 1)
		b := &evalBudget{steps: MaxPainlessSteps - 100}
		params := map[string]any{
			"bi":            newPainlessBigInteger(bigVal),
			"__eval_budget": b,
		}
		_, err := evalNumericBitSetJoinerComparatorMethodPainless(".isProbablePrime(", newPainlessBigInteger(bigVal), "100", nil, params, 0)
		if err == nil {
			t.Fatal("expected budget exhaustion for 2048-bit isProbablePrime with only 100 steps remaining")
		}
	})
}
