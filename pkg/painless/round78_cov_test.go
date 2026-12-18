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
	"math/big"
	"regexp"
	"strings"
	"testing"
)

func TestRound78Cov_SumPainlessSliceAndGroovyCollections(t *testing.T) {
	t.Parallel()

	// sumPainlessSliceR78: nil receiver -> NPE
	if _, err := sumPainlessSliceR78(nil, "", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected NPE on nil sum receiver")
	}
	// typed slices []int64, []float64, unsupported []string
	if got, err := sumPainlessSliceR78([]int64{1, 2, 3}, "", nil, map[string]any{}, 0); err != nil || got != int64(6) {
		t.Fatalf("sum []int64 got %v err %v", got, err)
	}
	if got, err := sumPainlessSliceR78([]float64{1.5, 2.5}, "", nil, map[string]any{}, 0); err != nil || got != 4.0 {
		t.Fatalf("sum []float64 got %v err %v", got, err)
	}
	if _, err := sumPainlessSliceR78([]string{"a"}, "", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected IllegalArgumentException on []string sum")
	}

	// []any empty, ints only, mixed int + nil + float64 + float32 + json.Number
	if got, err := sumPainlessSliceR78([]any{}, "", nil, map[string]any{}, 0); err != nil || got != int64(0) {
		t.Fatalf("sum empty []any got %v err %v", got, err)
	}
	if got, err := sumPainlessSliceR78([]any{int64(2), nil, int64(5)}, "", nil, map[string]any{}, 0); err != nil || got != int64(7) {
		t.Fatalf("sum ints+nil got %v err %v", got, err)
	}
	if got, err := sumPainlessSliceR78([]any{int64(2), float64(1.5), float32(0.5)}, "", nil, map[string]any{}, 0); err != nil || got != 4.0 {
		t.Fatalf("sum mixed float64+float32 got %v err %v", got, err)
	}
	if got, err := sumPainlessSliceR78([]any{float32(1.5), int64(2)}, "", nil, map[string]any{}, 0); err != nil || got != 3.5 {
		t.Fatalf("sum float32 first got %v err %v", got, err)
	}
	if got, err := sumPainlessSliceR78([]any{int64(2), int32(3)}, "", nil, map[string]any{}, 0); err != nil || got != 5.0 {
		t.Fatalf("sum int+int32 got %v err %v", got, err)
	}
	if got, err := sumPainlessSliceR78([]any{int64(2), json.Number("1.5")}, "", nil, map[string]any{}, 0); err != nil || got != int64(3) {
		t.Fatalf("sum int+json.Number got %v err %v", got, err)
	}

	// 1-arg lambda with/without braces, method reference, invalid lambda, error propagation
	items := []any{
		map[string]any{"v": int64(10)},
		map[string]any{"v": int64(20)},
	}
	if got, err := sumPainlessSliceR78(items, "m -> m.v", nil, map[string]any{}, 0); err != nil || got != int64(30) {
		t.Fatalf("sum lambda expr got %v err %v", got, err)
	}
	if got, err := sumPainlessSliceR78(items, "m -> { return m.v; }", nil, map[string]any{}, 0); err != nil || got != int64(30) {
		t.Fatalf("sum lambda block got %v err %v", got, err)
	}
	if got, err := sumPainlessSliceR78([]any{"3", "4"}, "Integer::parseInt", nil, map[string]any{}, 0); err != nil || got != int64(7) {
		t.Fatalf("sum method ref got %v err %v", got, err)
	}
	if _, err := sumPainlessSliceR78([]any{int64(1)}, "not_a_lambda", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected error for sum arg without ->")
	}
	if _, err := sumPainlessSliceR78([]any{int64(1)}, "x -> x", nil, map[string]any{}, 65); err == nil {
		t.Fatal("expected error propagation from sum lambda")
	}

	// Budget step error in sumPainlessSliceR78
	tightParams := map[string]any{}
	tb := getOrInitEvalBudget(tightParams)
	tb.steps = MaxPainlessSteps
	if _, err := sumPainlessSliceR78([]any{int64(1)}, "", nil, tightParams, 0); err == nil {
		t.Fatal("expected budget exhaustion error in sumPainlessSliceR78")
	}

	// evalPainlessGroovyCollectionMethodR78: .sum( dispatch, nil, typed slices, map, non-collection, bad lambda
	if got, err := evalPainlessGroovyCollectionMethodR78(".sum(", []int64{4, 5}, "", nil, map[string]any{}, 0); err != nil || got != int64(9) {
		t.Fatalf(".sum dispatch got %v err %v", got, err)
	}
	if _, err := evalPainlessGroovyCollectionMethodR78(".find(", nil, "x -> true", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected NPE on nil receiver")
	}
	if _, err := evalPainlessGroovyCollectionMethodR78(".find(", int64(42), "x -> true", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected IllegalArgumentException on non-collection receiver")
	}
	if _, err := evalPainlessGroovyCollectionMethodR78(".find(", []any{1}, "badArg", nil, map[string]any{}, 0); err == nil {
		t.Fatal("expected error on missing -> in lambda")
	}

	// Typed slice receivers: []string, []int64, []float64
	if got, err := evalPainlessGroovyCollectionMethodR78(".findAll(", []string{"a", "bb", "ccc"}, "s -> { return s.length() >= 2; }", nil, map[string]any{}, 0); err != nil || len(got.([]any)) != 2 {
		t.Fatalf("[]string findAll got %v err %v", got, err)
	}
	if got, err := evalPainlessGroovyCollectionMethodR78(".collect(", []int64{1, 2, 3}, "x -> x * 2", nil, map[string]any{}, 0); err != nil || len(got.([]any)) != 3 {
		t.Fatalf("[]int64 collect got %v err %v", got, err)
	}
	if got, err := evalPainlessGroovyCollectionMethodR78(".any(", []float64{1.5, 2.5}, "x -> x > 2.0", nil, map[string]any{}, 0); err != nil || got != true {
		t.Fatalf("[]float64 any got %v err %v", got, err)
	}

	// Method reference via ::
	if got, err := evalPainlessGroovyCollectionMethodR78(".findAll(", []any{"a", nil, "b"}, "Objects::nonNull", nil, map[string]any{}, 0); err != nil || len(got.([]any)) != 2 {
		t.Fatalf("method ref Objects::nonNull got %v err %v", got, err)
	}

	// Map receiver with 1-arg and 2-arg (k, v) lambdas on .find, .findAll, .collect, .any, .every, .groupBy
	recMap := map[string]any{"a": int64(1), "b": int64(2), "__internal": int64(99)}
	if got, err := evalPainlessGroovyCollectionMethodR78(".find(", recMap, "e -> e.getKey() == 'b'", nil, map[string]any{}, 0); err != nil || got.(map[string]any)["key"] != "b" {
		t.Fatalf("map 1-arg find got %v err %v", got, err)
	}
	if got, err := evalPainlessGroovyCollectionMethodR78(".find(", recMap, "(k, v) -> k == 'z'", nil, map[string]any{}, 0); err != nil || got != nil {
		t.Fatalf("map 2-arg find miss got %v err %v", got, err)
	}
	if got, err := evalPainlessGroovyCollectionMethodR78(".findAll(", recMap, "(k, v) -> v >= 2", nil, map[string]any{}, 0); err != nil {
		t.Fatalf("map 2-arg findAll err=%v", err)
	} else if gotMap, okM := got.(map[string]any); !okM || len(gotMap) != 1 || gotMap["b"] != int64(2) {
		t.Fatalf("map 2-arg findAll got %#v", got)
	}
	if got, err := evalPainlessGroovyCollectionMethodR78(".collect(", recMap, "(k, v) -> k + ':' + v", nil, map[string]any{}, 0); err != nil || len(got.([]any)) != 2 {
		t.Fatalf("map 2-arg collect got %v err %v", got, err)
	}
	if got, err := evalPainlessGroovyCollectionMethodR78(".any(", recMap, "(k, v) -> v > 10", nil, map[string]any{}, 0); err != nil || got != false {
		t.Fatalf("map 2-arg any false got %v err %v", got, err)
	}
	if got, err := evalPainlessGroovyCollectionMethodR78(".every(", recMap, "(k, v) -> v > 0", nil, map[string]any{}, 0); err != nil || got != true {
		t.Fatalf("map 2-arg every true got %v err %v", got, err)
	}
	if got, err := evalPainlessGroovyCollectionMethodR78(".every(", recMap, "(k, v) -> v > 1", nil, map[string]any{}, 0); err != nil || got != false {
		t.Fatalf("map 2-arg every false got %v err %v", got, err)
	}
	if got, err := evalPainlessGroovyCollectionMethodR78(".groupBy(", recMap, "(k, v) -> v % 2", nil, map[string]any{}, 0); err != nil || len(got.(map[string]any)) != 2 {
		t.Fatalf("map 2-arg groupBy got %v err %v", got, err)
	}
	if got, err := evalPainlessGroovyCollectionMethodR78(".unknown(", []any{1}, "x -> x", nil, map[string]any{}, 0); err != nil || got != nil {
		t.Fatalf("unknown method got %v err %v", got, err)
	}

	// Error propagation in each collection method branch
	for _, m := range []string{".find(", ".findAll(", ".collect(", ".any(", ".every(", ".groupBy("} {
		if _, err := evalPainlessGroovyCollectionMethodR78(m, []any{int64(1)}, "x -> x", nil, map[string]any{}, 65); err == nil {
			t.Fatalf("expected error propagation for %s", m)
		}
	}

	// evalPainlessGroovyLambdaR78 variable shadowing restore (1-arg, 2-arg, 0-arg)
	shadowParams := map[string]any{
		"k":                  "origK",
		"__var_type_k":       "String",
		"__user_var_class_k": "ClsK",
		"v":                  "origV",
		"__var_type_v":       "int",
		"__user_var_class_v": "ClsV",
		"x":                  "origX",
		"__var_type_x":       "double",
		"__user_var_class_x": "ClsX",
	}
	entry := map[string]any{"key": "ek", "value": int64(7)}
	if res, err := evalPainlessGroovyLambdaR78("k + ':' + v", []string{"k", "v"}, entry, nil, shadowParams, 0); err != nil || res != "ek:7" {
		t.Fatalf("2-arg lambda got %v err %v", res, err)
	}
	if shadowParams["k"] != "origK" || shadowParams["__var_type_k"] != "String" || shadowParams["__user_var_class_k"] != "ClsK" ||
		shadowParams["v"] != "origV" || shadowParams["__var_type_v"] != "int" || shadowParams["__user_var_class_v"] != "ClsV" {
		t.Fatalf("2-arg shadowing did not restore params: %#v", shadowParams)
	}
	if res, err := evalPainlessGroovyLambdaR78("x * 3", []string{"x"}, int64(4), nil, shadowParams, 0); err != nil || res != int64(12) {
		t.Fatalf("1-arg lambda got %v err %v", res, err)
	}
	if shadowParams["x"] != "origX" || shadowParams["__var_type_x"] != "double" || shadowParams["__user_var_class_x"] != "ClsX" {
		t.Fatalf("1-arg shadowing did not restore params: %#v", shadowParams)
	}
	if res, err := evalPainlessGroovyLambdaR78("1 + 2", nil, nil, nil, shadowParams, 0); err != nil || res != int64(3) {
		t.Fatalf("0-arg lambda got %v err %v", res, err)
	}
}

func TestRound78Cov_DayMonthGetValuePlusMinusAndSplitLines(t *testing.T) {
	t.Parallel()

	// Lines 6522-6545: .getValue() on DayOfWeek & Month strings
	days := []struct {
		name string
		want int64
	}{
		{"MONDAY", 1}, {"TUESDAY", 2}, {"WEDNESDAY", 3}, {"THURSDAY", 4},
		{"FRIDAY", 5}, {"SATURDAY", 6}, {"SUNDAY", 7},
		{"JANUARY", 1}, {"FEBRUARY", 2}, {"MARCH", 3}, {"APRIL", 4},
		{"MAY", 5}, {"JUNE", 6}, {"JULY", 7}, {"AUGUST", 8},
		{"SEPTEMBER", 9}, {"OCTOBER", 10}, {"NOVEMBER", 11}, {"DECEMBER", 12},
	}
	for _, tc := range days {
		got, err := Eval(nil, "params.s.getValue()", map[string]any{"s": tc.name})
		if err != nil || got != tc.want {
			t.Fatalf("%s.getValue() got %v err %v, want %d", tc.name, got, err, tc.want)
		}
	}
	if got, err := Eval(nil, "params.s.getValue()", map[string]any{"s": "UNKNOWN_VAL"}); err != nil || got != nil {
		t.Fatalf("UNKNOWN.getValue() got %v err %v, want nil", got, err)
	}

	// Lines 10005-10025: DayOfWeek / Month .plus(n) & .minus(n) on string & enum receivers
	if got, err := Eval(nil, "params.s.plus(2)", map[string]any{"s": "MONDAY"}); err != nil || fmt.Sprint(got) != "WEDNESDAY" {
		t.Fatalf("MONDAY.plus(2) got %T(%v) err %v", got, got, err)
	}
	if got, err := Eval(nil, "params.s.minus(2)", map[string]any{"s": "MONDAY"}); err != nil || fmt.Sprint(got) != "SATURDAY" {
		t.Fatalf("MONDAY.minus(2) got %T(%v) err %v", got, got, err)
	}
	if _, err := Eval(nil, "params.s.plus('bad')", map[string]any{"s": "MONDAY"}); err == nil {
		t.Fatal("expected error for MONDAY.plus('bad')")
	}
	if got, err := Eval(nil, "params.s.plus(11)", map[string]any{"s": "JANUARY"}); err != nil || fmt.Sprint(got) != "DECEMBER" {
		t.Fatalf("JANUARY.plus(11) got %T(%v) err %v", got, got, err)
	}
	if got, err := Eval(nil, "params.s.minus(2)", map[string]any{"s": "JANUARY"}); err != nil || fmt.Sprint(got) != "NOVEMBER" {
		t.Fatalf("JANUARY.minus(2) got %T(%v) err %v", got, got, err)
	}
	if _, err := Eval(nil, "params.s.plus('bad')", map[string]any{"s": "MARCH"}); err == nil {
		t.Fatal("expected error for MARCH.plus('bad')")
	}
	if got, err := Eval(nil, "DayOfWeek.MONDAY.plus(2).toString()", nil); err != nil || got != "WEDNESDAY" {
		t.Fatalf("DayOfWeek.MONDAY.plus(2).toString() got %v err %v", got, err)
	}

	// splitLinesPainless & splitLinesBoundedPainlessR78
	if got := splitLinesPainless(""); len(got) != 0 {
		t.Fatalf("splitLinesPainless empty got %v", got)
	}
	gotLines := splitLinesPainless("a\r\nb\rc\n")
	if len(gotLines) != 3 || gotLines[0] != "a" || gotLines[1] != "b" || gotLines[2] != "c" {
		t.Fatalf("splitLinesPainless got %v", gotLines)
	}
	if got, err := splitLinesBoundedPainlessR78("", map[string]any{}); err != nil || len(got) != 0 {
		t.Fatalf("splitLinesBounded empty got %v err %v", got, err)
	}
	if got, err := splitLinesBoundedPainlessR78("x\r\ny\rz\n", map[string]any{}); err != nil || len(got) != 3 {
		t.Fatalf("splitLinesBounded got %v err %v", got, err)
	}
	huge := strings.Repeat("a\n", MaxPainlessSliceItems+10)
	if _, err := splitLinesBoundedPainlessR78(huge, map[string]any{}); err == nil {
		t.Fatal("expected slice allocation error in splitLinesBoundedPainlessR78")
	}
}

func TestRound78Cov_EqualityBudgetAndEvalPaths(t *testing.T) {
	t.Parallel()

	// Build a user class with equals() and one that throws in equals()
	cls := &painlessUserClass{
		name: "Box",
		methods: map[string][]*painlessUserFunc{
			"equals": {{
				name:       "equals",
				paramNames: []string{"o"},
				body:       "return true;",
			}},
		},
	}
	errCls := &painlessUserClass{
		name: "BadBox",
		methods: map[string][]*painlessUserFunc{
			"equals": {{
				name:       "equals",
				paramNames: []string{"o"},
				body:       "throw new RuntimeException('eq boom');",
			}},
		},
	}
	uo1 := &painlessUserObject{class: cls, fields: map[string]any{"x": int64(1)}}
	uo2 := &painlessUserObject{class: cls, fields: map[string]any{"x": int64(2)}}
	uoBad := &painlessUserObject{class: errCls, fields: map[string]any{}}

	// painlessValuesEqualDepthR78 branches
	if !painlessValuesEqualDepthR78(uo1, uo2, 0) {
		t.Fatal("expected user object equals() to return true")
	}
	if painlessValuesEqualDepthR78(uo1, uo2, 65) {
		t.Fatal("expected depth > 64 to fall back to ref equality (false)")
	}
	bi := newPainlessBigInteger(big.NewInt(42))
	if !painlessValuesEqualDepthR78(bi, int64(42), 0) || !painlessValuesEqualDepthR78(int64(42), bi, 0) {
		t.Fatal("expected BigInteger == int64 in both arg orders")
	}
	bd := newPainlessBigDecimal(big.NewInt(125), 2)
	if !painlessValuesEqualDepthR78(bd, 1.25, 0) || !painlessValuesEqualDepthR78(1.25, bd, 0) {
		t.Fatal("expected BigDecimal == float64 in both arg orders")
	}

	// valuesEqualWithBudgetR78 branches
	budgetParams := map[string]any{}
	if valuesEqualWithBudgetR78(uo1, uo2, nil, budgetParams, 65) {
		t.Fatal("expected ref equality false at depth > 64")
	}
	if b := getOrInitEvalBudget(budgetParams); b.stickyErr == nil {
		t.Fatal("expected stickyErr when depth > 64 in valuesEqualWithBudgetR78")
	}
	errParams := map[string]any{}
	if valuesEqualWithBudgetR78(uoBad, uo1, nil, errParams, 0) {
		t.Fatal("expected false when user equals throws")
	}
	if b := getOrInitEvalBudget(errParams); b.stickyErr == nil {
		t.Fatal("expected stickyErr from throwing equals")
	}
	vr1 := newFixedValueRangePainless(1, 10)
	vr2 := newFixedValueRangePainless(1, 10)
	if !valuesEqualWithBudgetR78(vr1, vr2, nil, nil, 0) || valuesEqualWithBudgetR78(vr1, "x", nil, nil, 0) || valuesEqualWithBudgetR78("x", vr1, nil, nil, 0) {
		t.Fatal("unexpected ValueRange equality result")
	}
	bs1 := newPainlessBitSet()
	_ = bs1.setBit(3, true)
	bs2 := newPainlessBitSet()
	_ = bs2.setBit(3, true)
	if !valuesEqualWithBudgetR78(bs1, bs2, nil, nil, 0) || valuesEqualWithBudgetR78(bs1, "x", nil, nil, 0) || valuesEqualWithBudgetR78("x", bs1, nil, nil, 0) {
		t.Fatal("unexpected BitSet equality result")
	}
	ot, _ := newPainlessOffsetTime(10, 20, 30, 0, 0)
	if !valuesEqualWithBudgetR78(ot, ot, nil, nil, 0) || valuesEqualWithBudgetR78("x", ot, nil, nil, 0) {
		t.Fatal("unexpected OffsetTime equality result")
	}

	// painlessJavaObjectEqualsWithBudget branches
	if painlessJavaObjectEqualsWithBudget(uo1, uo2, nil, nil, 65) {
		t.Fatal("expected ref equality false at depth > 64")
	}
	if !painlessJavaObjectEqualsWithBudget(bi, newPainlessBigInteger(big.NewInt(42)), nil, nil, 0) {
		t.Fatal("expected BigInteger equals true")
	}
	if painlessJavaObjectEqualsWithBudget(int64(42), bi, nil, nil, 0) {
		t.Fatal("expected int64 != BigInteger in Java equals")
	}
	jErrParams := map[string]any{}
	if painlessJavaObjectEqualsWithBudget(uoBad, uo1, nil, jErrParams, 0) {
		t.Fatal("expected false on throwing equals in painlessJavaObjectEqualsWithBudget")
	}
	if b := getOrInitEvalBudget(jErrParams); b.stickyErr == nil {
		t.Fatal("expected stickyErr in painlessJavaObjectEqualsWithBudget")
	}
	if painlessJavaObjectEqualsWithBudget(&painlessUserObject{}, uo1, nil, nil, 0) || painlessJavaObjectEqualsWithBudget("x", uo1, nil, nil, 0) {
		t.Fatal("expected false for user object without equals / non-user object")
	}
	if painlessJavaObjectEqualsWithBudget([]any{1}, "not-slice", nil, nil, 0) {
		t.Fatal("expected false for slice vs non-slice")
	}

	// Eval() paths: explicit return as lastStmt, painlessExceptionError propagation, condition fallback
	if got, err := Eval(nil, "int a = 1; return a + 4;", nil); err != nil || got != int64(5) {
		t.Fatalf("Eval return got %v err %v", got, err)
	}
	if _, err := Eval(nil, "1 / 0", nil); err == nil {
		t.Fatal("expected division by zero error")
	}
	if got, err := Eval(nil, "String s = 'abc'; s.contains('b')", nil); err != nil || got != true {
		t.Fatalf("Eval s.contains('b') got %v err %v", got, err)
	}
	// evalConditionDepthErr numeric truthiness
	if b, err := evalConditionDepthErr(nil, "5", map[string]any{}, 0); err != nil || !b {
		t.Fatalf("evalConditionDepthErr(5) got %v err %v", b, err)
	}
	if b, err := evalConditionDepthErr(nil, "0", map[string]any{}, 0); err != nil || b {
		t.Fatalf("evalConditionDepthErr(0) got %v err %v", b, err)
	}
	if b, err := evalConditionDepthErr(nil, "'nonempty'", map[string]any{}, 0); err != nil || !b {
		t.Fatalf("evalConditionDepthErr('nonempty') got %v err %v", b, err)
	}
}

func TestRound78Cov_IPDenseVectorBigDecimalChronoRegex(t *testing.T) {
	t.Parallel()

	// ParseIPAddressVal: IPv4, IPv6, IPv4-mapped IPv6, invalid
	ip4, err := ParseIPAddressVal("192.168.1.1")
	if err != nil || ip4.Addr.String() != "192.168.1.1" {
		t.Fatalf("ParseIPAddressVal v4 got %v err %v", ip4, err)
	}
	ip6, err := ParseIPAddressVal("::ffff:10.0.0.1")
	if err != nil || ip6.Addr.String() != "10.0.0.1" {
		t.Fatalf("ParseIPAddressVal mapped got %v err %v", ip6, err)
	}
	ip6Pure, err := ParseIPAddressVal("2001:db8::1")
	if err != nil || ip6Pure.Addr.String() != "2001:db8::1" {
		t.Fatalf("ParseIPAddressVal v6 got %v err %v", ip6Pure, err)
	}
	if _, err := ParseIPAddressVal("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid IP")
	}

	// evalDenseVectorMethodRound61: .get(), .get(idx), .get(null), .get(idx, def)
	dv := &DenseVectorVal{Name: "vec", ElemType: "float", Floats: []float32{1.0, 2.0}, Present: true}
	dfvPresent := &DenseVectorFieldVal{Name: "vec", ElemType: "float", Vec: dv, Present: true}
	dfvMissing := &DenseVectorFieldVal{Name: "vec", ElemType: "float", Present: false}
	if res, ok, err := evalDenseVectorMethodRound61(dfvPresent, "get", nil, nil, map[string]any{}, 0); !ok || err != nil || !res.(*DenseVectorVal).IsDocValue {
		t.Fatalf("dfvPresent.get() got %v ok=%v err=%v", res, ok, err)
	}
	if res, ok, err := evalDenseVectorMethodRound61(dfvMissing, "get", nil, nil, map[string]any{}, 0); !ok || err != nil || res.(*DenseVectorVal).Present {
		t.Fatalf("dfvMissing.get() got %v ok=%v err=%v", res, ok, err)
	}
	if _, ok, err := evalDenseVectorMethodRound61(dfvMissing, "l1Norm", nil, nil, map[string]any{}, 0); !ok || err == nil {
		t.Fatalf("expected error on missing doc-value vector l1Norm, ok=%v err=%v", ok, err)
	}
	if res, ok, err := evalDenseVectorMethodRound61(dfvMissing, "get", []string{"null"}, nil, map[string]any{}, 0); !ok || err != nil || res != nil {
		t.Fatalf("dfvMissing.get(null) got %v ok=%v err=%v", res, ok, err)
	}
	if _, ok, err := evalDenseVectorMethodRound61(dv, "get", []string{"99"}, nil, map[string]any{}, 0); !ok || err == nil {
		t.Fatalf("expected IndexOutOfBoundsException on dv.get(99), ok=%v err=%v", ok, err)
	}
	if res, ok, err := evalDenseVectorMethodRound61(dv, "get", []string{"'fallback'"}, nil, map[string]any{}, 0); !ok || err != nil || res != dv {
		t.Fatalf("dv.get('fallback') got %v ok=%v err=%v", res, ok, err)
	}
	if res, ok, err := evalDenseVectorMethodRound61(dfvMissing, "get", []string{"'fallback'"}, nil, map[string]any{}, 0); !ok || err != nil || res != "fallback" {
		t.Fatalf("dfvMissing.get('fallback') got %v ok=%v err=%v", res, ok, err)
	}
	if res, ok, err := evalDenseVectorMethodRound61(dv, "get", []string{"5", "9.5"}, nil, map[string]any{}, 0); !ok || err != nil || res != 9.5 {
		t.Fatalf("dv.get(5, 9.5) got %v ok=%v err=%v", res, ok, err)
	}
	if res, ok, err := evalDenseVectorMethodRound61(dv, "get", []string{"0", "null"}, nil, map[string]any{}, 0); !ok || err != nil || res != dv {
		t.Fatalf("dv.get(0, null) got %v ok=%v err=%v", res, ok, err)
	}
	if res, ok, err := evalDenseVectorMethodRound61(dv, "get", []string{"1", "null"}, nil, map[string]any{}, 0); !ok || err != nil || res != nil {
		t.Fatalf("dv.get(1, null) got %v ok=%v err=%v", res, ok, err)
	}

	// divideBigDecimalWithMathContextPainless & divideExactBigDecimalPainless & evalNumericBitSetJoinerComparatorMethodPainless
	bd10 := newPainlessBigDecimal(big.NewInt(10), 0)
	bd4 := newPainlessBigDecimal(big.NewInt(4), 0)
	bd3 := newPainlessBigDecimal(big.NewInt(3), 0)
	bd0 := newPainlessBigDecimal(big.NewInt(0), 0)
	if _, err := divideBigDecimalWithMathContextPainless(bd10, bd0, painlessMathContext{precision: 2}); err == nil {
		t.Fatal("expected division by zero")
	}
	if _, err := divideBigDecimalWithMathContextPainless(bd10, bd4, painlessMathContext{precision: maxBigDecimalScale + 1}); err == nil {
		t.Fatal("expected precision overflow")
	}
	if res, err := divideBigDecimalWithMathContextPainless(bd10, bd4, painlessMathContext{precision: 0}); err != nil || res.String() != "2.5" {
		t.Fatalf("mc precision=0 got %v err %v", res, err)
	}
	if res, err := divideBigDecimalWithMathContextPainless(bd0, bd4, painlessMathContext{precision: 4}); err != nil || res.String() != "0" {
		t.Fatalf("0/4 got %v err %v", res, err)
	}
	if res, err := divideBigDecimalWithMathContextPainless(newPainlessBigDecimal(big.NewInt(100), 1), bd4, painlessMathContext{precision: 5, roundingMode: "HALF_UP"}); err != nil || res.String() != "2.5" {
		t.Fatalf("10.0/4 trailing zero strip got %v err %v", res, err)
	}
	if _, err := divideExactBigDecimalPainless(bd10, bd3); err == nil {
		t.Fatal("expected non-terminating error for 10/3")
	}
	if res, err := divideExactBigDecimalPainless(newPainlessBigDecimal(big.NewInt(-100), 1), newPainlessBigDecimal(big.NewInt(25), 0)); err != nil || res.String() != "-0.4" {
		t.Fatalf("exact divide -10.0/25 got %v err %v", res, err)
	}
	if res, err := divideExactBigDecimalPainless(newPainlessBigDecimal(big.NewInt(10), 3), newPainlessBigDecimal(big.NewInt(2), 0)); err != nil || res.String() != "0.005" {
		t.Fatalf("exact divide 0.010/2 got %v err %v", res, err)
	}
	// evalNumericBitSetJoinerComparatorMethodPainless
	mc2 := painlessMathContext{precision: 2, roundingMode: "HALF_UP"}
	pMC := map[string]any{"mc": mc2}
	if res, err := evalNumericBitSetJoinerComparatorMethodPainless(".subtract(", bd10, "3, mc", nil, pMC, 0); err != nil || res.(*painlessBigDecimal).String() != "7" {
		t.Fatalf("BigDecimal.subtract with mc got %v err %v", res, err)
	}
	if res, err := evalNumericBitSetJoinerComparatorMethodPainless(".multiply(", bd10, "2.5, mc", nil, pMC, 0); err != nil || res.(*painlessBigDecimal).String() != "25" {
		t.Fatalf("BigDecimal.multiply with mc got %v err %v", res, err)
	}
	if res, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd10, "4", nil, pMC, 0); err != nil || res.(*painlessBigDecimal).String() != "2.5" {
		t.Fatalf("BigDecimal.divide exact got %v err %v", res, err)
	}
	if res, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd10, "3, mc", nil, pMC, 0); err != nil || res.(*painlessBigDecimal).String() != "3.3" {
		t.Fatalf("BigDecimal.divide with mc got %v err %v", res, err)
	}
	if _, err := evalNumericBitSetJoinerComparatorMethodPainless(".divide(", bd10, "0", nil, pMC, 0); err == nil {
		t.Fatal("expected division by zero")
	}

	// evalWithChronoFieldPainless branches
	ot, _ := newPainlessOffsetTime(12, 30, 0, 0, 0)
	if _, err := evalWithChronoFieldPainless(ot, painlessChronoField("YEAR"), 2025); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException for YEAR on OffsetTime")
	}
	yr := painlessYear{year: 2025}
	if _, err := evalWithChronoFieldPainless(yr, painlessChronoField("YEAR_OF_ERA"), 1_000_000_000); err == nil {
		t.Fatal("expected DateTimeException for YearOfEra overflow")
	}
	if res, err := evalWithChronoFieldPainless(yr, painlessChronoField("ERA"), 0); err != nil || res.(painlessYear).year != -2024 {
		t.Fatalf("Year.with(ERA, 0) got %v err %v", res, err)
	}
	if _, err := evalWithChronoFieldPainless(yr, painlessChronoField("MONTH_OF_YEAR"), 5); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException on Year")
	}
	md := painlessMonthDay{month: 2, day: 15}
	if _, err := evalWithChronoFieldPainless(md, painlessChronoField("DAY_OF_MONTH"), 30); err == nil {
		t.Fatal("expected DateTimeException for Feb 30")
	}
	if _, err := evalWithChronoFieldPainless(md, painlessChronoField("YEAR"), 2025); err == nil {
		t.Fatal("expected UnsupportedTemporalTypeException on MonthDay")
	}
	if res, err := evalWithChronoFieldPainless("2025-01-15T10:00:00+01:00[Europe/Paris]", painlessChronoField("INSTANT_SECONDS"), 1700000000); err != nil || res == nil {
		t.Fatalf("INSTANT_SECONDS on zoned string got %v err %v", res, err)
	}
	if _, err := evalWithChronoFieldPainless("2025-01-15T10:00:00Z", painlessChronoField("YEAR_OF_ERA"), 1_000_000_000); err == nil {
		t.Fatal("expected YearOfEra overflow on datetime string")
	}
	if res, err := evalWithChronoFieldPainless("2025-01-15T10:00:00Z", painlessChronoField("ERA"), 0); err != nil || res == nil {
		t.Fatalf("ERA flip on datetime string got %v err %v", res, err)
	}

	// expandJavaReplacementForMatchRound57 multi-digit group $10
	re := regexp.MustCompile(`(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)`)
	input := "abcdefghij"
	loc := re.FindStringSubmatchIndex(input)
	if out, err := expandJavaReplacementForMatchRound57(re, input, loc, "$10-$1"); err != nil || out != "j-a" {
		t.Fatalf("multi-digit group replacement got %q err %v", out, err)
	}

	// evalCollectionConstructorPainless: parenthesized new + tail, new String(...) variants
	if got, err := Eval(nil, "(new ArrayList([1, 2, 3])).size()", nil); err != nil || got != int64(3) {
		t.Fatalf("(new ArrayList(...)).size() got %v err %v", got, err)
	}
	if got, err := Eval(nil, "new String(new StringBuilder('hi'))", nil); err != nil || got != "hi" {
		t.Fatalf("new String(StringBuilder) got %v err %v", got, err)
	}
	if got, err := Eval(nil, "new String(null)", nil); err != nil || got != "" {
		t.Fatalf("new String(null) got %v err %v", got, err)
	}
}
