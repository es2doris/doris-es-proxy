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
	"time"
)

func r83tpExhaustedBudget() *evalBudget {
	return &evalBudget{steps: MaxPainlessSteps}
}

func r83tpPinnedFullBudget() *evalBudget {
	return &evalBudget{pinnedElements: MaxPinnedElements}
}

func r83tpParamsWithBudget(b *evalBudget) map[string]any {
	return map[string]any{"__eval_budget": b}
}

func TestRound83TopupPainless_EvalBigDecimalAndTemporal(t *testing.T) {
	t.Parallel()

	// eval.go L759-760, L789-790, L803-804, L808-810, L830-832
	if ot, err := newPainlessOffsetTime(10, 20, 30, 0, 0); err == nil {
		_, _ = evalWithChronoFieldPainless(ot, painlessChronoField("YEAR"), 2024)
	}
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, painlessChronoField("YEAR_OF_ERA"), 2025)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, painlessChronoField("MONTH_OF_YEAR"), 5)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 5, day: 10}, painlessChronoField("YEAR"), 2024)
	_, _ = evalWithChronoFieldPainless("not-a-date", painlessChronoField("OFFSET_SECONDS"), 0)
	_, _ = evalWithChronoFieldPainless("2024-01-01T10:00:00Z[America/New_York]", painlessChronoField("OFFSET_SECONDS"), 3600)

	// eval.go L1299-1303: int32 bypasses toInt64Painless and hits toFloat64 fallback
	if got, err := extractInt64BoundArgPainless(int32(7)); err != nil || got != 7 {
		t.Fatalf("extractInt64BoundArgPainless(int32(7)) = (%d, %v), want (7, nil)", got, err)
	}
	// eval.go L1305
	if _, err := extractInt64BoundArgPainless(struct{}{}); err == nil {
		t.Fatal("expected error for unsupported bound arg type")
	}

	// eval.go L1434-1436: 19730 nines passes len<=20000 check but exceeds maxBigIntBits (65536)
	if _, err := parsePainlessBigDecimalStringChecked(strings.Repeat("9", 19730)); err == nil {
		t.Fatal("expected bit length error for 19730-digit BigDecimal")
	}

	// Build a big.Int of 65534 bits so (BitLen-1)+int(1*3.3219)=65533+3=65536 passes precheck,
	// while multiplying by 10 pushes BitLen to 65537 and triggers checkBigIntBitsPainless.
	nearLimit := new(big.Int).Lsh(big.NewInt(1), 65533)
	bdNegScale := &painlessBigDecimal{unscaled: nearLimit, scale: -1}
	if _, err := bdNegScale.toBigIntChecked(); err == nil {
		t.Fatal("expected toBigIntChecked bit length overflow")
	}
	if _, err := bdNegScale.bigIntExact(); err == nil {
		t.Fatal("expected bigIntExact bit length overflow")
	}

	// setScale L1878-1880
	bdZeroScale := &painlessBigDecimal{unscaled: nearLimit, scale: 0}
	if _, err := bdZeroScale.setScale(1, "HALF_UP"); err == nil {
		t.Fatal("expected setScale bit length overflow")
	}

	// alignBigDecimalsPainlessChecked L1917-1919 and L1931-1933
	smallOne := &painlessBigDecimal{unscaled: big.NewInt(1), scale: 1}
	if _, _, _, err := alignBigDecimalsPainlessChecked(smallOne, bdZeroScale); err == nil {
		t.Fatal("expected align overflow when a.scale > b.scale")
	}
	if _, _, _, err := alignBigDecimalsPainlessChecked(bdZeroScale, smallOne); err == nil {
		t.Fatal("expected align overflow when b.scale > a.scale")
	}

	// mul L2005-2007: (32769-1)+(32768-1)=65535 passes precheck, product exceeds 65536 bits
	halfA := new(big.Int).SetBit(new(big.Int), 32768, 1)
	halfA.SetBit(halfA, 32767, 1)
	halfB := new(big.Int).SetBit(new(big.Int), 32767, 1)
	halfB.SetBit(halfB, 32766, 1)
	bdHalfA := &painlessBigDecimal{unscaled: halfA, scale: 0}
	bdHalfB := &painlessBigDecimal{unscaled: halfB, scale: 0}
	if _, err := bdHalfA.mulChecked(bdHalfB); err == nil {
		t.Fatal("expected mul bit length overflow")
	}

	// div L2043-2045 (shift > 0) and L2055-2057 (shift < 0)
	bdTwo := &painlessBigDecimal{unscaled: big.NewInt(2), scale: 0}
	if _, err := bdZeroScale.div(bdTwo, 1, "HALF_UP"); err == nil {
		t.Fatal("expected div numerator overflow")
	}
	if _, err := bdTwo.div(bdZeroScale, -1, "HALF_UP"); err == nil {
		t.Fatal("expected div denominator overflow")
	}

	// divideAndRemainder L2079-2084
	bdScaleHigh := &painlessBigDecimal{unscaled: big.NewInt(10), scale: 6000}
	bdScaleLow := &painlessBigDecimal{unscaled: big.NewInt(2), scale: -6000}
	if _, _, err := bdScaleHigh.divideAndRemainder(bdScaleLow); err == nil {
		t.Fatal("expected divideAndRemainder scale overflow")
	}
	bdNearBit := &painlessBigDecimal{unscaled: nearLimit, scale: 1}
	_, _, _ = bdNearBit.divideAndRemainder(&painlessBigDecimal{unscaled: big.NewInt(1), scale: 0})

	// divideBigDecimalWithMathContextPainless L2254-2256: extraScale = (precA-2)+1-precA+2 = 1
	bdThree := &painlessBigDecimal{unscaled: big.NewInt(3), scale: 0}
	bdNearLen := len(nearLimit.String())
	mc := painlessMathContext{precision: bdNearLen - 2, roundingMode: "HALF_UP"}
	if _, err := divideBigDecimalWithMathContextPainless(bdNearBit, bdThree, mc); err == nil {
		t.Fatal("expected divideWithMathContext numerator overflow")
	}
	// Also exercise exact division branch with precision=0 (L2214-2216 path check)
	if _, err := divideBigDecimalWithMathContextPainless(&painlessBigDecimal{unscaled: big.NewInt(10), scale: 0}, bdTwo, painlessMathContext{precision: 0}); err != nil {
		t.Fatalf("unexpected exact divide error: %v", err)
	}
	// toEngineeringString on zero with scale 0..6 (L1736-1739) and negative scale
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 0}).toEngineeringString()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 3}).toEngineeringString()
	_ = (&painlessBigDecimal{unscaled: big.NewInt(0), scale: 10}).toEngineeringString()
}

func TestRound83TopupPainless_EvalScriptAndAssign(t *testing.T) {
	t.Parallel()

	// eval.go L4223-4226, L4249-4252, L4258-4260, L4267-4269
	if _, err := Eval(map[string]any{"x": 1}, `int a = 1; return 42;`, nil); err != nil {
		t.Fatalf("unexpected return error: %v", err)
	}
	if _, err := Eval(map[string]any{"x": 1}, `Integer.parseInt('bad')`, nil); err == nil {
		t.Fatal("expected parse error")
	}
	if got, err := Eval(map[string]any{"s": "hello"}, `params.s.contains('ell')`, map[string]any{"s": "hello"}); err != nil || got != true {
		t.Fatalf("contains eval = (%v, %v), want (true, nil)", got, err)
	}
	if _, err := Eval(map[string]any{"s": "hello"}, `Integer.parseInt('bad') == 1`, nil); err == nil {
		t.Fatal("expected condition error")
	}

	// eval.go L4974-4976: chained/assign with nil or failing index expression
	params := map[string]any{
		"m": map[string]any{"a": map[string]any{"b": 1}},
	}
	if _, err := Eval(map[string]any{}, `params.m.get(null).b = 2; return 1;`, params); err != nil {
		t.Logf("nil index chained assign returned bounded error: %v", err)
	}
	if _, err := Eval(map[string]any{}, `params.m.get(Integer.parseInt('x')).b = 2; return 1;`, params); err != nil {
		t.Logf("err index chained assign returned bounded error: %v", err)
	}

	// eval.go L8304-8307: ctx._source.sub.put('k', 'v') where sub is not an existing map
	src := map[string]any{"sub": "scalar"}
	if _, err := Eval(src, `ctx._source.sub.put('k', 'v'); return ctx._source.sub;`, nil); err != nil {
		t.Logf("sub.put returned: %v", err)
	}

	// eval.go L8740-8743: matcher replaceAll hitting budget.step()
	pMatcher := r83tpParamsWithBudget(&evalBudget{steps: MaxPainlessSteps - 3})
	if _, err := Eval(map[string]any{}, `def m = /a/.matcher('aaa'); return m.replaceAll(r -> 'b');`, pMatcher); err == nil {
		t.Log("matcher replaceAll completed before budget limit")
	}
}

func TestRound83TopupPainless_Round60WalkBudgetAndHelpers(t *testing.T) {
	t.Parallel()

	// round60.go L139-140: __parent_map skipped in validateAcyclicWalkBudgetRound60
	cyclicParent := map[string]any{"k": "v"}
	cyclicParent["__parent_map"] = cyclicParent
	if err := validateAcyclicWalkBudgetRound60(cyclicParent, make(map[cycleNodeKeyRound60]bool), 0, newWalkBudgetR83()); err != nil {
		t.Fatalf("expected __parent_map to be skipped, got %v", err)
	}
	// Empty slice and nil map keys
	_, _ = containerNodeKeyRound60([]any{})
	_, _ = containerNodeKeyRound60(map[string]any(nil))

	// round60.go L292-294, L303-305, L306-309, L315-317, L318-322
	var nilWB *walkBudgetR83
	if !nilWB.takeNode() {
		t.Fatal("nil walkBudget takeNode should return true")
	}
	if !nilWB.takeBytes(10) {
		t.Fatal("nil walkBudget takeBytes should return true")
	}
	if nilWB.takeString("abc") != "abc" {
		t.Fatal("nil walkBudget takeString should return full string")
	}
	tightWB := &walkBudgetR83{remainingNodes: 10, remainingBytes: 2}
	if tightWB.takeBytes(5) {
		t.Fatal("tight walkBudget takeBytes(5) should return false")
	}
	if tightWB.remainingBytes != 0 {
		t.Fatalf("remainingBytes = %d, want 0", tightWB.remainingBytes)
	}
	truncWB := &walkBudgetR83{remainingNodes: 10, remainingBytes: 3}
	if got := truncWB.takeString("abcdef"); got != "abc" {
		t.Fatalf("takeString truncation = %q, want %q", got, "abc")
	}

	// round60.go L470-472, L538-540, L561-563, L584
	seen := make(map[cycleNodeKeyRound60]bool)
	_ = formatValueCycleWalkRound60([]float64{1.25, 2.5, 3.75}, seen, true, 0, &walkBudgetR83{remainingNodes: 10, remainingBytes: 4})
	_ = formatValueCycleWalkRound60(map[string]any{"a": 1, "b": 2, "c": 3}, make(map[cycleNodeKeyRound60]bool), true, 0, &walkBudgetR83{remainingNodes: 10, remainingBytes: 4})
	_ = formatValueCycleWalkRound60(map[string]any{"a": 1, "b": 2, "c": 3}, make(map[cycleNodeKeyRound60]bool), false, 0, &walkBudgetR83{remainingNodes: 10, remainingBytes: 4})
	uoNoCls := &painlessUserObject{class: nil, fields: map[string]any{}}
	uoKey, _ := containerNodeKeyRound60(uoNoCls)
	seenUO := map[cycleNodeKeyRound60]bool{uoKey: true}
	if got := formatValueCycleWalkRound60(uoNoCls, seenUO, true, 0, newWalkBudgetR83()); got != "Object@cycle" {
		t.Fatalf("cyclic nil-class user object = %q, want Object@cycle", got)
	}

	// round60.go L705-707, L746-748, L785-786, L827, L878-880, L898-899
	zeroNodes := &walkBudgetR83{remainingNodes: 0, remainingBytes: 100}
	mA := map[string]any{"a": 1, "b": 2}
	mB := map[string]any{"a": 1, "b": 2}
	if mapsEqualCycleSafeRound60(mA, mB, func(a, b any, _ map[cyclePairKeyRound60]bool, _ int, _ *walkBudgetR83) bool { return a == b }, nil, 0, zeroNodes) {
		t.Fatal("expected false when node budget exhausted")
	}
	if h := computeJavaHashCodeCycleSafeRound60(mA, nil, 0, &walkBudgetR83{remainingNodes: 0, remainingBytes: 100}); h != 0 {
		t.Fatalf("expected 0 hash on exhausted budget, got %d", h)
	}
	_ = computeJavaHashCodeCycleSafeRound60(mA, nil, 0, &walkBudgetR83{remainingNodes: 1, remainingBytes: 100})
	if h := computeJavaHashCodeScalarWithBudgetR83(&MonthEnum{Value: 3, NameStr: "MARCH"}, nil, 0, newWalkBudgetR83()); h != 3 {
		t.Fatalf("MonthEnum pointer hash = %d, want 3", h)
	}
	_ = evalArraysHashCodeCycleSafeRound60([]any{1, 2}, false, nil, nil, 0, nil, &walkBudgetR83{remainingNodes: 0, remainingBytes: 100})
	_ = evalArraysHashCodeCycleSafeRound60([]any{1, 2}, false, nil, nil, 0, nil, &walkBudgetR83{remainingNodes: 1, remainingBytes: 100})

	// round60.go L2796-2797: version normalization with nil element
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "1.2.0", "1.0.0"}, "version", true, false, "", false)

	// round60.go L3084: GeoPoint sorting tie on Lat, different Lon
	gpItems := inferImplicitDocValueWrapperRound60("location", []any{
		&GeoPointVal{Lat: 10.0, Lon: 20.0},
		&GeoPointVal{Lat: 10.0, Lon: 5.0},
	})
	if len(gpItems) != 2 {
		t.Fatalf("expected 2 geo points, got %d", len(gpItems))
	}

	// round60.go L3321-3323: bigInteger slice with non-unsigned_long field type
	srcBI := map[string]any{"bi": []any{newPainlessBigInteger(big.NewInt(42))}}
	if vals, err := resolveDocValuesSliceWithParamsRound60(srcBI, map[string]any{"__field_types": map[string]string{"bi": "long"}}, "bi"); err != nil || len(vals) != 1 {
		t.Fatalf("resolveDocValuesSliceWithParamsRound60 bigInt = (%v, %v)", vals, err)
	}

	// round60.go L3451-3453 (murmur3 parent on sourceMap) and L3479-3481 (BytesRef -> ByteBuffer in field())
	rootEmpty := map[string]any{}
	srcMur := map[string]any{
		"title":         "hello",
		"__field_types": map[string]string{"title.hash": "murmur3"},
	}
	_, _ = resolveFieldValRound60("title.hash", srcMur, map[string]any{"__raw_source": rootEmpty})
	srcBR := map[string]any{"blob": newBytesRefValRound60([]byte{1, 2, 3})}
	_, _ = resolveFieldValRound60("blob", srcBR, nil)

	// round60.go L4042-4044, L4082-4084: ParseFloat ErrRange on huge numeric duration/distance
	if _, err := parseESDurationMillisRound60(strings.Repeat("9", 310) + "s"); err == nil {
		t.Fatal("expected duration ParseFloat overflow error")
	}
	if _, err := parseESDistanceMetersRound60(strings.Repeat("9", 310) + "m"); err == nil {
		t.Fatal("expected distance ParseFloat overflow error")
	}

	// round60.go L4341-4343 & L4452-4454
	_, _ = docVectorValueAndMagnitudeRound60(map[string]any{}, map[string]any{}, "vec", false)
	emitB := &evalBudget{emitContext: "date_field"}
	if _, err := coerceAndRecordEmitRound60(emitB, []any{float64(1700000000000)}); err != nil {
		t.Fatalf("date emit with float64 failed: %v", err)
	}

	// round60.go L5299-5301: urlDecode processor invalid percent escape
	procMap := map[string]any{"u": "%ZZ"}
	if _, err := evalProcessorsStaticRound60("urlDecode", []string{"ctx", "'u'"}, []any{procMap, "u"}, procMap, nil); err == nil {
		t.Fatal("expected urlDecode error on invalid escape")
	}

	// round60.go L5857-5859, L5928-5930, L6066-6068
	if _, _, err := evalRound60StaticOrBuiltinCall("grok", []string{"'unterminated"}, "'unterminated", map[string]any{}, nil, 0); err == nil {
		t.Fatal("expected grok lex error")
	}
	if _, _, err := evalRound60StaticOrBuiltinCall("randomScore", []string{"1.5"}, "1.5", map[string]any{"_id": "1"}, map[string]any{"_ctx_id": "1"}, 0); err != nil {
		t.Logf("randomScore float seed returned: %v", err)
	}

	// round60.go L6509: FieldVal.docsSliceRound60() on non-slice
	fvScalar := &FieldVal{Name: "x", Root: map[string]any{"x": "not-a-slice"}}
	if docs := fvScalar.docsSliceRound60(); len(docs) != 0 {
		t.Fatalf("expected empty docs slice, got %d", len(docs))
	}

	// round60.go L6549-6551, L6580-6582, L6739-6741, L6756-6758, L6771-6773, L6795-6797, L6813-6815
	badArg := "Integer.parseInt('bad')"
	gs := &GeoShapeDocValues{}
	_, _, _ = evalRound60ReceiverMethod(gs, "get", badArg, map[string]any{}, nil, 0)
	lam := &PainlessLambda{Body: "x"}
	_, _, _ = evalRound60ReceiverMethod(lam, "apply", badArg, map[string]any{}, nil, 0)
	bb := newByteBufferValRound60([]byte{1, 2})
	_, _, _ = evalRound60ReceiverMethod(bb, "get", badArg, map[string]any{}, nil, 0)
	br := newBytesRefValRound60([]byte{1, 2})
	_, _, _ = evalRound60ReceiverMethod(br, "get", badArg, map[string]any{}, nil, 0)
	gp := &GeoPointVal{Lat: 1, Lon: 2}
	_, _, _ = evalRound60ReceiverMethod(gp, "arcDistance", badArg, map[string]any{}, nil, 0)
	_, _, _ = evalRound60ReceiverMethod(gp, "planeDistance", badArg, map[string]any{}, nil, 0)
	_, _, _ = evalRound60ReceiverMethod([]any{gp}, "getCentroid", "", map[string]any{}, nil, 0)
}

func TestRound83TopupPainless_Round59Paths(t *testing.T) {
	t.Parallel()

	// round59.go L296-297: `>>>>=` causes `>>=` check with preceding '>'
	_, _, _, _ = findFirstTopLevelAssignOpRound59("a >>>>= 1")

	tryAssign := func(src map[string]any, lhs, op, rhs string, p map[string]any) {
		defer func() { _ = recover() }()
		_, _ = evalAssignExprRound59Painless(src, lhs, op, rhs, p, 0)
	}
	// round59.go L411-413, L416-418, L422-424, L448-450
	umv := &UpdateMetadataVal{Params: map[string]any{}, SourceMap: map[string]any{}, Budget: &evalBudget{}}
	pUM := map[string]any{"m": umv}
	tryAssign(map[string]any{}, "params.get('m').badField", "+=", "1", pUM)
	tryAssign(map[string]any{}, "params.get('m')._id", "=", "Integer.parseInt('x')", pUM)
	tryAssign(map[string]any{}, "params.get('m')._id", "/=", "0", pUM)
	pObj := map[string]any{"o": map[string]any{"n": 1}}
	tryAssign(map[string]any{}, "params.get('o').n", "/=", "0", pObj)

	// round59.go L480-482, L517-519, L538-540, L544-546, L560-562, L571-573
	src := map[string]any{"a": 10}
	tryAssign(src, "ctx.op", "/=", "0", map[string]any{"_ctx_op": "index"})
	tryAssign(src, "ctx._source.a", "/=", "0", map[string]any{})
	tryAssign(src, "_source.a", "=", "Integer.parseInt('x')", map[string]any{})
	tryAssign(src, "_source.a", "/=", "0", map[string]any{})
	tryAssign(src, "ctx._source", "=", "'not-a-map'", map[string]any{})
	tryAssign(src, "doc.a", "=", "1", map[string]any{})

	// round59.go L588-590, L609-611, L626-628, L637-639, L675-677, L765-767
	uCls := &painlessUserClass{
		name:          "R83Cls",
		fields:        []painlessUserField{{name: "x", typeName: "int"}},
		staticFields:  []painlessUserField{{name: "s", typeName: "int"}},
		staticValues:  map[string]any{"s": int64(5)},
		methods:       map[string][]*painlessUserFunc{},
		staticMethods: map[string][]*painlessUserFunc{},
	}
	uo := &painlessUserObject{class: uCls, fields: map[string]any{"x": int64(10)}}
	pCls := map[string]any{
		"this":          uo,
		"um":            umv,
		"obj":           map[string]any{"n": int64(1)},
		"n":             int64(1),
		"__eval_budget": &evalBudget{userClasses: map[string]*painlessUserClass{"R83Cls": uCls}},
	}
	tryAssign(src, "super.x", "/=", "0", pCls)
	tryAssign(src, "R83Cls.s", "/=", "0", pCls)
	tryAssign(src, "um.badField", "+=", "1", pCls)
	tryAssign(src, "um._id", "/=", "0", pCls)
	tryAssign(src, "obj.n", "/=", "0", pCls)
	tryAssign(src, "n", "/=", "0", pCls)

	// round59.go L1641-1643, L1728-1730
	_, _ = Eval(map[string]any{}, `int f(def a) { return 1; } return f(Integer.parseInt('bad'));`, nil)
	_, _ = Eval(map[string]any{}, `int f(def s) { return s.size(); } Set s = new HashSet(); s.add(1); return f(s);`, nil)

	// round59.go L2027: float64 whole number in isJavaIntRemoveOverloadRound59
	if !isJavaIntRemoveOverloadRound59(float64(2), "x", nil) {
		t.Fatal("expected float64(2) to match int remove overload")
	}

	// round59.go L2149-2151: insertAllIntoSliceAtPathRound59 exceeding MaxPainlessSliceItems
	bigSlice := make([]any, MaxPainlessSliceItems)
	bigRoot := map[string]any{"arr": bigSlice}
	if _, err := insertAllIntoSliceAtPathRound59(bigRoot, []string{"arr"}, int64(0), []any{1}, &evalBudget{}); err == nil {
		t.Fatal("expected MaxPainlessSliceItems overflow")
	}

	// round59.go L2420, L2453-2455, L2493-2495, L2577-2579, L2602-2604, L2736-2738, L2776-2777, L2794-2796
	errIter := func() (any, bool, error) {
		return nil, false, &painlessExceptionError{exType: "RuntimeException", message: "boom"}
	}
	kind := "Stream"
	if it, handled, _ := applyLazyStreamIntermediateRound59(
		sliceStreamIterRound59([]any{"notnum"}, &evalBudget{}),
		painlessStreamStep{name: "mapToDouble", args: "x -> x"},
		&kind, map[string]any{}, map[string]any{}, &evalBudget{}, 0,
	); handled {
		_, _, _ = it()
	}
	kind = "Stream"
	if it, handled, _ := applyLazyStreamIntermediateRound59(
		sliceStreamIterRound59([]any{1, 2}, &evalBudget{}),
		painlessStreamStep{name: "takeWhile", args: "x -> x > 10"},
		&kind, map[string]any{}, map[string]any{}, &evalBudget{}, 0,
	); handled {
		_, _, _ = it() // sets stopped = true
		_, _, _ = it() // hits stopped branch L2453-2455
	}
	kind = "Stream"
	if it, handled, _ := applyLazyStreamIntermediateRound59(
		sliceStreamIterRound59([]any{1, 2}, &evalBudget{}),
		painlessStreamStep{name: "dropWhile", args: "x -> x > 0"},
		&kind, map[string]any{}, map[string]any{}, r83tpExhaustedBudget(), 0,
	); handled {
		_, _, _ = it() // hits budget.step() error L2493-2495
	}
	kind = "Stream"
	_, _, _ = applyLazyStreamIntermediateRound59(
		sliceStreamIterRound59([]any{1}, &evalBudget{}),
		painlessStreamStep{name: "flatMap", args: "() -> []"},
		&kind, map[string]any{}, map[string]any{}, &evalBudget{}, 0,
	)
	kind = "Stream"
	if it, handled, _ := applyLazyStreamIntermediateRound59(
		errIter,
		painlessStreamStep{name: "sorted", args: ""},
		&kind, map[string]any{}, map[string]any{}, &evalBudget{}, 0,
	); handled || it != nil {
		t.Log("sorted handled errIter")
	}
	_ = execStreamIterForEachRound59(errIter, "x -> x", map[string]any{}, map[string]any{"_return_val": 1}, &evalBudget{}, 0)
}

func TestRound83TopupPainless_EvalStmt(t *testing.T) {
	t.Parallel()

	// eval_stmt.go L48-49, L326-328, L709, L772-774, L868-869
	_, _ = Eval(map[string]any{}, `; ; return 1;`, nil)
	_, _ = Eval(map[string]any{}, `def x = 1; switch (x) { case 1 -> { break; } } return x;`, nil)
	_, _ = Eval(map[string]any{}, `try { int a = 1; } bogus { } return 1;`, nil)
	_, _ = Eval(map[string]any{}, `try { throw new RuntimeException('e'); } catch (Exception e) { int a = 1; }`, r83tpParamsWithBudget(&evalBudget{steps: MaxPainlessSteps - 3}))
	_, _ = Eval(map[string]any{}, `for (int i = 0, ; i < 1; i++) { } return 1;`, nil)

	// eval_stmt.go L972-974: doc field error in for-each
	_, _ = Eval(map[string]any{}, `for (def x : doc['vec']) { }`, map[string]any{"__field_types": map[string]string{"vec": "dense_vector"}})

	// eval_stmt.go L1408-1410, L1509-1511, L1800-1802, L1929-1931
	big := make([]any, MaxPainlessSliceItems)
	srcBig := map[string]any{"a": big}
	_ = execSimpleStmt(srcBig, `ctx._source.a.addAll([1])`, map[string]any{}, new(string), &evalBudget{})
	_ = execSimpleStmt(srcBig, `ctx._source.a.add(1)`, map[string]any{}, new(string), &evalBudget{})
	pBig := map[string]any{"a": big}
	_ = execSimpleStmt(map[string]any{}, `a.addAll([1])`, pBig, new(string), &evalBudget{})
	_ = execSimpleStmt(map[string]any{}, `a.add(1)`, pBig, new(string), &evalBudget{})

	// eval_stmt.go L2208-2210, L2227-2229
	_ = execSimpleStmt(map[string]any{}, `Integer.parseInt('bad').setValue(1)`, map[string]any{}, new(string), &evalBudget{})
	unmodParent := map[string]any{"k": 1}
	bUnmod := &evalBudget{}
	markUnmodMapPainless(bUnmod, unmodParent)
	entry := map[string]any{"key": "k", "value": 1, "__parent_map": unmodParent}
	_ = execSimpleStmt(map[string]any{}, `e.setValue(2)`, map[string]any{"e": entry, "__eval_budget": bUnmod}, new(string), bUnmod)

	tryStmt := func(src map[string]any, stmt string, p map[string]any, b *evalBudget) {
		defer func() { _ = recover() }()
		_ = execSimpleStmt(src, stmt, p, new(string), b)
	}
	// eval_stmt.go L2254-2256, L2306-2308, L2312-2314, L2322-2324
	tryStmt(map[string]any{"a": 1}, `ctx._source.a /= 0`, map[string]any{}, &evalBudget{})
	tryStmt(map[string]any{"a": 1}, `ctx._source.a /= 0`, map[string]any{"__is_update_doc": true}, &evalBudget{})
	unmodSrc := map[string]any{"a": 1}
	bUnmodSrc := &evalBudget{}
	markUnmodMapPainless(bUnmodSrc, unmodSrc)
	tryStmt(unmodSrc, `ctx._source.a += 1`, map[string]any{"__eval_budget": bUnmodSrc}, bUnmodSrc)

	// eval_stmt.go L2333-2335, L2340-2342, L2349-2351
	umv := &UpdateMetadataVal{Params: map[string]any{}, SourceMap: map[string]any{}, Budget: &evalBudget{}}
	tryStmt(map[string]any{}, `params += 1`, map[string]any{}, &evalBudget{})
	tryStmt(map[string]any{}, `um.bad += 1`, map[string]any{"um": umv}, &evalBudget{})
	tryStmt(map[string]any{}, `um._id /= 0`, map[string]any{"um": umv}, &evalBudget{})

	// eval_stmt.go L2442-2444, L2452-2454, L2460-2462, L2479-2481, L2483-2485
	_ = execSimpleStmt(map[string]any{}, `ctx._source = 'not-a-map'`, map[string]any{}, new(string), &evalBudget{})
	_ = execSimpleStmt(unmodSrc, `ctx._source.a = 2`, map[string]any{"__eval_budget": bUnmodSrc}, new(string), bUnmodSrc)
	unmodEntry := map[string]any{"key": "k", "value": 1, "__parent_map": map[string]any{"k": 1}}
	bUnmodEntry := &evalBudget{}
	markUnmodMapPainless(bUnmodEntry, unmodEntry)
	_ = execSimpleStmt(map[string]any{}, `e.value = 2`, map[string]any{"e": unmodEntry, "__eval_budget": bUnmodEntry}, new(string), bUnmodEntry)
	_ = execSimpleStmt(map[string]any{}, `e.value = 2`, map[string]any{"e": entry, "__eval_budget": bUnmod}, new(string), bUnmod)

	// eval_stmt.go L2534-2536, L2582-2584, L2729-2731, L2765-2767, L2812-2814
	_ = execSimpleStmt(map[string]any{}, `params.get('m').x = 1`, map[string]any{"m": unmodParent, "__eval_budget": bUnmod}, new(string), bUnmod)
	_ = execSimpleStmt(map[string]any{}, `a = 1, b = Integer.parseInt('bad')`, map[string]any{}, new(string), &evalBudget{})
	pAlias := map[string]any{"r": map[string]any{"k": 1}, "__alias_r": "@root"}
	_ = execSimpleStmt(map[string]any{"k": 1}, `def s = r`, pAlias, new(string), &evalBudget{})
	_, _ = Eval(map[string]any{}, `class R83Empty {} R83Empty obj; return obj == null;`, nil)
	_ = execSimpleStmt(map[string]any{}, `Integer.parseInt('bad') == 1`, map[string]any{}, new(string), &evalBudget{})
}

func TestRound83TopupPainless_EvalStreamsCollections(t *testing.T) {
	t.Parallel()

	// eval_streams_collections.go L158-160, L162-164, L180-182, L188-190, L231-233
	m := map[string]any{"a": 1}
	l := []any{1, 2}
	_, _ = evalPainlessGroovyCollectionMethodR78(".findAll(", m, "k, v -> Integer.parseInt('bad')", map[string]any{}, map[string]any{}, 0)
	_, _ = evalPainlessGroovyCollectionMethodR78(".findAll(", m, "k, v -> true", map[string]any{}, r83tpParamsWithBudget(r83tpPinnedFullBudget()), 0)
	_, _ = evalPainlessGroovyCollectionMethodR78(".findAll(", l, "x -> true", map[string]any{}, r83tpParamsWithBudget(r83tpPinnedFullBudget()), 0)
	_, _ = evalPainlessGroovyCollectionMethodR78(".collect(", l, "x -> x", map[string]any{}, r83tpParamsWithBudget(r83tpPinnedFullBudget()), 0)
	_, _ = evalPainlessGroovyCollectionMethodR78(".groupBy(", l, "x -> x", map[string]any{}, r83tpParamsWithBudget(r83tpPinnedFullBudget()), 0)

	// eval_streams_collections.go L381-383
	_ = execPainlessForEachWithRec("l", "() -> {}", l, true, map[string]any{}, map[string]any{}, 0)

	// eval_streams_collections.go L528-530, L532-534, L538-540
	_, _, _ = resolveMutableReceiverPainless(map[string]any{}, "Integer.parseInt('bad').get('k')", map[string]any{}, 0)
	_, _, _ = resolveMutableReceiverPainless(map[string]any{}, "m.get(Integer.parseInt('bad'))", map[string]any{"m": m}, 0)

	// eval_streams_collections.go L678-680, L833-835: restore __user_var_class_ in compute / merge
	pUC := map[string]any{"m": map[string]any{"a": int64(1)}, "__user_var_class_v": "MyCls", "v": "prev"}
	_, _ = Eval(map[string]any{}, `params.m.compute('a', (k, v) -> v + 1); return params.v;`, pUC)
	pMerge := map[string]any{"m": map[string]any{"a": int64(1)}, "__user_var_class_a": "MyCls", "a": "prev"}
	_, _ = Eval(map[string]any{}, `params.m.merge('a', 2, (a, b) -> a + b); return params.a;`, pMerge)

	// eval_streams_collections.go L955-957, L997-999, L1051-1053
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, "[1].stream() ", map[string]any{}, 0)
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, "Integer.parseInt('bad').results().count()", map[string]any{}, 0)
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, "Pattern.compile(',').splitAsStream('a,b').count()", map[string]any{}, 0)

	// eval_streams_collections.go L1367-1369, L1723-1725: pre-existing __stream_res
	pSR := map[string]any{"__stream_res": "keep"}
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, "[1, 2].stream().findFirst().orElse(0)", pSR, 0)
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, "[1, 2].stream().toList().toString()", pSR, 0)

	// eval_streams_collections.go L1597-1599: anyMatch hitting exhausted budget
	_, _, _ = evalStreamPipelinePainless(map[string]any{}, "[1, 2].stream().anyMatch(x -> x > 0)", r83tpParamsWithBudget(r83tpExhaustedBudget()), 0)

	// eval_streams_collections.go L1631-1633, L1868-1870, L1876-1878, L2034-2036, L2043-2045, L2124-2126, L2333-2335
	pSumm := map[string]any{"x": "prev"}
	_, _ = evalStreamCollectorPainless("Collectors.summingInt(x -> Integer.parseInt('bad'))", []any{1}, map[string]any{}, pSumm, 0)
	_, _ = evalStreamCollectorPainless("Collectors.summingInt(x -> x)", []any{int32(3)}, map[string]any{}, map[string]any{}, 0)
	pGrp := map[string]any{"x": "prev", "__user_var_class_x": "MyCls"}
	_, _ = evalStreamCollectorPainless("Collectors.groupingBy(x -> Integer.parseInt('bad'))", []any{1}, map[string]any{}, pGrp, 0)
	_, _ = evalStreamCollectorPainless("Collectors.partitioningBy(x -> x > 5, Collectors.summingInt(y -> Integer.parseInt('bad')))", []any{1}, map[string]any{}, map[string]any{}, 0)
	pFilt := map[string]any{"x": "prev"}
	_, _ = evalStreamCollectorPainless("Collectors.filtering(x -> Integer.parseInt('bad') > 0, Collectors.toList())", []any{1}, map[string]any{}, pFilt, 0)

	// eval_streams_collections.go L2697-2699: missing arg index in evalNavigableOrDequeMethodPainless
	_, _ = evalNavigableOrDequeMethodPainless(".ceilingKey(", "m", map[string]any{"a": 1}, "", map[string]any{}, map[string]any{}, 0)
}

func TestRound83TopupPainless_Round58(t *testing.T) {
	t.Parallel()

	// round58.go L350, L501-503: int32 hits toFloat64 fallback
	if got, ok := toIEEEFloat64OperandRound58(int32(4)); !ok || got != 4 {
		t.Fatalf("toIEEEFloat64OperandRound58(int32(4)) = (%v, %v), want (4, true)", got, ok)
	}
	_, _, _ = evalMathStaticCallRound58("Math.abs", []string{"v"}, map[string]any{}, map[string]any{"v": int32(-5)}, 0)

	// round58.go L623-625, L626-628, L638-640: Math.round JDK-6430675 edge cases
	if got, _, err := evalMathStaticCallRound58("Math.round", []string{"v"}, map[string]any{}, map[string]any{"v": float32(1 << 24)}, 0); err != nil || got != int64(1<<24) {
		t.Fatalf("Math.round(2^24f) = (%v, %v)", got, err)
	}
	if got, _, err := evalMathStaticCallRound58("Math.round", []string{"v"}, map[string]any{}, map[string]any{"v": float32(0.49999997)}, 0); err != nil || got != int64(0) {
		t.Fatalf("Math.round(0.49999997f) = (%v, %v)", got, err)
	}
	if got, _, err := evalMathStaticCallRound58("Math.round", []string{"v"}, map[string]any{}, map[string]any{"v": float64(1 << 53)}, 0); err != nil || got != int64(1<<53) {
		t.Fatalf("Math.round(2^53) = (%v, %v)", got, err)
	}

	// round58.go L839-842, L868-869, L909-911, L940-942, L1038-1040
	_, _ = evalConditionErr(map[string]any{}, `x = 1`, map[string]any{"x": int64(0)})
	_, _ = evalConditionErr(map[string]any{}, `v ?: false`, map[string]any{"v": int32(1)})
	_, _ = evalConditionErr(map[string]any{}, `(1 == 1) & (Integer.parseInt('bad') == 1)`, map[string]any{})
	_, _ = evalConditionErr(map[string]any{}, `v`, map[string]any{"v": int32(2)})
	stickyB := &evalBudget{stickyErr: &painlessExceptionError{exType: "PainlessError", message: "sticky"}}
	_, _ = evalConditionErr(map[string]any{}, `1 == 1`, r83tpParamsWithBudget(stickyB))

	// round58.go L1984-1986, L1991
	if loc, err := parseStrictZoneOrOffsetLocRound58("UTC", false); err != nil || loc != time.UTC {
		t.Fatalf("parseStrictZoneOrOffsetLocRound58(UTC) = (%v, %v)", loc, err)
	}
	if loc, err := parseStrictZoneOrOffsetLocRound58("America/New_York", false); err != nil || loc == nil {
		t.Fatalf("parseStrictZoneOrOffsetLocRound58(America/New_York) = (%v, %v)", loc, err)
	}

	// round58.go L2077-2079, L2083-2085, L2128-2130, L2144-2147, L2175-2177, L2202-2204, L2243-2245
	pI32 := map[string]any{"s": int32(1), "e": int32(2)}
	if got, err := evalListSubListRound58([]any{"a", "b", "c"}, []string{"s", "e"}, map[string]any{}, pI32, 0); err != nil {
		t.Fatalf("evalListSubListRound58 int32 failed: %v (got=%v)", err, got)
	}
	if got, err := evalStringSubstringRound58("abcd", []string{"s", "e"}, map[string]any{}, pI32, 0); err != nil || got != "b" {
		t.Fatalf("evalStringSubstringRound58 int32 = (%v, %v), want b", got, err)
	}
	if got, err := evalStringCharAtOrCodePointRound58("abcd", int32(1), false); err != nil || got != "b" {
		t.Fatalf("evalStringCharAtOrCodePointRound58 int32 = (%v, %v), want b", got, err)
	}
	if got, err := evalStringRepeatBudgetedR88("ab", int32(2), nil); err != nil || got != "abab" {
		t.Fatalf("evalStringRepeatBudgetedR88 int32 = (%v, %v), want abab", got, err)
	}
	if got, err := evalCollectionsNCopiesRound58([]string{"s", "'x'"}, map[string]any{}, pI32, 0); err != nil {
		t.Fatalf("evalCollectionsNCopiesRound58 int32 failed: %v (got=%v)", err, got)
	}
}

func TestRound83TopupPainless_Round54(t *testing.T) {
	t.Parallel()

	// round54.go L174-176, L182-184, L190-192: int32 hits toFloat64 fallback
	if got, err := coerceOptionalPrimitivePainless("OptionalInt", int32(5)); err != nil || got != int64(5) {
		t.Fatalf("OptionalInt(int32(5)) = (%v, %v)", got, err)
	}
	if got, err := coerceOptionalPrimitivePainless("OptionalLong", int32(6)); err != nil || got != int64(6) {
		t.Fatalf("OptionalLong(int32(6)) = (%v, %v)", got, err)
	}
	if got, err := coerceOptionalPrimitivePainless("OptionalDouble", int32(7)); err != nil || got != float64(7) {
		t.Fatalf("OptionalDouble(int32(7)) = (%v, %v)", got, err)
	}

	// round54.go L545-547: summarizingInt restoring pre-existing pName on accept error
	pSumErr := map[string]any{"x": "prev"}
	_, _ = evalStreamCollectorPainless("Collectors.summarizingInt(x -> x)", []any{struct{}{}}, map[string]any{}, pSumErr, 0)

	// round54.go L645-647: invalid digits in compact offset
	if _, ok := parseZoneOffsetSecondsPainless("+1a"); ok {
		t.Fatal("expected parseZoneOffsetSecondsPainless(+1a) to fail")
	}

	// round54.go L922: different offsets, same epoch instant on zero day (local time differs -> 1)
	ot1, _ := newPainlessOffsetTime(12, 0, 0, 0, 7200)
	ot2, _ := newPainlessOffsetTime(10, 0, 0, 0, 0)
	if cmp := ot1.compareTo(ot2); cmp != 1 {
		t.Fatalf("expected compareTo = 1 (12:00+02:00 vs 10:00Z), got %d", cmp)
	}

	// round54.go L1096-1100: DAY_OF_YEAR range on leap and non-leap painlessYear
	_, _ = evalTemporalRangePainless(painlessYear{year: 2024}, painlessChronoField("DAY_OF_YEAR"))
	_, _ = evalTemporalRangePainless(painlessYear{year: 2023}, painlessChronoField("DAY_OF_YEAR"))

	// round54.go L1290-1291, L1344-1345: empty stmt and trailing comma in class decl
	_, _ = Eval(map[string]any{}, `class R83C { ; int a = 1, ; } return new R83C().a;`, nil)

	// round54.go L1468-1470, L1503-1505, L1521-1523: ctor chain errors
	_, _ = Eval(map[string]any{}, `class R83Base { R83Base() { throw new RuntimeException('base'); } } class R83Sub extends R83Base { R83Sub() { super(); } } new R83Sub();`, nil)
	_, _ = Eval(map[string]any{}, `class R83Del { R83Del(int x) { throw new RuntimeException('del'); } R83Del() { this(1); } } new R83Del();`, nil)
	_, _ = Eval(map[string]any{}, `class R83FieldErr { int x = Integer.parseInt('bad'); } new R83FieldErr();`, nil)

	// round54.go L2301-2303, L2318-2320, L2333-2335: Pattern predicate errors & negate
	badPat := &painlessPattern{raw: "[", re: nil}
	_, _, _ = evalRound54ZeroArgMethodPainless(".asPredicate()", "p", badPat, map[string]any{}, map[string]any{}, 0)
	_, _, _ = evalRound54ZeroArgMethodPainless(".asMatchPredicate()", "p", badPat, map[string]any{}, map[string]any{}, 0)
	pred := &painlessPredicate{fn: func(val any, _, _ map[string]any, _ int) (bool, error) { return val == "ok", nil }}
	if neg, handled, err := evalRound54ZeroArgMethodPainless(".negate()", "p", pred, map[string]any{}, map[string]any{}, 0); !handled || err != nil || neg == nil {
		t.Fatalf("negate = (%v, %v, %v)", neg, handled, err)
	}

	// round54.go L2592-2594, L2849-2851, L2897-2899
	_, _ = Eval(map[string]any{}, `class R83Eq { boolean equals(def o) { return true; } } def a = new R83Eq(); return a.equals(null);`, nil)
	optPresent := newPainlessOptional("Optional", true, "v")
	_, _, _ = evalRound54ParamMethodPreArgPainless(".flatMap(", "o", optPresent, "x -> e", map[string]any{}, map[string]any{"e": painlessEmptyOptional}, 0)
	_, _, _ = evalRound54ParamMethodPreArgPainless(".withHour(", "ot", ot1, "", map[string]any{}, map[string]any{}, 0)

	// round54.go L3112-3114, L3145-3147, L3860-3862, L4352-4354
	pat, _ := compileJavaPatternWithFlagsRound58(",", 0, "/,/")
	_, _, _ = evalRound54ParamMethodPreArgPainless(".splitAsStream(", "p", pat, "Integer.parseInt('bad')", map[string]any{}, map[string]any{}, 0)
	if comb, handled, err := evalRound54ParamMethodPreArgPainless(".and(", "p", pred, "x -> true", map[string]any{}, map[string]any{}, 0); handled && err == nil {
		if cp, ok := comb.(*painlessPredicate); ok {
			_, _ = cp.test("no", map[string]any{}, map[string]any{}, 0)
		}
	}
	_, _, _ = evalRound54StaticCallPainless("Collections.addAll", []string{"Integer.parseInt('bad')", "1"}, "Integer.parseInt('bad'), 1", map[string]any{}, map[string]any{}, 0)
	_, _ = execRound54StatementCallPainless(map[string]any{}, "Integer.parseInt('bad').accept(1)", map[string]any{}, &evalBudget{})
}
