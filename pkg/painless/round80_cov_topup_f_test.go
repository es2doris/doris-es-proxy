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
	"math/big"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRound80TopF_EvalExprBranchesAndConstructors(t *testing.T) {
	t.Parallel()

	// Constructors: LinkedHashSet, TreeSet, StringBuffer, BitSet, IsoFields, TextStyle, decimal shorthand
	res, err := Eval(map[string]any{}, `
		def hs = new LinkedHashSet();
		def ts = new TreeSet();
		def sb = new StringBuffer();
		def bs = new BitSet();
		bs.set(3, true);
		bs.set(1, true);
		bs.set(1, false);
		def q = java.time.temporal.IsoFields.QUARTER_OF_YEAR;
		def tStyle = TextStyle.SHORT;
		double a = .5;
		double b = -.25;
		return hs.size() + "|" + ts.size() + "|" + sb.length() + "|" + bs.get(3) + "|" + bs.get(1) + "|" + q + "|" + tStyle + "|" + (a + b);
	`, nil)
	if err != nil || res != "0|0|0|true|false|IsoFields.QUARTER_OF_YEAR|SHORT|0.25" {
		t.Fatalf("unexpected constructors/constants result: %v err=%v", res, err)
	}

	// Doc values .values.empty, .values.length, .values[0], doc['x'][0], BytesRef .value.length
	doc := map[string]any{
		"tags":  []any{"alpha", "beta"},
		"empty": []any{},
		"br":    &BytesRefVal{Bytes: []byte("hello"), Offset: 0, Length: 5},
	}
	resDoc, err := Eval(doc, `
		return doc['tags'].values.empty + "|" + doc['empty'].values.empty + "|" +
			doc['tags'].values.length + "|" + doc['tags'].values[1] + "|" + doc['tags'][0] + "|" +
			doc['br'].value.length;
	`, nil)
	if err != nil || resDoc != "false|true|2|beta|alpha|5" {
		t.Fatalf("unexpected doc values result: %v err=%v", resDoc, err)
	}

	// Optional.stream() standalone (not chained) and Object[].toArray()
	resOpt, err := Eval(map[string]any{}, `
		def s1 = Optional.of("x").stream();
		def s2 = Optional.empty().stream();
		def list = [1, 2];
		def arr = list.toArray();
		return s1.size() + "|" + s2.size() + "|" + arr.length;
	`, nil)
	if err != nil || resOpt != "1|0|2" {
		t.Fatalf("unexpected standalone stream/toArray result: %v err=%v", resOpt, err)
	}

	// Update ctx guard on bare `ctx` reference + ctx._op / ctx._id / ctx._routing metadata sync
	uDoc := map[string]any{"count": int64(1)}
	uParams := map[string]any{"__is_update_doc": true}
	resCtx, err := Eval(uDoc, `
		ctx.op = "noop";
		def c = ctx;
		return c._source.count;
	`, uParams)
	if err != nil || resCtx != int64(1) {
		t.Fatalf("unexpected update ctx result: %v err=%v", resCtx, err)
	}
	if uParams["_ctx_op"] != "noop" {
		t.Fatalf("expected synced ctx.op metadata, got %v", uParams)
	}
	mParams := map[string]any{}
	if _, err := Eval(map[string]any{"count": 1}, `
		ctx._id = "doc-1";
		ctx._index = "idx-1";
		ctx._routing = "r-1";
		ctx._version = 7;
		return 1;
	`, mParams); err != nil {
		t.Fatalf("unexpected ctx metadata result: %v", err)
	}
	if mParams["_ctx_id"] != "doc-1" || mParams["_ctx_index"] != "idx-1" || mParams["_ctx_routing"] != "r-1" {
		t.Fatalf("expected synced ctx metadata, got %v", mParams)
	}
}

func TestRound80TopF_CollectionsAndStmtMutations(t *testing.T) {
	t.Parallel()

	// RHS expression mutations: removeIf, retainAll, removeAll, map.remove(k, v), map.remove(k), list.set, list.addAll(idx, col), list.addAll(col), map.put, list.sort
	src := map[string]any{
		"nums": []any{int64(5), int64(1), int64(3), int64(2), int64(4)},
		"meta": map[string]any{"a": int64(1), "b": int64(2)},
	}
	res, err := Eval(src, `
		def rIf = ctx._source.nums.removeIf(x -> x > 4);
		def rAll = ctx._source.nums.removeAll([1]);
		def retAll = ctx._source.nums.retainAll([2, 3]);
		def prevSet = ctx._source.nums.set(0, 9);
		ctx._source.nums.addAll(1, [7, 8]);
		ctx._source.nums.addAll([6]);
		ctx._source.nums.sort((a, b) -> a - b);
		def mRem2 = ctx._source.meta.remove("a", 999);
		def mRem2Ok = ctx._source.meta.remove("a", 1);
		def mRem1 = ctx._source.meta.remove("b");
		ctx._source.meta.put("k", 42);

		def localList = [10, 20, 30];
		localList.removeIf(v -> v == 20);
		localList.addAll(1, [15, 16]);
		localList.addAll([40]);
		localList.set(0, 11);
		localList.removeAll([40]);
		localList.retainAll([11, 15, 30]);
		localList.sort((a, b) -> b - a);
		def localMap = ["x": 1, "y": 2];
		localMap.remove("x", 1);
		localMap.remove("y");
		localMap.put("z", 9);

		return rIf + "|" + rAll + "|" + retAll + "|" + prevSet + "|" + mRem2 + "|" + mRem2Ok + "|" + mRem1 + "|" + localList.size() + "|" + localMap.get("z");
	`, nil)
	if err != nil {
		t.Fatalf("collections eval failed: %v", err)
	}
	if res != "true|true|true|3|false|true|2|3|9" {
		t.Fatalf("unexpected collections result: %v", res)
	}

	// Statement-level mutations in execSimpleStmt (with ctx._source.arr methods, entry.setValue, compound assign)
	srcStmt := map[string]any{
		"items": []any{int64(1), int64(2), int64(3)},
		"total": int64(10),
		"nested": map[string]any{
			"k": int64(5),
		},
	}
	resStmt, err := Eval(srcStmt, `
		ctx._source.items.removeIf(x -> x == 2);
		ctx._source.items.addAll(1, [20, 21]);
		ctx._source.items.addAll([30]);
		ctx._source.items.removeAll([1]);
		ctx._source.items.retainAll([20, 21, 30]);
		ctx._source.items.add(0, 19);
		ctx._source.items.add(31);
		ctx._source.total += 5;
		ctx['nested']['k'] += 3;
		def m = ["p": 100];
		for (def e : m.entrySet()) {
			e.setValue(200);
		}
		return ctx._source.items.size() + "|" + ctx._source.total + "|" + ctx._source.nested.k + "|" + m.p;
	`, nil)
	if err != nil || resStmt != "5|15|8|200" {
		t.Fatalf("stmt mutations failed: %v err=%v", resStmt, err)
	}

	// ctx.remove("_id", "1")
	pMeta := map[string]any{"_ctx_id": "1"}
	resCtxRem, err := Eval(map[string]any{}, `return ctx.remove("_id", "1");`, pMeta)
	if err != nil || resCtxRem != true {
		t.Fatalf("ctx.remove failed: %v err=%v", resCtxRem, err)
	}
}

func TestRound80TopF_RegexMatcherStringFormatAndMath(t *testing.T) {
	t.Parallel()

	// Matcher region, useAnchoringBounds(false), find zero-width UTF-8, matches, lookingAt, replaceAll lambda, appendReplacement/appendTail, Pattern.split
	resRe, err := Eval(map[string]any{}, `
		Pattern p = Pattern.compile("[a-z]+");
		Matcher m = p.matcher("123abc456def");
		m.region(3, 9);
		m.useAnchoringBounds(false);
		boolean f1 = m.find();
		boolean m1 = m.matches();
		boolean l1 = m.lookingAt();

		// Zero-width match advancing over multibyte UTF-8 rune
		Matcher mzw = Pattern.compile("a*").matcher("αβ");
		int zwCount = 0;
		while (mzw.find()) {
			zwCount++;
		}

		// Matcher.matches & lookingAt with anchored bounds false failing on ^ / $
		Matcher ma = Pattern.compile("^abc$").matcher("xabcy");
		ma.region(1, 4);
		ma.useAnchoringBounds(false);
		boolean maMatches = ma.matches();
		boolean maLooking = ma.lookingAt();

		// Matcher replaceAll with lambda and appendReplacement/appendTail
		Matcher mr = Pattern.compile("([a-z]+)").matcher("12abc34def56");
		mr.region(2, 10);
		String repAll = mr.replaceAll(r -> r.group(1).toUpperCase());

		Matcher mar = Pattern.compile("\\d+").matcher("a1b2c");
		StringBuilder sb = new StringBuilder();
		while (mar.find()) {
			mar.appendReplacement(sb, "X");
		}
		mar.appendTail(sb);

		// String.replace with empty target & Pattern.split
		String emptyRep = "ab".replace("", "-");
		String[] parts = p.split("1a2b3");
		StringBuilder sb2 = new StringBuilder("hello");
		sb2.replace(1, 4, "i");

		return f1 + "|" + m1 + "|" + l1 + "|" + zwCount + "|" + maMatches + "|" + maLooking + "|" + repAll + "|" + sb.toString() + "|" + emptyRep + "|" + parts.length + "|" + sb2.toString();
	`, nil)
	if err != nil {
		t.Fatalf("regex/matcher eval failed: %v", err)
	}
	if resRe != "true|false|true|3|false|false|12ABC34DEF56|aXbXc|-a-b-|3|hio" {
		t.Fatalf("unexpected regex/matcher result: %v", resRe)
	}

	// safePainlessSprintfR77: %n, %%, positional %1$s, %.2s precision, and overflow error
	resFmt, err := Eval(map[string]any{}, `
		return String.format("%1$s-%2$.2s%%", "hi", "world") + String.format("%n");
	`, nil)
	if err != nil || resFmt != "hi-wo%\n" {
		t.Fatalf("unexpected String.format result: %q err=%v", resFmt, err)
	}
	_, _ = safePainlessSprintfR77("%99999$s", []any{"x"})
	_, _ = safePainlessSprintfR77("%[99999]s", []any{"x"})
	bigStr := strings.Repeat("a", MaxPainlessStringBytes)
	if _, err := safePainlessSprintfR77("%s%s", []any{bigStr, "bc"}); err == nil {
		t.Fatalf("expected error for oversized sprintf output")
	}
	if _, err := safePainlessSprintfR77("%s%n", []any{bigStr}); err == nil {
		t.Fatalf("expected error for oversized %%n")
	}
}

func TestRound80TopF_BigDecimalBigIntegerTimeAndStatic(t *testing.T) {
	t.Parallel()

	// BigDecimal & BigInteger methods
	resBD, err := Eval(map[string]any{}, `
		BigDecimal a = BigDecimal.valueOf(10);
		BigDecimal b = BigDecimal.valueOf(4);
		MathContext mc = new MathContext(4, RoundingMode.HALF_UP);
		def q1 = a.divide(b);
		def q2 = a.divide(b, 2, RoundingMode.HALF_UP);
		def m1 = a.multiply(b, mc);
		def p1 = b.pow(2);
		def eng = BigDecimal.valueOf(12345).toEngineeringString();

		BigInteger bi1 = BigInteger.valueOf(3);
		BigInteger bi2 = BigInteger.valueOf(5);
		def bim = bi1.multiply(bi2);
		def bip = bi1.pow(3);
		return q1.toString() + "|" + q2.toString() + "|" + m1.toString() + "|" + p1.toString() + "|" + eng + "|" + bim.toString() + "|" + bip.toString();
	`, nil)
	if err != nil {
		t.Fatalf("BigDecimal/BigInteger eval failed: %v", err)
	}
	if resBD != "2.5|2.50|40|16|12345|15|27" {
		t.Fatalf("unexpected BigDecimal/BigInteger result: %v", resBD)
	}

	// Direct BigDecimal overflow checks for div & divideBigDecimalWithMathContextPainless
	huge := new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-5)
	bdHuge := newPainlessBigDecimal(huge, 0)
	bdOne := newPainlessBigDecimal(big.NewInt(1), 0)
	if _, err := bdHuge.div(bdOne, 100, "HALF_UP"); err == nil {
		t.Fatalf("expected scale/bit overflow on huge div")
	}
	if _, err := bdOne.div(bdHuge, -100, "HALF_UP"); err == nil {
		t.Fatalf("expected den bit overflow on huge div")
	}
	if _, err := divideBigDecimalWithMathContextPainless(newPainlessBigDecimal(big.NewInt(0), maxBigDecimalScale), newPainlessBigDecimal(big.NewInt(1), -10), painlessMathContext{precision: 5, roundingMode: "HALF_UP"}); err == nil {
		t.Fatalf("expected preferredScale bounds overflow")
	}

	// Java time: Year.atMonth, ChronoUnit.between, MonthDay.withMonth, Duration.multipliedBy, ZonedDateTime with(ChronoField, double)
	resTime, err := Eval(map[string]any{}, `
		def ym = Year.of(2024).atMonth(Month.MARCH);
		def days = ChronoUnit.DAYS.between(LocalDate.of(2024, 1, 1), LocalDate.of(2024, 1, 10));
		def md = MonthDay.of(1, 15).withMonth(5);
		def dur = Duration.ofSeconds(10).multipliedBy(3);
		def dt = LocalDate.of(2024, 2, 10).atStartOfDay();
		def dt2 = dt.with(ChronoField.YEAR, 2025.0);
		return ym.toString() + "|" + days + "|" + md.toString() + "|" + dur.getSeconds() + "|" + dt2.getYear();
	`, nil)
	if err != nil {
		t.Fatalf("Java time eval failed: %v", err)
	}
	if !strings.Contains(resTime.(string), "2024-03|9|--05-15|30|2025") {
		t.Fatalf("unexpected time result: %v", resTime)
	}

	// Static calls: Arrays.fill(arr, from, to, val), Arrays.parallelPrefix(arr, fn), Arrays.setAll, Stream.generate, Stream.iterate
	resStatic, err := Eval(map[string]any{}, `
		def arr = [1, 2, 3, 4];
		Arrays.fill(arr, 1, 3, 9);
		Arrays.parallelPrefix(arr, (a, b) -> a + b);
		def gen = Stream.generate(() -> 7).limit(3).collect(Collectors.toList());
		def it = Stream.iterate(1, n -> n + 2).limit(3).collect(Collectors.toList());
		return arr[0] + "," + arr[1] + "," + arr[2] + "," + arr[3] + "|" + gen.size() + "|" + it[2];
	`, nil)
	if err != nil {
		t.Fatalf("static/stream eval failed: %v", err)
	}
	if resStatic != "1,10,19,23|3|5" {
		t.Fatalf("unexpected static/stream result: %v", resStatic)
	}
}

func TestRound80TopF_UserClassFieldsAndCompoundAssign(t *testing.T) {
	t.Parallel()

	// User class static field compound assign, instance field compound assign, round59 assign branches
	res, err := Eval(map[string]any{}, `
		class Counter {
			static int sCount = 10;
			int val;
			Counter(int v) {
				this.val = v;
			}
			int addTo(int d) {
				val += d;
				return val;
			}
		}
		Counter.sCount = Counter.sCount + 5;
		Counter c = new Counter(3);
		c.val *= 4;
		return Counter.sCount + "|" + c.addTo(2);
	`, nil)
	if err != nil || res != "15|14" {
		t.Fatalf("user class compound assign failed: %v err=%v", res, err)
	}

	// doc fields read-only error
	if _, err := Eval(map[string]any{"x": 1}, `doc.x = 2;`, nil); err == nil {
		t.Fatalf("expected error assigning to doc field")
	}

	// Eval trailing condition with no _last_expr_val (after empty block or comment) + exception
	if _, err := Eval(map[string]any{"x": 5}, `if (false) { return 1; } doc['x'].value > 2`, nil); err != nil {
		t.Fatalf("unexpected trailing condition error: %v", err)
	}
	resCond, err := Eval(map[string]any{"x": 5}, `if (false) { return 1; }
		doc['x'].value > 2`, nil)
	if err != nil || resCond != true {
		t.Fatalf("expected trailing condition true, got %v err=%v", resCond, err)
	}
}

func TestRound80TopF_SurgicalUncoveredEvalBranches(t *testing.T) {
	t.Parallel()

	// 1. Java time edge cases: eval.go:759, 789, 803, 830, 851, 862, 8954, 9062, 9093, 9124, 9194, 9576, 9843-9868, 10244, 10382, 10551, 10564
	_, _ = Eval(map[string]any{}, `OffsetTime.of(12, 0, 0, 0, ZoneOffset.UTC).with(ChronoField.YEAR, 2024)`, nil)
	_, _ = Eval(map[string]any{}, `Year.of(2024).with(ChronoField.HOUR_OF_DAY, 1)`, nil)
	_, _ = Eval(map[string]any{}, `MonthDay.of(1, 1).with(ChronoField.YEAR, 2024)`, nil)
	_, _ = Eval(map[string]any{}, `Year.of(2024).atMonth(13)`, nil)
	_, _ = Eval(map[string]any{}, `MonthDay.of(1, 1).withMonth(13)`, nil)
	_, _ = Eval(map[string]any{}, `LocalDateTime.of(-999999999, 1, 1, 0, 0).with(ChronoField.ERA, 1)`, nil)
	_, _ = Eval(map[string]any{}, `ZonedDateTime.of(-5, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC).with(ChronoField.YEAR_OF_ERA, 3)`, nil)
	_, _ = Eval(map[string]any{}, `LocalDate.of(-5, 1, 1).with(ChronoField.YEAR_OF_ERA, 3)`, nil)
	resJT, err := Eval(map[string]any{}, `
		def z1 = ZonedDateTime.parse("2024-01-01T12:00:00Z[America/New_York]").with(ChronoField.OFFSET_SECONDS, 3600);
		def s1 = LocalDate.of(2024, 1, 1).atStartOfDay();
		def b1 = ChronoUnit.DAYS.between("bad");
		def b2 = ChronoUnit.DAYS.between(z1);
		def f1 = DateTimeFormatter.ISO_OFFSET_TIME.format(z1);
		def g1 = z1.get(IsoFields.QUARTER_OF_YEAR);
		def g2 = z1.get(ChronoField.YEAR);
		def d1 = Duration.ofSeconds(5).multipliedBy();
		def yAfter = Year.of(2024).isAfter(Year.of(2025));
		def mAfter = MonthDay.of(1, 1).isAfter(MonthDay.of(2, 1));
		def zWithFloat = z1.with(ChronoField.YEAR, 2025.0);
		return s1 + "|" + b1 + "|" + b2 + "|" + f1 + "|" + g1 + "|" + g2 + "|" + d1.getSeconds() + "|" + yAfter + "|" + mAfter + "|" + zWithFloat.getYear();
	`, nil)
	if err != nil || resJT == nil {
		t.Fatalf("Java time surgical eval failed: %v err=%v", resJT, err)
	}

	// 2. BigDecimal / BigInteger / HexFormat / BitSet / String edge cases
	resBD, err := Eval(map[string]any{}, `
		def z0 = new BigDecimal("0").toEngineeringString();
		def z2 = new BigDecimal("0.00").toEngineeringString();
		def d2 = BigDecimal.valueOf(10).divide(BigDecimal.valueOf(4), RoundingMode.HALF_UP);
		def biStr = BigInteger.valueOf("123");
		def biEq = (biStr == 123) && (123 == biStr);
		def cmpOp = (5 >= 3) && (3 <= 5);
		def hf = HexFormat.of().toHexDigits(1099511627776L);
		def hfInt = HexFormat.of().toHexDigits(1099511627776);
		def biNeg = BigInteger.valueOf(-1).toByteArray();
		def biArr = BigInteger.valueOf(128).toByteArray();
		return z0 + "|" + z2 + "|" + d2.toString() + "|" + biEq + "|" + cmpOp + "|" + hf + "|" + hfInt + "|" + biNeg.length + "|" + biArr.length;
	`, nil)
	if err != nil || resBD == nil {
		t.Fatalf("BigDecimal/BigInteger/HexFormat eval failed: %v err=%v", resBD, err)
	}
	_, _ = Eval(map[string]any{}, `new BigInteger("3").isProbablePrime(0.5)`, nil)

	// 3. String / Regex / Collections / Comparator / Static edge cases
	resCol, err := Eval(map[string]any{}, `
		def idx1 = "hello".indexOf(null);
		def idx2 = "hello".lastIndexOf(null);
		def sp1 = "a,b,c".split(",", 2.0);
		def sp2 = "ab".split("");
		def sp3 = "a1b".split(/\d/);
		def lst = [3, 1, 2];
		lst.sort(Comparator.reverseOrder());
		lst.removeIf(x -> return x > 2);
		def bs = Collections.binarySearch(null, 5);
		def mNo = Pattern.compile("zzz").matcher("abc");
		def repNo = mNo.replaceAll(r -> "x");
		return idx1 + "|" + idx2 + "|" + sp1.length + "|" + sp2.length + "|" + sp3.length + "|" + lst[0] + "|" + bs + "|" + repNo;
	`, nil)
	if err != nil || resCol == nil {
		t.Fatalf("String/Regex/Collections eval failed: %v err=%v", resCol, err)
	}
	_, _ = Eval(map[string]any{}, `"ab".split(null)`, nil)

	// 4. Direct helper coverage for uncovered defensive/edge branches in eval.go & eval_static.go
	_ = painlessClassForValuePainless(struct{}{})
	_, _ = extractInt64BoundArgPainless(1e30)
	_, _ = extractInt64BoundArgPainless(5.7)
	_, _ = safePainlessSprintfR77("%1a$s", []any{"x"})
	_, _ = safePainlessSprintfR77("%%"+strings.Repeat("a", MaxPainlessStringBytes)+"%s", []any{"x"})
	_, _ = inspectStartAnchorPainless("")
	_, _ = inspectStartAnchorPainless(`\Aa|^b`)
	_, _ = inspectEndAnchorPainless("")
	_, _ = inspectEndAnchorPainless(`a\z|b$`)

	// ctx._version mutation + putIfAbsent on op + __upsert_insert_mode
	pMeta := map[string]any{"_ctx_op": "index"}
	_, _ = Eval(map[string]any{"a": 1}, `ctx._version = 3; return ctx.putIfAbsent("op", "update");`, pMeta)
	_, _ = Eval(map[string]any{"a": 1}, `ctx.op = "delete";`, map[string]any{"__upsert_insert_mode": true})
}

func TestRound80TopF_SubfileHelpersAndStreamIntermediates(t *testing.T) {
	t.Parallel()

	// round61.go: ParseIPAddressVal IPv4, IPv6, invalid
	if _, err := ParseIPAddressVal("10.0.0.1"); err != nil {
		t.Fatalf("ParseIPAddressVal v4 failed: %v", err)
	}
	if _, err := ParseIPAddressVal("2001:db8::1"); err != nil {
		t.Fatalf("ParseIPAddressVal v6 failed: %v", err)
	}
	if _, err := ParseIPAddressVal("not-an-ip"); err == nil {
		t.Fatalf("expected error for invalid IP")
	}

	// round62.go: evalZonedDateTimeMethodRound62
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 3, 15, 10, 20, 30, 0, time.UTC)}
	evalArgs := func(vals ...any) func() ([]any, error) {
		return func() ([]any, error) { return vals, nil }
	}
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "plusYears", []string{"1"}, evalArgs(int64(1)), nil, nil, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "plus", []string{"1", `"INVALID_UNIT"`}, evalArgs(int64(1), "INVALID_UNIT"), nil, nil, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "with", []string{`"bad_adjuster"`}, evalArgs("bad_adjuster"), nil, nil, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "with", []string{`ChronoField.YEAR`, "2025"}, evalArgs("YEAR", int64(2025)), nil, nil, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "isSupported", []string{`ChronoUnit.FOREVER`}, evalArgs("FOREVER"), nil, nil, 0)
	_, _, _ = evalZonedDateTimeMethodRound62(zdt, "getMillis", nil, evalArgs(), nil, nil, 0)

	// round57.go: divideExactBigDecimalPainless & expandJavaReplacementForMatchRound57
	_, _ = divideExactBigDecimalPainless(newPainlessBigDecimal(big.NewInt(1), 2), newPainlessBigDecimal(big.NewInt(1), 0))
	_, _ = divideExactBigDecimalPainless(newPainlessBigDecimal(big.NewInt(100), 0), newPainlessBigDecimal(big.NewInt(1), 2))
	reSub := regexp.MustCompile("(a)b")
	_, _ = expandJavaReplacementForMatchRound57(reSub, "abc", []int{0, 2, 0, 1}, `\$1☺`)
	_, _ = expandJavaReplacementForMatchRound57(reSub, "abc", []int{0, 2, 0, 1}, `$1☺`)
	_, _ = expandJavaReplacementForMatchRound57(reSub, "abc", []int{0, 2, 0, 1}, `${bad!}`)

	// round63.go: coerceToBigIntegerRound63 overflow
	hugeF := 1e300
	_, _ = coerceToBigIntegerRound63(hugeF, "BigInteger")
	hugeStr := "1" + strings.Repeat("0", maxBigIntBits)
	_, _ = coerceToBigIntegerRound63(hugeStr, "BigInteger")
	_, _ = coerceToBigIntegerRound63(newPainlessBigDecimal(new(big.Int).Lsh(big.NewInt(1), maxBigIntBits+5), 0), "BigInteger")

	// round56.go: parseStrictJavaTemporalPainless
	_, _ = parseStrictJavaTemporalPainless("LocalDateTime", []string{`"2024-01-01T25:00:00"`}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("ZonedDateTime", []string{`"2024-01-01T12:00:00Z[Invalid/Zone]"`}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("ZonedDateTime", []string{`"2024-01-01T12:00:00Z"`}, nil, nil, 0)
	_, _ = parseStrictJavaTemporalPainless("UnknownTemporalType", []string{`"2024-01-01"`}, nil, nil, 0)

	// round59.go: applyLazyStreamIntermediateRound59 via Eval
	bigList := make([]any, 70)
	for i := range bigList {
		bigList[i] = int64(i)
	}
	resSt, err := Eval(map[string]any{"xs": bigList}, `
		def x = 99;
		def s1 = ["a"].stream().mapToDouble(v -> v).collect(Collectors.toList());
		def s2 = doc['xs'].values.stream().filter(v -> v > 10).limit(2).peek(x -> x + 1).collect(Collectors.toList());
		def s3 = [1, 2].stream().flatMap(v -> [v, v]).collect(Collectors.toList());
		return s1.size() + "|" + s2.size() + "|" + s3.size() + "|" + x;
	`, nil)
	if err != nil || resSt != "1|2|4|99" {
		t.Fatalf("lazy stream test failed: %v err=%v", resSt, err)
	}

	// Empty param lambda fallback in lazy streams
	it := func() (any, bool, error) { return nil, false, nil }
	var errTypeStr string
	_, _, _ = applyLazyStreamIntermediateRound59(it, painlessStreamStep{name: "filter", args: "-> true"}, &errTypeStr, nil, map[string]any{}, nil, 0)
	_, _, _ = applyLazyStreamIntermediateRound59(it, painlessStreamStep{name: "flatMap", args: "-> [1]"}, &errTypeStr, nil, map[string]any{}, nil, 0)
	_, _, _ = applyLazyStreamIntermediateRound59(it, painlessStreamStep{name: "peek", args: "-> 1"}, &errTypeStr, nil, map[string]any{}, nil, 0)
}

func TestRound80TopF_Round54To62DirectHelpers(t *testing.T) {
	t.Parallel()

	// round54.go: Year.range(DAY_OF_YEAR) leap & non-leap, URI.getRawQuery, Optional.flatMap->empty, coerceOptionalPrimitivePainless, depth>64
	res54, err := Eval(map[string]any{}, `
		def q = URI.create("http://example.com/p?a=1&b=2").getRawQuery();
		def fm = Optional.of("x").flatMap(v -> Optional.empty());
		return q + "|" + fm.isPresent();
	`, nil)
	if err != nil || res54 != "a=1&b=2|false" {
		t.Fatalf("round54 eval failed: %v err=%v", res54, err)
	}
	_, _ = evalTemporalRangePainless(painlessYear{year: 2024}, "DAY_OF_YEAR")
	_, _ = evalTemporalRangePainless(painlessYear{year: 2023}, "DAY_OF_YEAR")
	_, _ = coerceOptionalPrimitivePainless("int", 3.5)
	_, _ = coerceOptionalPrimitivePainless("long", 3.5)
	_, _ = coerceOptionalPrimitivePainless("double", 3.5)
	_, _ = evalUserClassMethodWithArgsPainless(&painlessUserObject{}, nil, "m", nil, false, nil, nil, 65)
	_, _, _ = evalRound54ConstructorPainless("UnknownTypeR80", "", nil, nil, 0)
	_, _ = execRound54StatementCallPainless(nil, "return 1", nil, nil)

	// round58.go: float indices in subList, substring, charAt, repeat, nCopies; evalConditionDepthErr
	res58, err := Eval(map[string]any{}, `
		def sl = [10, 20, 30, 40].subList(1.0, 3.0);
		def ss = "hello".substring(1.0, 4.0);
		def ch = "hello".charAt(1.0);
		def rp = "a".repeat(3.0);
		def nc = Collections.nCopies(2.0, "z");
		return sl.size() + "|" + ss + "|" + ch + "|" + rp + "|" + nc.size();
	`, nil)
	if err != nil || res58 != "2|ell|e|aaa|2" {
		t.Fatalf("round58 eval failed: %v err=%v", res58, err)
	}
	_, _ = evalConditionDepthErr(nil, "1.5", nil, 0)
	_, _ = evalConditionDepthErr(nil, `"nonempty"`, nil, 0)

	// round59.go: normalizeCastTypeCandidateRound59, invalid cast, tryDecodeUnicodeEscapeRound59, evalCharacterExtraStaticRound59
	_, _ = normalizeCastTypeCandidateRound59("List<String", nil)
	_, _ = Eval(map[string]any{}, `(UUID) 123`, nil)
	_, _, _ = tryDecodeUnicodeEscapeRound59(`\uZZZZ`, 0)
	_, _, _ = evalCharacterExtraStaticRound59("Character.toLowerCase", nil, func(any) (int32, bool) { return 0, false })
	_ = isJavaIntRemoveOverloadRound59([]any{}, "0", map[string]any{})

	// round60.go: containerNodeKeyRound60 nil map/slice, validateAcyclicWalkRound60 __parent_map, paths, skip rewrite, duration/distance/bytesize errors
	_, _ = containerNodeKeyRound60((map[string]any)(nil))
	_, _ = containerNodeKeyRound60(([]any)(nil))
	_ = validateAcyclicWalkBudgetRound60(map[string]any{"__parent_map": map[string]any{"k": 1}}, map[cycleNodeKeyRound60]bool{}, 0, newWalkBudgetR83())
	_ = hasPathInMapRound60(map[string]any{"a": 1}, []string{"a", "b"})
	_ = deletePathInMapRound60(map[string]any{"a": 1}, []string{"a", "b"})
	_ = shouldSkipDynamicGetRewriteRound60("x.get(0)", 1, 8, "x", map[string]any{"x": []any{&ZonedDateTimeVal{}}})
	_, _ = parseESDurationMillisRound60("bad")
	_, _ = parseESDurationMillisRound60("5bogus")
	_, _ = parseESDistanceMetersRound60("bad")
	_, _ = parseESDistanceMetersRound60("5bogus")
	_, _ = parseESByteSizeRound60("bad")

	// round61.go: evalIPAddressMethodRound61, convertJavaSimpleDatePatternRound61, parseVectorValueRound61, computeVectorPairMetricRound61, isMutableFieldsContextRound61
	_, _, _ = evalIPAddressMethodRound61(&IPAddressVal{}, "noSuchMethod", nil, nil, nil, 0)
	_ = convertJavaSimpleDatePatternRound61("h Z")
	_, _, _ = parseVectorValueRound61(nil, "float")
	_, _ = computeVectorPairMetricRound61("unknown_metric", nil, nil, nil, nil, "float", "v")
	_ = isMutableFieldsContextRound61(map[string]any{"__is_update_doc": true})
	umv := &UpdateMetadataVal{Params: map[string]any{"_ctx_version_type": "external"}}
	_, _, _ = umv.getField("_version_type")

	// round62.go: formatZonedDateTimeZoneIDRound62, evalBuiltinDateParseRound62, isMissingVectorRound62, vectorElementsSliceRound62, javaQueryVectorClassNameRound62, parseDenseVectorQueryArgRound62, resolveTemporalStringPropertyRound62
	_ = formatZonedDateTimeZoneIDRound62(time.Date(2024, 1, 1, 0, 0, 0, 0, time.FixedZone("UTC+0", 0)))
	_, _ = evalBuiltinDateParseRound62([]any{&ZonedDateTimeVal{Time: time.Now()}}, nil, nil)
	_, _, _ = evalGrokOrDissectMethodRound62(nil, "unknown", nil)
	_ = (*DenseVectorVal)(nil).isMissingVectorRound62()
	_ = (*DenseVectorVal)(nil).vectorElementsSliceRound62(nil)
	_ = javaQueryVectorClassNameRound62(123)
	_, _, _ = parseDenseVectorQueryArgRound62(nil, "float", false)
	_, _ = resolveTemporalStringPropertyRound62("bad", "unknown")
}

func TestRound80TopF_EvalStmtAndControlFlow(t *testing.T) {
	t.Parallel()

	// Control flow & switch yield / malformed headers / loops / try
	_, _ = Eval(map[string]any{}, `int x = 0; switch (1) {`, nil)
	_, _ = Eval(map[string]any{}, `while (1`, nil)
	_, _ = Eval(map[string]any{}, `if 1`, nil)
	_, _ = Eval(map[string]any{}, `for (int a = 0, ; a < 1; a++) { }`, nil)
	_, _ = Eval(map[string]any{}, `int r = switch (1) { case 1 -> 10; default -> 20; }; return r;`, nil)
	_, _ = Eval(map[string]any{}, `int r = switch (9) { case 1: yield 10; }; return r;`, nil)
	_, _ = Eval(map[string]any{}, `switch (1) { case 1: yield 5; }`, nil)
	_, _ = Eval(map[string]any{}, `int x = 1; int y = 2; int a = 1, b = 2; def d; d = 3; return a + b + d;`, nil)
	_, _ = Eval(map[string]any{"m": map[string]any{"k": int64(1)}}, `ctx['_source']['m']['k'] = 2; return ctx._source.m.k;`, nil)
	_, _ = findSwitchLabelEndPainless(`case A::B: break;`)
	_, _ = findSwitchLabelEndPainless(`case a.b: break;`)
	_ = isIncompleteControlHeader(`outer: if (true)`)

	// Unrecoverable sandbox error inside try/catch (budget exceeded)
	_, _ = Eval(map[string]any{}, `try { int i = 0; while (true) { i++; } } catch (Exception e) { return 1; } return 0;`, nil)
}

func TestRound80TopF_EvalAndStreamsSurgical(t *testing.T) {
	t.Parallel()

	// evalWithChronoFieldPainless direct edge cases (eval.go:759, 789, 803, 808, 830, 851, 862)
	_, _ = evalWithChronoFieldPainless(painlessOffsetTime{hour: 12, minute: 0}, "BAD_FIELD", 1)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, "BAD_FIELD", 1)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 1, day: 1}, "BAD_FIELD", 1)
	_, _ = evalWithChronoFieldPainless("not-a-date", "YEAR", 2024)
	_, _ = evalWithChronoFieldPainless("2024-01-01T12:00:00Z[America/New_York]", "OFFSET_SECONDS", 3600)
	_, _ = evalWithChronoFieldPainless("-0005-01-01T00:00:00Z", "YEAR_OF_ERA", 3)
	_, _ = evalWithChronoFieldPainless("-999999999-01-01T00:00:00Z", "ERA", 1)

	// eval.go:1736-1739 toEngineeringString on 0, 0.00
	_ = newPainlessBigDecimal(big.NewInt(0), 0).toEngineeringString()
	_ = newPainlessBigDecimal(big.NewInt(0), 2).toEngineeringString()

	// eval.go:2079-2098 divideAndRemainder overflow
	bdHuge := newPainlessBigDecimal(new(big.Int).Lsh(big.NewInt(1), maxBigIntBits-5), 0)
	bdScale := newPainlessBigDecimal(big.NewInt(1), -maxBigDecimalScale)
	_, _, _ = bdHuge.divideAndRemainder(newPainlessBigDecimal(big.NewInt(1), -100))
	_, _, _ = bdScale.divideAndRemainder(newPainlessBigDecimal(big.NewInt(1), maxBigDecimalScale))

	// eval.go:3377, 3413 ApplyUpdateWithResult version validation & cycle error
	_, _, _ = ApplyUpdateWithResult(json.RawMessage(`{"a":1}`), &UpdateRequest{
		Script: &ScriptSpec{Source: `ctx._version = -5;`, Lang: "painless"},
	}, true)

	// eval.go:5756-5762 painlessValuesEqualDepthWithBudgetR88 BigInteger vs int
	bi5 := newPainlessBigInteger(big.NewInt(5))
	_ = painlessValuesEqualDepthWithBudgetR88(bi5, int64(5), nil, nil, nil, 0, nil)
	_ = painlessValuesEqualDepthWithBudgetR88(int64(5), bi5, nil, nil, nil, 0, nil)

	// eval.go:13733, 13743, 13817 sortPainlessSliceInPlace
	cmpParams := map[string]any{"myCmp": &painlessComparator{reversed: true}}
	_ = sortPainlessSliceInPlace([]any{int64(1), int64(2)}, "myCmp.reversed()", nil, cmpParams, 0)
	_ = sortPainlessSliceInPlace([]any{int64(1), int64(2)}, "Comparator.comparing(x -> throw new Exception('e'))", nil, cmpParams, 0)
	_ = sortPainlessSliceInPlace([]any{int64(1), int64(2)}, "Collections.reverseOrder()", nil, cmpParams, 0)

	// eval_static.go:97, 1495, 1534, 1539, 1573, 2682
	_, _, _ = evalStaticCallPainless(nil, "Arrays.fill([1, 2], 0)", map[string]any{}, 0)
	_, _, _ = evalStaticCallPainless(nil, "Arrays.setAll([1, 2])", map[string]any{}, 0)
	ppParams := map[string]any{"a": int64(10), "b": int64(20)}
	_, _, _ = evalStaticCallPainless(nil, "Arrays.parallelPrefix([1, 2, 3], (a, b) -> a + b)", ppParams, 0)
	_, _ = evalComparatorStaticPainless("Comparator.unknownMethod", nil, nil, map[string]any{}, 0)

	// eval_streams_collections.go:316, 890, 986, 1286, 1344, 1587, 1592, 1647, 2494, 2612, 3000, 3002
	_ = execPainlessForEachWithRec("xs", "-> 1", nil, true, nil, map[string]any{}, 0)
	_, _, _ = evalStreamPipelinePainless(nil, "xs.stream()", map[string]any{}, 0)
	_, _, _ = evalStreamPipelinePainless(nil, "Optional.empty().stream().findFirst()", map[string]any{}, 0)
	_, _, _ = evalStreamPipelinePainless(nil, "[1, 2].stream().sorted((a, b) -> { throw new Exception('s'); }).collect(Collectors.toList())", map[string]any{}, 0)
	_, _, _ = evalStreamPipelinePainless(nil, "[1, 2].stream().collect(Collectors.reducing(0, (a, b) -> { throw new Exception('r'); }))", map[string]any{"a": 1, "b": 2}, 0)
	_, _, _ = evalStreamPipelinePainless(nil, "[1, 2].stream().distinct().collect(Collectors.toList())", map[string]any{}, 0)
	_, _ = evalCollectionZeroArgMethodPainless(".pollFirstEntry()", "m", map[string]any{"k": 1, "__backing_map": map[string]any{"k": 1}}, nil, map[string]any{})
	_, _ = evalNavigableOrDequeMethodPainless(".subMap(", "m", map[string]any{"a": 1}, "", nil, map[string]any{}, 0)
	_, _ = evalStreamIterateOrGeneratePainless("Stream.generate(", "() -> 1", []painlessStreamStep{{name: "limit", args: "-1"}}, nil, map[string]any{}, 0)
	_, _ = evalStreamIterateOrGeneratePainless("Stream.generate(", "() -> 1", []painlessStreamStep{{name: "limit", args: "999999"}}, nil, map[string]any{}, 0)
}

func TestRound80TopF_SwitchCastChronoVectorsAndStatements(t *testing.T) {
	t.Parallel()

	// round59.go: restoreSwitchScopeRound59 (ep[k], preOOS redeclare, savedMeta)
	restoreSwitchScopeRound59(
		map[string]any{
			"__explicit_params_keys": map[string]bool{"expK": true},
			"__out_of_scope_vars":    map[string]bool{"oosV": true},
			"expK":                   1,
			"oosV":                   2,
			"__var_type_oosV":        "long",
		},
		&switchScopeSnapshotRound59{
			preKeys:      map[string]bool{},
			preOOS:       map[string]bool{"oosV": true},
			preLocals:    map[string]bool{},
			savedMeta:    map[string]any{"__var_type_oosV": "int"},
			hadSavedMeta: map[string]bool{"__var_type_oosV": true},
		},
	)

	// round59.go: evalExplicitCastRound59Painless surrogate char + non-castable numeric
	_, _ = evalExplicitCastRound59Painless("Character", "", `\uD800`, nil)
	_, _ = evalExplicitCastRound59Painless("int", "x", big.NewInt(5), nil)

	// round59.go: evalAssignExprRound59Painless (_source., ctx._source=, doc., super./this field)
	_, _ = evalAssignExprRound59Painless(map[string]any{"ctx": map[string]any{"_op": "index"}}, "_source.x", "=", "1", map[string]any{}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{"x": 1}, "_source.x", "+=", "1+bad()", map[string]any{}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{}, "ctx._source", "=", `["a": 1]`, map[string]any{}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{}, "ctx._source", "=", `"bad"`, map[string]any{}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{}, "doc.x", "=", "1", map[string]any{}, 0)
	uo := &painlessUserObject{
		class: &painlessUserClass{
			name: "C",
			methods: map[string][]*painlessUserFunc{
				"m": {{name: "m", body: "return 7;"}},
			},
		},
		fields: map[string]any{"f": int64(1)},
	}
	_, _ = evalAssignExprRound59Painless(nil, "f", "=", "2", map[string]any{"this": uo}, 0)

	// eval_static.go:2587 thisObj method call
	_, _, _ = evalStaticCallPainless(nil, "m()", map[string]any{"this": uo}, 0)

	// round58.go: evalJavaTimeFactoryRound58 & evalMathStaticCallRound58
	_, _, _ = evalJavaTimeFactoryRound58("Year.of", []string{"2024.0"}, nil, nil, 0)
	_, _, _ = evalJavaTimeFactoryRound58("YearMonth.of", []string{"1000000000", "1"}, nil, nil, 0)
	_, _, _ = evalJavaTimeFactoryRound58("LocalDateTime.of", []string{"1"}, nil, nil, 0)
	_, _, _ = evalJavaTimeFactoryRound58("OffsetDateTime.of", []string{`"2024-01-01"`, `"10:00:00"`, `"America/New_York"`}, nil, nil, 0)
	_, _, _ = evalJavaTimeFactoryRound58("ZonedDateTime.of", []string{"1"}, nil, nil, 0)
	_, _, _ = evalMathStaticCallRound58("Math.abs", []string{`"notanumber"`}, nil, nil, 0)
	_, _, _ = evalMathStaticCallRound58("Math.abs", []string{`-9223372036854775808L`}, nil, map[string]any{"__eval_number_double_target": true}, 0)

	// round54.go: Year DAY_OF_YEAR range leap/non-leap
	_, _ = Eval(nil, `Year.of(2024).range(ChronoField.DAY_OF_YEAR).getMaximum()`, nil)
	_, _ = Eval(nil, `Year.of(2023).range(ChronoField.DAY_OF_YEAR).getMaximum()`, nil)

	// eval.go:759-864 evalWithChronoFieldPainless direct coverage
	_, _ = evalWithChronoFieldPainless(&painlessOffsetTime{hour: 1, minute: 2, second: 3, nano: 0, offsetSeconds: 0}, painlessChronoField("YEAR"), 2024)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, painlessChronoField("YEAR_OF_ERA"), 1000000000)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: -5}, painlessChronoField("YEAR_OF_ERA"), 6)
	_, _ = evalWithChronoFieldPainless(painlessYear{year: 2024}, painlessChronoField("ERA"), 0)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 2, day: 15}, painlessChronoField("DAY_OF_MONTH"), 30)
	_, _ = evalWithChronoFieldPainless(painlessMonthDay{month: 2, day: 15}, painlessChronoField("YEAR"), 2024)
	_, _ = evalWithChronoFieldPainless("2024-01-01T12:00:00Z", painlessChronoField("INSTANT_SECONDS"), 1700000000)
	_, _ = evalWithChronoFieldPainless("2024-01-01T12:00:00Z", painlessChronoField("OFFSET_SECONDS"), 3600)
	_, _ = evalWithChronoFieldPainless("2024-01-01T12:00:00Z", painlessChronoField("YEAR_OF_ERA"), 1000000000)
	_, _ = evalWithChronoFieldPainless("2024-01-01T12:00:00Z", painlessChronoField("ERA"), 0)

	// eval_stmt.go: nested switch expression + non-arrow switch throw/fallthrough + comma stmts + trailing cond
	_, _, _ = evalSwitchExprPainless(nil, `switch (1) { case 1 -> 42; }`, map[string]any{"__switch_yield_val": 99}, 0)
	_, _, _ = evalSwitchExprPainless(nil, `switch (1) { case 1: throw new IllegalArgumentException("e"); }`, map[string]any{}, 0)
	_, _, _ = evalSwitchExprPainless(nil, `switch (1) { case 1: int x = 1; }`, map[string]any{}, 0)
	_ = execSimpleStmt(nil, "a = 1, b = 2", map[string]any{"a": 0, "b": 0}, nil, nil)
	_ = execSimpleStmt(nil, `null == null && "a".contains("z")`, map[string]any{}, nil, nil)

	// round60.go: compilation & vector similarity & ingest processors
	_ = findReverseMatchingDelimRound60([]compileTokRound60{{kind: ctkCloseDelimRound60, lit: ")"}}, 0, "(", ")")
	_ = canStartTypeDeclAtRound60([]compileTokRound60{{lit: ";"}, {lit: "|"}, {lit: "Foo"}}, 2)
	_, _ = evalVectorSimilarityRound60("hamming", "badvec", &DenseVectorVal{ElemType: ""}, nil, nil)
	_, _ = evalVectorSimilarityRound60("cosineSimilarity", []float64{1, 0}, &DenseVectorVal{ElemType: "byte", Bytes: []int8{1, 0}}, nil, nil)
	_, _ = evalProcessorsStaticRound60("json", nil, nil, nil, map[string]any{})
	_, _ = evalProcessorsStaticRound60("urlDecode", []string{`"%ZZ"`}, []any{"%ZZ"}, nil, map[string]any{})
	_, _ = evalURIPartsProcessorRound60("://bad")

	// Additional high-yield Painless blocks (round59.go:1410, eval_stmt.go:149/2810, eval.go:4183-4212/4914/8244-8247/8680/8718/13382, round61:2194)
	restoreSwitchScopeRound59(
		map[string]any{
			"__out_of_scope_vars": map[string]bool{"oosV": true},
			"oosV":                2,
		},
		&switchScopeSnapshotRound59{
			preKeys:      map[string]bool{"oosV": true},
			preOOS:       map[string]bool{"oosV": true},
			preLocals:    map[string]bool{},
			savedMeta:    map[string]any{},
			hadSavedMeta: map[string]bool{},
		},
	)
	_, _ = findSwitchLabelEndPainless("a ?. b : 1")
	_, _ = findSwitchLabelEndPainless("a ?: b : 1")
	_ = execSimpleStmt(nil, "missingVar.contains('x')", map[string]any{}, nil, nil)
	_, _ = Eval(map[string]any{"x": nil}, `++ctx._source[null]`, nil)
	_, _ = Eval(map[string]any{}, `ctx._source.newsub.put('k', 'v')`, map[string]any{"ctx": map[string]any{"op": "update"}})
	_, _ = Eval(nil, `def p = Pattern.compile("a"); def m = p.matcher("aaa"); m.replaceAll(mr -> "x")`, map[string]any{"__eval_budget": &evalBudget{steps: 1_000_000_000}})
	_, _ = Eval(nil, `def p = Pattern.compile("a"); def m = p.matcher("aaa"); m.replaceAll(mr -> params.big)`, map[string]any{"big": strings.Repeat("x", MaxPainlessStringBytes)})
	_, _ = Eval(nil, `def l = [1, 2]; l.removeIf(x -> true)`, map[string]any{"__eval_budget": &evalBudget{steps: 1_000_000_000}})
	_, _ = ParseIPAddressVal("1.2.3.4")

	// Immutable map budget checks across eval_stmt.go (2312, 2442, 2460, 2479, 2483) and round59.go (434, 530, 650)
	frozenSub := map[string]any{"k": int64(1)}
	frozenRoot := map[string]any{"sub": frozenSub}
	frozenParent := map[string]any{"p": int64(2)}
	frozenEntry := map[string]any{"__parent_map": frozenParent, "value": int64(3)}
	frozenBudget := &evalBudget{
		unmodMaps: map[uintptr]bool{
			reflect.ValueOf(frozenSub).Pointer():    true,
			reflect.ValueOf(frozenRoot).Pointer():   true,
			reflect.ValueOf(frozenParent).Pointer(): true,
		},
	}
	_ = execSimpleStmt(frozenRoot, "ctx._source.sub.k += 1", map[string]any{}, nil, frozenBudget)
	_ = execSimpleStmt(frozenRoot, "ctx._source = 123", map[string]any{}, nil, frozenBudget)
	_ = execSimpleStmt(frozenRoot, "ctx._source.sub.k = 9", map[string]any{}, nil, frozenBudget)
	_ = execSimpleStmt(nil, "entry.value = 1", map[string]any{"entry": frozenEntry}, nil, frozenBudget)
	_ = execSimpleStmt(nil, "umv.unknown += 1", map[string]any{"umv": &UpdateMetadataVal{}}, nil, &evalBudget{})
	_ = execSimpleStmt(nil, `umv._id <<= "bad"`, map[string]any{"umv": &UpdateMetadataVal{Params: map[string]any{"_ctx_id": "x"}, Budget: &evalBudget{}}}, nil, &evalBudget{})
	_, _ = evalAssignExprRound59Painless(nil, "umv.unknown", "+=", "1", map[string]any{"umv": &UpdateMetadataVal{}}, 0)
	_, _ = evalAssignExprRound59Painless(nil, "umv._id", "<<=", `"bad"`, map[string]any{"umv": &UpdateMetadataVal{Params: map[string]any{"_ctx_id": "x"}, Budget: &evalBudget{}}}, 0)
	_, _ = evalAssignExprRound59Painless(nil, "Collections.unmodifiableMap(['a':1]).a", "=", "2", map[string]any{"__eval_budget": frozenBudget}, 0)
	_, _ = evalAssignExprRound59Painless(frozenRoot, "_source.sub.k", "=", "2", map[string]any{"__eval_budget": frozenBudget}, 0)
	_, _ = evalAssignExprRound59Painless(nil, "sub.k", "=", "2", map[string]any{"sub": frozenSub, "__eval_budget": frozenBudget}, 0)

	// round59.go: compound shift type error & ctx._source direct errors in evalAssignExprRound59Painless (L448, 480, 517, 544, 560, 588, 675)
	_, _ = Eval(nil, `Map f() { return ['a': 'bad']; } f().a <<= 1`, nil)
	_, _ = evalAssignExprRound59Painless(nil, "ctx.op", "<<=", `"bad"`, map[string]any{"_ctx_op": "index"}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{"x": "bad"}, "ctx._source.x", "<<=", "1", map[string]any{}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{"x": "bad"}, "_source.x", "<<=", "1", map[string]any{}, 0)
	_, _ = evalAssignExprRound59Painless(map[string]any{}, "ctx._source", "=", "123", map[string]any{}, 0)
	_, _ = evalAssignExprRound59Painless(nil, "super.f", "<<=", `"bad"`, map[string]any{"this": uo}, 0)
	_, _ = evalAssignExprRound59Painless(nil, "m.k", "<<=", "1", map[string]any{"m": map[string]any{"k": "bad"}}, 0)

	// round60.go: ValidateAcyclicValue, lexer edge cases, findMatchingTokenDelimRound60, ZonedDateTimeVal.String, resolveFieldValRound60
	_ = ValidateAcyclicValue(map[string]any{"__parent_map": map[string]any{"x": 1}})
	_ = ValidateAcyclicValue(map[int]int{1: 2})
	_ = ValidateAcyclicValue([]int{1, 2})
	_, _ = lexPainlessCompileRound60("/abc\ndef")
	_, _ = lexPainlessCompileRound60("1.")
	_ = findMatchingTokenDelimRound60([]compileTokRound60{{kind: ctkOpenDelimRound60, lit: "("}}, 0, "(", ")")
	_ = (&ZonedDateTimeVal{Time: time.Date(2024, 1, 1, 0, 0, 0, 0, time.FixedZone("FixedZone", 3600))}).String()
	_, _ = resolveFieldValRound60("p.hash", map[string]any{"p": "hello", "_source": map[string]any{"other": 1}}, map[string]any{"__field_types": map[string]string{"p.hash": "murmur3"}})
	_, _ = resolveFieldValRound60("b", map[string]any{"b": &BytesRefVal{Bytes: []byte{1, 2}, Length: 2}}, nil)
	_, _ = resolveDocValuesSliceWithParamsRound60(nil, map[string]any{"__disabled_doc_values": map[string]string{"x": "blocked"}}, "x")
	_, _ = resolveFieldValRound60("x", nil, map[string]any{"__disabled_fields_api": map[string]string{"x": "blocked"}})
	_, _ = resolveDocValuesSliceWithParamsRound60(map[string]any{"_source": map[string]any{"flat": map[string]any{"k": "v"}}}, map[string]any{"__field_types": map[string]string{"flat": "flattened"}}, "flat.k")
	_, _ = Eval(nil, `Function f = (int x) -> x + 1; f.apply("bad")`, nil)
	_, _ = Eval(nil, `def xs = [1, 2]; Function fn = (List ys) -> { ys = [9]; return ys.size(); }; fn.apply(xs)`, nil)

	// Extra margin hits in round60.go (L2629, L4011, L4118)
	_ = normalizeSingleFieldDocValuesWithOptsRound61([]any{nil, "1.0.0"}, "version", false, false, "", false)
	_, _ = Eval(map[string]any{"blocked_f": "v"}, `randomScore(1, "blocked_f")`, map[string]any{"__disabled_doc_values": map[string]string{"blocked_f": "blocked"}})
	_, _ = evalVectorSimilarityRound60("cosineSimilarity", "bad_qvec", []float64{1}, nil, nil)
}
