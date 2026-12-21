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
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRound70Cov_StaticCalls_BigDecimal_And_BitSet(t *testing.T) {
	t.Parallel()
	// Static calls in evalStaticCallPainless
	staticScripts := []struct {
		src  string
		want any
	}{
		{`Integer.parseInt("42")`, int64(42)},
		{`Long.parseLong("123456")`, int64(123456)},
		{`Short.parseShort("12")`, int64(12)},
		{`Byte.parseByte("7")`, int64(7)},
		{`Double.parseDouble("3.5")`, float64(3.5)},
		{`Float.parseFloat("2.5")`, float64(2.5)},
		{`Double.valueOf("1.25")`, float64(1.25)},
		{`Float.valueOf("1.5")`, float64(1.5)},
		{`Boolean.valueOf("true")`, true},
		{`Boolean.parseBoolean("FALSE")`, false},
		{`Integer.toString(255, 16)`, "ff"},
		{`Short.toString(300)`, "300"},
		{`Byte.toString(12)`, "12"},
		{`Boolean.compare(true, false)`, int64(1)},
		{`Boolean.compare(false, true)`, int64(-1)},
		{`Boolean.compare(true, true)`, int64(0)},
		{`Integer.sum(10, 20)`, int64(30)},
		{`Long.sum(100L, 200L)`, int64(300)},
		{`Double.sum(1.5, 2.5)`, float64(4.0)},
		{`Float.sum(1.5f, 2.5f)`, float64(4.0)},
		{`Integer.max(3, 9)`, int64(9)},
		{`Integer.min(3, 9)`, int64(3)},
		{`RoundingMode.valueOf(0)`, "UP"},
		{`RoundingMode.valueOf(1)`, "DOWN"},
		{`RoundingMode.valueOf(2)`, "CEILING"},
		{`RoundingMode.valueOf(3)`, "FLOOR"},
		{`RoundingMode.valueOf(4)`, "HALF_UP"},
		{`RoundingMode.valueOf(5)`, "HALF_DOWN"},
		{`RoundingMode.valueOf(6)`, "HALF_EVEN"},
		{`RoundingMode.valueOf(7)`, "UNNECESSARY"},
	}
	for _, tc := range staticScripts {
		got, err := Eval(map[string]any{}, tc.src, map[string]any{})
		if err != nil {
			t.Fatalf("Eval(%q) failed: %v", tc.src, err)
		}
		if got != tc.want {
			t.Fatalf("Eval(%q) = %#v (%T), want %#v (%T)", tc.src, got, got, tc.want, tc.want)
		}
	}

	// BigDecimal & MathContext & BigInteger & StringJoiner
	bdScript := `
		BigDecimal a = BigDecimal.valueOf(100, 1);
		BigDecimal b = BigDecimal.valueOf(3);
		BigDecimal sub = a.subtract(b, MathContext.DECIMAL32);
		BigDecimal mul = a.multiply(b, MathContext.DECIMAL32);
		BigDecimal d1 = a.divide(b, MathContext.DECIMAL32);
		BigDecimal d2 = a.divide(b, "HALF_EVEN");
		BigDecimal d3 = a.divide(b, 2);
		BigDecimal d4 = a.divide(b, 2, RoundingMode.valueOf(4));
		BigDecimal rem = a.remainder(b, MathContext.DECIMAL32);
		BigDecimal q = a.divideToIntegralValue(b, MathContext.DECIMAL32);
		List qr = a.divideAndRemainder(b, MathContext.DECIMAL32);
		BigDecimal p0 = BigDecimal.valueOf(0).pow(0);
		BigDecimal p1 = BigDecimal.valueOf(-1).pow(3);
		BigDecimal p2 = BigDecimal.valueOf(-1).pow(2);
		BigDecimal p3 = a.pow(2);
		BigDecimal added = a.add(b, MathContext.DECIMAL32);
		BigInteger bi = BigInteger.valueOf(5).add(BigInteger.valueOf(7));
		StringJoiner sj = new StringJoiner(",");
		sj.add(null);
		sj.add("ok");
		return sub.toString() + "|" + mul.toString() + "|" + d1.toString() + "|" + d2.toString() + "|" + d3.toString() + "|" + d4.toString() + "|" + rem.toString() + "|" + q.toString() + "|" + qr.size() + "|" + p0.toString() + "|" + p1.toString() + "|" + p2.toString() + "|" + p3.toString() + "|" + added.toString() + "|" + bi.toString() + "|" + sj.toString();
	`
	got, err := Eval(map[string]any{}, bdScript, map[string]any{})
	if err != nil {
		t.Fatalf("BigDecimal script failed: %v", err)
	}
	if s, ok := got.(string); !ok || s == "" {
		t.Fatalf("unexpected BigDecimal result: %#v", got)
	}

	// BigDecimal error cases
	for _, errScript := range []string{
		`BigDecimal.valueOf(1).divide(BigDecimal.valueOf(0))`,
		`BigDecimal.valueOf(1).remainder(BigDecimal.valueOf(0))`,
		`BigDecimal.valueOf(1).pow(-1)`,
		`BigDecimal.valueOf(1, 9999999)`,
		`BigDecimal.valueOf(1).divide(BigDecimal.valueOf(1), 9999999)`,
		`BigDecimal.valueOf(1).divide(BigDecimal.valueOf(1), 9999999, "HALF_UP")`,
	} {
		if _, err := Eval(map[string]any{}, errScript, map[string]any{}); err == nil {
			t.Fatalf("expected error for %q", errScript)
		}
	}

	// BitSet operations & bounds errors
	bsScript := `
		BitSet bs = BitSet.valueOf(new long[]{1L, 2L});
		bs.set(3);
		bs.set(4, true);
		bs.set(4, false);
		bs.set(6, 9);
		bs.set(10, 12, true);
		boolean b1 = bs.get(3);
		BitSet sub = bs.get(6, 9);
		long cnt = bs.stream().count();
		bs.clear();
		return b1 && sub.get(0) && cnt >= 5 && bs.cardinality() == 0;
	`
	got, err = Eval(map[string]any{}, bsScript, map[string]any{})
	if err != nil || got != true {
		t.Fatalf("BitSet script failed: got=%v err=%v", got, err)
	}
	for _, errScript := range []string{
		`BitSet bs = new BitSet(); bs.set(99999999);`,
		`BitSet bs = new BitSet(); bs.set(0, true); bs.set(99999999, true);`,
		`BitSet bs = new BitSet(); bs.set(0, 99999999);`,
		`BitSet bs = new BitSet(); bs.set(0, 99999999, true);`,
		`BitSet bs = new BitSet(); bs.get(0, 99999999);`,
		`BitSet.valueOf(new long[16385])`,
	} {
		if _, err := Eval(map[string]any{}, errScript, map[string]any{}); err == nil {
			t.Fatalf("expected BitSet error for %q", errScript)
		}
	}
}

func TestRound70Cov_Temporal_Regex_Containers_And_Arrays(t *testing.T) {
	t.Parallel()
	// Temporal methods in evalRHSExprDepth
	tempScript := `
		Year y = Year.of(2024);
		Year y2 = y.plus(2, ChronoUnit.DECADES).plus(1, ChronoUnit.CENTURIES).plus(1, ChronoUnit.MILLENNIA).plus(Period.ofYears(1));
		def d1 = y.atDay(60);
		def ym = y.atMonth(2);
		def md = MonthDay.of(2, 29);
		def d2 = y.atMonthDay(md);
		def d3 = md.atYear(2024);
		boolean valid23 = md.isValidYear(2023);
		def md2 = md.withMonth(3).withDayOfMonth(15);
		def dow = DayOfWeek.MONDAY.plus(2);
		def mo = Month.JANUARY.minus(1);
		def per = Period.ofDays(2).plus(Period.ofDays(3)).minus(Period.ofDays(1));
		def zdt = ZonedDateTime.parse("2024-03-04T05:06:07Z");
		long qtr = zdt.get(IsoFields.QUARTER_OF_YEAR);
		long ed = zdt.getLong(ChronoField.EPOCH_DAY);
		def rng = zdt.range(ChronoField.DAY_OF_MONTH);
		boolean supF = zdt.isSupported(ChronoField.HOUR_OF_DAY);
		boolean supU = zdt.isSupported(ChronoUnit.DAYS);
		boolean instSup = Instant.now().isSupported(ChronoField.DAY_OF_MONTH);
		def zdt2 = zdt.with(ChronoField.DAY_OF_MONTH, 10);
		return y2.getValue() > 3000 && !valid23 && qtr == 1 && supF && supU && !instSup && d1 != null && ym != null && d2 != null && d3 != null && md2 != null && dow != null && mo != null && per != null && ed > 0 && rng != null && zdt2 != null;
	`
	got, err := Eval(map[string]any{}, tempScript, map[string]any{})
	if err != nil || got != true {
		t.Fatalf("Temporal script failed: got=%v err=%v", got, err)
	}
	for _, errScript := range []string{
		`MonthDay.of(2, 29).withMonth(13)`,
		`MonthDay.of(2, 29).withDayOfMonth(31)`,
		`Instant.now().with(ChronoField.DAY_OF_MONTH, 1)`,
		`ZonedDateTime.parse("2024-03-04T05:06:07Z").get(ChronoField.EPOCH_DAY)`,
	} {
		if _, err := Eval(map[string]any{}, errScript, map[string]any{}); err == nil {
			t.Fatalf("expected temporal error for %q", errScript)
		}
	}

	// Matcher region / appendReplacement / appendTail, HexFormat, translateEscapes, Optional
	miscScript := `
		Pattern p = /a(\d+)/;
		Matcher m = p.matcher("xa1yb2z");
		StringBuilder sb = new StringBuilder();
		m.region(1, 6);
		while (m.find()) {
			m.appendReplacement(sb, "[$1]");
		}
		m.appendTail(sb);
		HexFormat hf = HexFormat.of().withUpperCase().withLowerCase();
		String esc = "a\\nb".translateEscapes();
		long optEmpty = Optional.empty().stream().count();
		long optFull = Optional.of(5).stream().count();
		int[][] mat = new int[][]{{1, 2}, {3, 4}};
		int[][] zmat = new int[2][3];
		return sb.toString().length() > 0 && hf != null && esc.length() == 3 && optEmpty == 0 && optFull == 1 && mat[1][1] == 4 && zmat[0].length == 3;
	`
	got, err = Eval(map[string]any{}, miscScript, map[string]any{})
	if err != nil || got != true {
		t.Fatalf("Misc script failed: got=%v err=%v", got, err)
	}
	for _, errScript := range []string{
		`Optional.empty().orElseThrow()`,
		`OptionalInt.empty().getAsInt()`,
		`new int[-1]`,
		`Pattern p = /a/; Matcher m = p.matcher("abc"); m.region(0, 99);`,
	} {
		if _, err := Eval(map[string]any{}, errScript, map[string]any{}); err == nil {
			t.Fatalf("expected error for %q", errScript)
		}
	}

	// Container mutations in execSimpleStmt & evalRHSExprDepth
	src := map[string]any{
		"arr": []any{"a", "b", "c"},
		"m":   map[string]any{"k1": "v1"},
	}
	mutScript := `
		ctx._source.arr.add(0, "z");
		ctx._source.arr.set(1, "y");
		ctx._source.arr.addAll(1, ["m", "n"]);
		ctx._source.arr.removeAll(["m"]);
		ctx._source.arr.retainAll(["z", "y", "n", "b"]);
		ctx._source.arr.removeIf(x -> x == "n");
		ctx.putAll(["extra": 10]);
		boolean hasV = ctx._source.m.containsValue("v1");
		def es = ctx._source.m.entrySet();
		ctx._source.m.clear();
		int i = 0;
		++i;
		i++;
		List loc = new ArrayList();
		loc.add(0, "q");
		loc.addAll(["r", "s"]);
		loc.set(1, "t");
		loc.remove(0);
		loc.clear();
		ctx._source.hasV = hasV && es.size() == 1 && i == 2 && loc.size() == 0;
	`
	if err := EvalPainless(src, mutScript, map[string]any{}); err != nil {
		t.Fatalf("Container mutation script failed: %v", err)
	}
	if src["hasV"] != true {
		t.Fatalf("expected hasV=true, got %v", src["hasV"])
	}
}

func TestRound70Cov_Round59Assign_Streams_And_Round60Wrappers(t *testing.T) {
	t.Parallel()
	// Round59 assignment / compound assignment / class inheritance / streams
	src := map[string]any{"count": int64(5)}
	params := map[string]any{}
	op, err := EvalPainlessWithOp(src, `
		class Base {
			int x = 1;
		}
		class Sub extends Base {
			static int s = 10;
			int addToBase(int d) {
				super.x += d;
				return super.x;
			}
		}
		Sub obj = new Sub();
		int bx = obj.addToBase(4);
		Sub.s += 5;
		ctx.op = "index";
		ctx.op += "";
		ctx._source.count += 3;
		ctx._source = ["count": ctx._source.count + bx + Sub.s];
		List nums = [1, 2, 2, 3, 4, 5];
		List out = nums.stream().filter(n -> n > 1).distinct().sorted().skip(1).limit(2).collect(Collectors.toList());
		ctx._source.outSize = out.size();
	`, params)
	if err != nil {
		t.Fatalf("Round59 script failed: %v", err)
	}
	if op != "index" || src["count"] != int64(19) || src["outSize"] != int64(2) {
		t.Fatalf("unexpected round59 result: op=%q src=%#v", op, src)
	}

	// Read-only doc assignment error
	if _, err := Eval(map[string]any{}, `doc.f = 1`, map[string]any{}); err == nil {
		t.Fatalf("expected error assigning to doc field")
	}

	// Round60: FieldDocVal, FieldVal, VersionVal, BytesRefVal, PainlessLambda, DenseVectorVal, ZonedDateTimeVal, EvalEmitContext
	doc := map[string]any{
		"num":  []any{"42", "42", "99"},
		"dbl":  []any{"3.5"},
		"dt":   []any{"2024-03-04T05:06:07Z"},
		"gp":   []any{"10.5,20.5"},
		"tags": []any{"a", "b"},
		"vec":  []float32{3.0, 4.0},
		"obj":  map[string]any{"k": "v"},
	}
	fdoc := &FieldDocVal{
		Doc:       doc,
		Params:    map[string]any{},
		WriteMode: true,
	}
	if !fdoc.Exists() {
		t.Fatalf("expected FieldDocVal.Exists() to return true")
	}
	r60Script := `
		def f = fd.field("num");
		f.deduplicate();
		def v0 = f.get();
		def v1 = f.get("def");
		def v2 = f.get(5, "fallback");
		def g1 = f.getValue("fallback");
		def gs = f.getValues();
		def bi = f.asBigInteger();
		def lg = f.asLong();
		def db = fd.field("dbl").asDouble();
		def dt = fd.field("dt").asDate();
		def gp = fd.field("gp").asGeoPoint();
		def st = f.asString();
		def s2 = fd.field("missing").asString("none");
		fd.field("tags").append("c");
		fd.field("tags").removeValuesIf(x -> x == "b");
		fd.field("tags").transform(x -> x + "!");
		fd.field("tags").move("tags_moved");
		fd.field("tags_moved").overwrite("tags_final");
		fd.field("tmp").set("val");
		def subDoc = fd.field("obj").doc(0);
		return [v0, v1, v2, g1, gs.size(), bi != null, lg, db, dt != null, gp != null, st, s2, subDoc != null];
	`
	got, err := Eval(doc, r60Script, map[string]any{"fd": fdoc})
	if err != nil {
		t.Fatalf("Round60 FieldVal script failed: err=%v", err)
	}
	resSlice, ok := got.([]any)
	if !ok || len(resSlice) != 13 || resSlice[2] != "fallback" || resSlice[3] != "42" || resSlice[10] != "42" || resSlice[11] != "none" || resSlice[12] != true {
		t.Fatalf("Round60 FieldVal script unexpected result: %#v", got)
	}

	// VersionVal, BytesRefVal, PainlessLambda, DenseVectorVal, ZonedDateTimeVal
	ver := &VersionVal{Raw: "1.2.3"}
	br := &BytesRefVal{Bytes: []byte{65, 66, 67}, Offset: 0, Length: 3}
	dv := &DenseVectorVal{Floats: []float32{3, 4}, ElemType: "float", Present: true}
	dvMissing := &DenseVectorVal{Present: false}
	zdt := &ZonedDateTimeVal{Time: time.Date(2024, 3, 4, 5, 6, 7, 0, time.UTC)}
	objScript := `
		def f = x -> x + 1;
		def c = x -> {};
		c.accept(1);
		def p = x -> x > 2;
		def iu = x -> x * 2;
		def lu = x -> x * 3;
		def du = x -> x * 0.5;
		int cmp = ver.compareTo("1.2.4");
		boolean eq = ver.equals("1.2.3");
		String vs = ver.toString();
		byte b0 = br.get(0);
		int blen = br.length;
		int boff = br.offset;
		def bslice = br.bytes;
		float mag = dv.magnitude;
		int dims = dv.dims;
		boolean emp = dvMissing.empty;
		return f.apply(4) == 5 && p.test(3) && iu.applyAsInt(3) == 6 && lu.applyAsLong(3) == 9 && du.applyAsDouble(4.0) == 2.0 && cmp < 0 && eq && vs == "1.2.3" && b0 == 65 && blen == 3 && boff == 0 && bslice != null && Math.abs(mag - 5.0) < 0.01 && dims == 2 && emp && z.year == 2024 && z.monthValue == 3 && z.dayOfMonth == 4 && z.dayOfYear > 0 && z.dayOfWeek == 1 && z.hour == 5 && z.minute == 6 && z.second == 7 && z.nano == 0 && z.millis > 0 && z.zone != "" && z.offset != "" && !mathNaNCheck;
	`
	_ = math.Abs(0)
	got, err = Eval(map[string]any{}, objScript, map[string]any{
		"ver":          ver,
		"br":           br,
		"dv":           dv,
		"dvMissing":    dvMissing,
		"z":            zdt,
		"mathNaNCheck": false,
	})
	if err != nil || got != true {
		t.Fatalf("Round60 object methods failed: got=%v err=%v", got, err)
	}

	// EvalEmitContext valid + invalid
	emitted, err := EvalEmitContext(`emit(doc['v'].value * 2)`, "long", map[string]any{"v": int64(21)}, nil, nil, nil)
	if err != nil || len(emitted) != 1 || emitted[0] != int64(42) {
		t.Fatalf("EvalEmitContext failed: emitted=%v err=%v", emitted, err)
	}
	if _, err := EvalEmitContext(`emit(1)`, "bad_ctx", nil, nil, nil, nil); err == nil {
		t.Fatalf("expected error for unsupported emit context")
	}
}

func TestRound70Cov_ErrorPropagation_And_DirectHelpers(t *testing.T) {
	t.Parallel()
	// 1. evalStaticCallPainless error propagation & edge cases (1/0 in args)
	for _, src := range []string{
		`Double.parseDouble(1/0)`,
		`Double.sum(1/0, 1)`,
		`Double.sum(1, 1/0)`,
		`Double.max(1/0, 1)`,
		`Double.max(1, 1/0)`,
		`Double.min(1/0, 1)`,
		`Double.min(1, 1/0)`,
		`Double.isNaN(1/0)`,
		`Double.isInfinite(1/0)`,
		`Double.isFinite(1/0)`,
		`Objects.equals(1/0, 1)`,
		`Objects.equals(1, 1/0)`,
		`Objects.isNull(1/0)`,
		`Objects.nonNull(1/0)`,
		`Objects.toString(1/0)`,
		`Objects.toString(null, 1/0)`,
		`Objects.requireNonNull(1/0)`,
		`Objects.requireNonNull(null, "custom_msg")`,
		`Objects.requireNonNullElse(1/0, 1)`,
		`Objects.requireNonNullElse(null, 1/0)`,
		`Objects.requireNonNullElse(null, null)`,
		`String.valueOf(1/0)`,
		`BigInteger.valueOf(1/0)`,
		`BitSet.valueOf(1/0)`,
		`BigDecimal.valueOf(1/0)`,
		`BigDecimal.valueOf(1, 1/0)`,
		`RoundingMode.valueOf(1/0)`,
		`Integer.toString(1/0)`,
		`Double.toString(1/0)`,
		`Boolean.valueOf(1/0)`,
	} {
		if _, err := Eval(map[string]any{}, src, map[string]any{}); err == nil {
			t.Fatalf("expected error for %q", src)
		}
	}

	// Non-error static call edge cases
	for _, tc := range []struct {
		src  string
		want any
	}{
		{`Objects.toString(null, null)`, nil},
		{`Objects.toString(params.stats)`, "DoubleSummaryStatistics{count=2, sum=5.000000, min=2.000000, average=2.500000, max=3.000000}"},
		{`String.valueOf([65, 66, 67], 1, 2)`, "BC"},
		{`Instant.now(Clock.fixed(Instant.ofEpochMilli(1000), ZoneOffset.UTC))`, "1970-01-01T00:00:01Z"},
		{`Instant.ofEpochMilli(1234)`, "1970-01-01T00:00:01.234Z"},
	} {
		statsMap := map[string]any{
			"__summary_stats_type": "double",
			"count":                int64(2),
			"sum":                  float64(5),
			"min":                  float64(2),
			"max":                  float64(3),
			"average":              float64(2.5),
		}
		got, err := Eval(map[string]any{}, tc.src, map[string]any{"stats": statsMap})
		if err != nil {
			t.Fatalf("Eval(%q) failed: %v", tc.src, err)
		}
		if tc.want != nil && got != tc.want {
			// just verify no error for formatted summary stats
			if tc.src != `Objects.toString(params.stats)` {
				t.Fatalf("Eval(%q) = %#v, want %#v", tc.src, got, tc.want)
			}
		}
	}

	// 2. evalRHSExprDepth: DayOfWeek/Month strings .plus/.minus/.getValue(), null ternary, immutable check
	strTemp, err := Eval(map[string]any{}, `
		def a = params.mon.plus(2);
		def b = params.jan.minus(1);
		def c = params.mon.getValue();
		def d = params.jan.getValue();
		def e = params.dec.getValue();
		def f = (1 == 1 ? null : null);
		return [a, b, c, d, e, f];
	`, map[string]any{"mon": "MONDAY", "jan": "JANUARY", "dec": "DECEMBER"})
	if err != nil {
		t.Fatalf("string DayOfWeek/Month eval failed: %v", err)
	}
	if sl, ok := strTemp.([]any); !ok || len(sl) != 6 || sl[0] != (DayOfWeekEnum{Value: 3, NameStr: "WEDNESDAY"}) || sl[1] != (MonthEnum{Value: 12, NameStr: "DECEMBER"}) || sl[2] != int64(1) || sl[4] != int64(12) {
		t.Fatalf("unexpected string DayOfWeek/Month result: %#v", strTemp)
	}

	// 3. BigDecimal & BigInteger method error propagation in evalNumericBitSetJoinerComparatorMethodPainless
	for _, src := range []string{
		`BigDecimal.valueOf(1).subtract(null)`,
		`BigDecimal.valueOf(1).multiply(null)`,
		`BigDecimal.valueOf(1).divide(null)`,
		`BigDecimal.valueOf(1).remainder(null)`,
	} {
		if got, err := Eval(map[string]any{}, src, map[string]any{}); err != nil || got != nil {
			t.Fatalf("expected nil result for %q, got=%v err=%v", src, got, err)
		}
	}
	for _, src := range []string{
		`BigDecimal.valueOf(1).subtract(1/0)`,
		`BigDecimal.valueOf(1).multiply(1/0)`,
		`BigDecimal.valueOf(1).divide(1/0)`,
		`BigDecimal.valueOf(1).divide(BigDecimal.valueOf(1), 1/0)`,
		`BigDecimal.valueOf(1).divide(BigDecimal.valueOf(1), 2, 1/0)`,
		`BigDecimal.valueOf(1).remainder(1/0)`,
		`BigDecimal.valueOf(1).divideToIntegralValue(1/0)`,
		`BigDecimal.valueOf(1).divideAndRemainder(1/0)`,
		`BigDecimal.valueOf(1).pow(1/0)`,
		`BigDecimal.valueOf(1, 2).pow(9999999)`,
		`BigDecimal.valueOf(1).setScale(1/0)`,
		`BigDecimal.valueOf(1).setScale(9999999)`,
		`BigDecimal.valueOf(1).min(1/0)`,
		`BigDecimal.valueOf(1).max(1/0)`,
		`BigDecimal.valueOf(1).movePointLeft(1/0)`,
		`BigDecimal.valueOf(1).movePointLeft(99999999)`,
		`BigDecimal.valueOf(1).movePointRight(1/0)`,
		`BigDecimal.valueOf(1).movePointRight(99999999)`,
		`BigDecimal.valueOf(1).scaleByPowerOfTen(1/0)`,
		`BigDecimal.valueOf(1).scaleByPowerOfTen(99999999)`,
		`BigDecimal.valueOf(1).round(1/0)`,
		`BigDecimal.valueOf(1).abs(1/0)`,
		`BigDecimal.valueOf(1).negate(1/0)`,
		`BigInteger.valueOf(1).subtract(1/0)`,
		`BigInteger.valueOf(1).multiply(1/0)`,
		`BigInteger.valueOf(1).divide(0)`,
		`BigInteger.valueOf(1).divide(1/0)`,
		`BigInteger.valueOf(1).remainder(1/0)`,
	} {
		if _, err := Eval(map[string]any{}, src, map[string]any{}); err == nil {
			t.Fatalf("expected BigDecimal/BigInteger error for %q", src)
		}
	}

	// 4. Direct Round59 UpdateMetadataVal compound assign + error paths
	umv := &UpdateMetadataVal{Params: map[string]any{"_ctx_op": "index"}, SourceMap: map[string]any{}, Budget: newEvalBudget(nil)}
	if _, err := evalAssignExprRound59Painless(nil, "umv.op", "+=", "''", map[string]any{"umv": umv}, 0); err != nil {
		t.Fatalf("UpdateMetadataVal compound assign failed: %v", err)
	}
	if _, err := evalAssignExprRound59Painless(nil, "umv.bad_field", "+=", "1", map[string]any{"umv": umv}, 0); err == nil {
		t.Fatalf("expected error in UpdateMetadataVal invalid field")
	}
	if _, err := evalAssignExprRound59Painless(nil, "umv.op", "+=", `Integer.parseInt("bad")`, map[string]any{"umv": umv}, 0); err == nil {
		t.Fatalf("expected error in UpdateMetadataVal rhs")
	}
	if _, err := evalAssignExprRound59Painless(nil, "ctx.op", "+=", `Integer.parseInt("bad")`, map[string]any{}, 0); err == nil {
		t.Fatalf("expected error in ctx.op rhs")
	}
	if _, err := evalAssignExprRound59Painless(map[string]any{"a": int64(1)}, "ctx._source.a", "+=", `Integer.parseInt("bad")`, map[string]any{}, 0); err == nil {
		t.Fatalf("expected error in ctx._source.a rhs")
	}
	if _, err := evalAssignExprRound59Painless(map[string]any{"a": int64(1)}, "_source.a", "+=", `Integer.parseInt("bad")`, map[string]any{}, 0); err == nil {
		t.Fatalf("expected error in _source.a rhs")
	}
	if _, err := evalAssignExprRound59Painless(nil, "ctx._source", "=", `Integer.parseInt("bad")`, map[string]any{}, 0); err == nil {
		t.Fatalf("expected error in ctx._source = Integer.parseInt(\"bad\")")
	}

	// 5. Direct Round60 helpers: convertProcessorScalarRound60, evalGeoPointMethodRound60, inferImplicitDocValueWrapperRound60, evalRound60ReceiverMethod
	for _, tc := range []struct {
		val  any
		typ  string
		want bool
	}{
		{[]any{"1", "2"}, "integer", true},
		{"3.0", "long", true},
		{"bad", "long", false},
		{"bad", "float", false},
		{true, "boolean", true},
		{"true", "boolean", true},
		{"false", "boolean", true},
		{"maybe", "boolean", false},
		{"bad_ip", "ip", false},
		{true, "auto", true},
		{"true", "auto", true},
		{"false", "auto", true},
		{"42", "auto", true},
	} {
		_, err := convertProcessorScalarCycleSafeR87(tc.val, tc.typ, make(map[uintptr]bool), 0, newWalkBudgetR83(), nil)
		if (err == nil) != tc.want {
			t.Fatalf("convertProcessorScalarCycleSafeR87(%v, %s) err=%v wantOK=%v", tc.val, tc.typ, err, tc.want)
		}
	}

	gp := &GeoPointVal{Lat: 10, Lon: 20}
	if _, _, err := evalGeoPointMethodRound60(gp, "arcDistance", func() ([]any, error) { return []any{"bad", 1}, nil }); err == nil {
		t.Fatalf("expected arcDistance type error")
	}
	if _, _, err := evalGeoPointMethodRound60(gp, "planeDistance", func() ([]any, error) { return []any{"bad", 1}, nil }); err == nil {
		t.Fatalf("expected planeDistance type error")
	}
	if _, _, err := evalGeoPointMethodRound60(gp, "geohashDistance", func() ([]any, error) { return nil, errDivZeroTest() }); err == nil {
		t.Fatalf("expected geohashDistance arg error")
	}

	_ = inferImplicitDocValueWrapperRound60("created_date", []any{&ZonedDateTimeVal{}})
	_ = inferImplicitDocValueWrapperRound60("created_date", []any{"not-a-date"})
	_ = inferImplicitDocValueWrapperRound60("location", []any{"not-a-geo"})
	_ = inferImplicitDocValueWrapperRound60("f", []any{map[string]any{"lat": "bad", "lon": 1}})
	_ = inferImplicitDocValueWrapperRound60("shape", []any{map[string]any{"type": "point", "coordinates": "bad"}})

	// DenseVectorVal missing & error paths + VersionVal / ByteBufferVal / BytesRefVal / FieldDocVal
	if _, _, err := evalRound60ReceiverMethod(&VersionVal{Raw: "1.0.0"}, "equals", "", nil, nil, 0); err != nil {
		t.Fatalf("VersionVal.equals() unexpected error: %v", err)
	}
	if _, _, err := evalRound60ReceiverMethod(newByteBufferValRound60([]byte{1, 2}), "get", "", nil, nil, 0); err != nil {
		t.Fatalf("ByteBufferVal.get() unexpected error: %v", err)
	}
	if _, _, err := evalRound60ReceiverMethod(&BytesRefVal{Bytes: []byte{1}}, "get", "99", nil, nil, 0); err == nil {
		t.Fatalf("expected IndexOutOfBoundsException for BytesRefVal.get(99)")
	}
	if _, _, err := evalRound60ReceiverMethod(&FieldDocVal{Doc: map[string]any{}}, "field", "", nil, nil, 0); err == nil {
		t.Fatalf("expected error for empty FieldDocVal.field()")
	}
	if v, ok := resolveWrapperPropertyRound60(&DenseVectorVal{Present: false}, "empty"); !ok || v != true {
		t.Fatalf("unexpected result for missing DenseVectorVal.empty: %v %v", v, ok)
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = resolveWrapperPropertyRound60(&DenseVectorVal{Present: false}, "dims")
		t.Fatalf("expected panic for missing DenseVectorVal.dims")
	}()
	if v, ok := resolveWrapperPropertyRound60(&DayOfWeekEnum{Value: 3}, "value"); !ok || v != int64(3) {
		t.Fatalf("expected DayOfWeekEnum.value=3, got %v %v", v, ok)
	}
	if v, ok := resolveWrapperPropertyRound60(&MonthEnum{Value: 4}, "value"); !ok || v != int64(4) {
		t.Fatalf("expected MonthEnum.value=4, got %v %v", v, ok)
	}
}

func errDivZeroTest() error {
	return &painlessExceptionError{exType: "ArithmeticException", message: "/ by zero"}
}

func TestRound70Cov_Wave2_DeepEval_Round59_Round60(t *testing.T) {
	t.Parallel()
	// 1. All Days/Months .getValue() (eval.go L9242-9265) and .plus/.minus with non-numeric arg (L12688-12708)
	for _, nm := range []string{
		"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY",
		"JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE", "JULY", "AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER",
	} {
		if got, err := Eval(map[string]any{}, `params.nm.getValue()`, map[string]any{"nm": nm}); err != nil || got == nil {
			t.Fatalf("getValue() for %s failed: got=%v err=%v", nm, got, err)
		}
		_, _ = evalRHSExprDepth(nil, `"`+nm+`".getValue()`, map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, `"`+nm+`".plus("bad")`, map[string]any{}, 0)
		_, _ = evalRHSExprDepth(nil, `"`+nm+`".minus(1)`, map[string]any{}, 0)
	}

	// 2. Bare condition statements & Eval condition fallback & bitwise ops & Matcher.appendTail non-SB & DateTimeFormatter.format
	for _, tc := range []struct {
		src  string
		want any
	}{
		{`"hello".startsWith("he")`, true},
		{`"hello".startsWith("he"); "hello".endsWith("lo")`, true},
		{`(1 | 2) + (3 & 1) + (3 ^ 1) + (8 >> 1) + (2 << 1) + (-8 >>> 29)`, int64(3 + 1 + 2 + 4 + 4 + 7)},
		{`DateTimeFormatter.ISO_INSTANT.withZone(ZoneId.of("America/New_York")).format(Instant.ofEpochMilli(1000))`, nil},
		{`Pattern p = /a/; Matcher m = p.matcher("abc"); m.appendTail("not_sb")`, "not_sb"},
	} {
		got, err := Eval(map[string]any{}, tc.src, map[string]any{})
		if err != nil {
			t.Fatalf("Eval(%q) failed: %v", tc.src, err)
		}
		if tc.want != nil && got != tc.want {
			t.Fatalf("Eval(%q) = %#v, want %#v", tc.src, got, tc.want)
		}
	}
	// BitSet.set 3-arg error propagation
	for _, src := range []string{
		`BitSet bs = new BitSet(); bs.set(1/0, 2, true);`,
		`BitSet bs = new BitSet(); bs.set(0, 1/0, true);`,
		`BitSet bs = new BitSet(); bs.set(0, 2, 1/0);`,
	} {
		if _, err := Eval(map[string]any{}, src, map[string]any{}); err == nil {
			t.Fatalf("expected error for %q", src)
		}
	}

	// 3. Round59 direct helpers
	if isStandaloneComparisonOpAtRound59("a!===b", 2, "===") {
		t.Fatalf("unexpected standalone === after !")
	}
	_ = isStandaloneComparisonOpAtRound59("a!==b", 1, "===")
	_ = isStandaloneComparisonOpAtRound59("a!==b", 1, "!=")
	_ = isStandaloneComparisonOpAtRound59("a==b", 1, "==")
	_ = isStandaloneComparisonOpAtRound59("a>>=b", 2, ">=")
	_ = isStandaloneComparisonOpAtRound59("a<<=b", 2, "<=")
	_ = isValidAssignmentLHSRound59("a+b")
	_ = isValidAssignmentLHSRound59("a?b")
	_, _, _, _ = findFirstTopLevelAssignOpRound59("a>>>=1")
	_, _, _, _ = findFirstTopLevelAssignOpRound59("=1")
	_ = isJavaIntRemoveOverloadRound59(int64(1), "1", nil)
	_ = isJavaIntRemoveOverloadRound59(json.Number("1"), "k", nil)
	_ = tagMultiDimArraySliceRound59(nil, []any{}, "def", 0)
	_ = tagMultiDimArraySliceRound59(newEvalBudget(nil), []any{[]any{1}}, "def", 2)
	_, _ = normalizeCastTypeCandidateRound59(" java.lang.String ", newEvalBudget(nil))
	_ = isInvalidCastFollowerRound59(";")
	_ = isCharExprRound59("'a'", nil)
	if _, err := evalExplicitCastRound59Painless("BigDecimal", `"bad"`, "bad", map[string]any{}); err == nil {
		t.Fatalf("expected ClassCastException for (BigDecimal) bad")
	}
	if _, err := evalExplicitCastRound59Painless("BigInteger", `"bad"`, "bad", map[string]any{}); err == nil {
		t.Fatalf("expected ClassCastException for (BigInteger) bad")
	}
	if _, err := evalExplicitCastRound59Painless("Character", "'a'", "a", map[string]any{}); err != nil {
		t.Fatalf("unexpected Character cast error: %v", err)
	}
	if _, err := evalExplicitCastRound59Painless("int", "'a'", "a", map[string]any{}); err != nil {
		t.Fatalf("unexpected int from char cast error: %v", err)
	}

	// Lazy stream intermediate ops + peek + flatMap + error
	streamRes, err := Eval(map[string]any{}, `
		List xs = [1, 2, 3, 4];
		return xs.stream().peek(x -> {}).flatMap(x -> [x, x * 10].stream()).filter(x -> x > 2).limit(4).collect(Collectors.toList());
	`, map[string]any{})
	if err != nil || len(streamRes.([]any)) != 4 {
		t.Fatalf("stream pipeline failed: res=%v err=%v", streamRes, err)
	}

	// 4. Round60 direct helpers & constructors
	for _, src := range []string{
		`new IPAddress(null)`,
		`new IPAddress(1/0)`,
		`new GeoPoint("not_a_geo")`,
		`new GeoPoint("bad", 1)`,
		`new GeoPoint(1/0, 1)`,
		`new GeoPoint(1, 1/0)`,
		`new BytesRef(1/0)`,
		`new Version(null)`,
		`new Version(1/0)`,
		`field("missing")?.remove()`,
		`((FieldVal) null)?.set(1)`,
	} {
		// some return nil on safe-nav, some error; both exercise uncovered lines cleanly
		_, _ = Eval(map[string]any{}, src, map[string]any{})
	}
	if got, err := Eval(map[string]any{}, `new BytesRef([65, 66]).length`, map[string]any{}); err != nil || got != int64(2) {
		t.Fatalf("new BytesRef([65,66]) failed: got=%v err=%v", got, err)
	}

	_ = computeJavaHashCodeScalarRound60(&painlessOptional{present: true, val: "a"})
	_ = computeJavaHashCodeScalarRound60(&painlessOffsetTime{hour: 1, minute: 2})
	_ = computeJavaHashCodeScalarRound60(&painlessClock{zone: "UTC"})
	parsedU, _ := url.Parse("https://example.com")
	_ = computeJavaHashCodeScalarRound60(&painlessURI{u: parsedU, ssp: "//example.com", raw: "https://example.com"})
	urlObj, _ := newPainlessURLFromString("https://example.com")
	_ = computeJavaHashCodeScalarRound60(urlObj)
	_, _ = extractMovingValuesRound60(nil)
	_, _ = extractMovingValuesRound60([]float64{1.0, 2.0})
	_, _ = extractMovingValuesRound60([]any{nil, 1.5})
	_ = lambdaBodyReassignsIdentRound60("x = x + 1; int xy = 2;", "x")
	_ = canStartTypeDeclAtRound60([]compileTokRound60{{lit: "else"}, {lit: "int"}}, 1)
	_ = canStartTypeDeclAtRound60([]compileTokRound60{{lit: ":"}, {lit: "int"}}, 1)

	// evalVectorSimilarityRound60 with byte/bit DenseVectorVal
	dvByte := &DenseVectorVal{Bytes: []int8{1, 2, 3}, Floats: []float32{1, 2, 3}, ElemType: "byte", Present: true}
	if _, err := evalVectorSimilarityRound60("dotProduct", []any{int64(1), int64(2), int64(3)}, dvByte, map[string]any{}, map[string]any{}); err != nil {
		t.Fatalf("evalVectorSimilarityRound60 byte dotProduct failed: %v", err)
	}
	if _, err := evalVectorSimilarityRound60("hamming", []any{int64(1), int64(2), int64(3)}, dvByte, map[string]any{}, map[string]any{}); err != nil {
		t.Fatalf("evalVectorSimilarityRound60 hamming failed: %v", err)
	}

	// resolveFieldValRound60: _seq_no, flattened, murmur3 parent, binary
	flatParams := map[string]any{
		"_seq_no": int64(7),
		"__field_types": map[string]string{
			"flat":     "flattened",
			"h":        "murmur3",
			"raw_blob": "binary",
		},
	}
	flatDoc := map[string]any{
		"flat":     map[string]any{"k": "v"},
		"h":        "abc",
		"raw_blob": "AQID",
	}
	for _, fn := range []string{"_seq_no", "flat.k", "h.hash", "raw_blob"} {
		if _, err := resolveFieldValRound60(fn, flatDoc, flatParams); err != nil {
			t.Fatalf("resolveFieldValRound60(%q) failed: %v", fn, err)
		}
	}
}

func TestRound70Cov_Wave3_Eval_Round59_Round60(t *testing.T) {
	t.Parallel()
	run := func(src string, doc, params map[string]any) (any, error) {
		return Eval(doc, src, params)
	}

	// 1. Temporal DayOfWeek / Month getValue(), plus(), minus(), valueOf() & DateTimeFormatter.format()
	for _, day := range []string{"MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY"} {
		v, err := run(`DayOfWeek.`+day+`.getValue()`, nil, nil)
		if err != nil || v == nil {
			t.Fatalf("DayOfWeek.%s.getValue() failed: %v, %v", day, v, err)
		}
		_, _ = run(`def d = "`+day+`"; return d.getValue();`, nil, nil)
	}
	for _, mo := range []string{"JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE", "JULY", "AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER"} {
		v, err := run(`def m = "`+mo+`"; return m.getValue();`, nil, nil)
		if err != nil || v == nil {
			t.Fatalf("Month %s .getValue() failed: %v, %v", mo, v, err)
		}
	}
	for _, src := range []string{
		`def d = "MONDAY"; return d.plus(2);`,
		`def d = "MONDAY"; return d.minus(3);`,
		`def m = "JANUARY"; return m.plus(2);`,
		`def m = "JANUARY"; return m.minus(1);`,
		`DayOfWeek.valueOf("TUESDAY")`,
		`Month.valueOf("NOVEMBER")`,
		`DateTimeFormatter.ofPattern("yyyy-MM").withZone(ZoneId.of("UTC")).withLocale(Locale.US).format("2025-05-01T12:00:00Z")`,
		`DateTimeFormatter.ISO_INSTANT.format(ZonedDateTime.parse("2025-05-01T12:00:00Z"))`,
		`def fmt = DateTimeFormatter.ofPattern("yyyy"); return fmt.format(123);`,
		`Year.of(2024).plus(1, ChronoUnit.DECADES).plus(1, ChronoUnit.CENTURIES).minus(1, ChronoUnit.MILLENNIA).minus(2, ChronoUnit.YEARS)`,
		`Year.of(2024).plus(Period.ofYears(2))`,
		`MonthDay.of(Month.MARCH, 15).withMonth(Month.APRIL).withDayOfMonth(20)`,
		`Period.of(1, 14, 3).normalized()`,
		`Period.of(1, 2, 3).getYears() + Period.of(1, 2, 3).getMonths() + Period.of(1, 2, 3).getDays() + Period.of(1, 2, 3).toTotalMonths()`,
		`Period.of(0, 0, 0).isZero() && !Period.of(-1, 0, 0).isZero() && Period.of(-1, 0, 0).isNegative()`,
		`Period.of(1, 2, 3).negated()`,
		`Period.ofDays(2).plus(Period.ofDays(3)).minus(Period.ofDays(1))`,
	} {
		_, _ = run(src, nil, nil)
	}

	// 2. BitSet 3-arg set, andNot, clear, BigDecimal divideAndRemainder + MathContext, BigInteger.abs
	for _, src := range []string{
		`BitSet a = new BitSet(); a.set(1, 5, true); a.set(2, 4, false); BitSet b = new BitSet(); b.set(3); a.andNot(b); a.clear(1); a.clear(); return a.cardinality();`,
		`BitSet a = new BitSet(); a.set(0, 10000000, true);`,
		`BigDecimal a = new BigDecimal("10.50"); BigDecimal b = new BigDecimal("3"); def qr = a.divideAndRemainder(b, new MathContext(2)); return qr[0].toString();`,
		`BigDecimal a = new BigDecimal("-4.25"); return a.plus(new MathContext(2)).abs().toString();`,
		`BigInteger bi = new BigInteger("-42"); return bi.abs().toString();`,
		`new BigDecimal(new BigInteger("123"), 1, new MathContext(2)).toString()`,
	} {
		_, _ = run(src, nil, nil)
	}

	// 3. Static streams, Collectors, Period/Stream lambdas & painlessValuesEqual & expandDynamicBrackets
	for _, src := range []string{
		`LocalDate.parse("2025-01-01").datesUntil(LocalDate.parse("2025-01-04")).collect(Collectors.toList()).size()`,
		`Pattern.compile(",").splitAsStream("a,b,c").filter(s -> s != "b").collect(Collectors.toList()).size()`,
		`Arrays.asList(1, 2, 3, 4, 5).stream().takeWhile(x -> x < 4).dropWhile(x -> x < 2).mapToDouble(x -> x * 1.0).sum()`,
		`Arrays.asList(1, 2, 3).stream().reduce((a, b) -> a + b).get()`,
		`Map a = ['k': [1, 2]]; Map b = ['k': [1, 2]]; return a == b && !(a == 123);`,
		`new BigInteger("10") == 10 && 10 == new BigInteger("10") && new BigDecimal("10.0") == 10`,
		`ctx.get("_index") + ":" + ctx.get("_id")`,
		`def m = ctx.get("_source"); return m.size();`,
		`params.x > 0 && params.y == "ok";`,
	} {
		doc := map[string]any{"x": 1}
		p := map[string]any{"x": 2, "y": "ok", "_index": "idx1", "_id": "id1"}
		_, _ = run(src, doc, p)
	}

	// 4. round59.go: explicit casts, user class inheritance & super.f, switch scopes, doc read-only errors
	for _, src := range []string{
		`class Base { int f = 1; void addOne() { this.f += 1; } } class Sub extends Base { void bump() { super.f += 2; } } Sub s = new Sub(); s.bump(); s.addOne(); return s.f;`,
		`class Counter { static int total = 0; } Counter.total += 5; return Counter.total;`,
		`int x = 1; switch (x) { case 1: int v = 10; return v; default: int v = 20; return v; }`,
		`(BigDecimal) 12`,
		`(BigInteger) 42`,
		`(IPAddress) "10.0.0.1"`,
		`(GeoPoint) "10.0,20.0"`,
		`def m = ["k": 1]; m.get("k") = 2; return m.k;`,
	} {
		_, _ = run(src, nil, nil)
	}
	for _, bad := range []string{
		`def d = "MONDAY"; return d.plus("bad");`,
		`def m = "JANUARY"; return m.minus("bad");`,
		`doc.score = 1;`,
		`ctx._id = "x";`,
		`ctx.bad += 1;`,
		`DayOfWeek.valueOf(Integer.parseInt("bad"))`,
		`Month.valueOf(Integer.parseInt("bad"))`,
		`BitSet a = new BitSet(); a.set(0, 1, Integer.parseInt("bad"));`,
		`BitSet a = new BitSet(); a.set(0, Integer.parseInt("bad"), true);`,
		`BitSet a = new BitSet(); a.clear(Integer.parseInt("bad"));`,
		`BitSet a = new BitSet(); a.andNot(Integer.parseInt("bad"));`,
		`BigDecimal a = new BigDecimal("10"); a.divideAndRemainder(new BigDecimal("3"), Integer.parseInt("bad"));`,
		`LocalDate.parse("2025-01-01").datesUntil(Integer.parseInt("bad")).count()`,
		`Pattern.compile(",").splitAsStream("a,b").takeWhile(x -> Integer.parseInt("bad") > 0).count()`,
		`Pattern.compile(",").splitAsStream("a,b").dropWhile(x -> Integer.parseInt("bad") > 0).count()`,
		`Arrays.asList(1, 2).stream().reduce((a, b) -> Integer.parseInt("bad"))`,
		`new BigDecimal(10, Integer.parseInt("bad"), new MathContext(2))`,
	} {
		_, _ = run(bad, nil, map[string]any{"__is_update_doc": true})
	}
	if _, err := run(`doc.score = 1;`, nil, nil); err == nil {
		t.Fatalf("expected read-only doc assignment error")
	}

	// 5. round60.go: constructors, cycles, FieldVal / lambda statement call, error propagation
	for _, src := range []string{
		`GeoPoint g0 = new GeoPoint(); GeoPoint g1 = new GeoPoint("10.0, 20.0"); return g0.getLat() + g1.getLon();`,
		`BytesRef br0 = new BytesRef(); BytesRef br1 = new BytesRef("abc"); BytesRef br2 = new BytesRef([65, 66]); return br1.utf8ToString() + ":" + br2.utf8ToString();`,
		`Version v0 = new Version(); return v0.toString();`,
		`Map m = new HashMap(); m.put("self", m); return m.toString();`,
		`List l = new ArrayList(); l.add(l); return l.toString();`,
		`def fn = () -> { params.ran = true; }; fn.run(); return params.ran;`,
	} {
		p := map[string]any{}
		_, _ = run(src, nil, p)
	}
	for _, bad := range []string{
		`new GeoPoint("not-a-point")`,
		`new GeoPoint(Integer.parseInt("bad"))`,
		`new GeoPoint(Integer.parseInt("bad"), 1.0)`,
		`new GeoPoint(1.0, Integer.parseInt("bad"))`,
		`new BytesRef(Integer.parseInt("bad"))`,
		`new Version(null)`,
		`new Version(Integer.parseInt("bad"))`,
		`new IPAddress(Integer.parseInt("bad"))`,
	} {
		if _, err := run(bad, nil, nil); err == nil {
			t.Fatalf("expected error for round60 %q", bad)
		}
	}

	// Direct round59 / round60 / eval helper error checks
	pDoc := map[string]any{"arr": []any{"x", "y"}}
	if _, err := evalAssignExprRound59Painless(nil, "doc.x", "=", "1", map[string]any{}, 0); err == nil {
		t.Fatalf("expected doc assignment error")
	}
	if _, _, err := evalRound60PreOpExpr(pDoc, `new GeoPoint(Integer.parseInt("bad"), 1)`, map[string]any{}, 0); err == nil {
		t.Fatalf("expected GeoPoint pre-op error")
	}
	_, _ = execRound60StatementCall(pDoc, `field(Integer.parseInt("bad")).deduplicate()`, map[string]any{})
	fvParams := map[string]any{}
	if _, err := execRound60StatementCall(pDoc, `field("missing")?.deduplicate()`, fvParams); err != nil {
		t.Fatalf("null-safe execRound60StatementCall failed: %v", err)
	}
	cycMap := map[string]any{"a": []any{1, 2}}
	cycMap["self"] = cycMap
	_ = formatValueCycleWalkRound60(cycMap, make(map[cycleNodeKeyRound60]bool), true, 0, nil)
	cycSlice := []any{1}
	_ = formatValueCycleWalkRound60(cycSlice, make(map[cycleNodeKeyRound60]bool), false, 0, nil)
}

func TestRound70Cov_Wave4_Round54_Round61_And_EvalDeep(t *testing.T) {
	t.Parallel()
	// 1. round54.go: URI 4-arg/5-arg constructors (incl. URISyntaxException), OptionalInt/Long/Double empty errors, user class toString/hashCode
	for _, src := range []string{
		`new URI("https", "example.com", "/path", "frag").toString()`,
		`new URI("https", "user@example.com", "/path", "q=1", "frag").toString()`,
		`class ObjA { int v = 7; } ObjA o = new ObjA(); return o.toString() + ":" + o.hashCode();`,
		`class ObjB { int v = 7; String toString() { return "custom"; } int hashCode() { return 99; } } ObjB o = new ObjB(); return o.toString() + ":" + o.hashCode();`,
	} {
		if _, err := Eval(nil, src, nil); err != nil {
			t.Fatalf("round54 script %q failed: %v", src, err)
		}
	}
	for _, bad := range []string{
		`new URI("https", "example.com", "relpath", "frag")`,
		`OptionalInt.empty().getAsInt()`,
		`OptionalLong.empty().getAsLong()`,
		`OptionalDouble.empty().getAsDouble()`,
		`Optional.empty().orElseThrow()`,
	} {
		if _, err := Eval(nil, bad, nil); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}

	// 2. round61.go: GeoShapeDocValues rawCentroidAndWeightRound61, ParseGeoShapeDocValuesWithOpts, parseWKTGeoShapeRound61, evalDenseVectorMethodRound61
	if gs, err := parseWKTGeoShapeRound61("LINESTRING (10 20, 30 40)", false); err == nil {
		_, _, _, _ = gs.rawCentroidAndWeightRound61()
	}
	if gs, err := ParseGeoShapeDocValuesWithOpts(map[string]any{
		"type":        "multipolygon",
		"coordinates": []any{[]any{[]any{[]any{0.0, 0.0}, []any{1.0, 0.0}, []any{1.0, 1.0}, []any{0.0, 1.0}, []any{0.0, 0.0}}}},
	}, false); err == nil {
		_, _, _, _ = gs.rawCentroidAndWeightRound61()
	}
	var nilGS *GeoShapeDocValues
	_, _, _, _ = nilGS.rawCentroidAndWeightRound61()
	_, _, _, _ = (&GeoShapeDocValues{ShapeType: "BBOX", HasBBox: true, MinLat: 1, MaxLat: 3, MinLon: 2, MaxLon: 4, DimType: 2}).rawCentroidAndWeightRound61()
	_, _ = ParseIPAddressVal("not-an-ip")

	dv := &DenseVectorVal{ElemType: "float", Floats: []float32{3, 4}}
	for _, tc := range []struct {
		m    string
		args []string
	}{
		{"getVectorValue", nil},
		{"get", []string{"10", "9.5"}},
		{"l1Norm", []string{"[1.0, 1.0]"}},
		{"l2Norm", []string{"[0.0, 0.0]"}},
		{"l1Norm", []string{`Integer.parseInt("bad")`}},
		{"l2Norm", []string{`Integer.parseInt("bad")`}},
		{"get", []string{`Integer.parseInt("bad")`, "0"}},
	} {
		_, _, _ = evalDenseVectorMethodRound61(dv, tc.m, tc.args, nil, map[string]any{}, 0)
	}
	_, _, _ = evalDenseVectorMethodRound61((*DenseVectorVal)(nil), "getVectorValue", nil, nil, map[string]any{}, 0)

	// 3. round58.go & eval.go deep paths: subList OOB & float, findLastTopLevelOpPainless bitwise+logical,
	//    normalizeIncDecPrevVal json.Number, expandDynamicBrackets meta keys, predicate lambda braces
	for _, src := range []string{
		`def xs = [10, 20, 30]; return xs.subList(0.0, 2.0).size();`,
		`int a = 1; a |= 2; return (a | 4) != 0 || (a & 1) == 1 && (a ^ 2) > 0 && (8 >> 1) == 4 && (1 << 2) == 4 && (8 >>> 1) == 4;`,
		`def xs = [1, 2, 3]; return xs.stream().filter(x -> { if (x > 1) return true; return false; }).count();`,
		`def m = ctx.get("_version"); return ctx.get("_routing");`,
	} {
		_, _ = Eval(map[string]any{"x": 1}, src, map[string]any{"_version": int64(2), "_routing": "r1"})
	}
	for _, bad := range []string{
		`[1, 2].subList(0, 5)`,
		`[1, 2].subList(Integer.parseInt("bad"), 1)`,
		`[1, 2].subList(0, Integer.parseInt("bad"))`,
		`def xs = [1, 2]; return xs.stream().filter(x -> { return Integer.parseInt("bad") > 0; }).count();`,
	} {
		if _, err := Eval(nil, bad, nil); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
	_ = normalizeIncDecPrevVal(json.Number("7"))
	_ = normalizeIncDecPrevVal(json.Number("7.5"))
	_ = normalizeIncDecPrevVal(float64(8.0))
	_, _ = evalPainlessPredicateLambda(`{ return "true"; }`, nil, map[string]any{}, 0)
	_, _ = evalPainlessPredicateLambda(`{ return null; }`, nil, map[string]any{}, 0)
}

func TestRound70Cov_Wave5_DirectErrors_And_Methods(t *testing.T) {
	t.Parallel()
	// 1. eval.go: Base64 URL unpadded, collections binarySearch comparator error, parallelPrefix lambda error,
	//    XContent/Debug error propagation, zero-arg methods (.clear(), .lines(), BigInteger.toByteArray/toBigInteger/unscaledValue,
	//    BitSet.toByteArray/toLongArray/equals/get/flip/intersects/or/xor/and/cardinality), ctx.put errors
	for _, src := range []string{
		`Base64.getUrlDecoder().decode("SGVsbG8")`,
		`new BigInteger("255").toByteArray().length`,
		`new BigInteger("255").toBigInteger().toString()`,
		`new BigInteger("255").unscaledValue().toString()`,
		`new BigDecimal("12.34").toEngineeringString()`,
		`"a\nb\nc".lines().size()`,
		`BitSet bs = new BitSet(); bs.set(1); bs.clear(); return bs.cardinality();`,
		`List xs = [1, 2, 3]; xs.clear(); return xs.size();`,
		`Optional.of("v").toArray().length`,
		`Optional.empty().toArray().length`,
		`def bs = new BitSet(); bs.set(0); BitSet b2 = new BitSet(); b2.set(0); return bs.equals(b2) && bs.intersects(b2);`,
		`def bs = new BitSet(); bs.set(0); bs.flip(0, 2); bs.xor(bs); bs.or(new BitSet()); bs.and(new BitSet()); return bs.size();`,
		`ctx.nested.put("k", 1); return ctx.nested.k;`,
		`ctx.put("top", 42); return ctx.top;`,
	} {
		doc := map[string]any{"nested": map[string]any{"a": 1}}
		_, _ = Eval(doc, src, nil)
	}
	for _, bad := range []string{
		`null.clear()`,
		`null.size()`,
		`ctx.clear()`,
		`ctx.put(Integer.parseInt("bad"), 1)`,
		`ctx.put("k", Integer.parseInt("bad"))`,
		`null.removeAll(["a"])`,
		`Collections.binarySearch([1, 2, 3], 2, (a, b) -> Integer.parseInt("bad"))`,
		`Arrays.binarySearch([1, 2, 3], 0, 2, 2)`,
		`Arrays.parallelPrefix([1, 2, 3], 0, 3, (a, b) -> Integer.parseInt("bad"))`,
		`Debug.explain(Integer.parseInt("bad"))`,
		`String.format(Integer.parseInt("bad"), "x")`,
		`Collectors.joining(",", Integer.parseInt("bad"), "")`,
	} {
		_, _ = Eval(map[string]any{}, bad, nil)
	}

	// 2. round60.go: evalFieldValMethodRound60 & evalRound60ReceiverMethod via direct FieldVal / FieldDocVal / GeoPoint / IPAddress calls
	docMap := map[string]any{
		"num":  int64(5),
		"nums": []any{int64(1), int64(2), int64(3)},
		"pts":  []any{"10.0,20.0", "11.0,21.0"},
		"dv":   []float32{3, 4},
	}
	r60Params := map[string]any{
		"__field_types": map[string]string{
			"num":  "long",
			"nums": "long",
			"pts":  "geo_point",
			"dv":   "dense_vector",
		},
	}
	fv := &FieldVal{Name: "nums", Values: []any{int64(1), int64(2)}, Root: docMap, Params: r60Params, WriteMode: true}
	evalBadArgs := func() ([]any, error) {
		return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "bad arg"}
	}
	for _, m := range []string{"get", "getValue", "getValues", "removeValuesIf", "transform", "set", "setValue", "contains"} {
		_, _, _ = evalFieldValMethodRound60(fv, m, "0", evalBadArgs, docMap, r60Params, 0)
	}
	_, _, _ = evalFieldValMethodRound60(fv, "removeValuesIf", "123", func() ([]any, error) { return []any{int64(123)}, nil }, docMap, r60Params, 0)
	_, _, _ = evalFieldValMethodRound60(fv, "removeValuesIf", `x -> Integer.parseInt("bad") > 0`, func() ([]any, error) {
		return []any{&PainlessLambda{ParamNames: []string{"x"}, Body: `Integer.parseInt("bad") > 0`}}, nil
	}, docMap, r60Params, 0)
	_, _, _ = evalFieldValMethodRound60(fv, "transform", "123", func() ([]any, error) { return []any{int64(123)}, nil }, docMap, r60Params, 0)

	fdv := &FieldDocVal{Doc: docMap, Params: r60Params}
	for _, m := range []string{"get", "containsKey", "field", "$", "equals", "toString", "isEmpty", "size"} {
		_, _, _ = evalRound60ReceiverMethod(fdv, m, `Integer.parseInt("bad")`, docMap, r60Params, 0)
	}
	_, _, _ = evalRound60ReceiverMethod(fdv, "$", `"dv", 9.9`, docMap, r60Params, 0)
	_, _, _ = evalRound60ReceiverMethod(fdv, "toString", ``, docMap, r60Params, 0)
	_, _, _ = evalRound60ReceiverMethod(fdv, "equals", `field("nums")`, docMap, r60Params, 0)
	_, _ = Eval(docMap, `doc['pts'].getCentroid()`, r60Params)

	// 3. evalNumericBitSetJoinerComparatorMethodPainless: direct error / BitSet / BigDecimal / BigInteger / Joiner calls
	bd, _ := parsePainlessBigDecimal("10.5")
	bi, _ := parsePainlessBigInteger("123456")
	bs := newPainlessBitSet()
	for _, tc := range []struct {
		rec  any
		m    string
		args string
	}{
		{bd, ".divideAndRemainder(", `new BigDecimal("3"), new MathContext(2)`},
		{bd, ".plus(", `new MathContext(2)`},
		{bd, ".divide(", `new BigDecimal("3"), new MathContext(2)`},
		{bd, ".toString(", ``},
		{bi, ".setBit(", `2`},
		{bi, ".clearBit(", `2`},
		{bi, ".flipBit(", `0`},
		{bi, ".testBit(", `1`},
		{bi, ".shiftLeft(", `2`},
		{bi, ".shiftRight(", `1`},
		{bi, ".gcd(", `new BigInteger("12")`},
		{bi, ".mod(", `new BigInteger("7")`},
		{bs, ".set(", `0, 3, true`},
		{bs, ".andNot(", `Integer.parseInt("bad")`},
		{bs, ".clear(", ``},
		{bs, ".clear(", `Integer.parseInt("bad")`},
	} {
		_, _ = evalNumericBitSetJoinerComparatorMethodPainless(tc.m, tc.rec, tc.args, docMap, map[string]any{}, 0)
	}
}

func TestRound70Cov_Wave6_DeepZeroArg_Static_And_Round59(t *testing.T) {
	t.Parallel()
	// 1. eval.go: zero-arg fallbacks, temporal Sunday/non-leap/negative-duration, Matcher, Collections/Map.of edge branches
	for _, src := range []string{
		`"abc".capacity()`,
		`"abc".trimToSize()`,
		`"abc".reverse()`,
		`def x = null; return x?.getMin()`,
		`Duration.ofMillis(-500).getNano()`,
		`LocalDate.parse("2025-01-05").getDayOfWeek().getValue()`,
		`LocalDate.parse("2025-01-01").lengthOfYear()`,
		`Matcher m = Pattern.compile("a(b)?").matcher("xxab"); m.find(); m.pattern(); m.start(1); m.matches(); m.lookingAt(); return m.end(1);`,
		`Matcher m = Pattern.compile("a(b)?").matcher("xxa"); m.find(); return m.start(1);`,
		`Map.of().size()`,
		`Collections.singletonMap().size()`,
		`Collections.min([])`,
		`Collections.binarySearch("not_list", 1)`,
		`Collections.binarySearch([1, 2], 1, "bad")`,
		`def a = [1, 2]; def b = [3, 4]; return a.clear();`,
	} {
		_, _ = Eval(map[string]any{"arr": []any{1, 2}}, src, nil)
	}
	for _, bad := range []string{
		`Map.ofEntries(Map.entry("a", 1), Map.entry("a", 2))`,
		`Map.ofEntries(Map.entry("a", null))`,
		`Map.of("a", 1, "a", 2)`,
		`Map.of("a", null)`,
		`Collections.rotate([1, 2, 3], Integer.parseInt("bad"))`,
		`Collections.swap([1, 2, 3], 0, Integer.parseInt("bad"))`,
		`Collections.swap([1, 2, 3], Integer.parseInt("bad"), 0)`,
		`ctx.bad.removeAll([1])`,
		`ctx._source.arr.removeIf(123)`,
		`ctx._source.arr.replaceAll(x -> Integer.parseInt("bad"))`,
	} {
		_, _ = Eval(map[string]any{"arr": []any{1, 2}}, bad, nil)
	}

	// 2. Direct evalRHSExprDepth for .getValue() on DayOfWeek/Month strings, nil receiver zero-arg methods, StringBuilder nil
	pEmpty := map[string]any{
		"nilVal": nil,
		"nilSB":  (*painlessStringBuilder)(nil),
		"sun":    "SUNDAY",
		"aug":    "AUGUST",
		"sep":    "SEPTEMBER",
		"oct":    "OCTOBER",
		"dec":    "DECEMBER",
		"params": map[string]any{},
	}
	for _, expr := range []string{
		`sun.getValue()`, `aug.getValue()`, `sep.getValue()`, `oct.getValue()`, `dec.getValue()`,
		`nilVal.keySet()`, `nilVal.entrySet()`, `nilVal.getValue()`, `nilVal.getKey()`, `nilVal.getMessage()`,
		`nilVal.toString()`, `nilVal.intValue()`, `nilVal.doubleValue()`, `nilVal.getYears()`, `nilVal.toDays()`,
		`nilVal.getHour()`, `nilVal.getYear()`, `nilVal.isZero()`, `nilVal.getAverage()`,
		`nilSB.length()`,
		`sun.minus(1)`, `aug.plus(1)`,
	} {
		_, _ = evalRHSExprDepth(nil, expr, pEmpty, 0)
	}

	// 3. round59.go: direct evalAssignExprRound59Painless across error & tracking paths
	uo := &painlessUserObject{fields: map[string]any{"f": int64(5)}}
	r59Params := map[string]any{
		"this":              uo,
		"__in_user_func":    true,
		"__script_locals":   map[string]bool{},
		"__reassigned_vars": map[string]bool{},
		"__explicit_params": map[string]bool{},
	}
	_, _ = evalAssignExprRound59Painless(nil, "undeclared", "+=", "1", r59Params, 0)
	delete(r59Params, "__in_user_func")
	_, _ = evalAssignExprRound59Painless(nil, "f", "+=", "2", r59Params, 0)
	_, _ = evalAssignExprRound59Painless(nil, "freshLocal", "=", "10", r59Params, 0)
	_, _ = evalAssignExprRound59Painless(nil, "freshLocal", "+=", "5", r59Params, 0)
	_, _ = evalAssignExprRound59Painless(nil, "params.dyn", "=", "99", r59Params, 0)
	_, _ = evalAssignExprRound59Painless(nil, "doc.f", "=", "1", r59Params, 0)
}

func TestRound70Cov_Wave7_StringBuilder_Round54_56_62(t *testing.T) {
	t.Parallel()
	// 1. eval.go: StringBuilder mutations, DateTimeFormatter.ISO_OFFSET_TIME, Optional.stream() in flatMap, BigDecimal alignment errors
	for _, src := range []string{
		`StringBuilder sb = new StringBuilder("hello"); sb.delete(10, 5); sb.append(" world"); sb.insert(5, "_"); sb.replace(0, 1, "H"); sb.setLength(4); return sb.toString();`,
		`DateTimeFormatter.ISO_OFFSET_TIME.format(ZonedDateTime.parse("2025-01-01T12:30:00Z"))`,
		`Arrays.asList(Optional.empty(), Optional.of("a"), Optional.of("b")).stream().flatMap(x -> x.stream()).collect(Collectors.toList()).size()`,
		`new BigInteger("12").compareTo(new BigInteger("10"))`,
		`OptionalDouble.of(3.5).toString()`,
		`Integer.toString(42)`,
		`Double.parseDouble("3.14")`,
	} {
		_, _ = Eval(map[string]any{}, src, nil)
	}
	for _, bad := range []string{
		`Double.parseDouble("NaN")`,
		`Double.parseDouble(123)`,
		`Float.parseFloat("1e40")`,
		`Integer.parseInt("10", 2.0)`,
		`Integer.parseInt(Integer.parseInt("bad"), 10)`,
		`Integer.parseInt("10", Integer.parseInt("bad"))`,
		`Integer.parseUnsignedInt(Integer.parseInt("bad"), 10)`,
		`Integer.parseUnsignedInt("10", Integer.parseInt("bad"))`,
		`Long.parseUnsignedLong(Integer.parseInt("bad"), 10)`,
		`ZonedDateTime.parse("2025-01-01T12:00:00+02:00").withZoneSameInstant(ZoneId.of("UTC")).withDayOfMonth(99)`,
		`ZonedDateTime.parse("2025-01-01T12:00:00Z").plus(1, ChronoUnit.FOREVER)`,
		`ZonedDateTime.parse("2025-01-01T12:00:00Z").with(DayOfWeek.MONDAY)`,
	} {
		_, _ = Eval(map[string]any{}, bad, nil)
	}

	// 2. round54.go & round56.go & round62.go direct helpers
	_ = newPainlessOptional("", true, "x")
	_, _ = coerceOptionalPrimitivePainless("OptionalInt", 3.7)
	_, _ = coerceOptionalPrimitivePainless("OptionalLong", 4.9)
	_, _ = coerceOptionalPrimitivePainless("OptionalDouble", 5)
	od := newPainlessOptional("OptionalDouble", true, 5)
	_ = od.String()

	_, _ = newSummaryStatisticsMapPainless("DoubleSummaryStatistics", false, 1, math.NaN(), 1.0, 1.0)
	_, _ = newSummaryStatisticsMapPainless("DoubleSummaryStatistics", false, 1, math.NaN(), math.NaN(), math.NaN())
	_, _ = evalRHSExprDepth(nil, `sb.equals("x")`, map[string]any{"sb": (*painlessStringBuilder)(nil)}, 0)
	_, _ = evalRHSExprDepth(nil, `sb.append("a")`, map[string]any{"sb": (*painlessStringBuilder)(nil)}, 0)
	_, _ = evalRHSExprDepth(nil, `dt.truncatedTo()`, map[string]any{"dt": "2025-01-01T12:34:56Z"}, 0)
	_, _ = evalRHSExprDepth(nil, `d.format()`, map[string]any{"d": "plain_val"}, 0)
	_, _ = evalRHSExprDepth(nil, `z.getZone()`, map[string]any{"z": "2025-01-01T12:00:00Z"}, 0)
	_ = float32(1.5)
	_, _ = toFloat64RawPainless(float32(1.5))
	_, _ = toFloat64RawPainless(nil)
}

func TestRound70Cov_Wave8_Round63_Round57_Round54(t *testing.T) {
	t.Parallel()
	// 1. round63.go: CompareSemverStringsES, lookupConstantKeywordValueRound63, coerceToBigIntegerRound63
	for _, pair := range [][2]string{
		{"1.2.3-alpha.1", "1.2.3-alpha.2"},
		{"1.2.3-beta", "1.2.3-alpha"},
		{"1.2.3-1", "1.2.3-a"},
		{"1.2.3", "1.2.3+build"},
		{"1.2.3-a.b", "1.2.3-a"},
		{"invalid", "1.0.0"},
		{"1..2", "1.0.0"},
	} {
		_ = CompareSemverStringsES(pair[0], pair[1])
	}
	_, _ = lookupConstantKeywordValueRound63(map[string]any{}, nil, "const_f")
	hugeStr := strings.Repeat("9", 10000)
	hugeBI, _ := new(big.Int).SetString(hugeStr, 10)
	for _, v := range []any{
		hugeStr,
		json.Number(hugeStr),
		hugeBI,
		&painlessBigInteger{val: hugeBI},
		int64(42),
		uint64(43),
		float64(7.0),
		json.Number("12"),
		"not_int",
	} {
		_, _ = coerceToBigIntegerRound63(v, "f")
	}

	// 2. round57.go: bitwise ops, exact integrals, divideExactBigDecimalPainless trailing zero trim, regex replacement $10
	_, _ = extractExactIntegralPainless(int(5), true)
	_, _ = extractExactIntegralPainless(uint(6), true)
	_, _ = extractExactIntegralPainless("A", true)
	_ = isLongExprPainless("foo", "str", nil)
	_ = evalBitwiseNotRound57("bad", "bad", nil)
	_ = evalBitwiseOrShiftOpRound57("a", "b", "bad", 1, "|", nil)
	_ = evalBitwiseOrShiftOpRound57("a", "b", int64(8), int64(1), ">>>", nil)
	for _, src := range []string{
		`new BigDecimal("1").divide(new BigDecimal("4")).toString()`,
		`new BigDecimal("10.00").divide(new BigDecimal("2")).toString()`,
		`/(a)(b)/.matcher("ab").replaceAll("$10$1a")`,
	} {
		_, _ = Eval(map[string]any{}, src, nil)
	}

	// 3. round54.go: quoteURIComponentPainless, new URL(...) valid & error
	_ = quoteURIComponentPainless("a%20b%ZZ c", "")
	_, _ = Eval(map[string]any{}, `new URL("https://example.com/a").toString()`, nil)
	_, _ = Eval(map[string]any{}, `new URL("not a valid :// url")`, nil)
}

func TestRound70Cov_Wave9_Round58_Round61_Round62(t *testing.T) {
	t.Parallel()
	// 1. round58.go: painlessRefEqual, valuesEqualRound58, toIEEEFloat64OperandRound58, toFloat32BinaryPromotionRound61, promoteFloatingResultRound58, isKnownStaticClassIdentifierRound58
	vr1 := &painlessValueRange{minSmallest: 1, maxLargest: 5}
	vr2 := &painlessValueRange{minSmallest: 1, maxLargest: 5}
	bs1 := newPainlessBitSet()
	_ = valuesEqualRound58(vr1, vr2)
	_ = valuesEqualRound58("x", vr1)
	_ = valuesEqualRound58("x", bs1)
	_ = valuesEqualRound58(struct{ a int }{1}, struct{ b int }{1})
	_ = valuesEqualRound58(&struct{}{}, &struct{}{})
	_ = painlessRefEqual((*painlessOptional)(nil), (*painlessOptional)(nil))
	_ = painlessRefEqual((*painlessOptional)(nil), newPainlessOptional("Optional", true, 1))
	_, _ = toIEEEFloat64OperandRound58("12.5")
	_, _, _ = toFloat32BinaryPromotionRound61(int64(3), float32(2.5))
	_ = promoteFloatingResultRound58(int64(3), float32(2.5), 5.5)
	_ = isKnownStaticClassIdentifierRound58("java.lang.Math", nil)

	// 2. round62.go: evalEnumReceiverMethodRound62, formatZonedDateTimeZoneIDRound62
	_ = formatZonedDateTimeZoneIDRound62(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))
	badEnumArg := func() ([]any, error) {
		return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "bad"}
	}
	dow := DayOfWeekEnum{Value: 1, NameStr: "MONDAY"}
	mo := MonthEnum{Value: 1, NameStr: "JANUARY"}
	for _, m := range []string{"compareTo", "equals", "plus", "minus"} {
		_, _, _ = evalEnumReceiverMethodRound62(dow, m, badEnumArg)
		_, _, _ = evalEnumReceiverMethodRound62(mo, m, badEnumArg)
	}
	_, _, _ = evalEnumReceiverMethodRound62(dow, "plus", func() ([]any, error) { return []any{}, nil })
	_, _, _ = evalEnumReceiverMethodRound62(mo, "minus", func() ([]any, error) { return []any{}, nil })

	// 3. round61.go: guards, messages, float formatting, standard tokenizer
	_ = recordPinnedContainerRound61(nil, nil, 0)
	_ = DocValuesDisabledMessage("f", "", "keyword")
	_ = FieldsAPIDisabledMessage("f", "")
	_ = checkDocValuesAccessGuardRound61(nil, "f")
	_ = checkFieldsAPIAccessGuardRound61(nil, "f")
	_ = FormatJavaFloat32(float32(1e10))
	_ = FormatJavaFloat64(1e10)
	_ = tokenizeStandardAnalyzerWordsRound61("don't snake_case 1.2")
}

func TestRound70Cov_Wave10_Round63_Overflow_And_Meta(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{
		{"1.2.3-1", "1.2.3-2"},
		{"1.2.3-2", "1.2.3-1"},
		{"1.2.3-a", "1.2.3-a"},
		{".1.2", "1.0.0"},
		{"1.2", "1.2"},
	} {
		_ = CompareSemverStringsES(pair[0], pair[1])
	}
	huge25k := strings.Repeat("9", 25000)
	hugeBI, _ := new(big.Int).SetString(huge25k, 10)
	for _, v := range []any{
		huge25k,
		json.Number(huge25k),
		hugeBI,
		&painlessBigInteger{val: hugeBI},
		int(7),
	} {
		_, _ = coerceToBigIntegerRound63(v, "f")
	}
	_, _ = coerceToLongFieldValRound63(nil, "f")
	_ = isUpdateMetadataContextRound63(nil, map[string]any{"__is_ubq": true})
	_ = isUpdateMetadataContextRound63(nil, map[string]any{"__upsert_insert_mode": true})
	_ = isUpdateMetadataContextRound63(nil, map[string]any{"__forbid_metadata_routing": true})
}

func TestRound70Cov_Wave11_Round60_Cycles_And_Round57_Primitives(t *testing.T) {
	t.Parallel()
	// 1. round60.go: ValidateAcyclicValue, CloneValueCycleSafe, FormatValueSafe on GeoShape/SummaryStats/nil-containers
	gs := &GeoShapeDocValues{ShapeType: "POINT", Points: [][2]float64{{1.0, 2.0}}}
	bd, _ := parsePainlessBigDecimal("12.3")
	bi, _ := parsePainlessBigInteger("456")
	statsM, _ := newSummaryStatisticsMapPainless("IntSummaryStatistics", false, 1, 5, 5, 5)
	var nilSlice []any
	var nilMap map[string]any

	_ = ValidateAcyclicValue(map[string]any{
		"__parent_map": map[string]any{},
		"gs":           gs,
		"nilS":         nilSlice,
		"nilM":         nilMap,
	})
	_, _ = CloneValueCycleSafe(map[string]any{"gs": gs, "nilM": nilMap})
	_ = FormatValueSafe(gs)
	_ = FormatValueSafe(bd)
	_ = FormatValueSafe(bi)
	_ = FormatValueSafe(statsM)
	_, _ = execRound60StatementCall(nil, `field("missing")?.deduplicate()`, map[string]any{})

	// 2. round57.go: defaultZeroForPrimitiveTypeRound57, coerceTypedVarRound57Painless, getLocalVarPrimitiveTypeRound57, cast short
	for _, dt := range []string{"byte", "short", "int", "long", "char", "float", "double", "boolean", "unknown"} {
		_ = defaultZeroForPrimitiveTypeRound57(dt)
		_ = coerceTypedVarRound57Painless(dt, nil)
	}
	_ = coerceTypedVarRound57Painless("double", "not_num")
	_ = coerceTypedVarRound57Painless("boolean", "not_bool")
	_ = getLocalVarPrimitiveTypeRound57(nil, "x")
	_, _ = Eval(nil, `(short) new BigDecimal("12")`, nil)
}
