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
	"fmt"
	"strings"
	"testing"
)

func TestRound68Topup_Painless_BitSetBigDecBigIntJoinerComparator(t *testing.T) {
	t.Parallel()
	// 1. BitSet methods (evalRHSExprDepth + evalNumericBitSetJoinerComparatorMethodPainless).
	bsRes, err := Eval(nil, `
		BitSet bs1 = new BitSet();
		bs1.set(1);
		bs1.set(3, true);
		bs1.set(3, false);
		bs1.set(5, 8);
		bs1.set(10, 14, true);
		bs1.set(12, 13, false);
		bs1.flip(0);
		bs1.flip(20, 22);
		BitSet bs2 = BitSet.valueOf([255L]);
		boolean inter = bs1.intersects(bs2);
		bs1.or(bs2);
		bs1.xor(bs2);
		bs1.clear(20);
		bs1.clear(20, 22);
		String s1 = bs1.toString();
		bs1.clear();
		return [inter, s1, bs1.toString()];
	`, nil)
	if err != nil {
		t.Fatalf("BitSet script failed: %v", err)
	}
	bsSlice := bsRes.([]any)
	if bsSlice[0] != true || bsSlice[2] != "{}" {
		t.Fatalf("unexpected BitSet results: %#v", bsSlice)
	}
	for _, badBS := range []string{
		`BitSet b = new BitSet(); b.set(10000000);`,
		`BitSet b = new BitSet(); b.set(10000000, true);`,
		`BitSet b = new BitSet(); b.set(0, 10000000);`,
		`BitSet b = new BitSet(); b.set(0, 10000000, true);`,
		`BitSet b = new BitSet(); b.clear(0, 10000000);`,
		`BitSet b = new BitSet(); b.flip(0, 10000000);`,
		`BitSet b = new BitSet(); b.clear(-1);`,
	} {
		if _, err := Eval(nil, badBS, nil); err == nil {
			t.Fatalf("expected BitSet error for %q", badBS)
		}
	}

	// 2. BigDecimal, BigInteger, StringJoiner, Comparator.
	numRes, err := Eval(nil, `
		MathContext mc = new MathContext(4, RoundingMode.valueOf(4));
		BigDecimal bd1 = new BigDecimal('12.345');
		BigDecimal bd2 = BigDecimal.valueOf(250L, 2);
		def bdAdd = bd1.add(bd2, mc);
		def bdSub = bd1.subtract(bd2, mc);
		def bdMul = bd1.multiply(bd2, mc);
		def bdDiv = bd1.divide(bd2, 2, RoundingMode.valueOf('HALF_EVEN'));
		def bdDAR = bd1.divideAndRemainder(bd2, mc);
		def bdDIV = bd1.divideToIntegralValue(bd2);
		def bdRem = bd1.remainder(bd2);
		def bdPow = bd2.pow(2, mc);
		def bdScale = bd1.setScale(2, RoundingMode.valueOf(6));
		def bdMPL = bd1.movePointLeft(1);
		def bdMPR = bd1.movePointRight(1);
		def bdSPT = bd1.scaleByPowerOfTen(1);
		def bdRnd = bd1.round(mc);
		def bdMin = bd1.min(bd2);
		def bdMax = bd1.max(bd2);
		def bdPlus = bd1.plus(mc);
		int bdCmp = bd1.compareTo(bd2);

		BigInteger bi1 = BigInteger.valueOf(25L);
		BigInteger bi2 = new BigInteger('7');
		def biAdd = bi1.add(bi2);
		def biSub = bi1.subtract(bi2);
		def biMul = bi1.multiply(bi2);
		def biDiv = bi1.divide(bi2);
		def biRem = bi1.remainder(bi2);
		def biMod = bi1.mod(bi2);
		def biMP = bi1.modPow(bi2, new BigInteger('13'));
		def biMI = new BigInteger('3').modInverse(new BigInteger('11'));
		def biGCD = bi1.gcd(new BigInteger('15'));
		def biAnd = bi1.and(bi2);
		def biOr = bi1.or(bi2);
		def biXor = bi1.xor(bi2);
		def biAndNot = bi1.andNot(bi2);
		def biSL = bi2.shiftLeft(2);
		def biSR = bi1.shiftRight(1);
		boolean tb = bi1.testBit(0);
		def biSB = bi2.setBit(4);
		def biCB = bi1.clearBit(0);
		def biFB = bi2.flipBit(0);
		boolean prime = new BigInteger('17').isProbablePrime(10);
		def biPow0 = bi1.pow(0);
		def biPow1 = BigInteger.valueOf(1L).pow(5);
		def biPow3 = bi2.pow(3);
		int biCmp = bi1.compareTo(bi2);
		String biHex = bi1.toString(16);

		StringJoiner sjEmpty = new StringJoiner(',', '[', ']');
		sjEmpty.setEmptyValue('EMPTY');
		String sj0 = sjEmpty.toString();
		StringJoiner sj = new StringJoiner('|');
		sj.add('a').add(null).add('b');

		def cmp1 = Comparator.comparingInt(m -> m.a).thenComparingLong(m -> m.b).thenComparingDouble(m -> m.c);
		def cmp2 = Comparator.comparing(m -> m.s, Comparator.reverseOrder()).thenComparing(m -> m.a);
		int c1 = cmp1.compare(['a': 1, 'b': 2L, 'c': 1.5], ['a': 1, 'b': 3L, 'c': 1.5]);
		int c2 = cmp2.compare(['s': 'x', 'a': 1], ['s': 'y', 'a': 2]);

		return [
			bdAdd.toString(), bdSub.toString(), bdMul.toString(), bdDiv.toString(),
			bdDAR[0].toString(), bdDIV.toString(), bdRem.toString(), bdPow.toString(),
			bdScale.toString(), bdMPL.toString(), bdMPR.toString(), bdSPT.toString(),
			bdRnd.toString(), bdMin.toString(), bdMax.toString(), bdPlus.toString(), bdCmp,
			biAdd.toString(), biSub.toString(), biMul.toString(), biDiv.toString(),
			biRem.toString(), biMod.toString(), biMP.toString(), biMI.toString(),
			biGCD.toString(), biAnd.toString(), biOr.toString(), biXor.toString(),
			biAndNot.toString(), biSL.toString(), biSR.toString(), tb,
			biSB.toString(), biCB.toString(), biFB.toString(), prime,
			biPow0.toString(), biPow1.toString(), biPow3.toString(), biCmp, biHex,
			sj0, sj.toString(), c1, c2
		];
	`, nil)
	if err != nil {
		t.Fatalf("BigDecimal/BigInteger/Joiner/Comparator script failed: %v", err)
	}
	ns := numRes.([]any)
	if fmt.Sprint(ns[17]) != "32" || fmt.Sprint(ns[41]) != "19" || ns[42] != "EMPTY" || ns[43] != "a|null|b" {
		t.Fatalf("unexpected BigInt/Joiner results: %#v", ns)
	}
	for _, rmIdx := range []int{0, 1, 2, 3, 5, 7} {
		src := fmt.Sprintf("return RoundingMode.valueOf(%d);", rmIdx)
		if _, err := Eval(nil, src, nil); err != nil {
			t.Fatalf("RoundingMode.valueOf(%d) failed: %v", rmIdx, err)
		}
	}
	for _, badNum := range []string{
		`new BigDecimal('10').divide(new BigDecimal('0'));`,
		`new BigInteger('5').pow(-1);`,
		`new BigInteger('5').shiftLeft(10000000);`,
		`new BigInteger('5').shiftRight(10000000);`,
		`new BigInteger('5').testBit(-1);`,
		`new BigInteger('5').setBit(-1);`,
		`new BigInteger('5').clearBit(-1);`,
		`new BigInteger('5').flipBit(-1);`,
	} {
		if _, err := Eval(nil, badNum, nil); err == nil {
			t.Fatalf("expected error for %q", badNum)
		}
	}
}

func TestRound68Topup_Painless_StaticCallsMathIntegerUUIDPatternChar(t *testing.T) {
	t.Parallel()
	res, err := Eval(nil, `
		def ge0 = Math.getExponent(0.0);
		def geNaN = Math.getExponent(Double.NaN);
		def ge8 = Math.getExponent(8.0);
		def ulpNaN = Math.ulp(Double.NaN);
		def deg = Math.toDegrees(Math.PI);

		def isum = Integer.sum(10, 20);
		def lsum = Long.sum(10L, 20L);
		def dsum = Double.sum(1.5, 2.5);
		def imax = Integer.max(3, 9);
		def lmin = Long.min(3L, 9L);
		def dmax = Double.max(1.5, 2.5);
		def fmin = Float.min(1.5f, 2.5f);
		def ibc = Integer.bitCount(7);
		def lbc = Long.bitCount(15L);
		def ihob0 = Integer.highestOneBit(0);
		def ihob = Integer.highestOneBit(10);
		def lhob0 = Long.highestOneBit(0L);
		def lhob = Long.highestOneBit(10L);
		def ilob = Integer.lowestOneBit(12);
		def llob = Long.lowestOneBit(12L);
		def inlz = Integer.numberOfLeadingZeros(1);
		def lnlz = Long.numberOfLeadingZeros(1L);
		def intz = Integer.numberOfTrailingZeros(8);
		def lntz = Long.numberOfTrailingZeros(8L);
		def irl = Integer.rotateLeft(1, 3);
		def lrr = Long.rotateRight(8L, 2);
		def irev = Integer.reverse(1);
		def lrev = Long.reverse(1L);
		def irb = Integer.reverseBytes(0x01020304);
		def srb = Short.reverseBytes((short) 0x0102);
		def lrb = Long.reverseBytes(1L);
		def isig = Integer.signum(-5);
		def lsig = Long.signum(0L);
		def idec = Integer.decode('0x10');
		def disnan = Double.isNaN(Double.NaN);
		def disinf = Double.isInfinite(Double.POSITIVE_INFINITY);
		def disfin = Double.isFinite(42);

		def req1 = Objects.requireNonNullElse(null, 'fallback');
		def req2 = Objects.requireNonNullElse('ok', 'fallback');
		def oeq = Objects.equals('a', 'a');
		def sv = String.valueOf(['h', 'i']);
		def decUrl = Encoding.decodeBase64('aGVsbG8td29ybGQ_');

		def arr = [5, 2, 9, 1, 7];
		Arrays.sort(arr, 1, 4, Comparator.reverseOrder());
		int bsIdx = Arrays.binarySearch([1, 3, 5, 7, 9], 0, 5, 5, Comparator.naturalOrder());
		Arrays.fill(arr, 0, 2, 42);
		boolean eqA = Arrays.equals([1, 2], [1, 2, 3]);
		String tsA = Arrays.toString(null);
		int hcA = Arrays.hashCode(null);
		def arr2 = [0, 0, 0];
		Arrays.setAll(arr2, i -> i * 10);
		Arrays.parallelSetAll(arr2, i -> i + 1);
		Arrays.parallelPrefix(arr2, 0, 3, (a, b) -> a + b);
		def stArr = Arrays.stream([10, 20, 30, 40], 1, 3).toArray();

		def isOf = IntStream.of(1, 2, 3).sum();
		def lsOf = LongStream.of(4L, 5L).sum();
		def dsOf = DoubleStream.of(1.5, 2.5).sum();

		def mOf = Map.of('k1', 1, 'k2', 2);
		def mEntries = Map.ofEntries(Map.entry('a', 10), Map.entry('b', 20));
		def sMap = Collections.singletonMap('solo', 99);

		def clist = [3, 1, 4, 1, 5];
		def cmin = Collections.min(clist, Comparator.naturalOrder());
		int cbs = Collections.binarySearch([1, 3, 5, 7], 5, Comparator.naturalOrder());
		int cfreq = Collections.frequency(clist, 1);
		Collections.swap(clist, 0, 1);
		Collections.rotate(clist, -1);
		Collections.replaceAll(clist, 1, 9);
		Collections.sort(clist, Comparator.reverseOrder());
		Collections.reverse(clist);
		Collections.fill(clist, 7);

		String u1 = UUID.randomUUID();
		String u2 = UUID.nameUUIDFromBytes('hello');
		String u3 = UUID.fromString('550e8400-e29b-41d4-a716-446655440000');

		Pattern pat = Pattern.compile('[a-z]+', Pattern.CASE_INSENSITIVE);
		boolean pmat = Pattern.matches('^abc$', 'abc');
		String pquo = Pattern.quote('a.b*c');
		String mquo = Matcher.quoteReplacement('$1\\x');
		Matcher mat = pat.matcher('123 abc 456');
		boolean f0 = mat.find(2);
		mat.reset('xyz');
		boolean f1 = mat.find();
		mat.reset(null);

		def chChecks = [
			Character.charCount(0x1F600),
			Character.isValidCodePoint(65),
			Character.isBmpCodePoint(65),
			Character.isSupplementaryCodePoint(0x1F600),
			Character.isHighSurrogate('\uD83D'),
			Character.isLowSurrogate('\uDE00'),
			Character.isSurrogate('\uD83D'),
			Character.isSurrogatePair('\uD83D', '\uDE00'),
			Character.toCodePoint('\uD83D', '\uDE00'),
			Character.codePointAt('A', 0),
			Character.codePointBefore('AB', 2),
			Character.codePointCount('AB', 0, 2),
			Character.getNumericValue('9'),
			Character.getType('A'),
			Character.compare('a', 'b'),
			Character.isDigit('5'),
			Character.isLetter('a'),
			Character.isLetterOrDigit('a'),
			Character.isAlphabetic('a'),
			Character.isWhitespace(' '),
			Character.isSpaceChar(' '),
			Character.isUpperCase('A'),
			Character.isLowerCase('a'),
			Character.isTitleCase('A'),
			Character.toUpperCase('a'),
			Character.toLowerCase('A'),
			Character.toTitleCase('a'),
			Character.isIdeographic(0x4E00),
			Character.isJavaIdentifierStart('a'),
			Character.isJavaIdentifierPart('1'),
			Character.isISOControl(0),
			Character.isDefined('a'),
			Character.digit('f', 16),
			Character.forDigit(15, 16),
			Character.reverseBytes('A'),
			Character.highSurrogate(0x1F600),
			Character.lowSurrogate(0x1F600),
			Character.isMirrored('('),
			Character.hashCode('a'),
			Character.getName(65)
		];

		return [
			ge0, Double.isNaN(ulpNaN), ge8, geNaN, deg,
			isum, lsum, dsum, imax, lmin, dmax, fmin,
			ibc, lbc, ihob0, ihob, lhob0, lhob, ilob, llob,
			inlz, lnlz, intz, lntz, irl, lrr, irev, lrev,
			irb, srb, lrb, isig, lsig, idec, disnan, disinf, disfin,
			req1, req2, oeq, sv, decUrl, bsIdx, eqA, tsA, hcA,
			arr2, stArr, isOf, lsOf, dsOf, mOf, mEntries, sMap,
			cmin, cbs, cfreq, clist, u1 != '', u2 != '', u3,
			pmat, pquo, mquo, f0, f1, chChecks
		];
	`, nil)
	if err != nil {
		t.Fatalf("StaticCalls script failed: %v", err)
	}
	s := res.([]any)
	if fmt.Sprint(s[0]) != "-1023" || s[1] != true || fmt.Sprint(s[2]) != "3" || fmt.Sprint(s[3]) != "1024" {
		t.Fatalf("unexpected Math results: %#v", s[:5])
	}
	if s[37] != "fallback" || s[38] != "ok" || s[39] != true || s[40] != "hi" || fmt.Sprint(s[48]) != "6" {
		t.Fatalf("unexpected Objects/String/Stream results: %#v", s[37:52])
	}
	for _, bad := range []string{
		`Objects.requireNonNull(null);`,
		`UUID.fromString('not-a-uuid');`,
		`Map.of('a', 1, 'a', 2);`,
		`Map.ofEntries(Map.entry('a', 1), Map.entry('a', 2));`,
		`Pattern.compile(null);`,
		`Pattern.compile('[a-z]+').matcher('abc').find(-1);`,
	} {
		if _, err := Eval(nil, bad, nil); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestRound68Topup_Painless_TemporalCalendarAndFormatting(t *testing.T) {
	t.Parallel()
	res, err := Eval(nil, `
		def yn = Year.now('UTC');
		def y24 = Year.of(2024);
		def yLeap = Year.isLeap(2024);
		def yFrom = Year.from('2024-03-15');
		def yDay = y24.atDay(60);
		def yMo1 = y24.atMonth(3);
		def yMo2 = y24.atMonth('APRIL');
		def yPlus = y24.plusYears(1).minusYears(1).withYear(2025);
		def yDec = y24.plus(2, ChronoUnit.DECADES).plus(1, ChronoUnit.CENTURIES).plus(1, ChronoUnit.MILLENNIA);
		def yPer = y24.plus(Period.ofYears(3)).minus(Period.ofYears(1));
		int yCmp = y24.compareTo(yPlus);

		def mdn = MonthDay.now();
		def md1 = MonthDay.of('MARCH', 15);
		def md2 = MonthDay.from('2024-04-01');
		def mdY = md1.atYear(2024);
		boolean mdValid = MonthDay.of('FEBRUARY', 29).isValidYear(2023);
		def mdMod = md1.withMonth(5).withDayOfMonth(20);
		int mdCmp = md1.compareTo(md2);
		def yMD = y24.atMonthDay(md1);

		def dow = DayOfWeek.of(1).plus(2).minus(1);
		def mo = Month.valueOf('MARCH').plus(2).minus(1);

		def ldNow = LocalDate.now();
		def ldEpoch = LocalDate.ofEpochDay(100);
		def ltNow = LocalTime.now();
		def ldtNow = LocalDateTime.now();
		def ymNow = YearMonth.now();
		def zdtNow = ZonedDateTime.now('UTC');
		def zdtOfInst = ZonedDateTime.ofInstant(Instant.ofEpochSecond(1700000000L, 500L), 'UTC');
		def instNow = Instant.now();
		def instMs = Instant.ofEpochMilli(1700000000000L);
		def zId = ZoneId.of('UTC');
		def zOff0 = ZoneOffset.ofHours(0);
		def zOffP = ZoneOffset.ofHours(2);
		def zOffN = ZoneOffset.ofHours(-5);

		def dDays = Duration.ofDays(1);
		def dHrs = Duration.ofHours(2);
		def dMin = Duration.ofMinutes(3);
		def dSec = Duration.ofSeconds(4, 500);
		def dMs = Duration.ofMillis(6);
		def dNs = Duration.ofNanos(7);
		def dBet = Duration.between(Instant.parse('2024-03-15T10:00:00Z'), Instant.parse('2024-03-15T12:30:00Z'));

		def p1 = Period.of(1, 2, 3);
		def p2 = Period.ofYears(1).plusMonths(2).plusWeeks(1).minusDays(3);
		def pBet1 = Period.between('2024-01-31', '2024-03-15');
		def pBet2 = Period.between('2024-03-15', '2024-01-31');
		def pSum = p1.plus(Period.ofDays(2)).minus(Period.ofDays(1));

		def cuDays = ChronoUnit.DAYS.between('2024-03-01', '2024-03-15');
		def ld1 = LocalDate.parse('2024-03-15');
		def glYear = ld1.getLong(ChronoField.YEAR);
		def rngDom = ld1.range(ChronoField.DAY_OF_MONTH);
		boolean supInst = Instant.parse('2024-03-15T00:00:00Z').isSupported(ChronoField.INSTANT_SECONDS);
		boolean supUnit = ld1.isSupported(ChronoUnit.DAYS);
		def wCF = ld1.with(ChronoField.YEAR, 2026);
		def wAdj = ld1.with(TemporalAdjusters.lastDayOfMonth());
		def uPer = ld1.until(LocalDate.parse('2024-04-20'));
		def uDays = ld1.until(LocalDate.parse('2024-03-20'), ChronoUnit.DAYS);
		def du1 = ld1.datesUntil(LocalDate.parse('2024-03-18'));
		def du2 = ld1.datesUntil(LocalDate.parse('2024-03-20'), Period.ofDays(2));
		def atOff = LocalTime.parse('10:20:30').atOffset('+02:00');
		def atDt = LocalTime.parse('10:20:30').atDate(ld1);
		def atTm1 = ld1.atTime(LocalTime.parse('10:20:30'));
		def atTm2 = ld1.atTime(10, 20, 30, 0);
		def sod1 = ld1.atStartOfDay();
		def sod2 = ld1.atStartOfDay('UTC');
		def adjs = [
			ld1.with(TemporalAdjusters.firstDayOfMonth()),
			ld1.with(TemporalAdjusters.firstDayOfNextMonth()),
			ld1.with(TemporalAdjusters.firstDayOfYear()),
			ld1.with(TemporalAdjusters.lastDayOfYear()),
			ld1.with(TemporalAdjusters.firstDayOfNextYear()),
			ld1.with(TemporalAdjusters.next(DayOfWeek.MONDAY)),
			ld1.with(TemporalAdjusters.nextOrSame(DayOfWeek.FRIDAY)),
			ld1.with(TemporalAdjusters.previous(DayOfWeek.MONDAY)),
			ld1.with(TemporalAdjusters.previousOrSame(DayOfWeek.FRIDAY)),
			ld1.with(TemporalAdjusters.firstInMonth(DayOfWeek.MONDAY)),
			ld1.with(TemporalAdjusters.lastInMonth(DayOfWeek.FRIDAY)),
			ld1.with(TemporalAdjusters.dayOfWeekInMonth(2, DayOfWeek.MONDAY))
		];

		return [
			yn != null, yLeap, yFrom.toString(), yDay, yMo1.toString(), yMo2.toString(),
			yDec.toString(), yPer.toString(), yCmp, mdn != null, mdY, mdValid, mdMod.toString(),
			mdCmp, yMD, dow, mo, ldNow != null, ldEpoch, ltNow != null, ldtNow != null,
			ymNow != null, zdtNow != null, zdtOfInst, instNow != null, instMs,
			zId, zOff0, zOffP, zOffN, dDays.toHours(), dHrs.toHours(), dMin.toMinutes(),
			dSec.getSeconds(), dMs.toMillis(), dNs.getNano(), dBet.toMinutes(),
			p2.toString(), pBet1.toString(), pBet2.toString(), pSum.toString(),
			cuDays, glYear, rngDom != null, supInst, supUnit, wCF, wAdj,
			uPer.toString(), uDays, du1.size(), du2.size(), atOff.toString(),
			atDt, atTm1, atTm2, sod1, sod2, adjs
		];
	`, nil)
	if err != nil {
		t.Fatalf("Temporal script failed: %v", err)
	}
	s := res.([]any)
	if s[1] != true || s[3] != "2024-02-29" || s[15].(DayOfWeekEnum).NameStr != "TUESDAY" || s[16].(MonthEnum).NameStr != "APRIL" {
		t.Fatalf("unexpected Temporal results: %#v", s[:18])
	}
	if fmt.Sprint(s[41]) != "14" || fmt.Sprint(s[42]) != "2024" || s[47] != "2024-03-31" {
		t.Fatalf("unexpected ChronoUnit/TemporalAdjusters results: %#v", s[41:50])
	}
}

func TestRound68Topup_Painless_CollectionsMutationsStreamsAndBuilders(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"list":   []any{"a", "b", "c"},
		"counts": map[string]any{"x": int64(1)},
		"num":    int64(10),
	}
	params := map[string]any{
		"pList":           []any{int64(10), int64(20), int64(30)},
		"pMap":            map[string]any{"k": int64(1)},
		"_ctx_op":         "index",
		"_ctx_id":         "id1",
		"_ctx_index":      "idx1",
		"__is_update_doc": true,
	}
	res, err := Eval(doc, `
		class Base {
			int bx = 5;
			int getBx() { return this.bx; }
		}
		class Sub extends Base {
			static int sCnt = 1;
			Map box = ['v': 10];
			Sub() { super.bx = 7; }
			int testSuper() { return super.getBx(); }
			Map getBox() { return this.box; }
		}
		Sub sub = new Sub();
		Sub.sCnt += 4;
		sub.getBox().v += 5;
		int supV = sub.testSuper();

		ctx._source.list.set(1, 'B');
		ctx._source.list.addAll(['d', 'e']);
		ctx._source.list.removeIf(x -> x == 'd');
		ctx._source.list.removeAll(['e']);
		ctx._source.list.retainAll(['a', 'B', 'c']);

		def locList = [1, 2, 3];
		locList.set(0, 99);
		locList.addAll(1, [50, 60]);
		locList.addAll([70]);
		locList.removeIf(x -> x == 60);
		locList.removeAll([70]);
		locList.retainAll([99, 50, 2]);
		locList.remove(1);

		params.put('addedKey', 42);
		def remP = params.remove('addedKey');
		def locMap = ['k1': 10];
		def cia = locMap.computeIfAbsent('k2', k -> 20);
		def comp = locMap.compute('k1', (k, v) -> v + 5);
		def cip = locMap.computeIfPresent('k2', (k, v) -> v * 2);
		def cipMiss = locMap.computeIfPresent('nope', (k, v) -> 99);
		def mrg1 = locMap.merge('k3', 7, (a, b) -> a + b);
		def mrg2 = locMap.merge('k3', 3, (a, b) -> a + b);
		def mrgDel = locMap.merge('k3', 1, (a, b) -> null);

		StringBuilder sb = new StringBuilder('hello');
		StringBuilder sb2 = new StringBuilder('WORLD');
		sb.append(sb2, 0, 2);
		sb.insert(1, 'XY');
		sb.delete(1, 3);
		sb.deleteCharAt(0);
		sb.setLength(3);
		sb.setLength(5);
		boolean ce = 'elloW'.substring(0, 3).contentEquals(new StringBuilder('ell'));
		String fmtd = '%s:%d'.formatted('v', 9);
		String sFromArr = new String(['a', 'b', 'c'], 1, 2);
		String sFromSB = new String(new StringBuilder('abc'));

		def sp1 = 'a,b,c'.split(',', 2);
		def sp2 = 'ab'.split('', 0);
		def sp3 = /,/.split('a,b,c', 2);

		def stArr = Stream.iterate(1, n -> n + 1).limit(5).skip(1).peek(x -> x + 1).distinct().sorted().toArray();
		def stStats = IntStream.range(1, 5).summaryStatistics();
		def stAvg = IntStream.range(1, 5).average();
		def stMin = IntStream.range(1, 5).min();
		def stMax = IntStream.range(1, 5).max();
		def stFirst = IntStream.range(1, 5).findFirst();
		def stRed = IntStream.range(1, 5).reduce(10, (a, b) -> a + b);
		def stConcat = Stream.concat(IntStream.range(1, 3), IntStream.range(3, 5)).toArray();

		def optMap = Optional.of(5).map(x -> x * 2).filter(x -> x == 10).orElseGet(() -> 99);
		def optEmpty = Optional.empty().map(x -> x * 2).filter(x -> true).orElseGet(() -> 99);

		def colMap = [['k': 'a', 'v': 1], ['k': 'a', 'v': 2], ['k': 'b', 'v': 3]].stream().collect(Collectors.toMap(m -> m.k, m -> m.v, (a, b) -> a + b));
		def colUnmod = [['k': 'x', 'v': 5]].stream().collect(Collectors.toUnmodifiableMap(m -> m.k, m -> m.v));
		def colGrp = ['a', 'bb', 'c'].stream().collect(Collectors.groupingBy(s -> s.length(), Collectors.counting()));
		def colRed1 = [1, 2, 3].stream().collect(Collectors.reducing((a, b) -> a + b));
		def colRed2 = [1, 2, 3].stream().collect(Collectors.reducing(10, (a, b) -> a + b));

		def md = metadata();
		md.op = 'delete';

		return [
			Sub.sCnt, sub.getBox().v, supV,
			ctx._source.list, locList, remP,
			cia, comp, cip, cipMiss, mrg1, mrg2, mrgDel,
			ce, fmtd, sFromArr, sFromSB, sp1, sp2, sp3,
			stArr, stStats.getSum(), stAvg.getAsDouble(), stMin.getAsInt(), stMax.getAsInt(), stFirst.getAsInt(), stRed, stConcat,
			optMap, optEmpty, colMap, colUnmod, colGrp, colRed1.get(), colRed2, md.op
		];
	`, params)
	if err != nil {
		t.Fatalf("CollectionsMutationsStreams script failed: %v", err)
	}
	s := res.([]any)
	if fmt.Sprint(s[0]) != "1" || fmt.Sprint(s[1]) != "15" || fmt.Sprint(s[2]) != "7" {
		t.Fatalf("unexpected user class results: %#v", s[:3])
	}
	if s[13] != true || s[14] != "v:9" || s[15] != "bc" || s[16] != "abc" {
		t.Fatalf("unexpected String/StringBuilder results: %#v", s[13:17])
	}
	if fmt.Sprint(s[26]) != "20" || fmt.Sprint(s[28]) != "10" || fmt.Sprint(s[29]) != "99" || s[35] != "delete" {
		t.Fatalf("unexpected stream/optional/metadata results: %#v", s[26:])
	}
}

func TestRound68Topup_Painless_Round60WrappersProcessorsMovingFnAndVectors(t *testing.T) {
	t.Parallel()
	doc := map[string]any{
		"geo":    map[string]any{"lat": 37.77, "lon": -122.41},
		"nums":   []any{int64(10), int64(20), int64(20)},
		"score":  "12.5",
		"dt":     "2024-03-15T10:00:00Z",
		"vec":    []any{3.0, 4.0},
		"txt":    "  Hello World  ",
		"csv":    "a,b,c",
		"jstr":   `{"x": 1, "y": "hi"}`,
		"enc":    "hello%20world",
		"uri":    "https://user:pass@example.com:8443/a/b.html?q=1#frag",
		"sz":     "2kb",
		"nested": map[string]any{"old": "val"},
	}
	params := map[string]any{
		"__field_types": map[string]string{
			"geo": "geo_point",
			"dt":  "date",
			"vec": "dense_vector",
		},
		"__dense_vector_dims": map[string]int{"vec": 2},
		"__dense_vector_elem": map[string]string{"vec": "float"},
	}
	res, err := Eval(doc, `
		def fn = x -> x * 2;
		def cons = x -> { def t = x; };
		cons.accept(1);
		def fApply = fn.apply(5);
		int fInt = fn.applyAsInt(5);
		long fLong = fn.applyAsLong(5);
		double fDbl = fn.applyAsDouble(5.5);
		def pred = x -> x > 3;
		boolean fTest = pred.test(5);

		def gp1 = new GeoPoint(37.77, -122.41);
		def gp2 = new GeoPoint(34.05, -118.24);
		double ad1 = gp1.arcDistance(gp2);
		double ad2 = gp1.arcDistance(34.05, -118.24);
		double pd1 = gp1.planeDistance(gp2);
		double pd2 = gp1.planeDistance(34.05, -118.24);
		double ghd = gp1.geohashDistance('9q5ctr');
		double docAD = doc['geo'].arcDistance(34.05, -118.24);

		Version v1 = new Version('7.10.0');
		Version v2 = new Version('7.11.0');
		int vCmp = v1.compareTo(v2);
		boolean vEq = v1.equals('7.10.0');

		BytesRef br = new BytesRef([104, 105]);
		String brStr = br.utf8ToString();

		def fv = field('nums');
		fv.deduplicate();
		def fvVals = fv.getValues();
		def fvV0 = fv.getValue(0, -1);
		def fvBI = field('nums').asBigInteger(0, 0);
		def fvL = field('nums').asLong(0, 0L);
		def fvD = field('score').asDouble(0.0);
		def fvDt = field('dt').asDate();
		def fvGP = field('geo').asGeoPoint();
		def fvStr = field('score').asString('none');

		def sat = saturation(10.0, 2.0);
		def sig = sigmoid(10.0, 2.0, 1.0);
		def dNL = decayNumericLinear(0.0, 10.0, 1.0, 0.5, 5.0);
		def dNE = decayNumericExp(0.0, 10.0, 1.0, 0.5, 5.0);
		def dNG = decayNumericGauss(0.0, 10.0, 1.0, 0.5, 5.0);
		def dDL = decayDateLinear('2024-03-15T00:00:00Z', '10d', '1d', 0.5, '2024-03-20T00:00:00Z');
		def dGL = decayGeoLinear([37.77, -122.41], '100km', '1km', 0.5, [37.80, -122.40]);
		def rs1 = randomScore(42);
		def rs2 = randomScore(42, 'score');
		def dp = dotProduct([1.0f, 0.0f], 'vec');
		def cs = cosineSimilarity([3.0f, 4.0f], 'vec');
		def l1 = l1norm([1.0f, 1.0f], 'vec');
		def l2 = l2norm([0.0f, 0.0f], 'vec');

		def pLower = Processors.lowercase('ABC');
		def pUpper = Processors.uppercase('abc');
		def pTrim = Processors.trim('  hi  ');
		def pGsub = Processors.gsub('a1b2', '\\d', 'X');
		def pSplit = Processors.split('a,b,c', ',');
		def pJoin = Processors.join(['x', 'y'], ':');
		def pConv = Processors.convert('42', 'integer');
		def pJson = Processors.json('{"k":1}');
		def pUrl = Processors.urlDecode('hello+world%21');
		def pCid = Processors.communityId('192.168.1.1', '10.0.0.1', 6, 'tcp', 12345, 80, 0, 0, 0);
		def pUri = Processors.uriParts('https://user:pass@example.com:8443/a/b.html?q=1#frag');
		def pBytes = Processors.bytes('2kb');

		Processors.lowercase(ctx._source, 'txt');
		Processors.trim(ctx._source, 'txt');
		Processors.split(ctx._source, 'csv', ',');
		Processors.append(ctx._source, 'csv', 'd');
		Processors.join(ctx._source, 'csv', '|');
		Processors.convert(ctx._source, 'score', 'double');
		Processors.json(ctx._source, 'jstr', 'parsed_j');
		Processors.urlDecode(ctx._source, 'enc');
		Processors.rename(ctx._source, 'nested.old', 'nested.new');
		Processors.remove(ctx._source, 'sz');

		def mfVals = [1.0, 2.0, 3.0, 4.0, 5.0];
		def mfMax = MovingFunctions.max(mfVals);
		def mfMin = MovingFunctions.min(mfVals);
		def mfSum = MovingFunctions.sum(mfVals);
		def mfAvg = MovingFunctions.unweightedAvg(mfVals);
		def mfLW = MovingFunctions.linearWeightedAvg(mfVals);
		def mfEwma = MovingFunctions.ewma(mfVals, 0.5);
		def mfHolt = MovingFunctions.holt(mfVals, 0.5, 0.3);
		def mfHW = MovingFunctions.holtWinters(mfVals, 0.5, 0.3, 0.2, 2, false);
		def mfSD = MovingFunctions.stdDev(mfVals, mfAvg);

		def gx = grok('%{INT:num}').extract('42');
		def dx = dissect('%{a}-%{b}').extract('foo-bar');
		def locTag = Locale.forLanguageTag('en-US');
		def u1 = new URI('https', 'example.com', '/path', 'frag');
		def u2 = new URL('http://example.com:80/a');
		boolean sf = u2.sameFile(new URL('http://example.com/a'));

		return [
			fApply, fInt, fLong, fDbl, fTest,
			ad1 > 0, ad2 > 0, pd1 > 0, pd2 > 0, ghd > 0, docAD > 0,
			vCmp < 0, vEq, brStr, fvVals, fvV0, fvBI.toString(), fvL, fvD, fvDt != null, fvGP != null, fvStr,
			sat > 0, sig > 0, dNL > 0, dNE > 0, dNG > 0, dDL > 0, dGL > 0, rs1 >= 0, rs2 >= 0,
			dp, cs, l1, l2,
			pLower, pUpper, pTrim, pGsub, pSplit, pJoin, pConv, pJson, pUrl, pCid, pUri, pBytes,
			ctx._source.txt, ctx._source.csv, ctx._source.score, ctx._source.enc,
			mfMax, mfMin, mfSum, mfAvg, mfLW, mfEwma, mfHolt, mfHW, mfSD,
			gx.num, dx.a, locTag, u1.toString(), sf
		];
	`, params)
	if err != nil {
		t.Fatalf("Round60 wrappers/processors/movingfn script failed: %v", err)
	}
	s := res.([]any)
	if fmt.Sprint(s[0]) != "10" || s[4] != true || s[11] != true || s[12] != true || s[13] != "hi" {
		t.Fatalf("unexpected wrapper results: %#v", s[:15])
	}
	if s[35] != "abc" || s[36] != "ABC" || s[37] != "hi" || s[38] != "aXbX" || s[47] != "hello world" {
		t.Fatalf("unexpected processor results: %#v", s[35:50])
	}
	if s[60] != "42" || s[61] != "foo" || s[62] != "en-US" {
		t.Fatalf("unexpected grok/dissect/locale results: %#v", s[60:])
	}

	// FieldDocVal write-mode + dense_vector $()/field() coverage.
	wDoc := map[string]any{"a": "one", "b": []any{int64(1), int64(2)}}
	wfdv := &FieldDocVal{Doc: wDoc, Params: map[string]any{}, WriteMode: true}
	wRes, err := Eval(wDoc, `
		def aVal = w.$('a');
		def missVal = w.$('missing_f', 'defVal');
		def exBefore = w.exists();
		w.field('a').set('two');
		w.field('b').append(3);
		def bVals = w.field('b').getValues();
		return [aVal, missVal, exBefore, w.field('a').get(), bVals];
	`, map[string]any{"w": wfdv})
	if err != nil {
		t.Fatalf("FieldDocVal write-mode failed: %v", err)
	}
	ws := wRes.([]any)
	if ws[0] != "one" || ws[1] != "defVal" || ws[2] != true || ws[3] != "two" {
		t.Fatalf("unexpected FieldDocVal results: %#v", ws)
	}
	if !strings.Contains(fmt.Sprint(ws[4]), "3") {
		t.Fatalf("expected appended 3 in bVals: %#v", ws[4])
	}
}
