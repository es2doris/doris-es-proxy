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

func TestRound82_BigDecimalDivideBitAndScaleBounds(t *testing.T) {
	t.Parallel()

	// Iterated BigDecimal.divide using BigDecimal.valueOf(2).pow(9999).movePointLeft(9999)
	// must fail fast on bit-length pre-check instead of allocating unbounded big.Ints.
	start := time.Now()
	_, err := Eval(nil, `
		BigDecimal step = BigDecimal.valueOf(2).pow(9999).movePointLeft(9999);
		BigDecimal acc = BigDecimal.valueOf(1);
		for (int i = 0; i < 10; i++) {
			acc = acc.divide(step);
		}
		return acc.toString();
	`, nil)
	if err == nil {
		t.Fatal("expected error from iterated BigDecimal.divide bit-length overflow")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("BigDecimal.divide loop did not fail fast (took %v)", time.Since(start))
	}

	// Iterated division pushing exactScale past maxBigDecimalScale (10000).
	_, err = Eval(nil, `
		BigDecimal d = BigDecimal.valueOf(2).pow(9999).movePointLeft(9999);
		for (int i = 0; i < 5; i++) {
			d = d.divide(BigDecimal.valueOf(5));
		}
		return d.toString();
	`, nil)
	if err == nil {
		t.Fatal("expected error when BigDecimal.divide exactScale exceeds maxBigDecimalScale")
	}

	// Direct divideExactBigDecimalPainless pre-checks before Exp/Mul/Lsh:
	// 1. exactScale64 > maxBigDecimalScale (e.g., 1 / 2^15000).
	pow2Large := new(big.Int).Lsh(big.NewInt(1), 15000)
	if _, err := divideExactBigDecimalPainless(
		newPainlessBigDecimal(big.NewInt(1), 0),
		newPainlessBigDecimal(pow2Large, 0),
	); err == nil {
		t.Fatal("expected error for exactScale64 > maxBigDecimalScale")
	}

	// 2. exactScale64 < -maxBigDecimalScale.
	if _, err := divideExactBigDecimalPainless(
		newPainlessBigDecimal(big.NewInt(1), -maxBigDecimalScale),
		newPainlessBigDecimal(big.NewInt(1), 1),
	); err == nil {
		t.Fatal("expected error for exactScale64 < -maxBigDecimalScale")
	}

	// 3. c2 > c5 bit-length pre-check: scale stays in bounds (-10000 + 29000? wait: use prefScale=-10000, c2=20000, num=2^20000 -> bits > 65536).
	// Wait: 5^20000 alone is ~46438 bits; with num = 3^15000 (~23774 bits), product > 65536 bits while exactScale = 10000.
	numLarge := new(big.Int).Exp(big.NewInt(3), big.NewInt(15000), nil)
	denPow2 := new(big.Int).Lsh(big.NewInt(1), 20000)
	if _, err := divideExactBigDecimalPainless(
		newPainlessBigDecimal(numLarge, -maxBigDecimalScale),
		newPainlessBigDecimal(denPow2, 0),
	); err == nil {
		t.Fatal("expected error for c2 > c5 bit-length pre-check")
	}

	// 4. c5 > c2 left-shift pre-check: prefScale=-10000, c5=20000 -> exactScale=10000, num=2^46000 -> 46001 + 20000 > 65536.
	denPow5 := new(big.Int).Exp(big.NewInt(5), big.NewInt(20000), nil)
	numPow2 := new(big.Int).Lsh(big.NewInt(1), 46000)
	if _, err := divideExactBigDecimalPainless(
		newPainlessBigDecimal(numPow2, -maxBigDecimalScale),
		newPainlessBigDecimal(denPow5, 0),
	); err == nil {
		t.Fatal("expected error for c5 > c2 left-shift bit-length pre-check")
	}

	// Legitimate BigDecimal.divide operations continue to work cleanly.
	res, err := Eval(nil, `
		BigDecimal a = new BigDecimal("10.00");
		BigDecimal b = new BigDecimal("4");
		BigDecimal c = new BigDecimal("1").divide(new BigDecimal("8"));
		return [a.divide(b).toString(), c.toString()];
	`, nil)
	if err != nil {
		t.Fatalf("legitimate BigDecimal.divide failed: %v", err)
	}
	arr, ok := res.([]any)
	if !ok || len(arr) != 2 || arr[0] != "2.50" || arr[1] != "0.125" {
		t.Fatalf("unexpected legitimate BigDecimal.divide result: %#v", res)
	}
}

func TestRound82_StringJoinerAndCollectorsJoiningBounds(t *testing.T) {
	t.Parallel()

	// 1. StringJoiner self-merge loop (.merge(sj)) must fail fast without OOM.
	start := time.Now()
	_, err := Eval(nil, `
		StringJoiner sj = new StringJoiner(",");
		sj.add("A");
		for (int i = 0; i < 30; i++) {
			sj.merge(sj);
		}
		return sj.toString();
	`, nil)
	if err == nil {
		t.Fatal("expected bounded-size error from StringJoiner.merge loop")
	}
	if !strings.Contains(err.Error(), "exceeds max length") {
		t.Fatalf("expected max length error from StringJoiner.merge loop, got: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("StringJoiner.merge loop did not fail fast (took %v)", time.Since(start))
	}

	// 2. StringJoiner.add accounting for prefix, suffix, and delimiter lengths.
	_, err = Eval(nil, `
		StringJoiner sj = new StringJoiner(",", "PRE", "SUF");
		String chunk = "A".repeat(400000);
		sj.add(chunk);
		sj.add(chunk);
		sj.add(chunk);
		return sj.toString();
	`, nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds max length") {
		t.Fatalf("expected max length error from StringJoiner.add, got: %v", err)
	}

	// StringJoiner.add failing strictly due to prefix + suffix + delimiter pushing over MaxPainlessStringBytes.
	bigPrefix := strings.Repeat("P", 10)
	bigSuffix := strings.Repeat("S", 10)
	chunkHalf := strings.Repeat("X", MaxPainlessStringBytes-20)
	if _, err := Eval(nil, `
		StringJoiner sj = new StringJoiner(",", params.p, params.s);
		sj.add(params.c);
		sj.add("Y");
		return sj.toString();
	`, map[string]any{"p": bigPrefix, "s": bigSuffix, "c": chunkHalf}); err == nil || !strings.Contains(err.Error(), "exceeds max length") {
		t.Fatalf("expected max length error accounting for prefix/suffix/delim, got: %v", err)
	}

	// 3. Collectors.joining() on Collections.nCopies(5000, "A".repeat(1000000)) must fail fast without OOM.
	start = time.Now()
	_, err = Eval(nil, `
		return Collections.nCopies(5000, "A".repeat(1000000)).stream().collect(Collectors.joining());
	`, nil)
	if err == nil {
		t.Fatal("expected bounded-size error from Collectors.joining on nCopies")
	}
	if !strings.Contains(err.Error(), "exceeds max length") {
		t.Fatalf("expected max length error from Collectors.joining, got: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("Collectors.joining did not fail fast (took %v)", time.Since(start))
	}

	// Collectors.joining with delimiter/prefix/suffix exceeding MaxPainlessStringBytes.
	chunkClose := strings.Repeat("X", MaxPainlessStringBytes-5)
	_, err = Eval(nil, `
		return [params.c, "Y"].stream().collect(Collectors.joining(",", "PRE", "SUF"));
	`, map[string]any{"c": chunkClose})
	if err == nil || !strings.Contains(err.Error(), "exceeds max length") {
		t.Fatalf("expected max length error from Collectors.joining with delim/prefix/suffix, got: %v", err)
	}

	// 4. Legitimate StringJoiner and Collectors.joining calls continue to pass.
	res, err := Eval(nil, `
		StringJoiner sj1 = new StringJoiner(", ", "[", "]");
		sj1.add("alpha");
		sj1.add("beta");
		StringJoiner sj2 = new StringJoiner("-");
		sj2.add("1");
		sj2.add("2");
		sj1.merge(sj2);
		String joined = ["x", "y", "z"].stream().collect(Collectors.joining(":", "<", ">"));
		return [sj1.toString(), joined];
	`, nil)
	if err != nil {
		t.Fatalf("legitimate StringJoiner/Collectors.joining failed: %v", err)
	}
	arr, ok := res.([]any)
	if !ok || len(arr) != 2 || arr[0] != "[alpha, beta, 1-2]" || arr[1] != "<x:y:z>" {
		t.Fatalf("unexpected legitimate StringJoiner/Collectors.joining result: %#v", res)
	}
}

func TestRound82_EvalFilterCyclicValueSafe(t *testing.T) {
	t.Parallel()

	// Regression test for FuzzPainlessEval crasher: {"":"0"} with "ctx.rr=ctx".
	// Previously EvalFilter called fmt.Sprintf("%v", v) on the self-referential
	// ctx map, triggering a fatal 1GB goroutine stack overflow.
	got, err := EvalFilter(map[string]any{"": "0"}, `ctx.rr=ctx`, map[string]any{"_score": 2.0})
	if err != nil {
		t.Fatalf("EvalFilter cyclic ctx returned unexpected error: %v", err)
	}
	if got {
		t.Fatal("expected false for cyclic ctx map in EvalFilter")
	}

	// Self-referential list returned directly must also not stack overflow.
	gotList, err := EvalFilter(map[string]any{}, `def l = []; l.add(l); return l;`, nil)
	if err != nil {
		t.Fatalf("EvalFilter cyclic list returned unexpected error: %v", err)
	}
	if gotList {
		t.Fatal("expected false for cyclic list in EvalFilter")
	}

	// Legitimate string "true" continues to evaluate as true.
	gotStr, err := EvalFilter(map[string]any{}, `return "true";`, nil)
	if err != nil || !gotStr {
		t.Fatalf("expected true,nil for string \"true\", got %v,%v", gotStr, err)
	}
}
