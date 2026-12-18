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
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRound81_Security_SprintfMidSpecIndexAndBigIntModPowCaps(t *testing.T) {
	t.Parallel()

	// 1. Mid-specifier Go index notation `%1[1]d` must not bypass %p, %*s, or maxFmtWidth.
	for _, script := range []string{
		`return String.format("%1[1]d %p", 1, "x");`,
		`return String.format("%1[1]d %99999999s", 1, "x");`,
		`return String.format("%1[1]d %*s", 1, 99999999, "x");`,
		`return String.format("%.[1]f %#v", 1.5, "x");`,
	} {
		if _, err := Eval(map[string]any{}, script, nil); err == nil {
			t.Fatalf("expected error for unsafe String.format script %q", script)
		}
	}

	// Valid Java Formatter explicit positional format still works.
	got, err := Eval(map[string]any{}, `return String.format("%2$s-%1$d", 7, "ok");`, nil)
	if err != nil || got != "ok-7" {
		t.Fatalf("expected valid positional String.format 'ok-7', got %v err=%v", got, err)
	}

	// 2. BigInteger.modPow rejects >4096-bit operands cleanly without CPU stall.
	hugeHex := "1" + strings.Repeat("0", 1100) // 16^1100 > 4400 bits > 4096-bit cap
	bigScript := `BigInteger b = new BigInteger('3'); BigInteger e = new BigInteger("` + hugeHex + `", 16); BigInteger m = new BigInteger('97'); return b.modPow(e, m);`
	if _, err := Eval(map[string]any{}, bigScript, nil); err == nil {
		t.Fatalf("expected IllegalArgumentException for >4096-bit modPow exponent")
	}

	// Small BigInteger.modPow still computes exact modular exponentiation.
	okRes, err := Eval(map[string]any{}, `return new BigInteger('2').modPow(new BigInteger('10'), new BigInteger('1000')).longValue();`, nil)
	if err != nil || okRes != int64(24) {
		t.Fatalf("expected 2^10 mod 1000 = 24, got %v err=%v", okRes, err)
	}
}

func TestRound81_CollectionsSumFindAllAndZoneDateTime(t *testing.T) {
	t.Parallel()

	// 1. Map.findAll returns a Map (not a slice), so chained .size() or map key lookup works.
	resMap, err := Eval(map[string]any{}, `Map m = ['a': 1, 'b': 10, 'c': 20]; return m.findAll(e -> e.getValue() >= 10);`, nil)
	if err != nil {
		t.Fatalf("Map.findAll failed: %v", err)
	}
	wantMap := map[string]any{"b": int64(10), "c": int64(20)}
	if !reflect.DeepEqual(resMap, wantMap) {
		t.Fatalf("expected Map.findAll to return %#v, got %#v", wantMap, resMap)
	}

	// 2. Typed []int64 / []float64 slices and maps support .sum(lambda).
	sumInt, err := Eval(map[string]any{}, `return params.arr.sum(x -> x * 2);`, map[string]any{"arr": []int64{1, 2, 3}})
	if err != nil || sumInt != int64(12) {
		t.Fatalf("expected []int64.sum(lambda) = 12, got %#v err=%v", sumInt, err)
	}
	sumFlt, err := Eval(map[string]any{}, `return params.arr.sum(x -> x + 0.5);`, map[string]any{"arr": []float64{1.0, 2.0}})
	if err != nil || sumFlt != float64(4.0) {
		t.Fatalf("expected []float64.sum(lambda) = 4.0, got %#v err=%v", sumFlt, err)
	}
	sumMap, err := Eval(map[string]any{}, `Map m = ['x': 3, 'y': 7]; return m.sum(e -> e.getValue() * 10);`, nil)
	if err != nil || sumMap != int64(100) {
		t.Fatalf("expected Map.sum(lambda) = 100, got %#v err=%v", sumMap, err)
	}

	// 3. Offset-free datetime with trailing [ZoneId] parses in that ZoneId (EDT = UTC-4 in July, so 12:00[America/New_York] -> 16:00Z).
	tm, ok := parsePainlessDateTime("2026-07-01T12:00:00[America/New_York]")
	if !ok {
		t.Fatalf("expected ZonedDateTime string to parse")
	}
	if tm.UTC().Hour() != 16 || tm.Location().String() != "America/New_York" || tm.Hour() != 12 {
		t.Fatalf("expected 12:00 America/New_York (16:00 UTC), got local=%v utc=%v", tm, tm.In(time.UTC))
	}
}
