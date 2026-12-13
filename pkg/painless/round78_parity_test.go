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
	"strings"
	"testing"
)

func TestRound78_StringBase64InstanceMethods_And_DebugExplain(t *testing.T) {
	t.Parallel()

	v, err := Eval(map[string]any{}, `
		String raw = "hello-doris";
		String enc = raw.encodeBase64();
		String dec = enc.decodeBase64();
		String urlDec = "aGVsbG8td29ybGQ".decodeBase64();
		return enc + "|" + dec + "|" + urlDec;
	`, nil)
	if err != nil {
		t.Fatalf("String Base64 methods failed: %v", err)
	}
	if got, _ := v.(string); got != "aGVsbG8tZG9yaXM=|hello-doris|hello-world" {
		t.Fatalf("unexpected encodeBase64/decodeBase64 output: %q", got)
	}

	if _, badErr := Eval(map[string]any{}, `return "not!valid!b64!".decodeBase64();`, nil); badErr == nil {
		t.Fatal("expected invalid base64 decodeBase64() to error")
	}

	// Debug.explain returns structured error with java_class and value representation.
	_, expErr := Eval(map[string]any{"x": int64(42)}, `Debug.explain(doc['x'].value);`, map[string]any{})
	if expErr == nil {
		t.Fatal("expected Debug.explain to return explain error")
	}
	msg := expErr.Error()
	if !strings.Contains(msg, "painless_explain_error") || !strings.Contains(msg, "42") || !strings.Contains(msg, "java.lang.Long") {
		t.Fatalf("unexpected Debug.explain error: %s", msg)
	}

	// Nested argument error still propagates from Debug.explain(...)
	_, badArgErr := Eval(map[string]any{}, `Debug.explain(Integer.parseInt("bad"));`, nil)
	if badArgErr == nil || !strings.Contains(badArgErr.Error(), "NumberFormatException") {
		t.Fatalf("expected NumberFormatException propagation, got %v", badArgErr)
	}
}

func TestRound78_GroovyCollectionAndMapAugmentations(t *testing.T) {
	t.Parallel()

	res, err := Eval(map[string]any{}, `
		def xs = [1, 2, 3, 4, 5];
		def firstEven = xs.find(x -> x % 2 == 0);
		def evens = xs.findAll(x -> x % 2 == 0);
		def doubled = xs.collect(x -> x * 2);
		boolean hasGt4 = xs.any(x -> x > 4);
		boolean allPos = xs.every(x -> x > 0);
		boolean allGt3 = xs.every(x -> x > 3);
		def total = xs.sum();
		def totalSq = xs.sum(x -> x * x);
		int acc = 0;
		xs.each(x -> { acc += x; });
		def grouped = xs.groupBy(x -> x % 2 == 0 ? "even" : "odd");
		def mp = ["a": 10, "b": 25];
		def mapBig = mp.findAll((k, v) -> v > 15);
		def mapVals = mp.collect((k, v) -> k + ":" + v);
		return [
			"firstEven": firstEven,
			"evens": evens.size(),
			"doubledLast": doubled[4],
			"hasGt4": hasGt4,
			"allPos": allPos,
			"allGt3": allGt3,
			"total": total,
			"totalSq": totalSq,
			"acc": acc,
			"oddCnt": grouped["odd"].size(),
			"mapBigCnt": mapBig.size(),
			"mapValsCnt": mapVals.size()
		];
	`, nil)
	if err != nil {
		t.Fatalf("Groovy collection augmentations failed: %v", err)
	}
	m, ok := res.(map[string]any)
	if !ok {
		t.Fatalf("expected map result, got %T (%v)", res, res)
	}
	checks := map[string]any{
		"firstEven":   int64(2),
		"evens":       int64(2),
		"doubledLast": int64(10),
		"hasGt4":      true,
		"allPos":      true,
		"allGt3":      false,
		"total":       int64(15),
		"totalSq":     int64(55),
		"acc":         int64(15),
		"oddCnt":      int64(3),
		"mapBigCnt":   int64(1),
		"mapValsCnt":  int64(2),
	}
	for k, want := range checks {
		if m[k] != want {
			t.Fatalf("field %q = %v (%T), want %v (%T)", k, m[k], m[k], want, want)
		}
	}
}
