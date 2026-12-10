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
	"testing"
)

func TestRound77_GetBytesSignedInt8AndSplitOnToken(t *testing.T) {
	t.Parallel()

	// 1. UTF-8 high bytes sign-extend into Java signed byte range [-128, -1].
	res, err := Eval(nil, `
		def b = "\u00ff".getBytes("UTF-8");
		def latin = "\u00ff".getBytes("ISO-8859-1");
		def ascii = "\u00ff".getBytes("US-ASCII");
		def defb = "\u00ff".getBytes();
		def b64 = Base64.getEncoder().encodeToString("\u00ff".getBytes("UTF-8"));
		return [b[0], b[1], latin[0], ascii[0], defb[0], b64];
	`, nil)
	if err != nil {
		t.Fatalf("getBytes Eval failed: %v", err)
	}
	arr, ok := res.([]any)
	if !ok || len(arr) != 6 {
		t.Fatalf("expected 6 results, got %#v", res)
	}
	if arr[0] != int64(-61) || arr[1] != int64(-65) {
		t.Fatalf("expected signed UTF-8 bytes [-61, -65] for U+00FF, got %v, %v", arr[0], arr[1])
	}
	if arr[2] != int64(-1) {
		t.Fatalf("expected signed ISO-8859-1 byte -1 for U+00FF, got %v", arr[2])
	}
	if arr[3] != int64('?') {
		t.Fatalf("expected '?' (63) for unrepresentable US-ASCII, got %v", arr[3])
	}
	if arr[4] != int64(-61) {
		t.Fatalf("expected default getBytes() to match UTF-8 signed -61, got %v", arr[4])
	}
	if arr[5] != "w78=" {
		t.Fatalf("expected Base64 round-trip 'w78=' from signed byte[], got %v", arr[5])
	}

	// 2. splitOnToken preserves empty segments and returns String[].
	resSplit, err := Eval(nil, `
		String[] e = "".splitOnToken(",");
		String[] mid = "a,,b".splitOnToken(",");
		String[] trail = "a,".splitOnToken(",");
		return [e.length, e[0], mid.length, mid[1], trail.length, trail[1]];
	`, nil)
	if err != nil {
		t.Fatalf("splitOnToken Eval failed: %v", err)
	}
	want := []any{int64(1), "", int64(3), "", int64(2), ""}
	if !reflect.DeepEqual(resSplit, want) {
		t.Fatalf("expected %v, got %#v", want, resSplit)
	}
}
