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
	"bytes"
	"strings"
	"testing"
)

func FuzzRound98_StringBuilderEditMethodsAndHexFormatRoundTrip(f *testing.F) {
	f.Add("a😀b", "XY", 0, 2, []byte{0x00, 0x0f, 0x7f, 0x80, 0xff}, byte(0))
	f.Add("😀abc😀", "!", 2, 5, []byte{0xde, 0xad, 0xbe, 0xef}, byte(1))
	f.Add("", "z", -1, 10, []byte{}, byte(2))
	f.Add("hello", "😀", 3, 1, []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}, byte(3))

	delims := []string{"", ":", "-", " "}
	prefixes := []string{"", "0x", "["}
	suffixes := []string{"", "]"}

	f.Fuzz(func(t *testing.T, base, ins string, i1, i2 int, raw []byte, mode byte) {
		if len(base) > 64 {
			base = base[:64]
		}
		if len(ins) > 32 {
			ins = ins[:32]
		}
		if len(raw) > 64 {
			raw = raw[:64]
		}
		base = strings.ToValidUTF8(base, "?")
		ins = strings.ToValidUTF8(ins, "?")

		// 1. StringBuilder edit methods must never panic and keep valid UTF-16 length invariants.
		sb := &painlessStringBuilder{buf: base}
		params := map[string]any{
			"sb":  sb,
			"ins": ins,
			"i1":  int64(i1),
			"i2":  int64(i2),
		}
		for _, expr := range []string{
			"params.sb.insert(params.i1, params.ins)",
			"params.sb.delete(params.i1, params.i2)",
			"params.sb.deleteCharAt(params.i1)",
			"params.sb.replace(params.i1, params.i2, params.ins)",
			"params.sb.setCharAt(params.i1, 'Q')",
			"params.sb.reverse()",
		} {
			_, _ = evalRHSExprDepth(nil, expr, params, 0)
		}
		if i2 >= 0 && i2 <= 64 {
			_, err := evalRHSExprDepth(nil, "params.sb.setLength(params.i2)", params, 0)
			if err != nil {
				t.Fatalf("unexpected setLength(%d) error: %v", i2, err)
			}
			if gotLen := utf16LenPainless(sb.buf); gotLen != i2 {
				t.Fatalf("setLength(%d) produced UTF-16 length %d for %q", i2, gotLen, sb.buf)
			}
		}

		// 2. HexFormat.formatHex -> parseHex round-trip invariant.
		delim := delims[int(mode)%len(delims)]
		prefix := prefixes[int(mode>>2)%len(prefixes)]
		suffix := suffixes[int(mode>>4)%len(suffixes)]
		upper := (mode & 0x80) != 0
		hf := painlessHexFormat{
			delimiter: delim,
			prefix:    prefix,
			suffix:    suffix,
			upperCase: upper,
		}
		rawSlice := make([]any, len(raw))
		for i, b := range raw {
			if b < 128 {
				rawSlice[i] = int64(b)
			} else {
				rawSlice[i] = int64(b) - 256
			}
		}
		hfParams := map[string]any{"hf": hf, "raw": rawSlice}
		hexVal, err := evalRHSExprDepth(nil, "params.hf.formatHex(params.raw)", hfParams, 0)
		if err != nil {
			t.Fatalf("formatHex failed (mode=%d, len=%d): %v", mode, len(raw), err)
		}
		hexStr, ok := hexVal.(string)
		if !ok {
			t.Fatalf("formatHex returned %T (%#v), want string", hexVal, hexVal)
		}
		hfParams["hex"] = hexStr
		parsedVal, err := evalRHSExprDepth(nil, "params.hf.parseHex(params.hex)", hfParams, 0)
		if err != nil {
			t.Fatalf("parseHex(%q) failed (mode=%d): %v", hexStr, mode, err)
		}
		parsedSlice, ok := parsedVal.([]any)
		if !ok || len(parsedSlice) != len(raw) {
			t.Fatalf("parseHex(%q) returned %#v, want %d bytes", hexStr, parsedVal, len(raw))
		}
		got := make([]byte, len(parsedSlice))
		for i, item := range parsedSlice {
			iv, ok := item.(int64)
			if !ok || iv < 0 || iv > 255 {
				t.Fatalf("parseHex[%d] = %T(%#v), want int64 in [0,255]", i, item, item)
			}
			got[i] = byte(iv)
		}
		if !bytes.Equal(got, raw) {
			t.Fatalf("HexFormat round-trip mismatch: got %x, want %x (hex=%q)", got, raw, hexStr)
		}

		// 3. Fuzz arbitrary parseHex input for non-panicking error handling.
		hfParams["rawStr"] = base
		_, _ = evalRHSExprDepth(nil, "params.hf.parseHex(params.rawStr)", hfParams, 0)
	})
}
