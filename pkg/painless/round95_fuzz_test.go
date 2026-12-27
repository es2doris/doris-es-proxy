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

func FuzzRound95_CompileValidateDissectGrokAndGeoIP(f *testing.F) {
	f.Add("return doc['a'].value + 1;", "%{a} %{b}", "hello world", "[a-z]+", "192.168.1.1", "POINT (10 20)")
	f.Add("def x = \"a😀b\"; return x.substring(1, 3);", "%{?skip} %{+val} %{+val}", "x foo bar", "(?<n>\\d+)", "2001:db8::1", "POLYGON ((0 0, 1 0, 1 1, 0 1, 0 0))")
	f.Add("ctx._source.k += params.v;", "%{a}-%{b->}%{c}", "1-2   3", "(a+)+$", "not-an-ip", "LINESTRING (0 0, 5 5)")
	f.Add("", "", "", "", "::1", "")

	f.Fuzz(func(t *testing.T, src, dissectPat, text, rawRegex, ipRaw, geoRaw string) {
		if len(src) > 256 {
			src = src[:256]
		}
		if len(dissectPat) > 128 {
			dissectPat = dissectPat[:128]
		}
		if len(text) > 256 {
			text = text[:256]
		}
		if len(rawRegex) > 128 {
			rawRegex = rawRegex[:128]
		}
		if len(ipRaw) > 64 {
			ipRaw = ipRaw[:64]
		}
		if len(geoRaw) > 256 {
			geoRaw = geoRaw[:256]
		}

		// 1. CompileValidate determinism.
		err1 := CompileValidate(src)
		err2 := CompileValidate(src)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("CompileValidate nondeterministic for %q: %v vs %v", src, err1, err2)
		}

		// 2. lexPainlessCompileRound60 determinism and bounded token output.
		toks1, lErr1 := lexPainlessCompileRound60(src)
		toks2, lErr2 := lexPainlessCompileRound60(src)
		if (lErr1 == nil) != (lErr2 == nil) || len(toks1) != len(toks2) {
			t.Fatalf("lexPainlessCompileRound60 nondeterministic for %q: (%d,%v) vs (%d,%v)", src, len(toks1), lErr1, len(toks2), lErr2)
		}
		if len(toks1) > len(src)*2+16 {
			t.Fatalf("lexPainlessCompileRound60 produced unbounded tokens (%d for input len %d)", len(toks1), len(src))
		}

		// 3. CompileDissectPattern + Extract determinism and bounded output.
		d1, dErr1 := CompileDissectPattern(dissectPat)
		d2, dErr2 := CompileDissectPattern(dissectPat)
		if (dErr1 == nil) != (dErr2 == nil) {
			t.Fatalf("CompileDissectPattern nondeterministic for %q: %v vs %v", dissectPat, dErr1, dErr2)
		}
		if dErr1 == nil && d1 != nil && d2 != nil {
			m1 := d1.Extract(text)
			m2 := d2.Extract(text)
			if !reflect.DeepEqual(m1, m2) {
				t.Fatalf("DissectExtractor.Extract nondeterministic for pat=%q text=%q: %#v vs %#v", dissectPat, text, m1, m2)
			}
			if len(m1) > len(dissectPat)+1 {
				t.Fatalf("DissectExtractor.Extract produced too many keys: %d for pat len %d", len(m1), len(dissectPat))
			}
			totalValBytes := 0
			for _, v := range m1 {
				if sv, ok := v.(string); ok {
					totalValBytes += len(sv)
				}
			}
			if totalValBytes > len(text)*4+1024 {
				t.Fatalf("DissectExtractor.Extract produced unbounded output (%d bytes for text len %d)", totalValBytes, len(text))
			}
		}

		// 4. validateAndRewriteRawRegexSegmentRound62 determinism and bounded length.
		var caps1, caps2 []grokCaptureSpec
		out1, rErr1 := validateAndRewriteRawRegexSegmentRound62(rawRegex, rawRegex, &caps1)
		out2, rErr2 := validateAndRewriteRawRegexSegmentRound62(rawRegex, rawRegex, &caps2)
		if (rErr1 == nil) != (rErr2 == nil) || out1 != out2 {
			t.Fatalf("validateAndRewriteRawRegexSegmentRound62 nondeterministic for %q: (%q,%v) vs (%q,%v)", rawRegex, out1, rErr1, out2, rErr2)
		}
		if len(out1) > len(rawRegex)*8+1024 {
			t.Fatalf("validateAndRewriteRawRegexSegmentRound62 output too large: %d for input len %d", len(out1), len(rawRegex))
		}

		// 5. ParseIPAddressVal determinism.
		ip1, ipErr1 := ParseIPAddressVal(ipRaw)
		ip2, ipErr2 := ParseIPAddressVal(ipRaw)
		if (ipErr1 == nil) != (ipErr2 == nil) {
			t.Fatalf("ParseIPAddressVal nondeterministic for %q: %v vs %v", ipRaw, ipErr1, ipErr2)
		}
		if ipErr1 == nil && ip1 != nil && ip2 != nil && ip1.String() != ip2.String() {
			t.Fatalf("ParseIPAddressVal string mismatch for %q: %q vs %q", ipRaw, ip1.String(), ip2.String())
		}

		// 6. ParseGeoShapeDocValuesWithOpts determinism.
		g1, gErr1 := ParseGeoShapeDocValuesWithOpts(geoRaw, false)
		g2, gErr2 := ParseGeoShapeDocValuesWithOpts(geoRaw, false)
		if (gErr1 == nil) != (gErr2 == nil) {
			t.Fatalf("ParseGeoShapeDocValuesWithOpts nondeterministic for %q: %v vs %v", geoRaw, gErr1, gErr2)
		}
		if gErr1 == nil && g1 != nil && g2 != nil && g1.ShapeType != g2.ShapeType {
			t.Fatalf("ParseGeoShapeDocValuesWithOpts shape type mismatch for %q: %q vs %q", geoRaw, g1.ShapeType, g2.ShapeType)
		}
	})
}
