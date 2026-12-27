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

package esast

import (
	"bytes"
	"encoding/json"
	"math"
	"testing"
)

func FuzzRound95_GeoBBoxTimeZoneHexVectorsAndLargeIntNormalize(f *testing.F) {
	f.Add(`{"loc":{"top_left":[40.73,-74.1],"bottom_right":[40.01,-71.12]}}`, "POLYGON((0 0, 10 0, 10 10, 0 10, 0 0))", "America/New_York", "ff00807f", `{"n":18446744073709551615,"neg":-9223372036854775808,"f":1.5}`)
	f.Add(`{"loc":{"top":40.7,"left":-74.1,"bottom":40.0,"right":-71.1}}`, "ENVELOPE(-10, 10, 20, -20)", "+05:30", "01020304", `{"arr":[9007199254740993,1234567890123456789012345]}`)
	f.Add(`{"loc":{"wkt":"BBOX(-1, 1, 2, -2)"}}`, "POINT(1 2)", "Z", "zzzz", `{"s":"hello","b":true}`)

	f.Fuzz(func(t *testing.T, bboxJSON, wkt, tz, hexVec, intJSON string) {
		if len(bboxJSON) > 1024 || len(wkt) > 512 || len(tz) > 64 || len(hexVec) > 256 || len(intJSON) > 1024 {
			return
		}

		var gb GeoBoundingBoxQuery
		if err := json.Unmarshal([]byte(bboxJSON), &gb); err == nil {
			out, merr := json.Marshal(gb)
			if merr != nil {
				t.Fatalf("GeoBoundingBoxQuery Marshal failed: %v", merr)
			}
			if !json.Valid(out) {
				t.Fatalf("GeoBoundingBoxQuery Marshal invalid JSON: %q", string(out))
			}
		}

		var rawMap map[string]any
		if json.Unmarshal([]byte(bboxJSON), &rawMap) == nil {
			if top, left, bot, right, err := ParseGeoBoundingBox(rawMap); err == nil {
				for _, v := range []float64{top, left, bot, right} {
					if math.IsNaN(v) || math.IsInf(v, 0) {
						t.Fatalf("ParseGeoBoundingBox returned non-finite coord for %q", bboxJSON)
					}
				}
			}
		}

		if left, right, top, bot, err := parseGeoWKTBBox(wkt); err == nil {
			for _, v := range []float64{left, right, top, bot} {
				if math.IsNaN(v) || math.IsInf(v, 0) {
					t.Fatalf("parseGeoWKTBBox returned non-finite coord for %q", wkt)
				}
			}
		}

		if loc, _, _, err := ParseESTimeZone(tz); err == nil && loc == nil {
			t.Fatalf("ParseESTimeZone(%q) returned nil location with nil error", tz)
		}

		if bits, err := ExpandHexBitVector(hexVec); err == nil {
			for _, b := range bits {
				if b != 0 && b != 1 {
					t.Fatalf("ExpandHexBitVector(%q) produced non-bit value %v", hexVec, b)
				}
			}
		}

		bVec, bErr := DecodeHexSignedByteVectorBytes(hexVec)
		fVec, fErr := DecodeHexSignedByteVector(hexVec)
		if (bErr == nil) != (fErr == nil) {
			t.Fatalf("DecodeHexSignedByteVectorBytes/Float error mismatch for %q: %v vs %v", hexVec, bErr, fErr)
		}
		if bErr == nil && len(bVec) != len(fVec) {
			t.Fatalf("DecodeHexSignedByteVector length mismatch for %q: %d vs %d", hexVec, len(bVec), len(fVec))
		}

		var dst any
		if err := unmarshalPreservingLargeInts([]byte(intJSON), &dst); err == nil {
			norm := normalizeDecodedNumbersPreservingLargeInts(dst)
			if out, merr := json.Marshal(norm); merr != nil {
				t.Fatalf("normalizeDecodedNumbersPreservingLargeInts Marshal failed for %q: %v", intJSON, merr)
			} else if !json.Valid(out) {
				t.Fatalf("normalizeDecodedNumbersPreservingLargeInts emitted invalid JSON %q", string(out))
			}
		}
		var raw json.RawMessage
		if len(bytes.TrimSpace([]byte(intJSON))) > 0 && json.Unmarshal([]byte(intJSON), &raw) == nil {
			_, _ = extractExactLargeIntNumber(raw)
		}
	})
}
