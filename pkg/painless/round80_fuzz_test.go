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
	"testing"
)

func FuzzRound80PainlessBigDecimalTemporalHexUUID(f *testing.F) {
	f.Add("123.456", "2025-03-15T12:30:45Z", "01234567-89ab-cdef-0123-456789abcdef", uint8(0))
	f.Add("-0.000125", "2024-02-29", "deadbeef", uint8(1))
	f.Add("9999999999999.99", "not-a-date", "ff", uint8(2))

	f.Fuzz(func(t *testing.T, numStr, dateStr, hexOrUUID string, mode uint8) {
		if len(numStr) > 32 || len(dateStr) > 64 || len(hexOrUUID) > 64 {
			return
		}
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("unexpected panic in FuzzRound80PainlessBigDecimalTemporalHexUUID: %v", r)
			}
		}()

		doc := map[string]any{
			"num":  numStr,
			"date": dateStr,
			"val":  hexOrUUID,
		}
		params := map[string]any{
			"num":  numStr,
			"date": dateStr,
			"val":  hexOrUUID,
		}

		switch mode % 5 {
		case 0:
			if bd, err := parsePainlessBigDecimalStringChecked(numStr); err == nil && bd != nil {
				if bd.scale >= -500 && bd.scale <= 500 {
					_, _ = bd.setScale(2, "HALF_UP")
					_, _ = bd.toBigIntChecked()
				}
				_ = bd.toEngineeringString()
			}
		case 1:
			_, _ = Eval(doc, `return Year.of(2024).atMonthDay(MonthDay.of(2, 29));`, params)
			_ = evalIsSupportedChronoUnitPainless(dateStr, "doc['date'].value", "Days")
			_, _ = evalGetChronoFieldPainless(dateStr, painlessChronoField(numStr))
		case 2:
			_, _ = Eval(doc, `return HexFormat.of().toHexDigits(255);`, params)
			_, _ = evalHexFormatMethodPainless("parseHex", nil, "params.val", doc, params, 0)
		case 3:
			if fmtUUID, ok := parseAndFormatUUIDPainless(hexOrUUID); ok && len(fmtUUID) != 36 {
				t.Fatalf("parseAndFormatUUIDPainless(%q) returned invalid length %d: %q", hexOrUUID, len(fmtUUID), fmtUUID)
			}
			_, _ = evalUUIDZeroArgMethodPainless("version", hexOrUUID)
		default:
			_, _ = evalArraysCompareOrMismatchPainless([]string{"[1,2,3]", "[1,2,4]"}, mode%2 == 0, doc, params, 0)
			if got, err := normalizeJSONNumbersBoundedR87(map[string]any{"a": json.Number(numStr), "b": []any{dateStr, hexOrUUID}}, newWalkBudgetR83(), nil, "fuzz"); err == nil {
				if m, ok := got.(map[string]any); !ok {
					t.Fatalf("normalizeJSONNumbersBoundedR87 returned %T, want map[string]any", got)
				} else {
					switch m["a"].(type) {
					case int64, float64, string:
					default:
						t.Fatalf("normalizeJSONNumbersBoundedR87 normalized json.Number to unexpected type %T", m["a"])
					}
				}
			}
		}
	})
}
