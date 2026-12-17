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

package schema

import (
	"testing"
	"time"
)

func TestRound80TopUp_CleanMalformedNestedLeafInMap(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	ignoreMalTrue := true
	bLong := FieldBinding{ESType: "long", DorisType: DorisBigInt, IgnoreMalformed: &ignoreMalTrue}
	bDate := FieldBinding{ESType: "date", DorisType: DorisDateTimeV2, IgnoreMalformed: &ignoreMalTrue}

	bGeo := FieldBinding{ESType: "geo_point", IgnoreMalformed: &ignoreMalTrue}

	// Non-terminal path, invalid malformed value deleted, coercible value cleaned, valid value unchanged
	doc := map[string]any{
		"a": map[string]any{
			"num":   "not-a-number",
			"oknum": "42",
			"dt":    "2026-05-01T00:00:00Z",
			"gp":    []any{999.0, 999.0},
		},
		"arr": []any{
			map[string]any{"num": "bad"},
		},
	}
	if !cleanMalformedNestedLeafInMap(doc, []string{"a", "num"}, bLong, now) {
		t.Fatalf("expected malformed nested leaf deleted and return true")
	}
	if _, exists := doc["a"].(map[string]any)["num"]; exists {
		t.Fatalf("expected malformed num deleted")
	}
	_ = cleanMalformedNestedLeafInMap(doc, []string{"a", "dt"}, bDate, now)
	_ = cleanMalformedNestedLeafInMap(doc, []string{"a", "gp"}, bGeo, now)
	_ = cleanMalformedNestedLeafInMap(doc, []string{"a", "oknum"}, bLong, now)
	_ = cleanMalformedNestedLeafInMap(doc, []string{"arr", "num"}, bLong, now)
	if cleanMalformedNestedLeafInMap(doc, []string{"missing", "x"}, bLong, now) {
		t.Fatalf("expected false for missing nested parent")
	}

	// Dotted key path in cleanMalformedNestedLeafInMap (shredder.go:4988-5016)
	dotDoc := map[string]any{
		"a.num":   "not-a-number",
		"a.oknum": "42",
		"a.dt":    "2026-05-01T00:00:00Z",
	}
	if !cleanMalformedNestedLeafInMap(dotDoc, []string{"a", "num"}, bLong, now) {
		t.Fatalf("expected dotted malformed num cleaned")
	}
	if cleanMalformedNestedLeafInMap(dotDoc, []string{"a", "dt"}, bDate, now) {
		t.Fatalf("expected valid dotted date unchanged")
	}
	_ = cleanMalformedNestedLeafInMap(dotDoc, []string{"a", "oknum"}, bLong, now)
	singleDoc := map[string]any{"num": "bad", "ok": "2026-05-01T00:00:00Z"}
	if !cleanMalformedNestedLeafInMap(singleDoc, []string{"num"}, bLong, now) {
		t.Fatalf("expected single-segment malformed deleted")
	}
	if cleanMalformedNestedLeafInMap(singleDoc, []string{"ok"}, bDate, now) {
		t.Fatalf("expected single-segment valid date unchanged")
	}
	if cleanMalformedNestedLeafInMap(singleDoc, []string{"absent"}, bLong, now) {
		t.Fatalf("expected false for absent key")
	}
}
