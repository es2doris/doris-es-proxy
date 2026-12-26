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

package transpiler

import (
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func FuzzRound94_ArrayConstructorsRangeExplodeAndWhitespacePhrase(f *testing.F) {
	f.Add("a\x1fb", "foo*bar", "10.0.0.0/8")
	f.Add(`a\x1fb`, "hello world", "fe80::/10")
	f.Add(`a\x1Fb`, "a?b\\*", "not-a-cidr")
	f.Add("plain", "", "::1/128")

	bStrArr := schema.FieldBinding{Kind: schema.StoragePromotedArray, DorisType: schema.DorisString}

	f.Fuzz(func(t *testing.T, val, pattern, cidr string) {
		if len(val) > 256 || len(pattern) > 256 || len(cidr) > 128 {
			return
		}
		needsArray := strings.Contains(val, "\x1f") || strings.Contains(val, `\x1f`) || strings.Contains(val, `\x1F`)
		overlap := formatChunkedArraysOverlapR75("`f__tags`", []string{quoteStr(val)})
		if overlap == "" {
			t.Fatal("formatChunkedArraysOverlapR75 returned empty SQL")
		}
		if needsArray && (!strings.Contains(overlap, "array_contains(") || strings.Contains(overlap, "arrays_overlap(")) {
			t.Fatalf("expected array_contains(...) for unit-separator value %q, got %q", val, overlap)
		}
		missSQL := typedRangeMissingArraySQLR91(bStrArr, false, val, false)
		if !strings.HasSuffix(missSQL, "AS ARRAY<STRING>)") {
			t.Fatalf("unexpected typedRangeMissingArraySQLR91 suffix: %q", missSQL)
		}
		if needsArray && !strings.HasPrefix(missSQL, "CAST(ARRAY(") {
			t.Fatalf("expected CAST(ARRAY(...)) for unit-separator value %q, got %q", val, missSQL)
		}
		_ = buildAnalyzedTextWildcardRegex(pattern, "whitespace", false)
		if startHex, endHex, ok := parseIPv6CIDRHexBounds(cidr); ok {
			if len(startHex) != 32 || len(endHex) != 32 || startHex > endHex {
				t.Fatalf("invalid IPv6 CIDR bounds for %q: [%q, %q]", cidr, startHex, endHex)
			}
		}
		if where, ok := BuildIPv6PrefixMaskWhereSQL("`f__ip`", cidr); ok && !strings.Contains(where, "IS NOT NULL") {
			t.Fatalf("BuildIPv6PrefixMaskWhereSQL(%q) missing IS NOT NULL: %q", cidr, where)
		}
	})
}
