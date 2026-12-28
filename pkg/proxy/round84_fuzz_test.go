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

package proxy

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound84_SecurityRBACDLSFLSRuntimeShadowing(f *testing.F) {
	f.Add("secret_field", "public_*", "secret_*", "doc['secret_field'].value", "<logs-{now/d}>")
	f.Add("a.b.c", "*", "a.b", "params.x + doc.a.b", "logs-2026.01,metrics-{now/M}")
	f.Add("", "pub*", "", "1 + 1", "")
	f.Add("secret^field", "public_*", "secret_*", "doc['secret^field'].value", "")
	f.Add("^lead", "*", "x", "1", "")
	f.Add("_", "*", "_", "1", "")
	f.Fuzz(func(t *testing.T, field, grantPat, exceptPat, scriptSrc, dateMath string) {
		if len(field) > 64 || len(grantPat) > 64 || len(exceptPat) > 64 || len(scriptSrc) > 256 || len(dateMath) > 128 {
			return
		}
		fls := flsRuleR68{hasGrant: true, grants: []string{grantPat}, excepts: []string{exceptPat}}
		if exceptPat != "" && !isFLSVirtualMetadataFieldR96(exceptPat) && grantPat == "*" && flsRuleAllowsFieldR74(exceptPat, fls) {
			t.Fatalf("FLS deny-wins violated for exceptPat=%q", exceptPat)
		}
		if flsRuleIsActiveR78(fls) && flsRuleAllowsIntervalsRuleR84(&esast.IntervalsRule{
			Match: &esast.IntervalsMatch{
				Query:    "x",
				UseField: field,
				Filter: &esast.IntervalsFilter{
					Script: &esast.ScriptSpec{Source: scriptSrc},
				},
			},
		}, fls) {
			t.Fatalf("active FLS must deny IntervalsFilter.Script")
		}
		if utf8.ValidString(field) && field != "" && strings.TrimSpace(field) == field && !strings.ContainsAny(field, ".*?") && !queryUsesRuntimeFieldR77(&esast.Query{Term: map[string]esast.TermEntry{field: {Value: "v"}}}, map[string]struct{}{field: {}}) {
			t.Fatalf("expected queryUsesRuntimeFieldR77=true for runtime field %q", field)
		}
		_ = resolveCommaDateMathTokensR62Search(dateMath)
		_ = queryUsesRuntimeFieldR77(&esast.Query{
			Term: map[string]esast.TermEntry{field: {Value: "v"}},
		}, map[string]struct{}{field: {}})
	})
}

func FuzzRound84_ESQLEQLSQLPushdownAndRetrievers(f *testing.F) {
	f.Add(`sequence by host [any where phase == "a"] [any where phase == "b"] until [any where phase == "c"] by host`, "foo*bar", "k1")
	f.Add(`process where name != "x"`, `a\%b_c`, "a|b")
	f.Add(`any where x == null`, "", "z")
	f.Fuzz(func(t *testing.T, eqlQuery, likePat, groupKey string) {
		if len(eqlQuery) > 256 || len(likePat) > 128 || len(groupKey) > 64 {
			return
		}
		if toks, err := tokenizeEQL(eqlQuery); err == nil {
			_, _ = (&eqlParser{toks: toks}).parseQuery()
		}
		_, _ = extractSingleFieldLeafForNot3VLR79(map[string]any{
			"term": map[string]any{"f": likePat},
		})
		_, _ = extractSingleFieldLeafForNot3VLR79(map[string]any{
			"match": map[string]any{"f": likePat},
		})
		_ = convertLikeToLuceneWildcardR72(likePat, true)
		_ = convertLikeToLuceneWildcardR72(likePat, false)
		_ = canonicalGroupKeyR84(groupKey)
		_ = compareRuleSortAfterR84([]any{groupKey, int64(len(likePat))}, []any{likePat, int64(len(groupKey))}, nil)
	})
}
