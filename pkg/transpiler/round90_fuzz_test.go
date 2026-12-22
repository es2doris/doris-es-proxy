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
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func assertBalancedSQLR90(t *testing.T, label, sql string) {
	t.Helper()
	depth := 0
	inSingle := false
	inBacktick := false
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		if inSingle {
			if c == '\\' && i+1 < len(sql) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(sql) && sql[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inBacktick {
			if c == '`' {
				if i+1 < len(sql) && sql[i+1] == '`' {
					i++
					continue
				}
				inBacktick = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				t.Fatalf("%s has negative paren depth at %d: %s", label, i, sql)
			}
		}
	}
	if inSingle || inBacktick || depth != 0 {
		t.Fatalf("%s unbalanced SQL (single=%v backtick=%v depth=%d): %s", label, inSingle, inBacktick, depth, sql)
	}
}

func FuzzRound90_LiteralCaretRuntimeFieldAndDorisScoreWithRT(f *testing.F) {
	f.Add("body^2", "hello world", 0, false, true, false)
	f.Add("rt^literal", "quick brown fox", 1, true, false, true)
	f.Add("body", "foo~bar baz", 2, false, true, true)
	f.Add("title^3.5", "running jumps", 0, false, false, false)

	f.Fuzz(func(t *testing.T, rawField, queryText string, slop int, isPrefix, useReqRT, useIdxRT bool) {
		if len(rawField) > 48 {
			rawField = rawField[:48]
		}
		if len(queryText) > 96 {
			queryText = queryText[:96]
		}
		if slop < 0 {
			slop = 0
		}
		if slop > 5 {
			slop = 5
		}

		idxRT := map[string]esast.FieldProperty{}
		if useIdxRT && strings.TrimSpace(rawField) != "" {
			idxRT[strings.TrimSpace(rawField)] = esast.FieldProperty{Type: "keyword"}
		}
		reqRT := map[string]esast.FieldProperty{}
		if useReqRT && strings.TrimSpace(rawField) != "" {
			reqRT[strings.TrimSpace(rawField)] = esast.FieldProperty{Type: "keyword"}
		}

		sc := schema.CompileIndexSchema("es_fuzz", "r90_fuzz_idx", &esast.MappingSpec{
			Runtime: idxRT,
			Properties: map[string]esast.FieldProperty{
				"body":  {Type: "text"},
				"title": {Type: "text", Analyzer: "english"},
				"wc":    {Type: "wildcard"},
				"ver":   {Type: "version"},
			},
		})

		gotFieldNative := isDorisNativeScoreFieldWithRTR89(sc, reqRT, rawField, "", queryText)
		q := &esast.Query{
			MatchPhrase: map[string]esast.PhraseEntry{
				rawField: {Query: queryText, Slop: slop},
			},
		}
		gotQueryNative := querySupportsNativeDorisScoreForSchemaWithRTR89(q, sc, reqRT)

		if (useReqRT || useIdxRT) && strings.TrimSpace(rawField) != "" {
			if gotFieldNative {
				t.Fatalf("expected runtime-shadowed literal field %q to return false from isDorisNativeScoreFieldWithRTR89", rawField)
			}
			if gotQueryNative {
				t.Fatalf("expected runtime-shadowed literal field %q to return false from querySupportsNativeDorisScoreForSchemaWithRTR89", rawField)
			}
		}

		tr := NewTranspiler(sc, TranspilerOptions{RuntimeMappings: reqRT})
		cp := tr.compileMatchPhraseField(rawField, queryText, slop, 1.0, isPrefix, true, nil)
		assertBalancedSQLR90(t, "compileMatchPhraseField.WhereSQL", cp.WhereSQL)
		assertBalancedSQLR90(t, "compileMatchPhraseField.SafeWhereSQL", cp.EffectiveSafeWhere())
		assertBalancedSQLR90(t, "compileMatchPhraseField.ScoreSQL", cp.ScoreSQL)

		if queryText != "" && utf8.ValidString(queryText) {
			pat := buildAnalyzedTokenRegexWithStemR66(queryText, slop%2 == 0, isPrefix, useReqRT)
			if _, err := regexp.Compile(pat); err != nil {
				t.Fatalf("buildAnalyzedTokenRegexWithStemR66(%q) produced invalid regex %q: %v", queryText, pat, err)
			}
		}
	})
}
