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
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func FuzzRound81LuceneRegexpAndSimpleQueryString(f *testing.F) {
	seeds := []struct {
		q     string
		flags string
		op    string
	}{
		{"title:/doris-[0-9]+/ AND +msg:search", "ALL", "AND"},
		{"\"fast engine\"~3 OR (doris* -legacy)", "PHRASE|SLOP|PREFIX|NOT", "OR"},
		{"a\\+b\\:c AND ((x OR y) AND z)", "AND|OR|PRECEDENCE|ESCAPE", "AND"},
		{"/unclosed[regex", "NONE", "OR"},
		{"title:(+doris -test) ~2", "WHITESPACE|FUZZY", "OR"},
	}
	for _, s := range seeds {
		f.Add(s.q, s.flags, s.op)
	}

	sc := schema.CompileIndexSchema("es_db", "r81_fuzz_tr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"msg":   {Type: "text"},
			"tag":   {Type: "keyword"},
		},
	})
	trSearch := NewTranspiler(sc, TranspilerOptions{ES8Compat: true, UseDoris4SearchFunc: true})
	trSQL := NewTranspiler(sc, TranspilerOptions{ES8Compat: true, UseDoris4SearchFunc: false})

	f.Fuzz(func(t *testing.T, queryStr, flags, op string) {
		if len(queryStr) > 512 || len(flags) > 64 || len(op) > 16 {
			return
		}
		qsq := &esast.QueryStringQuery{
			Query:           queryStr,
			DefaultField:    "title",
			DefaultOperator: op,
			Flags:           flags,
		}
		c1 := trSearch.compileQueryStringWithMode(qsq, true, nil, false)
		if c1.WhereSQL == "" {
			t.Fatalf("expected non-empty WhereSQL for query=%q flags=%q op=%q", queryStr, flags, op)
		}
		_ = trSearch.compileQueryStringWithMode(qsq, true, nil, true)
		_ = trSQL.compileQueryStringWithMode(qsq, true, nil, false)
		_ = trSQL.compileQueryStringWithMode(qsq, false, nil, true)
	})
}
