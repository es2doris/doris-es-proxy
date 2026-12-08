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
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound75FLSQueryRedactionDepthAndAliases(f *testing.F) {
	f.Add("secret:topsecret", "secret", uint8(4), false)
	f.Add("created:2026-01-01T12:00:00Z +pub:ok", "pub", uint8(10), true)
	f.Add("nested.secret:[1 TO 10]", "secret", uint8(70), false)

	f.Fuzz(func(t *testing.T, qs string, field string, depth uint8, allowField bool) {
		if len(qs) > 512 || len(field) > 64 {
			return
		}
		field = strings.Map(func(r rune) rune {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '.' {
				return r
			}
			return '_'
		}, field)
		if field == "" {
			field = "secret"
		}
		rule := flsRuleR68{grants: []string{"pub", "created"}}
		if allowField {
			rule.grants = append(rule.grants, field)
		} else {
			rule.excepts = []string{field}
		}

		// Wrapper base64 payload
		inner := map[string]any{"term": map[string]any{field: "v"}}
		innerBytes, _ := json.Marshal(inner)
		wrapperB64 := base64.StdEncoding.EncodeToString(innerBytes)

		q := &esast.Query{
			Bool: &esast.BoolQuery{
				Must: esast.QuerySlice{
					{QueryString: &esast.QueryStringQuery{Query: qs}},
					{Wrapper: &esast.WrapperQuery{Query: wrapperB64}},
				},
			},
		}
		d := int(depth % 80)
		res := rewriteQueryForFLSR74(q, rule, d)
		if d > maxExprDepthR74 {
			if res == nil || res.MatchNone == nil {
				t.Fatalf("expected fail-closed match_none at depth %d", d)
			}
		}
		_ = queryStringHasDeniedFieldR75(qs, rule)
	})
}
