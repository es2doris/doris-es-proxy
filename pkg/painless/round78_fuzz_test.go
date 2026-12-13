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
	"testing"
)

func FuzzRound78PainlessGroovyRegexBase64(f *testing.F) {
	f.Add("hello-doris", "a->x", `return [1,2,3].collect(x -> x * 2).sum();`, uint8(0))
	f.Add("abc123", `^\w+$`, `return ctx.msg.encodeBase64().decodeBase64();`, uint8(1))
	f.Add("a$1b", `(a)`, `return "aa".replaceFirst("a", "$1");`, uint8(2))
	f.Add("1,2,3", "k", `return Debug.explain(params.k);`, uint8(3))

	f.Fuzz(func(t *testing.T, msg, pat, script string, mode uint8) {
		if len(msg) > 1024 || len(pat) > 256 || len(script) > 2048 {
			return
		}
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("unexpected panic in FuzzRound78PainlessGroovyRegexBase64: %v", r)
			}
		}()
		doc := map[string]any{
			"msg": msg,
			"xs":  []any{int64(1), int64(2), int64(3)},
			"mp":  map[string]any{"k": msg},
		}
		params := map[string]any{"k": msg, "pat": pat}
		switch mode % 4 {
		case 0:
			_, _ = Eval(doc, script, params)
		case 1:
			_, _ = Eval(doc, `return params.k.encodeBase64();`, params)
			_, _ = Eval(doc, `return params.k.decodeBase64();`, params)
		case 2:
			_, _ = Eval(doc, `return ctx.xs.findAll(x -> x > 1).collect(x -> x + 1).groupBy(x -> x % 2);`, params)
		default:
			_, _ = Eval(doc, `return ctx.msg.replaceFirst(params.pat, "X");`, params)
		}
	})
}
