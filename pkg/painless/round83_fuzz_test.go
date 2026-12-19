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

func FuzzRound83_EvalFilterAndEmitContextCyclicValues(f *testing.F) {
	f.Add(`def l = []; l.add(l); return l.toString().length() > 0;`, "x")
	f.Add(`def m = [:]; m.put('s', m); return m.equals(m);`, "y")
	f.Add(`def a = ['x']; for (int i = 0; i < 12; i++) { a = [a, a]; } return a.hashCode() != 0 || true;`, "z")
	f.Add(`emit(doc['f'].value);`, "v")
	f.Fuzz(func(t *testing.T, src, val string) {
		if len(src) > 512 {
			src = src[:512]
		}
		if len(val) > 128 {
			val = val[:128]
		}
		doc := map[string]any{"f": val}
		_, _ = EvalFilter(doc, src, map[string]any{"p": val})
		_, _ = EvalEmitContext(src, "keyword", doc, map[string]any{"p": val}, nil, nil)
	})
}
