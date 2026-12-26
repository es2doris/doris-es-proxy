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

package analysis

import (
	"testing"
)

func TestRound93_ParseMappingRulesPreservesEscapedWhitespace(t *testing.T) {
	t.Parallel()

	pairs, err := parseMappingRules([]string{
		`  \ foo\   =>  \ bar\   `,
		`a\\  =>  b\\ `,
		`\ \  => _`,
	})
	if err != nil {
		t.Fatalf("parseMappingRules failed: %v", err)
	}
	got := make(map[string]string, len(pairs))
	for _, p := range pairs {
		got[string(p.src)] = string(p.dst)
	}
	want := map[string]string{
		" foo ": " bar ",
		`a\`:    `b\`,
		"  ":    "_",
	}
	for k, wv := range want {
		if gv, ok := got[k]; !ok || gv != wv {
			t.Errorf("mapping[%q] = %q (ok=%v), want %q", k, gv, ok, wv)
		}
	}

	if _, err := parseMappingRules([]string{"   => x"}); err == nil {
		t.Fatal("expected error for empty unescaped mapping lhs")
	}
}

func TestRound93_CompileWordNetSynonymsEscapesMetacharacters(t *testing.T) {
	t.Parallel()

	lines := []string{
		`s(100000001,1,'a,b',n,1,0).`,
		`s(100000001,2,'c=>d',n,1,0).`,
		`s(100000001,3,'e\f',n,1,0).`,
		`s(100000002,1,'#hash',n,1,0).`,
		`s(100000002,2,'tag',n,1,0).`,
	}
	entries, err := compileWordNetSynonyms(lines, true, false, func(s string) ([]string, error) {
		return []string{s}, nil
	})
	if err != nil {
		t.Fatalf("compileWordNetSynonyms failed: %v", err)
	}
	srcSet := make(map[string]bool, len(entries))
	for _, e := range entries {
		if len(e.src) == 1 {
			srcSet[e.src[0]] = true
		}
	}
	for _, want := range []string{"a,b", "c=>d", `e\f`, "#hash", "tag"} {
		if !srcSet[want] {
			t.Fatalf("expected synset term %q preserved verbatim, got %v", want, srcSet)
		}
	}
}
