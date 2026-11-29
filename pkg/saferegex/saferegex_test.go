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

package saferegex

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestSafeRegexCompileAndBounds(t *testing.T) {
	re, err := Compile(`^orders-[0-9]+$`)
	if err != nil {
		t.Fatalf("Compile valid regex failed: %v", err)
	}
	if !re.MatchString("orders-42") || re.MatchString("users-42") {
		t.Fatalf("unexpected match behavior for compiled regex")
	}
	// Second compile hits cache.
	re2, err := Compile(`^orders-[0-9]+$`)
	if err != nil || re2 != re {
		t.Fatalf("expected cached *regexp.Regexp pointer match, got re2=%v err=%v", re2, err)
	}

	// Custom length limit.
	if _, err := CompileWithLimit("abcdefghij", 5); err == nil {
		t.Fatalf("expected error for oversized pattern with limit=5")
	}
	if _, err := Compile(strings.Repeat("a", DefaultMaxPatternLen+1)); err == nil {
		t.Fatalf("expected error for oversized pattern > DefaultMaxPatternLen")
	}

	// Repetition expansion bombs must be rejected.
	for _, bomb := range []string{
		`((a{1000}){1000}){100}`,
		`(a{100}){101}`,
		`([a-z]{500}){50}`,
		strings.Repeat("(", 300) + "a" + strings.Repeat(")", 300),
		"[unclosed",
	} {
		if _, err := Compile(bomb); err == nil {
			t.Fatalf("expected error for complex/invalid regex %q", bomb)
		}
	}
}

func TestSafeRegexLRUEvictionAndConcurrency(t *testing.T) {
	cache := newLRUCache(3)
	for i := 0; i < 6; i++ {
		re, err := Compile(fmt.Sprintf("^k_%d$", i))
		if err != nil {
			t.Fatalf("compile failed: %v", err)
		}
		cache.put(fmt.Sprintf("k_%d", i), re)
	}
	if len(cache.items) != 3 {
		t.Fatalf("expected LRU cache capacity 3, got %d", len(cache.items))
	}
	// Updating existing key promotes without growing.
	re0, _ := Compile("^k_5$")
	cache.put("k_5", re0)
	if len(cache.items) != 3 {
		t.Fatalf("expected cache len 3 after update, got %d", len(cache.items))
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				pat := fmt.Sprintf("^tenant_%d_[0-9]{1,4}$", (id+i)%50)
				r, err := CompileWithLimit(pat, 256)
				if err != nil {
					t.Errorf("concurrent CompileWithLimit failed: %v", err)
					return
				}
				_ = r.MatchString("tenant_1_123")
			}
		}(g)
	}
	wg.Wait()
}

func FuzzSafeRegexCompileAndMatch(f *testing.F) {
	seeds := []struct {
		pattern string
		input   string
		maxLen  int
	}{
		{`^foo.*bar$`, "foobar", 4096},
		{`((a{1000}){1000}){100}`, "aaa", 4096},
		{`(a{100}){101}`, "aaaa", 256},
		{`[a-z0-9_-]{1,32}`, "abc_123", 128},
		{strings.Repeat("(", 270) + "a" + strings.Repeat(")", 270), "a", 4096},
		{`[unclosed`, "hello", 0},
		{`a{1,20000}`, "aaaaa", 1024},
		{`(?:foo|bar)+`, "foobarfoo", 64},
	}
	for _, s := range seeds {
		f.Add(s.pattern, s.input, s.maxLen)
	}

	f.Fuzz(func(t *testing.T, pattern, input string, maxLen int) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("unexpected panic in FuzzSafeRegexCompileAndMatch: %v", r)
			}
		}()
		if len(pattern) > 8192 {
			pattern = pattern[:8192]
		}
		if len(input) > 4096 {
			input = input[:4096]
		}
		if maxLen < 0 {
			maxLen = 0
		}
		if maxLen > 4096 {
			maxLen = 4096
		}
		re, err := CompileWithLimit(pattern, maxLen)
		effLimit := maxLen
		if effLimit <= 0 {
			effLimit = DefaultMaxPatternLen
		}
		if len(pattern) > effLimit && err == nil {
			t.Fatalf("CompileWithLimit accepted pattern length %d > limit %d", len(pattern), effLimit)
		}
		if err == nil && re != nil {
			_ = re.MatchString(input)
		}
	})
}
