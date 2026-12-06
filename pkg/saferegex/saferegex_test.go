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
	t.Parallel()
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
	t.Parallel()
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

func TestSafeRegexUnicodeNFABoundsAndCoverage(t *testing.T) {
	t.Parallel()
	// Unicode character class repetition NFA blowup must be rejected before allocating large NFA tables.
	unicodeBombs := []string{
		`(\p{L}){200}`,
		`(\p{L}{50}){50}`,
		`([a-z\p{L}\p{N}]{20}){20}`,
	}
	for _, pat := range unicodeBombs {
		if _, err := Compile(pat); err == nil {
			t.Fatalf("expected Unicode NFA bound error for %q", pat)
		}
	}

	// Normal Unicode patterns compile cleanly and match Unicode inputs.
	re, err := Compile(`^\p{L}+-[0-9]+$`)
	if err != nil {
		t.Fatalf("expected valid Unicode pattern to compile, got: %v", err)
	}
	if !re.MatchString("café-42") || re.MatchString("42-café") {
		t.Fatalf("unexpected match result for valid Unicode pattern")
	}

	// Empty-limit newLRUCache defaults to DefaultCacheCapacity; put(_, nil) is a no-op.
	defCache := newLRUCache(0)
	if defCache.cap != DefaultCacheCapacity {
		t.Fatalf("expected default LRU capacity %d, got %d", DefaultCacheCapacity, defCache.cap)
	}
	defCache.put("ignored", nil)
	if len(defCache.items) != 0 {
		t.Fatalf("expected nil put to be ignored")
	}

	// Custom limit cache keys stay isolated from default limit keys.
	if _, err := CompileWithLimit("^iso$", 16); err != nil {
		t.Fatalf("CompileWithLimit custom maxLen failed: %v", err)
	}
	if _, err := CompileWithLimit("^iso$", 16); err != nil {
		t.Fatalf("CompileWithLimit cache hit failed: %v", err)
	}

	// Direct ValidateSyntax limit branches: maxLen, NFA inst count, infinity repeat, repeat cost, empty alt/concat, nested propagation.
	if err := ValidateSyntax("abcd", 2); err == nil {
		t.Fatalf("expected length error on direct ValidateSyntax")
	}
	if err := ValidateSyntax(`(\p{L}){40}(\p{L}){40}(\p{L}){40}`, DefaultMaxPatternLen); err == nil {
		t.Fatalf("expected compiled NFA program size error for repeated Unicode character classes")
	}
	if err := ValidateSyntax("a{0}", DefaultMaxPatternLen); err != nil {
		t.Fatalf("expected valid zero-max repeat a{0} to validate, got: %v", err)
	}
	if err := ValidateSyntax("(a{150}){100}", DefaultMaxPatternLen); err == nil {
		t.Fatalf("expected OpRepeat subRepeat overflow error")
	}
	if err := ValidateSyntax("(("+strings.Repeat("a", 32767)+")("+strings.Repeat("b", 32767)+"))", 100000); err == nil {
		t.Fatalf("expected OpCapture subWeight >= maxRegexProgramWeight error")
	}
	if err := ValidateSyntax("("+strings.Repeat("a", 65540)+")", 100000); err == nil {
		t.Fatalf("expected OpConcat/OpCapture program weight overflow error")
	}
	if err := ValidateSyntax("a{2,}", DefaultMaxPatternLen); err != nil {
		t.Fatalf("expected valid unbounded repeat a{2,} to pass, got: %v", err)
	}
	if err := ValidateSyntax("("+strings.Repeat("a", 120)+"){100}", DefaultMaxPatternLen); err == nil {
		t.Fatalf("expected expanded repeat cost error")
	}
	if err := ValidateSyntax(`((\p{L}){200}){2}`, DefaultMaxPatternLen); err == nil {
		t.Fatalf("expected nested OpRepeat error propagation")
	}
	if err := ValidateSyntax(`(((\p{L}){200}))`, DefaultMaxPatternLen); err == nil {
		t.Fatalf("expected nested OpCapture error propagation")
	}
	if err := ValidateSyntax(`(a|)*`, DefaultMaxPatternLen); err != nil {
		t.Fatalf("expected empty alternation to validate, got: %v", err)
	}
	if err := ValidateSyntax("(", DefaultMaxPatternLen); err == nil {
		t.Fatalf("expected syntax error on unclosed group")
	}
	if err := ValidateSyntax(strings.Repeat("(", 260)+"a"+strings.Repeat(")", 260), DefaultMaxPatternLen); err == nil {
		t.Fatalf("expected depth error on deeply nested pattern")
	}
	if err := ValidateSyntax(strings.Repeat("(ab|cd)", 11000), 1<<20); err == nil {
		t.Fatalf("expected AST node count error on massive alternation")
	}
	if err := ValidateSyntax(strings.Repeat("a{900}", 80), DefaultMaxPatternLen); err == nil {
		t.Fatalf("expected program weight error on massive concat")
	}
	if _, _, err := walkSyntax(nil, 0, new(int64)); err != nil {
		t.Fatalf("expected walkSyntax(nil) to succeed: %v", err)
	}
	// Empty concat AST node returns weight 1 cleanly.
	if err := ValidateSyntax("", DefaultMaxPatternLen); err != nil {
		t.Fatalf("expected empty pattern to validate cleanly, got: %v", err)
	}
}

func FuzzSafeRegexUnicodeNFABounds(f *testing.F) {
	for _, pat := range []string{
		`\p{L}+`,
		`(\p{L}){200}`,
		`(\p{N}{40}){40}`,
		`[a-z\p{L}_-]{1,64}`,
		`((a{100}){100})`,
		`^\p{Sc}?[0-9]+(\.[0-9]{2})?$`,
		`[unclosed`,
	} {
		f.Add(pat, "café-123_€99")
	}
	f.Fuzz(func(t *testing.T, pattern, input string) {
		if len(pattern) > 2048 {
			pattern = pattern[:2048]
		}
		if len(input) > 1024 {
			input = input[:1024]
		}
		err := ValidateSyntax(pattern, DefaultMaxPatternLen)
		re, cErr := Compile(pattern)
		if (err == nil) != (cErr == nil) {
			t.Fatalf("ValidateSyntax err (%v) mismatch with Compile err (%v) for %q", err, cErr, pattern)
		}
		if cErr == nil && re != nil {
			_ = re.MatchString(input)
		}
	})
}
