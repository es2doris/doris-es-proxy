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

// Package saferegex provides AST-bounded, LRU-cached RE2 regular expression compilation
// to prevent regex complexity bombs (nested repetition expansion, huge repeat bounds,
// excessive AST depth/nodes) and repeated per-document compilation overhead.
package saferegex

import (
	"container/list"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"sync"
)

const (
	// DefaultMaxPatternLen caps regex pattern length unless explicitly overridden.
	DefaultMaxPatternLen = 4096
	// DefaultCacheCapacity bounds the thread-safe LRU cache of compiled regexes.
	DefaultCacheCapacity = 1024

	maxRegexRepeatExpansion = 10_000
	maxRegexProgramWeight   = 65_536
	maxRegexASTNodes        = 32_768
	maxRegexASTDepth        = 256
	maxRegexProgramInsts    = 32_768
)

type cacheItem struct {
	key string
	re  *regexp.Regexp
}

type lruCache struct {
	mu    sync.Mutex
	cap   int
	ll    *list.List
	items map[string]*list.Element
}

func newLRUCache(cap int) *lruCache {
	if cap <= 0 {
		cap = DefaultCacheCapacity
	}
	return &lruCache{
		cap:   cap,
		ll:    list.New(),
		items: make(map[string]*list.Element, 128),
	}
}

func (c *lruCache) get(key string) (*regexp.Regexp, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.items[key]; ok {
		c.ll.MoveToFront(elem)
		return elem.Value.(*cacheItem).re, true
	}
	return nil, false
}

func (c *lruCache) put(key string, re *regexp.Regexp) {
	if re == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.items[key]; ok {
		c.ll.MoveToFront(elem)
		elem.Value.(*cacheItem).re = re
		return
	}
	if c.ll.Len() >= c.cap {
		if back := c.ll.Back(); back != nil {
			c.ll.Remove(back)
			delete(c.items, back.Value.(*cacheItem).key)
		}
	}
	elem := c.ll.PushFront(&cacheItem{key: key, re: re})
	c.items[key] = elem
}

var defaultCache = newLRUCache(DefaultCacheCapacity)

// ValidateSyntax checks pattern length, syntax validity, AST size/depth, and repetition
// expansion bounds before compiling with RE2.
func ValidateSyntax(pattern string, maxLen int) error {
	if maxLen > 0 && len(pattern) > maxLen {
		return fmt.Errorf("regex pattern length %d exceeds maximum allowed length (%d)", len(pattern), maxLen)
	}
	ast, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return err
	}
	var astNodes int64
	_, _, err = walkSyntax(ast, 0, &astNodes)
	if err != nil {
		return err
	}
	prog, err := syntax.Compile(ast.Simplify())
	if err != nil {
		return err
	}
	progSize := len(prog.Inst)
	for _, inst := range prog.Inst {
		progSize += len(inst.Rune) / 4
	}
	if progSize > maxRegexProgramInsts {
		return fmt.Errorf("regex compiled program size %d exceeds maximum (%d)", progSize, maxRegexProgramInsts)
	}
	return nil
}

func walkSyntax(re *syntax.Regexp, depth int, astNodes *int64) (int64, int64, error) {
	if re == nil {
		return 1, 1, nil
	}
	if depth > maxRegexASTDepth {
		return 0, 0, fmt.Errorf("regex syntax tree depth exceeds maximum (%d)", maxRegexASTDepth)
	}
	*astNodes++
	if *astNodes > maxRegexASTNodes {
		return 0, 0, fmt.Errorf("regex AST node count exceeds maximum (%d)", maxRegexASTNodes)
	}
	switch re.Op {
	case syntax.OpRepeat:
		factor := int64(re.Max)
		if re.Max < 0 {
			factor = int64(re.Min)
		}
		if factor < 1 {
			factor = 1
		}
		var subWeight, subRepeat int64 = 1, 1
		if len(re.Sub) > 0 {
			var err error
			subWeight, subRepeat, err = walkSyntax(re.Sub[0], depth+1, astNodes)
			if err != nil {
				return 0, 0, err
			}
		}
		if subRepeat > maxRegexRepeatExpansion/factor {
			return 0, 0, fmt.Errorf("regex repetition expansion exceeds maximum (%d)", maxRegexRepeatExpansion)
		}
		repeatProd := subRepeat * factor
		if subWeight > maxRegexRepeatExpansion/factor {
			return 0, 0, fmt.Errorf("regex expanded repeat cost exceeds maximum (%d)", maxRegexRepeatExpansion)
		}
		return subWeight * factor, repeatProd, nil

	case syntax.OpConcat, syntax.OpAlternate:
		var totalWeight int64
		var maxRepeat int64 = 1
		for _, sub := range re.Sub {
			sw, sr, err := walkSyntax(sub, depth+1, astNodes)
			if err != nil {
				return 0, 0, err
			}
			if sr > maxRepeat {
				maxRepeat = sr
			}
			if totalWeight > maxRegexProgramWeight-sw {
				return 0, 0, fmt.Errorf("regex program weight exceeds maximum (%d)", maxRegexProgramWeight)
			}
			totalWeight += sw
		}
		if totalWeight < 1 {
			totalWeight = 1
		}
		return totalWeight, maxRepeat, nil

	case syntax.OpCapture, syntax.OpStar, syntax.OpPlus, syntax.OpQuest:
		var subWeight, subRepeat int64 = 1, 1
		if len(re.Sub) > 0 {
			var err error
			subWeight, subRepeat, err = walkSyntax(re.Sub[0], depth+1, astNodes)
			if err != nil {
				return 0, 0, err
			}
		}
		if subWeight >= maxRegexProgramWeight {
			return 0, 0, fmt.Errorf("regex program weight exceeds maximum (%d)", maxRegexProgramWeight)
		}
		return subWeight + 1, subRepeat, nil

	case syntax.OpLiteral:
		w := int64(len(re.Rune))
		if w < 1 {
			w = 1
		}
		return w, 1, nil

	case syntax.OpCharClass:
		w := int64(len(re.Rune)) / 8
		if w < 1 {
			w = 1
		}
		return w, 1, nil

	default:
		return 1, 1, nil
	}
}

// Compile validates pattern with DefaultMaxPatternLen (4096) and returns a cached *regexp.Regexp.
func Compile(pattern string) (*regexp.Regexp, error) {
	return CompileWithLimit(pattern, DefaultMaxPatternLen)
}

// CompileWithLimit validates pattern length against maxLen (defaulting to DefaultMaxPatternLen if <= 0),
// rejects pathological AST repeat bombs, and returns a cached *regexp.Regexp.
func CompileWithLimit(pattern string, maxLen int) (*regexp.Regexp, error) {
	if maxLen <= 0 {
		maxLen = DefaultMaxPatternLen
	}
	if len(pattern) > maxLen {
		return nil, fmt.Errorf("regex pattern length %d exceeds maximum allowed length (%d)", len(pattern), maxLen)
	}
	cacheKey := pattern
	if maxLen != DefaultMaxPatternLen {
		cacheKey = strconv.Itoa(maxLen) + "\x00" + pattern
	}
	if re, ok := defaultCache.get(cacheKey); ok {
		return re, nil
	}
	if err := ValidateSyntax(pattern, maxLen); err != nil {
		return nil, err
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	defaultCache.put(cacheKey, re)
	return re, nil
}
