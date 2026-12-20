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
	"regexp/syntax"
	"strings"
	"testing"
)

func TestRound84CovE_RepeatExpansionAndEmptyConcat(t *testing.T) {
	t.Parallel()

	// Nested bounded repetition in walkSyntax triggers subRepeat > maxRegexRepeatExpansion/factor.
	var nodes int64
	nestedRep := &syntax.Regexp{
		Op:  syntax.OpRepeat,
		Min: 1,
		Max: 200,
		Sub: []*syntax.Regexp{
			{
				Op:  syntax.OpRepeat,
				Min: 1,
				Max: 200,
				Sub: []*syntax.Regexp{{Op: syntax.OpLiteral, Rune: []rune{'a'}}},
			},
		},
	}
	if _, _, err := walkSyntax(nestedRep, 0, &nodes); err == nil || !strings.Contains(err.Error(), "repetition expansion") {
		t.Fatalf("expected repetition expansion error, got %v", err)
	}

	// Direct walkSyntax invariant: empty OpConcat returns weight >= 1.
	nodes = 0
	w, r, err := walkSyntax(&syntax.Regexp{Op: syntax.OpConcat}, 0, &nodes)
	if err != nil || w < 1 || r < 1 {
		t.Fatalf("walkSyntax(empty concat) = (%d, %d, %v), want (>=1, >=1, nil)", w, r, err)
	}

	// Direct walkSyntax invariant: empty OpLiteral returns weight >= 1.
	nodes = 0
	w, r, err = walkSyntax(&syntax.Regexp{Op: syntax.OpLiteral}, 0, &nodes)
	if err != nil || w < 1 || r < 1 {
		t.Fatalf("walkSyntax(empty literal) = (%d, %d, %v), want (>=1, >=1, nil)", w, r, err)
	}
}
