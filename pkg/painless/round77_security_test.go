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
	"strings"
	"testing"
)

func TestRound77_Sec_StringOOMAndFormatGuards(t *testing.T) {
	t.Parallel()

	// Normal format continues to work cleanly
	v, err := Eval(nil, `return String.format('%s-%04d', 'ok', 7);`, nil)
	if err != nil || v != "ok-0007" {
		t.Fatalf("expected 'ok-0007', got v=%v err=%v", v, err)
	}
	v2, err := Eval(nil, `return '%s:%d'.formatted('x', 42);`, nil)
	if err != nil || v2 != "x:42" {
		t.Fatalf("expected 'x:42', got v=%v err=%v", v2, err)
	}

	badScripts := []string{
		`return String.format('%2147483647s', 'x');`,
		`return '%2147483647s'.formatted('x');`,
		`return String.format('%*s', 200000000, 'x');`,
		`return String.format('%p', 'x');`,
		`return String.format('%#v', 'x');`,
		`return String.join('', Collections.nCopies(5000, 'a'.repeat(1000)));`,
		`return Collections.nCopies(5000, 'a'.repeat(1000)).join('');`,
		`return 'a'.repeat(5000).replace('a', 'b'.repeat(1000));`,
		`return /a/.matcher('a'.repeat(5000)).replaceAll('b'.repeat(1000));`,
	}
	for _, sc := range badScripts {
		res, err := Eval(nil, sc, nil)
		if err == nil {
			t.Fatalf("expected error for bounded string DoS script %q, got len=%d", sc, len(strings.TrimSpace(formatValueForStringPainless(res))))
		}
	}
}
