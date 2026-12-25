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

import "testing"

func TestRound92_FoldASCIICombiningBlocksAndFullwidthASCII(t *testing.T) {
	t.Parallel()

	// Latin combining diacritical mark stripped.
	got, changed := foldASCII("cafe\u0301")
	if !changed || got != "cafe" {
		t.Fatalf("expected Latin combining acute stripped to 'cafe', got %q (changed=%v)", got, changed)
	}

	// Non-Latin combining marks (Devanagari nukta U+093C, Hebrew patah U+05B7, Arabic fatha U+064E, Japanese voiced U+3099) preserved.
	nonLatin := "क\u093c\u05b7\u064eか\u3099"
	gotNL, changedNL := foldASCII(nonLatin)
	if changedNL || gotNL != nonLatin {
		t.Fatalf("expected non-Latin combining marks preserved, got %q (changed=%v)", gotNL, changedNL)
	}

	// Fullwidth ASCII U+FF01..U+FF5E mapped to ASCII 0x21..0x7E.
	gotFW, changedFW := foldASCII("ＡＢＣ１２３！～")
	if !changedFW || gotFW != "ABC123!~" {
		t.Fatalf("expected fullwidth ASCII folded to 'ABC123!~', got %q (changed=%v)", gotFW, changedFW)
	}
}
