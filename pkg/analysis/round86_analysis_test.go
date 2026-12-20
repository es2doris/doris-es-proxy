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

func TestRound86_UnicodeCaseFlagDoesNotEnableCaseInsensitive(t *testing.T) {
	t.Parallel()

	reOnlyUC, err := compileJavaRegex("abc", "UNICODE_CASE")
	if err != nil {
		t.Fatalf("compileJavaRegex(UNICODE_CASE) failed: %v", err)
	}
	if !reOnlyUC.MatchString("abc") {
		t.Fatalf("UNICODE_CASE pattern should match exact lowercase")
	}
	if reOnlyUC.MatchString("ABC") {
		t.Fatalf("UNICODE_CASE alone must not enable case-insensitive matching")
	}

	reUnicodeOnly, err := compileJavaRegex("äbc", "UNICODE_CASE")
	if err != nil {
		t.Fatalf("compileJavaRegex(unicode, UNICODE_CASE) failed: %v", err)
	}
	if reUnicodeOnly.MatchString("ÄBC") {
		t.Fatalf("UNICODE_CASE alone must not fold Unicode uppercase")
	}

	reCombined, err := compileJavaRegex("äbc", "CASE_INSENSITIVE|UNICODE_CASE")
	if err != nil {
		t.Fatalf("compileJavaRegex(CASE_INSENSITIVE|UNICODE_CASE) failed: %v", err)
	}
	if !reCombined.MatchString("ÄBC") {
		t.Fatalf("CASE_INSENSITIVE|UNICODE_CASE must match Unicode uppercase")
	}
}
