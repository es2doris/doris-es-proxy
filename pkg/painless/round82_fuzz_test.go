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
	"fmt"
	"math/big"
	"testing"
)

func FuzzRound82_BigDecimalDivideAndStringJoiner(f *testing.F) {
	f.Add(int64(9007199254740992), int64(9007199254740993), 2, 10, ",")
	f.Add(int64(1), int64(3), 5, 0, "|")
	f.Add(int64(1234567890), int64(-1), 0, 50, "")
	f.Fuzz(func(t *testing.T, a, b int64, sa, sb int, delim string) {
		if len(delim) > 64 {
			delim = delim[:64]
		}
		if sa < -10000 || sa > 10000 {
			sa = 0
		}
		if sb < -10000 || sb > 10000 {
			sb = 0
		}
		_, _ = Eval(nil, fmt.Sprintf("return Long.compare(%dL, %dL);", a, b), nil)
		da := newPainlessBigDecimal(big.NewInt(a), sa)
		db := newPainlessBigDecimal(big.NewInt(b), sb)
		_, _ = divideExactBigDecimalPainless(da, db)
		sj := &painlessStringJoiner{delim: delim, prefix: "[", suffix: "]"}
		_ = sj.addPart("x")
		_ = sj.addPart(delim)
		_ = sj.mergeJoiner(sj)
		if l := sj.totalByteLen(); l < 0 {
			t.Fatalf("negative StringJoiner byte length: %d", l)
		}
	})
}
