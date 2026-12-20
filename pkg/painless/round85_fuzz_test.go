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

func FuzzRound85_BitSetRegexBigDecimalAndFormatter(f *testing.F) {
	f.Add("abc", "^|$", "1e400", "1e500", "yyyy-MM-dd'T'HH:mm:ss")
	f.Add("hello world", "([a-z]+)", "-99999999999999999999.123", "100.5", "yyyy-MM-dd'Jan'HH:mm")
	f.Add("", "a*", "0.0", "-0.0", "''yyyy''")
	scripts := []string{
		`BitSet bs = new BitSet(); bs.set(1); bs.set(64); return bs.cardinality() >= 0;`,
		`return Pattern.compile(params.pat).matcher(params.s).replaceAll('|').length() >= 0;`,
		`return new BigDecimal(params.a).compareTo(new BigDecimal(params.b)) >= -1;`,
		`DoubleSummaryStatistics st = new DoubleSummaryStatistics(); st.accept(Double.POSITIVE_INFINITY); st.accept(Double.NEGATIVE_INFINITY); return !Double.isNaN(st.getMin());`,
		`return DateTimeFormatter.ofPattern(params.fmt).toString().length() >= 0;`,
	}
	f.Fuzz(func(t *testing.T, s, pat, a, b, fmtStr string) {
		if len(s) > 128 {
			s = s[:128]
		}
		if len(pat) > 64 {
			pat = pat[:64]
		}
		if len(a) > 64 {
			a = a[:64]
		}
		if len(b) > 64 {
			b = b[:64]
		}
		if len(fmtStr) > 64 {
			fmtStr = fmtStr[:64]
		}
		_ = resolveDateTimeFormatterLayoutPainless(fmtStr)
		params := map[string]any{"s": s, "pat": pat, "a": a, "b": b, "fmt": fmtStr}
		for _, src := range scripts {
			_, _ = Eval(nil, src, params)
		}
	})
}
