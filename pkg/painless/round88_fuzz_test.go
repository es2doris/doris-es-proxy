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
	"time"
)

func FuzzRound88_StringBuilderMatcherUTF8AndTemporal292Yr(f *testing.F) {
	f.Add("P1DT", "+05:30", "yyyy-DDD", int64(300*365*24), "éa")
	f.Add("PT1H30M", "UT+2", "LLLL-dd XXXXX", int64(-300*365*24), "abc")
	f.Add("P999999999D", "UTC", "yyyy-MM-dd'T'HH:mm:ss.n", int64(0), "")
	f.Add("P1DT1HT2M", "-07:15:30", "ZZZZ", int64(24), "hello")

	base := time.Unix(0, 0).UTC()
	f.Fuzz(func(t *testing.T, isoDur, zoneStr, dtPat string, hours int64, txt string) {
		if len(isoDur) > 64 || len(zoneStr) > 32 || len(dtPat) > 64 || len(txt) > 64 {
			return
		}
		_, okDur := parseISO8601DurationPainless(isoDur)
		normDur := strings.TrimSpace(strings.ToUpper(isoDur))
		if okDur && (strings.Count(normDur, "T") > 1 || strings.HasSuffix(normDur, "T")) {
			t.Fatalf("parseISO8601DurationPainless accepted malformed duration with duplicate/trailing T: %q", isoDur)
		}
		_ = parseZoneLocationPainless(zoneStr)
		_ = translateJavaDateTimePatternToGo(dtPat)
		resTime, errTime := addChronoUnitToTimeRound62(base, hours, "HOURS")
		if errTime == nil && hours >= -1_000_000_000_000 && hours <= 1_000_000_000_000 {
			switch {
			case hours > 0 && !resTime.After(base):
				t.Fatalf("addChronoUnitToTimeRound62 not monotonically increasing for hours=%d: %v <= %v", hours, resTime, base)
			case hours < 0 && !resTime.Before(base):
				t.Fatalf("addChronoUnitToTimeRound62 not monotonically decreasing for hours=%d: %v >= %v", hours, resTime, base)
			case hours == 0 && !resTime.Equal(base):
				t.Fatalf("addChronoUnitToTimeRound62 drifted for hours=0: %v != %v", resTime, base)
			}
		}
		got, err := Eval(map[string]any{}, "Math.ulp(1.0f); Math.nextUp(0.0f); def o = Optional.of(params.t); o.hashCode(); return Math.abs(Integer.MIN_VALUE);", map[string]any{"t": txt})
		if err != nil {
			return
		}
		if iv, ok := toInt64Painless(got); ok && iv != -2147483648 {
			t.Fatalf("Math.abs(Integer.MIN_VALUE) = %d, want -2147483648", iv)
		}
	})
}
