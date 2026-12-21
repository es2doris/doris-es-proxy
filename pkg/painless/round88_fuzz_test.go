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
	"time"
)

func FuzzRound88_StringBuilderMatcherUTF8AndTemporal292Yr(f *testing.F) {
	f.Add("P1DT", "+05:30", "yyyy-DDD", int64(300*365*24), "éa")
	f.Add("PT1H30M", "UT+2", "LLLL-dd XXXXX", int64(-300*365*24), "abc")
	f.Add("P999999999D", "UTC", "yyyy-MM-dd'T'HH:mm:ss.n", int64(0), "")
	f.Add("P1DT1HT2M", "-07:15:30", "ZZZZ", int64(24), "hello")

	f.Fuzz(func(t *testing.T, isoDur, zoneStr, dtPat string, hours int64, txt string) {
		if len(isoDur) > 64 || len(zoneStr) > 32 || len(dtPat) > 64 || len(txt) > 64 {
			return
		}
		_, _ = parseISO8601DurationPainless(isoDur)
		_ = parseZoneLocationPainless(zoneStr)
		_ = translateJavaDateTimePatternToGo(dtPat)
		_, _ = addChronoUnitToTimeRound62(time.Unix(0, 0).UTC(), hours, "HOURS")
		_, _ = Eval(map[string]any{}, "Math.ulp(1.0f); Math.nextUp(0.0f); Math.abs(Integer.MIN_VALUE); def o = Optional.of(params.t); o.hashCode();", map[string]any{"t": txt})
	})
}
