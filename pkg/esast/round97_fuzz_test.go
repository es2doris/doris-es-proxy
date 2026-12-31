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

package esast

import (
	"encoding/json"
	"testing"
)

func FuzzRound97_TimeZoneOffsetFieldMetaAndScriptNormalization(f *testing.F) {
	f.Add("+05:30", `{"unit":"ms"}`, `"doc['a'].value + 1"`)
	f.Add("-0800", `{"owner":"team-a","env":"prod"}`, `{"source":"doc['a'].value","lang":"painless"}`)
	f.Add("America/New_York", `{}`, `""`)
	f.Add("+99:99", `{"bad":123}`, `{"id":"stored-script"}`)
	f.Add("Z", `not-json`, `null`)

	f.Fuzz(func(t *testing.T, tz string, metaJSON string, scriptJSON string) {
		if len(tz) > 64 {
			tz = tz[:64]
		}
		if len(metaJSON) > 512 {
			metaJSON = metaJSON[:512]
		}
		if len(scriptJSON) > 512 {
			scriptJSON = scriptJSON[:512]
		}

		_, _, _, _ = ParseESTimeZone(tz)
		_ = ParseTimeZoneOffsetMs(tz)

		if json.Valid([]byte(metaJSON)) {
			_, _ = ValidateAndNormalizeFieldMeta(json.RawMessage(metaJSON))
		}
		if json.Valid([]byte(scriptJSON)) {
			var sv any
			if err := json.Unmarshal([]byte(scriptJSON), &sv); err == nil {
				_ = validateScriptValue(sv)
			}
		}
	})
}
