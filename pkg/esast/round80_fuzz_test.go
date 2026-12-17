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

func FuzzRound80WKTScriptSpecAndFieldMeta(f *testing.F) {
	f.Add("POLYGON ((0 0, 10 0, 10 10, 0 10, 0 0))", `{"source":"doc['x'].value * params.k","lang":"painless","params":{"k":2}}`, `{"type":"keyword","meta":{"owner":"team","tier":"1"}}`, "10km", "40.7128,-74.0060")
	f.Add("MULTIPOLYGON (((0 0, 1 0, 1 1, 0 1, 0 0)))", `return doc['score'].value;`, `{"type":"dense_vector","dims":4,"element_type":"byte"}`, "5.5mi", "01020304")
	f.Add("BBOX (0, 10, 10, 0)", `{"inline":"1+1","on_script_error":"continue"}`, `{"properties":{"nested_f":{"type":"long"}}}`, "75%", "40.7,-74.0")

	f.Fuzz(func(t *testing.T, wkt, scriptRaw, propJSON, distOrMSM, geoOrHex string) {
		if len(wkt) > 2048 || len(scriptRaw) > 1024 || len(propJSON) > 2048 || len(distOrMSM) > 256 || len(geoOrHex) > 256 {
			return
		}
		_, _ = ParseWKTGeoShape(wkt)

		var anyScript any
		if json.Unmarshal([]byte(scriptRaw), &anyScript) == nil {
			_, _ = ParseScriptSpec(anyScript)
		} else {
			_, _ = ParseScriptSpec(scriptRaw)
		}

		_, _ = UnmarshalFieldPropertyStrict([]byte(propJSON))
		_, _ = ValidateAndNormalizeFieldMeta(json.RawMessage(propJSON))
		_, _, _ = ParseGeoDistanceMeters(distOrMSM)
		_ = ValidateMinimumShouldMatch(distOrMSM)
		_, _, _ = ParseGeoPoint(geoOrHex)
		_, _ = DecodeHexSignedByteVector(geoOrHex)
		_ = ValidateQueryStringDepth(wkt)
	})
}
