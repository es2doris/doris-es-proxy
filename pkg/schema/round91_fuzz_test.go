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

package schema

import (
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound91_GeoPoint3D4DGlobWildcardAndLargeIntArray(f *testing.F) {
	f.Add("POINT Z (-73.98 40.75 12.5)", "user_*", "user_name", uint64(18446744073709551615))
	f.Add("POINT ZM (1.0 2.0 3.0 4.0)", "order_?d", "order_id", uint64(0))
	f.Add("ſoint (1 2)", "*?*", "abc", uint64(42))
	f.Add("İPOINT (1 2)", "a**b", "ab", uint64(9007199254740993))

	sc := CompileIndexSchema("es_db", "r91_fuzz_schema", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"user_name": {Type: "keyword"},
			"order_id":  {Type: "long"},
			"loc":       {Type: "geo_point"},
		},
	})

	f.Fuzz(func(t *testing.T, geoStr, pattern, candidate string, uVal uint64) {
		if len(geoStr) > 256 || len(pattern) > 128 || len(candidate) > 128 {
			return
		}
		_, _, _, _ = parseAndFormatGeoPointValue(geoStr)
		_ = matchGlobWildcard(pattern, candidate)
		_ = sc.ExpandFieldPattern(pattern)
		_ = uVal
		if sc != nil {
			_ = GeneratePromoteVariantFieldDDL(sc, "fuzz_u64_arr", "unsigned_long")
		}
	})
}
