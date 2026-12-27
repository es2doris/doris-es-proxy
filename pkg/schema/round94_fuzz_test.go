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
	"bytes"
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound94_GeoLonNormUnsignedLongCoercionAndSyntheticSource(f *testing.F) {
	f.Add(1e9+200.0, `{"big_long":"18446744073709551615","u_val":18446744073709551615,"msg":"hi"}`)
	f.Add(-(1e9 + 200.0), `{"big_long":18446744073709551615,"u_val":"0","msg":"world"}`)
	f.Add(180.0, `{"big_long":"-42","msg":null}`)
	f.Add(0.0, `{bad`)
	f.Add(0.0, "{\"\":1E700}")

	sc := CompileIndexSchema("es_db", "r94_fuzz_schema", &esast.MappingSpec{
		Source: map[string]any{"mode": "synthetic"},
		Properties: map[string]esast.FieldProperty{
			"big_long": {Type: "long"},
			"u_val":    {Type: "unsigned_long"},
			"msg":      {Type: "text"},
		},
	})

	f.Fuzz(func(t *testing.T, lon float64, rawDoc string) {
		if !math.IsNaN(lon) && !math.IsInf(lon, 0) {
			norm := normalizeGeoLon(lon)
			if math.IsNaN(norm) || math.IsInf(norm, 0) || norm < -180.0 || norm > 180.0 {
				t.Fatalf("normalizeGeoLon(%v) = %v out of [-180, 180]", lon, norm)
			}
		}
		if len(rawDoc) > 4096 {
			return
		}
		rowBytes, err := ShredDocumentWithOptions(sc, "1", 1, false, []byte(rawDoc), time.Unix(0, 0).UTC(), "")
		if err == nil {
			if len(rowBytes) == 0 || !json.Valid(rowBytes) {
				t.Fatalf("ShredDocumentWithOptions invalid JSON row: %q", string(rowBytes))
			}
			var row map[string]any
			dec := json.NewDecoder(bytes.NewReader(rowBytes))
			dec.UseNumber()
			if jErr := dec.Decode(&row); jErr != nil {
				t.Fatalf("ShredDocumentWithOptions unmarshal failed: %v", jErr)
			}
			if row["_id"] != "1" {
				t.Fatalf("ShredDocumentWithOptions invalid _id: %#v", row["_id"])
			}
			_ = ReconstructSyntheticSource(sc, nil, row)
		}
	})
}
