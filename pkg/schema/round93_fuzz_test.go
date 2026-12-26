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
	"encoding/json"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound93_CopyToCustomSubfieldsLargeIntArrayAndShredder(f *testing.F) {
	f.Add(`{"src":"hello","u":[1,2,18446744073709551615],"meta":{"k":"v"}}`, true)
	f.Add(`{"src.sub":"x","skip":{"a":1},"u":["99",100]}`, false)
	f.Add(`{"bad_json":`, true)

	enabledFalse := false
	sc := CompileIndexSchema("es_db", "r93_fuzz_sc", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"src": {
				Type:   "text",
				CopyTo: "dst",
				Fields: map[string]esast.FieldProperty{
					"raw": {Type: "keyword"},
				},
			},
			"dst":  {Type: "text"},
			"u":    {Type: "unsigned_long"},
			"skip": {Type: "object", Enabled: &enabledFalse},
		},
	})

	f.Fuzz(func(t *testing.T, rawDoc string, es8 bool) {
		if len(rawDoc) > 4096 {
			return
		}
		scCopy := sc.CloneIndexSchema()
		scCopy.ES8Mode = es8
		raw := []byte(rawDoc)
		baseFieldCount := len(scCopy.Fields)
		if _, _, err := InspectAutoDimsAndDynamicVectors(scCopy, [][]byte{raw}); err == nil && len(scCopy.Fields) < baseFieldCount {
			t.Fatalf("InspectAutoDimsAndDynamicVectors shrank schema fields from %d to %d", baseFieldCount, len(scCopy.Fields))
		}
		if rowBytes, err := ShredDocumentWithOptions(scCopy, "1", 1, false, raw, time.Unix(0, 0).UTC(), ""); err == nil {
			if len(rowBytes) == 0 || !json.Valid(rowBytes) {
				t.Fatalf("ShredDocumentWithOptions returned invalid JSON row: %q", string(rowBytes))
			}
			var decoded map[string]any
			if jErr := json.Unmarshal(rowBytes, &decoded); jErr != nil {
				t.Fatalf("ShredDocumentWithOptions row unmarshal failed: %v", jErr)
			}
			if id, ok := decoded["_id"]; !ok || id != "1" {
				t.Fatalf("ShredDocumentWithOptions expected _id=1, got %#v", id)
			}
		}
		filtered := FilterSourceBytesIncludesExcludes(raw, []string{"src", "meta.*"}, []string{"skip"})
		if len(raw) > 0 && json.Valid(raw) && len(filtered) > 0 && !json.Valid(filtered) {
			t.Fatalf("FilterSourceBytesIncludesExcludes produced invalid JSON %q from valid %q", string(filtered), rawDoc)
		}
	})
}
