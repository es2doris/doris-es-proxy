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
	"fmt"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound81CustomDateFormatsLocaleNanosAndDDL(f *testing.F) {
	f.Add("yyyy-MM-dd HH:mm:ss.SSS", "2026-12-17 10:20:30.123", "en-US", "day")
	f.Add("epoch_millis||strict_date_optional_time", "1700000000000", "fr-FR", "hour")
	f.Add("yyyy/MM/dd||basic_date", "2026/12/17", "de-DE", "month")
	f.Add("strict_date_time", "2026-12-17T10:20:30.123456789Z", "UTC", "")

	f.Fuzz(func(t *testing.T, dateFmt, rawVal, locale, partInterval string) {
		if len(dateFmt) > 128 || len(rawVal) > 128 || len(locale) > 32 || len(partInterval) > 16 {
			return
		}
		_ = ESDateFormatToGoLayout(dateFmt)
		_, _ = matchInferredDateFormat(rawVal, []string{dateFmt})
		_ = matchesInferredDate(rawVal, []string{dateFmt})

		spec := &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date_nanos", Format: dateFmt, Locale: locale},
				"custom_dt":  {Type: "date", Format: dateFmt, Locale: locale, IgnoreMalformed: ptrBoolFuzzR81(true)},
				"kw":         {Type: "keyword"},
			},
		}
		sc := CompileIndexSchema("es_db", "r81_fuzz_ddl", spec)
		opts := DorisDDLOptions{AutoPartitionInterval: partInterval, ReplicationNum: 1}
		_ = GenerateCreateTableDDLWithOptions(sc, opts)

		newSpec := &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date_nanos", Format: dateFmt, Locale: locale},
				"custom_dt":  {Type: "date", Format: dateFmt, Locale: locale},
				"kw":         {Type: "text"},
				"extra":      {Type: "long"},
			},
		}
		newSc := CompileIndexSchema("es_db", "r81_fuzz_ddl", newSpec)
		_ = GenerateAlterTableDDLWithOptions(sc, newSc, opts)

		docJSON := []byte(fmt.Sprintf(`{"@timestamp":%q,"custom_dt":%q,"kw":"ok"}`, rawVal, rawVal))
		_, _ = ShredDocument(sc, "id-1", 1, false, docJSON)
	})
}

func ptrBoolFuzzR81(v bool) *bool { return &v }
