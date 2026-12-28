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
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound96_UnsignedLongArrayCoerceFalse(t *testing.T) {
	t.Parallel()
	coerceFalse := false
	b := FieldBinding{
		ESFieldPath: "uids",
		ColumnName:  "f__uids",
		Kind:        StoragePromotedArray,
		DorisType:   DorisLargeIntArray,
		ESType:      "unsigned_long",
		Coerce:      &coerceFalse,
	}
	sc := CompileIndexSchema("es_db", "r96_u64", &esast.MappingSpec{})
	now := time.Now().UTC()

	for _, bad := range []any{"123", 12.5, json.Number("12.5"), true} {
		if got := coerceScalarBindingForDorisWithSchema(sc, bad, b, now); got != nil {
			t.Fatalf("expected coerce:false DorisLargeIntArray to reject %T(%v), got %v", bad, bad, got)
		}
	}
	if got := coerceScalarBindingForDorisWithSchema(sc, json.Number("18446744073709551615"), b, now); got != uint64(18446744073709551615) {
		t.Fatalf("expected coerce:false DorisLargeIntArray to accept exact uint64, got %T(%v)", got, got)
	}
	if got := coerceScalarForDoris("42", DorisLargeIntArray, false, now); got != uint64(42) {
		t.Fatalf("expected coerceScalarForDoris(DorisLargeIntArray) to return uint64(42), got %T(%v)", got, got)
	}
	if got := coerceScalarForDoris(int64(-1), DorisLargeIntArray, false, now); got != nil {
		t.Fatalf("expected coerceScalarForDoris(DorisLargeIntArray) to reject negative int64, got %v", got)
	}
}

func TestRound96_PromoteVariantSkipsVariantTypesAndEscapesComment(t *testing.T) {
	t.Parallel()
	sc := CompileIndexSchema("es_db", "r96_ddl", &esast.MappingSpec{})
	for _, variantType := range []string{
		"integer_range", "long_range", "float_range", "double_range",
		"date_range", "ip_range", "histogram", "flattened", "percolator", "geo_shape",
	} {
		if stmts := GeneratePromoteVariantFieldDDL(sc, "dyn_"+variantType, variantType); len(stmts) != 0 {
			t.Fatalf("expected GeneratePromoteVariantFieldDDL to skip variant type %q, got %v", variantType, stmts)
		}
	}
	got := escapeDDLComment("a\x00b\rc\nd'e\\f")
	if strings.ContainsAny(got, "\x00\r\n") {
		t.Fatalf("escapeDDLComment must strip/escape NUL, CR, LF; got %q", got)
	}
	if got != `ab\rc\nd''e\\f` {
		t.Fatalf("unexpected escapeDDLComment output: %q", got)
	}
}

func TestRound96_HighlightTagLimits(t *testing.T) {
	t.Parallel()
	tooManyPre := make([]string, esast.MaxHighlightTagsCount+1)
	tooManyPost := make([]string, esast.MaxHighlightTagsCount+1)
	for i := range tooManyPre {
		tooManyPre[i] = "<em>"
		tooManyPost[i] = "</em>"
	}
	rawTooMany, _ := json.Marshal(map[string]any{
		"pre_tags":  tooManyPre,
		"post_tags": tooManyPost,
		"fields":    map[string]any{"body": map[string]any{}},
	})
	var hl esast.HighlightSpec
	if err := json.Unmarshal(rawTooMany, &hl); err == nil {
		t.Fatal("expected error for >64 highlight pre_tags/post_tags")
	}

	rawTooLong, _ := json.Marshal(map[string]any{
		"pre_tags":  []string{strings.Repeat("a", esast.MaxHighlightTagByteLen+1)},
		"post_tags": []string{"</em>"},
		"fields":    map[string]any{"body": map[string]any{}},
	})
	var hl2 esast.HighlightSpec
	if err := json.Unmarshal(rawTooLong, &hl2); err == nil {
		t.Fatal("expected error for highlight tag >256 bytes")
	}
}
