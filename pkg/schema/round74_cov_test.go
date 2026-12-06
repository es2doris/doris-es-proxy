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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound74Cov_ColumnTruncationAndAliasResolution(t *testing.T) {
	t.Parallel()

	longCol := strings.Repeat("field_segment_", 6)
	truncated := FormatDorisColumnWithSuffix(longCol, "_kw")
	if len(truncated) > 64 || !strings.HasSuffix(truncated, "_kw") {
		t.Fatalf("unexpected truncated col %q (len=%d)", truncated, len(truncated))
	}
	longSuffix := strings.Repeat("_very_long_suffix", 5)
	availZero := FormatDorisColumnWithSuffix("abc", longSuffix)
	if len(availZero) != 64 {
		t.Fatalf("expected 64-char truncation for oversized suffix, got len=%d (%q)", len(availZero), availZero)
	}
	if sanitized := FormatDorisColumnName("col_", strings.Repeat("a.b-", 18), "_txt"); len(sanitized) > 64 {
		t.Fatalf("FormatDorisColumnName exceeded 64 chars: %d", len(sanitized))
	}

	// Chain alias pointing to target whose column differs from b.ColumnName and unresolved alias pointing to disabled object.
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"src_field":    {Type: "keyword"},
			"mid_alias":    {Type: "alias", Path: "src_field"},
			"top_alias":    {Type: "alias", Path: "mid_alias"},
			"disabled_obj": {Type: "object", Enabled: boolPtr(false)},
			"disabled_ref": {Type: "alias", Path: "disabled_obj"},
		},
	}
	idx := CompileIndexSchema("es_db", "r74_schema_cov", spec)
	if b, ok := idx.Fields["top_alias"]; !ok || b.ColumnName == "" {
		t.Fatalf("expected top_alias to resolve to mapped column, got %+v", b)
	}
	if b, ok := idx.Fields["disabled_ref"]; !ok || !b.EnabledFalse {
		t.Fatalf("expected disabled_ref to inherit EnabledFalse from disabled_obj, got %+v", b)
	}

	// Pre-populated column mismatch alias branch
	idx.Fields["stale_alias"] = FieldBinding{
		ESFieldPath: "stale_alias",
		ESType:      "keyword",
		AliasTarget: "src_field",
		ColumnName:  "wrong_col",
	}
	idx.syncAliasAndOrderedSlices()
	if got := idx.Fields["stale_alias"].ColumnName; got != idx.Fields["src_field"].ColumnName {
		t.Fatalf("expected stale_alias ColumnName %q, got %q", idx.Fields["src_field"].ColumnName, got)
	}
}

func boolPtr(v bool) *bool { return &v }
