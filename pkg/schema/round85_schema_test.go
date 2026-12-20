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
)

func TestRound85_Schema_CollectAllTextWithSchemaPathReuse(t *testing.T) {
	t.Parallel()
	s := &IndexSchema{
		Fields: map[string]FieldBinding{
			"a.b":     {ESType: "keyword", IgnoreAbove: 5},
			"a.c":     {ESType: "text"},
			"a.d.e":   {ESType: "text"},
			"skipped": {ESType: "keyword", NotIndexed: true},
		},
	}
	doc := map[string]any{
		"a": map[string]any{
			"b": "toolong",
			"c": "ok",
			"d": map[string]any{"e": "nested"},
		},
		"skipped": "nope",
	}
	var sb strings.Builder
	collectAllTextWithSchema(doc, s, nil, &sb)
	got := sb.String()
	if !strings.Contains(got, "ok") || !strings.Contains(got, "nested") {
		t.Fatalf("expected ok and nested in collected text, got %q", got)
	}
	if strings.Contains(got, "toolong") || strings.Contains(got, "nope") {
		t.Fatalf("expected toolong and nope excluded, got %q", got)
	}
}
