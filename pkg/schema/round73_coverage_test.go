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

func TestRound73_DisambiguateCollidingColumnsAndPinned(t *testing.T) {
	t.Parallel()

	// nil receiver safe
	var nilS *IndexSchema
	nilS.disambiguateCollidingColumns(nil)

	longNested := strings.Repeat("n", 70)
	s := &IndexSchema{
		NestedRoots: map[string]string{
			"items":    "COLLIDE",
			"items_v2": "collide",
			"longpath": longNested,
			"empty":    "",
		},
		Fields: map[string]FieldBinding{
			"items.tag": {
				ESFieldPath:        "items.tag",
				ColumnName:         "collide",
				PrefilterArrayCol:  "collide",
				KeywordCompanion:   "collide",
				NestedPath:         "items_v2",
				CorrelatedArrayCol: "collide",
			},
			"items.tag.keyword": {
				ESFieldPath:       "items.tag.keyword",
				ColumnName:        "collide",
				PrefilterArrayCol: "collide",
			},
			"alias_f": {
				ESFieldPath: "alias_f",
				AliasTarget: "items.tag",
			},
		},
	}
	pinned := map[string]string{
		"collide": "nested:items",
	}
	s.disambiguateCollidingColumns(pinned)

	if s.NestedRoots["items"] != "COLLIDE" {
		t.Fatalf("expected pinned items column preserved, got %q", s.NestedRoots["items"])
	}
	if s.NestedRoots["items_v2"] == "collide" || s.NestedRoots["items_v2"] == "" {
		t.Fatalf("expected colliding items_v2 renamed, got %q", s.NestedRoots["items_v2"])
	}
	if len(s.NestedRoots["longpath"]) > 64 {
		t.Fatalf("expected longpath shortened <=64, got %d (%q)", len(s.NestedRoots["longpath"]), s.NestedRoots["longpath"])
	}
	if s.Fields["items.tag"].CorrelatedArrayCol != s.NestedRoots["items_v2"] {
		t.Fatalf("expected CorrelatedArrayCol updated to %q, got %q", s.NestedRoots["items_v2"], s.Fields["items.tag"].CorrelatedArrayCol)
	}
	if s.Fields["items.tag.keyword"].ColumnName == "collide" || s.Fields["items.tag.keyword"].PrefilterArrayCol == "collide" {
		t.Fatalf("expected .keyword field disambiguated: %+v", s.Fields["items.tag.keyword"])
	}
}
