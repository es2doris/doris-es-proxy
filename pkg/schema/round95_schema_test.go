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
	"slices"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound95_CopyToSourcePaths(t *testing.T) {
	t.Parallel()
	var nilSchema *IndexSchema
	if got := nilSchema.CopyToSourcePaths("all_text"); got != nil {
		t.Fatalf("expected nil from nil schema, got %v", got)
	}

	sc := CompileIndexSchema("es_db", "r95_ct", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":   {Type: "text", CopyTo: "all_text"},
			"summary": {Type: "text", CopyTo: []any{"all_text", "search_blob.keyword"}},
			"meta": {
				Properties: map[string]esast.FieldProperty{
					"author": {Type: "keyword", CopyTo: "all_text"},
				},
			},
			"all_text":    {Type: "text"},
			"search_blob": {Type: "text"},
		},
	})

	gotAll := sc.CopyToSourcePaths("all_text")
	slices.Sort(gotAll)
	wantAll := []string{"meta.author", "summary", "title"}
	if !slices.Equal(gotAll, wantAll) {
		t.Fatalf("CopyToSourcePaths(all_text) = %v, want %v", gotAll, wantAll)
	}
	// Mutating returned slice must not corrupt cached map.
	gotAll[0] = "MUTATED"
	gotAll2 := sc.CopyToSourcePaths("all_text")
	slices.Sort(gotAll2)
	if !slices.Equal(gotAll2, wantAll) {
		t.Fatalf("cache mutated: got %v, want %v", gotAll2, wantAll)
	}

	if got := sc.CopyToSourcePaths("search_blob"); !slices.Equal(got, []string{"summary"}) {
		t.Fatalf("CopyToSourcePaths(search_blob) = %v, want [summary]", got)
	}
	if got := sc.CopyToSourcePaths("search_blob.keyword"); !slices.Equal(got, []string{"summary"}) {
		t.Fatalf("CopyToSourcePaths(search_blob.keyword) = %v, want [summary]", got)
	}
	if got := sc.CopyToSourcePaths("missing"); got != nil {
		t.Fatalf("CopyToSourcePaths(missing) = %v, want nil", got)
	}
}

func TestRound95_HasMappedPropertyScripts(t *testing.T) {
	t.Parallel()
	plain := CompileIndexSchema("es_db", "r95_no_script", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
		},
	})
	if plain.HasMappedPropertyScripts {
		t.Fatal("expected HasMappedPropertyScripts=false for plain mapping")
	}

	topScript := CompileIndexSchema("es_db", "r95_top_script", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"computed": {Type: "keyword", Script: &esast.ScriptSpec{Source: "emit('x')"}},
		},
	})
	if !topScript.HasMappedPropertyScripts {
		t.Fatal("expected HasMappedPropertyScripts=true for top-level script")
	}

	nestedScript := CompileIndexSchema("es_db", "r95_nested_script", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"user": {
				Properties: map[string]esast.FieldProperty{
					"name": {
						Type: "text",
						Fields: map[string]esast.FieldProperty{
							"norm": {Type: "keyword", Script: &esast.ScriptSpec{Source: "emit('y')"}},
						},
					},
				},
			},
		},
	})
	if !nestedScript.HasMappedPropertyScripts {
		t.Fatal("expected HasMappedPropertyScripts=true for nested multi-field script")
	}
}
