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

func TestRound91_RefreshMappingHashIncludesPhysicalLayout(t *testing.T) {
	t.Parallel()

	base := func() *IndexSchema {
		sc := CompileIndexSchema("es_db", "r91_hash", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"title": {Type: "text"},
				"vec":   {Type: "dense_vector", Dims: 3},
			},
		})
		return sc
	}

	s0 := base()
	h0 := s0.RefreshMappingHash()
	if h0 == "" {
		t.Fatal("expected non-empty mapping hash")
	}

	cases := []struct {
		name   string
		mutate func(*IndexSchema)
	}{
		{"TableKeyModel", func(s *IndexSchema) { s.TableKeyModel = "duplicate" }},
		{"LayoutFinalized", func(s *IndexSchema) { s.LayoutFinalized = true }},
		{"AutoPartitionInterval", func(s *IndexSchema) { s.AutoPartitionInterval = "day" }},
		{"AutoPartitionColumn", func(s *IndexSchema) { s.AutoPartitionColumn = "@timestamp" }},
		{"AutoPartitionDorisColumn", func(s *IndexSchema) { s.AutoPartitionDorisColumn = "f___40_timestamp" }},
		{"VectorANNActive", func(s *IndexSchema) { s.VectorANNActive = true }},
		{"VectorNormalizeCosine", func(s *IndexSchema) { s.VectorNormalizeCosine = true }},
		{"VectorANNMode", func(s *IndexSchema) { s.VectorANNMode = "hnsw" }},
		{"VectorANNNList", func(s *IndexSchema) { s.VectorANNNList = 64 }},
		{"AllowUniqueKeyANN", func(s *IndexSchema) { s.AllowUniqueKeyANN = true }},
		{"VectorANNColumns", func(s *IndexSchema) { s.VectorANNColumns = map[string]bool{"f__vec": true} }},
	}
	for _, tc := range cases {
		s := base()
		tc.mutate(s)
		h := s.RefreshMappingHash()
		if h == h0 {
			t.Fatalf("%s: expected mapping hash to change when physical layout mutated", tc.name)
		}
	}

	// Deterministic map key ordering for VectorANNColumns.
	sA := base()
	sA.VectorANNColumns = map[string]bool{"f__a": true, "f__b": false, "f__c": true}
	sB := base()
	sB.VectorANNColumns = map[string]bool{"f__c": true, "f__a": true, "f__b": false}
	if sA.RefreshMappingHash() != sB.RefreshMappingHash() {
		t.Fatal("expected deterministic hash regardless of VectorANNColumns insertion order")
	}
}

func TestRound91_ExpandFieldPatternGlobWildcard(t *testing.T) {
	t.Parallel()

	shingleSz := 3
	sc := CompileIndexSchema("es_db", "r91_glob", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"user_name":  {Type: "keyword"},
			"user_email": {Type: "keyword"},
			"order_id":   {Type: "long"},
			"suggest":    {Type: "search_as_you_type", MaxShingleSize: &shingleSz},
		},
	})
	got := sc.ExpandFieldPattern("user_*^2.5")
	if len(got) != 2 || got[0].Field != "user_email" || got[1].Field != "user_name" || got[0].Boost != 2.5 {
		t.Fatalf("ExpandFieldPattern(user_*^2.5) = %+v", got)
	}
	gotQ := sc.ExpandFieldPattern("order_?d")
	if len(gotQ) != 1 || gotQ[0].Field != "order_id" {
		t.Fatalf("ExpandFieldPattern(order_?d) = %+v", gotQ)
	}
	gotSAYT := sc.ExpandFieldPattern("suggest._*gram")
	if len(gotSAYT) != 2 || gotSAYT[0].Field != "suggest._2gram" || gotSAYT[1].Field != "suggest._3gram" {
		t.Fatalf("ExpandFieldPattern(suggest._*gram) = %+v", gotSAYT)
	}
}

func TestRound91_GeneratePromoteVariantFieldDDL_UnsignedLongArray(t *testing.T) {
	t.Parallel()

	sc := CompileIndexSchema("es_db", "r91_ddl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"id": {Type: "keyword"},
		},
	})
	stmts := GeneratePromoteVariantFieldDDL(sc, "followers", "unsigned_long")
	joined := strings.Join(stmts, "\n")
	if !strings.Contains(joined, "ARRAY<LARGEINT>") {
		t.Fatalf("expected ARRAY<LARGEINT> DDL for unsigned_long multi-valued promotion, got:\n%s", joined)
	}
}

func TestRound91_GeoPointASCIIPrefixCheck(t *testing.T) {
	t.Parallel()

	sc := CompileIndexSchema("es_db", "r91_geo", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"loc": {Type: "geo_point"},
		},
	})
	raw3D := []byte(`{"loc":"point z (-73.98 40.75 10.5)"}`)
	out3D, err := ShredDocument(sc, "g1", 1, false, raw3D)
	if err != nil || !strings.Contains(string(out3D), "40.75") {
		t.Fatalf("expected valid 3D POINT Z shredding, got out=%s err=%v", string(out3D), err)
	}
	raw4D := []byte(`{"loc":"POINT ZM (1.0 2.0 3.0 4.0)"}`)
	out4D, err := ShredDocument(sc, "g2", 1, false, raw4D)
	if err != nil || !strings.Contains(string(out4D), "1,2") && !strings.Contains(string(out4D), "2") {
		t.Fatalf("expected valid 4D POINT ZM shredding, got out=%s err=%v", string(out4D), err)
	}
	// Non-ASCII prefix (e.g. Turkish dotted İ or Kelvin sign) must NOT crash or mis-slice.
	for _, bad := range []string{"ſoint (1 2)", "İPOINT (1 2)", "POINT"} {
		if _, lat, lon, ok := parseAndFormatGeoPointValue(bad); ok {
			t.Fatalf("expected invalid geo_point %q to be rejected, got (%v, %v)", bad, lat, lon)
		}
	}
}
