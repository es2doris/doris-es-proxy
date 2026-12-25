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

package transpiler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound92_RangeArrayTypedEmptyIfNull(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r92_range_arr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tags": {Type: "keyword"},
		},
	})
	b := sc.Fields["tags"]
	b.Kind = schema.StoragePromotedArray
	b.DorisType = schema.DorisString
	sc.Fields["tags"] = b
	tr := NewTranspiler(sc, TranspilerOptions{})

	sql := tr.compileRangeSingleField("tags", esast.RangeCond{GT: json.Number("1"), LT: json.Number("10")}, nil)
	if !strings.Contains(sql, "IFNULL(`f__tags`, CAST([] AS ARRAY<STRING>))") {
		t.Fatalf("expected typedEmptyArrayIfNullR91 wrapper for range on promoted array, got: %s", sql)
	}
}

func TestRound92_GeoPointRuntimeArrayIfNull(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r92_geo_rt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{},
	})
	tr := NewTranspiler(sc, TranspilerOptions{
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_loc": {Type: "geo_point"},
		},
	})
	interSQL := tr.evalGeoPointPredForFieldWithRelationR63("rt_loc", "INTERSECTS", nil, func(lat, lon string) string {
		return lat + " > 0 AND " + lon + " > 0"
	})
	if !strings.Contains(interSQL, "IFNULL(") || !strings.Contains(interSQL, "CAST([] AS ARRAY<STRING>)") {
		t.Fatalf("expected IFNULL(..., CAST([] AS ARRAY<STRING>)) in INTERSECTS geo runtime pred, got: %s", interSQL)
	}
	withinSQL := tr.evalGeoPointPredForFieldWithRelationR63("rt_loc", "WITHIN", nil, func(lat, lon string) string {
		return lat + " > 0 AND " + lon + " > 0"
	})
	if !strings.Contains(withinSQL, "IFNULL(") || !strings.Contains(withinSQL, "CAST([] AS ARRAY<STRING>)") {
		t.Fatalf("expected IFNULL(..., CAST([] AS ARRAY<STRING>)) in WITHIN geo runtime pred, got: %s", withinSQL)
	}
}

func TestRound92_LargeIntArrayTermsPrefixWildcard(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r92_u64_arr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"u64": {Type: "unsigned_long"},
		},
	})
	b := sc.Fields["u64"]
	b.Kind = schema.StoragePromotedArray
	b.DorisType = schema.DorisLargeIntArray
	sc.Fields["u64"] = b
	tr := NewTranspiler(sc, TranspilerOptions{})

	termsSQL := tr.compileTermsPredicateWithCI("u64", []any{"42", "18446744073709551615"}, true, nil)
	if !strings.Contains(termsSQL, "arrays_overlap") || !strings.Contains(termsSQL, "ARRAY(TRY_CAST(") || strings.Contains(termsSQL, "[TRY_CAST(") {
		t.Fatalf("expected arrays_overlap with ARRAY(TRY_CAST(...)) for LARGEINT array terms, got: %s", termsSQL)
	}
	if strings.Contains(termsSQL, "lower(") {
		t.Fatalf("did not expect lower() on LARGEINT array terms, got: %s", termsSQL)
	}

	pfxSQL := tr.compilePrefixSingleField("u64", "1844", false, nil)
	if !strings.Contains(pfxSQL, "IFNULL(`f__u64`, CAST([] AS ARRAY<LARGEINT>))") || !strings.Contains(pfxSQL, "CAST(_x AS STRING)") {
		t.Fatalf("expected typedArrayExistsArg + CAST(_x AS STRING) for LARGEINT array prefix, got: %s", pfxSQL)
	}

	wcSQL := tr.compileWildcardSingleField("u64", "18*15", true, nil)
	if !strings.Contains(wcSQL, "IFNULL(`f__u64`, CAST([] AS ARRAY<LARGEINT>))") || !strings.Contains(wcSQL, "CAST(_x AS STRING)") {
		t.Fatalf("expected typedArrayExistsArg + CAST(_x AS STRING) for LARGEINT array wildcard, got: %s", wcSQL)
	}
}

func TestRound92_Doris4SearchCustomDefaultAndQuotedEnglish(t *testing.T) {
	t.Parallel()
	scCustom := schema.CompileIndexSchema("es_db", "r92_custom_an", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"plain":    {Type: "text"},
			"explicit": {Type: "text", Analyzer: "standard"},
		},
	})
	cfg, err := analysis.ParseIndexAnalysisConfig(map[string]any{
		"analysis": map[string]any{
			"analyzer": map[string]any{
				"default": map[string]any{"type": "whitespace"},
			},
		},
	}, analysis.Options{})
	if err != nil {
		t.Fatalf("ParseIndexAnalysisConfig failed: %v", err)
	}
	scCustom.AnalysisConfig = cfg
	trCustom := NewTranspiler(scCustom, TranspilerOptions{UseDoris4SearchFunc: true})
	if trCustom.isDoris4SearchableField("plain") {
		t.Fatal("expected field inheriting custom 'default' analyzer to be rejected by isDoris4SearchableField")
	}
	if !trCustom.isDoris4SearchableField("explicit") {
		t.Fatal("expected field with explicit 'standard' analyzer to remain searchable")
	}

	scEng := schema.CompileIndexSchema("es_db", "r92_eng_quote", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"eng": {Type: "text", Analyzer: "english"},
			"std": {Type: "text", Analyzer: "standard"},
		},
	})
	trEng := NewTranspiler(scEng, TranspilerOptions{UseDoris4SearchFunc: true})
	qQuoted := trEng.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        `"running fast"`,
		DefaultField: "eng",
	}, true, nil, false)
	if strings.Contains(qQuoted.WhereSQL, "SEARCH(") {
		t.Fatalf("expected quoted query on english field to reject SEARCH() pushdown, got: %s", qQuoted.WhereSQL)
	}
	qFielded := trEng.compileQueryStringWithMode(&esast.QueryStringQuery{
		Query:        `eng:"running fast"`,
		DefaultField: "std",
	}, true, nil, false)
	if strings.Contains(qFielded.WhereSQL, "SEARCH(") {
		t.Fatalf("expected fielded quoted query on english field to reject SEARCH() pushdown, got: %s", qFielded.WhereSQL)
	}
}

func TestRound92_AgglessDirectCountNoCTE(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r92_aggless", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"status": {Type: "keyword"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})
	sql := tr.buildAggsCTESQL("`f__status` = 'ok'", "`f__status` = 'ok'", "", "", nil)
	if strings.Contains(sql, "WITH `base_matched`") {
		t.Fatalf("expected direct count query without base_matched CTE, got: %s", sql)
	}
	wantSub := "SELECT '__meta_total' AS `_agg_name`, '_count' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `es_db`.`r92_aggless` WHERE `__DORIS_DELETE_SIGN__` = 0 AND (`f__status` = 'ok')"
	if sql != wantSub {
		t.Fatalf("unexpected direct count SQL:\ngot:  %s\nwant: %s", sql, wantSub)
	}
}
