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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func compileRound68Schema(t *testing.T, mappingJSON string) *schema.IndexSchema {
	t.Helper()
	var spec esast.MappingSpec
	if err := json.Unmarshal([]byte(mappingJSON), &spec); err != nil {
		t.Fatalf("unmarshal mapping spec failed: %v", err)
	}
	return schema.CompileIndexSchema("es_db", "r68_cov_idx", &spec)
}

func TestRound68_QueryBranchesRegexpGeoMatchRange(t *testing.T) {
	t.Parallel()
	sch := buildRound67RichSchemaR67(t)
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	inOtherLam := &nestedCtx{nestedPath: "other", elemVar: "_el", inLambda: true}
	inItemsNonLam := &nestedCtx{nestedPath: "items", elemVar: "_el", inLambda: false}

	// Mark a nested subfield binding as multi-valued to exercise nested multi-value array_exists branches.
	schMulti := buildRound67RichSchemaR67(t)
	if b, ok := schMulti.Fields["items.ip"]; ok {
		b.IsMultiValued = true
		schMulti.Fields["items.ip"] = b
	}
	if b, ok := schMulti.Fields["items.ver"]; ok {
		b.IsMultiValued = true
		schMulti.Fields["items.ver"] = b
	}
	if b, ok := schMulti.Fields["items.name"]; ok {
		b.IsMultiValued = true
		schMulti.Fields["items.name"] = b
	}
	trMulti := NewTranspiler(schMulti, TranspilerOptions{ES8Compat: true})

	// 1. Multi-field Fuzzy query (transpiler.go:1319-1324).
	cpFuzzy := tr.CompileQuery(&esast.Query{
		Fuzzy: map[string]esast.FuzzyEntry{
			"title": {Value: "hello", Fuzziness: "1"},
			"body":  {Value: "world", Fuzziness: "1"},
		},
	}, true, nil)
	if !strings.Contains(cpFuzzy.WhereSQL, " AND ") || cpFuzzy.ScoreSQL == "" {
		t.Fatalf("expected multi-field fuzzy conjunction, got %+v", cpFuzzy)
	}

	// 2. Regexp branches: _ignored rawRE2 case-insensitive, empty Lucene regexp, nested multi-val & inLambda, schemaless '*' regexp.
	cpIgnRaw := tr.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"_ignored": {Value: "^err.*", Flags: internalRawRE2Flag, CaseInsensitive: true},
		},
	}, false, nil)
	if !strings.Contains(cpIgnRaw.WhereSQL, "(?i)^err.*") {
		t.Fatalf("expected (?i) prefix for _ignored rawRE2, got %s", cpIgnRaw.WhereSQL)
	}

	// Unbound nested subfield inside lambda context (transpiler.go:1492-1497).
	cpRegLam := tr.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"items.name": {Value: "abc.*"},
		},
	}, false, inOtherLam)
	if !strings.Contains(cpRegLam.WhereSQL, "element_at(") {
		t.Fatalf("expected element_at for unbound nested regexp in lambda, got %s", cpRegLam.WhereSQL)
	}

	// Nested multi-valued subfield non-lambda rawRE2 + Lucene regexp (transpiler.go:1472-1474, 1520-1522).
	cpNestedMV := trMulti.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"items.name": {Value: "abc.*", Flags: internalRawRE2Flag},
		},
	}, false, inItemsNonLam)
	if !strings.Contains(cpNestedMV.WhereSQL, "array_exists(") {
		t.Fatalf("expected array_exists for multi-valued nested rawRE2, got %s", cpNestedMV.WhereSQL)
	}
	cpNestedMVLucene := trMulti.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"items.name": {Value: "abc.*"},
		},
	}, false, inItemsNonLam)
	if !strings.Contains(cpNestedMVLucene.WhereSQL, "array_exists(") {
		t.Fatalf("expected array_exists for multi-valued nested Lucene regexp, got %s", cpNestedMVLucene.WhereSQL)
	}

	// Wildcard '*' regexp on empty schema falls back to _all_text (transpiler.go:1546-1553).
	emptySch := compileRound68Schema(t, `{}`)
	trEmpty := NewTranspiler(emptySch, TranspilerOptions{ES8Compat: true})
	boostTwo := 2.0
	cpStarEmpty := trEmpty.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"*": {Value: "foo.*", Boost: boostTwo, HasBoost: true},
		},
	}, true, nil)
	if cpStarEmpty.WhereSQL == "" || !strings.Contains(cpStarEmpty.ScoreSQL, "2.0000") {
		t.Fatalf("expected _all_text wildcard regexp fallback with boost, got %+v", cpStarEmpty)
	}

	// 3. geo_distance on unbound nested subfield inside lambda context (transpiler.go:1907-1913).
	cpGeoLam := tr.CompileQuery(&esast.Query{
		GeoDistance: &esast.GeoDistanceQuery{
			Field:          "items.loc",
			Lat:            40.7,
			Lon:            -74.0,
			DistanceMeters: 5000,
		},
	}, false, inOtherLam)
	if !strings.Contains(cpGeoLam.WhereSQL, "element_at(") || !strings.Contains(cpGeoLam.WhereSQL, "ST_Distance_Sphere") {
		t.Fatalf("expected element_at + ST_Distance_Sphere in lambda geo_distance, got %s", cpGeoLam.WhereSQL)
	}

	// 4. compileMatchField on IP field with multi-token queries (transpiler.go:3107-3131).
	cpIPAndBad := tr.compileMatchField("ip_addr", "10.0.0.1 not_an_ip", "and", 1.0, false, nil)
	if cpIPAndBad.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for IP match with operator=and and invalid token, got %+v", cpIPAndBad)
	}
	cpIPOrAllBad := tr.compileMatchField("ip_addr", "bad1 bad2", "or", 1.0, false, nil)
	if cpIPOrAllBad.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for IP match with all invalid tokens, got %+v", cpIPOrAllBad)
	}
	cpIPOrMixed := tr.compileMatchField("ip_addr", "10.0.0.1 bad_ip", "or", 1.5, true, nil)
	if !strings.Contains(cpIPOrMixed.WhereSQL, "10.0.0.1") || !strings.Contains(cpIPOrMixed.ScoreSQL, "1.5000") {
		t.Fatalf("expected valid IP match skipping invalid token, got %+v", cpIPOrMixed)
	}

	// 5. compileMatchPhraseField on english analyzer field (transpiler.go:3491-3511).
	engSch := compileRound68Schema(t, `{
		"properties": {
			"eng_body": {"type": "text", "analyzer": "english"}
		}
	}`)
	trEng := NewTranspiler(engSch, TranspilerOptions{ES8Compat: true})
	cpAllStop := trEng.compileMatchPhraseField("eng_body", "the and of", 0, 1.0, false, false, nil)
	if cpAllStop.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for stopword-only english phrase, got %+v", cpAllStop)
	}
	cpEngStem := trEng.compileMatchPhraseField("eng_body", "the running dogs", 1, 1.0, false, true, nil)
	if cpEngStem.WhereSQL == "FALSE" || cpEngStem.WhereSQL == "" {
		t.Fatalf("expected stemmed english phrase SQL, got %+v", cpEngStem)
	}

	// 6. IP CIDR term predicate on multi-valued nested subfield and unbound lambda ctx (transpiler.go:6095-6117).
	if w := trMulti.compileTermPredicate("items.ip", "10.0.0.0/8", false, inItemsNonLam); !strings.Contains(w, "array_exists(") {
		t.Fatalf("expected array_exists for multi-valued nested IP CIDR, got %s", w)
	}
	if w := tr.compileTermPredicate("items.ip", "10.0.0.0/8", false, inOtherLam); !strings.Contains(w, "element_at(") {
		t.Fatalf("expected element_at for unbound nested IP CIDR in lambda, got %s", w)
	}
	if w := tr.compileTermPredicate("ip_addr", "not-an-ip", false, nil); w != "FALSE" {
		t.Fatalf("expected FALSE for invalid IP term predicate, got %s", w)
	}

	// 7. compileRangeSingleField edge cases (transpiler.go:7230-7370).
	if w := trMulti.compileRangeSingleField("items.ver", esast.RangeCond{GT: "1.0.0", LT: "2.0.0"}, inItemsNonLam); !strings.Contains(w, "array_exists(") {
		t.Fatalf("expected array_exists for multi-valued nested version range, got %s", w)
	}
	if w := tr.compileRangeSingleField("items.ver", esast.RangeCond{GTE: "1.0.0", LTE: "2.0.0"}, inOtherLam); !strings.Contains(w, "element_at(") {
		t.Fatalf("expected element_at for unbound nested version range in lambda, got %s", w)
	}
	for _, badRC := range []esast.RangeCond{
		{GT: "not.a.ver.x"},
		{GTE: "not.a.ver.x"},
		{LT: "not.a.ver.x"},
		{LTE: "not.a.ver.x"},
	} {
		trV := NewTranspiler(sch, TranspilerOptions{})
		if w := trV.compileRangeSingleField("ver", badRC, nil); w != "FALSE" || trV.searchErr == nil {
			t.Fatalf("expected FALSE + searchErr for invalid version bound %+v, got w=%s err=%v", badRC, w, trV.searchErr)
		}
	}
}

func TestRound68_AggBranchesAndGroupedSubAggs(t *testing.T) {
	t.Parallel()
	sch := compileRound68Schema(t, `{
		"properties": {
			"status": {"type": "keyword"},
			"flag": {"type": "boolean"},
			"price": {"type": "double"},
			"created_at": {"type": "date"},
			"hist": {"type": "histogram"},
			"ip_addr": {"type": "ip"},
			"geo_pt": {"type": "geo_point"},
			"num_rng": {"type": "integer_range"},
			"date_rng": {"type": "date_range"},
			"items": {
				"type": "nested",
				"properties": {
					"name": {"type": "keyword"},
					"flag": {"type": "boolean"},
					"price": {"type": "double"},
					"hist": {"type": "histogram"}
				}
			}
		}
	}`)
	// Promote scalar fields to array variants in a copy to exercise array agg branches.
	schArr := compileRound68Schema(t, `{
		"properties": {
			"status": {"type": "keyword"},
			"flag": {"type": "boolean"},
			"price": {"type": "double"},
			"created_at": {"type": "date"}
		}
	}`)
	for _, f := range []string{"flag", "price", "created_at"} {
		if b, ok := schArr.Fields[f]; ok {
			b.Kind = schema.StoragePromotedArray
			b.ColumnName = "a__" + f
			schArr.Fields[f] = b
		}
	}

	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	trArr := NewTranspiler(schArr, TranspilerOptions{ES8Compat: true})

	// 1. appendAggBranches: filter -> reverse_nested (extraWhere != ""), nested unmapped, nested terms with script/boolean/missing+extraWhere.
	reqNested := mustUnmarshalSearchReqR62(t, `{
		"size": 0,
		"aggs": {
			"flt": {
				"filter": {"term": {"status": "ok"}},
				"aggs": {
					"rn": {"reverse_nested": {}},
					"n_items": {
						"nested": {"path": "items"},
						"aggs": {
							"by_flag": {"terms": {"field": "items.flag", "size": 500, "missing": false}},
							"by_script": {"terms": {"script": {"source": "doc['items.name'].value + '_x'"}, "missing": "none"}}
						}
					},
					"pr_script": {
						"percentile_ranks": {
							"script": {"source": "10.0"},
							"values": [5, 15],
							"missing": 0
						}
					},
					"dh_script": {
						"date_histogram": {
							"script": {"source": "1700000000000"},
							"fixed_interval": "1h",
							"missing": 0
						}
					},
					"h_script": {
						"histogram": {
							"script": {"source": "42.0"},
							"interval": 10,
							"missing": 0
						}
					},
					"dh_scalar_miss": {
						"date_histogram": {
							"field": "created_at",
							"fixed_interval": "1d",
							"missing": 0
						}
					},
					"h_scalar_miss": {
						"histogram": {
							"field": "price",
							"interval": 10,
							"missing": 0
						}
					}
				}
			},
			"ip_bad": {
				"ip_range": {
					"field": "ip_addr",
					"ranges": [
						{"mask": "not_cidr"},
						{"from": "bad_ip", "to": "10.0.0.5"}
					]
				}
			},
			"comp_top": {
				"composite": {
					"size": 10,
					"sources": [
						{"f": {"terms": {"field": "flag", "missing_bucket": true}}},
						{"s": {"terms": {"field": "status", "missing": "NA"}}}
					]
				}
			},
			"dh_tz_subsec": {
				"date_histogram": {
					"field": "created_at",
					"fixed_interval": "500ms",
					"offset": "250ms",
					"time_zone": "America/New_York"
				}
			}
		}
	}`)
	planNested, err := tr.BuildSearchPlan(reqNested)
	if err != nil {
		t.Fatalf("BuildSearchPlan reqNested failed: %v", err)
	}
	if !strings.Contains(planNested.AggsSQL, "_reverse_nested") || !strings.Contains(planNested.AggsSQL, "CONVERT_TZ") {
		t.Fatalf("expected reverse_nested and CONVERT_TZ in AggsSQL, got:\n%s", planNested.AggsSQL)
	}

	// Array promoted field aggs under filter (extraWhere != "") with missing.
	reqArr := mustUnmarshalSearchReqR62(t, `{
		"size": 0,
		"aggs": {
			"flt": {
				"filter": {"term": {"status": "ok"}},
				"aggs": {
					"arr_bool": {"terms": {"field": "flag", "missing": false}},
					"arr_dh": {"date_histogram": {"field": "created_at", "fixed_interval": "1d", "missing": 0}},
					"arr_h": {"histogram": {"field": "price", "interval": 10, "missing": 0}}
				}
			}
		}
	}`)
	planArr, err := trArr.BuildSearchPlan(reqArr)
	if err != nil {
		t.Fatalf("BuildSearchPlan reqArr failed: %v", err)
	}
	if !strings.Contains(planArr.AggsSQL, "LATERAL VIEW EXPLODE") {
		t.Fatalf("expected LATERAL VIEW EXPLODE in array AggsSQL, got:\n%s", planArr.AggsSQL)
	}

	// Nested agg targeting an unmapped nested path without NestedRoots entry.
	var branches []string
	subIdx := 0
	tr.appendAggBranches(&branches, &subIdx, "", "", map[string]esast.AggSpec{
		"ghost": {Nested: &esast.NestedAggSpec{Path: "ghost_nested"}},
	})
	if len(branches) == 0 || !strings.Contains(branches[0], "_nested_doc_count") {
		t.Fatalf("expected empty explode branch for unmapped nested path, got %v", branches)
	}

	// 2. appendGroupedBucketSubAggsWithNested: script-only + missing metrics, rate value_count script on array, composite sub-aggs, MAD sub-agg.
	reqGrouped := mustUnmarshalSearchReqR62(t, `{
		"size": 0,
		"aggs": {
			"by_status": {
				"terms": {"field": "status"},
				"aggs": {
					"avg_scr_miss": {"avg": {"script": {"source": "5.0"}, "missing": 1.0}},
					"mad_scr_miss": {"median_absolute_deviation": {"script": {"source": "doc['price'].value"}, "missing": 2.0}}
				}
			},
			"comp_top": {
				"composite": {
					"sources": [
						{"dh_miss_str": {"date_histogram": {"field": "created_at", "fixed_interval": "1d", "missing": "never"}}},
						{"dh_miss_bkt": {"date_histogram": {"field": "created_at", "fixed_interval": "1d", "missing_bucket": true}}},
						{"dh_no_miss": {"date_histogram": {"field": "created_at", "fixed_interval": "1d"}}},
						{"h_scr_miss": {"histogram": {"script": {"source": "doc['price'].value"}, "interval": 5, "missing": "none"}}},
						{"h_miss_bkt": {"histogram": {"field": "price", "interval": 5, "missing_bucket": true}}},
						{"h_no_miss": {"histogram": {"field": "price", "interval": 5}}},
						{"geo_bkt": {"geotile_grid": {"field": "geo_pt", "precision": 5, "missing_bucket": true}}},
						{"geo_no_bkt": {"geotile_grid": {"field": "geo_pt", "precision": 5}}}
					]
				}
			}
		}
	}`)
	planGrouped, err := tr.BuildSearchPlan(reqGrouped)
	if err != nil {
		t.Fatalf("BuildSearchPlan reqGrouped failed: %v", err)
	}
	if !strings.Contains(planGrouped.AggsSQL, "PERCENTILE_APPROX") {
		t.Fatalf("expected PERCENTILE_APPROX from MAD sub-agg, got:\n%s", planGrouped.AggsSQL)
	}

	// Rate value_count with script on promoted array field & zero-interval composite histogram inside terms sub-agg.
	var subBranches []string
	subIdx2 := 0
	trArr.appendGroupedBucketSubAggsWithNested(
		&subBranches, &subIdx2, "by_status", "`f__status`", "`base_matched`", "1=1", nil,
		map[string]esast.AggSpec{
			"rate_vc": {
				Rate: &esast.RateAggSpec{
					Field:  "price",
					Mode:   "value_count",
					Script: map[string]any{"source": "_value * 2"},
				},
			},
			"comp_zero_int": {
				Composite: &esast.CompositeAggSpec{
					Sources: []map[string]esast.AggSpec{
						{"h0": {Histogram: &esast.HistogramAggSpec{Field: "price", Interval: 0}}},
					},
				},
			},
		},
	)
	if len(subBranches) == 0 {
		t.Fatalf("expected rate value_count branch")
	}

	// Sort on nested subfield when NestedRoots entry is absent & StoragePromotedVector sort fallback (transpiler.go:15521-15537).
	schSort := compileRound68Schema(t, `{
		"properties": {
			"vec": {"type": "dense_vector", "dims": 2, "similarity": "l2_norm"},
			"items": {
				"type": "nested",
				"properties": {
					"tag": {"type": "keyword"}
				}
			}
		}
	}`)
	delete(schSort.NestedRoots, "items")
	trSort := NewTranspiler(schSort, TranspilerOptions{ES8Compat: true})
	reqSort := mustUnmarshalSearchReqR62(t, `{
		"sort": [
			{"vec": "asc"},
			{"items.tag": {"order": "asc", "nested": {"path": "items"}}}
		]
	}`)
	if _, err := trSort.BuildSearchPlan(reqSort); err != nil {
		t.Fatalf("BuildSearchPlan sort failed: %v", err)
	}

	// geo_shape geometrycollection with CONTAINS failing child and DISJOINT with all-FALSE children (transpiler.go:17453-17461).
	cpGSContains := tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "shape_geo",
		Relation: "contains",
		Shape: map[string]any{
			"type": "geometrycollection",
			"geometries": []map[string]any{
				{"type": "unknown_shape_xyz"},
			},
		},
	}, false, nil)
	if !strings.Contains(cpGSContains.WhereSQL, "IS NOT NULL") {
		t.Fatalf("expected exists fallback for CONTAINS geometrycollection with invalid child, got %+v", cpGSContains)
	}
	cpGSDisjoint := tr.compileGeoShape(&esast.GeoShapeQuery{
		Field:    "shape_geo",
		Relation: "disjoint",
		Shape: map[string]any{
			"type": "geometrycollection",
			"geometries": []map[string]any{
				{"type": "unknown_shape_xyz"},
			},
		},
	}, false, nil)
	if !strings.Contains(cpGSDisjoint.WhereSQL, "IS NOT NULL") {
		t.Fatalf("expected exists fallback for DISJOINT geometrycollection with empty valid children, got %+v", cpGSDisjoint)
	}
}

func TestRound68_PinnedMLTIntervalsSpanRuleSparseVector(t *testing.T) {
	t.Parallel()
	sch := buildRound67RichSchemaR67(t)
	sch.IndexName = "r68_idx"
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})

	// 1. compilePinnedQuery (transpiler.go:17756-17841).
	if cp := tr.compilePinnedQuery(nil, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for nil PinnedQuery, got %+v", cp)
	}
	boostZero := 0.0
	boostTwo := 2.0
	cpPinDocs := tr.compilePinnedQuery(&esast.PinnedQuery{
		IDs: []string{"", "id_1"},
		Docs: []map[string]any{
			{"_index": "r68_idx", "_id": "id_2"},
			{"_index": "other_idx", "_id": "id_ignored"},
		},
		Organic: &esast.Query{MatchNone: map[string]any{}},
		Boost:   &boostZero,
	}, true, nil)
	if !strings.Contains(cpPinDocs.WhereSQL, "id_1") || !strings.Contains(cpPinDocs.WhereSQL, "id_2") || cpPinDocs.ScoreSQL != "0.0" {
		t.Fatalf("unexpected pinned docs result: %+v", cpPinDocs)
	}
	cpPinNoIDs := tr.compilePinnedQuery(&esast.PinnedQuery{
		Organic: &esast.Query{Term: map[string]esast.TermEntry{"status": {Value: "ok"}}},
		Boost:   &boostTwo,
	}, true, nil)
	if !strings.Contains(cpPinNoIDs.WhereSQL, "`f__status`") {
		t.Fatalf("expected organic query when no pinned IDs match, got %+v", cpPinNoIDs)
	}

	// 2. extractMLTLikeTexts (transpiler.go:17866-17970).
	texts, exclIDs := extractMLTLikeTexts([]any{
		[]string{"str1", "  ", "str2"},
		map[string]any{
			"_id": "doc-99",
			"_source": map[string]any{
				"title": "hello world",
				"nested": map[string]any{
					"sub": []string{"deep text"},
				},
			},
			"fields": []string{"title", "nested.sub"},
		},
		map[string]any{
			"doc":    map[string]any{"body": "from any fields"},
			"fields": []any{"body"},
		},
		map[string]any{
			"doc":    map[string]any{"body": "from string field"},
			"fields": "body",
		},
		map[string]any{
			"doc":    map[string]any{"body": "from star field"},
			"fields": []string{"*"},
		},
	}, []string{"title"})
	if len(texts) < 5 || len(exclIDs) != 1 || exclIDs[0] != "doc-99" {
		t.Fatalf("unexpected extractMLTLikeTexts result: texts=%v exclIDs=%v", texts, exclIDs)
	}

	// 3. compileIntervalsQuery (transpiler.go:17976-18187).
	if cp := tr.compileIntervalsQuery(map[string]esast.IntervalsRule{}, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty intervals map, got %+v", cp)
	}
	cpInt := tr.compileIntervalsQuery(map[string]esast.IntervalsRule{
		"title_syn": {
			Boost: &boostTwo,
			Match: &esast.IntervalsMatch{
				Query:    "quick fox",
				UseField: "title_syn",
				Filter: &esast.IntervalsFilter{
					Containing:    &esast.IntervalsRule{Prefix: &esast.IntervalsPrefix{Prefix: "qu"}},
					NotContaining: &esast.IntervalsRule{Wildcard: &esast.IntervalsWildcard{Pattern: "ba*"}},
				},
			},
		},
		"body": {
			AnyOf: &esast.IntervalsAnyOf{
				Intervals: []esast.IntervalsRule{
					{Match: &esast.IntervalsMatch{Query: "alpha"}},
					{Fuzzy: &esast.IntervalsFuzzy{Term: "beta"}},
					{},
				},
			},
		},
	}, true, nil)
	if !strings.Contains(cpInt.WhereSQL, " AND ") || cpInt.ScoreSQL == "0.0" {
		t.Fatalf("expected multi-field intervals query with score, got %+v", cpInt)
	}
	cpIntAllOf := tr.compileIntervalsQuery(map[string]esast.IntervalsRule{
		"body": {
			AllOf: &esast.IntervalsAllOf{
				Intervals: []esast.IntervalsRule{
					{Match: &esast.IntervalsMatch{Query: "one"}},
				},
				Filter: &esast.IntervalsFilter{
					Overlapping: &esast.IntervalsRule{Wildcard: &esast.IntervalsWildcard{Pattern: "o*"}},
				},
			},
		},
	}, false, nil)
	if cpIntAllOf.WhereSQL == "FALSE" {
		t.Fatalf("expected valid single-clause all_of with filter, got %+v", cpIntAllOf)
	}
	if cp := tr.compileIntervalsQuery(map[string]esast.IntervalsRule{
		"body": {AnyOf: &esast.IntervalsAnyOf{Intervals: []esast.IntervalsRule{{}}}},
	}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for any_of with empty subrules, got %+v", cp)
	}
	if cp := tr.applyIntervalsFilter("body", CompiledQuery{WhereSQL: "FALSE"}, &esast.IntervalsFilter{}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE passthrough in applyIntervalsFilter, got %+v", cp)
	}

	// 4. compileSpanQuery (transpiler.go:18189-18420).
	if cp := tr.compileSpanQuery(nil, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for nil span query, got %+v", cp)
	}
	if cp := tr.compileSpanQuery(&esast.Query{SpanNear: &esast.SpanNearQuery{}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty span_near, got %+v", cp)
	}
	if cp := tr.compileSpanQuery(&esast.Query{SpanOr: &esast.SpanOrQuery{}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty span_or, got %+v", cp)
	}
	if cp := tr.compileSpanQuery(&esast.Query{SpanNot: &esast.SpanNotQuery{}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for incomplete span_not, got %+v", cp)
	}
	if cp := tr.compileSpanQuery(&esast.Query{SpanFirst: &esast.SpanFirstQuery{}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for nil span_first match, got %+v", cp)
	}
	if cp := tr.compileSpanQuery(&esast.Query{SpanMulti: &esast.SpanMultiQuery{}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for nil span_multi match, got %+v", cp)
	}
	if cp := tr.compileSpanQuery(&esast.Query{SpanContaining: &esast.SpanPairQuery{}}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for incomplete span_containing, got %+v", cp)
	}
	cpSpanMixed := tr.compileSpanQuery(&esast.Query{
		SpanNear: &esast.SpanNearQuery{
			Clauses: []esast.Query{
				{SpanTerm: map[string]esast.TermEntry{"title": {Value: "alpha"}}},
				{SpanTerm: map[string]esast.TermEntry{"body": {Value: "beta"}}},
			},
			Boost: &boostTwo,
		},
	}, true, nil)
	if !strings.Contains(cpSpanMixed.WhereSQL, " AND ") || cpSpanMixed.ScoreSQL != "2" {
		t.Fatalf("unexpected mixed-field span_near result: %+v", cpSpanMixed)
	}
	cpSpanNot := tr.compileSpanQuery(&esast.Query{
		SpanNot: &esast.SpanNotQuery{
			Include: &esast.Query{SpanTerm: map[string]esast.TermEntry{"status": {Value: "ok"}}},
			Exclude: &esast.Query{SpanTerm: map[string]esast.TermEntry{"status": {Value: "bad"}}},
		},
	}, true, nil)
	if !strings.Contains(cpSpanNot.WhereSQL, "NOT COALESCE(") {
		t.Fatalf("expected non-FT span_not negation, got %+v", cpSpanNot)
	}
	cpSpanNotFalse := tr.compileSpanQuery(&esast.Query{
		SpanNot: &esast.SpanNotQuery{
			Include: &esast.Query{SpanTerm: map[string]esast.TermEntry{"mot_field": {Value: "x"}}},
			Exclude: &esast.Query{SpanTerm: map[string]esast.TermEntry{"status": {Value: "y"}}},
		},
	}, false, nil)
	if cpSpanNotFalse.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for span_not on match_only_text, got %+v", cpSpanNotFalse)
	}
	cpSpanFirstZero := tr.compileSpanQuery(&esast.Query{
		SpanFirst: &esast.SpanFirstQuery{
			Match: &esast.Query{SpanTerm: map[string]esast.TermEntry{"title": {Value: "one"}}},
			Boost: &boostZero,
		},
	}, true, nil)
	if cpSpanFirstZero.ScoreSQL != "0.0" {
		t.Fatalf("expected 0.0 score for span_first boost=0, got %+v", cpSpanFirstZero)
	}
	cpSpanMultiZero := tr.compileSpanQuery(&esast.Query{
		SpanMulti: &esast.SpanMultiQuery{
			Match: &esast.Query{Prefix: map[string]esast.PrefixEntry{"title": {Value: "pr"}}},
			Boost: &boostZero,
		},
	}, true, nil)
	if cpSpanMultiZero.ScoreSQL != "0.0" {
		t.Fatalf("expected 0.0 score for span_multi boost=0, got %+v", cpSpanMultiZero)
	}

	// 5. compileRuleQuery (transpiler.go:19009-19028).
	if cp := tr.compileRuleQuery(nil, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for nil rule query, got %+v", cp)
	}
	trRuleErr := NewTranspiler(sch, TranspilerOptions{})
	if cp := trRuleErr.compileRuleQuery(&esast.RuleQuerySpec{}, true, nil); cp.WhereSQL != "FALSE" || trRuleErr.searchErr == nil {
		t.Fatalf("expected parsing_exception for rule without organic, got cp=%+v err=%v", cp, trRuleErr.searchErr)
	}
	cpRuleZero := tr.compileRuleQuery(&esast.RuleQuerySpec{
		Organic: &esast.Query{Term: map[string]esast.TermEntry{"status": {Value: "ok"}}},
		Boost:   &boostZero,
	}, true, nil)
	if cpRuleZero.ScoreSQL != "0.0" {
		t.Fatalf("expected 0.0 score for rule boost=0, got %+v", cpRuleZero)
	}
	cpRuleTwo := tr.compileRuleQuery(&esast.RuleQuerySpec{
		Organic: &esast.Query{Term: map[string]esast.TermEntry{"status": {Value: "ok"}}},
		Boost:   &boostTwo,
	}, true, nil)
	if !strings.Contains(cpRuleTwo.ScoreSQL, "2.0000") {
		t.Fatalf("expected boosted score for rule boost=2, got %+v", cpRuleTwo)
	}

	// 6. compileSparseVectorQuery (transpiler.go:19030-19127).
	schSV := compileRound68Schema(t, `{
		"properties": {
			"sv": {"type": "sparse_vector"},
			"kw": {"type": "keyword"}
		}
	}`)
	trSV := NewTranspiler(schSV, TranspilerOptions{ES8Compat: true})
	if cp := trSV.compileSparseVectorQuery(nil, true, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for nil sparse_vector, got %+v", cp)
	}
	trSVBadType := NewTranspiler(schSV, TranspilerOptions{})
	if cp := trSVBadType.compileSparseVectorQuery(&esast.SparseVectorQuerySpec{Field: "kw", Query: "hello"}, false, nil); cp.WhereSQL != "FALSE" || trSVBadType.searchErr == nil {
		t.Fatalf("expected error for sparse_vector on keyword field, got cp=%+v err=%v", cp, trSVBadType.searchErr)
	}
	if cp := trSV.compileSparseVectorQuery(&esast.SparseVectorQuerySpec{Field: "sv"}, false, nil); cp.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty sparse_vector weights, got %+v", cp)
	}
	pruneTrue := true
	cpSVPrune := trSV.compileSparseVectorQuery(&esast.SparseVectorQuerySpec{
		Field:       "sv",
		QueryVector: map[string]float64{"t1": 0.2, "t2": 0.4},
		Prune:       &pruneTrue,
		PruningConfig: map[string]any{
			"tokens_weight_threshold":  0.8,
			"only_score_pruned_tokens": true,
		},
		Boost: &boostTwo,
	}, true, nil)
	if cpSVPrune.WhereSQL == "FALSE" || !strings.Contains(cpSVPrune.ScoreSQL, "2 *") {
		t.Fatalf("expected fallback retrieveConds/prunedScoreTerms when all weights < threshold, got %+v", cpSVPrune)
	}
}

func TestRound68_MatchBoolPrefixAndLucene(t *testing.T) {
	t.Parallel()
	// Multi-word synonym graph to exercise multi-token alternatives in compileMatchBoolPrefixRound62Opts (round62_transpiler.go:2955-3189).
	sch := compileRound68Schema(t, `{
		"settings": {
			"analysis": {
				"filter": {
					"syn_mw": {
						"type": "synonym_graph",
						"synonyms": ["ny, new york"]
					},
					"stop_f": {
						"type": "stop",
						"stopwords": ["the", "and"]
					}
				},
				"analyzer": {
					"mw_syn_analyzer": {
						"tokenizer": "standard",
						"filter": ["lowercase", "stop_f", "syn_mw"]
					},
					"bad_analyzer": {
						"tokenizer": "nonexistent_tokenizer_xyz"
					}
				}
			}
		},
		"properties": {
			"title": {"type": "text", "analyzer": "mw_syn_analyzer"},
			"mot_field": {"type": "match_only_text"},
			"kw": {"type": "keyword"},
			"sayt": {"type": "search_as_you_type"}
		}
	}`)
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	autoFalse := false
	autoTrue := true

	// Empty graph with ZeroTermsQuery="all" vs "none".
	cpEmptyAll := tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{Query: "the and", ZeroTermsQuery: "all", Boost: 2.0}, nil, true, nil)
	if cpEmptyAll.WhereSQL != "TRUE" || cpEmptyAll.ScoreSQL != "2" {
		t.Fatalf("expected TRUE + boost=2 for zero_terms_query=all, got %+v", cpEmptyAll)
	}

	// Restricted/match_only_text field still supports match_bool_prefix fulltext predicate.
	if cp := tr.compileMatchBoolPrefixRound62Opts("mot_field", esast.PhraseEntry{Query: "hello"}, nil, false, nil); cp.WhereSQL == "FALSE" || !cp.UsesFulltextMatch {
		t.Fatalf("expected fulltext predicate for match_only_text match_bool_prefix, got %+v", cp)
	}

	// Multi-word synonym with autoSynPhrase=false (hits lines 3039-3063) for both OR and AND.
	cpMWOr := tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{Query: "ny", Operator: "or", Boost: 1.0}, &autoFalse, true, nil)
	if cpMWOr.WhereSQL == "FALSE" {
		t.Fatalf("expected non-FALSE multi-word synonym OR result, got %+v", cpMWOr)
	}
	cpMWAnd := tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{Query: "ny", Operator: "and", Boost: 1.0}, &autoFalse, true, nil)
	if cpMWAnd.WhereSQL == "FALSE" {
		t.Fatalf("expected non-FALSE multi-word synonym AND result, got %+v", cpMWAnd)
	}
	cpMWAutoTrue := tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{Query: "ny", Boost: 1.0}, &autoTrue, true, nil)
	if cpMWAutoTrue.WhereSQL == "FALSE" {
		t.Fatalf("expected valid phrase query when autoSynPhrase=true, got %+v", cpMWAutoTrue)
	}

	// Exact keyword field with fuzziness on non-last token + virtual _4gram subfield.
	cpKwFuzzy := tr.compileMatchBoolPrefixRound62Opts("kw", esast.PhraseEntry{Query: "alpha beta", Fuzziness: "1", Boost: 1.0}, nil, true, nil)
	if cpKwFuzzy.WhereSQL == "FALSE" {
		t.Fatalf("expected fuzzy keyword match_bool_prefix, got %+v", cpKwFuzzy)
	}
	cp4Gram := tr.compileMatchBoolPrefixRound62Opts("sayt._4gram", esast.PhraseEntry{Query: "one two three four", Boost: 1.0}, nil, false, nil)
	if cp4Gram.WhereSQL == "FALSE" {
		t.Fatalf("expected valid _4gram match_bool_prefix, got %+v", cp4Gram)
	}

	// Custom bad analyzer on title field (avoid SAYT subfield override).
	trBadAn := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})
	cpBad := trBadAn.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{Query: "hello world", Analyzer: "bad_analyzer", Boost: 1.0}, nil, false, nil)
	if trBadAn.searchErr == nil && cpBad.WhereSQL == "" {
		t.Fatalf("expected error or compiled predicate from bad_analyzer")
	}

	// Lucene escapeRE2CharClassMember (lucene.go:2552-2565).
	escCases := map[rune]string{
		'\\': `\\`,
		']':  `\]`,
		'-':  `\-`,
		'^':  `\^`,
		'\n': `\n`,
		'\r': `\r`,
		'\t': `\t`,
		'a':  `a`,
	}
	for r, want := range escCases {
		if got := escapeRE2CharClassMember(r); got != want {
			t.Fatalf("escapeRE2CharClassMember(%q) = %q, want %q", r, got, want)
		}
	}

	// Lucene Round 68 uppercase-only boolean operators (AND/OR/NOT) vs lowercase (and/or/not), plus Doris4 search rewriting & simple_query_string sanitizer.
	trD4 := NewTranspiler(sch, TranspilerOptions{ES8Compat: true, UseDoris4SearchFunc: true})
	cpUpper := trD4.CompileQuery(&esast.Query{
		QueryString: &esast.QueryStringQuery{
			Query:        "title:alpha AND title:beta OR NOT title:gamma",
			DefaultField: "title",
		},
	}, false, nil)
	if cpUpper.WhereSQL == "FALSE" {
		t.Fatalf("expected valid uppercase boolean query_string, got %+v", cpUpper)
	}

	// Lowercase "and"/"or"/"not" must be treated as literal terms, not boolean operators.
	qLower := parseSimpleLuceneToASTWithFlags("alpha and beta or not gamma", "title", nil, "OR", 0, false, parseSimpleQueryFlags("", false))
	if qLower.Bool == nil || len(qLower.Bool.MustNot) != 0 || len(qLower.Bool.Should) != 6 {
		t.Fatalf("expected lowercase and/or/not to parse as 6 literal terms without MustNot, got %+v", qLower.Bool)
	}

	// Doris4 search rewrite guard branches (lucene.go:334-475): leading/trailing/consecutive operators & invalid unaries.
	for _, raw := range []string{
		"AND foo",
		"foo OR",
		"foo + bar",
		"++foo",
		"+AND",
		"foo AND OR bar",
		"foo NOT AND bar",
		"(AND foo)",
		"title:(foo)",
		"title:(AND foo)",
	} {
		if _, ok := trD4.rewriteDoris4SearchQuery(raw); ok {
			t.Fatalf("expected rewriteDoris4SearchQuery(%q) to reject invalid syntax", raw)
		}
	}

	// simple_query_string sanitizeSimpleQueryInput with escaped quotes and disabled precedence/phrase.
	cpSimple := tr.CompileQuery(&esast.Query{
		SimpleQueryString: &esast.QueryStringQuery{
			Query:  `"unclosed \"quote (paren`,
			Fields: []string{"title"},
			Flags:  "ESCAPE|OR|AND",
		},
	}, false, nil)
	if cpSimple.WhereSQL == "" {
		t.Fatalf("expected non-empty SQL for sanitized simple_query_string")
	}
}
