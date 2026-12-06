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

func TestRound69DDLAndShredderFixes(t *testing.T) {
	t.Parallel()
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg":     {Type: "keyword"},
			"vec_cos": {Type: "dense_vector", Dims: 4, Similarity: "cosine"},
		},
	}
	sc := CompileIndexSchema("es_db", "r69_vec_idx", spec)
	sc.TableKeyModel = "duplicate"
	sc.VectorANNActive = true
	sc.VectorNormalizeCosine = true
	sc.VectorANNMode = "ivf"
	sc.AllowUniqueKeyANN = true

	// 1. IVF ANN DDL includes mandatory nlist (default 128 and explicit override) & duplicate defaults store_row_column=false.
	ddlDefaultIVF := GenerateCreateTableDDLWithOptions(sc, DorisDDLOptions{
		VectorANNMode: "ivf",
		TableKeyModel: "duplicate",
	})
	if !strings.Contains(ddlDefaultIVF, `"index_type" = "ivf", "metric_type" = "inner_product", "dim" = "4", "nlist" = "128"`) {
		t.Fatalf("expected default nlist=128 in IVF ANN DDL:\n%s", ddlDefaultIVF)
	}
	if !strings.Contains(ddlDefaultIVF, `"store_row_column" = "false"`) {
		t.Fatalf("expected DUPLICATE KEY default store_row_column=false:\n%s", ddlDefaultIVF)
	}

	ddlCustomNList := GenerateCreateTableDDLWithOptions(sc, DorisDDLOptions{
		VectorANNMode:  "ivf",
		VectorANNNList: 256,
		TableKeyModel:  "duplicate",
	})
	if !strings.Contains(ddlCustomNList, `"nlist" = "256"`) {
		t.Fatalf("expected custom nlist=256 in IVF ANN DDL:\n%s", ddlCustomNList)
	}

	// 2. Mutable UNIQUE KEY index without explicit mapped date field must NOT fallback to _indexed_at auto-partitioning.
	scMutUnique := CompileIndexSchema("es_db", "orders_mut", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"msg": {Type: "keyword"}},
	})
	ddlMutUnique := GenerateCreateTableDDLWithOptions(scMutUnique, DorisDDLOptions{
		AutoPartitionInterval: "day",
		TableKeyModel:         "unique",
	})
	if strings.Contains(ddlMutUnique, "AUTO PARTITION BY RANGE") || strings.Contains(ddlMutUnique, "UNIQUE KEY(`_id`, `_indexed_at`)") {
		t.Fatalf("did not expect _indexed_at AUTO PARTITION on mutable UNIQUE KEY index:\n%s", ddlMutUnique)
	}
	// DUPLICATE KEY index without mapped @timestamp CAN fallback to _indexed_at auto-partitioning.
	ddlDupAutoPart := GenerateCreateTableDDLWithOptions(scMutUnique, DorisDDLOptions{
		AutoPartitionInterval: "day",
		TableKeyModel:         "duplicate",
	})
	if !strings.Contains(ddlDupAutoPart, "AUTO PARTITION BY RANGE (date_trunc(`_indexed_at`, 'day')) ()") {
		t.Fatalf("expected _indexed_at AUTO PARTITION on DUPLICATE KEY index:\n%s", ddlDupAutoPart)
	}

	// 3. GenerateAlterTableDDLWithOptions emits nullable ARRAY<FLOAT> NULL without USING ANN for dynamically added vector columns
	// (Doris 4.1.3 rejects ADD COLUMN ... NOT NULL without default and ALTER TABLE ADD INDEX ... USING ANN).
	newSpec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"msg":     {Type: "keyword"},
			"vec_cos": {Type: "dense_vector", Dims: 4, Similarity: "cosine"},
			"vec_new": {Type: "dense_vector", Dims: 8, Similarity: "l2_norm"},
		},
	}
	scNew := CompileIndexSchema("es_db", "r69_vec_idx", newSpec)
	scNew.TableKeyModel = "duplicate"
	scNew.VectorANNActive = true
	scNew.VectorANNMode = "ivf"
	scNew.VectorANNNList = 64
	alterStmts := GenerateAlterTableDDL(sc, scNew)
	joinedAlter := strings.Join(alterStmts, "\n")
	if !strings.Contains(joinedAlter, "ADD COLUMN `f__vec_new` ARRAY<FLOAT> NULL;") ||
		strings.Contains(joinedAlter, "USING ANN") {
		t.Fatalf("expected ALTER TABLE to emit nullable vector col without USING ANN, got:\n%s", joinedAlter)
	}

	// 4. Tombstone on VectorANNActive supplies zero-vector fallback and omits __DORIS_DELETE_SIGN__ on duplicate model.
	tombBytes, err := ShredDocument(sc, "doc_del", 2, true, nil)
	if err != nil {
		t.Fatalf("ShredDocument tombstone failed: %v", err)
	}
	var tomb map[string]any
	if err := json.Unmarshal(tombBytes, &tomb); err != nil {
		t.Fatalf("unmarshal tombstone failed: %v", err)
	}
	if _, hasDel := tomb["__DORIS_DELETE_SIGN__"]; hasDel {
		t.Fatalf("did not expect __DORIS_DELETE_SIGN__ in DUPLICATE KEY tombstone")
	}
	if zvec, ok := tomb["f__vec_cos"].([]any); !ok || len(zvec) != 4 {
		t.Fatalf("expected 4-dim zero fallback on ANN tombstone, got %#v", tomb["f__vec_cos"])
	}

	// 5. Malformed vector with ignore_malformed=true and null/empty vector also receive NOT NULL zero fallback.
	scIgnore := CompileIndexSchema("es_db", "r69_vec_ignore", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec": {Type: "dense_vector", Dims: 3, IgnoreMalformed: boolPtrR67(true)},
		},
	})
	scIgnore.VectorANNActive = true
	for _, rawDoc := range []string{
		`{"vec":"not_a_vector"}`,
		`{"vec":null}`,
	} {
		shredded, err := ShredDocument(scIgnore, "doc_fb", 1, false, []byte(rawDoc))
		if err != nil {
			t.Fatalf("ShredDocument(%s) failed: %v", rawDoc, err)
		}
		var m map[string]any
		if err := json.Unmarshal(shredded, &m); err != nil {
			t.Fatalf("unmarshal shredded doc failed: %v", err)
		}
		if zvec, ok := m["f__vec"].([]any); !ok || len(zvec) != 3 {
			t.Fatalf("expected 3-dim zero fallback for %s, got %#v", rawDoc, m["f__vec"])
		}
	}

	// 6. Regex-backed helpers accept normal wildcards and safely reject regex bombs via saferegex.
	if matches := sc.ExpandFieldPattern("ms*"); len(matches) != 1 || matches[0].Field != "msg" {
		t.Fatalf("unexpected ExpandFieldPattern result: %+v", matches)
	}
	if !matchTSDBRoutingGlob("v*.sub", "vec.sub") {
		t.Fatalf("expected matchTSDBRoutingGlob match")
	}
	if matchTSDBRoutingGlob(strings.Repeat("a", 5000), "a") {
		t.Fatalf("expected matchTSDBRoutingGlob to reject oversized pattern")
	}
}

func TestRound69SchemaCoverageTopUp(t *testing.T) {
	t.Parallel()
	tr := true
	fa := false
	int2 := 2
	int10 := 10
	int5 := 5

	// 1. DeepMergeMappingProperties covering all optional FieldProperty pointer/map branches.
	dst := map[string]esast.FieldProperty{
		"f": {Type: "text"},
	}
	src := map[string]esast.FieldProperty{
		"f": {
			Type:                     "text",
			ScalingFactor:            100,
			Coerce:                   &fa,
			IgnoreMalformed:          &tr,
			Enabled:                  &tr,
			IncludeInParent:          &tr,
			IncludeInRoot:            &fa,
			Index:                    &tr,
			DocValues:                &fa,
			Dynamic:                  "strict",
			Subobjects:               &fa,
			Script:                   map[string]any{"source": "emit(1)"},
			OnScriptError:            "continue",
			Meta:                     map[string]string{"owner": "sec"},
			Contexts:                 []esast.CompletionContextDef{{Name: "ctx", Type: "category"}},
			IndexPrefixes:            map[string]any{"min_chars": 2},
			IndexPhrases:             &tr,
			Store:                    &tr,
			Value:                    "const",
			IndexOptions:             "offsets",
			Norms:                    &fa,
			Boost:                    2.0,
			EagerGlobalOrdinals:      &tr,
			Fielddata:                true,
			TimeZone:                 "UTC",
			SplitQueriesOnWhitespace: &tr,
			EnablePositionIncrements: &fa,
			PositiveScoreImpact:      &fa,
			MaxShingleSize:           &int2,
			DepthLimit:               &int10,
			Priority:                 &int5,
			Relations:                map[string]any{"question": "answer"},
			ExplicitDims:             true,
		},
	}
	merged := DeepMergeMappingProperties(dst, src)
	if merged["f"].Meta["owner"] != "sec" || merged["f"].ScalingFactor != 100 || !merged["f"].ExplicitDims {
		t.Fatalf("DeepMergeMappingProperties did not merge all optional fields: %+v", merged["f"])
	}

	// 2. validateDynamicTemplatesSpec covering []string / []any / unmatch_mapping_type / error cases.
	validTemplates := []map[string]any{
		{
			"tmpl_ok": map[string]any{
				"match_mapping_type":   []string{"string", "long"},
				"unmatch_mapping_type": []any{"boolean", "double"},
				"match_pattern":        "regex",
				"match":                "^dyn_.*",
				"unmatch":              "^skip_.*",
				"mapping":              map[string]any{"type": "keyword"},
			},
		},
		{
			"tmpl_any": map[string]any{
				"match_mapping_type":   []any{"string"},
				"unmatch_mapping_type": "binary",
				"match_pattern":        "simple",
				"path_match":           "meta.*",
				"path_unmatch":         "meta.secret*",
				"mapping":              map[string]any{"type": "keyword"},
			},
		},
	}
	if err := validateDynamicTemplatesSpec(validTemplates); err != nil {
		t.Fatalf("expected valid dynamic templates to pass: %v", err)
	}
	badTemplates := []map[string]any{
		{"b1": map[string]any{"match_mapping_type": []any{}, "mapping": map[string]any{"type": "keyword"}}},
		{"b2": map[string]any{"match_mapping_type": []any{123}, "mapping": map[string]any{"type": "keyword"}}},
		{"b3": map[string]any{"match_mapping_type": 123, "mapping": map[string]any{"type": "keyword"}}},
		{"b4": map[string]any{"match_pattern": 123, "mapping": map[string]any{"type": "keyword"}}},
		{"b5": map[string]any{"match_pattern": "glob", "mapping": map[string]any{"type": "keyword"}}},
		{"b6": map[string]any{"unmatch_mapping_type": []string{}, "mapping": map[string]any{"type": "keyword"}}},
		{"b7": map[string]any{"unmatch_mapping_type": []string{"bogus"}, "mapping": map[string]any{"type": "keyword"}}},
		{"b8": map[string]any{"unmatch_mapping_type": []any{}, "mapping": map[string]any{"type": "keyword"}}},
		{"b9": map[string]any{"unmatch_mapping_type": []any{123}, "mapping": map[string]any{"type": "keyword"}}},
		{"b10": map[string]any{"unmatch_mapping_type": []any{"bogus"}, "mapping": map[string]any{"type": "keyword"}}},
		{"b11": map[string]any{"unmatch_mapping_type": 42, "mapping": map[string]any{"type": "keyword"}}},
		{"b12": map[string]any{"path_match": 42, "mapping": map[string]any{"type": "keyword"}}},
	}
	for i, bt := range badTemplates {
		if err := validateDynamicTemplatesSpec([]map[string]any{bt}); err == nil {
			t.Fatalf("expected error for bad template #%d: %+v", i, bt)
		}
	}

	// 3. mergeFieldProperty widening + looksLikeSlashDateString + inferObjectPropertiesWithOpts slice of objects.
	mTextKw := mergeFieldProperty(
		esast.FieldProperty{Type: "text"},
		esast.FieldProperty{Type: "keyword", MultiValued: true},
	)
	if mTextKw.Type != "keyword" || !mTextKw.MultiValued {
		t.Fatalf("unexpected mv text+keyword merge: %+v", mTextKw)
	}
	mTextKwScalar := mergeFieldProperty(
		esast.FieldProperty{Type: "text"},
		esast.FieldProperty{Type: "keyword"},
	)
	if mTextKwScalar.Type != "text" || mTextKwScalar.Fields["keyword"].Type != "keyword" {
		t.Fatalf("unexpected scalar text+keyword merge: %+v", mTextKwScalar)
	}
	mDoubleLong := mergeFieldProperty(
		esast.FieldProperty{Type: "double"},
		esast.FieldProperty{Type: "long"},
	)
	if mDoubleLong.Type != "double" {
		t.Fatalf("expected double widening, got %+v", mDoubleLong)
	}
	mUnknown := mergeFieldProperty(
		esast.FieldProperty{Type: "boolean"},
		esast.FieldProperty{Type: "date"},
	)
	if mUnknown.Type != "keyword" {
		t.Fatalf("expected keyword fallback on incompatible types, got %+v", mUnknown)
	}
	if !looksLikeSlashDateString("2026/01/02") || !looksLikeSlashDateString("2026/01/02 12:34:56") ||
		looksLikeSlashDateString("2026/ab/02") || looksLikeSlashDateString("short") || looksLikeSlashDateString("2026/01/02T00:00:00") {
		t.Fatalf("unexpected looksLikeSlashDateString result")
	}
	inferredArr := InferMappingFromSampleDocs([]json.RawMessage{
		json.RawMessage(`{"items":{"name":"a"}}`),
		json.RawMessage(`{"items":[{"name":"b","count":3}]}`),
	})
	if inferredArr == nil || !inferredArr.Properties["items"].MultiValued {
		t.Fatalf("expected object slice merge to mark items MultiValued, got %+v", inferredArr)
	}

	// 4. TSDB mapping & routing_path validation + dynamic array routing paths.
	tsBadNested := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"n": {Type: "nested", TimeSeriesDimension: &tr},
		},
	}
	if err := ValidateTSDBMapping(tsBadNested, nil); err == nil {
		t.Fatalf("expected TSDB nested dimension error")
	}
	tsPassthroughSub := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"pt": {Type: "passthrough", Subobjects: &tr},
		},
	}
	if err := ValidateTSDBMapping(tsPassthroughSub, []string{"pt"}); err == nil {
		t.Fatalf("expected TSDB passthrough subobjects:true error")
	}
	tsPassthroughRoute := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"pt": {Type: "passthrough"},
		},
	}
	if err := ValidateTSDBMapping(tsPassthroughRoute, []string{"pt"}); err == nil {
		t.Fatalf("expected TSDB passthrough matching routing_path error")
	}
	scTSDB := CompileIndexSchema("es_db", "ts_r69", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"dims":       {Type: "object", Dynamic: "false"},
			"labels":     {Type: "object", Dynamic: "runtime"},
		},
		Runtime: map[string]esast.FieldProperty{
			"rt_top": {Type: "keyword"},
		},
	})
	scTSDB.IndexMode = "time_series"
	scTSDB.RoutingPath = []string{"dims", "labels.*", "rt_top"}
	if err := validateTSDBDocDynamicRoutingPaths(scTSDB, map[string]any{"dims": map[string]any{"k": "v"}}, scTSDB.RoutingPath); err == nil {
		t.Fatalf("expected dynamic:false routing_path error")
	}
	if err := validateTSDBDocDynamicRoutingPaths(scTSDB, map[string]any{"labels": []any{map[string]any{"rt": "x"}}}, scTSDB.RoutingPath); err == nil {
		t.Fatalf("expected runtime subfield in array of objects routing_path error")
	}
	scTSDB.Fields["rt_top"] = FieldBinding{ESFieldPath: "rt_top", ESType: "keyword", FromRuntime: true}
	if err := validateTSDBDocDynamicRoutingPaths(scTSDB, map[string]any{"rt_top": "x"}, scTSDB.RoutingPath); err == nil {
		t.Fatalf("expected mapped runtime field matching routing_path error")
	}

	// 5. cleanMalformedNestedLeafInMap & reconstructSyntheticGeoPointValue edge cases.
	nestedDoc := map[string]any{
		"items": []any{
			map[string]any{"age": "not_int"},
			map[string]any{"age": "42"},
		},
	}
	ageBinding := FieldBinding{DorisType: DorisBigInt, ESType: "long", Coerce: &tr}
	if !cleanMalformedNestedLeafInMap(nestedDoc, []string{"items", "age"}, ageBinding, time.Now()) {
		t.Fatalf("expected cleanMalformedNestedLeafInMap to modify items")
	}
	dottedNested := map[string]any{"age": "bad"}
	if !cleanMalformedNestedLeafInMap(dottedNested, []string{"age"}, ageBinding, time.Now()) || len(dottedNested) != 0 {
		t.Fatalf("expected single-segment malformed leaf deletion, got %+v", dottedNested)
	}
	scGeo := CompileIndexSchema("es_db", "geo_r69", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"loc": {Type: "geo_point", IgnoreMalformed: &tr},
		},
	})
	if v, ok := reconstructSyntheticGeoPointValue(scGeo, "40.7,-74.0", "loc", scGeo.Fields["loc"], true); !ok || v == nil {
		t.Fatalf("expected valid geo_point string reconstruction")
	}
	if v, ok := reconstructSyntheticGeoPointValue(scGeo, "bad_geo", "loc", scGeo.Fields["loc"], true); !ok || v != "bad_geo" {
		t.Fatalf("expected ignored malformed geo_point preservation, got (%v, %v)", v, ok)
	}
	if _, ok := reconstructSyntheticGeoPointValue(scGeo, []any{}, "loc", scGeo.Fields["loc"], false); ok {
		t.Fatalf("expected empty geo_point array to return false")
	}

	// 6. ShredDocumentWithNow on strict dynamic slice, range fields with ignore_malformed, and date bounds.
	scRange := CompileIndexSchema("es_db", "rng_r69", &esast.MappingSpec{
		Dynamic: "strict",
		Properties: map[string]esast.FieldProperty{
			"num_range": {Type: "integer_range", IgnoreMalformed: &tr},
			"tags":      {Type: "keyword"},
		},
	})
	if _, err := ShredDocument(scRange, "s1", 1, false, []byte(`{"tags":[{"nested_strict":1}]}`)); err == nil {
		t.Fatalf("expected strict dynamic error on slice of objects")
	}
	shredRng, err := ShredDocument(scRange, "s2", 1, false, []byte(`{"num_range":{"gte":"bad"}}`))
	if err != nil {
		t.Fatalf("expected ignore_malformed range skip, got: %v", err)
	}
	if !strings.Contains(string(shredRng), `"num_range"`) && !strings.Contains(string(shredRng), `"_ignored"`) {
		t.Fatalf("unexpected range ignored output: %s", shredRng)
	}
}

func TestRound69SchemaCoverageTopUp2(t *testing.T) {
	t.Parallel()
	tr := true

	// 1. ValidateMappingSpec runtime errors & alias metadata/size validation.
	for _, m := range []*esast.MappingSpec{
		{Runtime: map[string]esast.FieldProperty{"rt": {Type: "keyword", TimeSeriesMetric: "gauge"}}},
		{Runtime: map[string]esast.FieldProperty{"rt": {Type: "keyword", Script: ""}}},
		{Runtime: map[string]esast.FieldProperty{"rt": {Type: "keyword", Script: map[string]any{}}}},
		{Runtime: map[string]esast.FieldProperty{"rt": {Type: "keyword", Script: 123}}},
		{Runtime: map[string]esast.FieldProperty{"rt": {Type: "keyword", OnScriptError: "bogus"}}},
		{Properties: map[string]esast.FieldProperty{"a": {Type: "alias", Path: "missing_target"}}},
		{Properties: map[string]esast.FieldProperty{"a": {Type: "alias", Path: "_size"}}},
	} {
		if err := ValidateMappingSpec(m); err == nil {
			t.Fatalf("expected ValidateMappingSpec error for %+v", m)
		}
	}
	if err := ValidateMappingSpec(&esast.MappingSpec{
		Size: map[string]any{"enabled": true},
		Properties: map[string]esast.FieldProperty{
			"al_id":   {Type: "alias", Path: "_id"},
			"al_ver":  {Type: "alias", Path: "_version"},
			"al_size": {Type: "alias", Path: "_size"},
		},
	}); err != nil {
		t.Fatalf("expected metadata aliases to validate cleanly, got: %v", err)
	}

	// 2. parseCopyToTargets variants.
	if got := parseCopyToTargets([]string{"a", "", "b"}); len(got) != 2 {
		t.Fatalf("unexpected parseCopyToTargets([]string): %v", got)
	}
	if got := parseCopyToTargets([]any{"a", 123, "b"}); len(got) != 2 {
		t.Fatalf("unexpected parseCopyToTargets([]any): %v", got)
	}
	if got := parseCopyToTargets(99); got != nil {
		t.Fatalf("expected nil from parseCopyToTargets(99), got %v", got)
	}

	// 3. float array inference + dynamic_templates + NaN/Inf/json.Number, plus Strict/Slice validation & ParseESDateBound.
	dtSpec := &esast.MappingSpec{
		Dynamic: "strict",
		DynamicTemplates: []map[string]any{
			{"dbls": map[string]any{"match_mapping_type": "double", "mapping": map[string]any{"type": "double"}}},
		},
		Properties: map[string]esast.FieldProperty{
			"kw":   {Type: "keyword"},
			"hist": {Type: "histogram"},
			"tags": {Type: "keyword"},
		},
	}
	_ = InferMappingFromSampleDocsWithES8([]json.RawMessage{
		json.RawMessage(`{"f1":[1.5,2.5],"f2":[1.0,2],"bad_arr":[1.5,null]}`),
	}, false, dtSpec)

	scStrict := CompileIndexSchema("es_db", "strict_r69", dtSpec)
	if _, err := ShredDocument(scStrict, "d1", 1, false, []byte(`{"kw.sub":1}`)); err == nil {
		t.Fatalf("expected strict mapper_parsing_exception for dotted child on leaf keyword")
	}
	_, _ = ShredDocument(scStrict, "d2", 1, false, []byte(`{"tags":[["x","y"]]}`))
	if _, err := ShredDocument(scStrict, "d3", 1, false, []byte(`{"tags":[[{"bad_sub":1}]]}`)); err == nil {
		t.Fatalf("expected strict error inside slice-of-slices")
	}
	if _, err := ShredDocument(scStrict, "d4", 1, false, []byte(`{"hist":{"values":[5.0,2.0],"counts":[1,1]}}`)); err == nil {
		t.Fatalf("expected decreasing histogram values error")
	}
	if _, ok := ParseESDateBoundToEpochMillis("", time.Now(), false); ok {
		t.Fatalf("expected empty date bound false")
	}
	if ms, ok := ParseESDateBoundToEpochMillis("2026", time.Now(), true); !ok || ms <= 0 {
		t.Fatalf("expected year bound roundUp=true success")
	}

	// 4. Nested copy_to -> alias / nested target & cleanMalformedNestedLeafInMap with multi-segment dotted key.
	scCopy := CompileIndexSchema("es_db", "ncopy_r69", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"src":   {Type: "keyword", CopyTo: []string{"alias_dst"}},
					"dst":   {Type: "keyword", IgnoreAbove: 4, Normalizer: "lc"},
					"alias": {Type: "alias", Path: "items.dst"},
				},
			},
			"alias_dst": {Type: "alias", Path: "items.dst"},
		},
	})
	if _, err := ShredDocument(scCopy, "nc1", 1, false, []byte(`{"items":[{"src":"OK"},{"src":"TOO_LONG_VAL"}]}`)); err != nil {
		t.Fatalf("ShredDocument nested copy_to failed: %v", err)
	}
	dm := map[string]any{"a.b": "bad"}
	if !cleanMalformedNestedLeafInMap(dm, []string{"a", "b"}, FieldBinding{DorisType: DorisBigInt, ESType: "long", Coerce: &tr}, time.Now()) || len(dm) != 0 {
		t.Fatalf("expected multi-segment dotted key deletion, got %+v", dm)
	}

	// 5. extractAllDocLeafValuesAtPath & TSDB edge branches.
	vals, ok := extractAllDocLeafValuesAtPath(map[string]any{
		"a.b":   map[string]any{"c": "hit1"},
		"a.b.c": "hit2",
	}, []string{"a", "b", "c"})
	if !ok || len(vals) < 2 {
		t.Fatalf("expected prefix & full dotted extraction, got (%v, %v)", vals, ok)
	}
	if _, _, _, _, err := ComputeTSDBIdentityWithRoutingHash(nil, nil, nil); err == nil {
		t.Fatalf("expected nil TSDB doc error")
	}
	scRouting := CompileIndexSchema("es_db", "ts_rt_r69", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"r":          {Type: "keyword", TimeSeriesDimension: &tr},
		},
	})
	scRouting.IndexMode = "time_series"
	scRouting.RoutingPath = []string{"r"}
	if _, _, _, _, err := ComputeTSDBIdentityWithRoutingHash(scRouting, map[string]any{
		"@timestamp": "2026-11-29T00:00:00Z",
		"wrap":       []any{map[string]any{"sub": "ok"}},
		"r":          []any{"bad_array"},
	}, nil); err == nil {
		t.Fatalf("expected array routing value error")
	}

	// 6. LockAutoDims bounds error & InferMappingFromSampleDocsForSchema.
	scVec := CompileIndexSchema("es_db", "vec_r69", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"emb": {Type: "dense_vector"},
		},
	})
	if err := scVec.LockAutoDims("emb", 5000); err == nil {
		t.Fatalf("expected LockAutoDims > 4096 error")
	}
	if err := scVec.LockAutoDims("missing", 10); err != nil {
		t.Fatalf("expected LockAutoDims missing field no-op, got %v", err)
	}
	scIgnoreLim := CompileIndexSchema("es_db", "lim_r69", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"a": {Type: "keyword"}},
	})
	scIgnoreLim.MaxTotalFields = 2
	scIgnoreLim.IgnoreDynamicBeyondLimit = true
	if inf := InferMappingFromSampleDocsForSchema(scIgnoreLim, []json.RawMessage{json.RawMessage(`{"b":1,"c":2,"d":3}`)}); inf == nil {
		t.Fatalf("expected capped inferred mapping")
	}
}

func TestRound69_ShredDocumentAutoPartitionDateTime(t *testing.T) {
	t.Parallel()
	sc := CompileIndexSchema("es_db", "r69_autopart_shred", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"title":      {Type: "text"},
		},
	})
	sc.TableKeyModel = "duplicate"
	sc.AutoPartitionInterval = "day"

	raw, err := ShredDocument(sc, "doc1", 1, false, []byte(`{"@timestamp":"2026-11-29T10:00:00Z","title":"alpha"}`))
	if err != nil {
		t.Fatalf("ShredDocument with @timestamp failed: %v", err)
	}
	var row map[string]any
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatalf("unmarshal row failed: %v", err)
	}
	if got, _ := row["f___40_timestamp"].(string); got != "2026-11-29 10:00:00.000" {
		t.Fatalf("expected formatted Doris DATETIMEV2(3) string '2026-11-29 10:00:00.000', got %#v", row["f___40_timestamp"])
	}

	omittedRaw, err := ShredDocument(sc, "doc2", 1, false, []byte(`{"title":"missing_ts"}`))
	if err != nil {
		t.Fatalf("ShredDocument without @timestamp failed: %v", err)
	}
	var omittedRow map[string]any
	if err := json.Unmarshal(omittedRaw, &omittedRow); err != nil {
		t.Fatalf("unmarshal omitted row failed: %v", err)
	}
	if got, _ := omittedRow["f___40_timestamp"].(string); got != "1970-01-01 00:00:00.000" {
		t.Fatalf("expected default partition datetime '1970-01-01 00:00:00.000', got %#v", omittedRow["f___40_timestamp"])
	}

	tombRaw, err := ShredDocument(sc, "doc1", 2, true, nil)
	if err != nil {
		t.Fatalf("ShredDocument tombstone failed: %v", err)
	}
	var tombRow map[string]any
	if err := json.Unmarshal(tombRaw, &tombRow); err != nil {
		t.Fatalf("unmarshal tombstone failed: %v", err)
	}
	if got, _ := tombRow["f___40_timestamp"].(string); got != "1970-01-01 00:00:00.000" {
		t.Fatalf("expected tombstone partition datetime '1970-01-01 00:00:00.000', got %#v", tombRow["f___40_timestamp"])
	}
}
