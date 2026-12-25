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
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/saferegex"
)

func ensureNotNullFloatVectorFallback(s *IndexSchema, b FieldBinding, row map[string]any) {
	if s == nil || !s.VectorANNActive || b.NotIndexed || b.AutoDims || b.VectorDims <= 0 || b.ColumnName == "" || row == nil {
		return
	}
	if (s.LayoutFinalized || len(s.VectorANNColumns) > 0) && !s.VectorANNColumns[b.ColumnName] {
		return
	}
	if _, already := row[b.ColumnName]; already {
		return
	}
	elemType := strings.ToLower(strings.TrimSpace(b.VectorElementType))
	if elemType == "" || elemType == "float" {
		// Apache Doris ANN columns are NOT NULL and require exact `dim` array length;
		// supply a zero vector fallback on tombstones, null/empty values, or malformed skips.
		row[b.ColumnName] = make([]float32, b.VectorDims)
	}
}

func applyNotNullVectorFallbacks(s *IndexSchema, row map[string]any) {
	if s == nil || !s.VectorANNActive || row == nil {
		return
	}
	fieldsToVisit := s.OrderedFields
	if len(fieldsToVisit) == 0 && len(s.Fields) > 0 {
		for _, b := range s.Fields {
			fieldsToVisit = append(fieldsToVisit, b)
		}
	}
	for _, b := range fieldsToVisit {
		if b.Kind == StoragePromotedVector {
			ensureNotNullFloatVectorFallback(s, b, row)
		}
	}
}

func applyAutoPartitionDateTimeFormatting(s *IndexSchema, row map[string]any) {
	if s == nil || row == nil || strings.TrimSpace(s.AutoPartitionInterval) == "" {
		return
	}
	partInterval, partESField, partDorisCol, fromIndexedAt := resolveAutoPartitionSpec(s, DorisDDLOptions{})
	if partInterval == "" || fromIndexedAt || partDorisCol == "" {
		return
	}
	const defaultPartitionDT = "1970-01-01 00:00:00.000"
	partBinding, hasPartBinding := s.Fields[partESField]
	isNanos := hasPartBinding && strings.EqualFold(partBinding.ESType, "date_nanos")
	formatClampedPartitionDT := func(t time.Time) string {
		utc := t.UTC()
		if utc.Year() < 0 {
			return "0000-01-01 00:00:00.000"
		}
		if utc.Year() > 9999 {
			return "9999-12-31 23:59:59.999"
		}
		return fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d.%03d",
			utc.Year(), int(utc.Month()), utc.Day(), utc.Hour(), utc.Minute(), utc.Second(), utc.Nanosecond()/1_000_000)
	}
	formatUnixTime := func(n int64) string {
		if isNanos {
			return formatClampedPartitionDT(time.Unix(0, n))
		}
		return formatClampedPartitionDT(time.UnixMilli(n))
	}
	formatCandidate := func(cand any) (string, bool) {
		switch v := cand.(type) {
		case int64:
			return formatUnixTime(v), true
		case float64:
			return formatUnixTime(int64(v)), true
		case json.Number:
			if iv, err := v.Int64(); err == nil {
				return formatUnixTime(iv), true
			}
		case string:
			tsStr := strings.TrimSpace(v)
			if tsStr == "" {
				return "", false
			}
			if tParsed, err := time.Parse(time.RFC3339Nano, tsStr); err == nil {
				return formatClampedPartitionDT(tParsed), true
			}
			if iv, err := strconv.ParseInt(tsStr, 10, 64); err == nil {
				return formatUnixTime(iv), true
			}
			if hasPartBinding {
				if ms, ok := ParseESDateWithFormatToEpochMillis(tsStr, partBinding.Format, time.Now().UTC()); ok {
					return formatClampedPartitionDT(time.UnixMilli(ms)), true
				}
			}
		}
		return "", false
	}
	formatValue := func(val any) (string, bool) {
		switch arr := val.(type) {
		case []string:
			for _, elem := range arr {
				if dt, ok := formatCandidate(elem); ok {
					return dt, true
				}
			}
			return "", false
		case []any:
			for _, elem := range arr {
				if dt, ok := formatCandidate(elem); ok {
					return dt, true
				}
			}
			return "", false
		case []json.Number:
			for _, elem := range arr {
				if dt, ok := formatCandidate(elem); ok {
					return dt, true
				}
			}
			return "", false
		case []int64:
			for _, elem := range arr {
				if dt, ok := formatCandidate(elem); ok {
					return dt, true
				}
			}
			return "", false
		default:
			return formatCandidate(val)
		}
	}
	rawVal, exists := row[partDorisCol]
	if !exists || rawVal == nil {
		// If the partition ES field was upgraded to StoragePromotedArray (f__arr__*),
		// derive the physical partition DATETIMEV2 column from the first parsed element.
		if hasPartBinding && partBinding.Kind == StoragePromotedArray && partBinding.ColumnName != "" && partBinding.ColumnName != partDorisCol {
			if arrRaw, okArr := row[partBinding.ColumnName]; okArr && arrRaw != nil {
				if dt, ok := formatValue(arrRaw); ok {
					row[partDorisCol] = dt
					return
				}
			}
		}
		row[partDorisCol] = defaultPartitionDT
		return
	}
	if dt, ok := formatValue(rawVal); ok {
		row[partDorisCol] = dt
		return
	}
	row[partDorisCol] = defaultPartitionDT
}

// ShredDocument transforms an Elasticsearch document (`rawSource`) into a flat Doris Stream Load
// JSON row containing `_id`, `_version`, `__DORIS_DELETE_SIGN__`, verbatim `_source`, `_doc` (VARIANT),
// `_all_text`, promoted `f__*` columns, and `n__*` correlated + pre-filter nested array columns.
func ShredDocument(
	s *IndexSchema,
	id string,
	version int64,
	deleted bool,
	rawSource json.RawMessage,
) ([]byte, error) {
	return ShredDocumentWithOptions(s, id, version, deleted, rawSource, time.Time{}, "")
}

// ShredDocumentWithNow transforms an Elasticsearch document (`rawSource`) into a flat Doris Stream Load
// JSON row using an explicit `now` timestamp for date math expressions.
func ShredDocumentWithNow(
	s *IndexSchema,
	id string,
	version int64,
	deleted bool,
	rawSource json.RawMessage,
	now time.Time,
) ([]byte, error) {
	return ShredDocumentWithOptions(s, id, version, deleted, rawSource, now, "")
}

// ShredDocumentWithOptions transforms an Elasticsearch document (`rawSource`) into a flat Doris Stream Load
// JSON row using an explicit `now` timestamp and optional `_routing` value.
func ShredDocumentWithOptions(
	s *IndexSchema,
	id string,
	version int64,
	deleted bool,
	rawSource json.RawMessage,
	now time.Time,
	routing string,
) ([]byte, error) {
	if version <= 0 {
		version = 1
	}
	if deleted {
		tombstone := map[string]any{
			"_id":      id,
			"_version": version,
			"_source":  "{}",
			"_doc":     map[string]any{},
		}
		if routing != "" {
			tombstone["_routing"] = routing
		}
		if s == nil || !strings.EqualFold(strings.TrimSpace(s.TableKeyModel), "duplicate") {
			tombstone["__DORIS_DELETE_SIGN__"] = 1
		}
		applyNotNullVectorFallbacks(s, tombstone)
		applyAutoPartitionDateTimeFormatting(s, tombstone)
		return json.Marshal(tombstone)
	}

	if s == nil {
		s = &IndexSchema{}
	}
	trimmed := bytes.TrimSpace(rawSource)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}

	var parsedDoc map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&parsedDoc); err != nil || parsedDoc == nil {
		if err == nil {
			err = fmt.Errorf("expected JSON object")
		}
		return nil, fmt.Errorf("invalid document JSON for _id=%q: %w", id, err)
	}
	var origDocForSynthetic map[string]any
	isImplicitSynthMode := strings.EqualFold(s.IndexMode, "time_series") || strings.EqualFold(s.IndexMode, "logsdb")
	needsSyntheticSource := (s.SyntheticSource || isImplicitSynthMode) && !s.SourceDisabled() && !strings.EqualFold(s.SourceMode, "stored")
	prunedDynamic := false
	if err := validateDocumentNestingDepth(parsedDoc, 1, maxVariantNormalizeDepth); err != nil {
		return nil, err
	}
	if s.MaxDepth > 0 || s.MaxFieldNameLength > 0 {
		if err := validateDocumentLimits(parsedDoc, 1, s.MaxDepth, s.MaxFieldNameLength); err != nil {
			return nil, err
		}
	}
	if s.MaxNestedObjects > 0 && (len(s.NestedRootSpecs) > 0 || len(s.NestedRoots) > 0) {
		nestedPaths := make(map[string][]string, len(s.NestedRootSpecs)+len(s.NestedRoots))
		for _, nr := range s.NestedRootSpecs {
			nestedPaths[nr.Path] = nr.PathParts
		}
		for np := range s.NestedRoots {
			if _, exists := nestedPaths[np]; !exists {
				nestedPaths[np] = strings.Split(np, ".")
			}
		}
		totalNestedObjs := 0
		for _, parts := range nestedPaths {
			totalNestedObjs += len(extractNestedElementMapsWithSchemaAndIDs(s, parsedDoc, parts, "", ""))
		}
		if totalNestedObjs > s.MaxNestedObjects {
			return nil, esWireError(fmt.Sprintf("illegal_argument_exception: The number of nested documents has exceeded the allowed limit of [%d]. This limit can be set by changing the [index.mapping.nested_objects.limit] index level setting.", s.MaxNestedObjects))
		}
	}
	if needsSyntheticSource {
		origDocForSynthetic = cloneNestedMap(parsedDoc)
	}
	if s.RawMapping != nil && !s.IsRuntimeEvalSchema {
		var err error
		prunedDynamic, err = validateStrictDynamicObjectWithRuntime(parsedDoc, s.RawMapping.Properties, s.RawMapping.Runtime, s.RawMapping.Dynamic, s.RawMapping.Subobjects, "")
		if err != nil {
			return nil, err
		}
	}

	row := make(map[string]any, len(s.Fields)+len(s.NestedRoots)+8)
	row["_id"] = id
	row["_version"] = version
	if !strings.EqualFold(strings.TrimSpace(s.TableKeyModel), "duplicate") {
		row["__DORIS_DELETE_SIGN__"] = 0
	}
	if sizeB, hasSize := s.Fields["_size"]; hasSize && sizeB.ColumnName != "" {
		rawLen := len(rawSource)
		if rawLen == 0 {
			rawLen = len(trimmed)
		}
		row[sizeB.ColumnName] = int64(rawLen)
	}
	if s.SourceDisabled() {
		row["_source"] = ""
	} else if inc, exc := s.SourceIncludesExcludes(); len(inc) > 0 || len(exc) > 0 {
		row["_source"] = string(FilterSourceBytesIncludesExcludes(trimmed, inc, exc))
	} else {
		row["_source"] = string(trimmed)
	}

	getNow := func() time.Time {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		return now
	}

	if scriptMod, scriptErr := evaluateIndexTimeMappedScripts(s, trimmed, parsedDoc); scriptErr != nil {
		return nil, scriptErr
	} else if scriptMod {
		prunedDynamic = true
		if origDocForSynthetic != nil {
			_, _ = evaluateIndexTimeMappedScripts(s, trimmed, origDocForSynthetic)
		}
	}

	// Populate promoted scalar, multi-valued array, and nested pre-filter columns
	fieldsToVisit := s.OrderedFields
	if len(fieldsToVisit) == 0 && len(s.Fields) > 0 {
		for _, b := range s.Fields {
			fieldsToVisit = append(fieldsToVisit, b)
		}
	}
	var ignoredFields []string
	var ignoredSeen map[string]bool
	recordIgnored := func(fieldPath string) {
		base := strings.TrimSuffix(fieldPath, ".keyword")
		if base == "" {
			return
		}
		if ignoredSeen == nil {
			ignoredSeen = make(map[string]bool)
		}
		if !ignoredSeen[base] {
			ignoredSeen[base] = true
			ignoredFields = append(ignoredFields, base)
		}
	}
	type deferredDocMutation struct {
		path         []string
		deletePath   bool
		validLeafs   []any
		cleanBinding *FieldBinding
	}
	var deferredMutations []deferredDocMutation
	deferReplacePath := func(path []string, validLeafs []any) {
		deferredMutations = append(deferredMutations, deferredDocMutation{
			path:       path,
			deletePath: false,
			validLeafs: validLeafs,
		})
	}
	deferDeletePath := func(path []string) {
		deferredMutations = append(deferredMutations, deferredDocMutation{
			path:       path,
			deletePath: true,
		})
	}
	deferCleanNestedPath := func(path []string, b FieldBinding) {
		bc := b
		deferredMutations = append(deferredMutations, deferredDocMutation{
			path:         path,
			cleanBinding: &bc,
		})
	}
	type deferredGeoNullSubst struct {
		path    []string
		nullVal any
	}
	var deferredGeoNulls []deferredGeoNullSubst
	deferReplaceGeoNulls := func(path []string, nullVal any) {
		deferredGeoNulls = append(deferredGeoNulls, deferredGeoNullSubst{
			path:    path,
			nullVal: nullVal,
		})
	}
	if s != nil && len(s.Fields) > 0 {
		aliasFieldKeys := s.AliasFieldKeys
		if aliasFieldKeys == nil {
			aliasFieldKeys = make([]string, 0)
			for k, b := range s.Fields {
				if b.AliasTarget != "" && !b.IsPassthroughAlias && b.ESFieldPath != "" {
					aliasFieldKeys = append(aliasFieldKeys, k)
				}
			}
			sort.Strings(aliasFieldKeys)
		}
		if len(aliasFieldKeys) > 0 {
			for _, k := range aliasFieldKeys {
				b := s.Fields[k]
				if docHasExplicitFieldPath(parsedDoc, strings.Split(b.ESFieldPath, ".")) {
					return nil, fmt.Errorf("mapper_parsing_exception: Cannot write to a field alias [%s]", b.ESFieldPath)
				}
			}
		}
		flattenedFieldKeys := s.FlattenedFieldKeys
		if flattenedFieldKeys == nil {
			flattenedFieldKeys = make([]string, 0)
			for k, b := range s.Fields {
				if b.ESType == "flattened" && b.AliasTarget == "" && !b.EnabledFalse {
					flattenedFieldKeys = append(flattenedFieldKeys, k)
				}
			}
			sort.Strings(flattenedFieldKeys)
		}
		for _, k := range flattenedFieldKeys {
			b := s.withEffectiveDefaults(s.Fields[k])
			modified, err := validateAndNormalizeFlattenedFieldInDocWithSchema(parsedDoc, b.SourceJSONPath, b, recordIgnored, s)
			if err != nil {
				if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
					recordIgnored(b.ESFieldPath)
					if deletePathInMap(parsedDoc, b.SourceJSONPath) {
						prunedDynamic = true
					}
					continue
				}
				return nil, err
			}
			if modified {
				prunedDynamic = true
			}
		}
		sparseFieldKeys := s.SparseFieldKeys
		if sparseFieldKeys == nil {
			sparseFieldKeys = make([]string, 0)
			for k, b := range s.Fields {
				if (b.ESType == "sparse_vector" || b.ESType == "rank_features") && b.AliasTarget == "" && !b.EnabledFalse {
					sparseFieldKeys = append(sparseFieldKeys, k)
				}
			}
			sort.Strings(sparseFieldKeys)
		}
		for _, k := range sparseFieldKeys {
			b := s.withEffectiveDefaults(s.Fields[k])
			modified, err := validateAndNormalizeSparseVectorFieldInDoc(parsedDoc, b.SourceJSONPath, b)
			if err != nil {
				if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
					recordIgnored(b.ESFieldPath)
					if deletePathInMap(parsedDoc, b.SourceJSONPath) {
						prunedDynamic = true
					}
					continue
				}
				return nil, err
			}
			if modified {
				prunedDynamic = true
			}
		}
		histogramFieldKeys := s.histogramFieldKeys
		if histogramFieldKeys == nil {
			histogramFieldKeys = make([]string, 0)
			for k, b := range s.Fields {
				if b.ESType == "histogram" && b.AliasTarget == "" && !b.EnabledFalse {
					histogramFieldKeys = append(histogramFieldKeys, k)
				}
			}
			sort.Strings(histogramFieldKeys)
		}
		for _, k := range histogramFieldKeys {
			b := s.withEffectiveDefaults(s.Fields[k])
			modified, err := validateAndNormalizeHistogramFieldInDocWithIgnored(parsedDoc, b.SourceJSONPath, b, recordIgnored)
			if err != nil {
				if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
					recordIgnored(b.ESFieldPath)
					if deletePathInMap(parsedDoc, b.SourceJSONPath) {
						prunedDynamic = true
					}
					continue
				}
				return nil, err
			}
			if modified {
				prunedDynamic = true
			}
		}
	}

	for _, b := range fieldsToVisit {
		if b.ESFieldPath == "_size" || b.ESFieldPath == "_tsid" {
			continue
		}
		b = s.withEffectiveDefaults(b)
		if b.EnabledFalse {
			continue
		}
		if b.ESType == "aggregate_metric_double" {
			mod, err := shredAggregateMetricDoubleBinding(parsedDoc, b, row, recordIgnored)
			if err != nil {
				return nil, err
			}
			if mod {
				prunedDynamic = true
			}
			continue
		}
		if b.ESType == "rank_feature" && hasArrayValueAtPath(parsedDoc, b.SourceJSONPath) {
			if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
				recordIgnored(b.ESFieldPath)
				if isPrimaryFieldBinding(b) {
					deferDeletePath(b.SourceJSONPath)
				}
				continue
			}
			return nil, fmt.Errorf("mapper_parsing_exception: [rank_feature] field [%s] does not support arrays of values", b.ESFieldPath)
		}
		hasObjAtPath := false
		if isStrictLeafFieldWithoutSubprops(s, b) && hasObjectValueAtPath(parsedDoc, b.SourceJSONPath) {
			if !s.ES8Mode && !s.SyntheticSource && !isTypedNonStringBinding(b) && b.IgnoreMalformed != nil && *b.IgnoreMalformed {
				recordIgnored(b.ESFieldPath)
				hasObjAtPath = true
			} else {
				return nil, fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]", b.ESFieldPath, b.ESType)
			}
		}
		if b.ESType == "constant_keyword" {
			hasConst := b.HasConstantValue || b.ConstantValue != nil
			expectedStr := ""
			if hasConst && b.ConstantValue != nil {
				expectedStr = normalizeValueForBinding(fmt.Sprintf("%v", b.ConstantValue), b, s)
			}
			rawLeafs := extractRawLeafValuesWithNull(parsedDoc, b.SourceJSONPath, b.NullValue)
			var validLeafs []any
			hadMalformed := hasObjAtPath
			adoptedStr := ""
			hasAdopted := false
			for _, rv := range rawLeafs {
				if rv == nil {
					continue
				}
				sv := normalizeValueForBinding(fmt.Sprintf("%v", rv), b, s)
				if hasConst {
					if sv != expectedStr {
						if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
							recordIgnored(b.ESFieldPath)
							hadMalformed = true
							continue
						}
						return nil, fmt.Errorf("mapper_parsing_exception: [constant_keyword] field [%s] only accepts value [%s]", b.ESFieldPath, expectedStr)
					}
				} else {
					if !hasAdopted {
						adoptedStr = sv
						hasAdopted = true
					} else if sv != adoptedStr {
						if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
							recordIgnored(b.ESFieldPath)
							hadMalformed = true
							continue
						}
						return nil, fmt.Errorf("mapper_parsing_exception: [constant_keyword] field [%s] only accepts value [%s]", b.ESFieldPath, adoptedStr)
					}
				}
				validLeafs = append(validLeafs, rv)
			}
			storeStr := expectedStr
			if !hasConst {
				storeStr = adoptedStr
			}
			if b.Kind == StorageNestedSubfield {
				if (hasConst || hasAdopted) && (!hadMalformed || len(validLeafs) > 0) {
					if len(extractNestedElementMapsWithSchemaAndIDs(s, parsedDoc, strings.Split(b.NestedPath, "."), "", "")) > 0 {
						row[b.ColumnName] = []string{storeStr}
					}
				}
			} else if len(validLeafs) > 0 {
				if b.Kind == StoragePromotedArray {
					row[b.ColumnName] = []string{storeStr}
				} else if b.ColumnName != "" {
					row[b.ColumnName] = storeStr
				}
			}
			if hadMalformed && isPrimaryFieldBinding(b) {
				if len(validLeafs) > 0 {
					if b.Kind == StorageNestedSubfield {
						deferCleanNestedPath(b.SourceJSONPath, b)
					} else {
						deferReplacePath(b.SourceJSONPath, validLeafs)
					}
				} else {
					deferDeletePath(b.SourceJSONPath)
				}
			}
			continue
		}
		switch b.Kind {
		case StoragePromotedScalar:
			if IsTextLikeESType(b.ESType) && b.DorisType == DorisString {
				var val any
				var strs []string
				if b.ESType == "completion" {
					var compErr error
					strs, compErr = validateCompletionValueWithContexts(parsedDoc, parsedDoc, b.SourceJSONPath, b.LowercaseNormalizer, b.NullValue, b)
					if compErr != nil {
						if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
							recordIgnored(b.ESFieldPath)
							if isPrimaryFieldBinding(b) {
								deferDeletePath(b.SourceJSONPath)
							}
							continue
						}
						return nil, compErr
					}
				} else {
					strs = extractStringSliceValuesWithNullForBinding(parsedDoc, b.SourceJSONPath, b, s)
				}
				if b.IgnoreAbove > 0 && len(strs) > 0 {
					filtered := strs[:0]
					for _, sv := range strs {
						if utf8.RuneCountInString(sv) <= b.IgnoreAbove {
							filtered = append(filtered, sv)
						} else if isPrimaryFieldBinding(b) {
							recordIgnored(b.ESFieldPath)
						}
					}
					strs = filtered
				}
				if len(strs) >= 1 {
					val = strings.Join(strs, " ")
				}
				if val == nil && b.NullValue != nil && hasExplicitNullAtPath(parsedDoc, b.SourceJSONPath) {
					nullStr := fmt.Sprintf("%v", b.NullValue)
					if b.IgnoreAbove <= 0 || utf8.RuneCountInString(nullStr) <= b.IgnoreAbove {
						val = b.NullValue
					}
				}
				if val != nil {
					if coerced := coerceScalarBindingForDorisWithSchema(s, val, b, getNow()); coerced != nil {
						row[b.ColumnName] = coerced
					}
				}
				if hasObjAtPath && isPrimaryFieldBinding(b) {
					if len(strs) > 0 {
						validLeafs := make([]any, 0, len(strs))
						for _, sv := range strs {
							validLeafs = append(validLeafs, sv)
						}
						deferReplacePath(b.SourceJSONPath, validLeafs)
					} else {
						deferDeletePath(b.SourceJSONPath)
					}
				}
				continue
			}
			var rawLeafs []any
			switch b.ESType {
			case "geo_point":
				rawLeafs = extractGeoPointCandidatesWithNull(parsedDoc, b.SourceJSONPath, b.NullValue)
			case "token_count":
				rawLeafs = extractRawLeafValuesWithNull(parsedDoc, b.SourceJSONPath, b.NullValue)
			default:
				rawLeafs = extractRawLeafValuesWithNull(parsedDoc, b.SourceJSONPath, nil)
				if len(rawLeafs) == 0 && b.NullValue != nil {
					rawLeafs = extractRawLeafValuesWithNull(parsedDoc, b.SourceJSONPath, b.NullValue)
				}
			}
			if len(rawLeafs) == 0 && b.NullValue != nil && hasExplicitNullAtPath(parsedDoc, b.SourceJSONPath) {
				rawLeafs = []any{b.NullValue}
			}
			if b.ESType == "token_count" && (len(rawLeafs) > 0 || hasObjAtPath) {
				var totalTokens int64
				var validLeafs []any
				hasTokenVal := false
				hadMalformed := hasObjAtPath
				for _, rv := range rawLeafs {
					if rv == nil {
						continue
					}
					if sv, isStr := rv.(string); isStr {
						totalTokens += countTokensForBinding(sv, b)
						hasTokenVal = true
						validLeafs = append(validLeafs, rv)
					} else if coerced := coerceScalarBindingForDorisWithSchema(s, rv, b, getNow()); coerced != nil {
						switch iv := coerced.(type) {
						case int64:
							totalTokens += iv
							hasTokenVal = true
							validLeafs = append(validLeafs, rv)
						case int:
							totalTokens += int64(iv)
							hasTokenVal = true
							validLeafs = append(validLeafs, rv)
						}
					} else if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
						recordIgnored(b.ESFieldPath)
						hadMalformed = true
					} else {
						return nil, fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]", b.ESFieldPath, b.ESType)
					}
				}
				if hasTokenVal {
					row[b.ColumnName] = totalTokens
				}
				if hadMalformed && isPrimaryFieldBinding(b) {
					if len(validLeafs) > 0 {
						deferReplacePath(b.SourceJSONPath, validLeafs)
					} else {
						deferDeletePath(b.SourceJSONPath)
					}
				}
				continue
			}
			if len(rawLeafs) > 0 || b.ESType == "geo_point" || hasObjAtPath {
				if b.ESType == "geo_point" && strings.EqualFold(strings.TrimSpace(b.TimeSeriesMetric), "position") && len(rawLeafs) > 1 {
					return nil, fmt.Errorf("mapper_parsing_exception: failed to parse: field type for [%s] does not accept more than single value", b.ESFieldPath)
				}
				if b.ESType == "geo_point" && b.NullValue != nil && isPrimaryFieldBinding(b) && hasExplicitNullAtPath(parsedDoc, b.SourceJSONPath) {
					deferReplaceGeoNulls(b.SourceJSONPath, b.NullValue)
				}
				var firstVal any
				var validLeafs []any
				hadMalformed := hasObjAtPath
				for _, rv := range rawLeafs {
					if rv == nil {
						continue
					}
					if b.IgnoreAbove > 0 {
						str, ok := rv.(string)
						if !ok && (b.ESType == "keyword" || b.ESType == "constant_keyword" || b.ESType == "wildcard" || b.DorisType == DorisVarchar) {
							str = fmt.Sprintf("%v", rv)
							ok = true
						}
						if ok {
							str = normalizeValueForBinding(str, b, s)
							if utf8.RuneCountInString(str) > b.IgnoreAbove {
								if isPrimaryFieldBinding(b) {
									recordIgnored(b.ESFieldPath)
								}
								continue
							}
						}
					}
					if strVal, isStr := rv.(string); isStr && strings.TrimSpace(strVal) == "" && b.ESType != "token_count" && b.ESType != "murmur3" && b.ESType != "rank_feature" && b.ESType != "ip" && (b.Coerce == nil || *b.Coerce) && (b.ESType == "geo_point" || (b.DorisType != DorisString && b.DorisType != DorisVarchar)) {
						if b.NullValue != nil {
							rv = b.NullValue
						} else {
							continue
						}
					}
					coerced := coerceScalarBindingForDorisWithSchema(s, rv, b, getNow())
					if coerced == nil {
						if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
							recordIgnored(b.ESFieldPath)
							hadMalformed = true
							continue
						}
						if dnErr := diagnoseDateNanosOutOfRangeError(rv, b); dnErr != nil {
							return nil, dnErr
						}
						return nil, fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]", b.ESFieldPath, b.ESType)
					}
					validLeafs = append(validLeafs, rv)
					if firstVal == nil {
						firstVal = coerced
					}
				}
				if firstVal == nil && b.NullValue != nil && hasExplicitNullAtPath(parsedDoc, b.SourceJSONPath) {
					nvAllowed := true
					if b.IgnoreAbove > 0 {
						str, ok := b.NullValue.(string)
						if !ok && (b.ESType == "keyword" || b.ESType == "constant_keyword" || b.ESType == "wildcard" || b.DorisType == DorisVarchar) {
							str = fmt.Sprintf("%v", b.NullValue)
							ok = true
						}
						if ok {
							str = normalizeValueForBinding(str, b, s)
							if utf8.RuneCountInString(str) > b.IgnoreAbove {
								nvAllowed = false
							}
						}
					}
					if nvAllowed {
						firstVal = coerceScalarBindingForDorisWithSchema(s, b.NullValue, b, getNow())
					}
				}
				if firstVal != nil {
					row[b.ColumnName] = firstVal
					if hadMalformed && isPrimaryFieldBinding(b) {
						deferReplacePath(b.SourceJSONPath, validLeafs)
					}
				} else if hadMalformed && isPrimaryFieldBinding(b) {
					deferDeletePath(b.SourceJSONPath)
				}
				continue
			}
			val := extractScalarValue(parsedDoc, b.SourceJSONPath)
			if b.IgnoreAbove > 0 && val != nil {
				str, ok := val.(string)
				if !ok && (b.ESType == "keyword" || b.ESType == "constant_keyword" || b.ESType == "wildcard" || b.DorisType == DorisVarchar) {
					str = fmt.Sprintf("%v", val)
					ok = true
				}
				if ok {
					str = normalizeValueForBinding(str, b, s)
					if utf8.RuneCountInString(str) > b.IgnoreAbove {
						if isPrimaryFieldBinding(b) {
							recordIgnored(b.ESFieldPath)
						}
						val = nil
					}
				}
			}
			if val != nil {
				if strVal, isStr := val.(string); isStr && strings.TrimSpace(strVal) == "" && b.ESType != "token_count" && b.ESType != "murmur3" && b.ESType != "rank_feature" && b.ESType != "ip" && (b.Coerce == nil || *b.Coerce) && (b.ESType == "geo_point" || (b.DorisType != DorisString && b.DorisType != DorisVarchar)) {
					if b.NullValue != nil {
						val = coerceScalarBindingForDorisWithSchema(s, b.NullValue, b, getNow())
					} else {
						val = nil
					}
				} else {
					coerced := coerceScalarBindingForDorisWithSchema(s, val, b, getNow())
					if coerced == nil {
						if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
							recordIgnored(b.ESFieldPath)
							if isPrimaryFieldBinding(b) {
								deferDeletePath(b.SourceJSONPath)
							}
						} else {
							if dnErr := diagnoseDateNanosOutOfRangeError(val, b); dnErr != nil {
								return nil, dnErr
							}
							return nil, fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]", b.ESFieldPath, b.ESType)
						}
					}
					val = coerced
				}
			}
			if val != nil {
				row[b.ColumnName] = val
			}
		case StoragePromotedArray, StorageNestedSubfield:
			if b.Kind == StorageNestedSubfield && (b.ESType == "dense_vector" || b.ESType == "knn_vector") {
				var rootParts []string
				if b.NestedPath != "" {
					rootParts = strings.Split(b.NestedPath, ".")
				}
				rawElems := extractNestedElementMapsWithSchemaAndIDs(s, parsedDoc, rootParts, "", "")
				curB := s.Fields[b.ESFieldPath]
				docLockedDims := curB.VectorDims
				for _, elem := range rawElems {
					checkB := curB
					if docLockedDims > 0 {
						checkB.VectorDims = docLockedDims
						checkB.AutoDims = false
					}
					vec, present, vecErr := extractAndValidateTypedVectorValuesWithMode(elem.m, b.RelativeJSONPath, checkB, s.ES8Mode)
					if present {
						if vecErr != nil {
							if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
								recordIgnored(b.ESFieldPath)
								continue
							}
							return nil, vecErr
						}
						if curB.AutoDims && docLockedDims == 0 && len(vec) > 0 {
							if lockErr := validateAutoDimsVectorBinding(curB, len(vec)); lockErr != nil {
								return nil, lockErr
							}
							docLockedDims = len(vec)
						}
						if len(vec) > 0 {
							writeNormalizedVectorIntoNestedMap(elem.m, b.RelativeJSONPath, vec)
							prunedDynamic = true
						}
					}
				}
				continue
			}
			if b.IsVirtualSAYTSubfield {
				var rawStrs []string
				if b.Kind == StorageNestedSubfield && b.NestedPath != "" {
					rawElems := extractNestedElementMapsWithSchemaAndIDs(s, parsedDoc, strings.Split(b.NestedPath, "."), "", "")
					for _, elem := range rawElems {
						rawStrs = append(rawStrs, extractStringSliceValuesWithNull(elem.m, b.RelativeJSONPath, false, nil)...)
					}
				} else {
					rawStrs = extractStringSliceValuesWithNull(parsedDoc, b.SourceJSONPath, false, nil)
				}
				if len(rawStrs) > 0 {
					g2, g3, g4, pfx := TokenizeSearchAsYouTypeSubfields(rawStrs, b.Analyzer, b.MaxShingleSize)
					var picked []string
					switch {
					case strings.HasSuffix(b.ESFieldPath, "._2gram"):
						picked = g2
					case strings.HasSuffix(b.ESFieldPath, "._3gram"):
						picked = g3
					case strings.HasSuffix(b.ESFieldPath, "._4gram"):
						picked = g4
					case strings.HasSuffix(b.ESFieldPath, "._index_prefix"):
						picked = pfx
					}
					if len(picked) > 0 {
						row[b.ColumnName] = picked
					}
				}
				continue
			}
			if isTypedNonStringBinding(b) {
				var rawLeafs []any
				if b.ESType == "geo_point" {
					rawLeafs = extractGeoPointCandidatesWithNull(parsedDoc, b.SourceJSONPath, b.NullValue)
					if strings.EqualFold(strings.TrimSpace(b.TimeSeriesMetric), "position") && len(rawLeafs) > 1 {
						return nil, fmt.Errorf("mapper_parsing_exception: failed to parse: field type for [%s] does not accept more than single value", b.ESFieldPath)
					}
					if b.NullValue != nil && b.Kind != StorageNestedSubfield && isPrimaryFieldBinding(b) && hasExplicitNullAtPath(parsedDoc, b.SourceJSONPath) {
						deferReplaceGeoNulls(b.SourceJSONPath, b.NullValue)
					}
				} else {
					rawLeafs = extractRawLeafValuesWithNull(parsedDoc, b.SourceJSONPath, b.NullValue)
				}
				isLargeIntArr := b.Kind == StoragePromotedArray && (b.DorisType == DorisLargeInt || b.DorisType == DorisLargeIntArray)
				var vals []string
				var numVals []json.Number
				var validLeafs []any
				hadMalformed := hasObjAtPath
				for _, rv := range rawLeafs {
					if rv == nil {
						continue
					}
					if strVal, isStr := rv.(string); isStr && strings.TrimSpace(strVal) == "" && b.ESType != "token_count" && b.ESType != "murmur3" && b.ESType != "version" && b.ESType != "rank_feature" && b.ESType != "ip" && (b.Coerce == nil || *b.Coerce) {
						if b.NullValue != nil {
							rv = b.NullValue
						} else {
							continue
						}
					}
					coerced := coerceScalarBindingForDorisWithSchema(s, rv, b, getNow())
					if coerced == nil {
						if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
							recordIgnored(b.ESFieldPath)
							hadMalformed = true
							continue
						}
						if dnErr := diagnoseDateNanosOutOfRangeError(rv, b); dnErr != nil {
							return nil, dnErr
						}
						return nil, fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]", b.ESFieldPath, b.ESType)
					}
					validLeafs = append(validLeafs, rv)
					if isLargeIntArr {
						if b.ESType == "unsigned_long" {
							if u, okU := parseExactUint64(rv); okU && u > uint64(math.MaxInt64) {
								numVals = append(numVals, json.Number(strconv.FormatUint(u, 10)))
								continue
							}
						}
						numVals = append(numVals, json.Number(formatCoercedArrayElement(coerced)))
						continue
					}
					if b.ESType == "unsigned_long" {
						if u, okU := parseExactUint64(rv); okU && u > uint64(math.MaxInt64) {
							vals = append(vals, strconv.FormatUint(u, 10))
							continue
						}
					}
					vals = append(vals, formatCoercedArrayElement(coerced))
				}
				if isLargeIntArr && len(numVals) > 0 {
					row[b.ColumnName] = numVals
					if hadMalformed && isPrimaryFieldBinding(b) {
						if b.Kind == StorageNestedSubfield {
							deferCleanNestedPath(b.SourceJSONPath, b)
						} else {
							deferReplacePath(b.SourceJSONPath, validLeafs)
						}
					}
				} else if len(vals) > 0 {
					row[b.ColumnName] = vals
					if hadMalformed && isPrimaryFieldBinding(b) {
						if b.Kind == StorageNestedSubfield {
							deferCleanNestedPath(b.SourceJSONPath, b)
						} else {
							deferReplacePath(b.SourceJSONPath, validLeafs)
						}
					}
				} else if hadMalformed && isPrimaryFieldBinding(b) {
					deferDeletePath(b.SourceJSONPath)
				}
				continue
			}
			var vals []string
			if b.ESType == "completion" {
				var compErr error
				vals, compErr = validateCompletionValueWithContexts(parsedDoc, parsedDoc, b.SourceJSONPath, b.LowercaseNormalizer, b.NullValue, b)
				if compErr != nil {
					if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
						recordIgnored(b.ESFieldPath)
						if isPrimaryFieldBinding(b) {
							deferDeletePath(b.SourceJSONPath)
						}
						continue
					}
					return nil, compErr
				}
			} else {
				vals = extractStringSliceValuesWithNullForBinding(parsedDoc, b.SourceJSONPath, b, s)
			}
			if b.IgnoreAbove > 0 && len(vals) > 0 {
				filtered := vals[:0]
				for _, v := range vals {
					if utf8.RuneCountInString(v) <= b.IgnoreAbove {
						filtered = append(filtered, v)
					} else if isPrimaryFieldBinding(b) {
						recordIgnored(b.ESFieldPath)
					}
				}
				vals = filtered
			}
			if len(vals) > 0 {
				row[b.ColumnName] = vals
			}
			if hasObjAtPath && isPrimaryFieldBinding(b) {
				if len(vals) > 0 {
					if b.Kind == StorageNestedSubfield {
						deferCleanNestedPath(b.SourceJSONPath, b)
					} else {
						validLeafs := make([]any, 0, len(vals))
						for _, sv := range vals {
							validLeafs = append(validLeafs, sv)
						}
						deferReplacePath(b.SourceJSONPath, validLeafs)
					}
				} else {
					deferDeletePath(b.SourceJSONPath)
				}
			}
		case StoragePromotedVector:
			curVecB := b
			if latestB, okLatest := s.Fields[b.ESFieldPath]; okLatest {
				curVecB = s.withEffectiveDefaults(latestB)
			}
			vec, present, vecErr := extractAndValidateTypedVectorValuesWithMode(parsedDoc, curVecB.SourceJSONPath, curVecB, s.ES8Mode)
			if present {
				if vecErr != nil {
					if curVecB.IgnoreMalformed != nil && *curVecB.IgnoreMalformed {
						recordIgnored(curVecB.ESFieldPath)
						if isPrimaryFieldBinding(curVecB) {
							deferDeletePath(curVecB.SourceJSONPath)
						}
						ensureNotNullFloatVectorFallback(s, curVecB, row)
						continue
					}
					return nil, vecErr
				}
				if curVecB.AutoDims && curVecB.VectorDims == 0 && len(vec) > 0 {
					if lockErr := validateAutoDimsVectorBinding(curVecB, len(vec)); lockErr != nil {
						return nil, lockErr
					}
				}
				if len(vec) > 0 {
					elemType := strings.ToLower(strings.TrimSpace(curVecB.VectorElementType))
					isFloatVec := elemType == "" || elemType == "float"
					metric := strings.ToLower(strings.TrimSpace(curVecB.VectorMetric))
					if metric == "" {
						metric = "cosine"
					}
					if isFloatVec && s.VectorANNActive && s.VectorNormalizeCosine && metric == "cosine" {
						vec = normalizeVectorL2F64(vec)
					}
					row[curVecB.ColumnName] = vec
				}
			}
			ensureNotNullFloatVectorFallback(s, curVecB, row)
		}
	}

	if s != nil && len(s.Fields) > 0 {
		rangeFieldKeys := s.rangeFieldKeys
		if rangeFieldKeys == nil {
			rangeFieldKeys = make([]string, 0)
			for k, b := range s.Fields {
				if IsRangeFieldType(b.ESType) && b.AliasTarget == "" && !b.EnabledFalse {
					rangeFieldKeys = append(rangeFieldKeys, k)
				}
			}
			sort.Strings(rangeFieldKeys)
		}
		for _, k := range rangeFieldKeys {
			b := s.withEffectiveDefaults(s.Fields[k])
			modified, err := validateAndNormalizeRangeFieldInDoc(parsedDoc, b.SourceJSONPath, b, getNow)
			if err != nil {
				if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
					recordIgnored(b.ESFieldPath)
					if deletePathInMap(parsedDoc, b.SourceJSONPath) {
						prunedDynamic = true
					}
					continue
				}
				return nil, err
			}
			if modified {
				prunedDynamic = true
			}
		}
	}

	// Propagate `copy_to` field values to target bindings (supporting transitive A -> B -> C chains).
	// Fast-skip allocations whenever precomputed flags confirm no field declares `copy_to`.
	if !s.hasPrecomputedFlags || s.HasCopyTo {
		copyToFields := fieldsToVisit
		if s != nil && len(s.Fields) > 0 {
			var extraCopyToKeys []string
			if s.extraCopyToKeys != nil && len(s.OrderedFields) > 0 {
				extraCopyToKeys = s.extraCopyToKeys
			} else {
				visitedPaths := make(map[string]bool, len(fieldsToVisit))
				for _, b := range fieldsToVisit {
					visitedPaths[b.ESFieldPath] = true
				}
				for k, b := range s.Fields {
					if !visitedPaths[k] && b.AliasTarget == "" && !b.EnabledFalse && len(b.CopyTo) > 0 {
						extraCopyToKeys = append(extraCopyToKeys, k)
					}
				}
				if len(extraCopyToKeys) > 0 {
					sort.Strings(extraCopyToKeys)
				}
			}
			if len(extraCopyToKeys) > 0 {
				copyToFields = make([]FieldBinding, 0, len(fieldsToVisit)+len(extraCopyToKeys))
				copyToFields = append(copyToFields, fieldsToVisit...)
				for _, k := range extraCopyToKeys {
					copyToFields = append(copyToFields, s.Fields[k])
				}
			}
		}
		copiedRawVals := make(map[string][]any)
		for _, b := range copyToFields {
			if len(b.CopyTo) > 0 {
				basePath := strings.TrimSuffix(b.ESFieldPath, ".keyword")
				srcDot := strings.Join(b.SourceJSONPath, ".")
				if ignoredSeen[b.ESFieldPath] || ignoredSeen[basePath] || (srcDot != "" && ignoredSeen[srcDot]) {
					continue
				}
				var vals []any
				if b.ESType == "flattened" {
					vals = extractFlattenedLeafValues(parsedDoc, b.SourceJSONPath)
				} else {
					vals = extractRawLeafValuesWithNull(parsedDoc, b.SourceJSONPath, b.NullValue)
				}
				if b.IgnoreAbove > 0 && len(vals) > 0 {
					filtered := make([]any, 0, len(vals))
					for _, v := range vals {
						if utf8.RuneCountInString(fmt.Sprintf("%v", v)) <= b.IgnoreAbove {
							filtered = append(filtered, v)
						}
					}
					vals = filtered
				}
				if len(vals) > 0 {
					copiedRawVals[b.ESFieldPath] = append(copiedRawVals[b.ESFieldPath], vals...)
				}
			}
		}
		forwardedCount := make(map[string]int)
		for pass := 0; pass < 4; pass++ {
			progressed := false
			for _, b := range copyToFields {
				if len(b.CopyTo) == 0 {
					continue
				}
				allSrc := copiedRawVals[b.ESFieldPath]
				if len(allSrc) == 0 {
					continue
				}
				for _, targetField := range b.CopyTo {
					if targetField == b.ESFieldPath {
						continue
					}
					edgeKey := b.ESFieldPath + "\x00" + targetField
					already := forwardedCount[edgeKey]
					if already >= len(allSrc) {
						continue
					}
					srcVals := allSrc[already:]
					forwardedCount[edgeKey] = len(allSrc)
					progressed = true

					tb, ok := s.Fields[targetField]
					if !ok && b.NestedPath != "" {
						if rtb, rOK := s.Fields[b.NestedPath+"."+targetField]; rOK {
							targetField = b.NestedPath + "." + targetField
							tb = rtb
							ok = true
						}
					}
					if ok && tb.AliasTarget != "" {
						if resolvedTB, rOK := s.Fields[tb.AliasTarget]; rOK {
							targetField = tb.AliasTarget
							tb = resolvedTB
						}
					}
					if ok {
						tb = s.withEffectiveDefaults(tb)
					}
					if ok && tb.EnabledFalse {
						continue
					}
					chainSrcVals := srcVals
					if ok && tb.IgnoreAbove > 0 {
						chainSrcVals = make([]any, 0, len(srcVals))
						for _, rv := range srcVals {
							if utf8.RuneCountInString(fmt.Sprintf("%v", rv)) <= tb.IgnoreAbove {
								chainSrcVals = append(chainSrcVals, rv)
							}
						}
					}
					if len(chainSrcVals) > 0 {
						copiedRawVals[targetField] = append(copiedRawVals[targetField], chainSrcVals...)
					}
					if !ok {
						continue
					}
					srcStrs := make([]string, 0, len(srcVals))
					for _, rv := range srcVals {
						srcStrs = append(srcStrs, fmt.Sprintf("%v", rv))
					}
					switch tb.Kind {
					case StoragePromotedScalar:
						if isTypedNonStringBinding(tb) {
							for _, rv := range srcVals {
								if rv == nil {
									continue
								}
								if tb.IgnoreAbove > 0 && utf8.RuneCountInString(fmt.Sprintf("%v", rv)) > tb.IgnoreAbove {
									continue
								}
								if strVal, isStr := rv.(string); isStr && strings.TrimSpace(strVal) == "" && tb.ESType != "version" && (tb.Coerce == nil || *tb.Coerce) {
									continue
								}
								coerced := coerceScalarBindingForDorisWithSchema(s, rv, tb, getNow())
								if coerced == nil {
									if tb.IgnoreMalformed != nil && *tb.IgnoreMalformed {
										recordIgnored(targetField)
										continue
									}
									return nil, fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]", targetField, tb.ESType)
								}
								if existing, exists := row[tb.ColumnName]; !exists || existing == nil {
									row[tb.ColumnName] = coerced
								}
							}
						} else {
							filteredSrc := srcStrs
							if tb.IgnoreAbove > 0 {
								filteredSrc = make([]string, 0, len(srcStrs))
								for _, sv := range srcStrs {
									if utf8.RuneCountInString(sv) <= tb.IgnoreAbove {
										filteredSrc = append(filteredSrc, sv)
									}
								}
							}
							if len(filteredSrc) > 0 {
								joined := strings.Join(filteredSrc, " ")
								coerced := coerceScalarBindingForDorisWithSchema(s, joined, tb, getNow())
								if coerced != nil {
									if existing, exists := row[tb.ColumnName]; exists && existing != nil {
										if tb.DorisType == DorisString || tb.DorisType == DorisVarchar {
											row[tb.ColumnName] = fmt.Sprintf("%v %v", existing, coerced)
										}
									} else {
										row[tb.ColumnName] = coerced
									}
								}
							}
						}
						if tb.KeywordCompanion != "" {
							kwB, hasKw := s.Fields[targetField+".keyword"]
							if hasKw {
								kwB = s.withEffectiveDefaults(kwB)
							}
							if hasKw && kwB.Kind == StoragePromotedArray {
								var curKw []string
								if existing, ok := row[tb.KeywordCompanion].([]string); ok {
									curKw = append(curKw, existing...)
								}
								for _, sv := range srcStrs {
									if kwB.NormalizerName != "" || kwB.LowercaseNormalizer {
										sv = normalizeValueForBinding(sv, kwB, s)
									} else if tb.KeywordNormalizer {
										sv = strings.ToLower(sv)
									}
									if kwB.IgnoreAbove > 0 && utf8.RuneCountInString(sv) > kwB.IgnoreAbove {
										continue
									}
									curKw = append(curKw, sv)
								}
								if len(curKw) > 0 {
									row[tb.KeywordCompanion] = curKw
								}
							} else {
								var filteredKw []string
								for _, sv := range srcStrs {
									if hasKw && (kwB.NormalizerName != "" || kwB.LowercaseNormalizer) {
										sv = normalizeValueForBinding(sv, kwB, s)
									} else if tb.KeywordNormalizer {
										sv = strings.ToLower(sv)
									}
									if hasKw && kwB.IgnoreAbove > 0 && utf8.RuneCountInString(sv) > kwB.IgnoreAbove {
										continue
									}
									filteredKw = append(filteredKw, sv)
								}
								if len(filteredKw) > 0 {
									kwVal := strings.Join(filteredKw, " ")
									if existing, exists := row[tb.KeywordCompanion]; exists && existing != nil {
										row[tb.KeywordCompanion] = fmt.Sprintf("%v %s", existing, kwVal)
									} else {
										row[tb.KeywordCompanion] = kwVal
									}
								}
							}
						}
						if err := propagateCopyToCustomMultiFields(s, row, targetField, srcVals, getNow, recordIgnored); err != nil {
							return nil, err
						}
					case StoragePromotedArray, StorageNestedSubfield:
						isLargeIntArr := tb.Kind == StoragePromotedArray && (tb.DorisType == DorisLargeInt || tb.DorisType == DorisLargeIntArray)
						var cur []string
						var curNums []json.Number
						if isLargeIntArr {
							if existing, ok := row[tb.ColumnName].([]json.Number); ok {
								curNums = append(curNums, existing...)
							}
						} else {
							if existing, ok := row[tb.ColumnName].([]string); ok {
								cur = append(cur, existing...)
							}
						}
						for _, rv := range srcVals {
							sv := fmt.Sprintf("%v", rv)
							if tb.IgnoreAbove > 0 && utf8.RuneCountInString(sv) > tb.IgnoreAbove {
								continue
							}
							if isTypedNonStringBinding(tb) {
								if strVal, isStr := rv.(string); isStr && strings.TrimSpace(strVal) == "" && tb.ESType != "version" && (tb.Coerce == nil || *tb.Coerce) {
									continue
								}
								coerced := coerceScalarBindingForDorisWithSchema(s, rv, tb, getNow())
								if coerced == nil {
									if tb.IgnoreMalformed != nil && *tb.IgnoreMalformed {
										recordIgnored(targetField)
										continue
									}
									return nil, fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]", targetField, tb.ESType)
								}
								if isLargeIntArr {
									if tb.ESType == "unsigned_long" {
										if u, okU := parseExactUint64(rv); okU && u > uint64(math.MaxInt64) {
											curNums = append(curNums, json.Number(strconv.FormatUint(u, 10)))
											continue
										}
									}
									curNums = append(curNums, json.Number(formatCoercedArrayElement(coerced)))
									continue
								}
								if tb.ESType == "unsigned_long" {
									if u, okU := parseExactUint64(rv); okU && u > uint64(math.MaxInt64) {
										cur = append(cur, strconv.FormatUint(u, 10))
										continue
									}
								}
								sv = formatCoercedArrayElement(coerced)
							} else if tb.NormalizerName != "" || tb.LowercaseNormalizer {
								sv = normalizeValueForBinding(sv, tb, s)
							}
							if isLargeIntArr {
								curNums = append(curNums, json.Number(sv))
							} else {
								cur = append(cur, sv)
							}
						}
						if isLargeIntArr && len(curNums) > 0 {
							row[tb.ColumnName] = curNums
						} else if len(cur) > 0 {
							row[tb.ColumnName] = cur
						}
						if tb.KeywordCompanion != "" {
							kwB, hasKw := s.Fields[targetField+".keyword"]
							if hasKw {
								kwB = s.withEffectiveDefaults(kwB)
							}
							var curKw []string
							if existing, ok := row[tb.KeywordCompanion].([]string); ok {
								curKw = append(curKw, existing...)
							}
							for _, sv := range srcStrs {
								if hasKw && (kwB.NormalizerName != "" || kwB.LowercaseNormalizer) {
									sv = normalizeValueForBinding(sv, kwB, s)
								} else if tb.KeywordNormalizer {
									sv = strings.ToLower(sv)
								}
								if kwB.IgnoreAbove > 0 && utf8.RuneCountInString(sv) > kwB.IgnoreAbove {
									continue
								}
								curKw = append(curKw, sv)
							}
							if len(curKw) > 0 {
								row[tb.KeywordCompanion] = curKw
							}
						}
						if err := propagateCopyToCustomMultiFields(s, row, targetField, srcVals, getNow, recordIgnored); err != nil {
							return nil, err
						}
					}
				}
			}
			if !progressed {
				break
			}
		}
	}

	// Populate correlated nested JSON element arrays (`n__<nested_path>`)
	if len(s.NestedRootSpecs) > 0 {
		for _, nr := range s.NestedRootSpecs {
			rawElements := extractNestedElementMapsWithSchemaAndIDs(s, parsedDoc, nr.PathParts, "", "")
			if len(rawElements) > 0 {
				serializedElems := make([]string, 0, len(rawElements))
				for _, elem := range rawElements {
					normMap := normalizeNestedElementForStorage(s, nr.Path, nr.PathParts, elem.m, getNow)
					if normMap != nil {
						normMap["_nested_id"] = elem.nestedID
						if elem.parentID != "" {
							normMap["_parent_id"] = elem.parentID
						}
					}
					encoded, err := json.Marshal(normMap)
					if err == nil {
						serializedElems = append(serializedElems, string(encoded))
					}
				}
				row[nr.ColumnName] = serializedElems
			}
		}
	} else {
		for nestedPath, corrCol := range s.NestedRoots {
			pathParts := strings.Split(nestedPath, ".")
			rawElements := extractNestedElementMapsWithSchemaAndIDs(s, parsedDoc, pathParts, "", "")
			if len(rawElements) > 0 {
				serializedElems := make([]string, 0, len(rawElements))
				for _, elem := range rawElements {
					normMap := normalizeNestedElementForStorage(s, nestedPath, pathParts, elem.m, getNow)
					if normMap != nil {
						normMap["_nested_id"] = elem.nestedID
						if elem.parentID != "" {
							normMap["_parent_id"] = elem.parentID
						}
					}
					encoded, err := json.Marshal(normMap)
					if err == nil {
						serializedElems = append(serializedElems, string(encoded))
					}
				}
				row[corrCol] = serializedElems
			}
		}
	}

	PopulateTSDBColumnsForShred(s, parsedDoc, row)

	for _, mut := range deferredMutations {
		if mut.cleanBinding != nil {
			if cleanMalformedNestedLeafInMap(parsedDoc, mut.path, *mut.cleanBinding, getNow()) {
				prunedDynamic = true
			}
		} else if mut.deletePath {
			if deletePathInMap(parsedDoc, mut.path) {
				prunedDynamic = true
			}
		} else {
			if replacePathSliceInMap(parsedDoc, mut.path, mut.validLeafs) {
				prunedDynamic = true
			}
		}
	}
	ignoredSrcMap := extractExcessDynamicFieldsToIgnoredSource(s, parsedDoc)
	if len(ignoredSrcMap) > 0 {
		var recordIgnoredSrc func(curr map[string]any, prefix string)
		recordIgnoredSrc = func(curr map[string]any, prefix string) {
			for k, v := range curr {
				full := k
				if prefix != "" {
					full = prefix + "." + k
				}
				if sub, isMap := v.(map[string]any); isMap && len(sub) > 0 {
					recordIgnoredSrc(sub, full)
					continue
				}
				recordIgnored(full)
			}
		}
		recordIgnoredSrc(ignoredSrcMap, "")
	}
	if len(ignoredFields) > 0 {
		sort.Strings(ignoredFields)
		row["_ignored"] = ignoredFields
	}
	var allTextBuilder strings.Builder
	allTextBuilder.Grow(len(trimmed) / 2)
	collectAllTextWithSchema(parsedDoc, s, nil, &allTextBuilder)
	row["_all_text"] = allTextBuilder.String()
	if len(ignoredSrcMap) > 0 {
		parsedDoc["__ignored_source"] = ignoredSrcMap
		prunedDynamic = true
	}
	for _, gn := range deferredGeoNulls {
		if replaceNullsAtPathInMap(parsedDoc, gn.path, gn.nullVal) {
			prunedDynamic = true
		}
	}
	variantDoc, err := buildVariantDocPayloadInternal(trimmed, parsedDoc, prunedDynamic, s, true)
	if err != nil {
		return nil, err
	}
	row["_doc"] = variantDoc
	if needsSyntheticSource {
		srcInput := origDocForSynthetic
		if srcInput == nil {
			srcInput = parsedDoc
		}
		reconstructed := ReconstructSyntheticSource(s, srcInput, row)
		if synthBytes, err := json.Marshal(reconstructed); err == nil {
			row["_source"] = string(synthBytes)
		}
	}

	if routing != "" {
		row["_routing"] = routing
	}
	applyAutoPartitionDateTimeFormatting(s, row)
	return json.Marshal(row)
}

func isTypedNonStringBinding(b FieldBinding) bool {
	switch b.ESType {
	case "long", "unsigned_long", "integer", "short", "byte", "token_count", "murmur3", "double", "float", "half_float", "scaled_float", "rank_feature", "date", "date_nanos", "boolean", "ip", "geo_point", "version":
		return true
	}
	switch b.DorisType {
	case DorisBigInt, DorisLargeInt, DorisInt, DorisDouble, DorisBoolean:
		return true
	}
	return false
}

func parseGeoStringFloat(s string) (float64, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.ContainsRune(trimmed, '_') {
		return 0, false
	}
	if strings.ContainsAny(trimmed, "xX") {
		return 0, false
	}
	f, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func isGeoJSONNumberElem(v any) bool {
	switch tv := v.(type) {
	case float64:
		return !math.IsNaN(tv) && !math.IsInf(tv, 0)
	case int, int64:
		return true
	case json.Number:
		f, err := tv.Float64()
		return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	default:
		return false
	}
}

func isGeoNumericElem(v any) bool {
	if isGeoJSONNumberElem(v) {
		return true
	}
	if s, ok := v.(string); ok {
		_, valid := parseGeoStringFloat(s)
		return valid
	}
	return false
}

func isGeoLonLatPair(arr []any) bool {
	return len(arr) == 2 && isGeoJSONNumberElem(arr[0]) && isGeoNumericElem(arr[1])
}

// IsGeoPointLonLatArray returns true when v is a 2-element [lon, lat] JSON coordinate pair.
func IsGeoPointLonLatArray(v any) bool {
	arr, ok := v.([]any)
	if !ok {
		return false
	}
	return isGeoLonLatPair(arr)
}

func normalizeGeoLon(lo float64) float64 {
	if lo >= -180.0 && lo <= 180.0 {
		if lo == 0 {
			return 0
		}
		return lo
	}
	if math.Abs(lo) < 1e9 {
		lo -= math.Round(lo/360.0) * 360.0
	} else {
		lo = math.Mod(lo, 360.0)
	}
	if lo > 180.0 {
		lo -= 360.0
	} else if lo < -180.0 {
		lo += 360.0
	}
	if lo == 0 {
		return 0
	}
	return lo
}

func extractGeoPointCandidatesWithNull(node any, path []string, nullVal any) []any {
	var out []any
	collectGeoPointCandidatesWithNull(node, path, nullVal, &out)
	return out
}

func collectGeoPointCandidatesWithNull(node any, path []string, nullVal any, out *[]any) {
	if len(path) == 0 {
		if node == nil {
			if nullVal != nil {
				*out = append(*out, nullVal)
			}
			return
		}
		if arr, ok := node.([]any); ok {
			if isGeoLonLatPair(arr) {
				*out = append(*out, arr)
				return
			}
			for _, item := range arr {
				collectGeoPointCandidatesWithNull(item, nil, nullVal, out)
			}
			return
		}
		*out = append(*out, node)
		return
	}
	if node == nil {
		return
	}
	switch curr := node.(type) {
	case map[string]any:
		if next, ok := curr[path[0]]; ok {
			collectGeoPointCandidatesWithNull(next, path[1:], nullVal, out)
		}
		for i := 2; i <= len(path); i++ {
			if next, ok := curr[strings.Join(path[:i], ".")]; ok {
				collectGeoPointCandidatesWithNull(next, path[i:], nullVal, out)
			}
		}
	case []any:
		for _, elem := range curr {
			collectGeoPointCandidatesWithNull(elem, path, nullVal, out)
		}
	}
}

func parseGeoFloatElem(x any) (float64, bool) {
	switch nv := x.(type) {
	case float64:
		return nv, !math.IsNaN(nv) && !math.IsInf(nv, 0)
	case int:
		return float64(nv), true
	case int64:
		return float64(nv), true
	case json.Number:
		f, err := nv.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		return parseGeoStringFloat(nv)
	default:
		return 0, false
	}
}

// DecodeGeohashLatLon decodes a geohash string into its center (lat, lon) coordinates.
func DecodeGeohashLatLon(hash string) (lat, lon float64, ok bool) {
	return decodeGeohashLatLon(hash)
}

func decodeGeohashLatLon(hash string) (lat, lon float64, ok bool) {
	if len(hash) == 0 || len(hash) > 12 {
		return 0, 0, false
	}
	const base32 = "0123456789bcdefghjkmnpqrstuvwxyz"
	minLat, maxLat := -90.0, 90.0
	minLon, maxLon := -180.0, 180.0
	isEven := true
	for i := 0; i < len(hash); i++ {
		ch := hash[i]
		if ch >= 'A' && ch <= 'Z' {
			ch = ch - 'A' + 'a'
		}
		idx := strings.IndexByte(base32, ch)
		if idx < 0 {
			return 0, 0, false
		}
		for bit := 4; bit >= 0; bit-- {
			mask := (idx >> bit) & 1
			if isEven {
				mid := (minLon + maxLon) / 2
				if mask == 1 {
					minLon = mid
				} else {
					maxLon = mid
				}
			} else {
				mid := (minLat + maxLat) / 2
				if mask == 1 {
					minLat = mid
				} else {
					maxLat = mid
				}
			}
			isEven = !isEven
		}
	}
	return (minLat + maxLat) / 2, (minLon + maxLon) / 2, true
}

func parseAndFormatGeoPointValue(val any) (formatted string, lat, lon float64, ok bool) {
	checkBounds := func(la, lo float64) (string, float64, float64, bool) {
		if math.IsNaN(la) || math.IsInf(la, 0) || la < -90.0 || la > 90.0 ||
			math.IsNaN(lo) || math.IsInf(lo, 0) {
			return "", 0, 0, false
		}
		lo = normalizeGeoLon(lo)
		return fmt.Sprintf("%s,%s", strconv.FormatFloat(la, 'f', -1, 64), strconv.FormatFloat(lo, 'f', -1, 64)), la, lo, true
	}
	switch tv := val.(type) {
	case map[string]any:
		if coords, hasCoords := tv["coordinates"]; hasCoords {
			if tStr, _ := tv["type"].(string); strings.EqualFold(strings.TrimSpace(tStr), "Point") {
				if arr, okArr := coords.([]any); okArr && (len(arr) == 2 || len(arr) == 3) {
					lo, okLon := parseGeoFloatElem(arr[0])
					la, okLat := parseGeoFloatElem(arr[1])
					okZ := len(arr) == 2
					if len(arr) == 3 {
						_, okZ = parseGeoFloatElem(arr[2])
					}
					if okLat && okLon && okZ {
						return checkBounds(la, lo)
					}
				}
			}
			return "", 0, 0, false
		}
		rawLat, hasLat := tv["lat"]
		rawLon, hasLon := tv["lon"]
		if !hasLat || !hasLon {
			return "", 0, 0, false
		}
		for k := range tv {
			if k != "lat" && k != "lon" {
				return "", 0, 0, false
			}
		}
		la, okLat := parseGeoFloatElem(rawLat)
		lo, okLon := parseGeoFloatElem(rawLon)
		if !okLat || !okLon {
			return "", 0, 0, false
		}
		return checkBounds(la, lo)
	case []any:
		if !isGeoLonLatPair(tv) {
			return "", 0, 0, false
		}
		lo, okLon := parseGeoFloatElem(tv[0])
		la, okLat := parseGeoFloatElem(tv[1])
		if !okLat || !okLon {
			return "", 0, 0, false
		}
		return checkBounds(la, lo)
	case string:
		str := strings.TrimSpace(tv)
		if str == "" {
			return "", 0, 0, false
		}
		if len(str) >= 5 && strings.EqualFold(str[:5], "POINT") {
			openIdx := strings.IndexByte(str, '(')
			closeIdx := strings.LastIndexByte(str, ')')
			if openIdx > 0 && closeIdx > openIdx && strings.TrimSpace(str[closeIdx+1:]) == "" {
				qual := strings.ToUpper(strings.TrimSpace(str[len("POINT"):openIdx]))
				wantCoords := 0
				switch qual {
				case "":
					wantCoords = 2
				case "Z", "M":
					wantCoords = 3
				case "ZM":
					wantCoords = 4
				}
				fields := strings.Fields(str[openIdx+1 : closeIdx])
				if wantCoords > 0 && len(fields) == wantCoords {
					lo, err1 := strconv.ParseFloat(fields[0], 64)
					la, err2 := strconv.ParseFloat(fields[1], 64)
					extraOK := true
					for _, f := range fields[2:] {
						ev, eErr := strconv.ParseFloat(f, 64)
						if eErr != nil || math.IsNaN(ev) || math.IsInf(ev, 0) {
							extraOK = false
							break
						}
					}
					if err1 == nil && err2 == nil && extraOK {
						return checkBounds(la, lo)
					}
				}
			}
			return "", 0, 0, false
		}
		if strings.Contains(str, ",") {
			parts := strings.Split(str, ",")
			if len(parts) != 2 {
				return "", 0, 0, false
			}
			la, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
			lo, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
			if err1 != nil || err2 != nil {
				return "", 0, 0, false
			}
			return checkBounds(la, lo)
		}
		if la, lo, okHash := decodeGeohashLatLon(str); okHash {
			return checkBounds(la, lo)
		}
		return "", 0, 0, false
	default:
		return "", 0, 0, false
	}
}

func formatCoercedArrayElement(v any) string {
	switch tv := v.(type) {
	case uint64:
		return strconv.FormatUint(tv, 10)
	case int64:
		return strconv.FormatInt(tv, 10)
	case int:
		return strconv.Itoa(tv)
	case float64:
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case bool:
		if tv {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprintf("%v", v)
	}
}

func extractRawLeafValuesWithNull(node any, path []string, nullVal any) []any {
	var out []any
	collectRawLeafsAtPathWithNull(node, path, nullVal, &out)
	return out
}

func extractFlattenedLeafValues(node any, path []string) []any {
	var out []any
	collectFlattenedLeafsAtPath(node, path, &out)
	return out
}

func collectFlattenedLeafsAtPath(node any, path []string, out *[]any) {
	if node == nil {
		return
	}
	if len(path) == 0 {
		switch v := node.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				collectFlattenedLeafsAtPath(v[k], nil, out)
			}
		case []any:
			for _, item := range v {
				collectFlattenedLeafsAtPath(item, nil, out)
			}
		default:
			*out = append(*out, v)
		}
		return
	}
	switch curr := node.(type) {
	case map[string]any:
		if next, ok := curr[path[0]]; ok {
			collectFlattenedLeafsAtPath(next, path[1:], out)
		}
		for i := 2; i <= len(path); i++ {
			if next, ok := curr[strings.Join(path[:i], ".")]; ok {
				collectFlattenedLeafsAtPath(next, path[i:], out)
			}
		}
	case []any:
		for _, elem := range curr {
			collectFlattenedLeafsAtPath(elem, path, out)
		}
	}
}

func collectRawLeafsAtPathWithNull(node any, path []string, nullVal any, out *[]any) {
	if len(path) == 0 {
		if node == nil {
			if nullVal != nil {
				*out = append(*out, nullVal)
			}
			return
		}
		switch v := node.(type) {
		case []any:
			for _, item := range v {
				collectRawLeafsAtPathWithNull(item, nil, nullVal, out)
			}
		case map[string]any:
			return
		default:
			*out = append(*out, v)
		}
		return
	}
	if node == nil {
		return
	}
	switch curr := node.(type) {
	case map[string]any:
		if next, ok := curr[path[0]]; ok {
			collectRawLeafsAtPathWithNull(next, path[1:], nullVal, out)
		}
		for i := 2; i <= len(path); i++ {
			if next, ok := curr[strings.Join(path[:i], ".")]; ok {
				collectRawLeafsAtPathWithNull(next, path[i:], nullVal, out)
			}
		}
	case []any:
		for _, elem := range curr {
			collectRawLeafsAtPathWithNull(elem, path, nullVal, out)
		}
	}
}

var standardEnglishStopwords = map[string]struct{}{
	"a": {}, "an": {}, "and": {}, "are": {}, "as": {}, "at": {}, "be": {}, "but": {}, "by": {},
	"for": {}, "if": {}, "in": {}, "into": {}, "is": {}, "it": {}, "no": {}, "not": {}, "of": {},
	"on": {}, "or": {}, "such": {}, "that": {}, "the": {}, "their": {}, "then": {}, "there": {},
	"these": {}, "they": {}, "this": {}, "to": {}, "was": {}, "will": {}, "with": {},
}

func countTokensForBinding(sv string, b FieldBinding) int64 {
	fields := strings.Fields(sv)
	if len(fields) == 0 {
		return 0
	}
	filterStops := false
	if b.EnablePositionIncrements != nil && !*b.EnablePositionIncrements {
		filterStops = true
	} else if (strings.EqualFold(b.Analyzer, "stop") || strings.EqualFold(b.Analyzer, "english")) && (b.EnablePositionIncrements == nil || !*b.EnablePositionIncrements) {
		filterStops = true
	}
	if !filterStops {
		return int64(len(fields))
	}
	var cnt int64
	for _, tok := range fields {
		cleaned := strings.ToLower(strings.Trim(tok, ".,!?;:\"'()[]{}"))
		if cleaned == "" {
			continue
		}
		if _, isStop := standardEnglishStopwords[cleaned]; !isStop {
			cnt++
		}
	}
	return cnt
}

const maxVariantNormalizeDepth = 64

func countKeyDotDepthBounded(k string, depth, maxDepth int) (int, bool) {
	if maxDepth <= 0 {
		return depth + strings.Count(k, "."), true
	}
	if depth > maxDepth {
		return 0, false
	}
	rem := maxDepth - depth
	dots := 0
	for i := 0; i < len(k); i++ {
		if k[i] == '.' {
			dots++
			if dots > rem {
				return 0, false
			}
		}
	}
	return depth + dots, true
}

func validateSliceNestingDepth(items []any, sliceDepth, maxDepth int) error {
	if maxDepth <= 0 {
		return nil
	}
	if sliceDepth > maxDepth {
		return fmt.Errorf("illegal_argument_exception: Document nesting depth exceeds limit [%d]", maxDepth)
	}
	for _, elem := range items {
		switch tv := elem.(type) {
		case map[string]any:
			if err := validateDocumentNestingDepth(tv, sliceDepth+1, maxDepth); err != nil {
				return err
			}
		case []any:
			if err := validateSliceNestingDepth(tv, sliceDepth+1, maxDepth); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateDocumentNestingDepth(obj any, depth, maxDepth int) error {
	if obj == nil || maxDepth <= 0 {
		return nil
	}
	switch typed := obj.(type) {
	case map[string]any:
		if depth > maxDepth {
			return fmt.Errorf("illegal_argument_exception: Document nesting depth exceeds limit [%d]", maxDepth)
		}
		for k, v := range typed {
			effDepth, ok := countKeyDotDepthBounded(k, depth, maxDepth)
			if !ok {
				return fmt.Errorf("illegal_argument_exception: Document nesting depth exceeds limit [%d]", maxDepth)
			}
			switch tv := v.(type) {
			case map[string]any:
				if err := validateDocumentNestingDepth(tv, effDepth+1, maxDepth); err != nil {
					return err
				}
			case []any:
				if err := validateSliceNestingDepth(tv, effDepth, maxDepth); err != nil {
					return err
				}
			}
		}
	case []any:
		return validateSliceNestingDepth(typed, depth, maxDepth)
	}
	return nil
}

func validateDocumentSliceLimits(items []any, sliceDepth, maxDepth, maxFieldNameLength int) error {
	if sliceDepth > maxVariantNormalizeDepth {
		return fmt.Errorf("illegal_argument_exception: Document nesting depth exceeds limit [%d]", maxVariantNormalizeDepth)
	}
	if maxDepth > 0 && sliceDepth > maxDepth {
		return fmt.Errorf("illegal_argument_exception: Limit of mapping depth [%d] has been exceeded", maxDepth)
	}
	for _, elem := range items {
		switch tv := elem.(type) {
		case map[string]any:
			if err := validateDocumentLimits(tv, sliceDepth+1, maxDepth, maxFieldNameLength); err != nil {
				return err
			}
		case []any:
			if err := validateDocumentSliceLimits(tv, sliceDepth+1, maxDepth, maxFieldNameLength); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateDocumentLimits(obj map[string]any, depth, maxDepth, maxFieldNameLength int) error {
	if obj == nil {
		return nil
	}
	if maxDepth > 0 && depth > maxDepth {
		return fmt.Errorf("illegal_argument_exception: Limit of mapping depth [%d] has been exceeded", maxDepth)
	}
	for k, v := range obj {
		if maxFieldNameLength > 0 {
			if len(k) > maxFieldNameLength {
				return fmt.Errorf("illegal_argument_exception: Field name [%s] is longer than the limit of [%d] characters", k, maxFieldNameLength)
			}
			for _, seg := range strings.Split(k, ".") {
				if len(seg) > maxFieldNameLength {
					return fmt.Errorf("illegal_argument_exception: Field name [%s] is longer than the limit of [%d] characters", seg, maxFieldNameLength)
				}
			}
		}
		effDepth, ok := countKeyDotDepthBounded(k, depth, maxDepth)
		if !ok {
			return fmt.Errorf("illegal_argument_exception: Limit of mapping depth [%d] has been exceeded", maxDepth)
		}
		switch tv := v.(type) {
		case map[string]any:
			if err := validateDocumentLimits(tv, effDepth+1, maxDepth, maxFieldNameLength); err != nil {
				return err
			}
		case []any:
			if err := validateDocumentSliceLimits(tv, effDepth, maxDepth, maxFieldNameLength); err != nil {
				return err
			}
		}
	}
	return nil
}

func dateFormatAllowsNumericWithNoCoerce(format string) bool {
	if strings.TrimSpace(format) == "" {
		return true
	}
	for _, part := range strings.Split(format, "||") {
		switch strings.TrimSpace(part) {
		case "epoch_millis", "epoch_second", "epoch_nanos":
			return true
		}
	}
	return false
}

func parseUnsignedLongString(s string, allowCoerce bool) (uint64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "-") {
		return 0, false
	}
	if !allowCoerce && strings.ContainsAny(s, ".eE") {
		return 0, false
	}
	if u, err := strconv.ParseUint(strings.TrimPrefix(s, "+"), 10, 64); err == nil {
		return u, true
	}
	if !strings.ContainsAny(s, "eE") && strings.Count(s, ".") == 1 {
		parts := strings.SplitN(s, ".", 2)
		intPart, fracPart := parts[0], parts[1]
		if len(fracPart) == 0 {
			return 0, false
		}
		for i := 0; i < len(fracPart); i++ {
			c := fracPart[i]
			if c < '0' || c > '9' {
				return 0, false
			}
		}
		intPart = strings.TrimPrefix(intPart, "+")
		if intPart == "" {
			intPart = "0"
		}
		u, err := strconv.ParseUint(intPart, 10, 64)
		return u, err == nil
	}
	if strings.ContainsAny(s, "eE") {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f >= 18446744073709551616.0 {
			return 0, false
		}
		return uint64(f), true
	}
	return 0, false
}

func parseExactUint64(val any) (uint64, bool) {
	switch v := val.(type) {
	case uint64:
		return v, true
	case json.Number:
		return parseUnsignedLongString(v.String(), true)
	case string:
		return parseUnsignedLongString(v, true)
	}
	return 0, false
}

func normalizeValueForBinding(val string, b FieldBinding, idx *IndexSchema) string {
	normName := strings.TrimSpace(b.NormalizerName)
	var cfg *analysis.IndexAnalysisConfig
	if idx != nil {
		cfg = idx.AnalysisConfig
	}
	if normName != "" {
		if normalized, err := analysis.NormalizeTerm(val, normName, cfg, analysis.Options{}); err == nil {
			return normalized
		}
	}
	if b.LowercaseNormalizer {
		return strings.ToLower(val)
	}
	return val
}

func coerceScalarBindingForDoris(val any, b FieldBinding, now time.Time) any {
	return coerceScalarBindingForDorisWithSchema(nil, val, b, now)
}

func coerceScalarBindingForDorisWithSchema(idx *IndexSchema, val any, b FieldBinding, now time.Time) any {
	if val == nil {
		return nil
	}
	if b.ESType == "token_count" {
		switch tv := val.(type) {
		case string:
			return countTokensForBinding(tv, b)
		case []string:
			var total int64
			for _, sv := range tv {
				total += countTokensForBinding(sv, b)
			}
			return total
		case []any:
			var total int64
			for _, elem := range tv {
				if sv, ok := elem.(string); ok {
					total += countTokensForBinding(sv, b)
				}
			}
			return total
		}
	}
	if b.ESType == "murmur3" {
		switch v := val.(type) {
		case string:
			return ComputeESMurmur3Hash(v)
		case json.Number:
			return ComputeESMurmur3Hash(v.String())
		case bool:
			return ComputeESMurmur3Hash(strconv.FormatBool(v))
		case int, int64, uint64, float64, float32:
			return ComputeESMurmur3Hash(fmt.Sprintf("%v", v))
		default:
			return nil
		}
	}
	effDorisType := b.DorisType
	if (effDorisType == DorisString || effDorisType == "") && b.ESType != "" {
		effDorisType = mapESTypeToDoris(b.ESType)
	}
	if b.Coerce != nil && !*b.Coerce {
		switch effDorisType {
		case DorisBigInt, DorisLargeInt, DorisInt:
			if b.ESType != "date" && b.ESType != "date_nanos" {
				switch v := val.(type) {
				case string, bool:
					return nil
				case float64:
					if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
						return nil
					}
				case json.Number:
					if strings.ContainsAny(v.String(), ".eE") {
						return nil
					}
					if _, err := v.Int64(); err != nil {
						if _, uerr := strconv.ParseUint(v.String(), 10, 64); uerr != nil {
							return nil
						}
					}
				}
			}
		case DorisDouble:
			switch val.(type) {
			case string, bool:
				return nil
			}
		case DorisBoolean:
			if _, ok := val.(bool); !ok {
				return nil
			}
		}
	}
	if b.ESType == "ip" {
		strVal, ok := val.(string)
		if !ok {
			return nil
		}
		trimmed := strings.TrimSpace(strVal)
		ip := net.ParseIP(trimmed)
		if ip == nil {
			return nil
		}
		return ip.String()
	}
	if b.ESType == "version" {
		strVal, ok := val.(string)
		if !ok {
			return nil
		}
		if b.ES8Mode {
			if strVal == "" || strings.TrimSpace(strVal) != strVal {
				return nil
			}
			return strVal
		}
		if !ValidateSemver(strVal) {
			return nil
		}
		return strVal
	}
	if b.ESType == "geo_point" {
		formatted, _, _, ok := parseAndFormatGeoPointValue(val)
		if !ok {
			return nil
		}
		return formatted
	}
	if b.ESType == "rank_feature" {
		allowCoerce := b.Coerce == nil || *b.Coerce
		var fv float64
		var ok bool
		switch v := val.(type) {
		case float64:
			fv, ok = v, true
		case int:
			fv, ok = float64(v), true
		case int64:
			fv, ok = float64(v), true
		case uint64:
			fv, ok = float64(v), true
		case json.Number:
			f, err := v.Float64()
			fv, ok = f, err == nil
		case string:
			if allowCoerce {
				f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
				fv, ok = f, err == nil
			}
		}
		if !ok || math.IsNaN(fv) || math.IsInf(fv, 0) || fv <= 0 || fv > math.MaxFloat32 || float32(fv) <= 0 {
			return nil
		}
		return fv
	}
	if b.ESType == "unsigned_long" {
		allowCoerce := b.Coerce == nil || *b.Coerce
		checkFloatUint := func(f float64) any {
			if math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f >= 18446744073709551616.0 {
				return nil
			}
			return uint64(f)
		}
		switch v := val.(type) {
		case int64:
			if v < 0 {
				return nil
			}
			return uint64(v)
		case int:
			if v < 0 {
				return nil
			}
			return uint64(v)
		case uint64:
			return v
		case float64:
			return checkFloatUint(v)
		case json.Number:
			if u, ok := parseUnsignedLongString(v.String(), allowCoerce); ok {
				return u
			}
			return nil
		case string:
			if u, ok := parseUnsignedLongString(v, allowCoerce); ok {
				return u
			}
			return nil
		default:
			return nil
		}
	}
	if b.ESType == "long" || b.ESType == "integer" || b.ESType == "short" || b.ESType == "byte" {
		allowCoerce := b.Coerce == nil || *b.Coerce
		minBound := int64(math.MinInt64)
		maxBound := int64(math.MaxInt64)
		switch b.ESType {
		case "integer":
			minBound, maxBound = int64(math.MinInt32), int64(math.MaxInt32)
		case "short":
			minBound, maxBound = int64(math.MinInt16), int64(math.MaxInt16)
		case "byte":
			minBound, maxBound = int64(math.MinInt8), int64(math.MaxInt8)
		}
		checkIntBounds := func(i int64) bool {
			return i >= minBound && i <= maxBound
		}
		checkFloatBounds := func(f float64) bool {
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return false
			}
			if b.ESType == "long" {
				return f >= -9223372036854775808.0 && f < 9223372036854775808.0
			}
			return f >= float64(minBound) && f <= float64(maxBound)
		}
		parseSignedIntString := func(s string) (int64, bool) {
			s = strings.TrimSpace(s)
			if s == "" {
				return 0, false
			}
			if i, err := strconv.ParseInt(s, 10, 64); err == nil {
				return i, checkIntBounds(i)
			}
			if !allowCoerce {
				return 0, false
			}
			if !strings.ContainsAny(s, "eE") && strings.Count(s, ".") == 1 {
				parts := strings.SplitN(s, ".", 2)
				intPart, fracPart := parts[0], parts[1]
				if len(fracPart) == 0 {
					return 0, false
				}
				for idx := 0; idx < len(fracPart); idx++ {
					if fracPart[idx] < '0' || fracPart[idx] > '9' {
						return 0, false
					}
				}
				switch intPart {
				case "", "+":
					intPart = "0"
				case "-":
					intPart = "-0"
				}
				i, err := strconv.ParseInt(intPart, 10, 64)
				if err != nil {
					return 0, false
				}
				return i, checkIntBounds(i)
			}
			if strings.ContainsAny(s, "eE") {
				f, ferr := strconv.ParseFloat(s, 64)
				if ferr != nil || !checkFloatBounds(f) {
					return 0, false
				}
				return int64(f), checkIntBounds(int64(f))
			}
			return 0, false
		}
		switch v := val.(type) {
		case int:
			if !checkIntBounds(int64(v)) {
				return nil
			}
		case int64:
			if !checkIntBounds(v) {
				return nil
			}
		case uint64:
			if v > uint64(math.MaxInt64) || !checkIntBounds(int64(v)) {
				return nil
			}
		case float64:
			if !checkFloatBounds(v) {
				return nil
			}
		case json.Number:
			parsed, ok := parseSignedIntString(v.String())
			if !ok {
				return nil
			}
			if b.ESType == "long" {
				return parsed
			}
			return int(parsed)
		case string:
			parsed, ok := parseSignedIntString(v)
			if !ok {
				return nil
			}
			if b.ESType == "long" {
				return parsed
			}
			return int(parsed)
		default:
			return nil
		}
	}
	if b.ESType == "date_nanos" {
		if b.Coerce != nil && !*b.Coerce && b.Format != "" && !dateFormatAllowsNumericWithNoCoerce(b.Format) {
			switch val.(type) {
			case int, int64, float64, json.Number:
				return nil
			}
		}
		switch v := val.(type) {
		case string:
			if ns, ok := ParseESDateWithFormatAndLocaleToEpochNanos(v, b.Format, b.Locale, now); ok {
				return ns
			}
		case int64:
			if ns, ok := ParseESDateWithFormatAndLocaleToEpochNanos(strconv.FormatInt(v, 10), b.Format, b.Locale, now); ok {
				return ns
			}
		case int:
			if ns, ok := ParseESDateWithFormatAndLocaleToEpochNanos(strconv.Itoa(v), b.Format, b.Locale, now); ok {
				return ns
			}
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) {
				if ns, ok := ParseESDateWithFormatAndLocaleToEpochNanos(strconv.FormatFloat(v, 'f', -1, 64), b.Format, b.Locale, now); ok {
					return ns
				}
			}
		case json.Number:
			if ns, ok := ParseESDateWithFormatAndLocaleToEpochNanos(v.String(), b.Format, b.Locale, now); ok {
				return ns
			}
		}
		return nil
	}
	if b.ESType == "date" && (b.Format != "" || b.Locale != "") {
		if b.Coerce != nil && !*b.Coerce && !dateFormatAllowsNumericWithNoCoerce(b.Format) {
			switch val.(type) {
			case int, int64, float64, json.Number:
				return nil
			}
		}
		switch v := val.(type) {
		case string:
			if ms, ok := ParseESDateWithFormatAndLocaleToEpochMillis(v, b.Format, b.Locale, now); ok {
				return ms
			}
		case int64:
			if b.FromScript || b.FromRuntime {
				return v
			}
			if ms, ok := ParseESDateWithFormatAndLocaleToEpochMillis(strconv.FormatInt(v, 10), b.Format, b.Locale, now); ok {
				return ms
			}
		case int:
			if b.FromScript || b.FromRuntime {
				return int64(v)
			}
			if ms, ok := ParseESDateWithFormatAndLocaleToEpochMillis(strconv.Itoa(v), b.Format, b.Locale, now); ok {
				return ms
			}
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) {
				if ms, ok := ParseESDateWithFormatAndLocaleToEpochMillis(strconv.FormatFloat(v, 'f', -1, 64), b.Format, b.Locale, now); ok {
					return ms
				}
			}
		case json.Number:
			if b.FromScript || b.FromRuntime {
				if iv, err := v.Int64(); err == nil {
					return iv
				}
			}
			if ms, ok := ParseESDateWithFormatAndLocaleToEpochMillis(v.String(), b.Format, b.Locale, now); ok {
				return ms
			}
		}
		return nil
	}
	coerced := coerceScalarForDoris(val, effDorisType, b.LowercaseNormalizer && b.NormalizerName == "", now)
	if b.NormalizerName != "" {
		if sv, ok := coerced.(string); ok && b.ESType != "ip" && b.ESType != "geo_point" && b.ESType != "version" && b.ESType != "binary" {
			coerced = normalizeValueForBinding(sv, b, idx)
		}
	}
	switch b.ESType {
	case "short":
		if iv, ok := coerced.(int); ok && (iv < math.MinInt16 || iv > math.MaxInt16) {
			return nil
		}
	case "byte":
		if iv, ok := coerced.(int); ok && (iv < math.MinInt8 || iv > math.MaxInt8) {
			return nil
		}
	case "float":
		if fv, ok := coerced.(float64); ok && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			if math.IsInf(float64(float32(fv)), 0) {
				return nil
			}
			if math.Abs(fv) > math.MaxFloat32 {
				coerced = float64(float32(fv))
			}
		}
	case "half_float":
		if fv, ok := coerced.(float64); ok && !math.IsNaN(fv) && !math.IsInf(fv, 0) && math.Abs(fv) > 65504.0 {
			return nil
		}
	case "scaled_float":
		if b.ScalingFactor > 0 {
			if fv, ok := coerced.(float64); ok && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				coerced = math.Round(fv*b.ScalingFactor) / b.ScalingFactor
			}
		}
	}
	return coerced
}

func parseCoercedFloatString(s string) (float64, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.ContainsRune(trimmed, '_') {
		return 0, false
	}
	if strings.ContainsAny(trimmed, "xX") {
		return 0, false
	}
	if len(trimmed) >= 2 {
		switch trimmed[len(trimmed)-1] {
		case 'd', 'D', 'f', 'F':
			trimmed = trimmed[:len(trimmed)-1]
		}
	}
	f, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func coerceScalarForDoris(val any, dorisType DorisScalarType, lowercase bool, now time.Time) any {
	if val == nil {
		return nil
	}
	switch dorisType {
	case DorisLargeInt:
		switch v := val.(type) {
		case uint64:
			return v
		case int64:
			if v < 0 {
				return nil
			}
			return uint64(v)
		case int:
			if v < 0 {
				return nil
			}
			return uint64(v)
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v >= 18446744073709551616.0 {
				return nil
			}
			return uint64(v)
		case json.Number:
			if u, ok := parseUnsignedLongString(v.String(), true); ok {
				return u
			}
			return nil
		case string:
			if u, ok := parseUnsignedLongString(v, true); ok {
				return u
			}
			return nil
		default:
			return nil
		}
	case DorisBigInt:
		clamp64 := func(f float64) any {
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return nil
			}
			if f >= float64(math.MaxInt64) {
				return int64(math.MaxInt64)
			}
			if f <= float64(math.MinInt64) {
				return int64(math.MinInt64)
			}
			return int64(f)
		}
		switch v := val.(type) {
		case int64:
			return v
		case uint64:
			if v > uint64(math.MaxInt64) {
				return int64(math.MaxInt64)
			}
			return int64(v)
		case int:
			return int64(v)
		case float64:
			return clamp64(v)
		case json.Number:
			if i, err := v.Int64(); err == nil {
				return i
			}
			if u, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
				if u > uint64(math.MaxInt64) {
					return int64(math.MaxInt64)
				}
				return int64(u)
			}
			if f, err := v.Float64(); err == nil {
				return clamp64(f)
			}
			return nil
		case string:
			trimmed := strings.TrimSpace(v)
			if i, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
				return i
			}
			if u, err := strconv.ParseUint(trimmed, 10, 64); err == nil {
				if u > uint64(math.MaxInt64) {
					return int64(math.MaxInt64)
				}
				return int64(u)
			}
			if ms, ok := ParseESDateToEpochMillis(v, now); ok {
				return ms
			}
			if f, err := strconv.ParseFloat(trimmed, 64); err == nil {
				return clamp64(f)
			}
			return nil
		default:
			return nil
		}
	case DorisInt:
		clamp32 := func(i int64) int {
			if i > math.MaxInt32 {
				return math.MaxInt32
			}
			if i < math.MinInt32 {
				return math.MinInt32
			}
			return int(i)
		}
		switch v := val.(type) {
		case int:
			return clamp32(int64(v))
		case int64:
			return clamp32(v)
		case uint64:
			if v > uint64(math.MaxInt32) {
				return math.MaxInt32
			}
			return int(v)
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return nil
			}
			if v >= float64(math.MaxInt32) {
				return math.MaxInt32
			}
			if v <= float64(math.MinInt32) {
				return math.MinInt32
			}
			return int(v)
		case json.Number:
			if i, err := v.Int64(); err == nil {
				return clamp32(i)
			}
			if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				if f >= float64(math.MaxInt32) {
					return math.MaxInt32
				}
				if f <= float64(math.MinInt32) {
					return math.MinInt32
				}
				return int(f)
			}
			return nil
		case string:
			if i, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return clamp32(i)
			}
			if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				if f >= float64(math.MaxInt32) {
					return math.MaxInt32
				}
				if f <= float64(math.MinInt32) {
					return math.MinInt32
				}
				return int(f)
			}
			return nil
		default:
			return nil
		}
	case DorisDouble:
		switch v := val.(type) {
		case float64:
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return nil
			}
			return v
		case int:
			return float64(v)
		case int64:
			return float64(v)
		case json.Number:
			if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return f
			}
			return nil
		case string:
			if f, ok := parseCoercedFloatString(v); ok {
				return f
			}
			return nil
		default:
			return nil
		}
	case DorisBoolean:
		switch v := val.(type) {
		case bool:
			return v
		case int:
			return v != 0
		case int64:
			return v != 0
		case float64:
			return v != 0 && !math.IsNaN(v)
		case json.Number:
			if f, err := v.Float64(); err == nil {
				return f != 0 && !math.IsNaN(f)
			}
			return v.String() != "0" && v.String() != ""
		case string:
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "true", "1":
				return true
			case "false", "0":
				return false
			}
			return nil
		default:
			return nil
		}
	default:
		if strVal, ok := val.(string); ok {
			if lowercase {
				strVal = strings.ToLower(strVal)
			}
			if dorisType == DorisVarchar && len(strVal) > 1024 {
				strVal = truncateUTF8Bytes(strVal, 1024)
			}
			return strVal
		}
	}
	return val
}

func isNullOrNullSlice(v any) bool {
	if v == nil {
		return true
	}
	if arr, ok := v.([]any); ok {
		for _, elem := range arr {
			if isNullOrNullSlice(elem) {
				return true
			}
		}
	}
	return false
}

func normalizeDynamicMode(dyn any) string {
	switch v := dyn.(type) {
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "strict":
			return "strict"
		case "false":
			return "false"
		case "runtime":
			return "runtime"
		default:
			return "true"
		}
	case bool:
		if !v {
			return "false"
		}
		return "true"
	default:
		return "true"
	}
}

func isObjectAcceptingLeafProperty(prop esast.FieldProperty) bool {
	if prop.Enabled != nil && !*prop.Enabled {
		return true
	}
	t := strings.ToLower(strings.TrimSpace(prop.Type))
	if IsRangeFieldType(t) {
		return true
	}
	switch t {
	case "flattened", "geo_point", "geo_shape", "shape", "point", "percolator", "sparse_vector", "rank_features", "completion", "histogram", "aggregate_metric_double", "join":
		return true
	default:
		return false
	}
}

func isRuntimeFieldOrPrefix(runtimeProps map[string]esast.FieldProperty, fullKey string) bool {
	if len(runtimeProps) == 0 || fullKey == "" {
		return false
	}
	if _, ok := runtimeProps[fullKey]; ok {
		return true
	}
	pfx := fullKey + "."
	for rk := range runtimeProps {
		if strings.HasPrefix(rk, pfx) || strings.HasPrefix(fullKey, rk+".") {
			return true
		}
	}
	return false
}

func validateStrictDynamicObjectWithRuntime(obj map[string]any, props map[string]esast.FieldProperty, runtimeProps map[string]esast.FieldProperty, parentDynamic any, parentSubobjects *bool, pathPrefix string) (bool, error) {
	mode := normalizeDynamicMode(parentDynamic)
	currentSubobjects := parentSubobjects == nil || *parentSubobjects
	pruned := false
	scope := "_doc"
	if pathPrefix != "" {
		scope = pathPrefix
	}
	for k, v := range obj {
		switch k {
		case "_id", "_index", "_routing", "_version", "_ingest", "_ignored":
			continue
		}
		prop, exists := props[k]
		if exists && prop.Enabled != nil && !*prop.Enabled {
			delete(obj, k)
			pruned = true
			continue
		}
		if currentSubobjects && (!exists || prop.Type == "" || strings.EqualFold(prop.Type, "object")) && len(props) > 0 {
			prefix := k + "."
			var synthProps map[string]esast.FieldProperty
			for pk, pv := range props {
				if strings.HasPrefix(pk, prefix) {
					if synthProps == nil {
						synthProps = make(map[string]esast.FieldProperty)
						for ek, ev := range prop.Properties {
							synthProps[ek] = ev
						}
					}
					synthProps[strings.TrimPrefix(pk, prefix)] = pv
				}
			}
			if len(synthProps) > 0 {
				if !exists {
					prop = esast.FieldProperty{Type: "object", Properties: synthProps}
					exists = true
				} else {
					prop.Properties = synthProps
				}
			}
		}
		if !currentSubobjects {
			isAllowedObjectProp := exists && isObjectAcceptingLeafProperty(prop)
			if !isAllowedObjectProp && hasObjectValueAtPath(v, nil) {
				return false, fmt.Errorf("mapper_parsing_exception: object mapping for [%s] tried to parse field [%s] as object, but subobjects is set to false", scope, k)
			}
		}
		if currentSubobjects && !exists && strings.Contains(k, ".") {
			parts := strings.SplitN(k, ".", 2)
			if p0, ok := props[parts[0]]; ok {
				subObj := map[string]any{parts[1]: v}
				childMode := mode
				if p0.Dynamic != nil {
					childMode = normalizeDynamicMode(p0.Dynamic)
				}
				childSubobjects := parentSubobjects
				if p0.Subobjects != nil {
					childSubobjects = p0.Subobjects
				}
				fullPath := parts[0]
				if pathPrefix != "" {
					fullPath = pathPrefix + "." + parts[0]
				}
				if (p0.Enabled != nil && !*p0.Enabled) || strings.EqualFold(p0.Type, "flattened") || strings.EqualFold(p0.Type, "sparse_vector") || strings.EqualFold(p0.Type, "rank_features") || strings.EqualFold(p0.Type, "percolator") {
					continue
				}
				if isStrictLeafESType(p0.Type) && len(p0.Properties) == 0 && !DefaultMultiValuedPaths[fullPath] {
					if p0.IgnoreMalformed == nil || !*p0.IgnoreMalformed {
						return false, fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]", fullPath, strings.ToLower(strings.TrimSpace(p0.Type)))
					}
					continue
				}
				subPruned, err := validateStrictDynamicObjectWithRuntime(subObj, p0.Properties, runtimeProps, childMode, childSubobjects, fullPath)
				if err != nil {
					return false, err
				}
				if subPruned {
					if _, stillExists := subObj[parts[1]]; !stillExists {
						delete(obj, k)
					}
					pruned = true
				}
				continue
			}
		}
		if !exists {
			candFull := k
			if pathPrefix != "" {
				candFull = pathPrefix + "." + k
			}
			if mode == "strict" && !isRuntimeFieldOrPrefix(runtimeProps, candFull) {
				return false, fmt.Errorf("strict_dynamic_mapping_exception: mapping set to strict, dynamic introduction of [%s] within [%s] is not allowed", k, scope)
			}
			if mode == "false" {
				delete(obj, k)
				pruned = true
			}
			continue
		}
		if strings.EqualFold(prop.Type, "flattened") || strings.EqualFold(prop.Type, "sparse_vector") || strings.EqualFold(prop.Type, "rank_features") || strings.EqualFold(prop.Type, "percolator") {
			continue
		}
		if prop.Enabled != nil && !*prop.Enabled {
			delete(obj, k)
			pruned = true
			continue
		}
		fullPath := k
		if pathPrefix != "" {
			fullPath = pathPrefix + "." + k
		}
		isObjOrNested := len(prop.Properties) > 0 || prop.Type == "" || strings.EqualFold(prop.Type, "object") || strings.EqualFold(prop.Type, "nested")
		if !isObjOrNested {
			if isStrictLeafESType(prop.Type) && !DefaultMultiValuedPaths[fullPath] && hasObjectValueAtPath(v, nil) {
				if prop.IgnoreMalformed == nil || !*prop.IgnoreMalformed {
					return false, fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]", fullPath, strings.ToLower(strings.TrimSpace(prop.Type)))
				}
			}
			continue
		}
		childMode := mode
		if prop.Dynamic != nil {
			childMode = normalizeDynamicMode(prop.Dynamic)
		}
		childSubobjects := parentSubobjects
		if prop.Subobjects != nil {
			childSubobjects = prop.Subobjects
		}
		if subMap, ok := v.(map[string]any); ok {
			subPruned, err := validateStrictDynamicObjectWithRuntime(subMap, prop.Properties, runtimeProps, childMode, childSubobjects, fullPath)
			if err != nil {
				return false, err
			}
			if subPruned {
				pruned = true
			}
		} else if slice, ok := v.([]any); ok {
			subPruned, err := validateStrictDynamicSliceWithRuntime(slice, prop.Properties, runtimeProps, childMode, childSubobjects, fullPath)
			if err != nil {
				return false, err
			}
			if subPruned {
				pruned = true
			}
		}
	}
	return pruned, nil
}

func validateStrictDynamicSliceWithRuntime(slice []any, props map[string]esast.FieldProperty, runtimeProps map[string]esast.FieldProperty, childMode string, childSubobjects *bool, fullPath string) (bool, error) {
	pruned := false
	for _, elem := range slice {
		if elemMap, ok := elem.(map[string]any); ok {
			subPruned, err := validateStrictDynamicObjectWithRuntime(elemMap, props, runtimeProps, childMode, childSubobjects, fullPath)
			if err != nil {
				return false, err
			}
			if subPruned {
				pruned = true
			}
		} else if subSlice, ok := elem.([]any); ok {
			subPruned, err := validateStrictDynamicSliceWithRuntime(subSlice, props, runtimeProps, childMode, childSubobjects, fullPath)
			if err != nil {
				return false, err
			}
			if subPruned {
				pruned = true
			}
		}
	}
	return pruned, nil
}

func hasExplicitNullAtPath(node any, path []string) bool {
	if len(path) == 0 {
		return false
	}
	if node == nil {
		return false
	}
	switch v := node.(type) {
	case map[string]any:
		if child, exists := v[path[0]]; exists {
			if len(path) == 1 {
				if isNullOrNullSlice(child) {
					return true
				}
			} else if hasExplicitNullAtPath(child, path[1:]) {
				return true
			}
		}
		for i := 2; i <= len(path); i++ {
			if c, ok := v[strings.Join(path[:i], ".")]; ok {
				if i == len(path) {
					if isNullOrNullSlice(c) {
						return true
					}
				} else if hasExplicitNullAtPath(c, path[i:]) {
					return true
				}
			}
		}
		return false
	case []any:
		for _, elem := range v {
			if hasExplicitNullAtPath(elem, path) {
				return true
			}
		}
	}
	return false
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	b := s[:maxBytes]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b
}

// ParseESDateToEpochMillis parses ISO-8601 / RFC3339 date strings, epoch strings,
// and Elasticsearch date math expressions (`now`, `now-7d`, `now-1h/d`, `2024-01-01||+1d`)
// into Unix epoch milliseconds.
func ParseESDateToEpochMillis(input string, now time.Time) (int64, bool) {
	return ParseESDateBoundToEpochMillis(input, now, false)
}

// ESDateFormatToGoLayout converts an Elasticsearch / Java DateTimeFormatter pattern
// (such as "dd/MM/yyyy", "yyyy-MM-dd HH:mm:ss", "MM/dd/yyyy") into a Go time layout.
func ESDateFormatToGoLayout(pattern string) string {
	var b strings.Builder
	for i := 0; i < len(pattern); {
		if pattern[i] == '\'' {
			i++
			for i < len(pattern) && pattern[i] != '\'' {
				b.WriteByte(pattern[i])
				i++
			}
			if i < len(pattern) {
				i++
			}
			continue
		}
		ch := pattern[i]
		j := i + 1
		for j < len(pattern) && pattern[j] == ch {
			j++
		}
		token := pattern[i:j]
		switch token {
		case "yyyy", "uuuu":
			b.WriteString("2006")
		case "yy", "uu":
			b.WriteString("06")
		case "MM":
			b.WriteString("01")
		case "M":
			b.WriteString("1")
		case "dd":
			b.WriteString("02")
		case "d":
			b.WriteString("2")
		case "HH", "H":
			b.WriteString("15")
		case "hh":
			b.WriteString("03")
		case "h":
			b.WriteString("3")
		case "mm":
			b.WriteString("04")
		case "m":
			b.WriteString("4")
		case "ss":
			b.WriteString("05")
		case "s":
			b.WriteString("5")
		case "SSS":
			b.WriteString("000")
		case "EEEE":
			b.WriteString("Monday")
		case "E", "EE", "EEE":
			b.WriteString("Mon")
		case "MMMM":
			b.WriteString("January")
		case "MMM":
			b.WriteString("Jan")
		case "a":
			b.WriteString("PM")
		case "Z", "ZZ", "ZZZ":
			b.WriteString("-0700")
		case "ZZZZ", "ZZZZZ", "X", "XX", "XXX", "XXXX", "XXXXX":
			b.WriteString("Z07:00")
		case "x", "xx":
			b.WriteString("-0700")
		case "xxx", "xxxx", "xxxxx":
			b.WriteString("-07:00")
		default:
			if ch == 'S' && len(token) >= 1 && len(token) <= 9 {
				b.WriteString(strings.Repeat("0", len(token)))
			} else {
				b.WriteString(token)
			}
		}
		i = j
	}
	return b.String()
}

func translateLocalizedDateInput(input, locale string) string {
	return translateLocalizedDateInputForPattern(input, locale, "")
}

func translateLocalizedDateInputForPattern(input, locale, pattern string) string {
	loc := strings.TrimSpace(locale)
	if loc == "" {
		return input
	}
	lang := strings.ToLower(strings.Split(strings.Split(loc, "-")[0], "_")[0])
	if lang != "fr" {
		return input
	}
	fullWeekday := strings.Contains(pattern, "EEEE")
	fullMonth := strings.Contains(pattern, "MMMM")
	pickWeekday := func(short, full string) string {
		if fullWeekday {
			return full
		}
		return short
	}
	pickMonth := func(short, full string) string {
		if fullMonth {
			return full
		}
		return short
	}
	lookupToken := func(tok string) (string, bool) {
		switch strings.ToLower(tok) {
		case "lun.", "lun", "lundi":
			return pickWeekday("Mon", "Monday"), true
		case "mar.", "mar", "mardi":
			return pickWeekday("Tue", "Tuesday"), true
		case "mer.", "mer", "mercredi":
			return pickWeekday("Wed", "Wednesday"), true
		case "jeu.", "jeu", "jeudi":
			return pickWeekday("Thu", "Thursday"), true
		case "ven.", "ven", "vendredi":
			return pickWeekday("Fri", "Friday"), true
		case "sam.", "sam", "samedi":
			return pickWeekday("Sat", "Saturday"), true
		case "dim.", "dim", "dimanche":
			return pickWeekday("Sun", "Sunday"), true
		case "janv.", "janv", "jan.", "jan", "janvier":
			return pickMonth("Jan", "January"), true
		case "févr.", "févr", "fevr.", "fevr", "fév.", "fév", "fev.", "fev", "février", "fevrier":
			return pickMonth("Feb", "February"), true
		case "mars":
			return pickMonth("Mar", "March"), true
		case "avr.", "avr", "avril":
			return pickMonth("Apr", "April"), true
		case "mai":
			return pickMonth("May", "May"), true
		case "juin":
			return pickMonth("Jun", "June"), true
		case "juil.", "juil", "juill.", "juill", "juillet":
			return pickMonth("Jul", "July"), true
		case "août", "aout", "aoû.", "aou.":
			return pickMonth("Aug", "August"), true
		case "sept.", "sept", "sep.", "sep", "septembre":
			return pickMonth("Sep", "September"), true
		case "oct.", "oct", "octobre":
			return pickMonth("Oct", "October"), true
		case "nov.", "nov", "novembre":
			return pickMonth("Nov", "November"), true
		case "déc.", "déc", "dec.", "dec", "décembre", "decembre":
			return pickMonth("Dec", "December"), true
		default:
			return "", false
		}
	}
	var out strings.Builder
	out.Grow(len(input))
	for i := 0; i < len(input); {
		r, sz := utf8.DecodeRuneInString(input[i:])
		if !unicode.IsLetter(r) {
			out.WriteRune(r)
			i += sz
			continue
		}
		start := i
		i += sz
		for i < len(input) {
			nr, nsz := utf8.DecodeRuneInString(input[i:])
			if !unicode.IsLetter(nr) {
				break
			}
			i += nsz
		}
		word := input[start:i]
		if i < len(input) && input[i] == '.' {
			if rep, ok := lookupToken(word + "."); ok {
				out.WriteString(rep)
				i++
				continue
			}
		}
		if rep, ok := lookupToken(word); ok {
			out.WriteString(rep)
			continue
		}
		out.WriteString(word)
	}
	return out.String()
}

func parseESStrictDateTimeString(s string, allowFrac bool) (time.Time, bool) {
	if !strings.Contains(s, "T") {
		return time.Time{}, false
	}
	if !allowFrac && strings.Contains(s, ".") {
		return time.Time{}, false
	}
	var layouts []string
	if allowFrac {
		layouts = []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.999999999Z0700",
			"2006-01-02T15:04:05.000Z0700",
			"2006-01-02T15:04:05Z0700",
			"2006-01-02T15:04:05.999999999Z07:00",
			"2006-01-02T15:04:05Z07:00",
		}
	} else {
		layouts = []string{
			"2006-01-02T15:04:05Z07:00",
			"2006-01-02T15:04:05Z0700",
		}
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// ParseESDateWithFormatToEpochMillis parses a date string or date math expression using an
// optional ES date format specification (e.g., "dd/MM/yyyy||epoch_millis") before falling back
// to standard ISO-8601 / epoch millis parsing.
func ParseESDateWithFormatToEpochMillis(input, format string, now time.Time) (int64, bool) {
	return ParseESDateBoundWithFormatAndLocaleToEpochMillis(input, format, "", now, false)
}

// ParseESDateWithFormatAndLocaleToEpochMillis parses a date string using an optional ES date
// format specification and locale into Unix epoch milliseconds.
func ParseESDateWithFormatAndLocaleToEpochMillis(input, format, locale string, now time.Time) (int64, bool) {
	return ParseESDateBoundWithFormatAndLocaleToEpochMillis(input, format, locale, now, false)
}

// ParseESDateBoundWithFormatToEpochMillis parses a date string or date math expression using an
// optional ES date format specification, rounding date-only or `/unit` expressions up when `roundUp` is true.
func ParseESDateBoundWithFormatToEpochMillis(input, format string, now time.Time, roundUp bool) (int64, bool) {
	return ParseESDateBoundWithFormatAndLocaleToEpochMillis(input, format, "", now, roundUp)
}

// ParseESDateBoundWithFormatAndLocaleToEpochMillis parses a date bound using an optional ES date
// format specification and locale, rounding date-only or `/unit` expressions up when `roundUp` is true.
func ParseESDateBoundWithFormatAndLocaleToEpochMillis(input, format, locale string, now time.Time, roundUp bool) (int64, bool) {
	s := strings.TrimSpace(input)
	if s == "" {
		return 0, false
	}
	if strings.HasPrefix(s, "now") {
		return ParseESDateBoundToEpochMillis(s, now, roundUp)
	}
	if strings.TrimSpace(format) != "" {
		prefix := s
		mathExpr := ""
		hasMath := false
		if idx := strings.Index(s, "||"); idx >= 0 {
			prefix = strings.TrimSpace(s[:idx])
			mathExpr = strings.TrimSpace(s[idx+2:])
			hasMath = true
		}
		finalizeFormatMatch := func(base time.Time, dateOnly bool) (int64, bool) {
			base = base.UTC()
			if !hasMath || mathExpr == "" {
				if roundUp && dateOnly {
					base = base.AddDate(0, 0, 1).Add(-time.Millisecond)
				}
				return base.UnixMilli(), true
			}
			mt, ok := applyESDateMathWithRound(base, mathExpr, roundUp)
			if !ok {
				return 0, false
			}
			if roundUp && dateOnly && !strings.Contains(mathExpr, "/") && hasOnlyCalendarDayOrLargerOffsets(mathExpr) {
				mt = mt.AddDate(0, 0, 1).Add(-time.Millisecond)
			}
			return mt.UnixMilli(), true
		}
		for _, rawFmt := range strings.Split(format, "||") {
			fmtPart := strings.TrimSpace(rawFmt)
			if fmtPart == "" {
				continue
			}
			switch fmtPart {
			case "epoch_second":
				if f, err := strconv.ParseFloat(prefix, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
					base := time.UnixMilli(int64(math.Round(f * 1000))).UTC()
					return finalizeFormatMatch(base, false)
				}
			case "epoch_millis":
				if iv, err := strconv.ParseInt(prefix, 10, 64); err == nil {
					base := time.UnixMilli(iv).UTC()
					return finalizeFormatMatch(base, false)
				}
			case "epoch_nanos":
				if iv, err := strconv.ParseInt(prefix, 10, 64); err == nil {
					base := time.Unix(0, iv).UTC()
					return finalizeFormatMatch(base, false)
				}
			case "basic_date", "strict_basic_date":
				if len(prefix) == 8 {
					if t, err := time.Parse("20060102", prefix); err == nil {
						return finalizeFormatMatch(t, true)
					}
				}
			case "basic_date_time", "strict_basic_date_time":
				for _, l := range []string{"20060102T150405.000Z0700", "20060102T150405.000Z", "20060102T150405.999999999Z07:00"} {
					if t, err := time.Parse(l, prefix); err == nil {
						return finalizeFormatMatch(t, false)
					}
				}
			case "basic_date_time_no_millis", "strict_basic_date_time_no_millis":
				for _, l := range []string{"20060102T150405Z0700", "20060102T150405Z", "20060102T150405Z07:00"} {
					if t, err := time.Parse(l, prefix); err == nil {
						return finalizeFormatMatch(t, false)
					}
				}
			case "strict_date_time", "date_time":
				if t, ok := parseESStrictDateTimeString(prefix, true); ok {
					return finalizeFormatMatch(t, false)
				}
			case "strict_date_time_no_millis", "date_time_no_millis":
				if t, ok := parseESStrictDateTimeString(prefix, false); ok {
					return finalizeFormatMatch(t, false)
				}
			case "strict_date", "strict_year_month_day":
				if t, err := time.Parse("2006-01-02", prefix); err == nil {
					return finalizeFormatMatch(t, true)
				}
			case "date", "year_month_day":
				for _, l := range []string{"2006-01-02", "2006/01/02"} {
					if t, err := time.Parse(l, prefix); err == nil {
						return finalizeFormatMatch(t, true)
					}
				}
			case "strict_date_optional_time", "date_optional_time", "strict_date_optional_time_nanos", "date_optional_time_nanos", "iso8601", "ISO8601",
				"strict_date_hour_minute_second", "date_hour_minute_second", "strict_date_hour_minute_second_millis", "date_hour_minute_second_millis", "strict_date_hour_minute_second_fraction", "date_hour_minute_second_fraction":
				if t, ok := parseISODateString(prefix); ok {
					if roundUp && (!hasMath || mathExpr == "") {
						if rt, rounded := roundUpPartialISODate(t, prefix, time.Millisecond); rounded {
							return rt.UnixMilli(), true
						}
					}
					return finalizeFormatMatch(t, isDateOnlyString(prefix))
				}
			default:
				if wt, wDateOnly, okW := parseESWeekDatePatternR63(prefix, fmtPart); okW {
					return finalizeFormatMatch(wt, wDateOnly)
				}
				layout := ESDateFormatToGoLayout(fmtPart)
				if layout != "" {
					cand := prefix
					if locale != "" {
						cand = translateLocalizedDateInputForPattern(prefix, locale, fmtPart)
					}
					if t, err := time.Parse(layout, cand); err == nil {
						if !strings.ContainsAny(fmtPart, "Sn") && (t.Nanosecond() != 0 || (strings.HasSuffix(layout, "05") && strings.Contains(cand, "."))) {
							continue
						}
						dateOnly := !strings.ContainsAny(fmtPart, "HhmsS")
						return finalizeFormatMatch(t, dateOnly)
					}
				}
			}
		}
		return 0, false
	}
	return ParseESDateBoundToEpochMillis(s, now, roundUp)
}

// ParseESDateWithFormatToEpochNanos parses a date string, integer epoch value, or date math expression
// into signed Unix epoch nanoseconds (`int64`) for `date_nanos` fields.
func ParseESDateWithFormatToEpochNanos(input, format string, now time.Time) (int64, bool) {
	return ParseESDateBoundWithFormatAndLocaleToEpochNanos(input, format, "", now, false)
}

// ParseESDateWithFormatAndLocaleToEpochNanos parses a `date_nanos` string using an optional ES
// date format specification and locale into signed Unix epoch nanoseconds (`int64`).
func ParseESDateWithFormatAndLocaleToEpochNanos(input, format, locale string, now time.Time) (int64, bool) {
	return ParseESDateBoundWithFormatAndLocaleToEpochNanos(input, format, locale, now, false)
}

// ParseESDateBoundWithFormatToEpochNanos parses a `date_nanos` bound using an optional ES date format,
// rounding date-only or `/unit` expressions up to `.999999999` when `roundUp` is true.
func ParseESDateBoundWithFormatToEpochNanos(input, format string, now time.Time, roundUp bool) (int64, bool) {
	return ParseESDateBoundWithFormatAndLocaleToEpochNanos(input, format, "", now, roundUp)
}

// ParseESDateBoundWithFormatAndLocaleToEpochNanos parses a `date_nanos` bound using an optional ES
// date format specification and locale, rounding date-only or `/unit` expressions up when `roundUp` is true.
func ParseESDateBoundWithFormatAndLocaleToEpochNanos(input, format, locale string, now time.Time, roundUp bool) (int64, bool) {
	s := strings.TrimSpace(input)
	if s == "" {
		return 0, false
	}
	if strings.HasPrefix(s, "now") {
		return ParseESDateBoundToEpochNanos(s, now, roundUp)
	}
	if strings.TrimSpace(format) != "" {
		prefix := s
		mathExpr := ""
		hasMath := false
		if idx := strings.Index(s, "||"); idx >= 0 {
			prefix = strings.TrimSpace(s[:idx])
			mathExpr = strings.TrimSpace(s[idx+2:])
			hasMath = true
		}
		finalizeFormatMatchNanos := func(base time.Time, dateOnly bool) (int64, bool) {
			base = base.UTC()
			if !hasMath || mathExpr == "" {
				if roundUp && dateOnly {
					base = base.AddDate(0, 0, 1).Add(-time.Nanosecond)
				}
				return safeTimeToEpochNanos(base)
			}
			mt, ok := applyESDateMathWithRoundNanos(base, mathExpr, roundUp)
			if !ok {
				return 0, false
			}
			if roundUp && dateOnly && !strings.Contains(mathExpr, "/") && hasOnlyCalendarDayOrLargerOffsets(mathExpr) {
				mt = mt.AddDate(0, 0, 1).Add(-time.Nanosecond)
			}
			return safeTimeToEpochNanos(mt)
		}
		for _, rawFmt := range strings.Split(format, "||") {
			fmtPart := strings.TrimSpace(rawFmt)
			if fmtPart == "" {
				continue
			}
			switch fmtPart {
			case "epoch_nanos":
				if iv, err := strconv.ParseInt(prefix, 10, 64); err == nil {
					if iv < 0 {
						return 0, false
					}
					if !hasMath || mathExpr == "" {
						return iv, true
					}
					return finalizeFormatMatchNanos(time.Unix(0, iv).UTC(), false)
				}
			case "epoch_millis":
				if ns, ok := parseScaledDecimalEpochToNanos(prefix, 6, true); ok {
					if ns < 0 {
						return 0, false
					}
					if !hasMath || mathExpr == "" {
						return ns, true
					}
					return finalizeFormatMatchNanos(time.Unix(0, ns).UTC(), false)
				}
			case "epoch_second":
				if ns, ok := parseScaledDecimalEpochToNanos(prefix, 9, false); ok {
					if ns < 0 {
						return 0, false
					}
					if !hasMath || mathExpr == "" {
						return ns, true
					}
					return finalizeFormatMatchNanos(time.Unix(0, ns).UTC(), false)
				}
			case "basic_date", "strict_basic_date":
				if len(prefix) == 8 {
					if t, err := time.Parse("20060102", prefix); err == nil {
						return finalizeFormatMatchNanos(t, true)
					}
				}
			case "basic_date_time", "strict_basic_date_time":
				for _, l := range []string{"20060102T150405.999999999Z0700", "20060102T150405.000Z0700", "20060102T150405.000Z", "20060102T150405.999999999Z07:00"} {
					if t, err := time.Parse(l, prefix); err == nil {
						return finalizeFormatMatchNanos(t, false)
					}
				}
			case "basic_date_time_no_millis", "strict_basic_date_time_no_millis":
				for _, l := range []string{"20060102T150405Z0700", "20060102T150405Z", "20060102T150405Z07:00"} {
					if t, err := time.Parse(l, prefix); err == nil {
						return finalizeFormatMatchNanos(t, false)
					}
				}
			case "strict_date_time", "date_time":
				if t, ok := parseESStrictDateTimeString(prefix, true); ok {
					return finalizeFormatMatchNanos(t, false)
				}
			case "strict_date_time_no_millis", "date_time_no_millis":
				if t, ok := parseESStrictDateTimeString(prefix, false); ok {
					return finalizeFormatMatchNanos(t, false)
				}
			case "strict_date", "strict_year_month_day":
				if t, err := time.Parse("2006-01-02", prefix); err == nil {
					return finalizeFormatMatchNanos(t, true)
				}
			case "date", "year_month_day":
				for _, l := range []string{"2006-01-02", "2006/01/02"} {
					if t, err := time.Parse(l, prefix); err == nil {
						return finalizeFormatMatchNanos(t, true)
					}
				}
			case "strict_date_optional_time", "date_optional_time", "strict_date_optional_time_nanos", "date_optional_time_nanos", "iso8601", "ISO8601",
				"strict_date_hour_minute_second", "date_hour_minute_second", "strict_date_hour_minute_second_millis", "date_hour_minute_second_millis", "strict_date_hour_minute_second_fraction", "date_hour_minute_second_fraction":
				if t, ok := parseISODateString(prefix); ok {
					if roundUp && (!hasMath || mathExpr == "") {
						if rt, rounded := roundUpPartialISODate(t, prefix, time.Nanosecond); rounded {
							return safeTimeToEpochNanos(rt)
						}
					}
					return finalizeFormatMatchNanos(t, isDateOnlyString(prefix))
				}
			default:
				if wt, wDateOnly, okW := parseESWeekDatePatternR63(prefix, fmtPart); okW {
					return finalizeFormatMatchNanos(wt, wDateOnly)
				}
				layout := ESDateFormatToGoLayout(fmtPart)
				if layout != "" {
					cand := prefix
					if locale != "" {
						cand = translateLocalizedDateInputForPattern(prefix, locale, fmtPart)
					}
					if t, err := time.Parse(layout, cand); err == nil {
						dateOnly := !strings.ContainsAny(fmtPart, "HhmsS")
						return finalizeFormatMatchNanos(t, dateOnly)
					}
				}
			}
		}
		return 0, false
	}
	return ParseESDateBoundToEpochNanos(s, now, roundUp)
}

func parseESWeekDatePatternR63(input, pat string) (time.Time, bool, bool) {
	hasWeekTok := false
	hasTimeTok := false
	inQ := false
	for i := 0; i < len(pat); i++ {
		if pat[i] == '\'' {
			inQ = !inQ
			continue
		}
		if !inQ {
			if pat[i] == 'Y' || pat[i] == 'w' {
				hasWeekTok = true
			}
			if strings.ContainsRune("HhmsSn", rune(pat[i])) {
				hasTimeTok = true
			}
		}
	}
	if !hasWeekTok {
		return time.Time{}, false, false
	}
	type fieldRef struct {
		letter byte
		width  int
	}
	var regexBuf strings.Builder
	regexBuf.WriteByte('^')
	var fields []fieldRef
	for i := 0; i < len(pat); {
		if pat[i] == '\'' {
			if i+1 < len(pat) && pat[i+1] == '\'' {
				regexBuf.WriteString(regexp.QuoteMeta("'"))
				i += 2
				continue
			}
			endQ := strings.IndexByte(pat[i+1:], '\'')
			if endQ < 0 {
				return time.Time{}, false, false
			}
			regexBuf.WriteString(regexp.QuoteMeta(pat[i+1 : i+1+endQ]))
			i += endQ + 2
			continue
		}
		ch := pat[i]
		j := i + 1
		for j < len(pat) && pat[j] == ch {
			j++
		}
		cnt := j - i
		switch ch {
		case 'Y', 'y', 'u', 'x':
			if ch == 'x' && cnt <= 3 && len(fields) > 0 {
				regexBuf.WriteString(`(Z|[+-]\d{2}:?\d{2})`)
				fields = append(fields, fieldRef{letter: 'Z', width: cnt})
			} else {
				if cnt == 2 {
					regexBuf.WriteString(`(\d{2})`)
				} else {
					_, _ = fmt.Fprintf(&regexBuf, `([+-]?\d{%d,})`, cnt)
				}
				fields = append(fields, fieldRef{letter: 'Y', width: cnt})
			}
		case 'w':
			regexBuf.WriteString(`(\d{1,2})`)
			fields = append(fields, fieldRef{letter: 'w', width: cnt})
		case 'e', 'c':
			regexBuf.WriteString(`([1-7])`)
			fields = append(fields, fieldRef{letter: 'e', width: cnt})
		case 'E':
			regexBuf.WriteString(`([A-Za-z]+)`)
			fields = append(fields, fieldRef{letter: 'E', width: cnt})
		case 'H':
			regexBuf.WriteString(`(\d{1,2})`)
			fields = append(fields, fieldRef{letter: 'H', width: cnt})
		case 'm':
			regexBuf.WriteString(`(\d{1,2})`)
			fields = append(fields, fieldRef{letter: 'm', width: cnt})
		case 's':
			regexBuf.WriteString(`(\d{1,2})`)
			fields = append(fields, fieldRef{letter: 's', width: cnt})
		case 'S', 'n':
			regexBuf.WriteString(`(\d{1,9})`)
			fields = append(fields, fieldRef{letter: 'S', width: cnt})
		case 'Z', 'X':
			regexBuf.WriteString(`(Z|[+-]\d{2}:?\d{2})`)
			fields = append(fields, fieldRef{letter: 'Z', width: cnt})
		default:
			regexBuf.WriteString(regexp.QuoteMeta(pat[i:j]))
		}
		i = j
	}
	regexBuf.WriteByte('$')
	re, err := saferegex.Compile(regexBuf.String())
	if err != nil {
		return time.Time{}, false, false
	}
	m := re.FindStringSubmatch(strings.TrimSpace(input))
	if m == nil || len(m) != len(fields)+1 {
		return time.Time{}, false, false
	}
	weekYear, weekNum, isoDOW := 1970, 1, 1
	hour, minute, sec, nsec := 0, 0, 0, 0
	loc := time.UTC
	for idx, f := range fields {
		raw := m[idx+1]
		switch f.letter {
		case 'Y':
			v, err := strconv.Atoi(raw)
			if err != nil {
				return time.Time{}, false, false
			}
			if f.width == 2 {
				if v >= 70 {
					v += 1900
				} else {
					v += 2000
				}
			}
			weekYear = v
		case 'w':
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 || v > 53 {
				return time.Time{}, false, false
			}
			weekNum = v
		case 'e':
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 || v > 7 {
				return time.Time{}, false, false
			}
			isoDOW = v
		case 'E':
			low := strings.ToLower(raw)
			switch {
			case strings.HasPrefix(low, "mon"):
				isoDOW = 1
			case strings.HasPrefix(low, "tue"):
				isoDOW = 2
			case strings.HasPrefix(low, "wed"):
				isoDOW = 3
			case strings.HasPrefix(low, "thu"):
				isoDOW = 4
			case strings.HasPrefix(low, "fri"):
				isoDOW = 5
			case strings.HasPrefix(low, "sat"):
				isoDOW = 6
			case strings.HasPrefix(low, "sun"):
				isoDOW = 7
			default:
				return time.Time{}, false, false
			}
		case 'H':
			v, err := strconv.Atoi(raw)
			if err != nil || v < 0 || v > 23 {
				return time.Time{}, false, false
			}
			hour = v
		case 'm':
			v, err := strconv.Atoi(raw)
			if err != nil || v < 0 || v > 59 {
				return time.Time{}, false, false
			}
			minute = v
		case 's':
			v, err := strconv.Atoi(raw)
			if err != nil || v < 0 || v > 59 {
				return time.Time{}, false, false
			}
			sec = v
		case 'S':
			padded := raw + strings.Repeat("0", max(0, 9-len(raw)))
			if v, err := strconv.Atoi(padded[:9]); err == nil {
				nsec = v
			}
		case 'Z':
			if raw != "Z" && len(raw) >= 3 && (raw[0] == '+' || raw[0] == '-') {
				clean := strings.ReplaceAll(raw[1:], ":", "")
				if len(clean) == 2 {
					clean += "00"
				}
				if len(clean) == 4 {
					hh, e1 := strconv.Atoi(clean[:2])
					mm, e2 := strconv.Atoi(clean[2:4])
					if e1 == nil && e2 == nil {
						off := hh*3600 + mm*60
						if raw[0] == '-' {
							off = -off
						}
						loc = time.FixedZone(raw, off)
					}
				}
			}
		}
	}
	jan4 := time.Date(weekYear, time.January, 4, 0, 0, 0, 0, loc)
	jan4ISO := int(jan4.Weekday())
	if jan4ISO == 0 {
		jan4ISO = 7
	}
	week1Monday := jan4.AddDate(0, 0, -(jan4ISO - 1))
	targetDate := week1Monday.AddDate(0, 0, (weekNum-1)*7+(isoDOW-1))
	return time.Date(targetDate.Year(), targetDate.Month(), targetDate.Day(), hour, minute, sec, nsec, loc), !hasTimeTok, true
}

// ParseESDateBoundToEpochNanos parses default-format `date_nanos` inputs (`strict_date_optional_time_nanos||epoch_millis`,
// plus 19-digit epoch nanoseconds) and date math expressions into signed Unix epoch nanoseconds.
func ParseESDateBoundToEpochNanos(input string, now time.Time, roundUp bool) (int64, bool) {
	s := strings.TrimSpace(input)
	if s == "" {
		return 0, false
	}
	if len(s) == 4 && (strings.HasPrefix(s, "19") || strings.HasPrefix(s, "20") || strings.HasPrefix(s, "21")) {
		if t, err := time.Parse("2006", s); err == nil {
			t = t.UTC()
			if roundUp {
				t = t.AddDate(1, 0, 0).Add(-time.Nanosecond)
			}
			return safeTimeToEpochNanos(t)
		}
	}
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		if iv < 0 {
			return 0, false
		}
		if iv <= math.MaxInt64/1_000_000 {
			return iv * 1_000_000, true
		}
		return iv, true
	}

	var baseTime time.Time
	var mathExpr string
	dateOnlyPrefix := false

	if strings.HasPrefix(s, "now") {
		mathExpr = s[3:]
		if mathExpr != "" && mathExpr[0] != '+' && mathExpr[0] != '-' && mathExpr[0] != '/' {
			return 0, false
		}
		baseTime = now.UTC()
	} else if idx := strings.Index(s, "||"); idx >= 0 {
		prefix := strings.TrimSpace(s[:idx])
		mathExpr = strings.TrimSpace(s[idx+2:])
		if !isASCIIDigits4(prefix) {
			if iv, err := strconv.ParseInt(prefix, 10, 64); err == nil {
				if iv <= math.MaxInt64/1_000_000 && iv >= math.MinInt64/1_000_000 {
					baseTime = time.Unix(0, iv*1_000_000).UTC()
				} else {
					baseTime = time.Unix(0, iv).UTC()
				}
				goto applyNanosMath
			}
		}
		if t, ok := parseISODateString(prefix); ok {
			dateOnlyPrefix = isDateOnlyString(prefix)
			if roundUp && mathExpr == "" {
				if rt, rounded := roundUpPartialISODate(t, prefix, time.Nanosecond); rounded {
					t = rt
				}
			}
			baseTime = t
		} else {
			return 0, false
		}
	} else {
		t, ok := parseISODateString(s)
		if !ok {
			return 0, false
		}
		if roundUp {
			if rt, rounded := roundUpPartialISODate(t, s, time.Nanosecond); rounded {
				t = rt
			}
		}
		return safeTimeToEpochNanos(t)
	}

applyNanosMath:

	t, ok := applyESDateMathWithRoundNanos(baseTime, mathExpr, roundUp)
	if !ok {
		return 0, false
	}
	if roundUp && dateOnlyPrefix && mathExpr != "" && !strings.Contains(mathExpr, "/") && hasOnlyCalendarDayOrLargerOffsets(mathExpr) {
		t = t.AddDate(0, 0, 1).Add(-time.Nanosecond)
	}
	return safeTimeToEpochNanos(t)
}

func safeTimeToEpochNanos(t time.Time) (int64, bool) {
	t = t.UTC()
	sec := t.Unix()
	nsec := int64(t.Nanosecond())
	if sec < 0 || sec > 9223372036 {
		return 0, false
	}
	if sec == 9223372036 && nsec > 854775807 {
		return 0, false
	}
	return sec*1_000_000_000 + nsec, true
}

func parseScaledDecimalEpochToNanos(s string, scalePow10 int, allowAlreadyNanos bool) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	scale := int64(1)
	for i := 0; i < scalePow10; i++ {
		scale *= 10
	}
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		if iv <= math.MaxInt64/scale && iv >= math.MinInt64/scale {
			return iv * scale, true
		}
		if allowAlreadyNanos && (iv > 100_000_000_000_000 || iv < -100_000_000_000_000) {
			return iv, true
		}
		return 0, false
	}
	neg := false
	rest := s
	if strings.HasPrefix(rest, "-") {
		neg = true
		rest = rest[1:]
	} else if strings.HasPrefix(rest, "+") {
		rest = rest[1:]
	}
	if dot := strings.IndexByte(rest, '.'); dot >= 0 && !strings.ContainsAny(rest, "eE") {
		intPartStr := rest[:dot]
		fracPartStr := rest[dot+1:]
		if intPartStr == "" && fracPartStr == "" {
			return 0, false
		}
		var intPart int64
		if intPartStr != "" {
			var err error
			intPart, err = strconv.ParseInt(intPartStr, 10, 64)
			if err != nil || intPart < 0 || intPart > math.MaxInt64/scale {
				return 0, false
			}
		}
		for i := 0; i < len(fracPartStr); i++ {
			if fracPartStr[i] < '0' || fracPartStr[i] > '9' {
				return 0, false
			}
		}
		if len(fracPartStr) > scalePow10 {
			fracPartStr = fracPartStr[:scalePow10]
		} else {
			fracPartStr += strings.Repeat("0", scalePow10-len(fracPartStr))
		}
		fracVal, err := strconv.ParseInt(fracPartStr, 10, 64)
		if err != nil {
			return 0, false
		}
		total := intPart*scale + fracVal
		if neg {
			return -total, true
		}
		return total, true
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		scaled := f * float64(scale)
		if scaled >= float64(math.MinInt64) && scaled < float64(math.MaxInt64) {
			return int64(math.Round(scaled)), true
		}
	}
	return 0, false
}

func applyESDateMathWithRoundNanos(base time.Time, expr string, roundUp bool) (time.Time, bool) {
	t := base.UTC()
	i := 0
	for i < len(expr) {
		if expr[i] == '/' {
			i++
			if i >= len(expr) {
				return time.Time{}, false
			}
			switch expr[i] {
			case 'y', 'Y', 'M', 'w', 'W', 'd', 'D', 'h', 'H', 'm', 's':
				unit := expr[i]
				i++
				t = roundTimeToUnitWithDelta(t, unit, roundUp && i == len(expr), time.Nanosecond)
			default:
				return time.Time{}, false
			}
			continue
		}
		var sign int
		switch expr[i] {
		case '+':
			sign = 1
			i++
		case '-':
			sign = -1
			i++
		default:
			return time.Time{}, false
		}
		numStart := i
		for i < len(expr) && expr[i] >= '0' && expr[i] <= '9' {
			i++
		}
		if numStart == i || i >= len(expr) {
			return time.Time{}, false
		}
		n, err := strconv.Atoi(expr[numStart:i])
		if err != nil || n > 100000 {
			return time.Time{}, false
		}
		unit := expr[i]
		i++
		val := sign * n
		switch unit {
		case 'y', 'Y':
			t = t.AddDate(val, 0, 0)
		case 'M':
			t = t.AddDate(0, val, 0)
		case 'w', 'W':
			t = t.AddDate(0, 0, val*7)
		case 'd', 'D':
			t = t.AddDate(0, 0, val)
		case 'h', 'H':
			t = t.Add(time.Duration(val) * time.Hour)
		case 'm':
			t = t.Add(time.Duration(val) * time.Minute)
		case 's':
			t = t.Add(time.Duration(val) * time.Second)
		default:
			return time.Time{}, false
		}
	}
	return t, true
}

// ParseESDateBoundToEpochMillis parses ISO-8601 / RFC3339 date strings, epoch strings,
// and Elasticsearch date math expressions into Unix epoch milliseconds.
// When `roundUp` is true (used for inclusive upper bounds like `lte`), rounding units (`/d`, `/h`, etc.)
// and date-only strings (`"2024-01-15"`) round to the end of the interval (`23:59:59.999` for `/d`).
func ParseESDateBoundToEpochMillis(input string, now time.Time, roundUp bool) (int64, bool) {
	s := strings.TrimSpace(input)
	if s == "" {
		return 0, false
	}
	if len(s) == 4 && (strings.HasPrefix(s, "19") || strings.HasPrefix(s, "20") || strings.HasPrefix(s, "21")) {
		if t, err := time.Parse("2006", s); err == nil {
			t = t.UTC()
			if roundUp {
				t = t.AddDate(1, 0, 0).Add(-time.Millisecond)
			}
			return t.UnixMilli(), true
		}
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i, true
	}

	var baseTime time.Time
	var mathExpr string
	dateOnlyPrefix := false

	if strings.HasPrefix(s, "now") {
		mathExpr = s[3:]
		if mathExpr != "" && mathExpr[0] != '+' && mathExpr[0] != '-' && mathExpr[0] != '/' {
			return 0, false
		}
		baseTime = now.UTC()
	} else if idx := strings.Index(s, "||"); idx >= 0 {
		prefix := strings.TrimSpace(s[:idx])
		mathExpr = strings.TrimSpace(s[idx+2:])
		if isASCIIDigits4(prefix) {
			if t, ok := parseISODateString(prefix); ok {
				dateOnlyPrefix = isDateOnlyString(prefix)
				if roundUp && mathExpr == "" {
					if rt, rounded := roundUpPartialISODate(t, prefix, time.Millisecond); rounded {
						t = rt
					}
				}
				baseTime = t
			} else {
				return 0, false
			}
		} else if ms, err := strconv.ParseInt(prefix, 10, 64); err == nil {
			if ms > 1_000_000_000_000_000 || ms < -1_000_000_000_000_000 {
				ms /= 1_000_000
			}
			baseTime = time.UnixMilli(ms).UTC()
		} else if t, ok := parseISODateString(prefix); ok {
			dateOnlyPrefix = isDateOnlyString(prefix)
			if roundUp && mathExpr == "" {
				if rt, rounded := roundUpPartialISODate(t, prefix, time.Millisecond); rounded {
					t = rt
				}
			}
			baseTime = t
		} else {
			return 0, false
		}
	} else {
		t, ok := parseISODateString(s)
		if !ok {
			return 0, false
		}
		if roundUp {
			if rt, rounded := roundUpPartialISODate(t, s, time.Millisecond); rounded {
				t = rt
			}
		}
		return t.UnixMilli(), true
	}

	t, ok := applyESDateMathWithRound(baseTime, mathExpr, roundUp)
	if !ok {
		return 0, false
	}
	if roundUp && dateOnlyPrefix && mathExpr != "" && !strings.Contains(mathExpr, "/") && hasOnlyCalendarDayOrLargerOffsets(mathExpr) {
		t = t.AddDate(0, 0, 1).Add(-time.Millisecond)
	}
	return t.UnixMilli(), true
}

func hasOnlyCalendarDayOrLargerOffsets(expr string) bool {
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if c == '+' || c == '-' || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case 'y', 'Y', 'M', 'w', 'W', 'd', 'D':
		default:
			return false
		}
	}
	return true
}

func isDateOnlyString(s string) bool {
	return len(s) == 10 && (s[4] == '-' || s[4] == '/') && (s[7] == '-' || s[7] == '/')
}

func roundUpPartialISODate(t time.Time, s string, unitDelta time.Duration) (time.Time, bool) {
	if len(s) == 4 {
		return t.AddDate(1, 0, 0).Add(-unitDelta), true
	}
	if len(s) == 7 && (s[4] == '-' || s[4] == '/') {
		return t.AddDate(0, 1, 0).Add(-unitDelta), true
	}
	if isDateOnlyString(s) {
		return t.AddDate(0, 0, 1).Add(-unitDelta), true
	}
	return t, false
}

func isASCIIDigits4(s string) bool {
	return len(s) == 4 && esast.IsAllASCIIDigits(s)
}

func parseISODateString(s string) (time.Time, bool) {
	if len(s) >= 5 && s[0] == '-' && isASCIIDigits4(s[1:5]) {
		yr, err := strconv.Atoi(s[:5])
		if err == nil {
			surrogate := "2001"
			if yr%4 == 0 && (yr%100 != 0 || yr%400 == 0) {
				surrogate = "2000"
			}
			if t, ok := parseISODateString(surrogate + s[5:]); ok {
				return time.Date(yr, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location()).UTC(), true
			}
		}
		return time.Time{}, false
	}
	if isASCIIDigits4(s) {
		if t, err := time.Parse("2006", s); err == nil {
			return t.UTC(), true
		}
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999Z0700",
		"2006-01-02T15:04:05.000Z0700",
		"2006-01-02T15:04:05Z0700",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02T15:04Z07:00",
		"2006-01-02T15:04Z0700",
		"2006-01-02T15:04",
		"2006-01-02 15:04:05.999999999Z0700",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05.999",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"2006/01/02",
		"2006-01",
		"2006/01",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func applyESDateMathWithRound(base time.Time, expr string, roundUp bool) (time.Time, bool) {
	t := base.UTC()
	i := 0
	for i < len(expr) {
		if expr[i] == '/' {
			i++
			if i >= len(expr) {
				return time.Time{}, false
			}
			switch expr[i] {
			case 'y', 'Y', 'M', 'w', 'W', 'd', 'D', 'h', 'H', 'm', 's':
				unit := expr[i]
				i++
				t = roundTimeToUnit(t, unit, roundUp && i == len(expr))
			default:
				return time.Time{}, false
			}
			continue
		}
		var sign int
		switch expr[i] {
		case '+':
			sign = 1
			i++
		case '-':
			sign = -1
			i++
		default:
			return time.Time{}, false
		}
		numStart := i
		for i < len(expr) && expr[i] >= '0' && expr[i] <= '9' {
			i++
		}
		if numStart == i || i >= len(expr) {
			return time.Time{}, false
		}
		n, err := strconv.Atoi(expr[numStart:i])
		if err != nil || n > 100000 {
			return time.Time{}, false
		}
		unit := expr[i]
		i++
		val := sign * n
		switch unit {
		case 'y', 'Y':
			t = t.AddDate(val, 0, 0)
		case 'M':
			t = t.AddDate(0, val, 0)
		case 'w', 'W':
			t = t.AddDate(0, 0, val*7)
		case 'd', 'D':
			t = t.AddDate(0, 0, val)
		case 'h', 'H':
			t = t.Add(time.Duration(val) * time.Hour)
		case 'm':
			t = t.Add(time.Duration(val) * time.Minute)
		case 's':
			t = t.Add(time.Duration(val) * time.Second)
		default:
			return time.Time{}, false
		}
	}
	return t, true
}

func roundTimeToUnit(t time.Time, roundUnit byte, roundUp bool) time.Time {
	return roundTimeToUnitWithDelta(t, roundUnit, roundUp, time.Millisecond)
}

func roundTimeToUnitWithDelta(t time.Time, roundUnit byte, roundUp bool, eps time.Duration) time.Time {
	switch roundUnit {
	case 'y', 'Y':
		t = time.Date(t.Year(), 1, 1, 0, 0, 0, 0, time.UTC)
		if roundUp {
			t = t.AddDate(1, 0, 0).Add(-eps)
		}
	case 'M':
		t = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
		if roundUp {
			t = t.AddDate(0, 1, 0).Add(-eps)
		}
	case 'w', 'W':
		weekday := int(t.Weekday())
		if weekday == 0 {
			weekday = 7
		}
		t = time.Date(t.Year(), t.Month(), t.Day()-(weekday-1), 0, 0, 0, 0, time.UTC)
		if roundUp {
			t = t.AddDate(0, 0, 7).Add(-eps)
		}
	case 'd', 'D':
		t = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
		if roundUp {
			t = t.AddDate(0, 0, 1).Add(-eps)
		}
	case 'h', 'H':
		t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, time.UTC)
		if roundUp {
			t = t.Add(time.Hour - eps)
		}
	case 'm':
		t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), 0, 0, time.UTC)
		if roundUp {
			t = t.Add(time.Minute - eps)
		}
	case 's':
		t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
		if roundUp {
			t = t.Add(time.Second - eps)
		}
	}
	return t
}

func extractScalarValue(node any, path []string) any {
	if len(path) == 0 {
		return normalizeScalar(node)
	}
	if node == nil {
		return nil
	}
	switch curr := node.(type) {
	case map[string]any:
		if next, exists := curr[path[0]]; exists {
			if v := extractScalarValue(next, path[1:]); v != nil {
				return v
			}
		}
		for i := 2; i <= len(path); i++ {
			if next, exists := curr[strings.Join(path[:i], ".")]; exists {
				if v := extractScalarValue(next, path[i:]); v != nil {
					return v
				}
			}
		}
		return nil
	case []any:
		for _, elem := range curr {
			if v := extractScalarValue(elem, path); v != nil {
				return v
			}
		}
		return nil
	default:
		return nil
	}
}

func normalizeScalar(v any) any {
	switch val := v.(type) {
	case nil:
		return nil
	case []any:
		for _, elem := range val {
			if norm := normalizeScalar(elem); norm != nil {
				return norm
			}
		}
		return nil
	case map[string]any:
		if nameVal, ok := val["name"]; ok && nameVal != nil {
			return fmt.Sprintf("%v", nameVal)
		}
		b, _ := json.Marshal(val)
		return string(b)
	default:
		return val
	}
}

func extractStringSliceValuesWithNull(node any, path []string, lowercase bool, nullVal any) []string {
	return extractStringSliceValuesWithNullForBinding(node, path, FieldBinding{
		LowercaseNormalizer: lowercase,
		NullValue:           nullVal,
	}, nil)
}

func extractStringSliceValuesWithNullForBinding(node any, path []string, b FieldBinding, idx *IndexSchema) []string {
	var out []string
	collectStringsAtPathWithBinding(node, path, b, idx, &out)
	return out
}

func collectStringsAtPathWithBinding(node any, path []string, b FieldBinding, idx *IndexSchema, out *[]string) {
	if len(path) == 0 {
		if node == nil {
			if b.NullValue != nil {
				s := normalizeValueForBinding(fmt.Sprintf("%v", b.NullValue), b, idx)
				*out = append(*out, s)
			}
			return
		}
		switch v := node.(type) {
		case string:
			v = normalizeValueForBinding(v, b, idx)
			*out = append(*out, v)
		case []any:
			for _, item := range v {
				collectStringsAtPathWithBinding(item, nil, b, idx, out)
			}
		case map[string]any:
			return
		default:
			s := normalizeValueForBinding(fmt.Sprintf("%v", v), b, idx)
			*out = append(*out, s)
		}
		return
	}
	if node == nil {
		return
	}

	switch curr := node.(type) {
	case map[string]any:
		if next, ok := curr[path[0]]; ok {
			collectStringsAtPathWithBinding(next, path[1:], b, idx, out)
		}
		for i := 2; i <= len(path); i++ {
			if next, ok := curr[strings.Join(path[:i], ".")]; ok {
				collectStringsAtPathWithBinding(next, path[i:], b, idx, out)
			}
		}
	case []any:
		for _, elem := range curr {
			collectStringsAtPathWithBinding(elem, path, b, idx, out)
		}
	}
}

type nestedExtractedElem struct {
	m        map[string]any
	nestedID string
	parentID string
}

func joinNestedElemID(prefix string, idx int) string {
	s := strconv.Itoa(idx)
	if prefix == "" {
		return s
	}
	return prefix + "." + s
}

func splitNestedParentID(nestedID string) string {
	if dot := strings.LastIndexByte(nestedID, '.'); dot > 0 {
		return nestedID[:dot]
	}
	return ""
}

func extractNestedElementMapsWithIDs(node any, path []string, curPrefix string) []nestedExtractedElem {
	return extractNestedElementMapsWithSchemaAndIDs(nil, node, path, "", curPrefix)
}

func schemaHasNestedRootPath(s *IndexSchema, path string) bool {
	if s == nil || path == "" {
		return false
	}
	if _, ok := s.NestedRoots[path]; ok {
		return true
	}
	for _, nr := range s.NestedRootSpecs {
		if nr.Path == path {
			return true
		}
	}
	return false
}

func extractNestedElementMapsWithSchemaAndIDs(s *IndexSchema, node any, path []string, walkedPath string, curPrefix string) []nestedExtractedElem {
	if node == nil {
		return nil
	}
	if len(path) == 0 {
		switch v := node.(type) {
		case []any:
			var res []nestedExtractedElem
			for idx, item := range v {
				if m, ok := item.(map[string]any); ok {
					nid := joinNestedElemID(curPrefix, idx)
					res = append(res, nestedExtractedElem{
						m:        m,
						nestedID: nid,
						parentID: splitNestedParentID(nid),
					})
				}
			}
			return res
		case map[string]any:
			nid := joinNestedElemID(curPrefix, 0)
			return []nestedExtractedElem{{
				m:        v,
				nestedID: nid,
				parentID: splitNestedParentID(nid),
			}}
		}
		return nil
	}
	switch curr := node.(type) {
	case map[string]any:
		seg := path[0]
		nextWalked := seg
		if walkedPath != "" {
			nextWalked = walkedPath + "." + seg
		}
		if next, exists := curr[seg]; exists {
			nextPrefix := curPrefix
			if len(path) > 1 {
				if _, isSingleObj := next.(map[string]any); isSingleObj && schemaHasNestedRootPath(s, nextWalked) {
					nextPrefix = joinNestedElemID(curPrefix, 0)
				}
			}
			return extractNestedElementMapsWithSchemaAndIDs(s, next, path[1:], nextWalked, nextPrefix)
		}
		if len(path) > 1 {
			dotted := strings.Join(path, ".")
			if next, exists := curr[dotted]; exists {
				return extractNestedElementMapsWithSchemaAndIDs(s, next, nil, nextWalked, curPrefix)
			}
		}
		return nil
	case []any:
		var res []nestedExtractedElem
		for idx, elem := range curr {
			nextPrefix := joinNestedElemID(curPrefix, idx)
			res = append(res, extractNestedElementMapsWithSchemaAndIDs(s, elem, path, walkedPath, nextPrefix)...)
		}
		return res
	default:
		return nil
	}
}

func propagateCopyToCustomMultiFields(s *IndexSchema, row map[string]any, targetField string, srcVals []any, getNow func() time.Time, recordIgnored func(string)) error {
	if s == nil || len(s.Fields) == 0 || len(srcVals) == 0 {
		return nil
	}
	var candidates []FieldBinding
	if s.hasPrecomputedFlags {
		candidates = s.copyToCustomSubfields[targetField]
	} else {
		targetPrefix := targetField + "."
		for subK, subB := range s.Fields {
			if !strings.HasPrefix(subK, targetPrefix) || subK == targetField+".keyword" || subB.AliasTarget != "" {
				continue
			}
			if strings.Join(subB.SourceJSONPath, ".") != targetField || subB.ColumnName == "" {
				continue
			}
			if subB.ESFieldPath == "" {
				subB.ESFieldPath = subK
			}
			candidates = append(candidates, subB)
		}
	}
	for _, subB := range candidates {
		subK := subB.ESFieldPath
		subB = s.withEffectiveDefaults(subB)
		switch subB.Kind {
		case StoragePromotedArray, StorageNestedSubfield:
			isLargeIntArr := subB.Kind == StoragePromotedArray && (subB.DorisType == DorisLargeInt || subB.DorisType == DorisLargeIntArray)
			var cur []string
			var curNums []json.Number
			if isLargeIntArr {
				if existing, ok := row[subB.ColumnName].([]json.Number); ok {
					curNums = append(curNums, existing...)
				}
			} else {
				if existing, ok := row[subB.ColumnName].([]string); ok {
					cur = append(cur, existing...)
				}
			}
			for _, rv := range srcVals {
				if rv == nil {
					continue
				}
				sv := fmt.Sprintf("%v", rv)
				if subB.IgnoreAbove > 0 && utf8.RuneCountInString(sv) > subB.IgnoreAbove {
					continue
				}
				if isTypedNonStringBinding(subB) {
					if strVal, isStr := rv.(string); isStr && strings.TrimSpace(strVal) == "" && subB.ESType != "version" && (subB.Coerce == nil || *subB.Coerce) {
						continue
					}
					coerced := coerceScalarBindingForDorisWithSchema(s, rv, subB, getNow())
					if coerced == nil {
						if subB.IgnoreMalformed != nil && *subB.IgnoreMalformed {
							if recordIgnored != nil {
								recordIgnored(subK)
							}
							continue
						}
						return fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]", subK, subB.ESType)
					}
					if isLargeIntArr {
						if subB.ESType == "unsigned_long" {
							if u, okU := parseExactUint64(rv); okU && u > uint64(math.MaxInt64) {
								curNums = append(curNums, json.Number(strconv.FormatUint(u, 10)))
								continue
							}
						}
						curNums = append(curNums, json.Number(formatCoercedArrayElement(coerced)))
						continue
					}
					if subB.ESType == "unsigned_long" {
						if u, okU := parseExactUint64(rv); okU && u > uint64(math.MaxInt64) {
							cur = append(cur, strconv.FormatUint(u, 10))
							continue
						}
					}
					sv = formatCoercedArrayElement(coerced)
				} else if subB.NormalizerName != "" || subB.LowercaseNormalizer {
					sv = normalizeValueForBinding(sv, subB, s)
				}
				if isLargeIntArr {
					curNums = append(curNums, json.Number(sv))
				} else {
					cur = append(cur, sv)
				}
			}
			if isLargeIntArr && len(curNums) > 0 {
				row[subB.ColumnName] = curNums
			} else if len(cur) > 0 {
				row[subB.ColumnName] = cur
			}
		case StoragePromotedScalar:
			if isTypedNonStringBinding(subB) {
				for _, rv := range srcVals {
					if rv == nil {
						continue
					}
					if subB.IgnoreAbove > 0 && utf8.RuneCountInString(fmt.Sprintf("%v", rv)) > subB.IgnoreAbove {
						continue
					}
					if strVal, isStr := rv.(string); isStr && strings.TrimSpace(strVal) == "" && subB.ESType != "version" && (subB.Coerce == nil || *subB.Coerce) {
						continue
					}
					coerced := coerceScalarBindingForDorisWithSchema(s, rv, subB, getNow())
					if coerced == nil {
						if subB.IgnoreMalformed != nil && *subB.IgnoreMalformed {
							if recordIgnored != nil {
								recordIgnored(subK)
							}
							continue
						}
						return fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]", subK, subB.ESType)
					}
					if existing, exists := row[subB.ColumnName]; !exists || existing == nil {
						row[subB.ColumnName] = coerced
					}
				}
			} else {
				var filtered []string
				for _, rv := range srcVals {
					if rv == nil {
						continue
					}
					sv := fmt.Sprintf("%v", rv)
					if subB.NormalizerName != "" || subB.LowercaseNormalizer {
						sv = normalizeValueForBinding(sv, subB, s)
					}
					if subB.IgnoreAbove > 0 && utf8.RuneCountInString(sv) > subB.IgnoreAbove {
						continue
					}
					filtered = append(filtered, sv)
				}
				if len(filtered) > 0 {
					joined := strings.Join(filtered, " ")
					if existing, exists := row[subB.ColumnName]; exists && existing != nil {
						row[subB.ColumnName] = fmt.Sprintf("%v %s", existing, joined)
					} else {
						row[subB.ColumnName] = joined
					}
				}
			}
		}
	}
	return nil
}

func buildVariantDocPayloadInternal(trimmed []byte, parsedDoc map[string]any, prunedDynamic bool, s *IndexSchema, allowInPlace bool) (json.RawMessage, error) {
	if !allowInPlace {
		if err := validateDocumentNestingDepth(parsedDoc, 1, maxVariantNormalizeDepth); err != nil {
			return nil, err
		}
	}
	var enabledFalsePaths [][]string
	if s != nil {
		if s.enabledFalsePaths != nil {
			enabledFalsePaths = s.enabledFalsePaths
		} else {
			for _, b := range s.Fields {
				if b.EnabledFalse && len(b.SourceJSONPath) > 0 {
					enabledFalsePaths = append(enabledFalsePaths, b.SourceJSONPath)
				}
			}
		}
	}
	hasDotted := hasAnyDottedKeyInMap(parsedDoc)
	if !prunedDynamic && len(enabledFalsePaths) == 0 && !hasDotted {
		return json.RawMessage(trimmed), nil
	}
	if (prunedDynamic || allowInPlace) && parsedDoc != nil {
		modified := prunedDynamic
		for _, p := range enabledFalsePaths {
			if deletePathInMap(parsedDoc, p) {
				modified = true
			}
		}
		normDoc, normMod, err := normalizeVariantDocMapWithDepth(parsedDoc, s, "", 1, maxVariantNormalizeDepth)
		if err != nil {
			return nil, err
		}
		if normMod && normDoc != nil {
			parsedDoc = normDoc
			modified = true
		} else if prunedDynamic && normDoc != nil {
			parsedDoc = normDoc
		}
		if !modified {
			return json.RawMessage(trimmed), nil
		}
		b, err := json.Marshal(parsedDoc)
		if err != nil {
			return json.RawMessage(trimmed), nil
		}
		return json.RawMessage(b), nil
	}
	var docMap map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&docMap); err != nil || docMap == nil {
		return json.RawMessage(trimmed), nil
	}
	if err := validateDocumentNestingDepth(docMap, 1, maxVariantNormalizeDepth); err != nil {
		return nil, err
	}
	modified := false
	for _, p := range enabledFalsePaths {
		if deletePathInMap(docMap, p) {
			modified = true
		}
	}
	normDoc, normMod, err := normalizeVariantDocMapWithDepth(docMap, s, "", 1, maxVariantNormalizeDepth)
	if err != nil {
		return nil, err
	}
	if normMod {
		docMap = normDoc
		modified = true
	}
	if !modified {
		return json.RawMessage(trimmed), nil
	}
	b, err := json.Marshal(docMap)
	if err != nil {
		return json.RawMessage(trimmed), nil
	}
	return json.RawMessage(b), nil
}

func hasAnyDottedKeyInMap(v any) bool {
	return hasAnyDottedKeyInMapDepth(v, 1, maxVariantNormalizeDepth)
}

func hasAnyDottedKeyInMapDepth(v any, depth, maxDepth int) bool {
	if depth > maxDepth {
		return true
	}
	switch tv := v.(type) {
	case map[string]any:
		for k, val := range tv {
			if strings.IndexByte(k, '.') >= 0 {
				return true
			}
			if hasAnyDottedKeyInMapDepth(val, depth+1, maxDepth) {
				return true
			}
		}
	case []any:
		for _, elem := range tv {
			if hasAnyDottedKeyInMapDepth(elem, depth+1, maxDepth) {
				return true
			}
		}
	}
	return false
}

func mergeVariantValueWithDepth(dst, src any, depth, maxDepth int) (any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("illegal_argument_exception: Document nesting depth exceeds limit [%d]", maxDepth)
	}
	if dst == nil {
		return src, nil
	}
	if src == nil {
		return dst, nil
	}
	if dm, dIsMap := dst.(map[string]any); dIsMap {
		if sm, sIsMap := src.(map[string]any); sIsMap {
			merged := make(map[string]any, len(dm)+len(sm))
			for k, v := range dm {
				merged[k] = v
			}
			for k, v := range sm {
				if prev, exists := merged[k]; exists {
					mv, err := mergeVariantValueWithDepth(prev, v, depth+1, maxDepth)
					if err != nil {
						return nil, err
					}
					merged[k] = mv
				} else {
					merged[k] = v
				}
			}
			return merged, nil
		}
		return dst, nil
	}
	if _, sIsMap := src.(map[string]any); sIsMap {
		return src, nil
	}
	var out []any
	if ds, ok := dst.([]any); ok {
		out = append(out, ds...)
	} else {
		out = append(out, dst)
	}
	if ss, ok := src.([]any); ok {
		out = append(out, ss...)
	} else {
		out = append(out, src)
	}
	return out, nil
}

func normalizeVariantDocSliceWithDepth(arr []any, s *IndexSchema, prefix string, depth, maxDepth int) ([]any, bool, error) {
	if depth > maxDepth {
		return nil, false, fmt.Errorf("illegal_argument_exception: Document nesting depth exceeds limit [%d]", maxDepth)
	}
	if len(arr) == 0 {
		return arr, false, nil
	}
	modified := false
	var out []any
	ensureOut := func() {
		if out == nil {
			out = make([]any, len(arr))
			copy(out, arr)
		}
	}
	for i, elem := range arr {
		switch tv := elem.(type) {
		case map[string]any:
			sub, subMod, err := normalizeVariantDocMapWithDepth(tv, s, prefix, depth+1, maxDepth)
			if err != nil {
				return nil, false, err
			}
			if subMod {
				ensureOut()
				out[i] = sub
				modified = true
			}
		case []any:
			sub, subMod, err := normalizeVariantDocSliceWithDepth(tv, s, prefix, depth+1, maxDepth)
			if err != nil {
				return nil, false, err
			}
			if subMod {
				ensureOut()
				out[i] = sub
				modified = true
			}
		}
	}
	if !modified {
		return arr, false, nil
	}
	return out, true, nil
}

func normalizeVariantDocMapWithDepth(m map[string]any, s *IndexSchema, prefix string, depth, maxDepth int) (map[string]any, bool, error) {
	if depth > maxDepth {
		return nil, false, fmt.Errorf("illegal_argument_exception: Document nesting depth exceeds limit [%d]", maxDepth)
	}
	if len(m) == 0 {
		return m, false, nil
	}
	subFalse := isSubobjectsFalseAtPrefix(s, prefix)
	nonDotted := make([]string, 0, len(m))
	dotted := make([]string, 0)
	for k := range m {
		if !subFalse && strings.IndexByte(k, '.') > 0 {
			if _, ok := countKeyDotDepthBounded(k, depth, maxDepth); !ok {
				return nil, false, fmt.Errorf("illegal_argument_exception: Document nesting depth exceeds limit [%d]", maxDepth)
			}
			dotted = append(dotted, k)
		} else {
			nonDotted = append(nonDotted, k)
		}
	}
	sort.Strings(nonDotted)
	sort.Strings(dotted)

	modified := len(dotted) > 0
	out := make(map[string]any, len(m))
	for _, k := range nonDotted {
		out[k] = m[k]
	}
	for _, k := range dotted {
		dotIdx := strings.IndexByte(k, '.')
		head := k[:dotIdx]
		tail := k[dotIdx+1:]
		if tail == "" {
			out[k] = m[k]
			continue
		}
		nested := map[string]any{tail: m[k]}
		if existing, exists := out[head]; exists {
			mv, err := mergeVariantValueWithDepth(existing, nested, depth+1, maxDepth)
			if err != nil {
				return nil, false, err
			}
			out[head] = mv
		} else {
			out[head] = nested
		}
	}
	childKeys := make([]string, 0, len(out))
	for k := range out {
		childKeys = append(childKeys, k)
	}
	sort.Strings(childKeys)
	for _, k := range childKeys {
		childPrefix := k
		if prefix != "" {
			childPrefix = prefix + "." + k
		}
		switch tv := out[k].(type) {
		case map[string]any:
			sub, subMod, err := normalizeVariantDocMapWithDepth(tv, s, childPrefix, depth+1, maxDepth)
			if err != nil {
				return nil, false, err
			}
			if subMod {
				out[k] = sub
				modified = true
			}
		case []any:
			sub, subMod, err := normalizeVariantDocSliceWithDepth(tv, s, childPrefix, depth, maxDepth)
			if err != nil {
				return nil, false, err
			}
			if subMod {
				out[k] = sub
				modified = true
			}
		}
	}
	if !modified {
		return m, false, nil
	}
	return out, true, nil
}

func isPrimaryFieldBinding(b FieldBinding) bool {
	return len(b.SourceJSONPath) > 0 && b.ESFieldPath == strings.Join(b.SourceJSONPath, ".")
}

func replacePathSliceInMap(curr map[string]any, path []string, validLeafs []any) bool {
	if len(path) == 0 || curr == nil {
		return false
	}
	dotFull := strings.Join(path, ".")
	if _, ok := curr[dotFull]; ok {
		curr[dotFull] = validLeafs
		return true
	}
	if len(path) == 1 {
		return false
	}
	next, exists := curr[path[0]]
	if !exists {
		return false
	}
	switch tv := next.(type) {
	case map[string]any:
		return replacePathSliceInMap(tv, path[1:], validLeafs)
	case []any:
		replaced := false
		for _, elem := range tv {
			if em, ok := elem.(map[string]any); ok {
				if replacePathSliceInMap(em, path[1:], validLeafs) {
					replaced = true
				}
			}
		}
		return replaced
	}
	return false
}

func cleanMalformedNestedLeafInMap(curr map[string]any, path []string, b FieldBinding, now time.Time) bool {
	if len(path) == 0 || curr == nil {
		return false
	}
	dotFull := strings.Join(path, ".")
	if val, ok := curr[dotFull]; ok {
		cleaned, keep, changed := cleanMalformedNestedLeafValue(val, b, now)
		if !keep {
			delete(curr, dotFull)
			return true
		}
		if changed {
			curr[dotFull] = cleaned
			return true
		}
		return false
	}
	if len(path) == 1 {
		return false
	}
	next, exists := curr[path[0]]
	if !exists {
		return false
	}
	switch tv := next.(type) {
	case map[string]any:
		return cleanMalformedNestedLeafInMap(tv, path[1:], b, now)
	case []any:
		modified := false
		for _, elem := range tv {
			if em, ok := elem.(map[string]any); ok {
				if cleanMalformedNestedLeafInMap(em, path[1:], b, now) {
					modified = true
				}
			}
		}
		return modified
	}
	return false
}

func cleanMalformedNestedLeafValue(val any, b FieldBinding, now time.Time) (any, bool, bool) {
	if val == nil {
		return nil, true, false
	}
	if arr, isSlice := val.([]any); isSlice {
		if b.ESType == "geo_point" && isGeoLonLatPair(arr) {
			if _, _, _, ok := parseAndFormatGeoPointValue(arr); !ok {
				return nil, false, true
			}
			return val, true, false
		}
		out := make([]any, 0, len(arr))
		changed := false
		for _, item := range arr {
			cItem, keep, itemChanged := cleanMalformedNestedLeafValue(item, b, now)
			if !keep {
				changed = true
				continue
			}
			if itemChanged {
				changed = true
			}
			out = append(out, cItem)
		}
		if len(out) == 0 {
			return nil, false, true
		}
		return out, true, changed
	}
	if m, isMap := val.(map[string]any); isMap {
		if b.ESType == "geo_point" {
			cands := extractGeoPointCandidatesWithNull(map[string]any{"v": m}, []string{"v"}, b.NullValue)
			if len(cands) == 0 || coerceScalarBindingForDoris(cands[0], b, now) == nil {
				return nil, false, true
			}
			return val, true, false
		}
		if b.ESType != "object" && b.ESType != "flattened" {
			return nil, false, true
		}
		return val, true, false
	}
	if isTypedNonStringBinding(b) {
		if b.ESType == "geo_point" {
			cands := extractGeoPointCandidatesWithNull(map[string]any{"v": val}, []string{"v"}, b.NullValue)
			if len(cands) == 0 || coerceScalarBindingForDoris(cands[0], b, now) == nil {
				return nil, false, true
			}
			return val, true, false
		}
		if strVal, isStr := val.(string); isStr && strings.TrimSpace(strVal) == "" && b.ESType != "ip" && (b.Coerce == nil || *b.Coerce) {
			return nil, false, true
		}
		if coerceScalarBindingForDoris(val, b, now) == nil {
			return nil, false, true
		}
	}
	return val, true, false
}

func deletePathInMap(curr map[string]any, path []string) bool {
	if len(path) == 0 || curr == nil {
		return false
	}
	dotFull := strings.Join(path, ".")
	dotPrefix := dotFull + "."
	removed := false
	for k := range curr {
		if k == dotFull || strings.HasPrefix(k, dotPrefix) {
			delete(curr, k)
			removed = true
		}
	}
	if len(path) == 1 {
		return removed
	}
	next, exists := curr[path[0]]
	if !exists {
		return removed
	}
	switch tv := next.(type) {
	case map[string]any:
		if deletePathInMap(tv, path[1:]) {
			removed = true
		}
	case []any:
		for _, elem := range tv {
			if em, ok := elem.(map[string]any); ok {
				if deletePathInMap(em, path[1:]) {
					removed = true
				}
			}
		}
	}
	return removed
}

func isStrictLeafESType(esType string) bool {
	switch strings.ToLower(strings.TrimSpace(esType)) {
	case "text", "match_only_text", "keyword", "constant_keyword", "counted_keyword", "wildcard", "ip", "murmur3",
		"long", "unsigned_long", "integer", "short", "byte", "token_count",
		"double", "float", "half_float", "scaled_float", "rank_feature", "boolean", "date", "date_nanos",
		"version", "search_as_you_type", "annotated-text", "annotated_text":
		return true
	default:
		return false
	}
}

func hasArrayValueAtPath(node any, path []string) bool {
	if node == nil {
		return false
	}
	if len(path) == 0 {
		_, isArr := node.([]any)
		return isArr
	}
	switch curr := node.(type) {
	case map[string]any:
		if next, exists := curr[path[0]]; exists {
			if hasArrayValueAtPath(next, path[1:]) {
				return true
			}
		}
		for i := 2; i <= len(path); i++ {
			if next, exists := curr[strings.Join(path[:i], ".")]; exists {
				if hasArrayValueAtPath(next, path[i:]) {
					return true
				}
			}
		}
	case []any:
		for _, elem := range curr {
			if hasArrayValueAtPath(elem, path) {
				return true
			}
		}
	}
	return false
}

func isStrictLeafFieldWithoutSubprops(s *IndexSchema, b FieldBinding) bool {
	if b.AliasTarget != "" || DefaultMultiValuedPaths[b.ESFieldPath] {
		return false
	}
	if !isStrictLeafESType(b.ESType) {
		return false
	}
	if s != nil {
		srcDot := strings.Join(b.SourceJSONPath, ".")
		prefix := srcDot + "."
		for _, other := range s.Fields {
			if len(other.SourceJSONPath) > len(b.SourceJSONPath) && strings.HasPrefix(strings.Join(other.SourceJSONPath, "."), prefix) {
				return false
			}
		}
	}
	return true
}

func hasObjectValueAtPath(node any, path []string) bool {
	if node == nil {
		return false
	}
	if len(path) == 0 {
		switch v := node.(type) {
		case map[string]any:
			return true
		case []any:
			for _, elem := range v {
				if hasObjectValueAtPath(elem, nil) {
					return true
				}
			}
		}
		return false
	}
	switch curr := node.(type) {
	case map[string]any:
		if next, exists := curr[path[0]]; exists {
			if hasObjectValueAtPath(next, path[1:]) {
				return true
			}
		}
		for i := 2; i <= len(path); i++ {
			if next, exists := curr[strings.Join(path[:i], ".")]; exists {
				if hasObjectValueAtPath(next, path[i:]) {
					return true
				}
			}
		}
	case []any:
		for _, elem := range curr {
			if hasObjectValueAtPath(elem, path) {
				return true
			}
		}
	}
	return false
}

func collectAllTextWithSchema(node any, s *IndexSchema, curPath []string, sb *strings.Builder) {
	collectAllTextWithSchemaIgnoreAbove(node, s, curPath, 0, sb)
}

func collectAllTextWithSchemaIgnoreAbove(node any, s *IndexSchema, curPath []string, ignoreAbove int, sb *strings.Builder) {
	switch v := node.(type) {
	case string:
		if v != "" {
			if ignoreAbove > 0 && utf8.RuneCountInString(v) > ignoreAbove {
				return
			}
			if sb.Len() > 0 {
				sb.WriteByte(' ')
			}
			sb.WriteString(v)
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		basePathLen := len(curPath)
		for _, k := range keys {
			curPath = curPath[:basePathLen]
			if k == "__ignored_source" {
				continue
			}
			if k == "_r" && len(curPath) > 0 && s != nil && IsRangeFieldType(s.ResolveField(strings.Join(curPath, ".")).ESType) {
				continue
			}
			if k == "_h" && len(curPath) > 0 && s != nil && s.ResolveField(strings.Join(curPath, ".")).ESType == "histogram" {
				continue
			}
			nextPath := append(curPath, k)
			var b FieldBinding
			if s != nil && len(s.Fields) > 0 {
				var dotPath string
				if len(nextPath) == 1 {
					dotPath = k
				} else {
					dotPath = strings.Join(nextPath, ".")
				}
				b = s.ResolveField(dotPath)
				if b.EnabledFalse {
					continue
				}
				if b.NotIndexed {
					hasIndexedCopyOrSub := false
					if b.KeywordCompanion != "" {
						if kwB, ok := s.Fields[dotPath+".keyword"]; ok && !kwB.NotIndexed && !kwB.EnabledFalse {
							hasIndexedCopyOrSub = true
						}
					}
					if !hasIndexedCopyOrSub {
						for _, ct := range b.CopyTo {
							tb := s.ResolveField(ct)
							if !tb.NotIndexed && !tb.EnabledFalse {
								hasIndexedCopyOrSub = true
								break
							}
						}
					}
					if !hasIndexedCopyOrSub {
						continue
					}
				}
			}
			childIgnoreAbove := b.IgnoreAbove
			if childIgnoreAbove <= 0 {
				childIgnoreAbove = ignoreAbove
			}
			if v[k] == nil && b.NullValue != nil && !b.NotIndexed && !b.EnabledFalse {
				collectAllTextWithSchemaIgnoreAbove(fmt.Sprintf("%v", b.NullValue), s, nextPath, childIgnoreAbove, sb)
				continue
			}
			collectAllTextWithSchemaIgnoreAbove(v[k], s, nextPath, childIgnoreAbove, sb)
		}
	case []any:
		for _, child := range v {
			collectAllTextWithSchemaIgnoreAbove(child, s, curPath, ignoreAbove, sb)
		}
	}
}

func docHasExplicitFieldPath(doc map[string]any, segs []string) bool {
	if len(doc) == 0 || len(segs) == 0 {
		return false
	}
	if val, exists := doc[segs[0]]; exists {
		if len(segs) == 1 {
			return true
		}
		if docValueHasExplicitFieldPath(val, segs[1:]) {
			return true
		}
	}
	if len(segs) > 1 {
		full := strings.Join(segs, ".")
		if _, exists := doc[full]; exists {
			return true
		}
		for k := 2; k < len(segs); k++ {
			prefix := strings.Join(segs[:k], ".")
			if val, exists := doc[prefix]; exists {
				if docValueHasExplicitFieldPath(val, segs[k:]) {
					return true
				}
			}
		}
	}
	return false
}

func docValueHasExplicitFieldPath(val any, segs []string) bool {
	if len(segs) == 0 {
		return true
	}
	switch v := val.(type) {
	case map[string]any:
		return docHasExplicitFieldPath(v, segs)
	case []any:
		for _, elem := range v {
			if docValueHasExplicitFieldPath(elem, segs) {
				return true
			}
		}
	}
	return false
}

func parseExactVectorSignedByte(elem any) (int64, bool) {
	switch v := elem.(type) {
	case int:
		return int64(v), v >= -128 && v <= 127
	case int64:
		return v, v >= -128 && v <= 127
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v < -128 || v > 127 {
			return 0, false
		}
		return int64(v), true
	case json.Number:
		s := v.String()
		if !strings.ContainsAny(s, ".eE") {
			iv, err := v.Int64()
			return iv, err == nil && iv >= -128 && iv <= 127
		}
		f, err := v.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f || f < -128 || f > 127 {
			return 0, false
		}
		return int64(f), true
	default:
		return 0, false
	}
}

func normalizeVectorL2F64(vec []float64) []float64 {
	var sumSq float64
	for _, v := range vec {
		sumSq += v * v
	}
	if sumSq <= 0 || math.IsNaN(sumSq) || math.IsInf(sumSq, 0) {
		return vec
	}
	norm := math.Sqrt(sumSq)
	out := make([]float64, len(vec))
	for i, v := range vec {
		out[i] = v / norm
	}
	return out
}

func extractAndValidateTypedVectorValues(node any, path []string, b FieldBinding) ([]float64, bool, error) {
	return extractAndValidateTypedVectorValuesWithMode(node, path, b, true)
}

func extractAndValidateTypedVectorValuesWithMode(node any, path []string, b FieldBinding, es8Mode bool) ([]float64, bool, error) {
	if node == nil {
		return nil, false, nil
	}
	dimErrPfx := "mapper_parsing_exception"
	if es8Mode {
		dimErrPfx = "document_parsing_exception"
	}
	if len(path) == 0 {
		elemType := strings.ToLower(strings.TrimSpace(b.VectorElementType))
		if elemType == "" {
			elemType = "float"
		}
		dims := b.VectorDims
		var out []float64
		switch elemType {
		case "bit":
			if hexStr, isStr := node.(string); isStr {
				bits, err := esast.ExpandHexBitVector(hexStr)
				if err != nil {
					return nil, true, fmt.Errorf("mapper_parsing_exception: failed to parse bit vector field [%s]: %w", b.ESFieldPath, err)
				}
				if dims > 0 && len(bits) != dims {
					return nil, true, esWireError(fmt.Sprintf("%s: vector field [%s] expected [%d] bit dimensions, got [%d]", dimErrPfx, b.ESFieldPath, dims, len(bits)))
				}
				out = bits
			} else if arr, isArr := node.([]any); isArr {
				if len(arr) == 0 {
					return nil, true, fmt.Errorf("mapper_parsing_exception: failed to parse bit vector field [%s]: empty array", b.ESFieldPath)
				}
				if dims > 0 && len(arr)*8 != dims {
					return nil, true, esWireError(fmt.Sprintf("%s: bit vector field [%s] with dims [%d] expects [%d] byte elements, got [%d]", dimErrPfx, b.ESFieldPath, dims, dims/8, len(arr)))
				}
				out = make([]float64, 0, len(arr)*8)
				for _, elem := range arr {
					iv, ok := parseExactVectorSignedByte(elem)
					if !ok {
						return nil, true, fmt.Errorf("mapper_parsing_exception: bit vector field [%s] byte elements must be integers in [-128, 127]", b.ESFieldPath)
					}
					ub := uint8(int8(iv)) // #nosec G115 -- validated in [-128, 127] above
					for bit := 7; bit >= 0; bit-- {
						if (ub & (1 << uint(bit))) != 0 {
							out = append(out, 1.0)
						} else {
							out = append(out, 0.0)
						}
					}
				}
			} else {
				return nil, true, fmt.Errorf("mapper_parsing_exception: failed to parse bit vector field [%s] of type [%s]", b.ESFieldPath, b.ESType)
			}
		case "byte":
			if hexStr, isStr := node.(string); isStr {
				decoded, err := esast.DecodeHexSignedByteVector(hexStr)
				if err != nil {
					return nil, true, fmt.Errorf("mapper_parsing_exception: failed to parse byte vector field [%s]: %w", b.ESFieldPath, err)
				}
				if dims > 0 && len(decoded) != dims {
					if len(decoded) > dims {
						return nil, true, esWireError(fmt.Sprintf("%s: Field [%s] of type [dense_vector] has more dimensions than defined in the mapping: [%d] > [%d]", dimErrPfx, b.ESFieldPath, len(decoded), dims))
					}
					return nil, true, esWireError(fmt.Sprintf("%s: The [dense_vector] field [%s] has a different number of dimensions [%d] than defined in the mapping [%d]", dimErrPfx, b.ESFieldPath, len(decoded), dims))
				}
				out = decoded
			} else {
				arr, ok := node.([]any)
				if !ok || len(arr) == 0 {
					return nil, true, fmt.Errorf("mapper_parsing_exception: failed to parse byte vector field [%s] of type [%s]", b.ESFieldPath, b.ESType)
				}
				if dims > 0 && len(arr) != dims {
					if len(arr) > dims {
						return nil, true, esWireError(fmt.Sprintf("%s: Field [%s] of type [dense_vector] has more dimensions than defined in the mapping: [%d] > [%d]", dimErrPfx, b.ESFieldPath, len(arr), dims))
					}
					return nil, true, esWireError(fmt.Sprintf("%s: The [dense_vector] field [%s] has a different number of dimensions [%d] than defined in the mapping [%d]", dimErrPfx, b.ESFieldPath, len(arr), dims))
				}
				out = make([]float64, 0, len(arr))
				for _, elem := range arr {
					iv, okByte := parseExactVectorSignedByte(elem)
					if !okByte {
						return nil, true, fmt.Errorf("mapper_parsing_exception: byte vector field [%s] elements must be integers in [-128, 127]", b.ESFieldPath)
					}
					out = append(out, float64(iv))
				}
			}
		default:
			if _, isStr := node.(string); isStr {
				return nil, true, fmt.Errorf("mapper_parsing_exception: Failed to parse object: expecting token of type [START_ARRAY] but found [VALUE_STRING]")
			}
			vec, present, valid := extractAndValidateVectorValues(node, nil, 0)
			if !present {
				return nil, false, nil
			}
			if !valid {
				return nil, true, fmt.Errorf("mapper_parsing_exception: failed to parse vector field [%s] of type [%s]", b.ESFieldPath, b.ESType)
			}
			if dims > 0 && len(vec) != dims {
				if len(vec) > dims {
					return nil, true, esWireError(fmt.Sprintf("%s: Field [%s] of type [dense_vector] has more dimensions than defined in the mapping: [%d] > [%d]", dimErrPfx, b.ESFieldPath, len(vec), dims))
				}
				return nil, true, esWireError(fmt.Sprintf("%s: The [dense_vector] field [%s] has a different number of dimensions [%d] than defined in the mapping [%d]", dimErrPfx, b.ESFieldPath, len(vec), dims))
			}
			out = vec
		}
		if !b.NotIndexed && (b.ESType == "dense_vector" || b.ESType == "knn_vector") {
			metric := strings.ToLower(strings.TrimSpace(b.VectorMetric))
			if metric == "" && elemType != "bit" {
				metric = "cosine"
			}
			if metric == "cosine" {
				var sumSq float64
				for _, fv := range out {
					sumSq += fv * fv
				}
				if sumSq == 0 {
					return nil, true, fmt.Errorf("mapper_parsing_exception: Zero-magnitude vectors are not supported when using [cosine] similarity on field [%s]", b.ESFieldPath)
				}
			} else if metric == "dot_product" && elemType == "float" {
				var sumSq float64
				for _, fv := range out {
					sumSq += fv * fv
				}
				if math.Abs(sumSq-1.0) > 1e-4 {
					return nil, true, fmt.Errorf("illegal_argument_exception: The [dot_product] similarity can only be used with unit-length vectors on field [%s]", b.ESFieldPath)
				}
			}
		}
		return out, true, nil
	}
	m, ok := node.(map[string]any)
	if !ok {
		return nil, false, nil
	}
	if next, exists := m[path[0]]; exists {
		return extractAndValidateTypedVectorValuesWithMode(next, path[1:], b, es8Mode)
	}
	for i := len(path); i > 1; i-- {
		if next, exists := m[strings.Join(path[:i], ".")]; exists {
			return extractAndValidateTypedVectorValuesWithMode(next, path[i:], b, es8Mode)
		}
	}
	return nil, false, nil
}

// FilterSourceBytesIncludesExcludes filters a JSON document's fields according to Elasticsearch
// `_source` `includes` and `excludes` wildcard/dot-path patterns.
func FilterSourceBytesIncludesExcludes(raw []byte, includes, excludes []string) []byte {
	if len(includes) == 0 && len(excludes) == 0 {
		return raw
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil || m == nil {
		return raw
	}
	filtered := filterSourceObjectMap(m, "", includes, excludes)
	if filtered == nil {
		filtered = map[string]any{}
	}
	out, err := json.Marshal(filtered)
	if err != nil {
		return raw
	}
	return out
}

// matchGlobWildcard matches pattern against candidate where '*' matches any sequence
// of runes (including '\n') and '?' matches any single rune (including '\n').
// It is zero-alloc, lock-free, and iterative.
func matchGlobWildcard(pattern, candidate string) bool {
	pi, si := 0, 0
	starPi := -1
	starSi := 0
	pn, sn := len(pattern), len(candidate)
	for si < sn {
		if pi < pn {
			pr, pw := utf8.DecodeRuneInString(pattern[pi:])
			if pr == '*' {
				for pi+pw < pn && pattern[pi+pw] == '*' {
					pi += pw
					pw = 1
				}
				starPi = pi
				starSi = si
				pi += pw
				continue
			}
			sr, sw := utf8.DecodeRuneInString(candidate[si:])
			if pr == '?' || pr == sr {
				pi += pw
				si += sw
				continue
			}
		}
		if starPi >= 0 {
			_, sw := utf8.DecodeRuneInString(candidate[starSi:])
			starSi += sw
			si = starSi
			pi = starPi + 1
			continue
		}
		return false
	}
	for pi < pn && pattern[pi] == '*' {
		pi++
	}
	return pi == pn
}

func matchSourceFilterGlob(pattern, candidate string) bool {
	if pattern == "" {
		return false
	}
	if pattern == "*" || pattern == candidate {
		return true
	}
	return matchGlobWildcard(pattern, candidate)
}

func sourcePathMatchesPatterns(fullPath string, patterns []string) (direct bool, ancestorOrDescendant bool) {
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if matchSourceFilterGlob(p, fullPath) {
			return true, true
		}
		if strings.HasPrefix(fullPath, p+".") || matchSourceFilterGlob(p+".*", fullPath) {
			return true, true
		}
		// Check if fullPath is a parent prefix of pattern p (so we must descend into object)
		if !ancestorOrDescendant {
			pi, fi := 0, 0
			prefixMatch := true
			hasMorePatternSegs := false
			for {
				pDot := strings.IndexByte(p[pi:], '.')
				fDot := strings.IndexByte(fullPath[fi:], '.')
				var pSeg, fSeg string
				if pDot >= 0 {
					pSeg = p[pi : pi+pDot]
				} else {
					pSeg = p[pi:]
				}
				if fDot >= 0 {
					fSeg = fullPath[fi : fi+fDot]
				} else {
					fSeg = fullPath[fi:]
				}
				if !matchSourceFilterGlob(pSeg, fSeg) {
					prefixMatch = false
					break
				}
				if fDot < 0 {
					hasMorePatternSegs = pDot >= 0
					break
				}
				if pDot < 0 {
					prefixMatch = false
					break
				}
				pi += pDot + 1
				fi += fDot + 1
			}
			if prefixMatch && hasMorePatternSegs {
				ancestorOrDescendant = true
			}
		}
	}
	return false, ancestorOrDescendant
}

func sourcePathExcluded(fullPath string, excludes []string) bool {
	for _, p := range excludes {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if matchSourceFilterGlob(p, fullPath) || strings.HasPrefix(fullPath, p+".") || matchSourceFilterGlob(p+".*", fullPath) {
			return true
		}
	}
	return false
}

func filterSourceObjectMap(m map[string]any, prefix string, includes, excludes []string) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		fullPath := k
		if prefix != "" {
			fullPath = prefix + "." + k
		}
		if len(excludes) > 0 && sourcePathExcluded(fullPath, excludes) {
			continue
		}
		if len(includes) > 0 {
			direct, needDescend := sourcePathMatchesPatterns(fullPath, includes)
			if !direct && !needDescend {
				continue
			}
			if !direct && needDescend {
				switch tv := v.(type) {
				case map[string]any:
					sub := filterSourceObjectMap(tv, fullPath, includes, excludes)
					if len(sub) > 0 {
						out[k] = sub
					}
				case []any:
					var newArr []any
					for _, elem := range tv {
						if em, ok := elem.(map[string]any); ok {
							sub := filterSourceObjectMap(em, fullPath, includes, excludes)
							if len(sub) > 0 {
								newArr = append(newArr, sub)
							}
						}
					}
					if len(newArr) > 0 {
						out[k] = newArr
					}
				}
				continue
			}
		}
		if len(excludes) > 0 {
			switch tv := v.(type) {
			case map[string]any:
				out[k] = filterSourceObjectMap(tv, fullPath, nil, excludes)
				continue
			case []any:
				newArr := make([]any, 0, len(tv))
				for _, elem := range tv {
					if em, ok := elem.(map[string]any); ok {
						newArr = append(newArr, filterSourceObjectMap(em, fullPath, nil, excludes))
					} else {
						newArr = append(newArr, elem)
					}
				}
				out[k] = newArr
				continue
			}
		}
		out[k] = v
	}
	return out
}

func extractAndValidateVectorValues(node any, path []string, dims int) ([]float64, bool, bool) {
	if node == nil {
		return nil, false, true
	}
	if len(path) == 0 {
		arr, ok := node.([]any)
		if !ok || len(arr) == 0 {
			return nil, true, false
		}
		out := make([]float64, 0, len(arr))
		for _, elem := range arr {
			switch v := elem.(type) {
			case float64:
				if math.IsNaN(v) || math.IsInf(v, 0) {
					return nil, true, false
				}
				out = append(out, v)
			case int:
				out = append(out, float64(v))
			case int64:
				out = append(out, float64(v))
			case json.Number:
				f, err := v.Float64()
				if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
					return nil, true, false
				}
				out = append(out, f)
			default:
				return nil, true, false
			}
		}
		if dims > 0 && len(out) != dims {
			return out, true, false
		}
		return out, true, true
	}
	m, ok := node.(map[string]any)
	if !ok {
		return nil, false, true
	}
	if next, exists := m[path[0]]; exists {
		return extractAndValidateVectorValues(next, path[1:], dims)
	}
	for i := len(path); i > 1; i-- {
		if next, exists := m[strings.Join(path[:i], ".")]; exists {
			return extractAndValidateVectorValues(next, path[i:], dims)
		}
	}
	return nil, false, true
}

func cloneNestedValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return cloneNestedMap(tv)
	case []any:
		s := make([]any, len(tv))
		for i, item := range tv {
			s[i] = cloneNestedValue(item)
		}
		return s
	default:
		return v
	}
}

func cloneNestedMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneNestedValue(v)
	}
	return out
}

func expandFlatDottedKeysInMap(curr map[string]any) {
	if curr == nil {
		return
	}
	var dottedKeys []string
	for k := range curr {
		if strings.Contains(k, ".") && !strings.HasPrefix(k, "_") {
			dottedKeys = append(dottedKeys, k)
		}
	}
	sort.Strings(dottedKeys)
	for _, k := range dottedKeys {
		val := curr[k]
		delete(curr, k)
		parts := strings.SplitN(k, ".", 2)
		if existingSub, ok := curr[parts[0]].(map[string]any); ok {
			existingSub[parts[1]] = val
		} else {
			curr[parts[0]] = map[string]any{parts[1]: val}
		}
	}
	for _, v := range curr {
		switch tv := v.(type) {
		case map[string]any:
			expandFlatDottedKeysInMap(tv)
		case []any:
			for _, elem := range tv {
				if subM, ok := elem.(map[string]any); ok {
					expandFlatDottedKeysInMap(subM)
				}
			}
		}
	}
}

func normalizeNestedElementForStorage(s *IndexSchema, nestedPath string, rootParts []string, elemMap map[string]any, getNow func() time.Time) map[string]any {
	if s == nil || elemMap == nil {
		return elemMap
	}
	cloned := cloneNestedMap(elemMap)
	expandFlatDottedKeysInMap(cloned)
	rawFields := s.OrderedFields
	if len(rawFields) == 0 {
		for _, b := range s.Fields {
			rawFields = append(rawFields, b)
		}
	}
	fields := make([]FieldBinding, len(rawFields))
	for i, b := range rawFields {
		fields[i] = s.withEffectiveDefaults(b)
	}

	copiedNestedVals := make(map[string][]string)
	for _, b := range fields {
		if b.Kind != StorageNestedSubfield || b.NestedPath != nestedPath || len(b.CopyTo) == 0 {
			continue
		}
		if len(b.SourceJSONPath) <= len(rootParts) {
			continue
		}
		relPath := b.SourceJSONPath[len(rootParts):]
		rawSrcVals := extractStringSliceValuesWithNull(cloned, relPath, false, b.NullValue)
		for _, sv := range rawSrcVals {
			if b.IgnoreAbove > 0 && utf8.RuneCountInString(sv) > b.IgnoreAbove {
				continue
			}
			copiedNestedVals[b.ESFieldPath] = append(copiedNestedVals[b.ESFieldPath], sv)
		}
	}
	if len(copiedNestedVals) > 0 {
		forwardedNested := make(map[string]int)
		for pass := 0; pass < 4; pass++ {
			progressed := false
			for _, b := range fields {
				if b.Kind != StorageNestedSubfield || b.NestedPath != nestedPath || len(b.CopyTo) == 0 {
					continue
				}
				allSrc := copiedNestedVals[b.ESFieldPath]
				if len(allSrc) == 0 {
					continue
				}
				for _, targetField := range b.CopyTo {
					if targetField == b.ESFieldPath {
						continue
					}
					edgeKey := b.ESFieldPath + "\x00" + targetField
					already := forwardedNested[edgeKey]
					if already >= len(allSrc) {
						continue
					}
					srcVals := allSrc[already:]
					forwardedNested[edgeKey] = len(allSrc)
					progressed = true

					tb, ok := s.Fields[targetField]
					if !ok && b.NestedPath != "" {
						if rtb, rOK := s.Fields[b.NestedPath+"."+targetField]; rOK {
							targetField = b.NestedPath + "." + targetField
							tb = rtb
							ok = true
						}
					}
					if ok && tb.AliasTarget != "" {
						if rtb, rOK := s.Fields[tb.AliasTarget]; rOK {
							targetField = tb.AliasTarget
							tb = rtb
						}
					}
					if ok {
						tb = s.withEffectiveDefaults(tb)
					}
					var filteredSrc []string
					for _, sv := range srcVals {
						if ok && (tb.NormalizerName != "" || tb.LowercaseNormalizer) {
							sv = normalizeValueForBinding(sv, tb, s)
						}
						if ok && tb.IgnoreAbove > 0 && utf8.RuneCountInString(sv) > tb.IgnoreAbove {
							continue
						}
						filteredSrc = append(filteredSrc, sv)
					}
					if len(filteredSrc) > 0 {
						copiedNestedVals[targetField] = append(copiedNestedVals[targetField], filteredSrc...)
					}
					if !ok || tb.NestedPath != nestedPath || len(tb.SourceJSONPath) <= len(rootParts) || len(srcVals) == 0 {
						continue
					}
					tRelPath := tb.SourceJSONPath[len(rootParts):]
					if len(tRelPath) >= 1 {
						appendNestedCopyToAtPath(s, cloned, tRelPath, srcVals, tb)
					}
				}
			}
			if !progressed {
				break
			}
		}
	}

	// Run .keyword and custom multi-field companion normalization first so base field normalization does not clobber the raw value before companion keys are populated.
	for _, b := range fields {
		if b.Kind != StorageNestedSubfield || b.NestedPath != nestedPath {
			continue
		}
		if len(b.SourceJSONPath) <= len(rootParts) || b.AliasTarget != "" {
			continue
		}
		srcDotPath := strings.Join(b.SourceJSONPath, ".")
		if !strings.HasPrefix(b.ESFieldPath, srcDotPath+".") {
			continue
		}
		subKey := strings.TrimPrefix(b.ESFieldPath, srcDotPath+".")
		if subKey == "" || strings.Contains(subKey, ".") {
			continue
		}
		baseB, hasBase := s.Fields[srcDotPath]
		if !hasBase {
			continue
		}
		relPath := b.SourceJSONPath[len(rootParts):]
		if b.IgnoreAbove > 0 || b.LowercaseNormalizer || b.NormalizerName != "" || b.IsMultiValued || b.NullValue != nil ||
			baseB.IgnoreAbove > 0 || baseB.LowercaseNormalizer || baseB.NormalizerName != "" || baseB.NullValue != nil ||
			b.ESType != baseB.ESType || b.Format != baseB.Format || b.ScalingFactor != baseB.ScalingFactor {
			applyNestedCompanionNormalizationAtPath(s, cloned, relPath, "__"+subKey, b, getNow)
		}
	}
	for _, b := range fields {
		if b.Kind != StorageNestedSubfield || b.NestedPath != nestedPath {
			continue
		}
		if len(b.SourceJSONPath) <= len(rootParts) {
			continue
		}
		if strings.HasSuffix(b.ESFieldPath, ".keyword") {
			if _, hasBase := s.Fields[strings.TrimSuffix(b.ESFieldPath, ".keyword")]; hasBase {
				continue
			}
		}
		if b.AliasTarget == "" && strings.Join(b.SourceJSONPath, ".") != b.ESFieldPath {
			continue
		}
		relPath := b.SourceJSONPath[len(rootParts):]
		applyNestedBindingNormalizationAtPath(s, cloned, relPath, b, getNow)
	}
	return cloned
}

func appendNestedCopyToAtPath(s *IndexSchema, curr map[string]any, relPath []string, srcVals []string, tb FieldBinding) {
	if len(relPath) == 0 || curr == nil || len(srcVals) == 0 {
		return
	}
	key := relPath[0]
	if len(relPath) > 1 {
		nextVal, exists := curr[key]
		if !exists || nextVal == nil {
			nextMap := make(map[string]any)
			curr[key] = nextMap
			appendNestedCopyToAtPath(s, nextMap, relPath[1:], srcVals, tb)
			return
		}
		switch tv := nextVal.(type) {
		case map[string]any:
			appendNestedCopyToAtPath(s, tv, relPath[1:], srcVals, tb)
		case []any:
			for _, elem := range tv {
				if em, ok := elem.(map[string]any); ok {
					appendNestedCopyToAtPath(s, em, relPath[1:], srcVals, tb)
				}
			}
		}
		return
	}
	if !IsTextLikeESType(tb.ESType) {
		var arr []any
		if existing, exists := curr[key]; exists && existing != nil {
			if exSlice, okS := existing.([]any); okS {
				arr = append(arr, exSlice...)
			} else {
				arr = append(arr, existing)
			}
		}
		for _, sv := range srcVals {
			arr = append(arr, sv)
		}
		if len(arr) == 1 {
			curr[key] = arr[0]
		} else if len(arr) > 1 {
			curr[key] = arr
		}
	} else {
		var companionKeys []string
		if tb.KeywordCompanion != "" {
			companionKeys = append(companionKeys, key+"__keyword")
		}
		if s != nil && len(s.Fields) > 0 && tb.ESFieldPath != "" {
			prefix := tb.ESFieldPath + "."
			for fk, fb := range s.Fields {
				if !strings.HasPrefix(fk, prefix) || fb.AliasTarget != "" {
					continue
				}
				subKey := strings.TrimPrefix(fk, prefix)
				if subKey == "" || strings.Contains(subKey, ".") || subKey == "keyword" {
					continue
				}
				companionKeys = append(companionKeys, key+"__"+subKey)
			}
		}
		for _, kwKey := range companionKeys {
			var kwArr []any
			if exKw, hasKw := curr[kwKey]; hasKw && exKw != nil {
				if exSlice, okS := exKw.([]any); okS {
					kwArr = append(kwArr, exSlice...)
				} else {
					kwArr = append(kwArr, exKw)
				}
			} else if existing, exists := curr[key]; exists && existing != nil {
				if exSlice, okS := existing.([]any); okS {
					kwArr = append(kwArr, exSlice...)
				} else {
					kwArr = append(kwArr, existing)
				}
			}
			for _, sv := range srcVals {
				kwArr = append(kwArr, sv)
			}
			if len(kwArr) == 1 {
				curr[kwKey] = kwArr[0]
			} else if len(kwArr) > 1 {
				curr[kwKey] = kwArr
			}
		}
		joined := strings.Join(srcVals, " ")
		if existing, exists := curr[key]; exists && existing != nil {
			curr[key] = fmt.Sprintf("%v %s", existing, joined)
		} else {
			curr[key] = joined
		}
	}
}

func applyNestedCompanionNormalizationAtPath(idx *IndexSchema, curr map[string]any, relPath []string, suffix string, b FieldBinding, getNow func() time.Time) {
	if len(relPath) == 0 || curr == nil {
		return
	}
	expandFlatDottedKeysInMap(curr)
	key := relPath[0]
	val, exists := curr[key]
	if !exists {
		return
	}
	if len(relPath) > 1 {
		switch tv := val.(type) {
		case map[string]any:
			applyNestedCompanionNormalizationAtPath(idx, tv, relPath[1:], suffix, b, getNow)
		case []any:
			for _, item := range tv {
				if subM, ok := item.(map[string]any); ok {
					applyNestedCompanionNormalizationAtPath(idx, subM, relPath[1:], suffix, b, getNow)
				}
			}
		}
		return
	}
	compKey := key + suffix
	var norm any
	if compVal, hasComp := curr[compKey]; hasComp {
		norm = normalizeNestedLeafValueWithSchema(idx, compVal, b, getNow)
	} else {
		norm = normalizeNestedLeafValueWithSchema(idx, val, b, getNow)
	}
	if norm == nil {
		delete(curr, compKey)
	} else {
		curr[compKey] = norm
	}
}

func applyNestedBindingNormalizationAtPath(idx *IndexSchema, curr map[string]any, relPath []string, b FieldBinding, getNow func() time.Time) {
	if len(relPath) == 0 || curr == nil {
		return
	}
	expandFlatDottedKeysInMap(curr)
	key := relPath[0]
	val, exists := curr[key]
	if !exists {
		if b.ESType == "constant_keyword" && b.ConstantValue != nil {
			if len(relPath) == 1 {
				expectedStr := normalizeValueForBinding(fmt.Sprintf("%v", b.ConstantValue), b, idx)
				curr[key] = expectedStr
			} else {
				nextMap := make(map[string]any)
				curr[key] = nextMap
				applyNestedBindingNormalizationAtPath(idx, nextMap, relPath[1:], b, getNow)
			}
		}
		return
	}
	if len(relPath) > 1 {
		switch tv := val.(type) {
		case map[string]any:
			applyNestedBindingNormalizationAtPath(idx, tv, relPath[1:], b, getNow)
		case []any:
			for _, item := range tv {
				if subM, ok := item.(map[string]any); ok {
					applyNestedBindingNormalizationAtPath(idx, subM, relPath[1:], b, getNow)
				}
			}
		}
		return
	}
	norm := normalizeNestedLeafValueWithSchema(idx, val, b, getNow)
	if norm == nil && val != nil {
		delete(curr, key)
	} else {
		curr[key] = norm
	}
}

func normalizeNestedLeafValueWithSchema(idx *IndexSchema, val any, b FieldBinding, getNow func() time.Time) any {
	if b.ESType == "constant_keyword" && b.ConstantValue != nil {
		expectedStr := normalizeValueForBinding(fmt.Sprintf("%v", b.ConstantValue), b, idx)
		if val != nil {
			if arr, ok := val.([]any); ok {
				var out []any
				for _, item := range arr {
					if norm := normalizeNestedLeafValueWithSchema(idx, item, b, getNow); norm != nil {
						out = append(out, norm)
					}
				}
				if len(out) == 0 && len(arr) > 0 {
					return nil
				}
				return out
			}
			sv := normalizeValueForBinding(fmt.Sprintf("%v", val), b, idx)
			if sv != expectedStr {
				return nil
			}
		}
		return expectedStr
	}
	if val == nil {
		if b.NullValue != nil {
			return normalizeNestedLeafValueWithSchema(idx, b.NullValue, b, getNow)
		}
		return nil
	}
	if b.ESType == "dense_vector" || b.ESType == "knn_vector" {
		if vec, present, err := extractAndValidateTypedVectorValues(val, nil, b); present && err == nil && len(vec) > 0 {
			return vec
		}
		return val
	}
	if b.ESType == "flattened" {
		norm, _, err := validateAndNormalizeFlattenedValueWithSchema(val, b, nil, idx)
		if err != nil {
			if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
				return nil
			}
			return val
		}
		return norm
	}
	if arr, ok := val.([]any); ok {
		if b.ESType == "geo_point" && isGeoLonLatPair(arr) {
			if formatted, _, _, okGeo := parseAndFormatGeoPointValue(arr); okGeo {
				return formatted
			}
			if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
				return nil
			}
			return val
		}
		var out []any
		for _, item := range arr {
			norm := normalizeNestedLeafValueWithSchema(idx, item, b, getNow)
			if norm != nil {
				out = append(out, norm)
			}
		}
		if len(out) == 0 && len(arr) > 0 {
			return nil
		}
		return out
	}
	if IsRangeFieldType(b.ESType) {
		norm, _, err := validateAndNormalizeRangeValue(val, b, getNow)
		if err != nil {
			if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
				return nil
			}
			return val
		}
		return norm
	}
	if b.ESType == "histogram" {
		norm, _, err := validateAndNormalizeHistogramValue(val, b)
		if err != nil {
			if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
				return nil
			}
			return val
		}
		return norm
	}
	if _, isMap := val.(map[string]any); isMap && b.ESType != "geo_point" && b.ESType != "object" && b.ESType != "flattened" && b.ESType != "sparse_vector" && b.ESType != "rank_features" {
		return nil
	}
	if b.IgnoreAbove > 0 {
		str, ok := val.(string)
		if !ok && (b.ESType == "keyword" || b.ESType == "constant_keyword" || b.ESType == "wildcard" || b.DorisType == DorisVarchar) {
			str = fmt.Sprintf("%v", val)
			ok = true
		}
		if ok && utf8.RuneCountInString(str) > b.IgnoreAbove {
			return nil
		}
	}
	if isTypedNonStringBinding(b) {
		if strVal, isStr := val.(string); isStr && strings.TrimSpace(strVal) == "" && b.ESType != "rank_feature" && b.ESType != "ip" && (b.Coerce == nil || *b.Coerce) {
			return nil
		}
	}
	if b.ESType == "date_nanos" {
		if b.Coerce != nil && !*b.Coerce && b.Format != "" && !dateFormatAllowsNumericWithNoCoerce(b.Format) {
			switch val.(type) {
			case int, int64, float64, json.Number:
				return nil
			}
		}
		str := strings.TrimSpace(fmt.Sprintf("%v", val))
		if ns, ok := ParseESDateWithFormatAndLocaleToEpochNanos(str, b.Format, b.Locale, getNow()); ok {
			return ns
		}
		if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
			return nil
		}
	} else if b.ESType == "date" {
		if b.Coerce != nil && !*b.Coerce && b.Format != "" && !dateFormatAllowsNumericWithNoCoerce(b.Format) {
			switch val.(type) {
			case int, int64, float64, json.Number:
				return nil
			}
		}
		str := strings.TrimSpace(fmt.Sprintf("%v", val))
		if b.Format != "" || b.Locale != "" {
			if ms, ok := ParseESDateWithFormatAndLocaleToEpochMillis(str, b.Format, b.Locale, getNow()); ok {
				return ms
			}
			if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
				return nil
			}
		} else {
			if iv, err := strconv.ParseInt(str, 10, 64); err == nil {
				return iv
			}
			if ms, ok := ParseESDateToEpochMillis(str, getNow()); ok {
				return ms
			}
			if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
				return nil
			}
		}
	} else if b.ESType == "boolean" || b.DorisType == DorisBoolean {
		if b.Coerce != nil && !*b.Coerce {
			if bv, ok := val.(bool); ok {
				return bv
			}
			if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
				return nil
			}
			return val
		}
		switch strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", val))) {
		case "true", "1":
			return true
		case "false", "0":
			return false
		}
		if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
			return nil
		}
	} else if b.ESType == "scaled_float" && b.ScalingFactor > 0 {
		coerced := coerceScalarBindingForDorisWithSchema(idx, val, b, getNow())
		if coerced != nil {
			return coerced
		}
		if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
			return nil
		}
		if b.Coerce != nil && !*b.Coerce {
			return nil
		}
	} else if isTypedNonStringBinding(b) {
		coerced := coerceScalarBindingForDorisWithSchema(idx, val, b, getNow())
		if coerced != nil {
			if b.ESType == "unsigned_long" {
				if u, okU := parseExactUint64(val); okU && u > uint64(math.MaxInt64) {
					return json.Number(strconv.FormatUint(u, 10))
				}
			}
			return coerced
		}
		if b.IgnoreMalformed != nil && *b.IgnoreMalformed {
			return nil
		}
		if (b.Coerce != nil && !*b.Coerce) || b.ESType == "float" || b.ESType == "half_float" || b.ESType == "rank_feature" || b.ESType == "version" || b.ESType == "ip" {
			return nil
		}
	} else if b.NormalizerName != "" || b.LowercaseNormalizer {
		if str, ok := val.(string); ok {
			return normalizeValueForBinding(str, b, idx)
		} else if b.ESType == "keyword" || b.ESType == "constant_keyword" || b.ESType == "wildcard" || b.DorisType == DorisVarchar {
			return normalizeValueForBinding(fmt.Sprintf("%v", val), b, idx)
		}
	} else if b.ESType == "keyword" || b.ESType == "constant_keyword" || b.ESType == "wildcard" || IsTextLikeESType(b.ESType) || b.DorisType == DorisVarchar {
		if _, isStr := val.(string); !isStr {
			return fmt.Sprintf("%v", val)
		}
	}
	return val
}

func replaceNullsInLeafValue(v any, nullVal any) (any, bool) {
	if v == nil {
		return nullVal, true
	}
	if arr, ok := v.([]any); ok {
		modified := false
		out := make([]any, len(arr))
		for i, elem := range arr {
			nv, mod := replaceNullsInLeafValue(elem, nullVal)
			out[i] = nv
			if mod {
				modified = true
			}
		}
		if modified {
			return out, true
		}
		return v, false
	}
	return v, false
}

func replaceNullsAtPathInMap(curr map[string]any, path []string, nullVal any) bool {
	if len(path) == 0 || curr == nil || nullVal == nil {
		return false
	}
	dotFull := strings.Join(path, ".")
	if v, ok := curr[dotFull]; ok {
		if nv, mod := replaceNullsInLeafValue(v, nullVal); mod {
			curr[dotFull] = nv
			return true
		}
		return false
	}
	if len(path) == 1 {
		return false
	}
	modified := false
	for i := 2; i < len(path); i++ {
		prefix := strings.Join(path[:i], ".")
		if next, ok := curr[prefix]; ok {
			switch tv := next.(type) {
			case map[string]any:
				if replaceNullsAtPathInMap(tv, path[i:], nullVal) {
					modified = true
				}
			case []any:
				for _, elem := range tv {
					if em, ok := elem.(map[string]any); ok {
						if replaceNullsAtPathInMap(em, path[i:], nullVal) {
							modified = true
						}
					}
				}
			}
		}
	}
	next, exists := curr[path[0]]
	if !exists {
		return modified
	}
	switch tv := next.(type) {
	case map[string]any:
		if replaceNullsAtPathInMap(tv, path[1:], nullVal) {
			modified = true
		}
	case []any:
		for _, elem := range tv {
			if em, ok := elem.(map[string]any); ok {
				if replaceNullsAtPathInMap(em, path[1:], nullVal) {
					modified = true
				}
			}
		}
	}
	return modified
}

// CanonicalIPToUpperHex16 converts an IPv4 or IPv6 address string into its canonical 32-char
// uppercase hexadecimal 128-bit RFC 4291 representation (`00000000000000000000FFFF` + 8-hex IPv4,
// or 32-hex IPv6).
func CanonicalIPToUpperHex16(ipStr string) (string, bool) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return "", false
	}
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("00000000000000000000FFFF%02X%02X%02X%02X", ip4[0], ip4[1], ip4[2], ip4[3]), true
	}
	ip16 := ip.To16()
	if len(ip16) != 16 {
		return "", false
	}
	return strings.ToUpper(hex.EncodeToString(ip16)), true
}

// IPToSortableFloat converts an IPv4 or IPv6 address string into an order-preserving float64.
func IPToSortableFloat(ipStr string) (float64, bool) {
	trimmed := strings.TrimSpace(ipStr)
	ip := net.ParseIP(trimmed)
	if ip == nil {
		return 0, false
	}
	if ip4 := ip.To4(); ip4 != nil {
		u := uint32(ip4[0])<<24 | uint32(ip4[1])<<16 | uint32(ip4[2])<<8 | uint32(ip4[3])
		return float64(u), true
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return 0, false
	}
	var val float64
	for i := 0; i < 16; i++ {
		val = val*256.0 + float64(ip16[i])
	}
	return val, true
}

func traverseFieldInDocMap(curr map[string]any, path []string, leafFn func(m map[string]any, key string) (bool, error)) (bool, error) {
	if curr == nil {
		return false, nil
	}
	if len(path) == 0 {
		return false, nil
	}
	head := path[0] // #nosec G602 -- len(path) > 0 checked above
	if len(path) == 1 {
		return leafFn(curr, head)
	}
	rest := path[1:] // #nosec G602 -- len(path) >= 2 checked above
	if next, exists := curr[head]; exists {
		switch tv := next.(type) {
		case map[string]any:
			return traverseFieldInDocMap(tv, rest, leafFn)
		case []any:
			anyMod := false
			for _, elem := range tv {
				if em, ok := elem.(map[string]any); ok {
					mod, err := traverseFieldInDocMap(em, rest, leafFn)
					if err != nil {
						return false, err
					}
					if mod {
						anyMod = true
					}
				}
			}
			return anyMod, nil
		}
	}
	for i := len(path); i >= 2; i-- {
		if i > len(path) {
			continue
		}
		joined := strings.Join(path[:i], ".") // #nosec G602 -- 2 <= i <= len(path)
		if next, ok := curr[joined]; ok {
			if i == len(path) {
				return leafFn(curr, joined)
			}
			tail := path[i:] // #nosec G602 -- 2 <= i < len(path)
			switch tv := next.(type) {
			case map[string]any:
				return traverseFieldInDocMap(tv, tail, leafFn)
			case []any:
				anyMod := false
				for _, elem := range tv {
					if em, ok := elem.(map[string]any); ok {
						mod, err := traverseFieldInDocMap(em, tail, leafFn)
						if err != nil {
							return false, err
						}
						if mod {
							anyMod = true
						}
					}
				}
				return anyMod, nil
			}
		}
	}
	return false, nil
}

func validateAndNormalizeSparseVectorFieldInDoc(curr map[string]any, path []string, b FieldBinding) (bool, error) {
	parseTokenWeight := func(tk string, tv any) (float64, bool, error) {
		if strings.TrimSpace(tk) == "" {
			return 0, false, fmt.Errorf("mapper_parsing_exception: [%s] token key in [%s] cannot be empty", b.ESType, b.ESFieldPath)
		}
		if b.ESType == "rank_features" && strings.Contains(tk, ".") {
			return 0, false, esWireError(fmt.Sprintf("mapper_parsing_exception: [rank_features] fields do not support dots in feature names but found [%s]", tk))
		}
		var fv float64
		var validNum bool
		coercedFromStr := false
		switch val := tv.(type) {
		case float64:
			fv, validNum = val, !math.IsNaN(val) && !math.IsInf(val, 0)
		case json.Number:
			if f, err := val.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				fv, validNum = f, true
			}
		case int:
			fv, validNum = float64(val), true
		case int64:
			fv, validNum = float64(val), true
		case string:
			if f, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				fv, validNum = f, true
				coercedFromStr = true
			}
		}
		if !validNum {
			return 0, false, fmt.Errorf("mapper_parsing_exception: [%s] token [%s.%s] weight must be a finite number", b.ESType, b.ESFieldPath, tk)
		}
		if b.ESType == "rank_features" && fv <= 0 {
			return 0, false, fmt.Errorf("mapper_parsing_exception: [rank_features] feature [%s.%s] weight must be > 0, got [%v]", b.ESFieldPath, tk, fv)
		}
		return fv, coercedFromStr, nil
	}

	return traverseFieldInDocMap(curr, path, func(m map[string]any, key string) (bool, error) {
		raw, exists := m[key]
		if !exists || raw == nil {
			return false, nil
		}
		if b.ESType == "sparse_vector" {
			if rawSlice, isSlice := raw.([]any); isSlice {
				merged := make(map[string]any)
				for _, elem := range rawSlice {
					if elem == nil {
						continue
					}
					elemMap, okM := elem.(map[string]any)
					if !okM {
						return false, fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [sparse_vector]: expected object mapping tokens to numeric weights", b.ESFieldPath)
					}
					for tk, tv := range elemMap {
						fv, _, err := parseTokenWeight(tk, tv)
						if err != nil {
							return false, err
						}
						f32 := float64(float32(fv))
						if f32 <= 0 {
							continue
						}
						if prev, had := merged[tk].(float64); !had || f32 > prev {
							merged[tk] = f32
						}
					}
				}
				if len(merged) == 0 {
					delete(m, key)
				} else {
					m[key] = merged
				}
				return true, nil
			}
		} else if b.ESType == "rank_features" {
			if rawSlice, isSlice := raw.([]any); isSlice && len(rawSlice) == 0 {
				m[key] = []any{}
				return false, nil
			}
		}
		tokMap, ok := raw.(map[string]any)
		if !ok {
			return false, fmt.Errorf("mapper_parsing_exception: failed to parse field [%s] of type [%s]: expected object mapping tokens to numeric weights", b.ESFieldPath, b.ESType)
		}
		modified := false
		for tk, tv := range tokMap {
			fv, coercedFromStr, err := parseTokenWeight(tk, tv)
			if err != nil {
				return false, err
			}
			if coercedFromStr {
				tokMap[tk] = fv
				modified = true
			}
		}
		return modified, nil
	})
}

func validateAndNormalizeFlattenedFieldInDocWithSchema(curr map[string]any, path []string, b FieldBinding, recordIgnored func(string), idx *IndexSchema) (bool, error) {
	return traverseFieldInDocMap(curr, path, func(m map[string]any, key string) (bool, error) {
		raw, exists := m[key]
		if !exists || raw == nil {
			if exists && raw == nil {
				delete(m, key)
				return true, nil
			}
			return false, nil
		}
		norm, modified, err := validateAndNormalizeFlattenedValueWithSchema(raw, b, recordIgnored, idx)
		if err != nil {
			return false, err
		}
		if norm == nil {
			delete(m, key)
			return true, nil
		}
		if modified {
			m[key] = norm
		}
		return modified, nil
	})
}

func validateAndNormalizeHistogramFieldInDocWithIgnored(curr map[string]any, path []string, b FieldBinding, recordIgnored func(string)) (bool, error) {
	return traverseFieldInDocMap(curr, path, func(m map[string]any, key string) (bool, error) {
		raw, exists := m[key]
		if !exists {
			return false, nil
		}
		if raw == nil {
			delete(m, key)
			return true, nil
		}
		if arr, isArr := raw.([]any); isArr {
			ignMal := b.IgnoreMalformed != nil && *b.IgnoreMalformed
			var allVals []any
			var allCnts []any
			var allPairs []any
			hadMalformed := false
			var walkSlice func(items []any, depth int) error
			walkSlice = func(items []any, depth int) error {
				if depth > maxVariantNormalizeDepth {
					return fmt.Errorf("illegal_argument_exception: Document nesting depth exceeds limit [%d]", maxVariantNormalizeDepth)
				}
				for _, item := range items {
					if item == nil {
						continue
					}
					if sub, okS := item.([]any); okS {
						if err := walkSlice(sub, depth+1); err != nil {
							return err
						}
						continue
					}
					nzVals, nzCnts, hPairs, _, err := validateSingleHistogramObject(item, b.ESFieldPath)
					if err != nil {
						if ignMal {
							hadMalformed = true
							continue
						}
						return err
					}
					allVals = append(allVals, nzVals...)
					allCnts = append(allCnts, nzCnts...)
					allPairs = append(allPairs, hPairs...)
				}
				return nil
			}
			if err := walkSlice(arr, 1); err != nil {
				return false, err
			}
			if hadMalformed && recordIgnored != nil {
				recordIgnored(b.ESFieldPath)
			}
			if len(allPairs) == 0 {
				delete(m, key)
				return true, nil
			}
			m[key] = map[string]any{
				"values": allVals,
				"counts": allCnts,
				"_h":     allPairs,
			}
			return true, nil
		}
		norm, modified, err := validateAndNormalizeHistogramValue(raw, b)
		if err != nil {
			return false, err
		}
		if modified {
			m[key] = norm
		}
		return modified, nil
	})
}

func validateSingleHistogramObject(raw any, fieldPath string) (nzVals []any, nzCnts []any, hPairs []any, hadZero bool, err error) {
	hm, ok := raw.(map[string]any)
	if !ok {
		return nil, nil, nil, false, fmt.Errorf("mapper_parsing_exception: failed to parse histogram field [%s]: expected object with [values] and [counts]", fieldPath)
	}
	for k := range hm {
		switch k {
		case "values", "counts", "_h":
		default:
			return nil, nil, nil, false, fmt.Errorf("mapper_parsing_exception: [histogram] field [%s] unknown field [%s]", fieldPath, k)
		}
	}
	rawValues, hasValues := hm["values"]
	rawCounts, hasCounts := hm["counts"]
	if !hasValues || !hasCounts {
		return nil, nil, nil, false, fmt.Errorf("mapper_parsing_exception: [histogram] field [%s] requires both [values] and [counts] arrays", fieldPath)
	}
	valArr, okV := rawValues.([]any)
	cntArr, okC := rawCounts.([]any)
	if !okV || !okC {
		return nil, nil, nil, false, fmt.Errorf("mapper_parsing_exception: [histogram] field [%s] [values] and [counts] must be arrays", fieldPath)
	}
	if len(valArr) != len(cntArr) {
		return nil, nil, nil, false, fmt.Errorf("mapper_parsing_exception: [histogram] field [%s] [values] length (%d) must equal [counts] length (%d)", fieldPath, len(valArr), len(cntArr))
	}
	hPairs = make([]any, 0, len(valArr))
	nzVals = make([]any, 0, len(valArr))
	nzCnts = make([]any, 0, len(cntArr))
	var prevVal float64
	for i := 0; i < len(valArr); i++ {
		fv, okVal := parseStrictHistogramFloat(valArr[i])
		if !okVal {
			return nil, nil, nil, false, fmt.Errorf("mapper_parsing_exception: [histogram] field [%s] [values] element at index %d must be a finite number", fieldPath, i)
		}
		if i > 0 && fv < prevVal {
			formatHistNum := func(orig any, v float64) string {
				if jn, ok := orig.(json.Number); ok {
					s := strings.TrimSpace(jn.String())
					if s != "" {
						if !strings.ContainsAny(s, ".eE") {
							return s + ".0"
						}
						return s
					}
				}
				s := strconv.FormatFloat(v, 'g', -1, 64)
				if !strings.ContainsAny(s, ".eE") {
					s += ".0"
				}
				return s
			}
			return nil, nil, nil, false, fmt.Errorf("mapper_parsing_exception: error parsing field [%s], [values] values must be in increasing order, got [%s] but previous value was [%s]", fieldPath, formatHistNum(valArr[i], fv), formatHistNum(valArr[i-1], prevVal))
		}
		prevVal = fv

		cnt, okCnt := parseStrictHistogramCount(cntArr[i])
		if !okCnt {
			return nil, nil, nil, false, fmt.Errorf("mapper_parsing_exception: [histogram] field [%s] [counts] element at index %d must be a non-negative integer", fieldPath, i)
		}
		if cnt > 0 {
			nzVals = append(nzVals, fv)
			nzCnts = append(nzCnts, cnt)
			hPairs = append(hPairs, strconv.FormatFloat(fv, 'g', -1, 64)+","+strconv.FormatInt(cnt, 10))
		} else {
			hadZero = true
		}
	}
	return nzVals, nzCnts, hPairs, hadZero, nil
}

func validateAndNormalizeHistogramValue(raw any, b FieldBinding) (any, bool, error) {
	if raw == nil {
		return nil, true, nil
	}
	hm, ok := raw.(map[string]any)
	if !ok {
		return nil, false, fmt.Errorf("mapper_parsing_exception: failed to parse histogram field [%s]: expected object with [values] and [counts]", b.ESFieldPath)
	}
	nzVals, nzCnts, hPairs, hadZero, err := validateSingleHistogramObject(hm, b.ESFieldPath)
	if err != nil {
		return nil, false, err
	}
	if len(hPairs) == 0 {
		hPairs = []any{""}
	}
	out := make(map[string]any, 3)
	if hadZero {
		out["values"] = nzVals
		out["counts"] = nzCnts
	} else {
		out["values"] = hm["values"]
		out["counts"] = hm["counts"]
	}
	out["_h"] = hPairs
	return out, true, nil
}

func parseStrictHistogramFloat(v any) (float64, bool) {
	switch tv := v.(type) {
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		return tv, true
	case int:
		return float64(tv), true
	case int64:
		return float64(tv), true
	case json.Number:
		f, err := tv.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

func parseStrictHistogramCount(v any) (int64, bool) {
	switch tv := v.(type) {
	case int:
		if tv < 0 {
			return 0, false
		}
		return int64(tv), true
	case int64:
		if tv < 0 {
			return 0, false
		}
		return tv, true
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) || math.Trunc(tv) != tv || tv < 0 || tv > float64(math.MaxInt64/2) {
			return 0, false
		}
		return int64(tv), true
	case json.Number:
		s := tv.String()
		if strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		iv, err := tv.Int64()
		if err != nil || iv < 0 {
			return 0, false
		}
		return iv, true
	default:
		return 0, false
	}
}

func validateAndNormalizeFlattenedValueWithSchema(raw any, b FieldBinding, recordIgnored func(string), idx *IndexSchema) (any, bool, error) {
	if raw == nil {
		return nil, true, nil
	}
	switch v := raw.(type) {
	case map[string]any:
		normMap, mod, err := normalizeFlattenedObjectMap(v, b, recordIgnored, 1, idx)
		if err != nil {
			return nil, false, err
		}
		if len(normMap) == 0 {
			return nil, true, nil
		}
		return normMap, mod, nil
	case []any:
		var merged map[string]any
		for _, elem := range v {
			if elem == nil {
				continue
			}
			em, ok := elem.(map[string]any)
			if !ok {
				return nil, false, fmt.Errorf("mapper_parsing_exception: object mapping for [%s] tried to parse field [%s] as object, but found a concrete value", b.ESFieldPath, b.ESFieldPath)
			}
			normMap, _, err := normalizeFlattenedObjectMap(em, b, recordIgnored, 1, idx)
			if err != nil {
				return nil, false, err
			}
			if len(normMap) == 0 {
				continue
			}
			if merged == nil {
				merged = make(map[string]any)
			}
			mergeFlattenedObjectMaps(merged, normMap)
		}
		if len(merged) == 0 {
			return nil, true, nil
		}
		return merged, true, nil
	default:
		return nil, false, fmt.Errorf("mapper_parsing_exception: object mapping for [%s] tried to parse field [%s] as object, but found a concrete value", b.ESFieldPath, b.ESFieldPath)
	}
}

func normalizeFlattenedObjectMap(m map[string]any, b FieldBinding, recordIgnored func(string), depth int, idx *IndexSchema) (map[string]any, bool, error) {
	limit := b.EffectiveDepthLimit()
	if depth > limit {
		return nil, false, fmt.Errorf("mapper_parsing_exception: Field [%s] has exceeded max depth limit of [%d]", b.ESFieldPath, limit)
	}
	out := make(map[string]any, len(m))
	modified := false
	for k, v := range m {
		normV, mod, err := normalizeFlattenedInnerValue(v, b, recordIgnored, depth, idx)
		if err != nil {
			return nil, false, err
		}
		if mod {
			modified = true
		}
		if normV == nil {
			modified = true
			continue
		}
		out[k] = normV
	}
	return out, modified, nil
}

func normalizeFlattenedInnerValue(v any, b FieldBinding, recordIgnored func(string), depth int, idx *IndexSchema) (any, bool, error) {
	if v == nil {
		if b.NullValue != nil {
			nv := normalizeValueForBinding(fmt.Sprintf("%v", b.NullValue), b, idx)
			if b.IgnoreAbove > 0 && utf8.RuneCountInString(nv) > b.IgnoreAbove {
				if recordIgnored != nil {
					recordIgnored(b.ESFieldPath)
				}
				return nil, true, nil
			}
			return nv, true, nil
		}
		return nil, true, nil
	}
	switch tv := v.(type) {
	case map[string]any:
		normMap, mod, err := normalizeFlattenedObjectMap(tv, b, recordIgnored, depth+1, idx)
		if err != nil {
			return nil, false, err
		}
		if len(normMap) == 0 {
			return nil, true, nil
		}
		return normMap, mod, nil
	case []any:
		var scalarOut []any
		var mergedObj map[string]any
		modified := false
		for _, elem := range tv {
			normElem, mod, err := normalizeFlattenedInnerValue(elem, b, recordIgnored, depth, idx)
			if err != nil {
				return nil, false, err
			}
			if mod {
				modified = true
			}
			if normElem == nil {
				modified = true
				continue
			}
			if em, ok := normElem.(map[string]any); ok {
				if mergedObj == nil {
					mergedObj = make(map[string]any)
				}
				mergeFlattenedObjectMaps(mergedObj, em)
				modified = true
			} else {
				scalarOut = append(scalarOut, normElem)
			}
		}
		if len(mergedObj) > 0 && len(scalarOut) == 0 {
			return mergedObj, true, nil
		}
		if len(scalarOut) == 0 {
			return nil, true, nil
		}
		return scalarOut, modified, nil
	case string:
		sv := tv
		mod := false
		if b.NormalizerName != "" || b.LowercaseNormalizer {
			if norm := normalizeValueForBinding(sv, b, idx); norm != sv {
				sv = norm
				mod = true
			}
		}
		if b.IgnoreAbove > 0 && utf8.RuneCountInString(sv) > b.IgnoreAbove {
			if recordIgnored != nil {
				recordIgnored(b.ESFieldPath)
			}
			return nil, true, nil
		}
		return sv, mod, nil
	default:
		sv := fmt.Sprintf("%v", tv)
		mod := false
		if b.NormalizerName != "" || b.LowercaseNormalizer {
			if norm := normalizeValueForBinding(sv, b, idx); norm != sv {
				sv = norm
				mod = true
			}
		}
		if b.IgnoreAbove > 0 && utf8.RuneCountInString(sv) > b.IgnoreAbove {
			if recordIgnored != nil {
				recordIgnored(b.ESFieldPath)
			}
			return nil, true, nil
		}
		if mod {
			return sv, true, nil
		}
		return tv, false, nil
	}
}

func mergeFlattenedObjectMaps(dst, src map[string]any) {
	for k, sv := range src {
		dv, exists := dst[k]
		if !exists || dv == nil {
			dst[k] = sv
			continue
		}
		dm, dIsMap := dv.(map[string]any)
		sm, sIsMap := sv.(map[string]any)
		if dIsMap && sIsMap {
			mergeFlattenedObjectMaps(dm, sm)
			dst[k] = dm
			continue
		}
		var combined []any
		if dSlice, ok := dv.([]any); ok {
			combined = append(combined, dSlice...)
		} else {
			combined = append(combined, dv)
		}
		if sSlice, ok := sv.([]any); ok {
			combined = append(combined, sSlice...)
		} else {
			combined = append(combined, sv)
		}
		dst[k] = combined
	}
}

func validateAndNormalizeRangeFieldInDoc(curr map[string]any, path []string, b FieldBinding, getNow func() time.Time) (bool, error) {
	return traverseFieldInDocMap(curr, path, func(m map[string]any, key string) (bool, error) {
		raw, exists := m[key]
		if !exists || raw == nil {
			return false, nil
		}
		norm, modified, err := validateAndNormalizeRangeValue(raw, b, getNow)
		if err != nil {
			return false, err
		}
		if modified {
			if norm == nil {
				delete(m, key)
			} else {
				m[key] = norm
			}
		}
		return modified, nil
	})
}

func validateAndNormalizeRangeValue(raw any, b FieldBinding, getNow func() time.Time) (any, bool, error) {
	if raw == nil {
		return nil, false, nil
	}
	switch v := raw.(type) {
	case map[string]any:
		if err := validateAndPopulateSingleRangeMap(v, b, getNow); err != nil {
			return nil, false, err
		}
		return v, true, nil
	case []any:
		pairs := make([]any, 0, len(v))
		for _, elem := range v {
			if elem == nil {
				continue
			}
			em, ok := elem.(map[string]any)
			if !ok {
				if str, isStr := elem.(string); isStr && b.ESType == "ip_range" {
					cidrMap, err := parseCIDRRangeMap(str, b.ESFieldPath)
					if err != nil {
						return nil, false, err
					}
					if rArr, okR := cidrMap["_r"].([]any); okR {
						pairs = append(pairs, rArr...)
					}
					continue
				}
				return nil, false, fmt.Errorf("mapper_parsing_exception: failed to parse range field [%s] of type [%s]: expected range object", b.ESFieldPath, b.ESType)
			}
			elemCopy := cloneNestedMap(em)
			if err := validateAndPopulateSingleRangeMap(elemCopy, b, getNow); err != nil {
				return nil, false, err
			}
			if rArr, okR := elemCopy["_r"].([]any); okR {
				pairs = append(pairs, rArr...)
			}
		}
		if len(pairs) == 0 {
			return nil, true, nil
		}
		return map[string]any{"_r": pairs}, true, nil
	case string:
		if b.ESType == "ip_range" {
			cidrMap, err := parseCIDRRangeMap(v, b.ESFieldPath)
			if err != nil {
				return nil, false, err
			}
			return cidrMap, true, nil
		}
		return nil, false, fmt.Errorf("mapper_parsing_exception: failed to parse range field [%s] of type [%s]: expected range object", b.ESFieldPath, b.ESType)
	default:
		return nil, false, fmt.Errorf("mapper_parsing_exception: failed to parse range field [%s] of type [%s]: expected range object", b.ESFieldPath, b.ESType)
	}
}

func parseCIDRRangeMap(cidrStr, fieldPath string) (map[string]any, error) {
	_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidrStr))
	if err != nil || ipNet == nil {
		return nil, fmt.Errorf("mapper_parsing_exception: failed to parse ip_range field [%s]: invalid CIDR [%s]", fieldPath, cidrStr)
	}
	startIP := make(net.IP, len(ipNet.IP))
	copy(startIP, ipNet.IP)
	endIP := make(net.IP, len(ipNet.IP))
	for i := range ipNet.IP {
		endIP[i] = ipNet.IP[i] | ^ipNet.Mask[i]
	}
	lo, ok1 := IPToSortableFloat(startIP.String())
	hi, ok2 := IPToSortableFloat(endIP.String())
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("mapper_parsing_exception: failed to parse ip_range field [%s]", fieldPath)
	}
	pairStr := strconv.FormatFloat(lo, 'g', -1, 64) + "," + strconv.FormatFloat(hi, 'g', -1, 64)
	return map[string]any{
		"gte":  startIP.String(),
		"lte":  endIP.String(),
		"_gte": lo,
		"_lte": hi,
		"_r":   []any{pairStr},
	}, nil
}

func parseRangeBoundValue(raw any, b FieldBinding, getNow func() time.Time, roundUp bool) (float64, int64, bool) {
	if raw == nil {
		return 0, 0, false
	}
	if _, isBool := raw.(bool); isBool {
		return 0, 0, false
	}
	esType := strings.ToLower(strings.TrimSpace(b.ESType))
	switch esType {
	case "integer_range", "long_range":
		var iv int64
		var ok bool
		switch tv := raw.(type) {
		case json.Number:
			if parsed, err := tv.Int64(); err == nil {
				iv, ok = parsed, true
			}
		case float64:
			if !math.IsNaN(tv) && !math.IsInf(tv, 0) && math.Trunc(tv) == tv && tv >= -9223372036854775808.0 && tv < 9223372036854775808.0 {
				iv, ok = int64(tv), true
			}
		case string:
			if b.Coerce == nil || *b.Coerce {
				if parsed, err := strconv.ParseInt(strings.TrimSpace(tv), 10, 64); err == nil {
					iv, ok = parsed, true
				}
			}
		}
		if !ok || (esType == "integer_range" && (iv < math.MinInt32 || iv > math.MaxInt32)) {
			return 0, 0, false
		}
		return float64(iv), iv, true
	case "float_range", "double_range":
		var fv float64
		var ok bool
		switch tv := raw.(type) {
		case json.Number:
			if parsed, err := tv.Float64(); err == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0) {
				fv, ok = parsed, true
			}
		case float64:
			if !math.IsNaN(tv) && !math.IsInf(tv, 0) {
				fv, ok = tv, true
			}
		case string:
			if b.Coerce == nil || *b.Coerce {
				if parsed, err := strconv.ParseFloat(strings.TrimSpace(tv), 64); err == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0) {
					fv, ok = parsed, true
				}
			}
		}
		if !ok || (esType == "float_range" && math.Abs(fv) > math.MaxFloat32) {
			return 0, 0, false
		}
		return fv, 0, true
	case "date_range":
		switch tv := raw.(type) {
		case string:
			if b.Format != "" || b.Locale != "" {
				if ms, ok := ParseESDateBoundWithFormatAndLocaleToEpochMillis(tv, b.Format, b.Locale, getNow(), roundUp); ok {
					return float64(ms), ms, true
				}
				return 0, 0, false
			}
			if iv, err := strconv.ParseInt(strings.TrimSpace(tv), 10, 64); err == nil {
				return float64(iv), iv, true
			}
			if ms, ok := ParseESDateBoundToEpochMillis(tv, getNow(), roundUp); ok {
				return float64(ms), ms, true
			}
		case json.Number:
			if iv, err := tv.Int64(); err == nil {
				return float64(iv), iv, true
			}
			if fv, err := tv.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				return fv, int64(fv), true
			}
		case float64:
			if !math.IsNaN(tv) && !math.IsInf(tv, 0) {
				return tv, int64(tv), true
			}
		}
		return 0, 0, false
	case "ip_range":
		str, ok := raw.(string)
		if !ok {
			return 0, 0, false
		}
		fv, okIP := IPToSortableFloat(str)
		return fv, int64(fv), okIP
	}
	return 0, 0, false
}

func validateAndPopulateSingleRangeMap(m map[string]any, b FieldBinding, getNow func() time.Time) error {
	hasGt, hasGte, hasLt, hasLte := false, false, false, false
	hasGtKey, hasGteKey, hasLtKey, hasLteKey := false, false, false, false
	hasGtNull, hasLtNull := false, false
	hasExistingR := false
	var rawLower, rawUpper any
	for k, v := range m {
		switch k {
		case "_gte", "_lte":
			continue
		case "_r":
			if v != nil {
				hasExistingR = true
			}
			continue
		case "gt":
			hasGtKey = true
			if v != nil {
				hasGt = true
				rawLower = v
			} else {
				hasGtNull = true
			}
		case "gte":
			hasGteKey = true
			if v != nil {
				hasGte = true
				rawLower = v
			}
		case "lt":
			hasLtKey = true
			if v != nil {
				hasLt = true
				rawUpper = v
			} else {
				hasLtNull = true
			}
		case "lte":
			hasLteKey = true
			if v != nil {
				hasLte = true
				rawUpper = v
			}
		default:
			return fmt.Errorf("mapper_parsing_exception: range field [%s] unknown bound key [%s]", b.ESFieldPath, k)
		}
	}
	esType := strings.ToLower(strings.TrimSpace(b.ESType))
	isIntRange := esType == "integer_range" || esType == "long_range" || esType == "date_range"
	if hasGtNull && isIntRange && !hasGte {
		hasGt = true
	}
	if hasLtNull && isIntRange && !hasLte {
		hasLt = true
	}
	if !hasGt && !hasGte && !hasLt && !hasLte && hasExistingR {
		return nil
	}
	if (hasGtKey && hasGteKey) || (hasLtKey && hasLteKey) || (!hasGt && !hasGte && !hasLt && !hasLte) {
		return fmt.Errorf("mapper_parsing_exception: invalid range bounds for field [%s]", b.ESFieldPath)
	}
	hasLower := hasGt || hasGte
	hasUpper := hasLt || hasLte
	var lowerFloat, upperFloat float64
	var lowerInt, upperInt int64
	if hasLower {
		if hasGtNull && isIntRange && rawLower == nil {
			if esType == "integer_range" {
				lowerInt = math.MinInt32 + 1
			} else {
				lowerInt = math.MinInt64 + 1
			}
			lowerFloat = float64(lowerInt)
		} else {
			lf, li, ok := parseRangeBoundValue(rawLower, b, getNow, hasGt)
			if !ok {
				return fmt.Errorf("mapper_parsing_exception: failed to parse lower bound of range field [%s] of type [%s]", b.ESFieldPath, b.ESType)
			}
			if hasGt {
				if isIntRange {
					if (esType == "integer_range" && li == math.MaxInt32) || li == math.MaxInt64 {
						return fmt.Errorf("mapper_parsing_exception: lower bound overflow in range field [%s]", b.ESFieldPath)
					}
					li++
					lf = float64(li)
				} else if esType == "ip_range" {
					lf += 1.0
				} else {
					lf = math.Nextafter(lf, math.Inf(1))
				}
			}
			lowerFloat, lowerInt = lf, li
		}
	}
	if hasUpper {
		if hasLtNull && isIntRange && rawUpper == nil {
			if esType == "integer_range" {
				upperInt = math.MaxInt32 - 1
			} else {
				upperInt = math.MaxInt64 - 1
			}
			upperFloat = float64(upperInt)
		} else {
			uf, ui, ok := parseRangeBoundValue(rawUpper, b, getNow, hasLte)
			if !ok {
				return fmt.Errorf("mapper_parsing_exception: failed to parse upper bound of range field [%s] of type [%s]", b.ESFieldPath, b.ESType)
			}
			if hasLt {
				if isIntRange {
					if (esType == "integer_range" && ui == math.MinInt32) || ui == math.MinInt64 {
						return fmt.Errorf("mapper_parsing_exception: upper bound underflow in range field [%s]", b.ESFieldPath)
					}
					ui--
					uf = float64(ui)
				} else if esType == "ip_range" {
					uf -= 1.0
				} else {
					uf = math.Nextafter(uf, math.Inf(-1))
				}
			}
			upperFloat, upperInt = uf, ui
		}
	}
	if hasLower && hasUpper {
		if isIntRange {
			if lowerInt > upperInt {
				return fmt.Errorf("mapper_parsing_exception: lower bound cannot be greater than upper bound in range field [%s]", b.ESFieldPath)
			}
		} else {
			if lowerFloat > upperFloat {
				return fmt.Errorf("mapper_parsing_exception: lower bound cannot be greater than upper bound in range field [%s]", b.ESFieldPath)
			}
		}
	}
	loStr := "-1e100"
	if hasLower {
		if isIntRange {
			m["_gte"] = lowerInt
			loStr = strconv.FormatInt(lowerInt, 10)
		} else {
			m["_gte"] = lowerFloat
			loStr = strconv.FormatFloat(lowerFloat, 'g', -1, 64)
		}
	} else {
		m["_gte"] = -1e100
	}
	hiStr := "1e100"
	if hasUpper {
		if isIntRange {
			m["_lte"] = upperInt
			hiStr = strconv.FormatInt(upperInt, 10)
		} else {
			m["_lte"] = upperFloat
			hiStr = strconv.FormatFloat(upperFloat, 'g', -1, 64)
		}
	} else {
		m["_lte"] = 1e100
	}
	m["_r"] = []any{loStr + "," + hiStr}
	return nil
}
