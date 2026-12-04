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

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func (s *Server) evalRuntimeMappingsOnHitRows(idxSchema *schema.IndexSchema, reqMappings map[string]esast.FieldProperty, hits []HitRow) {
	rtMap := effectiveRuntimeMappings(idxSchema, reqMappings)
	if len(rtMap) == 0 || len(hits) == 0 {
		return
	}
	rtNames := make([]string, 0, len(rtMap))
	for k := range rtMap {
		rtNames = append(rtNames, k)
	}
	sort.Strings(rtNames)
	nowUTC := time.Now().UTC()
	for i := range hits {
		h := &hits[i]
		src := h.EffectiveSource()
		var doc map[string]any
		if len(src) > 0 {
			dec := json.NewDecoder(bytes.NewReader(src))
			dec.UseNumber()
			_ = dec.Decode(&doc)
		}
		if doc == nil {
			doc = make(map[string]any)
		}
		doc["__meta_id"] = h.ID
		if h.Index != "" {
			doc["__meta_index"] = h.Index
		}
		if h.Version > 0 {
			doc["__meta_version"] = h.Version
		} else {
			doc["__meta_version"] = int64(1)
		}
		evalDoc := PrepareDocForRuntimeScriptRound61(idxSchema, doc, resolveRuntimeScriptES8ModeR61Search(idxSchema, doc))
		modified := false
		for _, fName := range rtNames {
			prop := rtMap[fName]
			if prop.Script == nil {
				continue
			}
			scriptSrc, scriptParams := extractScriptSourceAndParams(prop.Script)
			if strings.TrimSpace(scriptSrc) == "" {
				continue
			}
			p := make(map[string]any, len(scriptParams)+2)
			for k, v := range scriptParams {
				p[k] = v
			}
			p["_source"] = doc
			var rawVals []any
			if emitCtx, okCtx := runtimeFieldTypeToEmitContextR64(prop.Type); okCtx && strings.Contains(scriptSrc, "emit(") {
				emitted, errEmit := painless.EvalEmitContext(scriptSrc, emitCtx, evalDoc, doc, p, extractSchemaFieldTypesMapRound60(idxSchema))
				if errEmit == nil && len(emitted) > 0 {
					rawVals = emitted
				}
			} else {
				res, err := painless.Eval(evalDoc, scriptSrc, p)
				if emitted, ok := p["__emitted_vals"].([]any); ok && len(emitted) > 0 {
					rawVals = emitted
				} else if err == nil && res != nil {
					if arr, ok := res.([]any); ok {
						rawVals = arr
					} else {
						rawVals = []any{res}
					}
				}
			}
			if len(rawVals) == 0 {
				continue
			}
			esType := strings.ToLower(strings.TrimSpace(prop.Type))
			coercedVals := make([]any, 0, len(rawVals))
			for _, rv := range rawVals {
				if rv == nil {
					continue
				}
				switch esType {
				case "unsigned_long":
					switch uv := rv.(type) {
					case uint64:
						coercedVals = append(coercedVals, uv)
					case int:
						if uv >= 0 {
							coercedVals = append(coercedVals, int64(uv))
						}
					case int64:
						if uv >= 0 {
							coercedVals = append(coercedVals, uv)
						}
					case json.Number:
						if i, err := uv.Int64(); err == nil && i >= 0 {
							coercedVals = append(coercedVals, i)
						} else if u, err := strconv.ParseUint(strings.TrimSpace(uv.String()), 10, 64); err == nil {
							coercedVals = append(coercedVals, u)
						} else if f, ok := toFloat64(rv); ok && f >= 0 && f < 18446744073709551616.0 {
							coercedVals = append(coercedVals, uint64(f))
						}
					case string:
						trimmedU := strings.TrimSpace(uv)
						if i, err := strconv.ParseInt(trimmedU, 10, 64); err == nil && i >= 0 {
							coercedVals = append(coercedVals, i)
						} else if u, err := strconv.ParseUint(trimmedU, 10, 64); err == nil {
							coercedVals = append(coercedVals, u)
						} else if f, ok := toFloat64(rv); ok && f >= 0 && f < 18446744073709551616.0 {
							coercedVals = append(coercedVals, uint64(f))
						}
					default:
						if f, ok := toFloat64(rv); ok && f >= 0 && f < 18446744073709551616.0 {
							if f < 9223372036854775808.0 {
								coercedVals = append(coercedVals, int64(f))
							} else {
								coercedVals = append(coercedVals, uint64(f))
							}
						}
					}
				case "long", "integer", "short", "byte":
					if iv, okI := rv.(int64); okI {
						coercedVals = append(coercedVals, iv)
					} else if nv, okN := rv.(json.Number); okN {
						if iv, err := nv.Int64(); err == nil {
							coercedVals = append(coercedVals, iv)
						} else if f, ok := toFloat64(rv); ok && f >= -9223372036854775808.0 && f < 9223372036854775808.0 {
							coercedVals = append(coercedVals, int64(f))
						}
					} else if f, ok := toFloat64(rv); ok && f >= -9223372036854775808.0 && f < 9223372036854775808.0 {
						coercedVals = append(coercedVals, int64(f))
					}
				case "double", "float", "half_float", "scaled_float":
					if f, ok := toFloat64(rv); ok {
						coercedVals = append(coercedVals, f)
					}
				case "boolean":
					switch bv := rv.(type) {
					case bool:
						coercedVals = append(coercedVals, bv)
					case string:
						if strings.EqualFold(strings.TrimSpace(bv), "true") || strings.TrimSpace(bv) == "1" {
							coercedVals = append(coercedVals, true)
						} else if strings.EqualFold(strings.TrimSpace(bv), "false") || strings.TrimSpace(bv) == "0" {
							coercedVals = append(coercedVals, false)
						}
					}
				case "date_nanos":
					if ns, ok := parseDateNanosValueRound58(rv, prop.Format); ok {
						coercedVals = append(coercedVals, ns)
					} else if sv, ok := rv.(string); ok {
						coercedVals = append(coercedVals, sv)
					}
				case "date":
					if iv, okI := rv.(int64); okI {
						coercedVals = append(coercedVals, iv)
					} else if nv, okN := rv.(json.Number); okN {
						if iv, err := nv.Int64(); err == nil {
							coercedVals = append(coercedVals, iv)
						} else if f, ok := toFloat64(rv); ok && f >= -9223372036854775808.0 && f < 9223372036854775808.0 {
							coercedVals = append(coercedVals, int64(f))
						}
					} else if f, ok := toFloat64(rv); ok && f >= -9223372036854775808.0 && f < 9223372036854775808.0 {
						coercedVals = append(coercedVals, int64(f))
					} else if sv, ok := rv.(string); ok {
						if ms, ok := schema.ParseESDateWithFormatToEpochMillis(sv, prop.Format, nowUTC); ok {
							coercedVals = append(coercedVals, ms)
						} else {
							coercedVals = append(coercedVals, sv)
						}
					}
				case "geo_shape", "shape":
					if norm, ok := normalizeGeoShapeValueToGeoJSONR64(rv, false); ok && norm != nil {
						coercedVals = append(coercedVals, norm)
					}
				default:
					coercedVals = append(coercedVals, painless.FormatValueSafe(rv))
				}
			}
			if len(coercedVals) == 0 {
				continue
			}
			var finalVal any
			if len(coercedVals) == 1 {
				finalVal = coercedVals[0]
			} else {
				finalVal = coercedVals
			}
			doc[fName] = finalVal
			if strings.Contains(fName, ".") {
				setIngestPath(doc, fName, finalVal)
			}
			evalDoc[fName] = finalVal
			modified = true
		}
		if modified {
			delete(doc, "__meta_id")
			delete(doc, "__meta_index")
			delete(doc, "__meta_version")
			if updatedBytes, err := json.Marshal(doc); err == nil {
				h.RawSource = updatedBytes
			}
		}
		h.Schema = idxSchema
	}
}

func (s *Server) docMatchesAliasFilter(ctx context.Context, indexName, docID string, rawSource json.RawMessage, filter *esast.Query) bool {
	return s.docMatchesAliasFilterWithSchema(ctx, indexName, nil, docID, rawSource, filter)
}

func (s *Server) docMatchesAliasFilterWithSchema(ctx context.Context, indexName string, idxSchema *schema.IndexSchema, docID string, rawSource json.RawMessage, filter *esast.Query) bool {
	if filter == nil {
		return true
	}
	if len(rawSource) == 0 {
		return false
	}
	if idxSchema == nil {
		idxSchema = s.getOrCompileReadOnlySchema(ctx, indexName)
	}
	if idxSchema == nil {
		idxSchema = schema.CompileIndexSchema(s.dorisDB, indexName, nil)
	}
	if len(effectiveRuntimeMappings(idxSchema, nil)) > 0 {
		idxSchema = s.augmentSchemaWithRuntimeMappings(idxSchema, nil)
		tmpHits := []HitRow{{ID: docID, Index: indexName, Source: rawSource}}
		s.evalRuntimeMappingsOnHitRows(idxSchema, nil, tmpHits)
		rawSource = tmpHits[0].EffectiveSource()
	}
	origFields := idxSchema.Fields
	if idxSchema.RawMapping == nil || idxSchema.RawMapping.Dynamic == nil || idxSchema.RawMapping.Dynamic == true || idxSchema.RawMapping.Dynamic == "true" {
		inferred := schema.InferMappingFromSampleDocs([]json.RawMessage{rawSource}, idxSchema.RawMapping)
		if inferred != nil && len(inferred.Properties) > 0 {
			merged := schema.MergeMappingSpecs(inferred, idxSchema.RawMapping)
			idxSchema = schema.CompileIndexSchema(s.dorisDB, indexName, merged)
			for k, v := range origFields {
				if _, exists := idxSchema.Fields[k]; !exists {
					idxSchema.Fields[k] = v
					if v.AliasTarget == "" && v.ColumnName != "" && !strings.HasSuffix(k, ".keyword") {
						idxSchema.OrderedFields = append(idxSchema.OrderedFields, v)
					}
				}
			}
		}
	}
	shreddedBytes, err := schema.ShredDocument(idxSchema, docID, 1, false, rawSource)
	if err != nil {
		return false
	}
	var row map[string]any
	dec := json.NewDecoder(bytes.NewReader(shreddedBytes))
	dec.UseNumber()
	if err := dec.Decode(&row); err != nil {
		return false
	}
	var docMap map[string]any
	docDec := json.NewDecoder(bytes.NewReader(rawSource))
	docDec.UseNumber()
	if err := docDec.Decode(&docMap); err == nil {
		row["_doc"] = docMap
	}
	effFilter := filter
	if hasTermsLookupInQuery(filter) {
		if raw, err := json.Marshal(filter); err == nil {
			var cloned esast.Query
			if err := json.Unmarshal(raw, &cloned); err == nil {
				s.resolveTermsLookupsInQuery(ctx, &cloned)
				effFilter = &cloned
			}
		}
	}
	t := transpiler.NewTranspiler(idxSchema, s.effectiveTranspileOptsR61CRUD(nil))
	cq := t.CompileQuery(effFilter, false, nil)
	whereExpr := strings.TrimSpace(cq.WhereSQL)
	if whereExpr != "" && whereExpr != "1=1" && !strings.EqualFold(whereExpr, "TRUE") {
		if !evalWhereExpr(row, whereExpr) {
			return false
		}
	}
	if queryHasRuntimeScript(effFilter) || queryHasMinScore(effFilter) {
		if docMap == nil {
			docMap = make(map[string]any)
		}
		docMap["__meta_id"] = docID
		if !evalQueryScriptFilterOnDocWithSchema(idxSchema, docMap, effFilter) {
			return false
		}
	}
	return true
}

func hasExclusionOrWildcard(rawIndex string) bool {
	if strings.ContainsAny(rawIndex, "*?") {
		return true
	}
	for _, part := range strings.Split(rawIndex, ",") {
		p := strings.TrimSpace(part)
		if strings.HasPrefix(p, "-") || p == "_all" {
			return true
		}
	}
	return false
}

func (s *Server) resolveIndexName(nameOrAlias string) string {
	if nameOrAlias == "" {
		return "default_index"
	}
	if idx := strings.IndexByte(nameOrAlias, ','); idx > 0 {
		nameOrAlias = nameOrAlias[:idx]
	}
	s.mu.RLock()
	if targets, ok := s.aliases[nameOrAlias]; ok && len(targets) > 0 {
		s.mu.RUnlock()
		return targets[0]
	}
	if _, ok := s.indices[nameOrAlias]; ok {
		s.mu.RUnlock()
		return nameOrAlias
	}
	s.mu.RUnlock()

	_ = s.syncCatalogFromBackend(context.Background())
	s.mu.RLock()
	defer s.mu.RUnlock()
	if targets, ok := s.aliases[nameOrAlias]; ok && len(targets) > 0 {
		return targets[0]
	}
	return nameOrAlias
}

func (s *Server) getOrCompileReadOnlySchema(ctx context.Context, indexName string) *schema.IndexSchema {
	s.mu.RLock()
	if targets, ok := s.aliases[indexName]; ok && len(targets) > 0 {
		indexName = targets[0]
	}
	if idx, ok := s.indices[indexName]; ok {
		s.mu.RUnlock()
		return idx
	}
	s.mu.RUnlock()

	_ = s.syncCatalogFromBackend(ctx)

	s.mu.RLock()
	if targets, ok := s.aliases[indexName]; ok && len(targets) > 0 {
		indexName = targets[0]
	}
	if idx, ok := s.indices[indexName]; ok {
		s.mu.RUnlock()
		return idx
	}
	tplMappings := s.matchingTemplateMappingsLocked(indexName)
	s.mu.RUnlock()

	return schema.CompileIndexSchema(s.dorisDB, indexName, tplMappings)
}

func (s *Server) ensureWritableIndexSchema(ctx context.Context, indexName string) *schema.IndexSchema {
	return s.ensureWritableIndexSchemaWithDocs(ctx, indexName, nil)
}

func (s *Server) ensureIndexSchema(ctx context.Context, indexName string) *schema.IndexSchema {
	return s.ensureWritableIndexSchemaWithDocs(ctx, indexName, nil)
}

func (s *Server) ensureWritableIndexSchemaWithDocs(ctx context.Context, indexName string, sampleDocs []json.RawMessage) *schema.IndexSchema {
	idx, _ := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(ctx, nil, indexName, sampleDocs)
	return idx
}

func (s *Server) applyArrayPromotionDelta(ctx context.Context, indexName string, oldSchema *schema.IndexSchema, delta *esast.MappingSpec) *schema.IndexSchema {
	unlockDDL := s.LockIndexDDL(indexName)
	s.mu.RLock()
	if cur := s.indices[indexName]; cur != nil {
		oldSchema = cur
	}
	s.mu.RUnlock()
	var baseRaw *esast.MappingSpec
	if oldSchema != nil {
		baseRaw = oldSchema.RawMapping
	}
	merged := schema.MergeMappingSpecs(baseRaw, delta)
	newSchema := schema.CompileIndexSchema(s.dorisDB, indexName, merged)
	newSchema.CopyIndexMappingSettingsFrom(oldSchema)
	s.applyDorisDDLOptionsToSchema(newSchema)
	alterStmts := schema.GenerateAlterTableDDLWithOptions(oldSchema, newSchema, s.DorisDDLOptions())
	if len(alterStmts) == 0 {
		unlockDDL()
		return oldSchema
	}
	for _, stmt := range alterStmts {
		if err := s.backend.ExecDDL(ctx, stmt); err != nil && !isIdempotentDorisDDLErrorR69(err) {
			s.logWarn("array promotion ALTER TABLE failed", "index", indexName, "error", err.Error())
			unlockDDL()
			return oldSchema
		}
	}
	stillExists := false
	s.mu.Lock()
	if s.indices[indexName] != nil {
		s.indices[indexName] = newSchema
		stillExists = true
	}
	s.mu.Unlock()
	if !stillExists {
		unlockDDL()
		return oldSchema
	}
	s.persistIndex(ctx, indexName, newSchema)
	// Release the per-index DDL lock BEFORE slow backfill so concurrent writes/DDL are not blocked.
	unlockDDL()
	if err := s.backfillIndexSchemaPreserveVersionR63(ctx, indexName, newSchema); err != nil {
		s.logWarn("array promotion backfill failed", "index", indexName, "error", err.Error())
	}
	s.invalidateBM25ForIndexR67(indexName)
	s.queryCache.InvalidateIndices(indexName)
	return newSchema
}

func detectArrayPromotions(idx *schema.IndexSchema, sampleDocs []json.RawMessage) *esast.MappingSpec {
	if idx == nil || len(idx.Fields) == 0 || len(sampleDocs) == 0 {
		return nil
	}
	return detectArrayPromotionsFromDocsR71(idx, decodeSampleDocMapsR71(sampleDocs))
}

func detectArrayPromotionsFromDocsR71(idx *schema.IndexSchema, decodedDocs []map[string]any) *esast.MappingSpec {
	if idx == nil || len(idx.Fields) == 0 || len(decodedDocs) == 0 {
		return nil
	}
	partCol := idx.AutoPartitionDateColumn()
	promotedPaths := make(map[string]schema.FieldBinding)
	for _, doc := range decodedDocs {
		if len(doc) == 0 {
			continue
		}
		for _, fb := range idx.Fields {
			if fb.Kind != schema.StoragePromotedScalar || len(fb.SourceJSONPath) == 0 {
				continue
			}
			// Never array-promote pure text-like fields, rank_feature, aggregate_metric_double, or the AUTO PARTITION key column;
			// however, allow promotion when a text-like parent has non-text multi-fields (e.g. tags.keyword) still in scalar storage.
			if schema.IsTextLikeESType(fb.ESType) {
				hasScalarSubfield := false
				subPrefix := fb.ESFieldPath + "."
				for k, sub := range idx.Fields {
					if strings.HasPrefix(k, subPrefix) && sub.Kind == schema.StoragePromotedScalar &&
						!schema.IsTextLikeESType(sub.ESType) && sub.ESType != "rank_feature" && sub.ESType != "aggregate_metric_double" {
						hasScalarSubfield = true
						break
					}
				}
				if !hasScalarSubfield {
					continue
				}
			}
			if fb.ESType == "rank_feature" || fb.ESType == "aggregate_metric_double" ||
				(partCol != "" && fb.ColumnName == partCol) {
				continue
			}
			dotPath := strings.Join(fb.SourceJSONPath, ".")
			if fb.ESFieldPath != dotPath {
				continue
			}
			if _, already := promotedPaths[dotPath]; already {
				continue
			}
			if fb.ESType == "geo_point" {
				if hasMultiGeoPointArrayAtPathR71(doc, fb.SourceJSONPath) {
					promotedPaths[dotPath] = fb
				}
				continue
			}
			if hasJSONArrayAtPath(doc, fb.SourceJSONPath) {
				promotedPaths[dotPath] = fb
			}
		}
	}
	if len(promotedPaths) == 0 {
		return nil
	}
	delta := &esast.MappingSpec{
		Properties: make(map[string]esast.FieldProperty),
	}
	for _, fb := range promotedPaths {
		esType := fb.ESType
		if esType == "" {
			switch fb.DorisType {
			case schema.DorisLargeInt:
				esType = "unsigned_long"
			case schema.DorisBigInt:
				esType = "long"
			case schema.DorisDouble:
				esType = "double"
			case schema.DorisBoolean:
				esType = "boolean"
			default:
				esType = "text"
			}
		}
		setFieldPropertyAtPath(delta.Properties, fb.SourceJSONPath, esast.FieldProperty{
			Type:          esType,
			MultiValued:   true,
			UpgradedArray: true,
		})
	}
	return delta
}

func hasMultiGeoPointArrayAtPathR71(node any, path []string) bool {
	if node == nil {
		return false
	}
	if len(path) == 0 {
		arr, isArr := node.([]any)
		if !isArr || len(arr) == 0 {
			return false
		}
		// A 2-element [lon, lat] numeric coordinate pair is a single ES geo_point, NOT an array of geo_points.
		return !schema.IsGeoPointLonLatArray(arr)
	}
	switch curr := node.(type) {
	case map[string]any:
		if next, ok := curr[path[0]]; ok && hasMultiGeoPointArrayAtPathR71(next, path[1:]) {
			return true
		}
		if len(path) > 1 {
			if flat, ok := curr[strings.Join(path, ".")]; ok && hasMultiGeoPointArrayAtPathR71(flat, nil) {
				return true
			}
		}
	case []any:
		for _, elem := range curr {
			if hasMultiGeoPointArrayAtPathR71(elem, path) {
				return true
			}
		}
	}
	return false
}

func hasJSONNonNilAtPath(node any, path []string) bool {
	if node == nil {
		return false
	}
	if len(path) == 0 {
		return true
	}
	switch curr := node.(type) {
	case map[string]any:
		if next, ok := curr[path[0]]; ok && hasJSONNonNilAtPath(next, path[1:]) {
			return true
		}
		if len(path) > 1 {
			if flat, ok := curr[strings.Join(path, ".")]; ok && flat != nil {
				return true
			}
		}
	case []any:
		for _, elem := range curr {
			if hasJSONNonNilAtPath(elem, path) {
				return true
			}
		}
	}
	return false
}

func hasJSONArrayAtPath(node any, path []string) bool {
	if node == nil {
		return false
	}
	if len(path) == 0 {
		_, isArr := node.([]any)
		return isArr
	}
	switch curr := node.(type) {
	case map[string]any:
		if next, ok := curr[path[0]]; ok && hasJSONArrayAtPath(next, path[1:]) {
			return true
		}
		if len(path) > 1 {
			if flat, ok := curr[strings.Join(path, ".")]; ok && hasJSONArrayAtPath(flat, nil) {
				return true
			}
		}
	case []any:
		for _, elem := range curr {
			if hasJSONNonNilAtPath(elem, path) {
				return true
			}
		}
	}
	return false
}

func setFieldPropertyAtPath(props map[string]esast.FieldProperty, path []string, prop esast.FieldProperty) {
	if len(path) == 0 {
		return
	}
	if len(path) == 1 {
		if existing, ok := props[path[0]]; ok {
			if prop.Fields == nil && len(existing.Fields) > 0 {
				prop.Fields = existing.Fields
			}
			if prop.Normalizer == "" && existing.Normalizer != "" {
				prop.Normalizer = existing.Normalizer
			}
			if prop.Analyzer == "" && existing.Analyzer != "" {
				prop.Analyzer = existing.Analyzer
			}
			if prop.Format == "" && existing.Format != "" {
				prop.Format = existing.Format
			}
		}
		props[path[0]] = prop
		return
	}
	child := props[path[0]]
	if child.Properties == nil {
		child.Properties = make(map[string]esast.FieldProperty)
	}
	setFieldPropertyAtPath(child.Properties, path[1:], prop)
	props[path[0]] = child
}

func queryHasRuntimeScript(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.Script != nil || q.ScriptScore != nil || q.ParentID != nil || q.MoreLikeThis != nil || q.Percolate != nil || transpiler.QueryHasIntervalsScript(q) || queryNeedsIntervalsEvalR61Search(q) {
		return true
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil && queryHasRuntimeScript(q.Wrapper.Decoded) {
		return true
	}
	if q.Pinned != nil && q.Pinned.Organic != nil && queryHasRuntimeScript(q.Pinned.Organic) {
		return true
	}
	if q.HasChild != nil && queryHasRuntimeScript(&q.HasChild.Query) {
		return true
	}
	if q.HasParent != nil && queryHasRuntimeScript(&q.HasParent.Query) {
		return true
	}
	if q.FunctionScore != nil {
		if q.FunctionScore.ScriptScore != nil || q.FunctionScore.MinScore != nil || q.FunctionScore.RandomScore != nil {
			return true
		}
		for _, fn := range q.FunctionScore.Functions {
			if fn.ScriptScore != nil || fn.RandomScore != nil || queryHasRuntimeScript(fn.Filter) {
				return true
			}
		}
		if queryHasRuntimeScript(q.FunctionScore.Query) {
			return true
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryHasRuntimeScript(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryHasRuntimeScript(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryHasRuntimeScript(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryHasRuntimeScript(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	if q.ConstantScore != nil && queryHasRuntimeScript(&q.ConstantScore.Filter) {
		return true
	}
	if q.Nested != nil && (queryHasRuntimeScript(&q.Nested.Query) || queryContainsNested(&q.Nested.Query)) {
		return true
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryHasRuntimeScript(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil {
		if queryHasRuntimeScript(&q.Boosting.Positive) || queryHasRuntimeScript(&q.Boosting.Negative) {
			return true
		}
	}
	return false
}

func sortsHaveScript(sorts []esast.SortSpec) bool {
	for _, s := range sorts {
		if s.Entry.Field == "_script" || s.Entry.Script != nil || s.Entry.Field == "_geo_distance" || s.Entry.Type != "" {
			return true
		}
	}
	return false
}

func evalGeoDistanceSortValue(doc map[string]any, s esast.SortSpec) any {
	geoMap, ok := s.Entry.Script.(map[string]any)
	if !ok || len(geoMap) == 0 {
		return nil
	}
	reserved := map[string]bool{
		"order": true, "mode": true, "missing": true, "unit": true,
		"distance_type": true, "validation_method": true, "ignore_unmapped": true, "nested": true,
	}
	var geoField string
	var originRaw any
	for k, v := range geoMap {
		if !reserved[k] {
			geoField = k
			originRaw = v
			break
		}
	}
	if geoField == "" {
		return nil
	}
	tLat, tLon, ok := parseGeoPointLatLon(originRaw)
	if !ok {
		return nil
	}
	unit := "m"
	if uStr, okU := geoMap["unit"].(string); okU && uStr != "" {
		unit = strings.ToLower(strings.TrimSpace(uStr))
	}
	pts := collectGeoPointsAtPath(doc, strings.Split(geoField, "."))
	if len(pts) == 0 {
		if s.Entry.Missing != "" && !strings.EqualFold(s.Entry.Missing, "_last") && !strings.EqualFold(s.Entry.Missing, "_first") {
			if fv, err := strconv.ParseFloat(s.Entry.Missing, 64); err == nil {
				return fv
			}
		}
		return nil
	}
	dists := make([]any, 0, len(pts))
	for _, pt := range pts {
		var d float64
		if pt[0] != tLat || pt[1] != tLon {
			qLat, qLon := painless.QuantizeLuceneGeoPoint(pt[0], pt[1])
			d = haversineDistanceMeters(tLat, tLon, qLat, qLon)
		}
		switch unit {
		case "km", "kilometers", "kilometer":
			d /= 1000.0
		case "mi", "miles", "mile":
			d /= 1609.344
		case "yd", "yards", "yard":
			d /= 0.9144
		case "ft", "feet", "foot":
			d /= 0.3048
		case "nmi", "NM":
			d /= 1852.0
		}
		dists = append(dists, d)
	}
	if len(dists) == 1 {
		return dists[0]
	}
	return reduceSortFieldValues(dists, s.Entry.Mode, s.Entry.Order)
}

func parseGeoPointLatLon(v any) (lat, lon float64, ok bool) {
	switch tv := v.(type) {
	case map[string]any:
		latVal, okLat := toFloat64(tv["lat"])
		lonVal, okLon := toFloat64(tv["lon"])
		if okLat && okLon {
			return latVal, lonVal, true
		}
	case []any:
		if len(tv) >= 2 {
			lonVal, okLon := toFloat64(tv[0])
			latVal, okLat := toFloat64(tv[1])
			if okLat && okLon {
				return latVal, lonVal, true
			}
		}
	case string:
		str := strings.TrimSpace(tv)
		if strings.HasPrefix(strings.ToUpper(str), "POINT") {
			openIdx := strings.IndexByte(str, '(')
			closeIdx := strings.LastIndexByte(str, ')')
			if openIdx > 0 && closeIdx > openIdx {
				fields := strings.Fields(str[openIdx+1 : closeIdx])
				if len(fields) == 2 {
					lonVal, err1 := strconv.ParseFloat(fields[0], 64)
					latVal, err2 := strconv.ParseFloat(fields[1], 64)
					if err1 == nil && err2 == nil {
						return latVal, lonVal, true
					}
				}
			}
		}
		if parts := strings.Split(str, ","); len(parts) == 2 {
			latVal, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
			lonVal, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
			if err1 == nil && err2 == nil {
				return latVal, lonVal, true
			}
		}
		if latVal, lonVal, okHash := schema.DecodeGeohashLatLon(str); okHash {
			return latVal, lonVal, true
		}
	}
	return 0, 0, false
}

func collectGeoPointsAtPath(node any, path []string) [][2]float64 {
	if node == nil {
		return nil
	}
	if len(path) == 0 {
		if lat, lon, ok := parseGeoPointLatLon(node); ok {
			return [][2]float64{{lat, lon}}
		}
		if arr, ok := node.([]any); ok {
			var res [][2]float64
			for _, elem := range arr {
				res = append(res, collectGeoPointsAtPath(elem, nil)...)
			}
			return res
		}
		return nil
	}
	switch curr := node.(type) {
	case map[string]any:
		if next, exists := curr[path[0]]; exists {
			return collectGeoPointsAtPath(next, path[1:])
		}
		if len(path) > 1 {
			if flat, exists := curr[strings.Join(path, ".")]; exists {
				return collectGeoPointsAtPath(flat, nil)
			}
		}
	case []any:
		var res [][2]float64
		for _, item := range curr {
			res = append(res, collectGeoPointsAtPath(item, path)...)
		}
		return res
	}
	return nil
}

func haversineDistanceMeters(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadiusMeters = 6371008.7714
	dLat := (lat2 - lat1) * math.Pi / 180.0
	dLon := (lon2 - lon1) * math.Pi / 180.0
	rLat1 := lat1 * math.Pi / 180.0
	rLat2 := lat2 * math.Pi / 180.0
	a := math.Sin(dLat/2)*math.Sin(dLat/2) + math.Cos(rLat1)*math.Cos(rLat2)*math.Sin(dLon/2)*math.Sin(dLon/2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(math.Max(0, 1-a)))
	return earthRadiusMeters * c
}

func aliasFiltersHaveRuntimeScript(aliasFilters map[string]*esast.Query) bool {
	for _, q := range aliasFilters {
		if queryHasRuntimeScript(q) {
			return true
		}
	}
	return false
}

func aliasFiltersHaveMinScore(aliasFilters map[string]*esast.Query) bool {
	for _, q := range aliasFilters {
		if queryHasMinScore(q) {
			return true
		}
	}
	return false
}

func queryHasMinScore(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.FunctionScore != nil {
		if q.FunctionScore.MinScore != nil || queryHasMinScore(q.FunctionScore.Query) {
			return true
		}
		for _, fn := range q.FunctionScore.Functions {
			if queryHasMinScore(fn.Filter) {
				return true
			}
		}
	}
	if q.ScriptScore != nil {
		if q.ScriptScore.MinScore != nil || queryHasMinScore(q.ScriptScore.Query) {
			return true
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryHasMinScore(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryHasMinScore(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryHasMinScore(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryHasMinScore(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	if q.ConstantScore != nil && queryHasMinScore(&q.ConstantScore.Filter) {
		return true
	}
	if q.Boosting != nil && (queryHasMinScore(&q.Boosting.Positive) || queryHasMinScore(&q.Boosting.Negative)) {
		return true
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryHasMinScore(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Nested != nil && queryHasMinScore(&q.Nested.Query) {
		return true
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil && queryHasMinScore(q.Wrapper.Decoded) {
		return true
	}
	if q.Pinned != nil && q.Pinned.Organic != nil && queryHasMinScore(q.Pinned.Organic) {
		return true
	}
	return false
}

func aggSpecHasDirectRuntimeScript(spec esast.AggSpec) bool {
	if spec.SignificantText != nil || spec.RareTerms != nil || spec.MultiTerms != nil || spec.AutoDateHistogram != nil || spec.VariableWidthHistogram != nil ||
		spec.WeightedAvg != nil || spec.MedianAbsoluteDeviation != nil ||
		spec.GeoBounds != nil || spec.GeoCentroid != nil || spec.CartesianBounds != nil || spec.CartesianCentroid != nil ||
		spec.GeoLine != nil || spec.GeoDistance != nil ||
		spec.GeohashGrid != nil || spec.GeotileGrid != nil || spec.GeoHexGrid != nil ||
		spec.AdjacencyMatrix != nil || spec.MatrixStats != nil || spec.TTest != nil {
		return true
	}
	if t := spec.EffectiveTerms(); t != nil && t.Script != nil {
		return true
	}
	if spec.CountedTerms != nil && spec.CountedTerms.Script != nil {
		return true
	}
	if spec.Histogram != nil && spec.Histogram.Script != nil {
		return true
	}
	if spec.DateHistogram != nil && spec.DateHistogram.Script != nil {
		return true
	}
	if r := spec.EffectiveRange(); r != nil && r.Script != nil {
		return true
	}
	if spec.Filter != nil && queryHasRuntimeScript(spec.Filter) {
		return true
	}
	if spec.Filters != nil {
		for _, fq := range spec.Filters.Filters {
			q := fq
			if queryHasRuntimeScript(&q) {
				return true
			}
		}
		for i := range spec.Filters.AnonymousFilters {
			if queryHasRuntimeScript(&spec.Filters.AnonymousFilters[i]) {
				return true
			}
		}
	}
	if spec.Composite != nil {
		for _, srcMap := range spec.Composite.Sources {
			for _, src := range srcMap {
				if (src.Terms != nil && src.Terms.Script != nil) ||
					(src.Histogram != nil && src.Histogram.Script != nil) ||
					(src.DateHistogram != nil && src.DateHistogram.Script != nil) {
					return true
				}
			}
		}
	}
	for _, m := range []*esast.MetricAggSpec{
		spec.Avg, spec.Sum, spec.Min, spec.Max,
		spec.EffectiveStats(), spec.ValueCount, spec.Cardinality, spec.Boxplot,
	} {
		if m != nil && m.Script != nil {
			return true
		}
	}
	if spec.Percentiles != nil && spec.Percentiles.Script != nil {
		return true
	}
	if spec.PercentileRanks != nil && spec.PercentileRanks.Script != nil {
		return true
	}
	if spec.StringStats != nil && spec.StringStats.Script != nil {
		return true
	}
	if spec.Rate != nil && spec.Rate.Script != nil {
		return true
	}
	if spec.TopHits != nil && sortsHaveScript(spec.TopHits.Sort) {
		return true
	}
	if spec.TopMetrics != nil && sortsHaveScript(spec.TopMetrics.Sort) {
		return true
	}
	if spec.ScriptedMetric != nil {
		return true
	}
	if reverseNestedPath(spec.ReverseNested) != "" {
		return true
	}
	if spec.EffectiveSampler() != nil {
		return true
	}
	return false
}

func sampleDocsForSampler(docs []runtimeMatchedDoc, spec esast.AggSpec, idxSchema *schema.IndexSchema) []runtimeMatchedDoc {
	s := spec.EffectiveSampler()
	if s == nil || len(docs) == 0 {
		return docs
	}
	shardSize := s.ShardSize
	if shardSize <= 0 {
		shardSize = 100
	}
	sorted := make([]runtimeMatchedDoc, len(docs))
	copy(sorted, docs)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].hit.Score != sorted[j].hit.Score {
			return sorted[i].hit.Score > sorted[j].hit.Score
		}
		return sorted[i].hit.ID < sorted[j].hit.ID
	})
	if spec.DiversifiedSampler == nil && s.Field == "" && s.Script == nil && s.MaxDocsPerValue <= 0 {
		if len(sorted) > shardSize {
			return sorted[:shardSize]
		}
		return sorted
	}
	maxPerVal := s.MaxDocsPerValue
	if maxPerVal <= 0 {
		maxPerVal = 1
	}
	seenPerVal := make(map[string]int)
	out := make([]runtimeMatchedDoc, 0, min(len(sorted), shardSize))
	cleanField := strings.TrimSuffix(strings.TrimSuffix(s.Field, ".keyword"), ".ngram")
	for _, md := range sorted {
		if len(out) >= shardSize {
			break
		}
		effSchema := md.EffectiveSchema(idxSchema)
		var vals []any
		if s.Script != nil {
			src, params := extractScriptSourceAndParams(s.Script)
			if src != "" {
				evalDoc := PrepareDocForRuntimeScriptRound61(effSchema, md.doc, resolveRuntimeScriptES8ModeR61Search(effSchema, md.doc))
				if v, err := painless.Eval(evalDoc, src, params); err == nil && v != nil {
					if arr, ok := v.([]any); ok {
						vals = arr
					} else {
						vals = []any{v}
					}
				}
			}
		} else if s.Field != "" {
			pathSegs := strings.Split(cleanField, ".")
			if effSchema != nil {
				if b := effSchema.ResolveField(s.Field); len(b.SourceJSONPath) > 0 {
					pathSegs = b.SourceJSONPath
				}
			}
			vals = collectSchemaAwareScalarValues(md.doc, s.Field, pathSegs, effSchema)
		}
		if len(vals) == 0 {
			out = append(out, md)
			continue
		}
		exceeded := false
		strKeys := make([]string, 0, len(vals))
		for _, v := range vals {
			k := painless.FormatValueSafe(v)
			strKeys = append(strKeys, k)
			if seenPerVal[k] >= maxPerVal {
				exceeded = true
				break
			}
		}
		if !exceeded {
			for _, k := range strKeys {
				seenPerVal[k]++
			}
			out = append(out, md)
		}
	}
	return out
}

func reverseNestedPath(rn map[string]any) string {
	if rn == nil {
		return ""
	}
	if p, ok := rn["path"].(string); ok {
		return strings.TrimSpace(p)
	}
	return ""
}

func isTSDBCounterRateSpecR66(idxSchema *schema.IndexSchema, spec esast.AggSpec) bool {
	if idxSchema == nil || spec.Rate == nil || spec.Rate.Field == "" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(idxSchema.ResolveField(spec.Rate.Field).TimeSeriesMetric), "counter")
}

func aggsHaveTSDBCounterRateR66(schemas []*schema.IndexSchema, aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.Rate != nil && spec.Rate.Field != "" {
			for _, sc := range schemas {
				if isTSDBCounterRateSpecR66(sc, spec) {
					return true
				}
			}
		}
		if aggsHaveTSDBCounterRateR66(schemas, spec.SubAggs()) {
			return true
		}
	}
	return false
}

func aggsHaveRuntimeScript(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if aggSpecHasDirectRuntimeScript(spec) {
			return true
		}
		if aggsHaveRuntimeScript(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func globalAggsHaveRuntimeScript(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.Global != nil && aggsHaveRuntimeScript(spec.SubAggs()) {
			return true
		}
		if globalAggsHaveRuntimeScript(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func aggsHaveGlobalAgg(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.Global != nil || aggsHaveGlobalAgg(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func collectNestedPathsFromQuery(q *esast.Query, out map[string]bool) {
	if q == nil {
		return
	}
	if q.Nested != nil && q.Nested.Path != "" {
		out[q.Nested.Path] = true
		collectNestedPathsFromQuery(&q.Nested.Query, out)
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			collectNestedPathsFromQuery(&q.Bool.Must[i], out)
		}
		for i := range q.Bool.Filter {
			collectNestedPathsFromQuery(&q.Bool.Filter[i], out)
		}
		for i := range q.Bool.Should {
			collectNestedPathsFromQuery(&q.Bool.Should[i], out)
		}
		for i := range q.Bool.MustNot {
			collectNestedPathsFromQuery(&q.Bool.MustNot[i], out)
		}
	}
	if q.ConstantScore != nil {
		collectNestedPathsFromQuery(&q.ConstantScore.Filter, out)
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			collectNestedPathsFromQuery(&q.DisMax.Queries[i], out)
		}
	}
	if q.Boosting != nil {
		collectNestedPathsFromQuery(&q.Boosting.Positive, out)
		collectNestedPathsFromQuery(&q.Boosting.Negative, out)
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		collectNestedPathsFromQuery(q.FunctionScore.Query, out)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		collectNestedPathsFromQuery(q.ScriptScore.Query, out)
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		collectNestedPathsFromQuery(q.Wrapper.Decoded, out)
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		collectNestedPathsFromQuery(q.Pinned.Organic, out)
	}
}

func resetNestedScalarMultiValued(props map[string]esast.FieldProperty, elems []nestedElemCandidate) map[string]esast.FieldProperty {
	if len(props) == 0 {
		return props
	}
	cp := make(map[string]esast.FieldProperty, len(props))
	for k, v := range props {
		isElemArray := false
		for _, el := range elems {
			if el.obj != nil {
				if _, ok := el.obj[k].([]any); ok {
					isElemArray = true
					break
				}
			}
		}
		if !isElemArray {
			v.MultiValued = false
		}
		cp[k] = v
	}
	return cp
}

func promoteMappingPropsToNested(props map[string]esast.FieldProperty, segs []string, elems []nestedElemCandidate) map[string]esast.FieldProperty {
	if len(segs) == 0 {
		return props
	}
	if props == nil {
		props = make(map[string]esast.FieldProperty)
	}
	cp := make(map[string]esast.FieldProperty, len(props))
	for k, v := range props {
		cp[k] = v
	}
	head := segs[0]
	prop := cp[head]
	if len(segs) == 1 {
		prop.Type = "nested"
		prop.MultiValued = false
		prop.Properties = resetNestedScalarMultiValued(prop.Properties, elems)
	} else {
		prop.Properties = promoteMappingPropsToNested(prop.Properties, segs[1:], elems)
	}
	cp[head] = prop
	return cp
}

func queryContainsNested(q *esast.Query) bool {
	if q == nil {
		return false
	}
	out := make(map[string]bool)
	collectNestedPathsFromQuery(q, out)
	return len(out) > 0
}

func resolveRuntimeEvalSchema(idxSchema *schema.IndexSchema, doc map[string]any, q *esast.Query, rawSource []byte) *schema.IndexSchema {
	effSchema := idxSchema
	nestedPaths := make(map[string]bool)
	if effSchema != nil {
		for np := range effSchema.NestedRoots {
			nestedPaths[np] = true
		}
	}
	collectNestedPathsFromQuery(q, nestedPaths)
	missingNestedRoot := false
	for np := range nestedPaths {
		if effSchema == nil || effSchema.NestedRoots[np] == "" {
			missingNestedRoot = true
			break
		}
	}
	if effSchema == nil || effSchema.RawMapping == nil || effSchema.RawMapping.Dynamic == nil || effSchema.RawMapping.Dynamic == true || effSchema.RawMapping.Dynamic == "true" || missingNestedRoot {
		var baseMapping *esast.MappingSpec
		dbName, idxName := "default", "eval_idx"
		if effSchema != nil {
			baseMapping = effSchema.RawMapping
			dbName = effSchema.DorisDB
			idxName = effSchema.IndexName
		}
		inferred := schema.InferMappingFromSampleDocs([]json.RawMessage{rawSource}, baseMapping)
		merged := schema.MergeMappingSpecs(inferred, baseMapping)
		if len(nestedPaths) > 0 {
			if merged == nil {
				merged = &esast.MappingSpec{Properties: make(map[string]esast.FieldProperty)}
			} else {
				cp := *merged
				merged = &cp
			}
			for np := range nestedPaths {
				segs := strings.Split(np, ".")
				elems := extractNestedElementsAtPath(doc, segs)
				merged.Properties = promoteMappingPropsToNested(merged.Properties, segs, elems)
			}
		}
		effSchema = schema.CompileIndexSchema(dbName, idxName, merged)
		if idxSchema != nil {
			effSchema.ES8Mode = idxSchema.ES8Mode
			effSchema.IsRuntimeEvalSchema = idxSchema.IsRuntimeEvalSchema
			orderedIdx := make(map[string]int, len(effSchema.OrderedFields))
			for idx, ob := range effSchema.OrderedFields {
				orderedIdx[ob.ESFieldPath] = idx
			}
			for k, v := range idxSchema.Fields {
				_, exists := effSchema.Fields[k]
				if !exists || v.FromRuntime {
					effSchema.Fields[k] = v
					if v.AliasTarget == "" && v.ColumnName != "" && !strings.HasSuffix(k, ".keyword") {
						if prevI, okO := orderedIdx[k]; okO {
							effSchema.OrderedFields[prevI] = v
						} else {
							orderedIdx[k] = len(effSchema.OrderedFields)
							effSchema.OrderedFields = append(effSchema.OrderedFields, v)
						}
					}
				}
			}
		}
	}
	return effSchema
}

func marshalDocAndExtractEvalID(doc map[string]any, defaultID string) ([]byte, string, error) {
	docID := defaultID
	if doc != nil {
		if idStr, ok := doc["__meta_id"].(string); ok && idStr != "" {
			docID = idStr
		} else if idStr, ok := doc["_id"].(string); ok && idStr != "" {
			docID = idStr
		}
		if doc["__meta_id"] != nil || doc["__meta_index"] != nil || doc["__meta_version"] != nil {
			clean := make(map[string]any, len(doc))
			for k, v := range doc {
				if k != "__meta_id" && k != "__meta_index" && k != "__meta_version" {
					clean[k] = v
				}
			}
			b, err := json.Marshal(clean)
			return b, docID, err
		}
	}
	b, err := json.Marshal(doc)
	return b, docID, err
}

func docMatchesNonScriptClause(idxSchema *schema.IndexSchema, doc map[string]any, q *esast.Query) bool {
	return evalDocWithSpatialFallbackR64(idxSchema, doc, q)
}

func docMatchesNonScriptClauseNoSpatialR64(idxSchema *schema.IndexSchema, doc map[string]any, q *esast.Query) bool {
	if q == nil {
		return true
	}
	if q.SparseVector != nil {
		return evalSparseVectorQueryMatchesDocR71(idxSchema, doc, q.SparseVector)
	}
	rawSource, docID, err := marshalDocAndExtractEvalID(doc, "_eval")
	if err != nil {
		return false
	}
	effSchema := resolveRuntimeEvalSchema(idxSchema, doc, q, rawSource)
	shreddedBytes, err := schema.ShredDocument(effSchema, docID, 1, false, rawSource)
	if err != nil {
		return false
	}
	var row map[string]any
	dec := json.NewDecoder(bytes.NewReader(shreddedBytes))
	dec.UseNumber()
	if err := dec.Decode(&row); err != nil {
		return false
	}
	row["_doc"] = doc
	trOpts := transpiler.TranspilerOptions{ES8Compat: effSchema == nil || effSchema.ES8Mode}
	activeStoredScriptsServerMu.RLock()
	srv := activeStoredScriptsServer
	activeStoredScriptsServerMu.RUnlock()
	if srv != nil {
		idxName := ""
		if effSchema != nil {
			idxName = effSchema.IndexName
		}
		if idxName != "" {
			trOpts = srv.effectiveTranspileOptsForIndexR62Search(nil, idxName, effSchema, nil)
		} else {
			trOpts.StrictTextTermRouting = srv.hasExplicitTargetESVersion()
		}
		trOpts.ES8Compat = effSchema == nil || effSchema.ES8Mode
	}
	t := transpiler.NewTranspiler(effSchema, trOpts)
	cq := t.CompileQuery(q, false, nil)
	whereExpr := strings.TrimSpace(cq.WhereSQL)
	if whereExpr == "" || whereExpr == "1=1" || strings.EqualFold(whereExpr, "TRUE") {
		return true
	}
	return evalWhereExpr(row, whereExpr)
}

func evalBranchMatchesDoc(idxSchema *schema.IndexSchema, doc map[string]any, q *esast.Query) bool {
	if q == nil {
		return true
	}
	if !docMatchesNonScriptClause(idxSchema, doc, q) {
		return false
	}
	if (queryHasRuntimeScript(q) || queryHasMinScore(q)) && !evalQueryScriptFilterOnDocWithSchema(idxSchema, doc, q) {
		return false
	}
	return true
}

func resolveMinimumShouldMatch(msm any, totalShould int, noMustOrFilter bool) int {
	if totalShould == 0 {
		return 0
	}
	if msm == nil {
		if noMustOrFilter {
			return 1
		}
		return 0
	}
	switch v := msm.(type) {
	case int:
		if v < 0 {
			return max(0, totalShould+v)
		}
		return v
	case int64:
		if v < 0 {
			return max(0, totalShould+int(v))
		}
		return int(v)
	case float64:
		iv := int(v)
		if iv < 0 {
			return max(0, totalShould+iv)
		}
		return iv
	case json.Number:
		if iv, err := v.Int64(); err == nil {
			if iv < 0 {
				return max(0, totalShould+int(iv))
			}
			return int(iv)
		}
	case string:
		s := strings.TrimSpace(v)
		if strings.Contains(s, "<") {
			parts := strings.Fields(s)
			activeSpec := ""
			first := true
			for _, part := range parts {
				if idx := strings.IndexByte(part, '<'); idx > 0 {
					if thresh, err := strconv.Atoi(strings.TrimSpace(part[:idx])); err == nil {
						if first && totalShould <= thresh {
							return totalShould
						}
						first = false
						if totalShould > thresh {
							activeSpec = strings.TrimSpace(part[idx+1:])
						}
					}
				}
			}
			if activeSpec != "" {
				s = activeSpec
			}
		}
		if strings.HasSuffix(s, "%") {
			if pct, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64); err == nil {
				if pct < 0 {
					req := totalShould - int(math.Floor(float64(totalShould)*math.Abs(pct)/100.0))
					return max(1, req)
				}
				req := int(math.Floor(float64(totalShould) * pct / 100.0))
				if req < 1 && pct > 0 {
					req = 1
				}
				return req
			}
		}
		if iv, err := strconv.Atoi(s); err == nil {
			if iv < 0 {
				return max(1, totalShould+iv)
			}
			return iv
		}
	}
	if noMustOrFilter {
		return 1
	}
	return 0
}

func evalQueryScriptFilterOnDocWithSchema(idxSchema *schema.IndexSchema, doc map[string]any, q *esast.Query) bool {
	return evalQueryScriptFilterOnDocWithScore(idxSchema, doc, q, 1.0)
}

func evalQueryScriptFilterOnDocWithScore(idxSchema *schema.IndexSchema, doc map[string]any, q *esast.Query, baseScore float64) bool {
	if q == nil {
		return true
	}
	if q.Script != nil && q.Script.Script != nil {
		src, params := extractScriptSourceAndParams(q.Script.Script)
		if src != "" {
			evalDoc := PrepareDocForRuntimeScriptRound61(idxSchema, doc, resolveRuntimeScriptES8ModeR61Search(idxSchema, doc))
			cp := make(map[string]any, len(params)+1)
			for k, v := range params {
				cp[k] = v
			}
			cp["_score"] = baseScore
			ok, err := painless.EvalFilter(evalDoc, src, cp)
			if err != nil || !ok {
				return false
			}
		}
	}
	if len(q.Intervals) > 0 {
		m, _, iErr := evalAndScoreIntervalsQueryOnDocR61Search(idxSchema, doc, q, resolveRuntimeScriptES8ModeR61Search(idxSchema, doc))
		if iErr != nil || !m {
			return false
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if !evalQueryScriptFilterOnDocWithScore(idxSchema, doc, &q.Bool.Must[i], 1.0) {
				return false
			}
		}
		for i := range q.Bool.Filter {
			if !evalQueryScriptFilterOnDocWithScore(idxSchema, doc, &q.Bool.Filter[i], baseScore) {
				return false
			}
		}
		for i := range q.Bool.MustNot {
			if (queryHasRuntimeScript(&q.Bool.MustNot[i]) || queryHasMinScore(&q.Bool.MustNot[i])) && evalBranchMatchesDoc(idxSchema, doc, &q.Bool.MustNot[i]) {
				return false
			}
		}
		if len(q.Bool.Should) > 0 {
			hasScriptShould := false
			for i := range q.Bool.Should {
				if queryHasRuntimeScript(&q.Bool.Should[i]) || queryHasMinScore(&q.Bool.Should[i]) {
					hasScriptShould = true
					break
				}
			}
			reqMin := resolveMinimumShouldMatch(q.Bool.MinimumShouldMatch, len(q.Bool.Should), len(q.Bool.Must) == 0 && len(q.Bool.Filter) == 0)
			if hasScriptShould && reqMin > 0 {
				matchedShould := 0
				for i := range q.Bool.Should {
					if evalBranchMatchesDoc(idxSchema, doc, &q.Bool.Should[i]) {
						matchedShould++
					}
				}
				if matchedShould < reqMin {
					return false
				}
			}
		}
	}
	if q.ConstantScore != nil && !evalQueryScriptFilterOnDocWithScore(idxSchema, doc, &q.ConstantScore.Filter, baseScore) {
		return false
	}
	if q.Nested != nil && (queryHasRuntimeScript(&q.Nested.Query) || queryHasMinScore(&q.Nested.Query) || queryContainsNested(&q.Nested.Query)) {
		pathSegs := strings.Split(q.Nested.Path, ".")
		cands := extractNestedElementsAtPath(doc, pathSegs)
		nestedSchema := deriveNestedEvalSchema(idxSchema, q.Nested.Path)
		matchedAny := false
		for _, cand := range cands {
			elemDoc := buildSingleNestedElementDoc(pathSegs, cand.obj)
			if doc != nil {
				if metaID, ok := doc["__meta_id"].(string); ok && metaID != "" {
					elemDoc["__meta_id"] = metaID
				}
			}
			if evalBranchMatchesDoc(nestedSchema, elemDoc, &q.Nested.Query) {
				matchedAny = true
				break
			}
		}
		if !matchedAny {
			return false
		}
	}
	if q.DisMax != nil {
		hasScriptSub := false
		for i := range q.DisMax.Queries {
			if queryHasRuntimeScript(&q.DisMax.Queries[i]) || queryHasMinScore(&q.DisMax.Queries[i]) {
				hasScriptSub = true
				break
			}
		}
		if hasScriptSub {
			anyMatched := false
			for i := range q.DisMax.Queries {
				if evalBranchMatchesDoc(idxSchema, doc, &q.DisMax.Queries[i]) {
					anyMatched = true
					break
				}
			}
			if !anyMatched {
				return false
			}
		}
	}
	if q.Boosting != nil {
		if !evalQueryScriptFilterOnDocWithScore(idxSchema, doc, &q.Boosting.Positive, baseScore) {
			return false
		}
	}
	if q.ScriptScore != nil {
		if q.ScriptScore.Query != nil && !evalQueryScriptFilterOnDocWithScore(idxSchema, doc, q.ScriptScore.Query, baseScore) {
			return false
		}
		if q.ScriptScore.MinScore != nil && evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, q, baseScore) < *q.ScriptScore.MinScore {
			return false
		}
		return true
	}
	if q.FunctionScore != nil {
		if q.FunctionScore.Query != nil && !evalQueryScriptFilterOnDocWithScore(idxSchema, doc, q.FunctionScore.Query, baseScore) {
			return false
		}
		fsBase := baseScore
		if !queryHasRuntimeScript(q) {
			fsBase = 1.0
		}
		if q.FunctionScore.MinScore != nil && evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, q, fsBase) < *q.FunctionScore.MinScore {
			return false
		}
		return true
	}
	if q.ParentID != nil {
		return evalParentIDOnDoc(idxSchema, doc, q.ParentID)
	}
	if q.MoreLikeThis != nil {
		ok, _ := evalMoreLikeThisOnDoc(idxSchema, doc, q.MoreLikeThis)
		return ok
	}
	if q.Percolate != nil {
		ok, _, _ := evalPercolateQueryOnDoc(idxSchema, doc, q.Percolate)
		return ok
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		return evalQueryScriptFilterOnDocWithScore(idxSchema, doc, q.Wrapper.Decoded, baseScore)
	}
	if q.Pinned != nil {
		if _, ok := pinnedRankForDoc(idxSchema, doc, q.Pinned); ok {
			return true
		}
		if q.Pinned.Organic != nil {
			return evalQueryScriptFilterOnDocWithScore(idxSchema, doc, q.Pinned.Organic, baseScore)
		}
		return false
	}
	return true
}

func pinnedRankForDoc(idxSchema *schema.IndexSchema, doc map[string]any, p *esast.PinnedQuery) (int, bool) {
	if p == nil || doc == nil {
		return 0, false
	}
	docID, _ := doc["__meta_id"].(string)
	if docID == "" {
		docID, _ = doc["_id"].(string)
	}
	if docID == "" {
		return 0, false
	}
	targetIdx := ""
	if idxSchema != nil && idxSchema.IndexName != "" {
		targetIdx = idxSchema.IndexName
	} else if s, ok := doc["__meta_index"].(string); ok && s != "" {
		targetIdx = s
	} else if s, ok := doc["_index"].(string); ok && s != "" {
		targetIdx = s
	}
	if len(p.Docs) > 0 {
		rank := 0
		for _, id := range p.IDs {
			if id != "" && id == docID {
				return rank, true
			}
			rank++
		}
		for _, d := range p.Docs {
			idxVal, okIdx := d["_index"]
			docIdx := ""
			if okIdx && idxVal != nil {
				docIdx = strings.TrimSpace(fmt.Sprintf("%v", idxVal))
			}
			idxMatches := docIdx == "" || (targetIdx != "" && docIdx == targetIdx)
			if idxMatches {
				if idVal, okID := d["_id"]; okID && idVal != nil {
					if s := strings.TrimSpace(fmt.Sprintf("%v", idVal)); s != "" && s == docID {
						return rank, true
					}
				}
			}
			rank++
		}
		return 0, false
	}
	for idx, pid := range p.EffectiveIDs() {
		if pid != "" && pid == docID {
			return idx, true
		}
	}
	return 0, false
}

func evalFieldValueFactorOnDoc(idxSchema *schema.IndexSchema, doc map[string]any, fvf *esast.FieldValueFactorSpec) (float64, bool) {
	v, ok, err := evalFieldValueFactorOnDocRound59(idxSchema, doc, fvf)
	if err != nil {
		return -1, true
	}
	return v, ok
}

func combineFunctionScoreValues(vals []float64, scoreMode string) float64 {
	if len(vals) == 0 {
		return 1.0
	}
	switch strings.ToLower(strings.TrimSpace(scoreMode)) {
	case "sum":
		var s float64
		for _, v := range vals {
			s += v
		}
		return s
	case "avg":
		var s float64
		for _, v := range vals {
			s += v
		}
		return s / float64(len(vals))
	case "first":
		return vals[0]
	case "max":
		m := vals[0]
		for _, v := range vals[1:] {
			if v > m {
				m = v
			}
		}
		return m
	case "min":
		m := vals[0]
		for _, v := range vals[1:] {
			if v < m {
				m = v
			}
		}
		return m
	default: // "multiply"
		p := 1.0
		for _, v := range vals {
			p *= v
		}
		return p
	}
}

func applyFunctionScoreBoostMode(baseScore, funcScore float64, boostMode string) float64 {
	switch strings.ToLower(strings.TrimSpace(boostMode)) {
	case "replace":
		return funcScore
	case "sum":
		return baseScore + funcScore
	case "avg":
		return (baseScore + funcScore) / 2.0
	case "max":
		return math.Max(baseScore, funcScore)
	case "min":
		return math.Min(baseScore, funcScore)
	default: // "multiply"
		return baseScore * funcScore
	}
}

func queryHasNestedScoring(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.Nested != nil || q.Pinned != nil {
		return true
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil && queryHasNestedScoring(q.Wrapper.Decoded) {
		return true
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryHasNestedScoring(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryHasNestedScoring(&q.Bool.Should[i]) {
				return true
			}
		}
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryHasNestedScoring(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil {
		return queryHasNestedScoring(&q.Boosting.Positive)
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		return queryHasNestedScoring(q.FunctionScore.Query)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		return queryHasNestedScoring(q.ScriptScore.Query)
	}
	return false
}

func scoreNonScriptClauseOnDoc(idxSchema *schema.IndexSchema, doc map[string]any, q *esast.Query) float64 {
	if q == nil {
		return 1.0
	}
	if q.Ids != nil && len(q.Ids.ResolvedScores) > 0 {
		docID, _ := doc["__meta_id"].(string)
		if docID == "" {
			docID, _ = doc["_id"].(string)
		}
		if sc, ok := q.Ids.ResolvedScores[docID]; ok {
			return sc
		}
	}
	if queryHasNestedScoring(q) {
		return evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, q, 1.0)
	}
	rawBytes, docID, err := marshalDocAndExtractEvalID(doc, "0")
	if err != nil {
		return 1.0
	}
	evalSchema := resolveRuntimeEvalSchema(idxSchema, doc, q, rawBytes)
	shredBytes, err := schema.ShredDocument(evalSchema, docID, 1, false, rawBytes)
	if err != nil {
		return 1.0
	}
	var row map[string]any
	rDec := json.NewDecoder(bytes.NewReader(shredBytes))
	rDec.UseNumber()
	if err := rDec.Decode(&row); err != nil {
		return 1.0
	}
	row["_doc"] = doc
	tr := transpiler.NewTranspiler(evalSchema, transpiler.TranspilerOptions{ES8Compat: evalSchema == nil || evalSchema.ES8Mode})
	cq := tr.CompileQuery(q, true, nil)
	if cq.ScoreSQL != "" {
		sc := evalNumericExpr(row, cq.ScoreSQL)
		if sc == 0 && cq.ScoreSQL == "1.0" {
			return 1.0
		}
		return sc
	}
	return 1.0
}

func (s *Server) scoreNonScriptDocWithCorpusR66(
	ctx context.Context,
	indexName string,
	idxSchema *schema.IndexSchema,
	doc map[string]any,
	q *esast.Query,
	httpReq *http.Request,
	runtimeMappings map[string]esast.FieldProperty,
) float64 {
	if q == nil {
		return 1.0
	}
	if q.Ids != nil && len(q.Ids.ResolvedScores) > 0 {
		docID, _ := doc["__meta_id"].(string)
		if docID == "" {
			docID, _ = doc["_id"].(string)
		}
		if sc, ok := q.Ids.ResolvedScores[docID]; ok {
			return sc
		}
	}
	if queryHasNestedScoring(q) {
		return evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, q, 1.0)
	}
	rawBytes, docID, err := marshalDocAndExtractEvalID(doc, "0")
	if err != nil {
		return 1.0
	}
	evalSchema := resolveRuntimeEvalSchema(idxSchema, doc, q, rawBytes)
	shredBytes, err := schema.ShredDocument(evalSchema, docID, 1, false, rawBytes)
	if err != nil {
		return 1.0
	}
	var row map[string]any
	rDec := json.NewDecoder(bytes.NewReader(shredBytes))
	rDec.UseNumber()
	if err := rDec.Decode(&row); err != nil {
		return 1.0
	}
	row["_doc"] = doc
	trOpts := transpiler.TranspilerOptions{ES8Compat: evalSchema == nil || evalSchema.ES8Mode}
	if s != nil {
		trOpts = s.effectiveTranspileOptsForIndexR62Search(httpReq, indexName, evalSchema, runtimeMappings)
	}
	if mb, okMB := s.backend.(*MemoryBackend); okMB && evalSchema != nil && evalSchema.DorisTable != "" {
		tr := transpiler.NewTranspiler(evalSchema, trOpts)
		cq := tr.CompileQuery(q, true, nil)
		if cq.ScoreSQL != "" {
			if cq.ScoreSQL == "1.0" {
				return 1.0
			}
			tbl := mb.tablesSnapshotR66(evalSchema.DorisTable)
			return prepareScoreEvaluatorR63Mem(ctx, tbl, cq.ScoreSQL)(row)
		}
		return 1.0
	}
	if s != nil {
		s.populateCorpusBM25StatsIfNeededR66(ctx, evalSchema, &esast.SearchRequest{Query: q}, &trOpts)
	}
	tr := transpiler.NewTranspiler(evalSchema, trOpts)
	cq := tr.CompileQuery(q, true, nil)
	if cq.ScoreSQL != "" {
		sc := evalNumericExpr(row, cq.ScoreSQL)
		if sc == 0 && cq.ScoreSQL == "1.0" {
			return 1.0
		}
		return sc
	}
	return 1.0
}

func evalRandomScoreOnDoc(doc map[string]any, rs *esast.RandomScoreSpec) float64 {
	if rs == nil {
		return 0.5
	}
	fieldVal := ""
	if rs.Field == "" || rs.Field == "_id" || rs.Field == "_seq_no" {
		if id, ok := doc["__meta_id"].(string); ok && id != "" {
			fieldVal = id
		} else if id, ok := doc["_id"].(string); ok {
			fieldVal = id
		}
	} else if v, exists := getIngestPath(doc, rs.Field); exists && v != nil {
		fieldVal = fmt.Sprintf("%v", v)
	}
	h := uint64(14695981039346656037)
	key := fmt.Sprintf("%v:%s", rs.Seed, fieldVal)
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= 1099511628211
	}
	return float64((h%999999)+1) / 1000000.0
}

func evalQueryScriptScoreOnDocWithSchema(idxSchema *schema.IndexSchema, doc map[string]any, q *esast.Query, baseScore float64) float64 {
	if math.IsNaN(baseScore) || math.IsInf(baseScore, 0) || baseScore <= -1e307 {
		baseScore = 1.0
	}
	if q == nil {
		return baseScore
	}
	if q.Ids != nil && len(q.Ids.ResolvedScores) > 0 {
		docID, _ := doc["__meta_id"].(string)
		if docID == "" {
			docID, _ = doc["_id"].(string)
		}
		if sc, ok := q.Ids.ResolvedScores[docID]; ok {
			return sc
		}
	}
	if q.ConstantScore != nil {
		if !evalBranchMatchesDoc(idxSchema, doc, &q.ConstantScore.Filter) {
			return 0.0
		}
		if q.ConstantScore.Boost != nil {
			return *q.ConstantScore.Boost
		}
		return 1.0
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		return evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, q.Wrapper.Decoded, baseScore)
	}
	if q.Pinned != nil {
		boost := 1.0
		if q.Pinned.Boost != nil {
			boost = *q.Pinned.Boost
		}
		if rankIdx, ok := pinnedRankForDoc(idxSchema, doc, q.Pinned); ok {
			if boost == 0 {
				return 0.0
			}
			rankWeight := 1000000.0 - float64(rankIdx)*1000.0
			if rankWeight < 1000.0 {
				rankWeight = 1000.0
			}
			return rankWeight * boost
		}
		if q.Pinned.Organic == nil || !evalBranchMatchesDoc(idxSchema, doc, q.Pinned.Organic) {
			return 0.0
		}
		var sc float64
		if queryHasRuntimeScript(q.Pinned.Organic) || queryHasNestedScoring(q.Pinned.Organic) || q.Pinned.Organic.FunctionScore != nil {
			sc = evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, q.Pinned.Organic, baseScore)
		} else {
			sc = scoreNonScriptClauseOnDoc(idxSchema, doc, q.Pinned.Organic)
		}
		return sc * boost
	}
	if q.MoreLikeThis != nil {
		ok, sc := evalMoreLikeThisOnDoc(idxSchema, doc, q.MoreLikeThis)
		if !ok {
			return 0.0
		}
		return sc
	}
	if q.Percolate != nil {
		ok, sc, _ := evalPercolateQueryOnDoc(idxSchema, doc, q.Percolate)
		if !ok {
			return 0.0
		}
		return sc
	}
	if len(q.Intervals) > 0 {
		m, sc, iErr := evalAndScoreIntervalsQueryOnDocR61Search(idxSchema, doc, q, resolveRuntimeScriptES8ModeR61Search(idxSchema, doc))
		if iErr != nil || !m {
			return 0.0
		}
		return sc
	}
	if q.Script != nil {
		if !evalQueryScriptFilterOnDocWithSchema(idxSchema, doc, q) {
			return 0.0
		}
		if q.Script.Boost != nil {
			return *q.Script.Boost
		}
		return 1.0
	}
	if q.ScriptScore != nil && q.ScriptScore.Script != nil {
		if q.ScriptScore.Query != nil {
			if !evalQueryScriptFilterOnDocWithSchema(idxSchema, doc, q.ScriptScore.Query) {
				return 0.0
			}
			if queryHasRuntimeScript(q.ScriptScore.Query) || queryHasNestedScoring(q.ScriptScore.Query) || q.ScriptScore.Query.FunctionScore != nil {
				baseScore = evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, q.ScriptScore.Query, baseScore)
			} else {
				baseScore = scoreNonScriptClauseOnDoc(idxSchema, doc, q.ScriptScore.Query)
			}
		}
		src, params := extractScriptSourceAndParams(q.ScriptScore.Script)
		if src != "" {
			cp := make(map[string]any, len(params)+1)
			for k, v := range params {
				cp[k] = v
			}
			cp["_score"] = baseScore
			evalDoc := PrepareDocForRuntimeScriptRound61(idxSchema, doc, resolveRuntimeScriptES8ModeR61Search(idxSchema, doc))
			if fv, ok, err := painless.EvalNumber(evalDoc, src, cp); err == nil && ok {
				if q.ScriptScore.Boost != nil {
					fv *= *q.ScriptScore.Boost
				}
				if q.ScriptScore.MinScore != nil && fv < *q.ScriptScore.MinScore {
					return fv
				}
				return fv
			}
		}
	}
	if q.FunctionScore != nil {
		if q.FunctionScore.Query != nil {
			if !evalQueryScriptFilterOnDocWithSchema(idxSchema, doc, q.FunctionScore.Query) {
				return 0.0
			}
			if queryHasRuntimeScript(q.FunctionScore.Query) || queryHasNestedScoring(q.FunctionScore.Query) || q.FunctionScore.Query.FunctionScore != nil {
				baseScore = evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, q.FunctionScore.Query, baseScore)
			} else if baseScore == 1.0 {
				baseScore = scoreNonScriptClauseOnDoc(idxSchema, doc, q.FunctionScore.Query)
			}
		}
		evalDoc := PrepareDocForRuntimeScriptRound61(idxSchema, doc, resolveRuntimeScriptES8ModeR61Search(idxSchema, doc))
		var fnScores []float64
		if q.FunctionScore.ScriptScore != nil && q.FunctionScore.ScriptScore.Script != nil {
			src, params := extractScriptSourceAndParams(q.FunctionScore.ScriptScore.Script)
			if src != "" {
				cp := make(map[string]any, len(params)+1)
				for k, v := range params {
					cp[k] = v
				}
				cp["_score"] = baseScore
				if fv, ok, err := painless.EvalNumber(evalDoc, src, cp); err == nil && ok {
					if q.FunctionScore.Weight != nil {
						fv *= *q.FunctionScore.Weight
					}
					fnScores = append(fnScores, fv)
				}
			}
		}
		if q.FunctionScore.FieldValueFactor != nil {
			if fv, ok := evalFieldValueFactorOnDoc(idxSchema, doc, q.FunctionScore.FieldValueFactor); ok {
				if q.FunctionScore.Weight != nil {
					fv *= *q.FunctionScore.Weight
				}
				fnScores = append(fnScores, fv)
			}
		} else if q.FunctionScore.RandomScore != nil {
			fv := evalRandomScoreOnDoc(doc, q.FunctionScore.RandomScore)
			if q.FunctionScore.Weight != nil {
				fv *= *q.FunctionScore.Weight
			}
			fnScores = append(fnScores, fv)
		} else if q.FunctionScore.ScriptScore == nil && len(q.FunctionScore.Functions) == 0 && q.FunctionScore.Weight != nil {
			fnScores = append(fnScores, *q.FunctionScore.Weight)
		}
		for _, fn := range q.FunctionScore.Functions {
			if fn.Filter != nil && !evalBranchMatchesDoc(idxSchema, doc, fn.Filter) {
				continue
			}
			hasVal := false
			val := 1.0
			if fn.ScriptScore != nil && fn.ScriptScore.Script != nil {
				src, params := extractScriptSourceAndParams(fn.ScriptScore.Script)
				if src != "" {
					cp := make(map[string]any, len(params)+1)
					for k, v := range params {
						cp[k] = v
					}
					cp["_score"] = baseScore
					if fv, ok, err := painless.EvalNumber(evalDoc, src, cp); err == nil && ok {
						val = fv
						hasVal = true
					}
				}
			} else if fn.FieldValueFactor != nil {
				if fv, ok := evalFieldValueFactorOnDoc(idxSchema, doc, fn.FieldValueFactor); ok {
					val = fv
					hasVal = true
				}
			} else if fn.RandomScore != nil {
				val = evalRandomScoreOnDoc(doc, fn.RandomScore)
				hasVal = true
			}
			if fn.Weight != nil {
				if hasVal {
					val *= *fn.Weight
				} else {
					val = *fn.Weight
					hasVal = true
				}
			}
			if hasVal {
				fnScores = append(fnScores, val)
				if strings.EqualFold(q.FunctionScore.ScoreMode, "first") {
					break
				}
			}
		}
		if len(fnScores) > 0 {
			combined := combineFunctionScoreValues(fnScores, q.FunctionScore.ScoreMode)
			if q.FunctionScore.MaxBoost != nil && combined > *q.FunctionScore.MaxBoost {
				combined = *q.FunctionScore.MaxBoost
			}
			res := applyFunctionScoreBoostMode(baseScore, combined, q.FunctionScore.BoostMode)
			if q.FunctionScore.Boost != nil {
				res *= *q.FunctionScore.Boost
			}
			return res
		}
		combined := 1.0
		if q.FunctionScore.MaxBoost != nil && combined > *q.FunctionScore.MaxBoost {
			combined = *q.FunctionScore.MaxBoost
		}
		res := applyFunctionScoreBoostMode(baseScore, combined, q.FunctionScore.BoostMode)
		if q.FunctionScore.Boost != nil {
			res *= *q.FunctionScore.Boost
		}
		return res
	}
	if q.DisMax != nil {
		var scores []float64
		for i := range q.DisMax.Queries {
			sub := &q.DisMax.Queries[i]
			if evalBranchMatchesDoc(idxSchema, doc, sub) {
				var sc float64
				if queryHasRuntimeScript(sub) || queryHasNestedScoring(sub) || sub.FunctionScore != nil {
					sc = evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, sub, 1.0)
				} else {
					sc = scoreNonScriptClauseOnDoc(idxSchema, doc, sub)
				}
				scores = append(scores, sc)
			}
		}
		if len(scores) > 0 {
			sort.Float64s(scores)
			best := scores[len(scores)-1]
			var rest float64
			for _, s := range scores[:len(scores)-1] {
				rest += s
			}
			res := best + q.DisMax.TieBreaker*rest
			if q.DisMax.Boost != nil {
				res *= *q.DisMax.Boost
			}
			return res
		}
		return 0.0
	}
	if q.Boosting != nil {
		if !evalBranchMatchesDoc(idxSchema, doc, &q.Boosting.Positive) {
			return 0.0
		}
		var posScore float64
		if queryHasRuntimeScript(&q.Boosting.Positive) || queryHasNestedScoring(&q.Boosting.Positive) || q.Boosting.Positive.FunctionScore != nil {
			posScore = evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, &q.Boosting.Positive, 1.0)
		} else {
			posScore = scoreNonScriptClauseOnDoc(idxSchema, doc, &q.Boosting.Positive)
		}
		res := posScore
		if evalBranchMatchesDoc(idxSchema, doc, &q.Boosting.Negative) {
			res *= q.Boosting.EffectiveNegativeBoost()
		}
		if q.Boosting.Boost != nil {
			res *= *q.Boosting.Boost
		}
		return res
	}
	if q.Nested != nil {
		if strings.EqualFold(strings.TrimSpace(q.Nested.ScoreMode), "none") {
			return 0.0
		}
		if sc, okKNN := evalNestedKNNParentScoreOnDocR63(idxSchema, doc, q.Nested); okKNN {
			return sc
		}
		pathSegs := strings.Split(q.Nested.Path, ".")
		cands := extractNestedElementsAtPath(doc, pathSegs)
		nestedSchema := deriveNestedEvalSchema(idxSchema, q.Nested.Path)
		var elemScores []float64
		for _, cand := range cands {
			elemDoc := buildSingleNestedElementDoc(pathSegs, cand.obj)
			if doc != nil {
				if metaID, ok := doc["__meta_id"].(string); ok && metaID != "" {
					elemDoc["__meta_id"] = metaID
				}
			}
			if evalBranchMatchesDoc(nestedSchema, elemDoc, &q.Nested.Query) {
				var sc float64
				if queryHasRuntimeScript(&q.Nested.Query) || queryHasNestedScoring(&q.Nested.Query) || q.Nested.Query.FunctionScore != nil {
					sc = evalQueryScriptScoreOnDocWithSchema(nestedSchema, elemDoc, &q.Nested.Query, 1.0)
				} else {
					sc = scoreNonScriptClauseOnDoc(nestedSchema, elemDoc, &q.Nested.Query)
				}
				elemScores = append(elemScores, sc)
			}
		}
		if len(elemScores) > 0 {
			var res float64
			switch strings.ToLower(strings.TrimSpace(q.Nested.ScoreMode)) {
			case "none":
				return 0.0
			case "sum":
				for _, s := range elemScores {
					res += s
				}
			case "max":
				res = elemScores[0]
				for _, s := range elemScores[1:] {
					if s > res {
						res = s
					}
				}
			case "min":
				res = elemScores[0]
				for _, s := range elemScores[1:] {
					if s < res {
						res = s
					}
				}
			default: // "avg"
				for _, s := range elemScores {
					res += s
				}
				res /= float64(len(elemScores))
			}
			if q.Nested.Boost != nil {
				res *= *q.Nested.Boost
			}
			return res
		}
		return 0.0
	}
	if q.Bool != nil {
		if !evalBranchMatchesDoc(idxSchema, doc, q) {
			return 0.0
		}
		var total float64
		hasScored := false
		for i := range q.Bool.Must {
			if queryHasRuntimeScript(&q.Bool.Must[i]) || queryHasNestedScoring(&q.Bool.Must[i]) || q.Bool.Must[i].FunctionScore != nil {
				total += evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, &q.Bool.Must[i], 1.0)
				hasScored = true
			} else {
				total += scoreNonScriptClauseOnDoc(idxSchema, doc, &q.Bool.Must[i])
				hasScored = true
			}
		}
		for i := range q.Bool.Should {
			if evalBranchMatchesDoc(idxSchema, doc, &q.Bool.Should[i]) {
				if queryHasRuntimeScript(&q.Bool.Should[i]) || queryHasNestedScoring(&q.Bool.Should[i]) || q.Bool.Should[i].FunctionScore != nil {
					total += evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, &q.Bool.Should[i], 1.0)
				} else {
					total += scoreNonScriptClauseOnDoc(idxSchema, doc, &q.Bool.Should[i])
				}
				hasScored = true
			}
		}
		if hasScored {
			if q.Bool.Boost != nil {
				total *= *q.Bool.Boost
			}
			return total
		}
		if q.Bool.Boost != nil {
			return *q.Bool.Boost
		}
		return 1.0
	}
	return baseScore
}

type runtimeNestedAncestor struct {
	doc    map[string]any
	schema *schema.IndexSchema
	elemID string
}

type runtimeMatchedDoc struct {
	hit             HitRow
	doc             map[string]any
	rootDoc         map[string]any
	rootSchema      *schema.IndexSchema
	nestedAncestors map[string]runtimeNestedAncestor
}

func (md runtimeMatchedDoc) EffectiveSchema(fallback *schema.IndexSchema) *schema.IndexSchema {
	if md.hit.Schema != nil {
		return md.hit.Schema
	}
	if md.rootSchema != nil {
		return md.rootSchema
	}
	return fallback
}

func computeRuntimeTermsScriptBucketDocsWithSchema(idxSchema *schema.IndexSchema, docs []runtimeMatchedDoc, tSpec *esast.TermsAggSpec) (map[string][]runtimeMatchedDoc, []string) {
	byBucket := make(map[string][]runtimeMatchedDoc)
	var keys []string
	seenKey := make(map[string]bool)
	addBucket := func(k string, d runtimeMatchedDoc) {
		if k == "" {
			return
		}
		if !seenKey[k] {
			seenKey[k] = true
			keys = append(keys, k)
		}
		byBucket[k] = append(byBucket[k], d)
	}
	src, _ := extractScriptSourceAndParams(tSpec.Script)
	missingStr := ""
	if tSpec.Missing != nil {
		missingStr = painless.FormatValueSafe(tSpec.Missing)
	}
	for _, md := range docs {
		effSchema := md.EffectiveSchema(idxSchema)
		var fieldBinding schema.FieldBinding
		hasFieldBinding := false
		if effSchema != nil && tSpec.Field != "" {
			fieldBinding = effSchema.ResolveField(tSpec.Field)
			hasFieldBinding = true
		}
		var vals []string
		if src != "" {
			rawVals := extractDocRawValuesForMetric(md, &esast.MetricAggSpec{
				Field:   tSpec.Field,
				Missing: tSpec.Missing,
				Script:  tSpec.Script,
			})
			for _, el := range rawVals {
				if el != nil {
					s := formatTermsScriptScalarKeyRound60(el, tSpec, hasFieldBinding, fieldBinding)
					if s != "" {
						vals = append(vals, s)
					}
				}
			}
		} else if tSpec.Field != "" {
			clean := strings.TrimSuffix(strings.TrimSuffix(tSpec.Field, ".keyword"), ".ngram")
			pathSegs := strings.Split(clean, ".")
			if hasFieldBinding && len(fieldBinding.SourceJSONPath) > 0 {
				pathSegs = fieldBinding.SourceJSONPath
			}
			nowUTC := time.Now().UTC()
			for _, rv := range collectSchemaAwareScalarValues(md.doc, tSpec.Field, pathSegs, effSchema) {
				if rv != nil {
					s := painless.FormatValueSafe(rv)
					if s != "" {
						if hasFieldBinding {
							if fieldBinding.ESType == "date" || fieldBinding.ESType == "date_nanos" {
								trimmed := strings.TrimSpace(s)
								if iv, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
									if fieldBinding.ESType == "date_nanos" && (iv > 1_000_000_000_000_000 || iv < -1_000_000_000_000_000) {
										iv /= 1_000_000
									}
									s = strconv.FormatInt(iv, 10)
								} else if ms, ok := schema.ParseESDateToEpochMillis(trimmed, nowUTC); ok {
									s = strconv.FormatInt(ms, 10)
								}
							} else if fieldBinding.ESType == "boolean" || fieldBinding.DorisType == schema.DorisBoolean {
								switch strings.ToLower(strings.TrimSpace(s)) {
								case "1", "true":
									s = "true"
								case "0", "false":
									s = "false"
								}
							}
							if fieldBinding.EffectiveLowercase(!strings.HasSuffix(tSpec.Field, ".keyword")) {
								s = strings.ToLower(s)
							}
						}
						vals = append(vals, s)
					}
				}
			}
		}
		if len(vals) == 0 {
			if missingStr != "" {
				vals = []string{missingStr}
			} else if tSpec.MissingBucket {
				vals = []string{"__ES_MISSING_BUCKET__"}
			}
		}
		seenDocVal := make(map[string]bool, len(vals))
		for _, v := range vals {
			if !seenDocVal[v] {
				seenDocVal[v] = true
				addBucket(v, md)
			}
		}
	}
	var bucketESType string
	if tSpec != nil {
		bucketESType = strings.TrimSpace(tSpec.ValueType)
		if bucketESType == "" && strings.EqualFold(strings.TrimSpace(tSpec.Field), "_tsid") {
			bucketESType = "_tsid"
		} else if bucketESType == "" && idxSchema != nil && tSpec.Field != "" {
			bucketESType = idxSchema.ResolveField(tSpec.Field).ESType
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		ci, cj := len(byBucket[keys[i]]), len(byBucket[keys[j]])
		if ci != cj {
			return ci > cj
		}
		return compareTermsKeysSchemaAwareR62Search(keys[i], keys[j], bucketESType)
	})
	return byBucket, keys
}

var reScriptDocFieldRef = regexp.MustCompile(`doc\[['"]([^'"]+)['"]\]([a-zA-Z0-9_.(\[]*)`)

func scriptHasMissingDocValueRef(doc map[string]any, src string) (string, bool) {
	if strings.Contains(src, ".size()") || strings.Contains(src, ".empty") || strings.Contains(src, ".length") || strings.Contains(src, "containsKey") {
		return "", false
	}
	for _, guardTok := range []string{"?.", "?:", "?", "if", "else", "try", "catch", "null", "||", "&&"} {
		if strings.Contains(src, guardTok) {
			return "", false
		}
	}
	matches := reScriptDocFieldRef.FindAllStringSubmatch(src, -1)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		rawField := strings.TrimSuffix(strings.TrimSuffix(m[1], ".keyword"), ".ngram")
		tail := ""
		if len(m) >= 3 {
			tail = m[2]
		}
		if strings.HasPrefix(tail, ".size") || strings.HasPrefix(tail, ".empty") || strings.HasPrefix(tail, ".length") {
			continue
		}
		if (rawField == "_id" && doc["__meta_id"] != nil) ||
			(rawField == "_index" && doc["__meta_index"] != nil) ||
			(rawField == "_version" && doc["__meta_version"] != nil) {
			continue
		}
		if len(collectScalarValuesAtPath(doc, strings.Split(rawField, "."))) == 0 {
			return rawField, true
		}
	}
	return "", false
}

func cloneDocWithFieldPath(doc map[string]any, dotPath string, val any) map[string]any {
	cp := make(map[string]any, len(doc)+1)
	for k, v := range doc {
		cp[k] = v
	}
	setIngestPath(cp, dotPath, val)
	return cp
}

func extractDocRawValuesForMetric(md runtimeMatchedDoc, mSpec *esast.MetricAggSpec) []any {
	if mSpec == nil {
		return nil
	}
	effSchema := md.EffectiveSchema(nil)
	if mSpec.Script != nil {
		src, params := extractScriptSourceAndParams(mSpec.Script)
		if src == "" {
			return nil
		}
		evalDoc := PrepareDocForRuntimeScriptRound61(effSchema, md.doc, resolveRuntimeScriptES8ModeR61Search(effSchema, md.doc))
		if mSpec.Field != "" {
			clean := strings.TrimSuffix(strings.TrimSuffix(mSpec.Field, ".keyword"), ".ngram")
			pathSegs := strings.Split(clean, ".")
			if effSchema != nil {
				if b := effSchema.ResolveField(mSpec.Field); len(b.SourceJSONPath) > 0 {
					pathSegs = b.SourceJSONPath
				}
			}
			rawVals := collectMetricRawValuesOrHistogramR65(effSchema, md.doc, mSpec.Field, pathSegs)
			if len(rawVals) == 0 && mSpec.Missing != nil {
				rawVals = []any{mSpec.Missing}
			}
			if len(rawVals) > 0 && strings.Contains(src, "_value") {
				var out []any
				for _, rv := range rawVals {
					cp := make(map[string]any, len(params)+2)
					for k, v := range params {
						cp[k] = v
					}
					cp["_value"] = rv
					cp["_score"] = md.hit.Score
					if v, err := painless.Eval(evalDoc, src, cp); err == nil && v != nil {
						if arr, ok := v.([]any); ok {
							out = append(out, arr...)
						} else {
							out = append(out, v)
						}
					}
				}
				return out
			}
			if len(rawVals) == 0 && strings.Contains(src, "_value") {
				return nil
			}
		}
		if mSpec.Missing != nil {
			matches := reScriptDocFieldRef.FindAllStringSubmatch(src, -1)
			for _, m := range matches {
				if len(m) < 2 {
					continue
				}
				rawField := strings.TrimSuffix(strings.TrimSuffix(m[1], ".keyword"), ".ngram")
				if rawField == "" || rawField == "_id" || rawField == "_index" || rawField == "_version" {
					continue
				}
				if len(collectScalarValuesAtPath(evalDoc, strings.Split(rawField, "."))) == 0 {
					evalDoc = cloneDocWithFieldPath(evalDoc, rawField, mSpec.Missing)
				}
			}
		} else if _, isMiss := scriptHasMissingDocValueRef(evalDoc, src); isMiss {
			return nil
		}
		cp := make(map[string]any, len(params)+1)
		for k, v := range params {
			cp[k] = v
		}
		cp["_score"] = md.hit.Score
		if v, err := painless.Eval(evalDoc, src, cp); err == nil && v != nil {
			if arr, ok := v.([]any); ok {
				return arr
			}
			return []any{v}
		}
		return nil
	}
	if mSpec.Field == "" {
		return nil
	}
	if mSpec.Field == "_tsid" {
		if effSchema != nil && strings.EqualFold(effSchema.IndexMode, "time_series") {
			tmpRow := map[string]any{}
			schema.PopulateTSDBColumnsForShred(effSchema, md.doc, tmpRow)
			if ts, _ := tmpRow["__tsid"].(string); ts != "" {
				return []any{ts}
			}
		}
		return nil
	}
	clean := strings.TrimSuffix(strings.TrimSuffix(mSpec.Field, ".keyword"), ".ngram")
	pathSegs := strings.Split(clean, ".")
	if effSchema != nil {
		if b := effSchema.ResolveField(mSpec.Field); len(b.SourceJSONPath) > 0 {
			pathSegs = b.SourceJSONPath
		}
	}
	rawVals := collectMetricRawValuesOrHistogramR65(effSchema, md.doc, mSpec.Field, pathSegs)
	if len(rawVals) == 0 && mSpec.Missing != nil {
		rawVals = []any{mSpec.Missing}
	}
	return rawVals
}

func collectMetricRawValuesOrHistogramR65(effSchema *schema.IndexSchema, doc map[string]any, field string, pathSegs []string) []any {
	if effSchema != nil && isHistogramFieldInSchemaRound58(effSchema, field) {
		vs, cs := extractHistogramBinsFromDocRound58(doc, pathSegs)
		if len(vs) > 0 {
			const maxExpanded = 100000
			var expanded []any
			for i, v := range vs {
				cnt := cs[i]
				if cnt <= 0 {
					continue
				}
				rem := int64(maxExpanded - len(expanded))
				if rem <= 0 {
					break
				}
				if cnt > rem {
					cnt = rem
				}
				for j := int64(0); j < cnt; j++ {
					expanded = append(expanded, v)
				}
				if len(expanded) >= maxExpanded {
					break
				}
			}
			return expanded
		}
	}
	return collectSchemaAwareScalarValues(doc, field, pathSegs, effSchema)
}

func extractDocNumericValuesForMetric(md runtimeMatchedDoc, mSpec *esast.MetricAggSpec) []float64 {
	rawVals := extractDocRawValuesForMetric(md, mSpec)
	var nums []float64
	for _, rv := range rawVals {
		if f, ok := toFloat64(rv); ok {
			nums = append(nums, f)
		}
	}
	return nums
}

func computeRuntimeInterpolatedPercentile(sortedVals []float64, pct float64) float64 {
	if len(sortedVals) == 0 {
		return 0
	}
	if pct <= 0 {
		return sortedVals[0]
	}
	if pct >= 100 {
		return sortedVals[len(sortedVals)-1]
	}
	pos := (pct / 100.0) * float64(len(sortedVals)-1)
	lower := int(math.Floor(pos))
	upper := int(math.Ceil(pos))
	if lower == upper || upper >= len(sortedVals) {
		return sortedVals[lower]
	}
	weight := pos - float64(lower)
	return sortedVals[lower]*(1-weight) + sortedVals[upper]*weight
}

func emitRuntimeMetricAggRows(
	fullAggName string,
	parentBucketKey string,
	subSpec esast.AggSpec,
	bDocs []runtimeMatchedDoc,
	out *[]AggRow,
) {
	metricBucketKey := parentBucketKey
	if metricBucketKey == "" {
		metricBucketKey = "_metric"
	}
	switch {
	case subSpec.Avg != nil || subSpec.Sum != nil || subSpec.Min != nil || subSpec.Max != nil:
		var mSpec *esast.MetricAggSpec
		switch {
		case subSpec.Avg != nil:
			mSpec = subSpec.Avg
		case subSpec.Sum != nil:
			mSpec = subSpec.Sum
		case subSpec.Min != nil:
			mSpec = subSpec.Min
		case subSpec.Max != nil:
			mSpec = subSpec.Max
		}
		var vals []float64
		for _, d := range bDocs {
			vals = append(vals, extractDocNumericValuesForMetric(d, mSpec)...)
		}
		if len(vals) > 0 || subSpec.Sum != nil {
			var res float64
			if len(vals) > 0 {
				switch {
				case subSpec.Sum != nil:
					for _, v := range vals {
						res += v
					}
				case subSpec.Avg != nil:
					for _, v := range vals {
						res += v
					}
					res /= float64(len(vals))
				case subSpec.Min != nil:
					res = vals[0]
					for _, v := range vals[1:] {
						if v < res {
							res = v
						}
					}
				case subSpec.Max != nil:
					res = vals[0]
					for _, v := range vals[1:] {
						if v > res {
							res = v
						}
					}
				}
			}
			*out = append(*out, AggRow{
				AggName:   fullAggName,
				BucketKey: metricBucketKey,
				DocCount:  int64(res),
				Value:     res,
				Weight:    int64(len(vals)),
			})
		} else if subSpec.Avg != nil || subSpec.Min != nil || subSpec.Max != nil {
			*out = append(*out, AggRow{
				AggName:   fullAggName,
				BucketKey: metricBucketKey,
				DocCount:  0,
				Value:     0,
				Weight:    -1,
			})
		}
	case subSpec.ValueCount != nil || subSpec.Cardinality != nil:
		mSpec := subSpec.ValueCount
		isCard := false
		if subSpec.Cardinality != nil {
			mSpec = subSpec.Cardinality
			isCard = true
		}
		seen := make(map[string]bool)
		var valCnt int64
		for _, d := range bDocs {
			rVals := extractDocRawValuesForMetric(d, mSpec)
			for _, rv := range rVals {
				if rv != nil {
					valCnt++
					seen[fmt.Sprintf("%v", rv)] = true
				}
			}
		}
		resCnt := valCnt
		if isCard {
			resCnt = int64(len(seen))
		}
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: metricBucketKey,
			DocCount:  resCnt,
			Value:     float64(resCnt),
		})
	case subSpec.EffectiveStats() != nil:
		mSpec := subSpec.EffectiveStats()
		var vals []float64
		for _, d := range bDocs {
			vals = append(vals, extractDocNumericValuesForMetric(d, mSpec)...)
		}
		sCnt := int64(len(vals))
		w := sCnt
		if sCnt == 0 {
			w = -1
		}
		var sMin, sMax, sSum, sAvg, sSumSq, sStd float64
		if sCnt > 0 {
			sMin, sMax = vals[0], vals[0]
			for _, v := range vals {
				if v < sMin {
					sMin = v
				}
				if v > sMax {
					sMax = v
				}
				sSum += v
				sSumSq += v * v
			}
			sAvg = sSum / float64(sCnt)
			variance := (sSumSq / float64(sCnt)) - (sAvg * sAvg)
			if variance > 0 {
				sStd = math.Sqrt(variance)
			}
		}
		if parentBucketKey == "" {
			*out = append(*out,
				AggRow{AggName: fullAggName, BucketKey: "_stats_count", DocCount: sCnt, Value: float64(sCnt)},
				AggRow{AggName: fullAggName, BucketKey: "_stats_min", DocCount: int64(sMin), Value: sMin, Weight: w},
				AggRow{AggName: fullAggName, BucketKey: "_stats_max", DocCount: int64(sMax), Value: sMax, Weight: w},
				AggRow{AggName: fullAggName, BucketKey: "_stats_avg", DocCount: int64(sAvg), Value: sAvg, Weight: w},
				AggRow{AggName: fullAggName, BucketKey: "_stats_sum", DocCount: int64(sSum), Value: sSum},
			)
			if subSpec.ExtendedStats != nil {
				*out = append(*out,
					AggRow{AggName: fullAggName, BucketKey: "_stats_sum_sq", DocCount: int64(sSumSq), Value: sSumSq},
					AggRow{AggName: fullAggName, BucketKey: "_stats_std", DocCount: int64(sStd), Value: sStd, Weight: w},
				)
			}
		} else {
			*out = append(*out,
				AggRow{AggName: fullAggName + "._stats_count", BucketKey: parentBucketKey, DocCount: sCnt, Value: float64(sCnt)},
				AggRow{AggName: fullAggName + "._stats_min", BucketKey: parentBucketKey, DocCount: int64(sMin), Value: sMin, Weight: w},
				AggRow{AggName: fullAggName + "._stats_max", BucketKey: parentBucketKey, DocCount: int64(sMax), Value: sMax, Weight: w},
				AggRow{AggName: fullAggName + "._stats_avg", BucketKey: parentBucketKey, DocCount: int64(sAvg), Value: sAvg, Weight: w},
				AggRow{AggName: fullAggName + "._stats_sum", BucketKey: parentBucketKey, DocCount: int64(sSum), Value: sSum},
			)
			if subSpec.ExtendedStats != nil {
				*out = append(*out,
					AggRow{AggName: fullAggName + "._stats_sum_sq", BucketKey: parentBucketKey, DocCount: int64(sSumSq), Value: sSumSq},
					AggRow{AggName: fullAggName + "._stats_std", BucketKey: parentBucketKey, DocCount: int64(sStd), Value: sStd, Weight: w},
				)
			}
		}
	case subSpec.Percentiles != nil:
		mSpec := &esast.MetricAggSpec{
			Field:   subSpec.Percentiles.Field,
			Missing: subSpec.Percentiles.Missing,
			Script:  subSpec.Percentiles.Script,
		}
		var vals []float64
		for _, d := range bDocs {
			vals = append(vals, extractDocNumericValuesForMetric(d, mSpec)...)
		}
		for _, rv := range vals {
			*out = append(*out, AggRow{AggName: transpiler.RawValuesAggPrefix + fullAggName, BucketKey: parentBucketKey, Value: rv})
		}
		sort.Float64s(vals)
		w := int64(len(vals))
		if len(vals) == 0 {
			w = -1
		}
		for _, pct := range subSpec.Percentiles.EffectivePercents() {
			res := computeRuntimeInterpolatedPercentile(vals, pct)
			pctKey := strconv.FormatFloat(pct, 'f', -1, 64)
			if !strings.Contains(pctKey, ".") {
				pctKey += ".0"
			}
			if parentBucketKey == "" {
				*out = append(*out, AggRow{AggName: fullAggName, BucketKey: pctKey, DocCount: int64(res), Value: res, Weight: w})
			} else {
				*out = append(*out, AggRow{AggName: fullAggName + "." + pctKey, BucketKey: parentBucketKey, DocCount: int64(res), Value: res, Weight: w})
			}
		}
	case subSpec.Boxplot != nil:
		var vals []float64
		for _, d := range bDocs {
			vals = append(vals, extractDocNumericValuesForMetric(d, subSpec.Boxplot)...)
		}
		for _, rv := range vals {
			*out = append(*out, AggRow{AggName: transpiler.RawValuesAggPrefix + fullAggName, BucketKey: parentBucketKey, Value: rv})
		}
		sort.Float64s(vals)
		w := int64(len(vals))
		if len(vals) == 0 {
			w = -1
		}
		for _, pct := range []float64{0.0, 25.0, 50.0, 75.0, 100.0} {
			res := computeRuntimeInterpolatedPercentile(vals, pct)
			pctKey := fmt.Sprintf("%.1f", pct)
			if parentBucketKey == "" {
				*out = append(*out, AggRow{AggName: fullAggName, BucketKey: pctKey, DocCount: int64(res), Value: res, Weight: w})
			} else {
				*out = append(*out, AggRow{AggName: fullAggName + "." + pctKey, BucketKey: parentBucketKey, DocCount: int64(res), Value: res, Weight: w})
			}
		}
	case subSpec.PercentileRanks != nil:
		mSpec := &esast.MetricAggSpec{
			Field:   subSpec.PercentileRanks.Field,
			Missing: subSpec.PercentileRanks.Missing,
			Script:  subSpec.PercentileRanks.Script,
		}
		var vals []float64
		for _, d := range bDocs {
			vals = append(vals, extractDocNumericValuesForMetric(d, mSpec)...)
		}
		for _, rv := range vals {
			*out = append(*out, AggRow{AggName: transpiler.RawValuesAggPrefix + fullAggName, BucketKey: parentBucketKey, Value: rv})
		}
		w := int64(len(vals))
		if len(vals) == 0 {
			w = -1
		}
		for _, thresh := range subSpec.PercentileRanks.Values {
			var leCount int64
			for _, v := range vals {
				if v <= thresh {
					leCount++
				}
			}
			var res float64
			if len(vals) > 0 {
				res = float64(leCount) * 100.0 / float64(len(vals))
			}
			valKey := strconv.FormatFloat(thresh, 'f', -1, 64)
			if !strings.Contains(valKey, ".") {
				valKey += ".0"
			}
			if parentBucketKey == "" {
				*out = append(*out, AggRow{AggName: fullAggName, BucketKey: valKey, DocCount: int64(res), Value: res, Weight: w})
			} else {
				*out = append(*out, AggRow{AggName: fullAggName + "." + valKey, BucketKey: parentBucketKey, DocCount: int64(res), Value: res, Weight: w})
			}
		}
	case subSpec.StringStats != nil:
		emitRuntimeStringStatsAggRowsR65(fullAggName, parentBucketKey, subSpec.StringStats, bDocs, out)
	case subSpec.Rate != nil:
		isCounterRate := false
		if subSpec.Rate.Field != "" {
			for _, d := range bDocs {
				if effSc := d.EffectiveSchema(nil); isTSDBCounterRateSpecR66(effSc, subSpec) {
					isCounterRate = true
					break
				}
			}
		}
		if isCounterRate {
			type counterSample struct {
				tsMs int64
				val  float64
			}
			seriesMap := make(map[string][]counterSample)
			var seriesOrder []string
			mSpec := &esast.MetricAggSpec{Field: subSpec.Rate.Field}
			for _, d := range bDocs {
				effSc := d.EffectiveSchema(nil)
				tsFmt := ""
				if effSc != nil {
					tsFmt = effSc.ResolveField("@timestamp").Format
				}
				tsRaw, hasTS := d.doc["@timestamp"]
				if !hasTS || tsRaw == nil {
					continue
				}
				tsMs, okTS := parseEpochMillisExactR61Search(tsRaw, tsFmt)
				if !okTS {
					continue
				}
				vals := extractDocNumericValuesForMetric(d, mSpec)
				if len(vals) == 0 {
					continue
				}
				seriesKey := ""
				if rawTS, ok := d.doc["__tsid"].(string); ok && rawTS != "" {
					seriesKey = rawTS
				} else if effSc != nil {
					tmpRow := map[string]any{}
					schema.PopulateTSDBColumnsForShred(effSc, d.doc, tmpRow)
					if ts, _ := tmpRow["__tsid"].(string); ts != "" {
						seriesKey = ts
					}
				}
				if _, exists := seriesMap[seriesKey]; !exists {
					seriesOrder = append(seriesOrder, seriesKey)
				}
				for _, v := range vals {
					seriesMap[seriesKey] = append(seriesMap[seriesKey], counterSample{tsMs: tsMs, val: v})
				}
			}
			unitMs := rateUnitToMs(subSpec.Rate.Unit)
			if unitMs <= 0 {
				unitMs = 1000
			}
			var res float64
			validSeries := 0
			for _, sk := range seriesOrder {
				samples := seriesMap[sk]
				if len(samples) < 2 {
					continue
				}
				sort.SliceStable(samples, func(i, j int) bool {
					return samples[i].tsMs < samples[j].tsMs
				})
				dtMs := samples[len(samples)-1].tsMs - samples[0].tsMs
				if dtMs <= 0 {
					continue
				}
				var delta float64
				for i := 1; i < len(samples); i++ {
					if samples[i].val >= samples[i-1].val {
						delta += samples[i].val - samples[i-1].val
					} else {
						delta += samples[i].val
					}
				}
				res += delta * float64(unitMs) / float64(dtMs)
				validSeries++
			}
			weight := int64(len(bDocs))
			if validSeries == 0 {
				weight = -1
			}
			*out = append(*out, AggRow{
				AggName:   fullAggName,
				BucketKey: metricBucketKey,
				DocCount:  int64(res),
				Value:     res,
				Weight:    weight,
			})
			break
		}
		var res float64
		isValCount := strings.EqualFold(strings.TrimSpace(subSpec.Rate.Mode), "value_count")
		if subSpec.Rate.Field != "" || subSpec.Rate.Script != nil {
			mSpec := &esast.MetricAggSpec{
				Field:  subSpec.Rate.Field,
				Script: subSpec.Rate.Script,
			}
			for _, d := range bDocs {
				if isValCount {
					for _, rv := range extractDocRawValuesForMetric(d, mSpec) {
						if rv != nil {
							res++
						}
					}
				} else {
					for _, v := range extractDocNumericValuesForMetric(d, mSpec) {
						res += v
					}
				}
			}
		} else {
			res = float64(len(bDocs))
		}
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: metricBucketKey,
			DocCount:  int64(res),
			Value:     res,
			Weight:    int64(len(bDocs)),
		})
	case subSpec.TopHits != nil || subSpec.TopMetrics != nil:
		for _, d := range bDocs {
			docKey := d.hit.ID
			if d.hit.Index != "" {
				docKey = d.hit.Index + "\x00" + d.hit.ID
			}
			bKey := docKey
			if parentBucketKey != "" {
				bKey = parentBucketKey + "\x1f" + docKey
			}
			*out = append(*out, AggRow{
				AggName:   fullAggName,
				BucketKey: bKey,
				DocCount:  1,
				Value:     1,
			})
		}
	case subSpec.ScriptedMetric != nil:
		smRes, smCombined := evalScriptedMetricCombineAndReduce(subSpec.ScriptedMetric, bDocs)
		rawJSON, _ := json.Marshal(smRes)
		rawCombJSON, _ := json.Marshal(smCombined)
		numVal, _ := toFloat64(smRes)
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: metricBucketKey + "\x00" + string(rawJSON) + "\x00" + string(rawCombJSON),
			DocCount:  int64(numVal),
			Value:     numVal,
		})
	case subSpec.WeightedAvg != nil:
		emitRuntimeWeightedAvgAggRows(fullAggName, metricBucketKey, subSpec.WeightedAvg, bDocs, out)
	case subSpec.MedianAbsoluteDeviation != nil:
		emitRuntimeMADAggRows(fullAggName, metricBucketKey, subSpec.MedianAbsoluteDeviation, bDocs, out)
	case subSpec.GeoBounds != nil:
		emitRuntimeGeoBoundsAggRowsR64(fullAggName, metricBucketKey, subSpec.GeoBounds, bDocs, out)
	case subSpec.GeoCentroid != nil:
		emitRuntimeGeoCentroidAggRowsR64(fullAggName, metricBucketKey, subSpec.GeoCentroid, bDocs, out)
	case subSpec.CartesianBounds != nil:
		emitRuntimeCartesianBoundsAggRowsR64(fullAggName, metricBucketKey, subSpec.CartesianBounds, bDocs, out)
	case subSpec.CartesianCentroid != nil:
		emitRuntimeCartesianCentroidAggRowsR64(fullAggName, metricBucketKey, subSpec.CartesianCentroid, bDocs, out)
	case subSpec.GeoLine != nil:
		emitRuntimeGeoLineAggRowsR64(fullAggName, metricBucketKey, subSpec.GeoLine, bDocs, nil, out)
	case subSpec.MatrixStats != nil:
		emitRuntimeMatrixStatsAggRows(fullAggName, metricBucketKey, subSpec.MatrixStats, bDocs, out)
	case subSpec.TTest != nil:
		emitRuntimeTTestAggRows(fullAggName, metricBucketKey, subSpec.TTest, bDocs, out)
	}
}

func emitRuntimeJSONMetricRow(fullAggName, metricBucketKey string, obj map[string]any, numVal float64, out *[]AggRow) {
	rawJSON, _ := json.Marshal(obj)
	*out = append(*out, AggRow{
		AggName:   fullAggName,
		BucketKey: metricBucketKey + "\x00" + string(rawJSON),
		DocCount:  1,
		Value:     numVal,
	})
}

func emitRuntimeWeightedAvgAggRows(fullAggName, metricBucketKey string, spec *esast.WeightedAvgAggSpec, bDocs []runtimeMatchedDoc, out *[]AggRow) {
	if spec == nil {
		return
	}
	valSpec := &esast.MetricAggSpec{
		Field:   spec.Value.Field,
		Missing: spec.Value.Missing,
		Script:  spec.Value.Script,
	}
	weightSpec := &esast.MetricAggSpec{
		Field:   spec.Weight.Field,
		Missing: spec.Weight.Missing,
		Script:  spec.Weight.Script,
	}
	var weightedSum, weightTotal float64
	hasVal := false
	for _, md := range bDocs {
		vals := extractDocNumericValuesForMetric(md, valSpec)
		weights := extractDocNumericValuesForMetric(md, weightSpec)
		if len(vals) == 0 || len(weights) == 0 {
			continue
		}
		var w float64
		for _, wv := range weights {
			w += wv
		}
		w /= float64(len(weights))
		for _, v := range vals {
			weightedSum += v * w
			weightTotal += w
			hasVal = true
		}
	}
	if !hasVal || weightTotal == 0 {
		obj := map[string]any{"value": nil}
		emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, obj, 0, out)
		return
	}
	val := weightedSum / weightTotal
	obj := map[string]any{"value": val}
	if spec.Format != "" {
		obj["value_as_string"] = strconv.FormatFloat(val, 'f', -1, 64)
	}
	emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, obj, val, out)
}

func emitRuntimeMADAggRows(fullAggName, metricBucketKey string, spec *esast.MetricAggSpec, bDocs []runtimeMatchedDoc, out *[]AggRow) {
	if spec == nil {
		return
	}
	var vals []float64
	for _, d := range bDocs {
		vals = append(vals, extractDocNumericValuesForMetric(d, spec)...)
	}
	parentBKey := metricBucketKey
	if parentBKey == "_metric" {
		parentBKey = ""
	}
	for _, rv := range vals {
		*out = append(*out, AggRow{AggName: transpiler.RawValuesAggPrefix + fullAggName, BucketKey: parentBKey, Value: rv})
	}
	if len(vals) == 0 {
		emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, map[string]any{"value": nil}, 0, out)
		return
	}
	sort.Float64s(vals)
	med := computeRuntimeInterpolatedPercentile(vals, 50.0)
	devs := make([]float64, len(vals))
	for i, v := range vals {
		devs[i] = math.Abs(v - med)
	}
	sort.Float64s(devs)
	mad := computeRuntimeInterpolatedPercentile(devs, 50.0)
	obj := map[string]any{"value": mad}
	emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, obj, mad, out)
}

func extractGeoBoundingBoxMapCoords(bounds map[string]any) (topLat, leftLon, botLat, rightLon float64, ok bool) {
	if len(bounds) == 0 {
		return 0, 0, 0, 0, false
	}
	if tl, hasTL := bounds["top_left"]; hasTL {
		if br, hasBR := bounds["bottom_right"]; hasBR {
			lat1, lon1, ok1 := parseGeoPointLatLon(tl)
			lat2, lon2, ok2 := parseGeoPointLatLon(br)
			if ok1 && ok2 {
				return lat1, lon1, lat2, lon2, true
			}
		}
	}
	if tr, hasTR := bounds["top_right"]; hasTR {
		if bl, hasBL := bounds["bottom_left"]; hasBL {
			lat1, lon2, ok1 := parseGeoPointLatLon(tr)
			lat2, lon1, ok2 := parseGeoPointLatLon(bl)
			if ok1 && ok2 {
				return lat1, lon1, lat2, lon2, true
			}
		}
	}
	tLat, okT := toFloat64(bounds["top"])
	lLon, okL := toFloat64(bounds["left"])
	bLat, okB := toFloat64(bounds["bottom"])
	rLon, okR := toFloat64(bounds["right"])
	if okT && okL && okB && okR {
		return tLat, lLon, bLat, rLon, true
	}
	return 0, 0, 0, 0, false
}

func geoPointInBox(lat, lon, topLat, leftLon, botLat, rightLon float64) bool {
	if lat > topLat || lat < botLat {
		return false
	}
	if leftLon <= rightLon {
		return lon >= leftLon && lon <= rightLon
	}
	return lon >= leftLon || lon <= rightLon
}

func extractDocGeoPoints(md runtimeMatchedDoc, field string) [][2]float64 {
	if field == "" {
		return nil
	}
	clean := strings.TrimSuffix(strings.TrimSuffix(field, ".keyword"), ".ngram")
	pathSegs := strings.Split(clean, ".")
	if effSchema := md.EffectiveSchema(nil); effSchema != nil {
		if b := effSchema.ResolveField(field); len(b.SourceJSONPath) > 0 {
			pathSegs = b.SourceJSONPath
		}
	}
	return collectGeoPointsAtPath(md.doc, pathSegs)
}

func emitRuntimeMatrixStatsAggRows(fullAggName, metricBucketKey string, spec *esast.MatrixStatsAggSpec, bDocs []runtimeMatchedDoc, out *[]AggRow) {
	var srv *Server
	if sc := scopeFromMatchedDocsR63(bDocs, nil); sc != nil {
		srv = sc.srv
	}
	emitRuntimeMatrixStatsAggRowsWithServerWave3R63(srv, fullAggName, metricBucketKey, spec, bDocs, out)
}

func emitRuntimeMatrixStatsAggRowsWithServerWave3R63(srv *Server, fullAggName, metricBucketKey string, spec *esast.MatrixStatsAggSpec, bDocs []runtimeMatchedDoc, out *[]AggRow) {
	if spec == nil || len(spec.Fields) == 0 {
		emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, map[string]any{"doc_count": int64(0), "fields": []any{}}, 0, out)
		return
	}
	fields := append([]string(nil), spec.Fields...)
	sort.Slice(fields, func(i, j int) bool {
		return fields[i] > fields[j]
	})
	n := len(fields)
	var rows [][]float64
	for _, md := range bDocs {
		vec := make([]float64, n)
		complete := true
		for i, f := range fields {
			var missingVal any
			if spec.Missing != nil {
				missingVal = spec.Missing[f]
			}
			fvals := extractMatrixStatsFieldValuesWave3R63(srv, md, f, missingVal)
			if len(fvals) == 0 {
				complete = false
				break
			}
			switch strings.ToLower(strings.TrimSpace(spec.Mode)) {
			case "min":
				m := fvals[0]
				for _, v := range fvals[1:] {
					if v < m {
						m = v
					}
				}
				vec[i] = m
			case "max":
				m := fvals[0]
				for _, v := range fvals[1:] {
					if v > m {
						m = v
					}
				}
				vec[i] = m
			case "sum":
				var s float64
				for _, v := range fvals {
					s += v
				}
				vec[i] = s
			case "median":
				cp := append([]float64(nil), fvals...)
				sort.Float64s(cp)
				mid := len(cp) / 2
				if len(cp)%2 == 1 {
					vec[i] = cp[mid]
				} else {
					vec[i] = (cp[mid-1] + cp[mid]) / 2.0
				}
			default: // "avg"
				var s float64
				for _, v := range fvals {
					s += v
				}
				vec[i] = s / float64(len(fvals))
			}
		}
		if complete {
			rows = append(rows, vec)
		}
	}
	docCount := int64(len(rows))
	if docCount == 0 {
		emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, map[string]any{"doc_count": int64(0), "fields": []any{}}, 0, out)
		return
	}
	means := make([]float64, n)
	for _, r := range rows {
		for i := 0; i < n; i++ {
			means[i] += r[i]
		}
	}
	for i := 0; i < n; i++ {
		means[i] /= float64(docCount)
	}
	cov := make([][]float64, n)
	for i := 0; i < n; i++ {
		cov[i] = make([]float64, n)
	}
	m2 := make([]float64, n)
	m3 := make([]float64, n)
	m4 := make([]float64, n)
	for _, r := range rows {
		for i := 0; i < n; i++ {
			di := r[i] - means[i]
			di2 := di * di
			m2[i] += di2
			m3[i] += di2 * di
			m4[i] += di2 * di2
			for j := i; j < n; j++ {
				dj := r[j] - means[j]
				cov[i][j] += di * dj
			}
		}
	}
	denom := float64(docCount)
	if docCount > 1 {
		denom = float64(docCount - 1)
	}
	for i := 0; i < n; i++ {
		for j := i; j < n; j++ {
			cov[i][j] /= denom
			cov[j][i] = cov[i][j]
		}
	}
	fieldStats := make([]map[string]any, n)
	for i, f := range fields {
		variance := cov[i][i]
		stddev := math.Sqrt(math.Max(0, variance))
		var skewness, kurtosis float64
		if stddev > 0 {
			popVar := variance * denom / float64(docCount)
			popStd := math.Sqrt(math.Max(0, popVar))
			if popStd > 0 {
				skewness = (m3[i] / float64(docCount)) / (popStd * popStd * popStd)
			}
			if m2[i] > 0 {
				kurtosis = (float64(docCount) * m4[i]) / (m2[i] * m2[i])
			}
		}
		covMap := make(map[string]any, n)
		corrMap := make(map[string]any, n)
		for j, fj := range fields {
			covMap[fj] = cov[i][j]
			stdJ := math.Sqrt(math.Max(0, cov[j][j]))
			if stddev > 0 && stdJ > 0 {
				corrMap[fj] = cov[i][j] / (stddev * stdJ)
			} else if i == j {
				corrMap[fj] = 1.0
			} else {
				corrMap[fj] = 0.0
			}
		}
		fieldStats[i] = map[string]any{
			"name":        f,
			"count":       docCount,
			"mean":        means[i],
			"variance":    variance,
			"skewness":    skewness,
			"kurtosis":    kurtosis,
			"covariance":  covMap,
			"correlation": corrMap,
		}
	}
	obj := map[string]any{
		"doc_count": docCount,
		"fields":    fieldStats,
	}
	emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, obj, float64(docCount), out)
}

func emitRuntimeTTestAggRows(fullAggName, metricBucketKey string, spec *esast.TTestAggSpec, bDocs []runtimeMatchedDoc, out *[]AggRow) {
	if spec == nil || (spec.A.Field == "" && spec.A.Script == nil) || (spec.B.Field == "" && spec.B.Script == nil) {
		emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, map[string]any{"value": nil}, 0, out)
		return
	}
	aMetric := &esast.MetricAggSpec{
		Field:   spec.A.Field,
		Missing: spec.A.Missing,
		Script:  spec.A.Script,
	}
	bMetric := &esast.MetricAggSpec{
		Field:   spec.B.Field,
		Missing: spec.B.Missing,
		Script:  spec.B.Script,
	}
	isPaired := strings.EqualFold(strings.TrimSpace(spec.Type), "paired")
	if isPaired {
		var diffs []float64
		for _, md := range bDocs {
			aVals := extractDocNumericValuesForMetric(md, aMetric)
			bVals := extractDocNumericValuesForMetric(md, bMetric)
			if len(aVals) > 0 && len(bVals) > 0 {
				diffs = append(diffs, aVals[0]-bVals[0])
			}
		}
		if len(diffs) < 2 {
			emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, map[string]any{"value": nil}, 0, out)
			return
		}
		var sum float64
		for _, d := range diffs {
			sum += d
		}
		mean := sum / float64(len(diffs))
		var sqDiff float64
		for _, d := range diffs {
			dd := d - mean
			sqDiff += dd * dd
		}
		variance := sqDiff / float64(len(diffs)-1)
		if variance <= 0 {
			emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, map[string]any{"value": nil}, 0, out)
			return
		}
		tStat := mean / math.Sqrt(variance/float64(len(diffs)))
		pVal := approximateTwoSidedTTestPValue(tStat, float64(len(diffs)-1))
		emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, map[string]any{"value": pVal, "t_stat": tStat}, pVal, out)
		return
	}
	var aSample, bSample []float64
	for _, md := range bDocs {
		if spec.A.Filter == nil || evalBranchMatchesDoc(md.EffectiveSchema(nil), md.doc, spec.A.Filter) {
			aSample = append(aSample, extractDocNumericValuesForMetric(md, aMetric)...)
		}
		if spec.B.Filter == nil || evalBranchMatchesDoc(md.EffectiveSchema(nil), md.doc, spec.B.Filter) {
			bSample = append(bSample, extractDocNumericValuesForMetric(md, bMetric)...)
		}
	}
	if len(aSample) < 2 || len(bSample) < 2 {
		emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, map[string]any{"value": nil}, 0, out)
		return
	}
	meanVar := func(xs []float64) (float64, float64) {
		var s float64
		for _, x := range xs {
			s += x
		}
		m := s / float64(len(xs))
		var v float64
		for _, x := range xs {
			d := x - m
			v += d * d
		}
		return m, v / float64(len(xs)-1)
	}
	meanA, varA := meanVar(aSample)
	meanB, varB := meanVar(bSample)
	nA, nB := float64(len(aSample)), float64(len(bSample))
	var se, df float64
	if strings.EqualFold(strings.TrimSpace(spec.Type), "homoscedastic") {
		df = nA + nB - 2.0
		sp2 := ((nA-1.0)*varA + (nB-1.0)*varB) / df
		se = math.Sqrt(sp2 * (1.0/nA + 1.0/nB))
	} else {
		vnA := varA / nA
		vnB := varB / nB
		se = math.Sqrt(vnA + vnB)
		if se > 0 {
			num := (vnA + vnB) * (vnA + vnB)
			den := (vnA*vnA)/(nA-1.0) + (vnB*vnB)/(nB-1.0)
			if den > 0 {
				df = num / den
			}
		}
	}
	if se <= 0 {
		emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, map[string]any{"value": nil}, 0, out)
		return
	}
	tStat := (meanA - meanB) / se
	pVal := approximateTwoSidedTTestPValue(tStat, df)
	emitRuntimeJSONMetricRow(fullAggName, metricBucketKey, map[string]any{"value": pVal, "t_stat": tStat}, pVal, out)
}

func approximateTwoSidedTTestPValue(tStat, df float64) float64 {
	x := math.Abs(tStat)
	if df <= 0 || math.IsNaN(df) || math.IsInf(df, 0) {
		return math.Erfc(x / math.Sqrt2)
	}
	if x == 0 {
		return 1.0
	}
	// Exact two-sided Student's t p-value: I_{df / (df + t^2)}(df / 2, 0.5)
	p := regularizedBetaR65(df/(df+x*x), 0.5*df, 0.5)
	if math.IsNaN(p) {
		return 0
	}
	if p < 0 {
		return 0
	}
	if p > 1 {
		return 1
	}
	return p
}

func regularizedBetaR65(x, a, b float64) float64 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	if x > (a+1.0)/(a+b+2.0) {
		return 1.0 - regularizedBetaR65(1.0-x, b, a)
	}
	lgA, _ := math.Lgamma(a)
	lgB, _ := math.Lgamma(b)
	lgAB, _ := math.Lgamma(a + b)
	bt := math.Exp(lgAB - lgA - lgB + a*math.Log(x) + b*math.Log(1.0-x))
	const maxIter = 1000
	const eps = 1e-15
	const tiny = 1e-300
	qab := a + b
	qap := a + 1.0
	qam := a - 1.0
	c := 1.0
	d := 1.0 - qab*x/qap
	if math.Abs(d) < tiny {
		d = tiny
	}
	d = 1.0 / d
	h := d
	for m := 1; m <= maxIter; m++ {
		mf := float64(m)
		m2 := 2.0 * mf
		aa := mf * (b - mf) * x / ((qam + m2) * (a + m2))
		d = 1.0 + aa*d
		if math.Abs(d) < tiny {
			d = tiny
		}
		c = 1.0 + aa/c
		if math.Abs(c) < tiny {
			c = tiny
		}
		d = 1.0 / d
		h *= d * c
		aa = -(a + mf) * (qab + mf) * x / ((a + m2) * (qap + m2))
		d = 1.0 + aa*d
		if math.Abs(d) < tiny {
			d = tiny
		}
		c = 1.0 + aa/c
		if math.Abs(c) < tiny {
			c = tiny
		}
		d = 1.0 / d
		delta := d * c
		h *= delta
		if math.Abs(delta-1.0) <= eps {
			break
		}
	}
	return bt * h / a
}

func formatTermsNumericPattern(fv float64, fmtPattern string) string {
	fmtPattern = strings.TrimSpace(fmtPattern)
	if fmtPattern == "" {
		return strconv.FormatFloat(fv, 'f', -1, 64)
	}
	dotIdx := strings.IndexByte(fmtPattern, '.')
	decPlaces := 0
	minIntDigits := 0
	intPartPat := fmtPattern
	if dotIdx >= 0 {
		intPartPat = fmtPattern[:dotIdx]
		decPartPat := fmtPattern[dotIdx+1:]
		for i := 0; i < len(decPartPat); i++ {
			if decPartPat[i] == '0' || decPartPat[i] == '#' {
				decPlaces++
			}
		}
	}
	for i := 0; i < len(intPartPat); i++ {
		if intPartPat[i] == '0' {
			minIntDigits++
		}
	}
	formatted := strconv.FormatFloat(fv, 'f', decPlaces, 64)
	neg := strings.HasPrefix(formatted, "-")
	if neg {
		formatted = formatted[1:]
	}
	parts := strings.SplitN(formatted, ".", 2)
	for len(parts[0]) < minIntDigits {
		parts[0] = "0" + parts[0]
	}
	if len(parts) == 2 {
		formatted = parts[0] + "." + parts[1]
	} else {
		formatted = parts[0]
	}
	if neg {
		formatted = "-" + formatted
	}
	return formatted
}

func formatTermsBucketKeyAndString(rawKey string, termsSpec *esast.TermsAggSpec, idxSchema *schema.IndexSchema) (any, string, bool) {
	if rawKey == "__ES_MISSING_BUCKET__" {
		return nil, "", false
	}
	var esType string
	var isBool, isDate, isNum bool
	if termsSpec != nil {
		vt := strings.ToLower(strings.TrimSpace(termsSpec.ValueType))
		switch vt {
		case "boolean":
			isBool = true
		case "date":
			isDate = true
		case "long", "integer", "short", "byte", "double", "float", "half_float", "scaled_float", "number":
			isNum = true
		}
		if idxSchema != nil && strings.TrimSpace(termsSpec.Field) != "" {
			b := idxSchema.ResolveField(termsSpec.Field)
			esType = b.ESType
			if esType == "boolean" || b.DorisType == schema.DorisBoolean {
				isBool = true
			} else if esType == "date" || esType == "date_nanos" {
				isDate = true
			} else if b.DorisType == schema.DorisBigInt || b.DorisType == schema.DorisInt || b.DorisType == schema.DorisDouble {
				isNum = true
			}
		}
	}
	vtOverride := ""
	if termsSpec != nil {
		vtOverride = strings.ToLower(strings.TrimSpace(termsSpec.ValueType))
	}
	if isBool && vtOverride != "string" {
		strictBoolKey := vtOverride == "boolean"
		lower := strings.ToLower(strings.TrimSpace(rawKey))
		if lower == "true" || lower == "1" {
			if strictBoolKey {
				return int64(1), "true", true
			}
			return "true", "true", true
		}
		if lower == "false" || lower == "0" {
			if strictBoolKey {
				return int64(0), "false", true
			}
			return "false", "false", true
		}
	}
	if isDate && vtOverride != "string" {
		var ms int64
		hasMs := false
		if iv, err := strconv.ParseInt(strings.TrimSpace(rawKey), 10, 64); err == nil {
			ms = iv
			hasMs = true
		} else if parsedMs, ok := schema.ParseESDateToEpochMillis(rawKey, time.Now().UTC()); ok {
			ms = parsedMs
			hasMs = true
		}
		if hasMs {
			var fmtStr string
			if termsSpec != nil {
				fmtStr = termsSpec.Format
			}
			if fmtStr == "" && idxSchema != nil && termsSpec != nil && termsSpec.Field != "" {
				if b := idxSchema.ResolveField(termsSpec.Field); b.Format != "" {
					fmtStr = strings.TrimSpace(strings.Split(b.Format, "||")[0])
				}
			}
			keyAsStr := formatDateHistogramKeyAsStringRound59(ms, &esast.DateHistogramAggSpec{Format: fmtStr})
			return ms, keyAsStr, true
		}
	}
	if kv, ks, hasKS, handled := formatUnsignedLongOrNumericTermsKeyRound59(rawKey, termsSpec, idxSchema); handled {
		return kv, ks, hasKS
	}
	if termsSpec != nil && strings.TrimSpace(termsSpec.Format) != "" {
		if fv, ok := parseFiniteFloat(rawKey); ok {
			keyAsStr := formatTermsNumericPattern(fv, termsSpec.Format)
			if isNum {
				return rawKey, keyAsStr, true
			}
			return rawKey, keyAsStr, true
		}
	}
	return rawKey, "", false
}

func emitRuntimeMultiTermsAggRowsWithOptionsR65(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	globalDocs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
	unifiedFieldTypes map[string]string,
) {
	mt := aggSpec.MultiTerms
	if mt == nil || len(mt.Terms) == 0 {
		return
	}
	type tupleBucket struct {
		id         string
		keyTuple   []any
		keyAsStr   string
		matchedDoc []runtimeMatchedDoc
	}
	byTuple := make(map[string]*tupleBucket)
	var tupleOrder []string

	for _, md := range docs {
		effSchema := md.EffectiveSchema(idxSchema)
		termValueLists := make([][]any, len(mt.Terms))
		complete := true
		for i, ts := range mt.Terms {
			vals := extractDocRawValuesForMetric(md, &esast.MetricAggSpec{
				Field:   ts.Field,
				Missing: ts.Missing,
				Script:  ts.Script,
			})
			if len(vals) == 0 {
				complete = false
				break
			}
			termValueLists[i] = vals
		}
		if !complete {
			continue
		}
		tuples := [][]any{{}}
		for _, vList := range termValueLists {
			var next [][]any
			for _, prefix := range tuples {
				for _, v := range vList {
					cp := make([]any, len(prefix)+1)
					copy(cp, prefix)
					cp[len(prefix)] = v
					next = append(next, cp)
				}
			}
			tuples = next
		}
		seenDocTuple := make(map[string]bool, len(tuples))
		for _, tup := range tuples {
			strParts := make([]string, len(tup))
			normParts := make([]any, len(tup))
			for i, v := range tup {
				ts := mt.Terms[i]
				uType := ""
				if unifiedFieldTypes != nil {
					uType = unifiedFieldTypes[ts.Field]
				}
				if uType == "double" {
					if fv, okF := toFloat64(v); okF {
						normParts[i] = fv
						strParts[i] = formatJavaDoubleRound60(fv)
						continue
					}
				} else if uType == "long" {
					if iv, okI := toInt64(v); okI {
						normParts[i] = iv
						strParts[i] = strconv.FormatInt(iv, 10)
						continue
					}
				}
				rawStr := fmt.Sprintf("%v", v)
				effTermsSpec := &esast.TermsAggSpec{
					Field:     ts.Field,
					ValueType: ts.ValueType,
					Format:    ts.Format,
				}
				if effTermsSpec.ValueType == "" && uType != "" {
					effTermsSpec.ValueType = uType
				}
				kv, kas, hasKAS := formatTermsBucketKeyAndString(rawStr, effTermsSpec, effSchema)
				if hasKAS && kas != "" {
					strParts[i] = kas
				} else {
					strParts[i] = fmt.Sprintf("%v", kv)
				}
				switch nv := v.(type) {
				case int, int64, uint64:
					normParts[i] = nv
				case json.Number:
					if iv, err := nv.Int64(); err == nil {
						normParts[i] = iv
					} else if uv, errU := strconv.ParseUint(nv.String(), 10, 64); errU == nil {
						normParts[i] = uv
					} else if fv, ok := toFloat64(v); ok {
						normParts[i] = fv
					} else {
						normParts[i] = v
					}
				default:
					if fv, ok := toFloat64(v); ok {
						if fv == math.Trunc(fv) {
							if fv >= -9223372036854775808.0 && fv < 9223372036854775808.0 {
								normParts[i] = int64(fv)
							} else if fv >= 9223372036854775808.0 && fv < 18446744073709551616.0 {
								normParts[i] = uint64(fv)
							} else {
								normParts[i] = fv
							}
						} else {
							normParts[i] = fv
						}
					} else {
						normParts[i] = v
					}
				}
			}
			joined := strings.Join(strParts, "|")
			metaBytes, _ := json.Marshal(map[string]any{
				"key":           normParts,
				"key_as_string": joined,
			})
			tid := joined + "\x00" + string(metaBytes)
			if seenDocTuple[tid] {
				continue
			}
			seenDocTuple[tid] = true
			tb, exists := byTuple[tid]
			if !exists {
				tb = &tupleBucket{
					id:       tid,
					keyTuple: normParts,
					keyAsStr: joined,
				}
				byTuple[tid] = tb
				tupleOrder = append(tupleOrder, tid)
			}
			tb.matchedDoc = append(tb.matchedDoc, md)
		}
	}

	shardMinCount := 1
	if mt.ShardMinDocCount != nil && *mt.ShardMinDocCount >= 1 {
		shardMinCount = *mt.ShardMinDocCount
	}
	var filtered []string
	for _, tid := range tupleOrder {
		if len(byTuple[tid].matchedDoc) >= shardMinCount {
			filtered = append(filtered, tid)
		}
	}
	termTypes := make([]string, len(mt.Terms))
	for i, ts := range mt.Terms {
		if unifiedFieldTypes != nil && unifiedFieldTypes[ts.Field] != "" {
			termTypes[i] = unifiedFieldTypes[ts.Field]
		} else {
			termTypes[i] = resolveMultiTermsFieldTypeR65(ts, idxSchema, nil)
		}
	}
	sort.Slice(filtered, func(i, j int) bool {
		bi, bj := byTuple[filtered[i]], byTuple[filtered[j]]
		ci, cj := len(bi.matchedDoc), len(bj.matchedDoc)
		if ci != cj {
			return ci > cj
		}
		if c := compareMultiTermsTuplesWithTypesR65(bi.keyTuple, bj.keyTuple, bi.keyAsStr, bj.keyAsStr, termTypes); c != 0 {
			return c < 0
		}
		return bi.keyAsStr < bj.keyAsStr
	})
	const maxRuntimeMultiTermsBuckets = 10000
	shardLimit := maxRuntimeMultiTermsBuckets
	if mt.ShardSize > 0 && mt.Order == nil {
		shardLimit = mt.ShardSize
	}
	if len(filtered) > shardLimit {
		var droppedSum int64
		for _, remTID := range filtered[shardLimit:] {
			droppedSum += int64(len(byTuple[remTID].matchedDoc))
		}
		if droppedSum > 0 {
			*out = append(*out, AggRow{
				AggName:   fullAggName + ".__mt_shard_other",
				BucketKey: parentBucketKey,
				DocCount:  droppedSum,
				Value:     float64(droppedSum),
			})
		}
		filtered = filtered[:shardLimit]
	}
	subAggs := aggSpec.SubAggs()
	corpus := globalDocs
	if len(corpus) == 0 {
		corpus = docs
	}
	for _, tid := range filtered {
		tb := byTuple[tid]
		rowKey := tid
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + tid
		}
		cnt := int64(len(tb.matchedDoc))
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  cnt,
			Value:     float64(cnt),
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRowsWithGlobal(fullAggName, rowKey, subAggs, tb.matchedDoc, corpus, out, idxSchema)
		}
	}
}

func emitRuntimeRareTermsAggRows(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	rt := aggSpec.RareTerms
	if rt == nil {
		return
	}
	maxDocCount := int64(rt.EffectiveMaxDocCount())
	synthTerms := &esast.TermsAggSpec{
		Field:   rt.Field,
		Missing: rt.Missing,
		Include: rt.Include,
		Exclude: rt.Exclude,
	}
	var incRe, excRe *regexp.Regexp
	if s, ok := rt.Include.(string); ok {
		incRe, _ = painless.CompileBoundedRawRegex("^(?:" + s + ")$")
	}
	if s, ok := rt.Exclude.(string); ok {
		excRe, _ = painless.CompileBoundedRawRegex("^(?:" + s + ")$")
	}
	byBucket, keys := computeRuntimeTermsScriptBucketDocsWithSchema(idxSchema, docs, synthTerms)
	var rareKeys []string
	var rareESType string
	if idxSchema != nil && rt.Field != "" {
		rareESType = idxSchema.ResolveField(rt.Field).ESType
	}
	for _, k := range keys {
		if int64(len(byBucket[k])) <= maxDocCount {
			if rt.Include != nil && !matchesTermsFilterPrecompiledWithSchemaR62Search(k, rt.Include, incRe, rareESType) {
				continue
			}
			if rt.Exclude != nil && matchesTermsFilterPrecompiledWithSchemaR62Search(k, rt.Exclude, excRe, rareESType) {
				continue
			}
			rareKeys = append(rareKeys, k)
		}
	}
	sort.Slice(rareKeys, func(i, j int) bool {
		ci, cj := len(byBucket[rareKeys[i]]), len(byBucket[rareKeys[j]])
		if ci != cj {
			return ci < cj
		}
		return rareKeys[i] < rareKeys[j]
	})
	subAggs := aggSpec.SubAggs()
	for _, k := range rareKeys {
		bDocs := byBucket[k]
		rowKey := k
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + k
		}
		cnt := int64(len(bDocs))
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  cnt,
			Value:     float64(cnt),
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowKey, subAggs, bDocs, out, idxSchema)
		}
	}
}

func emitRuntimeVariableWidthHistogramAggRows(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	vwh := aggSpec.VariableWidthHistogram
	if vwh == nil {
		return
	}
	clusters := clusterVariableWidthHistogramR63(docs, vwh)
	if len(clusters) == 0 {
		return
	}
	subAggs := aggSpec.SubAggs()
	for bIdx, cl := range clusters {
		keyVal := cl.sumV / float64(cl.count)
		metaObj := map[string]any{
			"min": cl.minV,
			"key": keyVal,
			"max": cl.maxV,
		}
		metaBytes, _ := json.Marshal(metaObj)
		leafKey := strconv.Itoa(bIdx) + "\x00" + string(metaBytes)
		rowKey := leafKey
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + leafKey
		}
		cnt := int64(len(cl.docs))
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  cnt,
			Value:     float64(cnt),
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowKey, subAggs, cl.docs, out, idxSchema)
		}
	}
}

func emitRuntimeGeoDistanceAggRows(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	gd := aggSpec.GeoDistance
	if gd == nil {
		return
	}
	origLat, origLon, ok := parseGeoPointLatLon(gd.Origin)
	if !ok {
		return
	}
	unitScale := parseGeoDistanceUnitMeters(gd.Unit)
	if unitScale <= 0 {
		unitScale = 1.0
	}
	subAggs := aggSpec.SubAggs()
	for _, rng := range gd.Ranges {
		rk := rng.EffectiveKey()
		fromVal, hasFrom := toFloat64(rng.From)
		toVal, hasTo := toFloat64(rng.To)
		var bDocs []runtimeMatchedDoc
		for _, md := range docs {
			pts := extractDocGeoPoints(md, gd.Field)
			matched := false
			for _, pt := range pts {
				distMeters := haversineDistanceMeters(origLat, origLon, pt[0], pt[1])
				distInUnit := distMeters / unitScale
				if (!hasFrom || distInUnit >= fromVal) && (!hasTo || distInUnit < toVal) {
					matched = true
					break
				}
			}
			if matched {
				bDocs = append(bDocs, md)
			}
		}
		rowKey := rk
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + rk
		}
		cnt := int64(len(bDocs))
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  cnt,
			Value:     float64(cnt),
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowKey, subAggs, bDocs, out, idxSchema)
		}
	}
}

func parseGeoDistanceUnitMeters(unit string) float64 {
	u := strings.ToLower(strings.TrimSpace(unit))
	switch u {
	case "", "m", "meters":
		return 1.0
	case "km", "kilometers":
		return 1000.0
	case "mi", "miles":
		return 1609.344
	case "yd", "yards":
		return 0.9144
	case "ft", "feet":
		return 0.3048
	case "in", "inch":
		return 0.0254
	case "cm", "centimeters":
		return 0.01
	case "mm", "millimeters":
		return 0.001
	case "nmi", "NM", "nauticalmiles":
		return 1852.0
	}
	return 1.0
}

func encodeGeohash(lat, lon float64, precision int) string {
	const base32 = "0123456789bcdefghjkmnpqrstuvwxyz"
	if precision <= 0 {
		precision = 5
	}
	if precision > 12 {
		precision = 12
	}
	minLat, maxLat := -90.0, 90.0
	minLon, maxLon := -180.0, 180.0
	var hash strings.Builder
	hash.Grow(precision)
	isEven := true
	bit := 0
	ch := 0
	for hash.Len() < precision {
		if isEven {
			mid := (minLon + maxLon) / 2.0
			if lon >= mid {
				ch |= 1 << (4 - bit)
				minLon = mid
			} else {
				maxLon = mid
			}
		} else {
			mid := (minLat + maxLat) / 2.0
			if lat >= mid {
				ch |= 1 << (4 - bit)
				minLat = mid
			} else {
				maxLat = mid
			}
		}
		isEven = !isEven
		if bit < 4 {
			bit++
		} else {
			hash.WriteByte(base32[ch])
			bit = 0
			ch = 0
		}
	}
	return hash.String()
}

func encodeGeotile(lat, lon float64, zoom int) string {
	if zoom < 0 {
		zoom = 7
	}
	if zoom > 29 {
		zoom = 29
	}
	n := math.Pow(2.0, float64(zoom))
	xtile := int(math.Floor((lon + 180.0) / 360.0 * n))
	if xtile < 0 {
		xtile = 0
	}
	if float64(xtile) >= n {
		xtile = int(n) - 1
	}
	latRad := lat * math.Pi / 180.0
	ytile := int(math.Floor((1.0 - math.Log(math.Tan(latRad)+1.0/math.Cos(latRad))/math.Pi) / 2.0 * n))
	if ytile < 0 {
		ytile = 0
	}
	if float64(ytile) >= n {
		ytile = int(n) - 1
	}
	return fmt.Sprintf("%d/%d/%d", zoom, xtile, ytile)
}

func emitRuntimeAdjacencyMatrixAggRows(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	am := aggSpec.AdjacencyMatrix
	if am == nil || len(am.Filters) == 0 {
		return
	}
	sep := am.EffectiveSeparator()
	fKeys := make([]string, 0, len(am.Filters))
	for k := range am.Filters {
		fKeys = append(fKeys, k)
	}
	sort.Strings(fKeys)
	matchedByFilter := make(map[string][]runtimeMatchedDoc, len(fKeys))
	matchedSetByFilter := make(map[string]map[int]bool, len(fKeys))
	for _, fk := range fKeys {
		fq := am.Filters[fk]
		set := make(map[int]bool)
		var mDocs []runtimeMatchedDoc
		for idx, md := range docs {
			if evalBranchMatchesDoc(idxSchema, md.doc, &fq) {
				set[idx] = true
				mDocs = append(mDocs, md)
			}
		}
		matchedByFilter[fk] = mDocs
		matchedSetByFilter[fk] = set
	}
	subAggs := aggSpec.SubAggs()
	emitBucket := func(bk string, bDocs []runtimeMatchedDoc) {
		if len(bDocs) == 0 {
			return
		}
		rowKey := bk
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + bk
		}
		cnt := int64(len(bDocs))
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  cnt,
			Value:     float64(cnt),
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowKey, subAggs, bDocs, out, idxSchema)
		}
	}
	for i, k1 := range fKeys {
		emitBucket(k1, matchedByFilter[k1])
		for j := i + 1; j < len(fKeys); j++ {
			k2 := fKeys[j]
			set2 := matchedSetByFilter[k2]
			var pairDocs []runtimeMatchedDoc
			for idx, md := range docs {
				if matchedSetByFilter[k1][idx] && set2[idx] {
					pairDocs = append(pairDocs, md)
				}
			}
			emitBucket(k1+sep+k2, pairDocs)
		}
	}
}

func formatRuntimeJSONMetricAggObject(parentBucketKey string, aggSpec esast.AggSpec, rows []AggRow) map[string]any {
	expectedLogical := parentBucketKey
	if expectedLogical == "" {
		expectedLogical = "_metric"
	}
	for _, r := range rows {
		var reducedVal any
		matched := false
		for _, cand := range []string{expectedLogical, parentBucketKey} {
			if cand != "" && strings.HasPrefix(r.BucketKey, cand+"\x00") {
				rest := r.BucketKey[len(cand)+1:]
				if idx2 := strings.IndexByte(rest, '\x00'); idx2 >= 0 {
					_ = json.Unmarshal([]byte(rest[:idx2]), &reducedVal)
				} else {
					_ = json.Unmarshal([]byte(rest), &reducedVal)
				}
				matched = true
				break
			}
		}
		if !matched {
			logicalBucket, rVal, _, ok := parseScriptedMetricBucketKey(r.BucketKey)
			if !ok || (logicalBucket != expectedLogical && logicalBucket != parentBucketKey) {
				continue
			}
			reducedVal = rVal
		}
		if m, ok := reducedVal.(map[string]any); ok {
			return m
		}
		return map[string]any{"value": reducedVal}
	}
	switch {
	case aggSpec.GeoBounds != nil, aggSpec.CartesianBounds != nil:
		return map[string]any{}
	case aggSpec.GeoCentroid != nil, aggSpec.CartesianCentroid != nil:
		return map[string]any{"count": int64(0)}
	case aggSpec.GeoLine != nil:
		return emptyGeoLineFeatureObjectR64(aggSpec.GeoLine.IncludeSort != nil && *aggSpec.GeoLine.IncludeSort)
	case aggSpec.MatrixStats != nil:
		return map[string]any{"doc_count": int64(0), "fields": []any{}}
	default:
		return map[string]any{"value": nil}
	}
}

func formatRuntimeBucketAggObjectWithSchema(
	indexName string,
	fullKey string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	rows []AggRow,
	bucketsByAgg map[string][]AggRow,
	docLookup func(string) *HitRow,
	idxSchema *schema.IndexSchema,
) map[string]any {
	subAggs := aggSpec.SubAggs()
	var buckets []map[string]any
	prefix := ""
	if parentBucketKey != "" {
		prefix = parentBucketKey + "\x1f"
	}
	for _, r := range rows {
		var leafKey string
		if prefix != "" {
			if !strings.HasPrefix(r.BucketKey, prefix) {
				continue
			}
			leafKey = r.BucketKey[len(prefix):]
		} else {
			leafKey = r.BucketKey
		}
		if strings.Contains(leafKey, "\x1f") {
			continue
		}
		bObj := map[string]any{
			"doc_count": r.DocCount,
		}
		switch {
		case aggSpec.VariableWidthHistogram != nil || aggSpec.CategorizeText != nil || aggSpec.FrequentItemSets != nil:
			if idx := strings.IndexByte(leafKey, '\x00'); idx >= 0 {
				var meta map[string]any
				if err := json.Unmarshal([]byte(leafKey[idx+1:]), &meta); err == nil {
					for mk, mv := range meta {
						bObj[mk] = mv
					}
				}
			}
		case aggSpec.MultiTerms != nil:
			mt := aggSpec.MultiTerms
			if idx := strings.IndexByte(leafKey, '\x00'); idx >= 0 {
				var meta map[string]any
				dec := json.NewDecoder(strings.NewReader(leafKey[idx+1:]))
				dec.UseNumber()
				if err := dec.Decode(&meta); err == nil {
					for mk, mv := range meta {
						bObj[mk] = mv
					}
				}
			} else if len(mt.Terms) > 0 {
				var parts []string
				if len(mt.Terms) == 1 {
					parts = []string{leafKey}
				} else {
					parts = strings.SplitN(leafKey, "|", len(mt.Terms))
				}
				keys := make([]any, len(mt.Terms))
				strParts := make([]string, len(mt.Terms))
				scope := scopeFromDocLookupR63(docLookup)
				for i, ts := range mt.Terms {
					rawPart := ""
					if i < len(parts) {
						rawPart = parts[i]
					}
					kv, kas, hasKAS := formatTermsBucketKeyAndStringWithScopeR63(scope, rawPart, &esast.TermsAggSpec{
						Field:     ts.Field,
						ValueType: ts.ValueType,
						Format:    ts.Format,
					}, idxSchema)
					keys[i] = kv
					if hasKAS && kas != "" {
						strParts[i] = kas
					} else {
						strParts[i] = fmt.Sprintf("%v", kv)
					}
				}
				bObj["key"] = keys
				bObj["key_as_string"] = strings.Join(strParts, "|")
			}
			if mt.ShowTermDocCountErr != nil && *mt.ShowTermDocCountErr {
				bObj["doc_count_error_upper_bound"] = 0
			}
		case aggSpec.AutoDateHistogram != nil:
			ts, _ := strconv.ParseInt(leafKey, 10, 64)
			bObj["key"] = ts
			fmtSpec := aggSpec.AutoDateHistogram.Format
			dh := esast.DateHistogramAggSpec{
				Format:   fmtSpec,
				TimeZone: aggSpec.AutoDateHistogram.TimeZone,
			}
			bObj["key_as_string"] = formatDateHistogramKeyAsString(ts, &dh)
		case aggSpec.GeoDistance != nil:
			for _, rng := range aggSpec.GeoDistance.Ranges {
				if rng.EffectiveKey() == leafKey {
					bObj["key"] = leafKey
					if f, ok := toFloat64(rng.From); ok {
						bObj["from"] = f
					} else {
						bObj["from"] = 0.0
					}
					if t, ok := toFloat64(rng.To); ok {
						bObj["to"] = t
					}
					break
				}
			}
			if _, hasK := bObj["key"]; !hasK {
				bObj["key"] = leafKey
			}
		case aggSpec.RareTerms != nil:
			kv, ks, hasKS := formatTermsBucketKeyAndStringWithScopeR63(scopeFromDocLookupR63(docLookup), leafKey, &esast.TermsAggSpec{
				Field: aggSpec.RareTerms.Field,
			}, idxSchema)
			bObj["key"] = kv
			if hasKS {
				bObj["key_as_string"] = ks
			}
		default:
			bObj["key"] = leafKey
		}
		if len(subAggs) > 0 {
			attachSubAggsToBucketWithSchema(indexName, bObj, fullKey, r.BucketKey, subAggs, bucketsByAgg, docLookup, idxSchema)
			evaluateSiblingPipelineAggs(subAggs, bObj)
		}
		buckets = append(buckets, bObj)
	}
	if len(subAggs) > 0 {
		buckets = evaluateChildPipelineAggs(buckets, subAggs)
	}
	if buckets == nil {
		buckets = []map[string]any{}
	}
	if aggSpec.GeoDistance != nil && aggSpec.GeoDistance.Keyed {
		return formatKeyedBuckets(buckets, true, "key")
	}
	if aggSpec.AdjacencyMatrix != nil && aggSpec.AdjacencyMatrix.Keyed {
		return formatKeyedBuckets(buckets, true, "key")
	}
	var mtSumOther int64
	if aggSpec.MultiTerms != nil {
		mt := aggSpec.MultiTerms
		minCount := 1
		if mt.MinDocCount != nil && *mt.MinDocCount >= 0 {
			minCount = *mt.MinDocCount
		}
		if minCount > 1 && len(buckets) > 0 {
			kept := make([]map[string]any, 0, len(buckets))
			for _, b := range buckets {
				if dc, okDC := toFloat64(b["doc_count"]); okDC && int(dc) >= minCount {
					kept = append(kept, b)
				}
			}
			buckets = kept
		}
		if len(buckets) > 1 {
			var scopeSchemas map[string]*schema.IndexSchema
			if sc := scopeFromDocLookupR63(docLookup); sc != nil {
				scopeSchemas = sc.schemasByIndex
			}
			effOrder := mt.Order
			if effOrder == nil {
				effOrder = []any{map[string]any{"_count": "desc"}, map[string]any{"_key": "asc"}}
			}
			buckets = sortMultiTermsBucketsWithSchemaR65(buckets, effOrder, mt, idxSchema, scopeSchemas)
		}
		sizeLimit := mt.Size
		if sizeLimit <= 0 {
			sizeLimit = 10
		}
		if len(buckets) > sizeLimit {
			for _, rem := range buckets[sizeLimit:] {
				if dc, okDC := toFloat64(rem["doc_count"]); okDC {
					mtSumOther += int64(dc)
				}
			}
			buckets = buckets[:sizeLimit]
		}
		for _, r := range bucketsByAgg[fullKey+".__mt_shard_other"] {
			if r.BucketKey == parentBucketKey {
				mtSumOther += r.effectiveCount()
			}
		}
	}
	out := map[string]any{
		"buckets": buckets,
	}
	if aggSpec.FrequentItemSets != nil {
		attachFISProfileToAggObjectR71(fullKey, parentBucketKey, bucketsByAgg, out)
	}
	if aggSpec.MultiTerms != nil {
		out["doc_count_error_upper_bound"] = 0
		out["sum_other_doc_count"] = mtSumOther
	}
	if aggSpec.AutoDateHistogram != nil {
		adh := aggSpec.AutoDateHistogram
		targetB := adh.EffectiveBuckets()
		if len(buckets) >= 2 {
			k0, _ := toFloat64(buckets[0]["key"])
			kLast, _ := toFloat64(buckets[len(buckets)-1]["key"])
			_, label := selectAutoDateHistogramIntervalR62Search(int64(k0), int64(kLast), targetB, adh.MinimumInterval, adh.TimeZone)
			out["interval"] = label
		} else {
			_, label := selectAutoDateHistogramIntervalR62Search(0, 0, targetB, adh.MinimumInterval, adh.TimeZone)
			out["interval"] = label
		}
	}
	return out
}

func parseScriptedMetricBucketKey(bk string) (logicalBucket string, reducedVal any, combinedVal any, ok bool) {
	idx1 := strings.IndexByte(bk, '\x00')
	if idx1 < 0 {
		return bk, nil, nil, false
	}
	logicalBucket = bk[:idx1]
	rest := bk[idx1+1:]
	idx2 := strings.IndexByte(rest, '\x00')
	if idx2 < 0 {
		_ = json.Unmarshal([]byte(rest), &reducedVal)
		return logicalBucket, reducedVal, reducedVal, true
	}
	_ = json.Unmarshal([]byte(rest[:idx2]), &reducedVal)
	_ = json.Unmarshal([]byte(rest[idx2+1:]), &combinedVal)
	return logicalBucket, reducedVal, combinedVal, true
}

func evalScriptedMetricCombineAndReduce(sm *esast.ScriptedMetricAggSpec, bDocs []runtimeMatchedDoc) (any, any) {
	if sm == nil {
		return nil, nil
	}
	state := make(map[string]any)
	baseParams := make(map[string]any)
	for k, v := range sm.Params {
		baseParams[k] = v
	}
	buildParams := func(extra map[string]any) map[string]any {
		cp := make(map[string]any, len(baseParams)+len(extra)+3)
		for k, v := range baseParams {
			cp[k] = v
		}
		for k, v := range extra {
			cp[k] = v
		}
		cp["state"] = state
		cp["_agg"] = state
		return cp
	}
	if sm.InitScript != nil {
		initSrc, initP := extractScriptSourceAndParams(sm.InitScript)
		if initSrc != "" {
			_, _ = painless.Eval(map[string]any{}, initSrc, buildParams(initP))
		}
	}
	if sm.MapScript != nil {
		mapSrc, mapP := extractScriptSourceAndParams(sm.MapScript)
		if mapSrc != "" {
			for _, md := range bDocs {
				effSchema := md.EffectiveSchema(nil)
				evalDoc := PrepareDocForRuntimeScriptRound61(effSchema, md.doc, resolveRuntimeScriptES8ModeR61Search(effSchema, md.doc))
				p := buildParams(mapP)
				p["_score"] = md.hit.Score
				_, _ = painless.Eval(evalDoc, mapSrc, p)
			}
		}
	}
	var combined any = state
	if sm.CombineScript != nil {
		combSrc, combP := extractScriptSourceAndParams(sm.CombineScript)
		if combSrc != "" {
			cp := buildParams(combP)
			if v, err := painless.Eval(map[string]any{}, combSrc, cp); err == nil {
				if _, hadExplicitReturn := cp["__had_explicit_return"]; v != nil || hadExplicitReturn {
					combined = v
				}
			}
		}
	}
	reduced := evalScriptedMetricReduce(sm, []any{combined})
	return reduced, combined
}

func evalScriptedMetricReduce(sm *esast.ScriptedMetricAggSpec, states []any) any {
	if sm == nil {
		return nil
	}
	if sm.ReduceScript != nil {
		redSrc, redP := extractScriptSourceAndParams(sm.ReduceScript)
		if redSrc != "" {
			p := make(map[string]any, len(sm.Params)+len(redP)+2)
			for k, v := range sm.Params {
				p[k] = v
			}
			for k, v := range redP {
				p[k] = v
			}
			p["states"] = states
			p["_aggs"] = states
			if v, err := painless.Eval(map[string]any{}, redSrc, p); err == nil {
				return v
			}
		}
	}
	if len(states) == 1 {
		return states[0]
	}
	return states
}

func extractDocNumericValuesForBucket(md runtimeMatchedDoc, field string, missing any, script any) []float64 {
	return extractDocNumericValuesForMetric(md, &esast.MetricAggSpec{
		Field:   field,
		Missing: missing,
		Script:  script,
	})
}

func extractDocDateMillisForBucket(idxSchema *schema.IndexSchema, md runtimeMatchedDoc, field string, missing any, script any, nowUTC time.Time) []int64 {
	isDateNanos := false
	var dateNanosFmt string
	if idxSchema != nil && field != "" {
		if b := idxSchema.ResolveField(field); b.ESType == "date_nanos" {
			isDateNanos = true
			dateNanosFmt = b.Format
		}
	}
	rawVals := extractDocRawValuesForMetric(md, &esast.MetricAggSpec{
		Field:   field,
		Missing: missing,
		Script:  script,
	})
	var out []int64
	for _, rv := range rawVals {
		if s, ok := rv.(string); ok {
			if isDateNanos && script == nil {
				if ns, hasNS := parseDateNanosValueRound58(s, dateNanosFmt); hasNS {
					ms := ns / 1_000_000
					if ns < 0 && ns%1_000_000 != 0 {
						ms--
					}
					out = append(out, ms)
					continue
				}
			}
			if ts, hasTS := schema.ParseESDateToEpochMillis(s, nowUTC); hasTS {
				out = append(out, ts)
			}
		} else if f, ok := toFloat64(rv); ok {
			ts := int64(f)
			if (isDateNanos && script == nil) || math.Abs(f) >= 1e15 {
				if ts < 0 && ts%1_000_000 != 0 {
					ts = ts/1_000_000 - 1
				} else {
					ts /= 1_000_000
				}
			}
			out = append(out, ts)
		}
	}
	return out
}

func emitRuntimeHistogramAggRows(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	hSpec := aggSpec.Histogram
	if hSpec == nil {
		return
	}
	if hSpec.Script == nil && isHistogramFieldInSchemaRound58(idxSchema, hSpec.Field) && len(aggSpec.SubAggs()) == 0 {
		sources := make([]json.RawMessage, 0, len(docs))
		for _, md := range docs {
			sources = append(sources, md.hit.EffectiveSource())
		}
		if res, ok := evaluateHistogramAggFromSourcesRound58(aggSpec, hSpec.Field, sources); ok {
			if rawBuckets, okB := res["buckets"].([]map[string]any); okB {
				for _, bMap := range rawBuckets {
					kf, _ := toFloat64(bMap["key"])
					dc, _ := toInt64(bMap["doc_count"])
					k := strconv.FormatFloat(kf, 'f', -1, 64)
					rowKey := k
					if parentBucketKey != "" {
						rowKey = parentBucketKey + "\x1f" + k
					}
					*out = append(*out, AggRow{
						AggName:   fullAggName,
						BucketKey: rowKey,
						DocCount:  dc,
						Value:     float64(dc),
					})
				}
				return
			}
		}
	}
	interval := hSpec.Interval
	if interval <= 0 {
		interval = 1.0
	}
	offset := hSpec.Offset
	byBucket := make(map[string][]runtimeMatchedDoc)
	bucketNum := make(map[string]float64)
	for _, md := range docs {
		vals := extractDocNumericValuesForBucket(md, hSpec.Field, hSpec.Missing, hSpec.Script)
		seenDocB := make(map[string]bool, len(vals))
		for _, f := range vals {
			b := math.Round((math.Floor((f-offset)/interval+1e-9)*interval+offset)*1e12) / 1e12
			k := strconv.FormatFloat(b, 'f', -1, 64)
			if !seenDocB[k] {
				seenDocB[k] = true
				bucketNum[k] = b
				byBucket[k] = append(byBucket[k], md)
			}
		}
	}
	keys := make([]string, 0, len(byBucket))
	for k := range byBucket {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return bucketNum[keys[i]] < bucketNum[keys[j]]
	})
	subAggs := aggSpec.SubAggs()
	for _, k := range keys {
		bDocs := byBucket[k]
		if hSpec.MinDocCount != nil && len(bDocs) < *hSpec.MinDocCount {
			continue
		}
		rowKey := k
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + k
		}
		cnt := int64(len(bDocs))
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  cnt,
			Value:     float64(cnt),
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowKey, subAggs, bDocs, out, idxSchema)
		}
	}
}

func emitRuntimeDateHistogramAggRows(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	dh, _ := resolveDownsampledDateHistogramSpecR66(aggSpec.DateHistogram, idxSchema)
	if dh == nil {
		return
	}
	nowUTC := time.Now().UTC()
	byBucket := make(map[string][]runtimeMatchedDoc)
	bucketTS := make(map[string]int64)
	for _, md := range docs {
		tsList := extractDocDateMillisForBucket(idxSchema, md, dh.Field, dh.Missing, dh.Script, nowUTC)
		seenDocB := make(map[string]bool, len(tsList))
		for _, ts := range tsList {
			b := floorDateHistogramBucketFixedTZAwareR66(ts, dh)
			k := strconv.FormatInt(b, 10)
			if !seenDocB[k] {
				seenDocB[k] = true
				bucketTS[k] = b
				byBucket[k] = append(byBucket[k], md)
			}
		}
	}
	keys := make([]string, 0, len(byBucket))
	for k := range byBucket {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return bucketTS[keys[i]] < bucketTS[keys[j]]
	})
	subAggs := aggSpec.SubAggs()
	for _, k := range keys {
		bDocs := byBucket[k]
		cnt := sumDocCountFieldForMatchedDocsR63(bDocs)
		if dh.MinDocCount != nil && cnt < int64(*dh.MinDocCount) {
			continue
		}
		rowKey := k
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + k
		}
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  cnt,
			Value:     float64(cnt),
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowKey, subAggs, bDocs, out, idxSchema)
		}
	}
}

func hasExplicitTZInDateString(s string) bool {
	trimmed := strings.TrimSpace(s)
	if strings.HasSuffix(trimmed, "Z") || strings.HasSuffix(trimmed, "z") {
		return true
	}
	if idx := strings.IndexAny(trimmed, "Tt "); idx > 0 {
		timePart := trimmed[idx+1:]
		if strings.ContainsAny(timePart, "+-") {
			return true
		}
	}
	return false
}

func parseRuntimeDateRangeBoundMillis(bound any, rngSpec *esast.RangeAggSpec, nowUTC time.Time) (int64, bool) {
	if bound == nil {
		return 0, false
	}
	isEpochSecond := rngSpec != nil && strings.EqualFold(strings.TrimSpace(rngSpec.Format), "epoch_second")
	var tzOffsetMs int64
	if rngSpec != nil && strings.TrimSpace(rngSpec.TimeZone) != "" {
		dh := esast.DateHistogramAggSpec{TimeZone: rngSpec.TimeZone}
		tzOffsetMs = dh.EffectiveTimeZoneOffsetMs()
	}
	if s, ok := bound.(string); ok {
		trimmed := strings.TrimSpace(s)
		if isEpochSecond {
			if fv, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				return int64(fv * 1000.0), true
			}
		}
		var fmtSpec string
		if rngSpec != nil {
			fmtSpec = rngSpec.Format
		}
		if ts, ok := schema.ParseESDateWithFormatToEpochMillis(trimmed, fmtSpec, nowUTC); ok {
			if tzOffsetMs != 0 && !hasExplicitTZInDateString(trimmed) {
				ts -= tzOffsetMs
			}
			return ts, true
		}
		if fv, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			if isEpochSecond {
				return int64(fv * 1000.0), true
			}
			return int64(fv), true
		}
		return 0, false
	}
	if f, ok := toFloat64(bound); ok {
		if isEpochSecond {
			return int64(f * 1000.0), true
		}
		return int64(f), true
	}
	return 0, false
}

func filterDocsMatchingRangeEntry(
	idxSchema *schema.IndexSchema,
	docs []runtimeMatchedDoc,
	aggSpec esast.AggSpec,
	rngSpec *esast.RangeAggSpec,
	rng esast.RangeAggBucket,
	nowUTC time.Time,
) []runtimeMatchedDoc {
	var out []runtimeMatchedDoc
	if aggSpec.IPRange != nil {
		clean := strings.TrimSuffix(strings.TrimSuffix(rngSpec.Field, ".keyword"), ".ngram")
		for _, md := range docs {
			effSchema := md.EffectiveSchema(idxSchema)
			pathSegs := strings.Split(clean, ".")
			if effSchema != nil {
				if b := effSchema.ResolveField(rngSpec.Field); len(b.SourceJSONPath) > 0 {
					pathSegs = b.SourceJSONPath
				}
			}
			for _, rv := range collectSchemaAwareScalarValues(md.doc, rngSpec.Field, pathSegs, effSchema) {
				if ipInCIDRMaskOrBoundsR62Search(fmt.Sprintf("%v", rv), rng) {
					out = append(out, md)
					break
				}
			}
		}
		return out
	}
	isDateField := aggSpec.DateRange != nil
	if !isDateField && idxSchema != nil && rngSpec.Field != "" {
		b := idxSchema.ResolveField(rngSpec.Field)
		if b.ESType == "date" || b.ESType == "date_nanos" {
			isDateField = true
		}
	}
	if isDateField {
		if rngSpec.Format == "" && idxSchema != nil && rngSpec.Field != "" {
			if b := idxSchema.ResolveField(rngSpec.Field); b.Format != "" {
				cpRng := *rngSpec
				cpRng.Format = strings.TrimSpace(strings.Split(b.Format, "||")[0])
				rngSpec = &cpRng
			}
		}
		fromMs, hasFrom := parseRuntimeDateRangeBoundMillis(rng.From, rngSpec, nowUTC)
		toMs, hasTo := parseRuntimeDateRangeBoundMillis(rng.To, rngSpec, nowUTC)
		for _, md := range docs {
			for _, ts := range extractDocDateMillisForBucket(idxSchema, md, rngSpec.Field, rngSpec.Missing, rngSpec.Script, nowUTC) {
				if (!hasFrom || ts >= fromMs) && (!hasTo || ts < toMs) {
					out = append(out, md)
					break
				}
			}
		}
		return out
	}
	fromVal, hasFrom := toFloat64(rng.From)
	toVal, hasTo := toFloat64(rng.To)
	for _, md := range docs {
		for _, f := range extractDocNumericValuesForBucket(md, rngSpec.Field, rngSpec.Missing, rngSpec.Script) {
			if (!hasFrom || f >= fromVal) && (!hasTo || f < toVal) {
				out = append(out, md)
				break
			}
		}
	}
	return out
}

func emitRuntimeRangeAggRows(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	rngSpec := aggSpec.EffectiveRange()
	if rngSpec == nil {
		return
	}
	nowUTC := time.Now().UTC()
	subAggs := aggSpec.SubAggs()
	for _, rng := range rngSpec.Ranges {
		rk := rng.EffectiveKey()
		bDocs := filterDocsMatchingRangeEntry(idxSchema, docs, aggSpec, rngSpec, rng, nowUTC)
		rowKey := rk
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + rk
		}
		cnt := int64(len(bDocs))
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  cnt,
			Value:     float64(cnt),
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowKey, subAggs, bDocs, out, idxSchema)
		}
	}
}

func isDirectUnprefixedNestedSubAgg(ss esast.AggSpec) bool {
	return ss.EffectiveTerms() != nil || ss.CountedTerms != nil || ss.Cardinality != nil || ss.ValueCount != nil ||
		ss.Avg != nil || ss.Sum != nil || ss.Min != nil || ss.Max != nil ||
		ss.EffectiveStats() != nil || ss.StringStats != nil || ss.Percentiles != nil ||
		ss.PercentileRanks != nil || ss.Boxplot != nil || ss.ReverseNested != nil ||
		ss.ScriptedMetric != nil || ss.WeightedAvg != nil || ss.MedianAbsoluteDeviation != nil ||
		ss.GeoBounds != nil || ss.GeoCentroid != nil || ss.CartesianBounds != nil || ss.CartesianCentroid != nil ||
		ss.GeoLine != nil || ss.MatrixStats != nil || ss.TTest != nil
}

func splitNestedSubAggsByBucketKeyMode(subAggs map[string]esast.AggSpec) (map[string]esast.AggSpec, map[string]esast.AggSpec) {
	var direct, grouped map[string]esast.AggSpec
	for k, v := range subAggs {
		if isDirectUnprefixedNestedSubAgg(v) {
			if direct == nil {
				direct = make(map[string]esast.AggSpec)
			}
			direct[k] = v
		} else {
			if grouped == nil {
				grouped = make(map[string]esast.AggSpec)
			}
			grouped[k] = v
		}
	}
	return direct, grouped
}

func restoreRootDocsForReverseNested(docs []runtimeMatchedDoc, targetPath string, fallbackSchema *schema.IndexSchema) ([]runtimeMatchedDoc, *schema.IndexSchema) {
	seenID := make(map[string]bool, len(docs))
	out := make([]runtimeMatchedDoc, 0, len(docs))
	outSchema := fallbackSchema
	if targetPath != "" {
		for _, md := range docs {
			anc, ok := md.nestedAncestors[targetPath]
			if !ok {
				continue
			}
			if anc.elemID != "" {
				if seenID[anc.elemID] {
					continue
				}
				seenID[anc.elemID] = true
			}
			if anc.schema != nil {
				outSchema = anc.schema
			}
			hitCopy := md.hit
			hitCopy.Schema = outSchema
			out = append(out, runtimeMatchedDoc{
				hit:             hitCopy,
				doc:             anc.doc,
				rootDoc:         md.rootDoc,
				rootSchema:      md.rootSchema,
				nestedAncestors: md.nestedAncestors,
			})
		}
		return out, outSchema
	}
	for _, md := range docs {
		if md.hit.ID != "" {
			if seenID[md.hit.ID] {
				continue
			}
			seenID[md.hit.ID] = true
		}
		rDoc := md.rootDoc
		if rDoc == nil {
			rDoc = md.doc
		}
		if md.rootSchema != nil {
			outSchema = md.rootSchema
		}
		hitCopy := md.hit
		hitCopy.Schema = outSchema
		out = append(out, runtimeMatchedDoc{
			hit:        hitCopy,
			doc:        rDoc,
			rootDoc:    rDoc,
			rootSchema: outSchema,
		})
	}
	return out, outSchema
}

func emitRuntimeAllSubAggRows(
	parentFullKey string,
	parentBucketKey string,
	subAggs map[string]esast.AggSpec,
	bDocs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	emitRuntimeAllSubAggRowsWithGlobal(parentFullKey, parentBucketKey, subAggs, bDocs, nil, out, idxSchema)
}

func emitRuntimeAllSubAggRowsWithGlobal(
	parentFullKey string,
	parentBucketKey string,
	subAggs map[string]esast.AggSpec,
	bDocs []runtimeMatchedDoc,
	globalDocs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	for subName, subSpec := range subAggs {
		subFullKey := subName
		if parentFullKey != "" {
			subFullKey = parentFullKey + "." + subName
		}
		switch {
		case subSpec.SignificantText != nil || (subSpec.IsSignificantTerms() && subSpec.EffectiveTerms() != nil && (subSpec.EffectiveTerms().BackgroundFilter != nil || subSpec.EffectiveTerms().PValue != nil)):
			bgCorpus := globalDocs
			if len(bgCorpus) == 0 {
				bgCorpus = bDocs
			}
			emitRuntimeSignificantTextAggRowsR62Search(subFullKey, parentBucketKey, subSpec, bDocs, bgCorpus, out, idxSchema)
		case subSpec.CategorizeText != nil:
			emitRuntimeCategorizeTextAggRowsR71(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.FrequentItemSets != nil:
			emitRuntimeFrequentItemSetsAggRowsR71(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.EffectiveTerms() != nil:
			emitRuntimeTermsScriptAggRowsWithSchema(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.CountedTerms != nil:
			emitRuntimeCountedTermsAggRowsR64(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.RareTerms != nil:
			emitRuntimeRareTermsAggRows(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.MultiTerms != nil:
			emitRuntimeMultiTermsAggRowsWithOptionsR65(subFullKey, parentBucketKey, subSpec, bDocs, globalDocs, out, idxSchema, nil)
		case subSpec.Children != nil:
			corpus := globalDocs
			if len(corpus) == 0 {
				corpus = bDocs
			}
			cDocs := runtimeChildrenMatchedDocsR65(idxSchema, bDocs, corpus, subSpec.Children.Type)
			cBucketKey := "_children"
			if parentBucketKey != "" {
				cBucketKey = parentBucketKey
			}
			*out = append(*out, AggRow{
				AggName:   subFullKey,
				BucketKey: cBucketKey,
				DocCount:  int64(len(cDocs)),
				Value:     float64(len(cDocs)),
			})
			if len(subSpec.SubAggs()) > 0 {
				emitRuntimeAllSubAggRowsWithGlobal(subFullKey, parentBucketKey, subSpec.SubAggs(), cDocs, globalDocs, out, idxSchema)
			}
		case subSpec.Parent != nil:
			corpus := globalDocs
			if len(corpus) == 0 {
				corpus = bDocs
			}
			pDocs := runtimeParentMatchedDocsR65(idxSchema, bDocs, corpus, subSpec.Parent.Type)
			pBucketKey := "_parent"
			if parentBucketKey != "" {
				pBucketKey = parentBucketKey
			}
			*out = append(*out, AggRow{
				AggName:   subFullKey,
				BucketKey: pBucketKey,
				DocCount:  int64(len(pDocs)),
				Value:     float64(len(pDocs)),
			})
			if len(subSpec.SubAggs()) > 0 {
				emitRuntimeAllSubAggRowsWithGlobal(subFullKey, parentBucketKey, subSpec.SubAggs(), pDocs, globalDocs, out, idxSchema)
			}
		case subSpec.Histogram != nil:
			emitRuntimeHistogramAggRows(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.DateHistogram != nil:
			emitRuntimeDateHistogramAggRows(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.AutoDateHistogram != nil:
			emitRuntimeAutoDateHistogramAggRowsR62Search(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.IPPrefix != nil:
			emitRuntimeIPPrefixAggRowsR62Search(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.TimeSeries != nil:
			emitRuntimeTimeSeriesAggRowsR64(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.VariableWidthHistogram != nil:
			emitRuntimeVariableWidthHistogramAggRows(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.EffectiveRange() != nil:
			emitRuntimeRangeAggRows(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.GeoDistance != nil:
			emitRuntimeGeoDistanceAggRows(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.GeohashGrid != nil || subSpec.GeotileGrid != nil || subSpec.GeoHexGrid != nil:
			emitRuntimeGeoGridAggRowsR64(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.GeoLine != nil:
			metricBucketKey := parentBucketKey
			if metricBucketKey == "" {
				metricBucketKey = "_metric"
			}
			emitRuntimeGeoLineAggRowsR64(subFullKey, metricBucketKey, subSpec.GeoLine, bDocs, idxSchema, out)
		case subSpec.AdjacencyMatrix != nil:
			emitRuntimeAdjacencyMatrixAggRows(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.Composite != nil:
			emitRuntimeCompositeAggRows(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.Global != nil:
			gBucketKey := "_global"
			if parentBucketKey != "" {
				gBucketKey = parentBucketKey
			}
			*out = append(*out, AggRow{
				AggName:   subFullKey,
				BucketKey: gBucketKey,
				DocCount:  int64(len(bDocs)),
				Value:     float64(len(bDocs)),
			})
			if len(subSpec.SubAggs()) > 0 {
				emitRuntimeAllSubAggRows(subFullKey, parentBucketKey, subSpec.SubAggs(), bDocs, out, idxSchema)
			}
		case subSpec.Filter != nil:
			var fDocs []runtimeMatchedDoc
			for _, md := range bDocs {
				if evalBranchMatchesDoc(idxSchema, md.doc, subSpec.Filter) {
					fDocs = append(fDocs, md)
				}
			}
			fBucketKey := "_filter"
			if parentBucketKey != "" {
				fBucketKey = parentBucketKey
			}
			*out = append(*out, AggRow{
				AggName:   subFullKey,
				BucketKey: fBucketKey,
				DocCount:  int64(len(fDocs)),
				Value:     float64(len(fDocs)),
			})
			if len(subSpec.SubAggs()) > 0 {
				emitRuntimeAllSubAggRows(subFullKey, parentBucketKey, subSpec.SubAggs(), fDocs, out, idxSchema)
			}
		case subSpec.Filters != nil:
			emitRuntimeFiltersAggRows(subFullKey, parentBucketKey, subSpec, bDocs, out, idxSchema)
		case subSpec.Missing != nil:
			clean := strings.TrimSuffix(strings.TrimSuffix(subSpec.Missing.Field, ".keyword"), ".ngram")
			var mDocs []runtimeMatchedDoc
			for _, md := range bDocs {
				effSchema := md.EffectiveSchema(idxSchema)
				pathSegs := strings.Split(clean, ".")
				if effSchema != nil {
					if b := effSchema.ResolveField(subSpec.Missing.Field); len(b.SourceJSONPath) > 0 {
						pathSegs = b.SourceJSONPath
					}
				}
				if len(collectSchemaAwareScalarValues(md.doc, subSpec.Missing.Field, pathSegs, effSchema)) == 0 {
					mDocs = append(mDocs, md)
				}
			}
			mBucketKey := "_missing"
			if parentBucketKey != "" {
				mBucketKey = parentBucketKey
			}
			*out = append(*out, AggRow{
				AggName:   subFullKey,
				BucketKey: mBucketKey,
				DocCount:  int64(len(mDocs)),
				Value:     float64(len(mDocs)),
			})
			if len(subSpec.SubAggs()) > 0 {
				emitRuntimeAllSubAggRows(subFullKey, parentBucketKey, subSpec.SubAggs(), mDocs, out, idxSchema)
			}
		case subSpec.Nested != nil:
			pathSegs := strings.Split(subSpec.Nested.Path, ".")
			nSchema := deriveNestedEvalSchema(idxSchema, subSpec.Nested.Path)
			var nDocs []runtimeMatchedDoc
			for _, md := range bDocs {
				rDoc := md.rootDoc
				if rDoc == nil {
					rDoc = md.doc
				}
				rSchema := md.rootSchema
				if rSchema == nil {
					rSchema = md.EffectiveSchema(idxSchema)
				}
				for _, cand := range extractNestedElementsAtPath(md.doc, pathSegs) {
					elemDoc := buildSingleNestedElementDoc(pathSegs, cand.obj)
					if idStr, ok := rDoc["__meta_id"].(string); ok && idStr != "" {
						elemDoc["__meta_id"] = idStr
					} else if md.hit.ID != "" {
						elemDoc["__meta_id"] = md.hit.ID
					}
					ancs := make(map[string]runtimeNestedAncestor, len(md.nestedAncestors)+1)
					for k, v := range md.nestedAncestors {
						ancs[k] = v
					}
					ancs[subSpec.Nested.Path] = runtimeNestedAncestor{
						doc:    elemDoc,
						schema: nSchema,
						elemID: fmt.Sprintf("%s#%s#%d", md.hit.ID, subSpec.Nested.Path, len(nDocs)),
					}
					hitCopy := md.hit
					hitCopy.Schema = nSchema
					nDocs = append(nDocs, runtimeMatchedDoc{
						hit:             hitCopy,
						doc:             elemDoc,
						rootDoc:         rDoc,
						rootSchema:      rSchema,
						nestedAncestors: ancs,
					})
				}
			}
			nBucketKey := "_nested_doc_count"
			if parentBucketKey != "" {
				nBucketKey = parentBucketKey
			}
			*out = append(*out, AggRow{
				AggName:   subFullKey,
				BucketKey: nBucketKey,
				DocCount:  int64(len(nDocs)),
				Value:     float64(len(nDocs)),
			})
			if len(subSpec.SubAggs()) > 0 {
				if parentBucketKey == "" {
					directSub, groupedSub := splitNestedSubAggsByBucketKeyMode(subSpec.SubAggs())
					if len(directSub) > 0 {
						emitRuntimeAllSubAggRows(subFullKey, "", directSub, nDocs, out, nSchema)
					}
					if len(groupedSub) > 0 {
						emitRuntimeAllSubAggRows(subFullKey, "_nested_doc_count", groupedSub, nDocs, out, nSchema)
					}
				} else {
					emitRuntimeAllSubAggRows(subFullKey, parentBucketKey, subSpec.SubAggs(), nDocs, out, nSchema)
				}
			}
		case subSpec.ReverseNested != nil:
			rnDocs, rnSchema := restoreRootDocsForReverseNested(bDocs, reverseNestedPath(subSpec.ReverseNested), idxSchema)
			rnBucketKey := "_reverse_nested"
			if parentBucketKey != "" {
				rnBucketKey = parentBucketKey
			}
			rnCnt := sumDocCountFieldForMatchedDocsR63(rnDocs)
			*out = append(*out, AggRow{
				AggName:   subFullKey,
				BucketKey: rnBucketKey,
				DocCount:  rnCnt,
				Value:     float64(rnCnt),
			})
			if len(subSpec.SubAggs()) > 0 {
				emitRuntimeAllSubAggRowsWithGlobal(subFullKey, parentBucketKey, subSpec.SubAggs(), rnDocs, globalDocs, out, rnSchema)
			}
		case subSpec.EffectiveSampler() != nil:
			sampledDocs := sampleDocsForSampler(bDocs, subSpec, idxSchema)
			sBucketKey := "_sampler"
			if parentBucketKey != "" {
				sBucketKey = parentBucketKey
			}
			sCnt := sumDocCountFieldForMatchedDocsR63(sampledDocs)
			*out = append(*out, AggRow{
				AggName:   subFullKey,
				BucketKey: sBucketKey,
				DocCount:  sCnt,
				Value:     float64(sCnt),
			})
			if len(subSpec.SubAggs()) > 0 {
				emitRuntimeAllSubAggRowsWithGlobal(subFullKey, parentBucketKey, subSpec.SubAggs(), sampledDocs, globalDocs, out, idxSchema)
			}
		default:
			emitRuntimeMetricAggRows(subFullKey, parentBucketKey, subSpec, bDocs, out)
		}
	}
}

func emitRuntimeFiltersAggRows(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	if aggSpec.Filters == nil {
		return
	}
	matchedDocIdx := make([]bool, len(docs))
	if aggSpec.Filters.IsAnonymous {
		for i, fq := range aggSpec.Filters.AnonymousFilters {
			q := fq
			fk := strconv.Itoa(i)
			var fDocs []runtimeMatchedDoc
			for docIdx, md := range docs {
				if evalBranchMatchesDoc(idxSchema, md.doc, &q) {
					fDocs = append(fDocs, md)
					matchedDocIdx[docIdx] = true
				}
			}
			rowKey := fk
			if parentBucketKey != "" {
				rowKey = parentBucketKey + "\x1f" + fk
			}
			fCnt := sumDocCountFieldForMatchedDocsR63(fDocs)
			*out = append(*out, AggRow{
				AggName:   fullAggName,
				BucketKey: rowKey,
				DocCount:  fCnt,
				Value:     float64(fCnt),
			})
			if len(aggSpec.SubAggs()) > 0 {
				emitRuntimeAllSubAggRows(fullAggName, rowKey, aggSpec.SubAggs(), fDocs, out, idxSchema)
			}
		}
	} else {
		fKeys := make([]string, 0, len(aggSpec.Filters.Filters))
		for fk := range aggSpec.Filters.Filters {
			fKeys = append(fKeys, fk)
		}
		sort.Strings(fKeys)
		for _, fk := range fKeys {
			fq := aggSpec.Filters.Filters[fk]
			var fDocs []runtimeMatchedDoc
			for docIdx, md := range docs {
				if evalBranchMatchesDoc(idxSchema, md.doc, &fq) {
					fDocs = append(fDocs, md)
					matchedDocIdx[docIdx] = true
				}
			}
			rowKey := fk
			if parentBucketKey != "" {
				rowKey = parentBucketKey + "\x1f" + fk
			}
			fCnt := sumDocCountFieldForMatchedDocsR63(fDocs)
			*out = append(*out, AggRow{
				AggName:   fullAggName,
				BucketKey: rowKey,
				DocCount:  fCnt,
				Value:     float64(fCnt),
			})
			if len(aggSpec.SubAggs()) > 0 {
				emitRuntimeAllSubAggRows(fullAggName, rowKey, aggSpec.SubAggs(), fDocs, out, idxSchema)
			}
		}
	}
	if aggSpec.Filters.OtherBucket {
		otherKey := aggSpec.Filters.EffectiveOtherBucketKey()
		var otherDocs []runtimeMatchedDoc
		for docIdx, md := range docs {
			if !matchedDocIdx[docIdx] {
				otherDocs = append(otherDocs, md)
			}
		}
		rowKey := otherKey
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + otherKey
		}
		oCnt := sumDocCountFieldForMatchedDocsR63(otherDocs)
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  oCnt,
			Value:     float64(oCnt),
		})
		if len(aggSpec.SubAggs()) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowKey, aggSpec.SubAggs(), otherDocs, out, idxSchema)
		}
	}
}

func emitRuntimeCompositeAggRows(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	comp := aggSpec.Composite
	if comp == nil || len(comp.Sources) == 0 {
		return
	}
	var srcSpecs []esast.AggSpec
	for _, srcMap := range comp.Sources {
		var ks []string
		for k := range srcMap {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			srcSpecs = append(srcSpecs, srcMap[k])
		}
	}
	nowUTC := time.Now().UTC()
	extractDocSourceKeys := func(md runtimeMatchedDoc, src esast.AggSpec) []string {
		switch {
		case src.Terms != nil:
			tSpec := src.Terms
			mSpec := &esast.MetricAggSpec{
				Field:   tSpec.Field,
				Missing: tSpec.Missing,
				Script:  tSpec.Script,
			}
			rawVals := extractDocRawValuesForMetric(md, mSpec)
			if len(rawVals) == 0 && tSpec.MissingBucket {
				return []string{"__ES_MISSING_BUCKET__"}
			}
			var keys []string
			seen := make(map[string]bool, len(rawVals))
			effSchema := md.EffectiveSchema(idxSchema)
			isBool := false
			isLower := false
			isDate := false
			isDateNanos := false
			if effSchema != nil && tSpec.Field != "" && tSpec.Script == nil {
				b := effSchema.ResolveField(tSpec.Field)
				if b.ESType == "boolean" || b.DorisType == schema.DorisBoolean {
					isBool = true
				}
				if b.ESType == "date" || b.ESType == "date_nanos" {
					isDate = true
					isDateNanos = b.ESType == "date_nanos"
				}
				if b.EffectiveLowercase(true) {
					isLower = true
				}
			}
			for _, rv := range rawVals {
				if rv == nil {
					if tSpec.MissingBucket {
						if !seen["__ES_MISSING_BUCKET__"] {
							seen["__ES_MISSING_BUCKET__"] = true
							keys = append(keys, "__ES_MISSING_BUCKET__")
						}
					}
					continue
				}
				ks := fmt.Sprintf("%v", rv)
				if isDate {
					trimmed := strings.TrimSpace(ks)
					if iv, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
						if isDateNanos && (iv > 1_000_000_000_000_000 || iv < -1_000_000_000_000_000) {
							iv /= 1_000_000
						}
						ks = strconv.FormatInt(iv, 10)
					} else if ms, ok := schema.ParseESDateToEpochMillis(trimmed, nowUTC); ok {
						ks = strconv.FormatInt(ms, 10)
					}
				} else if isBool {
					switch strings.ToLower(strings.TrimSpace(ks)) {
					case "true", "1":
						ks = "true"
					case "false", "0":
						ks = "false"
					}
				} else if isLower {
					ks = strings.ToLower(ks)
				}
				if !seen[ks] {
					seen[ks] = true
					keys = append(keys, ks)
				}
			}
			return keys
		case src.Histogram != nil:
			hSpec := src.Histogram
			interval := hSpec.Interval
			if interval <= 0 {
				interval = 1.0
			}
			offset := hSpec.Offset
			vals := extractDocNumericValuesForBucket(md, hSpec.Field, hSpec.Missing, hSpec.Script)
			if len(vals) == 0 && hSpec.MissingBucket {
				return []string{"__ES_MISSING_BUCKET__"}
			}
			var keys []string
			seen := make(map[string]bool, len(vals))
			for _, f := range vals {
				b := math.Round((math.Floor((f-offset)/interval+1e-9)*interval+offset)*1e12) / 1e12
				ks := strconv.FormatFloat(b, 'f', -1, 64)
				if !seen[ks] {
					seen[ks] = true
					keys = append(keys, ks)
				}
			}
			return keys
		case src.DateHistogram != nil:
			dh := src.DateHistogram
			tsList := extractDocDateMillisForBucket(idxSchema, md, dh.Field, dh.Missing, dh.Script, nowUTC)
			if len(tsList) == 0 && dh.MissingBucket {
				return []string{"__ES_MISSING_BUCKET__"}
			}
			var keys []string
			seen := make(map[string]bool, len(tsList))
			for _, ts := range tsList {
				b := floorDateHistogramBucketMillisRound59(ts, dh)
				ks := strconv.FormatInt(b, 10)
				if !seen[ks] {
					seen[ks] = true
					keys = append(keys, ks)
				}
			}
			return keys
		case src.GeotileGrid != nil:
			gt := src.GeotileGrid
			prec := 7
			if gt.Precision != nil && *gt.Precision > 0 {
				prec = *gt.Precision
			}
			var bTopLat, bLeftLon, bBotLat, bRightLon float64
			hasBounds := false
			if gt.Bounds != nil {
				bTopLat, bLeftLon, bBotLat, bRightLon, hasBounds = extractGeoBoundingBoxMapCoords(gt.Bounds)
			}
			pts := extractDocGeoPoints(md, gt.Field)
			var keys []string
			seen := make(map[string]bool, len(pts))
			for _, pt := range pts {
				if hasBounds && !geoPointInBox(pt[0], pt[1], bTopLat, bLeftLon, bBotLat, bRightLon) {
					continue
				}
				cell := encodeGeotile(pt[0], pt[1], prec)
				if !seen[cell] {
					seen[cell] = true
					keys = append(keys, cell)
				}
			}
			if len(keys) == 0 && gt.MissingBucket {
				return []string{"__ES_MISSING_BUCKET__"}
			}
			return keys
		}
		return nil
	}

	byBucket := make(map[string][]runtimeMatchedDoc)
	var keys []string
	for _, md := range docs {
		combos := [][]string{{}}
		valid := true
		for _, src := range srcSpecs {
			sKeys := extractDocSourceKeys(md, src)
			if len(sKeys) == 0 {
				valid = false
				break
			}
			var nextCombos [][]string
			for _, prefix := range combos {
				for _, sk := range sKeys {
					cp := make([]string, len(prefix)+1)
					copy(cp, prefix)
					cp[len(prefix)] = sk
					nextCombos = append(nextCombos, cp)
				}
			}
			combos = nextCombos
		}
		if !valid {
			continue
		}
		seenDocCombo := make(map[string]bool, len(combos))
		for _, c := range combos {
			ck := strings.Join(c, "\x1f")
			if !seenDocCombo[ck] {
				seenDocCombo[ck] = true
				if _, exists := byBucket[ck]; !exists {
					keys = append(keys, ck)
				}
				byBucket[ck] = append(byBucket[ck], md)
			}
		}
	}
	sort.Strings(keys)
	subAggs := aggSpec.SubAggs()
	for _, k := range keys {
		bDocs := byBucket[k]
		rowKey := k
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + k
		}
		cnt := int64(len(bDocs))
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  cnt,
			Value:     float64(cnt),
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowKey, subAggs, bDocs, out, idxSchema)
		}
	}
}

func emitRuntimeTermsScriptAggRowsWithSchema(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	tSpec := aggSpec.EffectiveTerms()
	if tSpec == nil {
		return
	}
	byBucket, keys := computeRuntimeTermsScriptBucketDocsWithSchema(idxSchema, docs, tSpec)
	subAggs := aggSpec.SubAggs()
	for _, k := range keys {
		bDocs := byBucket[k]
		rowBucketKey := k
		if parentBucketKey != "" {
			rowBucketKey = parentBucketKey + "\x1f" + k
		}
		cnt := int64(len(bDocs))
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowBucketKey,
			DocCount:  cnt,
			Value:     float64(cnt),
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowBucketKey, subAggs, bDocs, out, idxSchema)
		}
	}
}

func dropRuntimeAggRows(aggRows []AggRow, fullKey, parentBucketKey string) []AggRow {
	kept := make([]AggRow, 0, len(aggRows))
	prefix := fullKey + "."
	rawKey := transpiler.RawValuesAggPrefix + fullKey
	rawPrefix := rawKey + "."
	for _, r := range aggRows {
		if r.AggName == fullKey || strings.HasPrefix(r.AggName, prefix) || r.AggName == rawKey || strings.HasPrefix(r.AggName, rawPrefix) {
			if parentBucketKey == "" || r.BucketKey == parentBucketKey || strings.HasPrefix(r.BucketKey, parentBucketKey+"\x1f") || strings.HasPrefix(r.BucketKey, parentBucketKey+"\x00") {
				continue
			}
		}
		kept = append(kept, r)
	}
	return kept
}

func partitionDocsByParentBucket(idxSchema *schema.IndexSchema, docs []runtimeMatchedDoc, spec esast.AggSpec, pbKey string) []runtimeMatchedDoc {
	leafKey := pbKey
	if idx := strings.LastIndex(pbKey, "\x1f"); idx >= 0 {
		leafKey = pbKey[idx+1:]
	}
	switch {
	case spec.EffectiveTerms() != nil:
		byB, _ := computeRuntimeTermsScriptBucketDocsWithSchema(idxSchema, docs, spec.EffectiveTerms())
		return byB[leafKey]
	case spec.CountedTerms != nil:
		byB, _, _ := computeRuntimeCountedTermsBucketDocsR64(idxSchema, docs, spec.CountedTerms)
		return byB[leafKey]
	case spec.Histogram != nil:
		hSpec := spec.Histogram
		interval := hSpec.Interval
		if interval <= 0 {
			interval = 1.0
		}
		offset := hSpec.Offset
		if lf, ok := parseFiniteFloat(leafKey); ok {
			leafKey = strconv.FormatFloat(math.Round(lf*1e12)/1e12, 'f', -1, 64)
		}
		var out []runtimeMatchedDoc
		for _, md := range docs {
			vals := extractDocNumericValuesForBucket(md, hSpec.Field, hSpec.Missing, hSpec.Script)
			if leafKey == "__ES_MISSING_BUCKET__" {
				if len(vals) == 0 {
					out = append(out, md)
				}
				continue
			}
			for _, f := range vals {
				b := math.Round((math.Floor((f-offset)/interval+1e-9)*interval+offset)*1e12) / 1e12
				if strconv.FormatFloat(b, 'f', -1, 64) == leafKey {
					out = append(out, md)
					break
				}
			}
		}
		return out
	case spec.DateHistogram != nil:
		dh, _ := resolveDownsampledDateHistogramSpecR66(spec.DateHistogram, idxSchema)
		nowUTC := time.Now().UTC()
		var out []runtimeMatchedDoc
		for _, md := range docs {
			tsList := extractDocDateMillisForBucket(idxSchema, md, dh.Field, dh.Missing, dh.Script, nowUTC)
			if leafKey == "__ES_MISSING_BUCKET__" {
				if len(tsList) == 0 {
					out = append(out, md)
				}
				continue
			}
			for _, ts := range tsList {
				b := floorDateHistogramBucketFixedTZAwareR66(ts, dh)
				if strconv.FormatInt(b, 10) == leafKey {
					out = append(out, md)
					break
				}
			}
		}
		return out
	case spec.EffectiveRange() != nil:
		rngSpec := spec.EffectiveRange()
		nowUTC := time.Now().UTC()
		for _, rng := range rngSpec.Ranges {
			if rng.EffectiveKey() != leafKey {
				continue
			}
			return filterDocsMatchingRangeEntry(idxSchema, docs, spec, rngSpec, rng, nowUTC)
		}
	case spec.Composite != nil:
		allParts := splitCompositeBucketKey(pbKey)
		nSrc := len(spec.Composite.Sources)
		if len(allParts) < nSrc {
			return docs
		}
		compParts := allParts[len(allParts)-nSrc:]
		cur := docs
		for i, srcMap := range spec.Composite.Sources {
			partKey := compParts[i]
			for _, srcSpec := range srcMap {
				var subSpec esast.AggSpec
				if srcSpec.Terms != nil {
					subSpec.Terms = srcSpec.Terms
				} else if srcSpec.Histogram != nil {
					subSpec.Histogram = srcSpec.Histogram
				} else if srcSpec.DateHistogram != nil {
					subSpec.DateHistogram = srcSpec.DateHistogram
				}
				cur = partitionDocsByParentBucket(idxSchema, cur, subSpec, partKey)
				break
			}
		}
		return cur
	}
	return docs
}

func aggsHaveStringStatsR65(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.StringStats != nil {
			return true
		}
		if len(spec.SubAggs()) > 0 && aggsHaveStringStatsR65(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func resolveFieldAcrossDocLookupAndSchemaR65(field string, idxSchema *schema.IndexSchema, docLookup func(string) *HitRow) schema.FieldBinding {
	var b schema.FieldBinding
	if idxSchema != nil {
		b = idxSchema.ResolveField(field)
	}
	if b.ESType != "" {
		return b
	}
	if scope := scopeFromDocLookupR63(docLookup); scope != nil && len(scope.schemasByIndex) > 0 {
		names := make([]string, 0, len(scope.schemasByIndex))
		for n := range scope.schemasByIndex {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			sc := scope.schemasByIndex[n]
			if sc == nil {
				continue
			}
			cand := sc.ResolveField(field)
			if cand.ESType != "" {
				return cand
			}
		}
	}
	return b
}

func validateStatsDateFormattingOverflowR65(
	aggsOut map[string]any,
	aggs map[string]esast.AggSpec,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
	isES8 bool,
) error {
	if !isES8 || len(aggsOut) == 0 || len(aggs) == 0 {
		return nil
	}
	resolveDateFmt := func(field, specFmt string) (bool, string) {
		var b schema.FieldBinding
		if primarySchema != nil {
			b = primarySchema.ResolveField(field)
		}
		if b.ESType == "" && len(schemasByIndex) > 0 {
			for _, sc := range schemasByIndex {
				if sc == nil {
					continue
				}
				if cand := sc.ResolveField(field); cand.ESType != "" {
					b = cand
					break
				}
			}
		}
		if b.ESType != "date" && b.ESType != "date_nanos" {
			return false, ""
		}
		eff := strings.TrimSpace(specFmt)
		if eff == "" {
			eff = strings.TrimSpace(strings.Split(b.Format, "||")[0])
		}
		switch strings.ToLower(eff) {
		case "epoch_millis", "epoch_second", "epoch_nanos":
			return false, ""
		case "":
			eff = "date_hour_minute_second_millis"
		}
		return true, eff
	}
	var walk func(mOut map[string]any, mSpec map[string]esast.AggSpec) error
	walk = func(mOut map[string]any, mSpec map[string]esast.AggSpec) error {
		for aggName, spec := range mSpec {
			rawObj := mOut[aggName]
			if rawObj == nil {
				for k, v := range mOut {
					if strings.HasSuffix(k, "#"+aggName) {
						rawObj = v
						break
					}
				}
			}
			obj, _ := rawObj.(map[string]any)
			if obj == nil {
				continue
			}
			if statsSpec := spec.EffectiveStats(); statsSpec != nil && statsSpec.Field != "" {
				if isDate, fmtName := resolveDateFmt(statsSpec.Field, statsSpec.Format); isDate {
					if cnt, _ := toFloat64(obj["count"]); cnt > 0 {
						for _, statKey := range []string{"min", "max", "avg", "sum"} {
							if v, okV := toFloat64(obj[statKey]); okV {
								if v > 253402300799999.0 || v < -62167219200000.0 {
									return fmt.Errorf("Cannot format stat [%s] with format [DocValueFormat.DateTime(format[%s] locale[], Z, MILLISECONDS)]", statKey, fmtName) //nolint:staticcheck // Exact Elasticsearch error message
								}
							}
						}
					}
				}
			}
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				if err := walk(obj, subAggs); err != nil {
					return err
				}
				switch bs := obj["buckets"].(type) {
				case []map[string]any:
					for _, bm := range bs {
						if err := walk(bm, subAggs); err != nil {
							return err
						}
					}
				case []any:
					for _, item := range bs {
						if bm, ok := item.(map[string]any); ok {
							if err := walk(bm, subAggs); err != nil {
								return err
							}
						}
					}
				case map[string]any:
					for _, item := range bs {
						if bm, ok := item.(map[string]any); ok {
							if err := walk(bm, subAggs); err != nil {
								return err
							}
						}
					}
				}
			}
		}
		return nil
	}
	return walk(aggsOut, aggs)
}

func emitRuntimeStringStatsAggRowsR65(fullAggName, parentBucketKey string, ssSpec *esast.MetricAggSpec, bDocs []runtimeMatchedDoc, out *[]AggRow) {
	if ssSpec == nil {
		return
	}
	mSpec := &esast.MetricAggSpec{
		Field:   ssSpec.Field,
		Missing: ssSpec.Missing,
		Script:  ssSpec.Script,
	}
	var strs []string
	for _, d := range bDocs {
		for _, rv := range extractDocRawValuesForMetric(d, mSpec) {
			if rv != nil {
				strs = append(strs, fmt.Sprintf("%v", rv))
			}
		}
	}
	sCnt := int64(len(strs))
	w := sCnt
	if sCnt == 0 {
		w = -1
	}
	var minLen, maxLen, avgLen, entropy float64
	var charCounts map[rune]int64
	var totalChars int64
	if sCnt > 0 {
		firstLen := float64(len([]rune(strs[0])))
		minLen, maxLen = firstLen, firstLen
		var sumLen float64
		charCounts = make(map[rune]int64)
		for _, s := range strs {
			runes := []rune(s)
			l := float64(len(runes))
			if l < minLen {
				minLen = l
			}
			if l > maxLen {
				maxLen = l
			}
			sumLen += l
			for _, ch := range runes {
				charCounts[ch]++
				totalChars++
			}
		}
		avgLen = sumLen / float64(sCnt)
		if totalChars > 0 {
			for _, c := range charCounts {
				p := float64(c) / float64(totalChars)
				if p > 0 {
					entropy -= p * math.Log2(p)
				}
			}
		}
	}
	if parentBucketKey == "" {
		*out = append(*out,
			AggRow{AggName: fullAggName, BucketKey: "_sstats_count", DocCount: sCnt, Value: float64(sCnt)},
			AggRow{AggName: fullAggName, BucketKey: "_sstats_min", DocCount: int64(minLen), Value: minLen, Weight: w},
			AggRow{AggName: fullAggName, BucketKey: "_sstats_max", DocCount: int64(maxLen), Value: maxLen, Weight: w},
			AggRow{AggName: fullAggName, BucketKey: "_sstats_avg", DocCount: int64(avgLen), Value: avgLen, Weight: w},
			AggRow{AggName: fullAggName, BucketKey: "_sstats_entropy", DocCount: int64(entropy), Value: entropy, Weight: w},
			AggRow{AggName: fullAggName, BucketKey: "_sstats_total_chars", DocCount: totalChars, Value: float64(totalChars)},
		)
		for ch, c := range charCounts {
			*out = append(*out, AggRow{AggName: fullAggName, BucketKey: "_sstats_dist:" + string(ch), DocCount: c, Value: float64(c)})
		}
	} else {
		*out = append(*out,
			AggRow{AggName: fullAggName + "._sstats_count", BucketKey: parentBucketKey, DocCount: sCnt, Value: float64(sCnt)},
			AggRow{AggName: fullAggName + "._sstats_min", BucketKey: parentBucketKey, DocCount: int64(minLen), Value: minLen, Weight: w},
			AggRow{AggName: fullAggName + "._sstats_max", BucketKey: parentBucketKey, DocCount: int64(maxLen), Value: maxLen, Weight: w},
			AggRow{AggName: fullAggName + "._sstats_avg", BucketKey: parentBucketKey, DocCount: int64(avgLen), Value: avgLen, Weight: w},
			AggRow{AggName: fullAggName + "._sstats_entropy", BucketKey: parentBucketKey, DocCount: int64(entropy), Value: entropy, Weight: w},
			AggRow{AggName: fullAggName + "._sstats_total_chars", BucketKey: parentBucketKey, DocCount: totalChars, Value: float64(totalChars)},
		)
		for ch, c := range charCounts {
			*out = append(*out, AggRow{AggName: fullAggName + "._sstats_dist:" + string(ch), BucketKey: parentBucketKey, DocCount: c, Value: float64(c)})
		}
	}
}

func applyRuntimeScriptAggsForMap(
	prefix string,
	parentBucketKey string,
	aggs map[string]esast.AggSpec,
	docs []runtimeMatchedDoc,
	globalDocs []runtimeMatchedDoc,
	aggRows []AggRow,
	idxSchema *schema.IndexSchema,
) []AggRow {
	for aggName, spec := range aggs {
		fullKey := aggName
		if prefix != "" {
			fullKey = prefix + "." + aggName
		}
		switch {
		case spec.SignificantText != nil || (spec.IsSignificantTerms() && spec.EffectiveTerms() != nil && (spec.EffectiveTerms().BackgroundFilter != nil || spec.EffectiveTerms().PValue != nil)):
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeSignificantTextAggRowsR62Search(fullKey, parentBucketKey, spec, docs, globalDocs, &aggRows, idxSchema)
		case spec.CategorizeText != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeCategorizeTextAggRowsR71(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.FrequentItemSets != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeFrequentItemSetsAggRowsR71(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.StringStats != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeStringStatsAggRowsR65(fullKey, parentBucketKey, spec.StringStats, docs, &aggRows)
		case spec.EffectiveTerms() != nil && spec.EffectiveTerms().Script != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeTermsScriptAggRowsWithSchema(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.CountedTerms != nil && (spec.CountedTerms.Script != nil || schemasHaveDocCountOrDownsampleR66([]*schema.IndexSchema{idxSchema})):
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeCountedTermsAggRowsR64(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.RareTerms != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeRareTermsAggRows(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.MultiTerms != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			corpus := globalDocs
			if len(corpus) == 0 {
				corpus = docs
			}
			emitRuntimeMultiTermsAggRowsWithOptionsR65(fullKey, parentBucketKey, spec, docs, corpus, &aggRows, idxSchema, nil)
		case spec.Histogram != nil && spec.Histogram.Script != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeHistogramAggRows(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.DateHistogram != nil && (spec.DateHistogram.Script != nil || schemasHaveDocCountOrDownsampleR66([]*schema.IndexSchema{idxSchema})):
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeDateHistogramAggRows(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.AutoDateHistogram != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeAutoDateHistogramAggRowsR62Search(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.TimeSeries != nil && (aggsHaveRuntimeScript(spec.SubAggs()) || schemasHaveDocCountOrDownsampleR66([]*schema.IndexSchema{idxSchema}) || aggsHaveTSDBCounterRateR66([]*schema.IndexSchema{idxSchema}, spec.SubAggs())):
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeTimeSeriesAggRowsR64(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.VariableWidthHistogram != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeVariableWidthHistogramAggRows(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.EffectiveRange() != nil && spec.EffectiveRange().Script != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeRangeAggRows(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.GeoDistance != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeGeoDistanceAggRows(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.GeohashGrid != nil || spec.GeotileGrid != nil || spec.GeoHexGrid != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeGeoGridAggRowsR64(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.AdjacencyMatrix != nil:
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeAdjacencyMatrixAggRows(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.Composite != nil && (aggSpecHasDirectRuntimeScript(spec) || aggsHaveAutoDateOrSignificantTextR62Search(map[string]esast.AggSpec{aggName: spec})):
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeCompositeAggRows(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
		case spec.Filter != nil && (queryHasRuntimeScript(spec.Filter) || aggsHaveRuntimeScript(spec.SubAggs()) || aggsHaveCategorizeOrFISR71(spec.SubAggs()) || aggsHavePValueSignificantTermsR71(spec.SubAggs()) || schemasHaveDocCountOrDownsampleR66([]*schema.IndexSchema{idxSchema})):
			var fDocs []runtimeMatchedDoc
			for _, md := range docs {
				if evalBranchMatchesDoc(idxSchema, md.doc, spec.Filter) {
					fDocs = append(fDocs, md)
				}
			}
			if queryHasRuntimeScript(spec.Filter) || schemasHaveDocCountOrDownsampleR66([]*schema.IndexSchema{idxSchema}) {
				aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
				fBucketKey := "_filter"
				if parentBucketKey != "" {
					fBucketKey = parentBucketKey
				}
				fCnt := sumDocCountFieldForMatchedDocsR63(fDocs)
				aggRows = append(aggRows, AggRow{
					AggName:   fullKey,
					BucketKey: fBucketKey,
					DocCount:  fCnt,
					Value:     float64(fCnt),
				})
				if len(spec.SubAggs()) > 0 {
					emitRuntimeAllSubAggRowsWithGlobal(fullKey, parentBucketKey, spec.SubAggs(), fDocs, globalDocs, &aggRows, idxSchema)
				}
			} else {
				aggRows = applyRuntimeScriptAggsForMap(fullKey, parentBucketKey, spec.SubAggs(), fDocs, globalDocs, aggRows, idxSchema)
			}
		case spec.Filters != nil && (aggSpecHasDirectRuntimeScript(spec) || aggsHaveRuntimeScript(spec.SubAggs()) || schemasHaveDocCountOrDownsampleR66([]*schema.IndexSchema{idxSchema})):
			if aggSpecHasDirectRuntimeScript(spec) || schemasHaveDocCountOrDownsampleR66([]*schema.IndexSchema{idxSchema}) {
				aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
				emitRuntimeFiltersAggRows(fullKey, parentBucketKey, spec, docs, &aggRows, idxSchema)
			} else {
				matchedDocIdx := make([]bool, len(docs))
				if spec.Filters.IsAnonymous {
					for i, fq := range spec.Filters.AnonymousFilters {
						q := fq
						fk := strconv.Itoa(i)
						var fDocs []runtimeMatchedDoc
						for docIdx, md := range docs {
							if evalBranchMatchesDoc(md.EffectiveSchema(idxSchema), md.doc, &q) {
								fDocs = append(fDocs, md)
								matchedDocIdx[docIdx] = true
							}
						}
						rowKey := fk
						if parentBucketKey != "" {
							rowKey = parentBucketKey + "\x1f" + fk
						}
						aggRows = applyRuntimeScriptAggsForMap(fullKey, rowKey, spec.SubAggs(), fDocs, globalDocs, aggRows, idxSchema)
					}
				} else {
					for fk, fq := range spec.Filters.Filters {
						q := fq
						var fDocs []runtimeMatchedDoc
						for docIdx, md := range docs {
							if evalBranchMatchesDoc(md.EffectiveSchema(idxSchema), md.doc, &q) {
								fDocs = append(fDocs, md)
								matchedDocIdx[docIdx] = true
							}
						}
						rowKey := fk
						if parentBucketKey != "" {
							rowKey = parentBucketKey + "\x1f" + fk
						}
						aggRows = applyRuntimeScriptAggsForMap(fullKey, rowKey, spec.SubAggs(), fDocs, globalDocs, aggRows, idxSchema)
					}
				}
				if spec.Filters.OtherBucket {
					otherKey := spec.Filters.EffectiveOtherBucketKey()
					var otherDocs []runtimeMatchedDoc
					for docIdx, md := range docs {
						if !matchedDocIdx[docIdx] {
							otherDocs = append(otherDocs, md)
						}
					}
					rowKey := otherKey
					if parentBucketKey != "" {
						rowKey = parentBucketKey + "\x1f" + otherKey
					}
					aggRows = applyRuntimeScriptAggsForMap(fullKey, rowKey, spec.SubAggs(), otherDocs, globalDocs, aggRows, idxSchema)
				}
			}
		case spec.ReverseNested != nil && (reverseNestedPath(spec.ReverseNested) != "" || aggsHaveRuntimeScript(spec.SubAggs())):
			rnDocs, rnSchema := restoreRootDocsForReverseNested(docs, reverseNestedPath(spec.ReverseNested), idxSchema)
			if reverseNestedPath(spec.ReverseNested) != "" {
				aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
				rnBucketKey := "_reverse_nested"
				if parentBucketKey != "" {
					rnBucketKey = parentBucketKey
				}
				aggRows = append(aggRows, AggRow{
					AggName:   fullKey,
					BucketKey: rnBucketKey,
					DocCount:  int64(len(rnDocs)),
					Value:     float64(len(rnDocs)),
				})
				if len(spec.SubAggs()) > 0 {
					emitRuntimeAllSubAggRowsWithGlobal(fullKey, parentBucketKey, spec.SubAggs(), rnDocs, globalDocs, &aggRows, rnSchema)
				}
			} else {
				aggRows = applyRuntimeScriptAggsForMap(fullKey, parentBucketKey, spec.SubAggs(), rnDocs, globalDocs, aggRows, rnSchema)
			}
		case spec.EffectiveSampler() != nil:
			sampledDocs := sampleDocsForSampler(docs, spec, idxSchema)
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			sBucketKey := "_sampler"
			if parentBucketKey != "" {
				sBucketKey = parentBucketKey
			}
			aggRows = append(aggRows, AggRow{
				AggName:   fullKey,
				BucketKey: sBucketKey,
				DocCount:  int64(len(sampledDocs)),
				Value:     float64(len(sampledDocs)),
			})
			if len(spec.SubAggs()) > 0 {
				emitRuntimeAllSubAggRowsWithGlobal(fullKey, parentBucketKey, spec.SubAggs(), sampledDocs, globalDocs, &aggRows, idxSchema)
			}
		case spec.Percentiles != nil && spec.Percentiles.HDR != nil && idxSchema != nil && isHistogramFieldInSchemaRound58(idxSchema, spec.Percentiles.Field):
			aggRows = emitRuntimeHistogramFieldHDRRawRowsR65(fullKey, parentBucketKey, spec.Percentiles, docs, aggRows)
		case aggSpecHasDirectRuntimeScript(spec) || isTSDBCounterRateSpecR66(idxSchema, spec):
			aggRows = dropRuntimeAggRows(aggRows, fullKey, parentBucketKey)
			emitRuntimeMetricAggRows(fullKey, parentBucketKey, spec, docs, &aggRows)
		case aggsHaveRuntimeEvalR65(spec.SubAggs()) || aggsHaveTSDBCounterRateR66([]*schema.IndexSchema{idxSchema}, spec.SubAggs()):
			switch {
			case spec.Global != nil:
				gDocs := globalDocs
				if len(gDocs) == 0 {
					gDocs = docs
				}
				aggRows = applyRuntimeScriptAggsForMap(fullKey, parentBucketKey, spec.SubAggs(), gDocs, globalDocs, aggRows, idxSchema)
			case spec.ReverseNested != nil:
				rnDocs, rnSchema := restoreRootDocsForReverseNested(docs, reverseNestedPath(spec.ReverseNested), idxSchema)
				aggRows = applyRuntimeScriptAggsForMap(fullKey, parentBucketKey, spec.SubAggs(), rnDocs, globalDocs, aggRows, rnSchema)
			case spec.EffectiveSampler() != nil:
				aggRows = applyRuntimeScriptAggsForMap(fullKey, parentBucketKey, spec.SubAggs(), docs, globalDocs, aggRows, idxSchema)
			case spec.Missing != nil:
				clean := strings.TrimSuffix(strings.TrimSuffix(spec.Missing.Field, ".keyword"), ".ngram")
				var mDocs []runtimeMatchedDoc
				for _, md := range docs {
					effSchema := md.EffectiveSchema(idxSchema)
					pathSegs := strings.Split(clean, ".")
					if effSchema != nil {
						if b := effSchema.ResolveField(spec.Missing.Field); len(b.SourceJSONPath) > 0 {
							pathSegs = b.SourceJSONPath
						}
					}
					if len(collectSchemaAwareScalarValues(md.doc, spec.Missing.Field, pathSegs, effSchema)) == 0 {
						mDocs = append(mDocs, md)
					}
				}
				aggRows = applyRuntimeScriptAggsForMap(fullKey, parentBucketKey, spec.SubAggs(), mDocs, globalDocs, aggRows, idxSchema)
			case spec.Nested != nil:
				pathSegs := strings.Split(spec.Nested.Path, ".")
				nSchema := deriveNestedEvalSchema(idxSchema, spec.Nested.Path)
				var nDocs []runtimeMatchedDoc
				for _, md := range docs {
					rDoc := md.rootDoc
					if rDoc == nil {
						rDoc = md.doc
					}
					rSchema := md.rootSchema
					if rSchema == nil {
						rSchema = md.EffectiveSchema(idxSchema)
					}
					for _, cand := range extractNestedElementsAtPath(md.doc, pathSegs) {
						elemDoc := buildSingleNestedElementDoc(pathSegs, cand.obj)
						if idStr, ok := rDoc["__meta_id"].(string); ok && idStr != "" {
							elemDoc["__meta_id"] = idStr
						} else if md.hit.ID != "" {
							elemDoc["__meta_id"] = md.hit.ID
						}
						ancs := make(map[string]runtimeNestedAncestor, len(md.nestedAncestors)+1)
						for k, v := range md.nestedAncestors {
							ancs[k] = v
						}
						ancs[spec.Nested.Path] = runtimeNestedAncestor{
							doc:    elemDoc,
							schema: nSchema,
							elemID: fmt.Sprintf("%s#%s#%d", md.hit.ID, spec.Nested.Path, len(nDocs)),
						}
						hitCopy := md.hit
						hitCopy.Schema = nSchema
						nDocs = append(nDocs, runtimeMatchedDoc{
							hit:             hitCopy,
							doc:             elemDoc,
							rootDoc:         rDoc,
							rootSchema:      rSchema,
							nestedAncestors: ancs,
						})
					}
				}
				if parentBucketKey == "" {
					directSub, groupedSub := splitNestedSubAggsByBucketKeyMode(spec.SubAggs())
					if len(directSub) > 0 {
						aggRows = applyRuntimeScriptAggsForMap(fullKey, "", directSub, nDocs, globalDocs, aggRows, nSchema)
					}
					if len(groupedSub) > 0 {
						aggRows = applyRuntimeScriptAggsForMap(fullKey, "_nested_doc_count", groupedSub, nDocs, globalDocs, aggRows, nSchema)
					}
				} else {
					aggRows = applyRuntimeScriptAggsForMap(fullKey, parentBucketKey, spec.SubAggs(), nDocs, globalDocs, aggRows, nSchema)
				}
			default:
				var parentBuckets []string
				seenPB := make(map[string]bool)
				for _, r := range aggRows {
					if r.AggName == fullKey && (parentBucketKey == "" || strings.HasPrefix(r.BucketKey, parentBucketKey+"\x1f")) {
						if !seenPB[r.BucketKey] {
							seenPB[r.BucketKey] = true
							parentBuckets = append(parentBuckets, r.BucketKey)
						}
					}
				}
				for _, pbKey := range parentBuckets {
					pbDocs := partitionDocsByParentBucket(idxSchema, docs, spec, pbKey)
					aggRows = applyRuntimeScriptAggsForMap(fullKey, pbKey, spec.SubAggs(), pbDocs, globalDocs, aggRows, idxSchema)
				}
			}
		}
	}
	return aggRows
}

func hitsToRuntimeMatchedDocs(hits []HitRow, idxSchema *schema.IndexSchema) []runtimeMatchedDoc {
	var fallbackTargets []string
	if idxSchema != nil && idxSchema.IndexName != "" {
		fallbackTargets = []string{idxSchema.IndexName}
	}
	flsRules, flsTargets := resolveFLSRulesForHitsR70(nil, nil, hits, fallbackTargets)
	out := make([]runtimeMatchedDoc, 0, len(hits))
	for _, h := range hits {
		var doc map[string]any
		src := h.EffectiveSource()
		if len(src) > 0 {
			dec := json.NewDecoder(bytes.NewReader(src))
			dec.UseNumber()
			_ = dec.Decode(&doc)
		}
		if doc == nil {
			doc = make(map[string]any)
		}
		for rk, rv := range h.RuntimeFields {
			if _, exists := doc[rk]; !exists {
				doc[rk] = rv
			}
		}
		if len(flsRules) > 0 {
			doc = redactDocMapForFLSR70(doc, h.Index, flsTargets, flsRules)
		}
		doc["__meta_id"] = h.ID
		if h.Index != "" {
			doc["__meta_index"] = h.Index
		}
		if h.Version > 0 {
			doc["__meta_version"] = h.Version
		} else {
			doc["__meta_version"] = int64(1)
		}
		out = append(out, runtimeMatchedDoc{
			hit:        h,
			doc:        doc,
			rootDoc:    doc,
			rootSchema: idxSchema,
		})
	}
	return out
}

func applyRuntimeScriptAggsOnlyWithGlobal(matchedQueryHits []HitRow, globalHits []HitRow, aggRows []AggRow, idxTotal int64, req *esast.SearchRequest, idxSchema *schema.IndexSchema) []AggRow {
	foundTotalMeta := false
	foundQueryMeta := false
	prePostQueryTotal := int64(len(matchedQueryHits))
	if prePostQueryTotal < idxTotal {
		prePostQueryTotal = idxTotal
	}
	for i := range aggRows {
		switch aggRows[i].AggName {
		case "__meta_total":
			aggRows[i].DocCount = idxTotal
			aggRows[i].Value = float64(idxTotal)
			foundTotalMeta = true
		case "__meta_query_total":
			if req != nil && req.PostFilter != nil {
				aggRows[i].DocCount = prePostQueryTotal
				aggRows[i].Value = float64(prePostQueryTotal)
				foundQueryMeta = true
			}
		}
	}
	if !foundTotalMeta {
		aggRows = append(aggRows, AggRow{
			AggName:   "__meta_total",
			BucketKey: "_count",
			DocCount:  idxTotal,
			Value:     float64(idxTotal),
		})
	}
	if req != nil && req.PostFilter != nil && !foundQueryMeta {
		aggRows = append(aggRows, AggRow{
			AggName:   "__meta_query_total",
			BucketKey: "_count",
			DocCount:  prePostQueryTotal,
			Value:     float64(prePostQueryTotal),
		})
	}
	effAggs := req.EffectiveAggs()
	hasRuntimeMappings := req != nil && len(effectiveRuntimeMappings(idxSchema, req.RuntimeMappings)) > 0
	if req != nil && req.AliasFilter != nil {
		afQ := esast.Query(*req.AliasFilter)
		if queryHasRuntimeScript(&afQ) || hasRuntimeMappings {
			for aggName, spec := range effAggs {
				if spec.Global != nil {
					for i := range aggRows {
						if aggRows[i].AggName == aggName && aggRows[i].BucketKey == "_global" {
							aggRows[i].DocCount = int64(len(globalHits))
							aggRows[i].Value = float64(len(globalHits))
						}
					}
				}
			}
		}
	}
	if !aggsHaveRuntimeEvalR65(effAggs) && !aggsHaveTSDBCounterRateR66([]*schema.IndexSchema{idxSchema}, effAggs) && !schemasHaveDocCountOrDownsampleR66([]*schema.IndexSchema{idxSchema}) && !hasRuntimeMappings {
		return aggRows
	}
	matchedDocs := hitsToRuntimeMatchedDocs(matchedQueryHits, idxSchema)
	var globalDocs []runtimeMatchedDoc
	if len(globalHits) > 0 {
		globalDocs = hitsToRuntimeMatchedDocs(globalHits, idxSchema)
	}
	if hasRuntimeMappings && len(effAggs) > 0 {
		var metaRows []AggRow
		for _, r := range aggRows {
			if strings.HasPrefix(r.AggName, "__meta_") {
				metaRows = append(metaRows, r)
			}
		}
		aggRows = metaRows
		for aggName, spec := range effAggs {
			single := map[string]esast.AggSpec{aggName: spec}
			if spec.Global != nil {
				gDocs := globalDocs
				if len(gDocs) == 0 {
					gDocs = matchedDocs
				}
				emitRuntimeAllSubAggRowsWithGlobal("", "", single, gDocs, gDocs, &aggRows, idxSchema)
			} else {
				gDocs := globalDocs
				if len(gDocs) == 0 {
					gDocs = matchedDocs
				}
				emitRuntimeAllSubAggRowsWithGlobal("", "", single, matchedDocs, gDocs, &aggRows, idxSchema)
			}
		}
		return aggRows
	}
	return applyRuntimeScriptAggsForMap("", "", effAggs, matchedDocs, globalDocs, aggRows, idxSchema)
}

func applyRuntimeSearchScripts(hits []HitRow, aggRows []AggRow, idxTotal int64, req *esast.SearchRequest, idxSchema *schema.IndexSchema, isMultiIndex bool) ([]HitRow, []AggRow, int64) {
	outHits, outAggs, outTotal, _ := applyRuntimeSearchScriptsWithMatched(hits, aggRows, idxTotal, req, idxSchema, isMultiIndex)
	return outHits, outAggs, outTotal
}

func applyRuntimeSearchScriptsWithMatched(hits []HitRow, aggRows []AggRow, idxTotal int64, req *esast.SearchRequest, idxSchema *schema.IndexSchema, isMultiIndex bool) ([]HitRow, []AggRow, int64, []HitRow) {
	outHits, outAggs, outTotal, matchedHits, _ := applyRuntimeSearchScriptsWithMatchedAndGlobal(hits, nil, aggRows, idxTotal, req, idxSchema, isMultiIndex)
	return outHits, outAggs, outTotal, matchedHits
}

func applyRuntimeSearchScriptsWithMatchedAndGlobal(hits []HitRow, globalHits []HitRow, aggRows []AggRow, idxTotal int64, req *esast.SearchRequest, idxSchema *schema.IndexSchema, isMultiIndex bool) ([]HitRow, []AggRow, int64, []HitRow, []HitRow) {
	if req == nil {
		return hits, aggRows, idxTotal, hits, hits
	}
	hasRuntimeMappings := len(effectiveRuntimeMappings(idxSchema, req.RuntimeMappings)) > 0
	hasQueryScript := queryHasRuntimeScript(req.Query)
	hasNestedScoring := queryHasNestedScoring(req.Query)
	var aliasFilterQ *esast.Query
	if req.AliasFilter != nil {
		q := esast.Query(*req.AliasFilter)
		aliasFilterQ = &q
	}
	hasAliasScript := queryHasRuntimeScript(aliasFilterQ)
	hasQuerySpatial := queryNeedsRuntimeSpatialEvalR64(req.Query, idxSchema) || queryNeedsRuntimeSpatialEvalR64(aliasFilterQ, idxSchema)
	hasPostSpatial := queryNeedsRuntimeSpatialEvalR64(req.PostFilter, idxSchema)
	hasNestedMinScore := queryHasMinScore(req.Query) && (req.Query == nil || req.Query.FunctionScore == nil || queryHasMinScore(req.Query.FunctionScore.Query))
	hasMinScore := req.MinScore != nil || queryHasMinScore(req.Query) || queryHasMinScore(aliasFilterQ)
	hasPostScript := queryHasRuntimeScript(req.PostFilter)
	filteredQueryHits := make([]HitRow, 0, len(hits))
	postFilteredHits := make([]HitRow, 0, len(hits))

	for _, h := range hits {
		var doc map[string]any
		src := h.EffectiveSource()
		if len(src) > 0 {
			dec := json.NewDecoder(bytes.NewReader(src))
			dec.UseNumber()
			_ = dec.Decode(&doc)
		}
		if doc == nil {
			doc = make(map[string]any)
		}
		doc["__meta_id"] = h.ID
		if h.Index != "" {
			doc["__meta_index"] = h.Index
		}
		if h.Version > 0 {
			doc["__meta_version"] = h.Version
		} else {
			doc["__meta_version"] = int64(1)
		}
		hitSchema := idxSchema
		if h.Schema != nil {
			hitSchema = h.Schema
		}
		if hasRuntimeMappings || hasQuerySpatial {
			if aliasFilterQ != nil && !evalBranchMatchesDoc(hitSchema, doc, aliasFilterQ) {
				continue
			}
			if req.Query != nil && !evalBranchMatchesDoc(hitSchema, doc, req.Query) {
				continue
			}
		} else {
			if (hasAliasScript || queryHasMinScore(aliasFilterQ)) && !evalQueryScriptFilterOnDocWithSchema(hitSchema, doc, aliasFilterQ) {
				continue
			}
			baseScore := h.Score
			if req.Query != nil && ((req.Query.ScriptScore != nil && req.Query.ScriptScore.Query == nil) || (req.Query.FunctionScore != nil && req.Query.FunctionScore.Query == nil)) {
				baseScore = 1.0
			}
			if (hasQueryScript || hasNestedMinScore) && !evalQueryScriptFilterOnDocWithScore(hitSchema, doc, req.Query, baseScore) {
				continue
			}
		}
		baseScore := h.Score
		if req.Query != nil && ((req.Query.ScriptScore != nil && req.Query.ScriptScore.Query == nil) || (req.Query.FunctionScore != nil && req.Query.FunctionScore.Query == nil)) {
			baseScore = 1.0
		}
		if hasRuntimeMappings || hasQuerySpatial {
			if hasQueryScript || hasNestedScoring {
				h.Score = evalQueryScriptScoreOnDocWithSchema(hitSchema, doc, req.Query, baseScore)
			} else if req.Query != nil {
				h.Score = scoreNonScriptClauseOnDoc(hitSchema, doc, req.Query)
			}
		} else if hasQueryScript || hasNestedScoring || hasNestedMinScore {
			h.Score = evalQueryScriptScoreOnDocWithSchema(hitSchema, doc, req.Query, baseScore)
		}
		if req.IndicesBoost != nil {
			if ib, ok := req.IndicesBoost["__current_index__"]; ok {
				h.Score *= ib
			} else if ib, ok := req.IndicesBoost[h.Index]; ok {
				h.Score *= ib
			}
		}
		if req.MinScore != nil && h.Score < *req.MinScore {
			continue
		}
		if req.Query != nil && req.Query.FunctionScore != nil && req.Query.FunctionScore.MinScore != nil && h.Score < *req.Query.FunctionScore.MinScore {
			continue
		}
		if req.Query != nil && req.Query.ScriptScore != nil && req.Query.ScriptScore.MinScore != nil && h.Score < *req.Query.ScriptScore.MinScore {
			continue
		}
		if req.Slice != nil && !docMatchesSlice(h.ID, req.Slice.Field, h.EffectiveSource(), req.Slice.ID, req.Slice.Max) {
			continue
		}
		filteredQueryHits = append(filteredQueryHits, h)
		if req.PostFilter != nil {
			if hasPostScript || hasRuntimeMappings || hasPostSpatial {
				if !evalBranchMatchesDoc(idxSchema, doc, req.PostFilter) {
					continue
				}
			} else if !docMatchesNonScriptClause(idxSchema, doc, req.PostFilter) {
				continue
			}
		}
		postFilteredHits = append(postFilteredHits, h)
	}

	var filteredGlobalHits []HitRow
	if len(globalHits) > 0 {
		for _, gh := range globalHits {
			if hasAliasScript || ((hasRuntimeMappings || hasQuerySpatial) && aliasFilterQ != nil) || queryHasMinScore(aliasFilterQ) {
				var gdoc map[string]any
				src := gh.EffectiveSource()
				if len(src) > 0 {
					dec := json.NewDecoder(bytes.NewReader(src))
					dec.UseNumber()
					_ = dec.Decode(&gdoc)
				}
				if gdoc == nil {
					gdoc = make(map[string]any)
				}
				gdoc["__meta_id"] = gh.ID
				if hasRuntimeMappings || hasQuerySpatial {
					if !evalBranchMatchesDoc(idxSchema, gdoc, aliasFilterQ) {
						continue
					}
				} else if !evalQueryScriptFilterOnDocWithSchema(idxSchema, gdoc, aliasFilterQ) {
					continue
				}
			}
			filteredGlobalHits = append(filteredGlobalHits, gh)
		}
	}

	if hasQueryScript || hasAliasScript || hasMinScore || hasRuntimeMappings || hasQuerySpatial || req.Slice != nil {
		idxTotal = int64(len(filteredQueryHits))
	}
	prePostQueryTotal := idxTotal
	if len(filteredQueryHits) > 0 && int64(len(filteredQueryHits)) > prePostQueryTotal {
		prePostQueryTotal = int64(len(filteredQueryHits))
	}
	aggRows = applyRuntimeScriptAggsOnlyWithGlobal(filteredQueryHits, filteredGlobalHits, aggRows, idxTotal, req, idxSchema)
	if req.PostFilter != nil {
		idxTotal = int64(len(postFilteredHits))
		foundTotalMeta := false
		foundQueryMeta := false
		for i := range aggRows {
			switch aggRows[i].AggName {
			case "__meta_total":
				aggRows[i].DocCount = idxTotal
				aggRows[i].Value = float64(idxTotal)
				foundTotalMeta = true
			case "__meta_query_total":
				aggRows[i].DocCount = prePostQueryTotal
				aggRows[i].Value = float64(prePostQueryTotal)
				foundQueryMeta = true
			}
		}
		if !foundTotalMeta {
			aggRows = append(aggRows, AggRow{
				AggName:   "__meta_total",
				BucketKey: "_count",
				DocCount:  idxTotal,
				Value:     float64(idxTotal),
			})
		}
		if !foundQueryMeta {
			aggRows = append(aggRows, AggRow{
				AggName:   "__meta_query_total",
				BucketKey: "_count",
				DocCount:  prePostQueryTotal,
				Value:     float64(prePostQueryTotal),
			})
		}
	}

	effSorts := transpiler.EffectiveSortsForRequest(req)
	outHits := postFilteredHits
	if len(outHits) > 1 && (sortsHaveScript(effSorts) || hasQueryScript || hasNestedScoring || hasRuntimeMappings || hasMinScore) {
		sort.SliceStable(outHits, func(i, j int) bool {
			if len(effSorts) > 0 {
				if cmp := compareHitRowsBySort(outHits[i], outHits[j], effSorts, idxSchema); cmp != 0 {
					return cmp < 0
				}
			}
			if outHits[i].Score != outHits[j].Score {
				return outHits[i].Score > outHits[j].Score
			}
			return outHits[i].ID < outHits[j].ID
		})
	}
	if !isMultiIndex && len(req.Rescore) == 0 && req.Collapse != nil && req.Collapse.Field != "" && len(outHits) > 0 {
		seenCollapse := make(map[string]struct{}, len(outHits))
		deduped := make([]HitRow, 0, len(outHits))
		collapseSort := []esast.SortSpec{{Entry: esast.SortEntry{Field: req.Collapse.Field}}}
		for _, h := range outHits {
			vals := extractHitSortValues(h, collapseSort, idxSchema)
			if len(vals) > 0 && vals[0] != nil {
				ck := normalizeCollapseGroupKey(vals[0], req.Collapse.Field, idxSchema, idxSchema)
				if _, exists := seenCollapse[ck]; exists {
					continue
				}
				seenCollapse[ck] = struct{}{}
			}
			if len(req.SearchAfter) > 0 && !hitIsAfterSearchAfter(h, effSorts, req.SearchAfter, idxSchema) {
				continue
			}
			deduped = append(deduped, h)
		}
		outHits = deduped
	} else if !isMultiIndex && len(req.Rescore) == 0 && len(req.SearchAfter) > 0 {
		afterFiltered := make([]HitRow, 0, len(outHits))
		for _, h := range outHits {
			if hitIsAfterSearchAfter(h, effSorts, req.SearchAfter, idxSchema) {
				afterFiltered = append(afterFiltered, h)
			}
		}
		outHits = afterFiltered
	}
	if !isMultiIndex {
		if req.TerminateAfter != nil && *req.TerminateAfter > 0 && len(outHits) > *req.TerminateAfter {
			outHits = outHits[:*req.TerminateAfter]
		}
		if len(req.Rescore) == 0 {
			from := 0
			if req.From != nil && *req.From > 0 && len(req.SearchAfter) == 0 {
				from = *req.From
			}
			size := 10
			if req.Size != nil {
				size = *req.Size
			}
			if from >= len(outHits) {
				outHits = nil
			} else {
				end := from + size
				if end > len(outHits) {
					end = len(outHits)
				}
				outHits = outHits[from:end]
			}
		}
	}
	for i := range outHits {
		outHits[i].TotalHits = idxTotal
	}
	return outHits, aggRows, idxTotal, filteredQueryHits, postFilteredHits
}

func maxRescoreWindow(req *esast.SearchRequest, defaultWin int) int {
	if req == nil || len(req.Rescore) == 0 {
		return 0
	}
	if defaultWin < 10 {
		defaultWin = 10
	}
	maxW := defaultWin
	for _, rs := range req.Rescore {
		if (rs.Query == nil || rs.Query.RescoreQuery == nil) && rs.LearningToRank == nil {
			continue
		}
		if rs.WindowSize != nil && *rs.WindowSize > maxW {
			maxW = *rs.WindowSize
		}
	}
	return maxW
}

func (s *Server) applyRescoreToHits(
	req *esast.SearchRequest,
	hits []HitRow,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
	defaultWin int,
) []HitRow {
	if req == nil || len(req.Rescore) == 0 || len(hits) == 0 {
		return hits
	}
	if defaultWin < 10 {
		defaultWin = 10
	}
	effSorts := transpiler.EffectiveSortsForRequest(req)
	for i := range hits {
		hits[i].PreRescoreScore = hits[i].Score
		hits[i].HasPreRescoreScore = true
		hits[i].RescoreWindowFlags = make([]bool, len(req.Rescore))
	}
	for rIdx, rs := range req.Rescore {
		if (rs.Query == nil || rs.Query.RescoreQuery == nil) && rs.LearningToRank == nil {
			continue
		}
		win := defaultWin
		if rs.WindowSize != nil && *rs.WindowSize > 0 {
			win = *rs.WindowSize
		}
		if win > len(hits) {
			win = len(hits)
		}
		if rs.LearningToRank != nil {
			for i := 0; i < win; i++ {
				hits[i].RescoreWindowFlags[rIdx] = true
			}
			s.applyLTRRescoreWindowR71(rs, hits, win, schemasByIndex, primarySchema)
			windowSlice := hits[:win]
			sort.SliceStable(windowSlice, func(i, j int) bool {
				if windowSlice[i].Score != windowSlice[j].Score {
					return windowSlice[i].Score > windowSlice[j].Score
				}
				return windowSlice[i].ID < windowSlice[j].ID
			})
			continue
		}
		qWeight := 1.0
		if rs.Query.QueryWeight != nil {
			qWeight = *rs.Query.QueryWeight
		}
		rWeight := 1.0
		if rs.Query.RescoreQueryWeight != nil {
			rWeight = *rs.Query.RescoreQueryWeight
		}
		mode := strings.ToLower(strings.TrimSpace(rs.Query.ScoreMode))
		for i := 0; i < win; i++ {
			hits[i].RescoreWindowFlags[rIdx] = true
			hSchema := schemasByIndex[hits[i].Index]
			if hSchema == nil {
				hSchema = primarySchema
			}
			rScore, matched := s.evalHitRescoreQuery(hits[i], rs.Query.RescoreQuery, hSchema)
			weightedOrig := hits[i].Score * qWeight
			if !matched {
				hits[i].Score = weightedOrig
				continue
			}
			weightedRescore := rScore * rWeight
			switch mode {
			case "multiply":
				hits[i].Score = weightedOrig * weightedRescore
			case "avg":
				hits[i].Score = (weightedOrig + weightedRescore) / 2.0
			case "max":
				hits[i].Score = math.Max(weightedOrig, weightedRescore)
			case "min":
				hits[i].Score = math.Min(weightedOrig, weightedRescore)
			default: // "", "total"
				hits[i].Score = weightedOrig + weightedRescore
			}
		}
		for i := win; i < len(hits); i++ {
			hits[i].Score *= qWeight
		}
		windowSlice := hits[:win]
		sort.SliceStable(windowSlice, func(i, j int) bool {
			if len(effSorts) > 0 {
				sI := schemasByIndex[windowSlice[i].Index]
				if sI == nil {
					sI = primarySchema
				}
				sJ := schemasByIndex[windowSlice[j].Index]
				if sJ == nil {
					sJ = primarySchema
				}
				if cmp := compareHitRowsBySortWithSchemas(windowSlice[i], windowSlice[j], effSorts, sI, sJ); cmp != 0 {
					return cmp < 0
				}
			}
			if windowSlice[i].Score != windowSlice[j].Score {
				return windowSlice[i].Score > windowSlice[j].Score
			}
			return windowSlice[i].ID < windowSlice[j].ID
		})
	}
	return hits
}

func (s *Server) evalHitRescoreQuery(h HitRow, rq *esast.Query, hSchema *schema.IndexSchema) (float64, bool) {
	if rq == nil {
		return 0, false
	}
	var doc map[string]any
	src := h.EffectiveSource()
	if len(src) > 0 {
		dec := json.NewDecoder(bytes.NewReader(src))
		dec.UseNumber()
		_ = dec.Decode(&doc)
	}
	if doc == nil {
		doc = make(map[string]any)
	}
	doc["__meta_id"] = h.ID
	hSchema = resolveRuntimeEvalSchema(hSchema, doc, rq, src)
	shredBytes, err := schema.ShredDocument(hSchema, h.ID, 1, false, src)
	if err != nil {
		return 0, false
	}
	var row map[string]any
	rDec := json.NewDecoder(bytes.NewReader(shredBytes))
	rDec.UseNumber()
	if err := rDec.Decode(&row); err != nil {
		return 0, false
	}
	row["_doc"] = doc
	tr := transpiler.NewTranspiler(hSchema, s.effectiveTranspileOptsR61CRUD(nil))
	cq := tr.CompileQuery(rq, true, nil)
	if cq.WhereSQL != "" && cq.WhereSQL != "TRUE" && !evalWhereExpr(row, cq.WhereSQL) {
		return 0, false
	}
	if queryHasRuntimeScript(rq) && !evalQueryScriptFilterOnDocWithSchema(hSchema, doc, rq) {
		return 0, false
	}
	rScore := 1.0
	if cq.ScoreSQL != "" {
		rScore = evalNumericExpr(row, cq.ScoreSQL)
		if rScore == 0 && cq.ScoreSQL == "1.0" {
			rScore = 1.0
		}
	}
	if queryHasRuntimeScript(rq) || queryHasNestedScoring(rq) || (rq.FunctionScore != nil && rq.FunctionScore.Query == nil) {
		baseScore := rScore
		if rq.ScriptScore != nil && rq.ScriptScore.Query == nil {
			baseScore = h.Score
		} else if rq.FunctionScore != nil {
			if rq.FunctionScore.Query == nil {
				baseScore = h.Score
			} else {
				subCQ := tr.CompileQuery(rq.FunctionScore.Query, true, nil)
				if subCQ.ScoreSQL != "" {
					baseScore = evalNumericExpr(row, subCQ.ScoreSQL)
				} else {
					baseScore = 1.0
				}
			}
		}
		rScore = evalQueryScriptScoreOnDocWithSchema(hSchema, doc, rq, baseScore)
	}
	if rq.FunctionScore != nil && rq.FunctionScore.MinScore != nil && rScore < *rq.FunctionScore.MinScore {
		return 0, false
	}
	if rq.ScriptScore != nil && rq.ScriptScore.MinScore != nil && rScore < *rq.ScriptScore.MinScore {
		return 0, false
	}
	return rScore, true
}

func evalHitScriptFields(h HitRow, scriptFields map[string]any, idxSchema *schema.IndexSchema) map[string][]any {
	if len(scriptFields) == 0 {
		return nil
	}
	var doc map[string]any
	src := h.EffectiveSource()
	if len(src) > 0 {
		dec := json.NewDecoder(bytes.NewReader(src))
		dec.UseNumber()
		_ = dec.Decode(&doc)
	}
	if doc == nil {
		doc = make(map[string]any)
	}
	var fallbackTargets []string
	if idxSchema != nil && idxSchema.IndexName != "" {
		fallbackTargets = []string{idxSchema.IndexName}
	}
	if flsRules, flsTargets := resolveFLSRulesForHitsR70(nil, nil, []HitRow{h}, fallbackTargets); len(flsRules) > 0 {
		doc = redactDocMapForFLSR70(doc, h.Index, flsTargets, flsRules)
	}
	if h.ID != "" {
		doc["__meta_id"] = h.ID
	}
	if h.Index != "" {
		doc["__meta_index"] = h.Index
	}
	if h.Version > 0 {
		doc["__meta_version"] = h.Version
	} else {
		doc["__meta_version"] = int64(1)
	}
	if h.Schema != nil {
		idxSchema = h.Schema
	}
	out := make(map[string][]any, len(scriptFields))
	for fieldName, sfSpec := range scriptFields {
		srcStr, params := extractScriptSourceAndParams(sfSpec)
		if srcStr == "" {
			continue
		}
		docForField := doc
		if len(scriptFields) > 1 {
			docForField = deepCloneDocMap(doc)
			if docForField == nil {
				docForField = make(map[string]any)
			}
		}
		evalDoc := PrepareDocForRuntimeScriptRound61(idxSchema, docForField, resolveRuntimeScriptES8ModeR61Search(idxSchema, docForField))
		cp := make(map[string]any, len(params)+1)
		for k, v := range params {
			cp[k] = v
		}
		cp["_score"] = h.Score
		val, err := painless.Eval(evalDoc, srcStr, cp)
		if err != nil || val == nil {
			continue
		}
		if arr, ok := val.([]any); ok {
			out[fieldName] = arr
		} else {
			out[fieldName] = []any{val}
		}
	}
	return out
}

func roundHistFloatKeyR65(k float64) float64 {
	ak := math.Abs(k)
	switch {
	case ak < 1e3:
		return math.Round(k*1e12) / 1e12
	case ak < 1e9:
		return math.Round(k*1e6) / 1e6
	default:
		return math.Round(k)
	}
}

func isExactLargeHistIntR65(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, ".eE") {
		return false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return false
	}
	return math.Abs(f) >= 9007199254740992
}

func formatHistogramBucketKeyAnyR65(rawKey string, fallbackFloat float64, hist *esast.HistogramAggSpec, idxSchema *schema.IndexSchema) any {
	trim := strings.TrimSpace(rawKey)
	isUnsignedLong := false
	if hist != nil && idxSchema != nil && hist.Field != "" {
		if b := idxSchema.ResolveField(hist.Field); b.ESType == "unsigned_long" {
			isUnsignedLong = true
		}
	}
	if !strings.ContainsAny(trim, ".eE") && (isUnsignedLong || isExactLargeHistIntR65(trim)) {
		if u, err := strconv.ParseUint(trim, 10, 64); err == nil {
			if u > 9007199254740992 || (isUnsignedLong && hist != nil && hist.Interval >= 9007199254740992) {
				return u
			}
		} else if i, errI := strconv.ParseInt(trim, 10, 64); errI == nil && (i > 9007199254740992 || i < -9007199254740992) {
			return i
		}
	}
	return fallbackFloat
}

func collectIdsQueriesWithInnerHitsIncludingEmptyR66(q *esast.Query, out *[]*esast.IdsQuery) {
	if q == nil {
		return
	}
	if q.Ids != nil && (q.Ids.InnerHitsSpec != nil || len(q.Ids.ResolvedInnerHits) > 0) {
		*out = append(*out, q.Ids)
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.Bool.Must[i], out)
		}
		for i := range q.Bool.Should {
			collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.Bool.Should[i], out)
		}
		for i := range q.Bool.Filter {
			collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.Bool.Filter[i], out)
		}
	}
	if q.ConstantScore != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.ConstantScore.Filter, out)
	}
	if q.Boosting != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.Boosting.Positive, out)
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.DisMax.Queries[i], out)
		}
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(q.FunctionScore.Query, out)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(q.ScriptScore.Query, out)
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(q.Wrapper.Decoded, out)
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(q.Pinned.Organic, out)
	}
}

func evalMovingPercentilesFallbackR65(buckets []map[string]any, subName string, mp *esast.MovingPercentilesAggSpec) {
	evalMovingPercentilesFallbackWithTargetR65(buckets, subName, mp, nil)
}

func evalMovingPercentilesFallbackWithTargetR65(buckets []map[string]any, subName string, mp *esast.MovingPercentilesAggSpec, targetPct *esast.PercentilesAggSpec) {
	if mp == nil || len(buckets) == 0 {
		return
	}
	pathStr := mp.EffectivePath()
	baseAgg := firstBucketsPathSeg(pathStr)
	win := mp.EffectiveWindow()
	shift := mp.EffectiveShift()
	pcts := mp.EffectivePercents()
	targetHasExplicitPercents := len(pcts) > 0
	if !targetHasExplicitPercents && targetPct != nil && len(targetPct.Percents) > 0 {
		pcts = targetPct.EffectivePercents()
		targetHasExplicitPercents = true
	}
	insertZeros := strings.EqualFold(mp.GapPolicy, "insert_zeros")

	targetSawUnkeyed := false
	readTargetValues := func(rawTarget map[string]any) (map[string]float64, []float64) {
		if rawTarget == nil {
			return nil, nil
		}
		valsByKey := make(map[string]float64)
		var discovered []float64
		switch tv := rawTarget["values"].(type) {
		case map[string]any:
			for k, rawV := range tv {
				if rawV == nil {
					continue
				}
				if fv, okF := toFloat64(rawV); okF {
					valsByKey[k] = fv
					if pkF, okP := parseFiniteFloat(k); okP {
						valsByKey[formatPercentileKeyStringR61Search(pkF)] = fv
						discovered = append(discovered, pkF)
					}
				}
			}
		case []map[string]any:
			targetSawUnkeyed = true
			for _, item := range tv {
				kf, okK := toFloat64(item["key"])
				if !okK {
					continue
				}
				discovered = append(discovered, kf)
				if item["value"] != nil {
					if fv, okF := toFloat64(item["value"]); okF {
						valsByKey[formatPercentileKeyStringR61Search(kf)] = fv
					}
				}
			}
		case []any:
			targetSawUnkeyed = true
			for _, rawItem := range tv {
				item, okM := rawItem.(map[string]any)
				if !okM {
					continue
				}
				kf, okK := toFloat64(item["key"])
				if !okK {
					continue
				}
				discovered = append(discovered, kf)
				if item["value"] != nil {
					if fv, okF := toFloat64(item["value"]); okF {
						valsByKey[formatPercentileKeyStringR61Search(kf)] = fv
					}
				}
			}
		}
		if len(discovered) > 1 {
			sort.Float64s(discovered)
		}
		return valsByKey, discovered
	}

	if !targetHasExplicitPercents {
		for _, b := range buckets {
			if rawTarget, okT := b[baseAgg].(map[string]any); okT && rawTarget != nil {
				if _, disc := readTargetValues(rawTarget); len(disc) > 0 {
					pcts = disc
					break
				}
			}
		}
		if len(pcts) == 0 {
			pcts = mp.EffectivePercents()
		}
	}

	type pctSample struct {
		valid bool
		vals  map[string]float64
	}
	var history []pctSample
	for _, b := range buckets {
		rawTarget, okTarget := b[baseAgg].(map[string]any)
		var valuesMap map[string]float64
		if okTarget && rawTarget != nil {
			valuesMap, _ = readTargetValues(rawTarget)
		}
		sampleVals := make(map[string]float64, len(pcts))
		hasValid := false
		for _, p := range pcts {
			pk := formatPercentileKeyStringR61Search(p)
			if v, okV := valuesMap[pk]; okV {
				sampleVals[pk] = v
				hasValid = true
				continue
			}
			if insertZeros {
				sampleVals[pk] = 0
				hasValid = true
			}
		}
		if !hasValid && !insertZeros {
			continue
		}
		history = append(history, pctSample{valid: true, vals: sampleVals})
		endIdx := len(history) - 2 + shift
		if endIdx >= len(history) {
			endIdx = len(history) - 1
		}
		if endIdx < 0 {
			continue
		}
		start := 0
		if endIdx+1 > win {
			start = endIdx + 1 - win
		}
		keyed := true
		if mp.Keyed != nil {
			keyed = *mp.Keyed
		} else if targetPct != nil && targetPct.Keyed != nil {
			keyed = *targetPct.Keyed
		} else if targetSawUnkeyed {
			keyed = false
		}
		if !keyed {
			arr := make([]map[string]any, 0, len(pcts))
			for _, p := range pcts {
				pk := formatPercentileKeyStringR61Search(p)
				var sum float64
				var cnt int
				for idx := start; idx <= endIdx; idx++ {
					if v, ok := history[idx].vals[pk]; ok {
						sum += v
						cnt++
					}
				}
				var valAny any
				if cnt > 0 {
					valAny = sum / float64(cnt)
				}
				entry := map[string]any{"key": p, "value": valAny}
				if mp.Format != "" && valAny != nil {
					if fv, okF := toFloat64(valAny); okF {
						entry["value_as_string"] = formatNumericWithDecimalPatternR61Search(fv, mp.Format)
					}
				}
				arr = append(arr, entry)
			}
			b[subName] = map[string]any{"values": arr}
			continue
		}
		outValues := make(map[string]any, len(pcts))
		for _, p := range pcts {
			pk := formatPercentileKeyStringR61Search(p)
			var sum float64
			var cnt int
			for idx := start; idx <= endIdx; idx++ {
				if v, ok := history[idx].vals[pk]; ok {
					sum += v
					cnt++
				}
			}
			if cnt > 0 {
				outValues[pk] = sum / float64(cnt)
			} else {
				outValues[pk] = nil
			}
		}
		if mp.Format != "" {
			strMap := make(map[string]any, len(outValues))
			for k, v := range outValues {
				if fv, okF := toFloat64(v); okF {
					strMap[k] = formatNumericWithDecimalPatternR61Search(fv, mp.Format)
				} else {
					strMap[k] = nil
				}
			}
			b[subName] = map[string]any{"values": outValues, "values_as_string": strMap}
		} else {
			b[subName] = map[string]any{"values": outValues}
		}
	}
}

func aggsHaveTopMetricsR65(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.TopMetrics != nil {
			return true
		}
		if len(spec.SubAggs()) > 0 && aggsHaveTopMetricsR65(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func aggsHaveCumulativeCardinalityR65(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.IsCumulativeCardinality() {
			return true
		}
		if len(spec.SubAggs()) > 0 && aggsHaveCumulativeCardinalityR65(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func canonicalCumCardKeyR65(v any) string {
	switch tv := v.(type) {
	case string:
		return "s:" + tv
	case bool:
		if tv {
			return "b:1"
		}
		return "b:0"
	case json.Number:
		if f, err := tv.Float64(); err == nil {
			return fmt.Sprintf("n:%.15g", f)
		}
		return "s:" + tv.String()
	default:
		if f, ok := toFloat64(v); ok {
			return fmt.Sprintf("n:%.15g", f)
		}
		return "s:" + fmt.Sprintf("%v", v)
	}
}

func applyTrueCumulativeCardinalityWithHitsR65(
	aggs map[string]esast.AggSpec,
	aggsOut map[string]any,
	hits []HitRow,
	primarySchema *schema.IndexSchema,
) {
	if len(aggs) == 0 || len(aggsOut) == 0 || !aggsHaveCumulativeCardinalityR65(aggs) {
		return
	}
	runtimeDocs := make([]runtimeMatchedDoc, 0, len(hits))
	for _, h := range hits {
		var doc map[string]any
		src := h.EffectiveSource()
		if len(src) > 0 {
			dec := json.NewDecoder(bytes.NewReader(src))
			dec.UseNumber()
			_ = dec.Decode(&doc)
		}
		if doc == nil {
			doc = make(map[string]any)
		}
		doc["__meta_id"] = h.ID
		if h.Index != "" {
			doc["__meta_index"] = h.Index
		} else if primarySchema != nil && primarySchema.IndexName != "" {
			doc["__meta_index"] = primarySchema.IndexName
		}
		if h.Version > 0 {
			doc["__meta_version"] = h.Version
		} else {
			doc["__meta_version"] = int64(1)
		}
		effSchema := primarySchema
		if h.Schema != nil {
			effSchema = h.Schema
		}
		runtimeDocs = append(runtimeDocs, runtimeMatchedDoc{
			hit:        h,
			doc:        doc,
			rootDoc:    doc,
			rootSchema: effSchema,
		})
	}

	nowUTC := time.Now().UTC()
	var walk func(curAggs map[string]esast.AggSpec, curOut map[string]any, curDocs []runtimeMatchedDoc)
	walk = func(curAggs map[string]esast.AggSpec, curOut map[string]any, curDocs []runtimeMatchedDoc) {
		for aggName, spec := range curAggs {
			subAggs := spec.SubAggs()
			if len(subAggs) == 0 || !aggsHaveCumulativeCardinalityR65(subAggs) {
				continue
			}
			aggMap, ok := curOut[aggName].(map[string]any)
			if !ok || aggMap == nil {
				continue
			}
			rawBuckets, hasBuckets := aggMap["buckets"]
			if !hasBuckets {
				walk(subAggs, aggMap, curDocs)
				continue
			}
			var orderedBuckets []map[string]any
			switch bv := rawBuckets.(type) {
			case []map[string]any:
				orderedBuckets = bv
			case []any:
				for _, item := range bv {
					if m, okM := item.(map[string]any); okM {
						orderedBuckets = append(orderedBuckets, m)
					}
				}
			case map[string]any:
				keys := make([]string, 0, len(bv))
				for k := range bv {
					keys = append(keys, k)
				}
				sort.Slice(keys, func(i, j int) bool {
					fi, okI := parseFiniteFloat(keys[i])
					fj, okJ := parseFiniteFloat(keys[j])
					if okI && okJ {
						return fi < fj
					}
					if bi, okMI := bv[keys[i]].(map[string]any); okMI {
						if bj, okMJ := bv[keys[j]].(map[string]any); okMJ {
							ki, okKI := toFloat64(bi["key"])
							kj, okKJ := toFloat64(bj["key"])
							if okKI && okKJ {
								return ki < kj
							}
						}
					}
					return keys[i] < keys[j]
				})
				for _, k := range keys {
					if m, okM := bv[k].(map[string]any); okM {
						orderedBuckets = append(orderedBuckets, m)
					}
				}
			}
			if len(orderedBuckets) == 0 {
				continue
			}

			bucketDocsList := make([][]runtimeMatchedDoc, len(orderedBuckets))
			for i, b := range orderedBuckets {
				if spec.AutoDateHistogram != nil {
					adh := spec.AutoDateHistogram
					curMs, okCur := toFloat64(b["key"])
					if okCur {
						nextMs := math.Inf(1)
						if i+1 < len(orderedBuckets) {
							if nm, okN := toFloat64(orderedBuckets[i+1]["key"]); okN {
								nextMs = nm
							}
						} else if i > 0 {
							if pm, okP := toFloat64(orderedBuckets[i-1]["key"]); okP && curMs > pm {
								nextMs = curMs + (curMs - pm)
							}
						}
						var matched []runtimeMatchedDoc
						for _, md := range curDocs {
							tsList := extractDocDateMillisForBucket(primarySchema, md, adh.Field, adh.Missing, adh.Script, nowUTC)
							for _, ts := range tsList {
								if float64(ts) >= curMs && float64(ts) < nextMs {
									matched = append(matched, md)
									break
								}
							}
						}
						bucketDocsList[i] = matched
					}
				} else {
					var bKeyStr string
					if spec.DateHistogram != nil {
						if ms, okMS := toFloat64(b["key"]); okMS {
							bKeyStr = strconv.FormatInt(int64(ms), 10)
						}
					} else if rawK, okK := b["key"]; okK && rawK != nil {
						bKeyStr = fmt.Sprintf("%v", rawK)
					} else if rawKS, okKS := b["key_as_string"]; okKS && rawKS != nil {
						bKeyStr = fmt.Sprintf("%v", rawKS)
					}
					if bKeyStr != "" {
						bucketDocsList[i] = partitionDocsByParentBucket(primarySchema, curDocs, spec, bKeyStr)
					}
				}
			}

			subNames := make([]string, 0, len(subAggs))
			for sn := range subAggs {
				subNames = append(subNames, sn)
			}
			sort.Strings(subNames)
			for _, subName := range subNames {
				subSpec := subAggs[subName]
				if !subSpec.IsCumulativeCardinality() {
					continue
				}
				cumSpec := subSpec.EffectiveCumulativeCardinality()
				targetSeg := firstBucketsPathSeg(cumSpec.EffectivePath())
				targetAggSpec, existsTarget := subAggs[targetSeg]
				if !existsTarget || targetAggSpec.Cardinality == nil {
					continue
				}
				cardSpec := targetAggSpec.Cardinality
				seen := make(map[string]struct{})
				hasAny := false
				insertZeros := strings.EqualFold(cumSpec.GapPolicy, "insert_zeros")
				keepValues := strings.EqualFold(cumSpec.GapPolicy, "keep_values")
				for i, b := range orderedBuckets {
					dc, _ := toFloat64(b["doc_count"])
					bDocs := bucketDocsList[i]
					added := false
					for _, md := range bDocs {
						vals := extractDocRawValuesForMetric(md, &esast.MetricAggSpec{
							Field:   cardSpec.Field,
							Missing: cardSpec.Missing,
							Script:  cardSpec.Script,
						})
						for _, v := range vals {
							seen[canonicalCumCardKeyR65(v)] = struct{}{}
							added = true
						}
					}
					if int64(dc) == 0 && !added {
						if insertZeros {
							b[subName] = makePipelineMetricObj(float64(len(seen)), cumSpec.Format)
						} else if keepValues && hasAny {
							b[subName] = makePipelineMetricObj(float64(len(seen)), cumSpec.Format)
						} else {
							delete(b, subName)
						}
						continue
					}
					hasAny = true
					b[subName] = makePipelineMetricObj(float64(len(seen)), cumSpec.Format)
				}
			}
			for i, b := range orderedBuckets {
				walk(subAggs, b, bucketDocsList[i])
			}
		}
	}
	walk(aggs, aggsOut, runtimeDocs)
}

func aggsHaveChildrenOrParentR65(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.Children != nil || spec.Parent != nil {
			return true
		}
		if sub := spec.SubAggs(); len(sub) > 0 && aggsHaveChildrenOrParentR65(sub) {
			return true
		}
	}
	return false
}

func isNumericESTypeR65(esType string) bool {
	switch esType {
	case "byte", "short", "integer", "long", "unsigned_long", "float", "double", "half_float", "scaled_float":
		return true
	default:
		return false
	}
}

func isFloatESTypeR65(esType string) bool {
	switch esType {
	case "float", "double", "half_float", "scaled_float":
		return true
	default:
		return false
	}
}

func resolveMultiTermsFieldTypeR65(ts esast.MultiTermTermSpec, idxSchema *schema.IndexSchema, schemasByIndex map[string]*schema.IndexSchema) string {
	if vt := strings.ToLower(strings.TrimSpace(ts.ValueType)); vt != "" {
		return vt
	}
	seen := make(map[string]bool)
	addSchema := func(sc *schema.IndexSchema) {
		if sc == nil || ts.Field == "" {
			return
		}
		b := sc.ResolveField(ts.Field)
		if b.ESType != "" {
			seen[b.ESType] = true
		} else {
			switch b.DorisType {
			case schema.DorisLargeInt:
				seen["unsigned_long"] = true
			case schema.DorisBigInt, schema.DorisInt:
				seen["long"] = true
			case schema.DorisDouble:
				seen["double"] = true
			case schema.DorisBoolean:
				seen["boolean"] = true
			}
		}
	}
	addSchema(idxSchema)
	for _, sc := range schemasByIndex {
		addSchema(sc)
	}
	if len(seen) == 0 {
		return ""
	}
	if len(seen) == 1 {
		for k := range seen {
			return k
		}
	}
	hasNumeric := false
	hasFloat := false
	hasUnsigned := false
	hasSigned := false
	hasIP := false
	hasDate := false
	for k := range seen {
		if isNumericESTypeR65(k) {
			hasNumeric = true
			if isFloatESTypeR65(k) {
				hasFloat = true
			} else if k == "unsigned_long" {
				hasUnsigned = true
			} else {
				hasSigned = true
			}
		} else if k == "ip" {
			hasIP = true
		} else if k == "date" || k == "date_nanos" {
			hasDate = true
		}
	}
	if hasFloat || (hasUnsigned && hasSigned) {
		return "double"
	}
	if hasNumeric {
		if hasUnsigned && !hasSigned {
			return "unsigned_long"
		}
		return "long"
	}
	if hasIP {
		return "ip"
	}
	if hasDate {
		return "date"
	}
	for k := range seen {
		return k
	}
	return ""
}

func computeMultiTermsUnifiedTypesR65(mt *esast.MultiTermsAggSpec, schemasByIndex map[string]*schema.IndexSchema) (map[string]string, bool) {
	if mt == nil || len(mt.Terms) == 0 || len(schemasByIndex) <= 1 {
		return nil, false
	}
	unified := make(map[string]string, len(mt.Terms))
	hasConflict := false
	for _, ts := range mt.Terms {
		perIndex := make(map[string]bool)
		for _, sc := range schemasByIndex {
			if sc == nil {
				continue
			}
			b := sc.ResolveField(ts.Field)
			if b.ESType != "" {
				perIndex[b.ESType] = true
			}
		}
		if len(perIndex) > 1 {
			ut := resolveMultiTermsFieldTypeR65(ts, nil, schemasByIndex)
			if ut != "" {
				unified[ts.Field] = ut
				hasConflict = true
			}
		}
	}
	if !hasConflict {
		return nil, false
	}
	return unified, true
}

func recomputeMultiIndexMultiTermsR65(
	aggs map[string]esast.AggSpec,
	fetchedHits []HitRow,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
	aggRows []AggRow,
) []AggRow {
	if len(aggs) == 0 || len(schemasByIndex) <= 1 || len(fetchedHits) == 0 {
		return aggRows
	}
	byIndex := make(map[string][]HitRow)
	var idxOrder []string
	for _, h := range fetchedHits {
		idx := h.Index
		if _, ok := byIndex[idx]; !ok {
			idxOrder = append(idxOrder, idx)
		}
		byIndex[idx] = append(byIndex[idx], h)
	}
	for aggName, spec := range aggs {
		if spec.MultiTerms == nil {
			continue
		}
		unifiedTypes, hasConflict := computeMultiTermsUnifiedTypesR65(spec.MultiTerms, schemasByIndex)
		if !hasConflict {
			continue
		}
		filtered := make([]AggRow, 0, len(aggRows))
		for _, r := range aggRows {
			if r.AggName == aggName || strings.HasPrefix(r.AggName, aggName+".") {
				continue
			}
			filtered = append(filtered, r)
		}
		var shardRows []AggRow
		for _, idxName := range idxOrder {
			sc := schemasByIndex[idxName]
			if sc == nil {
				sc = primarySchema
			}
			docs := hitsToRuntimeMatchedDocs(byIndex[idxName], sc)
			emitRuntimeMultiTermsAggRowsWithOptionsR65(aggName, "", spec, docs, docs, &shardRows, sc, unifiedTypes)
		}
		merged := mergeMultiIndexAggRows(shardRows, 0, 0, map[string]esast.AggSpec{aggName: spec})
		for _, r := range merged {
			if r.AggName == "__meta_total" || r.AggName == "__meta_query_total" {
				continue
			}
			filtered = append(filtered, r)
		}
		aggRows = filtered
	}
	return aggRows
}

func runtimeJoinFieldHasChildR65(fb schema.FieldBinding, childType string) bool {
	if len(fb.Relations) == 0 {
		return true
	}
	for _, v := range fb.Relations {
		switch cv := v.(type) {
		case string:
			if cv == childType {
				return true
			}
		case []string:
			for _, s := range cv {
				if s == childType {
					return true
				}
			}
		case []any:
			for _, elem := range cv {
				if s, ok := elem.(string); ok && s == childType {
					return true
				}
			}
		}
	}
	return false
}

func runtimeJoinParentRolesR65(fb schema.FieldBinding, childType string) map[string]bool {
	roles := make(map[string]bool)
	for pName, v := range fb.Relations {
		switch cv := v.(type) {
		case string:
			if cv == childType {
				roles[pName] = true
			}
		case []string:
			for _, s := range cv {
				if s == childType {
					roles[pName] = true
					break
				}
			}
		case []any:
			for _, elem := range cv {
				if s, ok := elem.(string); ok && s == childType {
					roles[pName] = true
					break
				}
			}
		}
	}
	return roles
}

func extractRuntimeJoinNameParentR65(doc map[string]any, jf string) (string, string) {
	if doc == nil || jf == "" {
		return "", ""
	}
	vals := collectNestedOrArrayValsRound63(doc, strings.Split(jf, "."))
	for _, v := range vals {
		switch tv := v.(type) {
		case string:
			if tv != "" {
				return tv, ""
			}
		case map[string]any:
			name, _ := tv["name"].(string)
			parent := ""
			if pv, ok := tv["parent"]; ok && pv != nil {
				parent = fmt.Sprintf("%v", pv)
			}
			return name, parent
		}
	}
	return "", ""
}

func runtimeChildrenMatchedDocsR65(idxSchema *schema.IndexSchema, parentDocs, corpus []runtimeMatchedDoc, childType string) []runtimeMatchedDoc {
	if idxSchema == nil || childType == "" || len(parentDocs) == 0 || len(corpus) == 0 {
		return nil
	}
	var joinFields []string
	for fname, fb := range idxSchema.Fields {
		if fb.ESType == "join" && runtimeJoinFieldHasChildR65(fb, childType) {
			joinFields = append(joinFields, fname)
		}
	}
	if len(joinFields) == 0 {
		return nil
	}
	sort.Strings(joinFields)
	var out []runtimeMatchedDoc
	seen := make(map[string]bool)
	for _, jf := range joinFields {
		fb := idxSchema.Fields[jf]
		parentRoles := runtimeJoinParentRolesR65(fb, childType)
		parentIDs := make(map[string]bool, len(parentDocs))
		for _, pd := range parentDocs {
			id := pd.hit.ID
			if id == "" {
				id, _ = pd.doc["__meta_id"].(string)
			}
			if id == "" {
				continue
			}
			if len(parentRoles) > 0 {
				pName, _ := extractRuntimeJoinNameParentR65(pd.doc, jf)
				if !parentRoles[pName] {
					continue
				}
			}
			parentIDs[id] = true
		}
		if len(parentIDs) == 0 {
			continue
		}
		for _, cd := range corpus {
			cName, cParent := extractRuntimeJoinNameParentR65(cd.doc, jf)
			if cName == childType && cParent != "" && parentIDs[cParent] {
				key := cd.hit.Index + "\x00" + cd.hit.ID
				if cd.hit.ID == "" || !seen[key] {
					if cd.hit.ID != "" {
						seen[key] = true
					}
					out = append(out, cd)
				}
			}
		}
	}
	return out
}

func runtimeParentMatchedDocsR65(idxSchema *schema.IndexSchema, childDocs, corpus []runtimeMatchedDoc, childType string) []runtimeMatchedDoc {
	if idxSchema == nil || childType == "" || len(childDocs) == 0 || len(corpus) == 0 {
		return nil
	}
	var joinFields []string
	for fname, fb := range idxSchema.Fields {
		if fb.ESType == "join" && runtimeJoinFieldHasChildR65(fb, childType) {
			joinFields = append(joinFields, fname)
		}
	}
	if len(joinFields) == 0 {
		return nil
	}
	sort.Strings(joinFields)
	var out []runtimeMatchedDoc
	seen := make(map[string]bool)
	for _, jf := range joinFields {
		fb := idxSchema.Fields[jf]
		parentRoles := runtimeJoinParentRolesR65(fb, childType)
		parentIDs := make(map[string]bool)
		for _, cd := range childDocs {
			cName, cParent := extractRuntimeJoinNameParentR65(cd.doc, jf)
			if cName == childType && cParent != "" {
				parentIDs[cParent] = true
			}
		}
		if len(parentIDs) == 0 {
			continue
		}
		for _, pd := range corpus {
			id := pd.hit.ID
			if id == "" {
				id, _ = pd.doc["__meta_id"].(string)
			}
			if id == "" || !parentIDs[id] {
				continue
			}
			if len(parentRoles) > 0 {
				pName, _ := extractRuntimeJoinNameParentR65(pd.doc, jf)
				if !parentRoles[pName] {
					continue
				}
			}
			key := pd.hit.Index + "\x00" + id
			if !seen[key] {
				seen[key] = true
				out = append(out, pd)
			}
		}
	}
	return out
}

func parseExactNumberForMultiTermsR65(v any) (isNum bool, isU64 bool, u64 uint64, isI64 bool, i64 int64, f64 float64) {
	switch tv := v.(type) {
	case int:
		return true, false, 0, true, int64(tv), float64(tv)
	case int64:
		return true, false, 0, true, tv, float64(tv)
	case uint64:
		return true, true, tv, false, 0, float64(tv)
	case float64:
		return true, false, 0, false, 0, tv
	case float32:
		return true, false, 0, false, 0, float64(tv)
	case json.Number:
		s := tv.String()
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return true, false, 0, true, iv, float64(iv)
		}
		if uv, err := strconv.ParseUint(s, 10, 64); err == nil {
			return true, true, uv, false, 0, float64(uv)
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil {
			return true, false, 0, false, 0, fv
		}
	}
	return false, false, 0, false, 0, 0
}

func compareMultiTermsTupleElemR65(a, b any, fieldType string) int {
	if fieldType == "ip" {
		sa := strings.TrimSpace(fmt.Sprintf("%v", a))
		sb := strings.TrimSpace(fmt.Sprintf("%v", b))
		if ipa, errA := netip.ParseAddr(sa); errA == nil {
			if ipb, errB := netip.ParseAddr(sb); errB == nil {
				return ipa.Compare(ipb)
			}
		}
	}
	numA, uA, uvA, iA, ivA, fvA := parseExactNumberForMultiTermsR65(a)
	numB, uB, uvB, iB, ivB, fvB := parseExactNumberForMultiTermsR65(b)
	if numA && numB {
		if uA && uB {
			if uvA < uvB {
				return -1
			}
			if uvA > uvB {
				return 1
			}
			return 0
		}
		if iA && iB {
			if ivA < ivB {
				return -1
			}
			if ivA > ivB {
				return 1
			}
			return 0
		}
		if (uA && iB) || (iA && uB) {
			if uA && iB {
				if ivB < 0 || uvA > uint64(ivB) {
					return 1
				}
				if uvA < uint64(ivB) {
					return -1
				}
				return 0
			}
			if ivA < 0 || uint64(ivA) < uvB {
				return -1
			}
			if uint64(ivA) > uvB {
				return 1
			}
			return 0
		}
		if fvA < fvB {
			return -1
		}
		if fvA > fvB {
			return 1
		}
		return 0
	}
	return compareAny(a, b)
}

func compareMultiTermsTuplesWithTypesR65(ki, kj []any, si, sj string, termTypes []string) int {
	n := len(ki)
	if len(kj) < n {
		n = len(kj)
	}
	for idx := 0; idx < n; idx++ {
		ft := ""
		if idx < len(termTypes) {
			ft = termTypes[idx]
		}
		if c := compareMultiTermsTupleElemR65(ki[idx], kj[idx], ft); c != 0 {
			return c
		}
	}
	if len(ki) != len(kj) {
		if len(ki) < len(kj) {
			return -1
		}
		return 1
	}
	return strings.Compare(si, sj)
}

func sortMultiTermsBucketsR65(buckets []map[string]any, order any) []map[string]any {
	return sortMultiTermsBucketsWithSchemaR65(buckets, order, nil, nil, nil)
}

func sortMultiTermsBucketsWithSchemaR65(
	buckets []map[string]any,
	order any,
	mt *esast.MultiTermsAggSpec,
	idxSchema *schema.IndexSchema,
	schemasByIndex map[string]*schema.IndexSchema,
) []map[string]any {
	type mtSortSpec struct {
		target string
		desc   bool
	}
	var specs []mtSortSpec
	parseMap := func(m map[string]any) {
		for _, k := range sortedOrderMapKeys(m) {
			if dir := extractCompositeSourceOrder(m[k]); dir != "" {
				specs = append(specs, mtSortSpec{
					target: strings.TrimSpace(k),
					desc:   strings.EqualFold(strings.TrimSpace(dir), "desc"),
				})
			}
		}
	}
	switch ov := order.(type) {
	case map[string]any:
		parseMap(ov)
	case []map[string]any:
		for _, m := range ov {
			parseMap(m)
		}
	case []any:
		for _, item := range ov {
			if m, ok := item.(map[string]any); ok {
				parseMap(m)
			}
		}
	}
	if len(specs) == 0 || len(buckets) <= 1 {
		return buckets
	}
	var termTypes []string
	if mt != nil && len(mt.Terms) > 0 {
		termTypes = make([]string, len(mt.Terms))
		for i, ts := range mt.Terms {
			termTypes[i] = resolveMultiTermsFieldTypeR65(ts, idxSchema, schemasByIndex)
		}
	}
	cmpKeyTuples := func(bi, bj map[string]any) int {
		ki, _ := bi["key"].([]any)
		kj, _ := bj["key"].([]any)
		si, _ := bi["key_as_string"].(string)
		sj, _ := bj["key_as_string"].(string)
		return compareMultiTermsTuplesWithTypesR65(ki, kj, si, sj, termTypes)
	}
	sort.SliceStable(buckets, func(i, j int) bool {
		for _, sp := range specs {
			switch sp.target {
			case "_key", "_term", "key":
				if c := cmpKeyTuples(buckets[i], buckets[j]); c != 0 {
					if sp.desc {
						return c > 0
					}
					return c < 0
				}
			case "_count", "doc_count":
				vi, okI := toFloat64(buckets[i]["doc_count"])
				vj, okJ := toFloat64(buckets[j]["doc_count"])
				if okI != okJ {
					return okI
				}
				if vi != vj {
					if sp.desc {
						return vi > vj
					}
					return vi < vj
				}
			default:
				vi, okI := extractBucketMetricByPath(buckets[i], sp.target)
				vj, okJ := extractBucketMetricByPath(buckets[j], sp.target)
				if !okI && !okJ {
					continue
				}
				if !okI {
					return false
				}
				if !okJ {
					return true
				}
				if vi != vj {
					if sp.desc {
						return vi > vj
					}
					return vi < vj
				}
			}
		}
		return cmpKeyTuples(buckets[i], buckets[j]) < 0
	})
	return buckets
}

func parseAnyDateValueMillisR65(v any, fmtHint string) (int64, bool) {
	switch tv := v.(type) {
	case int64:
		return tv, true
	case uint64:
		if tv <= math.MaxInt64 {
			return int64(tv), true // #nosec G115 -- bounds-checked against math.MaxInt64
		}
		return 0, false
	case int:
		return int64(tv), true
	case float64:
		if !math.IsNaN(tv) && !math.IsInf(tv, 0) {
			return int64(tv), true
		}
	case json.Number:
		if iv, err := tv.Int64(); err == nil {
			return iv, true
		}
		if fv, err := tv.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return int64(fv), true
		}
	case string:
		trim := strings.TrimSpace(tv)
		if trim == "" {
			return 0, false
		}
		nowUTC := time.Now().UTC()
		if fmtHint != "" {
			if ms, ok := schema.ParseESDateWithFormatToEpochMillis(trim, fmtHint, nowUTC); ok {
				return ms, true
			}
		}
		if ms, ok := schema.ParseESDateToEpochMillis(trim, nowUTC); ok {
			return ms, true
		}
	}
	return 0, false
}

func resolveTermsOrderTargetSubAggWithNameR65(subAggs map[string]esast.AggSpec, rawField string) (aggName string, subSpec esast.AggSpec, prop string, isTopMetrics bool, ok bool) {
	segs := normalizeBucketsPath(rawField)
	if len(segs) == 0 || len(subAggs) == 0 {
		return "", esast.AggSpec{}, "", false, false
	}
	currMap := subAggs
	for i := 0; i < len(segs); i++ {
		if len(currMap) == 0 {
			return "", esast.AggSpec{}, "", false, false
		}
		seg := segs[i]
		targetSpec, exists := currMap[seg]
		if !exists {
			if greedyKey, greedySpec, newIdx, okG := resolveGreedyAggInMapR63(currMap, segs, i); okG {
				seg = greedyKey
				targetSpec = greedySpec
				i = newIdx
				exists = true
			}
		}
		if !exists {
			return "", esast.AggSpec{}, "", false, false
		}
		if targetSpec.TopMetrics != nil {
			remProp := strings.Join(segs[i+1:], ".")
			remProp = strings.TrimPrefix(remProp, "metrics.")
			return seg, targetSpec, remProp, true, true
		}
		isSingleWrapper := targetSpec.Filter != nil || targetSpec.Global != nil || targetSpec.Nested != nil ||
			targetSpec.ReverseNested != nil || targetSpec.EffectiveSampler() != nil || targetSpec.RandomSampler != nil ||
			targetSpec.Children != nil || targetSpec.Parent != nil || targetSpec.Missing != nil
		if isSingleWrapper {
			currMap = targetSpec.SubAggs()
			continue
		}
		if isKeyedBucketAggSpec(targetSpec) {
			if i+1 < len(segs) {
				if _, isDirectSub := targetSpec.SubAggs()[segs[i+1]]; !isDirectSub {
					i++
				}
			}
			currMap = targetSpec.SubAggs()
			continue
		}
		return seg, targetSpec, strings.Join(segs[i+1:], "."), false, true
	}
	return "", esast.AggSpec{}, "", false, false
}

func resolveTermsOrderTargetSubAggR65(subAggs map[string]esast.AggSpec, rawField string) (subSpec esast.AggSpec, prop string, isTopMetrics bool, ok bool) {
	_, subSpec, prop, isTopMetrics, ok = resolveTermsOrderTargetSubAggWithNameR65(subAggs, rawField)
	return subSpec, prop, isTopMetrics, ok
}

func topMetricsHasMetricFieldR65(tm *esast.TopMetricsAggSpec, metricProp string) bool {
	if tm == nil {
		return false
	}
	prop := strings.TrimPrefix(strings.TrimSpace(metricProp), "metrics.")
	if prop == "" {
		return false
	}
	for _, mf := range tm.EffectiveMetricFields() {
		if mf == prop {
			return true
		}
	}
	return false
}

func extractBucketAnyValueBySegsR65(b map[string]any, segs []string) (any, bool) {
	if b == nil || len(segs) == 0 {
		return nil, false
	}
	matchedIdx := -1
	var matchedVal any
	for end := len(segs); end >= 1; end-- {
		cand := strings.Join(segs[:end], ".")
		if v, exists := b[cand]; exists {
			matchedIdx = end
			matchedVal = v
			break
		}
	}
	if matchedIdx >= 1 {
		rem := segs[matchedIdx:]
		if subMap, ok := matchedVal.(map[string]any); ok {
			if rawTop, hasTop := subMap["top"]; hasTop {
				var firstTop map[string]any
				switch ts := rawTop.(type) {
				case []map[string]any:
					if len(ts) > 0 {
						firstTop = ts[0]
					}
				case []any:
					if len(ts) > 0 {
						firstTop, _ = ts[0].(map[string]any)
					}
				}
				if firstTop == nil {
					return nil, false
				}
				metricsMap, _ := firstTop["metrics"].(map[string]any)
				if metricsMap == nil || len(rem) == 0 {
					return nil, false
				}
				remProp := strings.TrimPrefix(strings.Join(rem, "."), "metrics.")
				if mv, okMV := metricsMap[remProp]; okMV && mv != nil {
					return mv, true
				}
				if mv, okMV := lookupRawPathValueRound61(metricsMap, strings.Split(remProp, ".")); okMV && mv != nil {
					return mv, true
				}
				return nil, false
			}
			if rawB, hasB := subMap["buckets"]; hasB && len(rem) >= 2 {
				if bm, okBM := rawB.(map[string]any); okBM {
					if keyB, okKB := bm[rem[0]].(map[string]any); okKB {
						if av, okAV := extractBucketAnyValueBySegsR65(keyB, rem[1:]); okAV {
							return av, true
						}
					}
				}
			}
			if len(rem) > 0 {
				if av, okAV := extractBucketAnyValueBySegsR65(subMap, rem); okAV {
					return av, true
				}
			}
		}
	}
	if fv, okF := extractBucketMetricBySegs(b, segs); okF {
		return fv, true
	}
	return nil, false
}

func compareTermsAnyOrderValR65(a, b any) int {
	if fa, okA := toFloat64(a); okA {
		if fb, okB := toFloat64(b); okB {
			if fa < fb {
				return -1
			}
			if fa > fb {
				return 1
			}
			return 0
		}
	}
	sa := fmt.Sprint(a)
	sb := fmt.Sprint(b)
	return strings.Compare(sa, sb)
}

func extractTopMetricsNumericMetricR65(subMap map[string]any, tail []string) (float64, bool) {
	if subMap == nil || len(tail) == 0 {
		return 0, false
	}
	rawTop, hasTop := subMap["top"]
	if !hasTop {
		return 0, false
	}
	var firstTop map[string]any
	switch ts := rawTop.(type) {
	case []map[string]any:
		if len(ts) > 0 {
			firstTop = ts[0]
		}
	case []any:
		if len(ts) > 0 {
			firstTop, _ = ts[0].(map[string]any)
		}
	}
	if firstTop == nil {
		return 0, false
	}
	metricsMap, _ := firstTop["metrics"].(map[string]any)
	if metricsMap == nil {
		return 0, false
	}
	remProp := strings.TrimPrefix(strings.Join(tail, "."), "metrics.")
	if mv, okMV := metricsMap[remProp]; okMV && mv != nil {
		return toFloat64(mv)
	}
	if mv, okMV := lookupRawPathValueRound61(metricsMap, strings.Split(remProp, ".")); okMV && mv != nil {
		return toFloat64(mv)
	}
	return 0, false
}

func validateTermsOrderPathsR65(s *Server, aggs map[string]esast.AggSpec) (string, string, bool) {
	if len(aggs) == 0 {
		return "", "", false
	}
	rewriteToFilter := true
	if s != nil {
		s.mu.RLock()
		if v, exists := s.clusterTransientSettings["search.aggs.rewrite_to_filter_by_filter"]; exists && v != nil {
			if b, okB := v.(bool); okB {
				rewriteToFilter = b
			} else if sv, okS := v.(string); okS {
				rewriteToFilter = !strings.EqualFold(strings.TrimSpace(sv), "false")
			}
		} else if v, exists := s.clusterPersistentSettings["search.aggs.rewrite_to_filter_by_filter"]; exists && v != nil {
			if b, okB := v.(bool); okB {
				rewriteToFilter = b
			} else if sv, okS := v.(string); okS {
				rewriteToFilter = !strings.EqualFold(strings.TrimSpace(sv), "false")
			}
		}
		s.mu.RUnlock()
	}

	var walk func(m map[string]esast.AggSpec) (string, string, bool)
	walk = func(m map[string]esast.AggSpec) (string, string, bool) {
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			spec := m[name]
			if spec.Terms != nil && spec.Terms.Order != nil && len(spec.SubAggs()) > 0 {
				checkKey := func(orderKey string) (string, string, bool) {
					trimKey := strings.TrimSpace(orderKey)
					if trimKey == "" || trimKey == "_count" || trimKey == "_key" || trimKey == "_term" {
						return "", "", false
					}
					tmName, tmSpec, prop, isTM, ok := resolveTermsOrderTargetSubAggWithNameR65(spec.SubAggs(), trimKey)
					if ok && isTM && !topMetricsHasMetricFieldR65(tmSpec.TopMetrics, prop) {
						if !rewriteToFilter {
							return "action_request_validation_exception",
								fmt.Sprintf("Invalid aggregation order path [%s]. Unknown metric name [%s] on multi-value metrics aggregation [%s]", trimKey, prop, tmName),
								true
						}
						return "illegal_argument_exception",
							fmt.Sprintf("Invalid aggregation order path [%s]. unknown metric [%s]", trimKey, prop),
							true
					}
					return "", "", false
				}
				switch ov := spec.Terms.Order.(type) {
				case map[string]any:
					for _, k := range sortedOrderMapKeys(ov) {
						if et, er, has := checkKey(k); has {
							return et, er, true
						}
					}
				case []map[string]any:
					for _, om := range ov {
						for _, k := range sortedOrderMapKeys(om) {
							if et, er, has := checkKey(k); has {
								return et, er, true
							}
						}
					}
				case []any:
					for _, item := range ov {
						if om, okM := item.(map[string]any); okM {
							for _, k := range sortedOrderMapKeys(om) {
								if et, er, has := checkKey(k); has {
									return et, er, true
								}
							}
						}
					}
				}
			}
			if sub := spec.SubAggs(); len(sub) > 0 {
				if et, er, has := walk(sub); has {
					return et, er, true
				}
			}
		}
		return "", "", false
	}
	return walk(aggs)
}

func unboundNullParamInBucketScriptR65(src string, p map[string]any) bool {
	if src == "" {
		return false
	}
	isIdentStart := func(ch byte) bool {
		return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
	}
	isIdentChar := func(ch byte) bool {
		return isIdentStart(ch) || (ch >= '0' && ch <= '9')
	}
	isNullComparisonAround := func(startIdx, endIdx int) bool {
		right := strings.TrimSpace(src[endIdx:])
		if strings.HasPrefix(right, "== null") || strings.HasPrefix(right, "!= null") ||
			strings.HasPrefix(right, "==null") || strings.HasPrefix(right, "!=null") {
			return true
		}
		left := strings.TrimSpace(src[:startIdx])
		if strings.HasSuffix(left, "null ==") || strings.HasSuffix(left, "null !=") ||
			strings.HasSuffix(left, "null==") || strings.HasSuffix(left, "null!=") {
			return true
		}
		return false
	}
	for i := 0; i < len(src); i++ {
		if strings.HasPrefix(src[i:], "params.") {
			if i > 0 && isIdentChar(src[i-1]) {
				continue
			}
			j := i + len("params.")
			kStart := j
			for j < len(src) && isIdentChar(src[j]) {
				j++
			}
			if j > kStart {
				key := src[kStart:j]
				if key != "_source" {
					val, exists := p[key]
					if !exists || val == nil {
						if !isNullComparisonAround(i, j) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func validateTopHitsAndPipelineScriptErrorsR65(
	aggs map[string]esast.AggSpec,
	allAggRows []AggRow,
	aggsOut map[string]any,
	docLookup func(string) *HitRow,
) error {
	if len(aggs) == 0 || len(aggsOut) == 0 {
		return nil
	}
	rowsByAgg := make(map[string][]AggRow)
	for _, r := range allAggRows {
		rowsByAgg[r.AggName] = append(rowsByAgg[r.AggName], r)
	}
	aggHasBucketRows := func(fullPath string) bool {
		for _, r := range rowsByAgg[fullPath] {
			if !strings.HasPrefix(r.BucketKey, "__agg_") {
				return true
			}
		}
		return false
	}
	decodeSourceMap := func(raw any) map[string]any {
		switch sv := raw.(type) {
		case map[string]any:
			return sv
		case json.RawMessage:
			var m map[string]any
			dec := json.NewDecoder(bytes.NewReader(sv))
			dec.UseNumber()
			_ = dec.Decode(&m)
			return m
		case []byte:
			var m map[string]any
			dec := json.NewDecoder(bytes.NewReader(sv))
			dec.UseNumber()
			_ = dec.Decode(&m)
			return m
		}
		return nil
	}
	checkHitHasSourcePath := func(hitMap map[string]any, thName, bpVal string) error {
		segs := normalizeBucketsPath(bpVal)
		if len(segs) < 2 || segs[0] != thName {
			return nil
		}
		tail := segs[1:]
		var fieldSegs []string
		var rawField string
		if len(tail) == 1 && strings.HasPrefix(tail[0], "_source.") {
			rawField = strings.TrimPrefix(tail[0], "_source.")
			fieldSegs = strings.Split(rawField, ".")
		} else if len(tail) >= 2 && tail[0] == "_source" {
			rawField = strings.Join(tail[1:], ".")
			fieldSegs = tail[1:]
		} else {
			return nil
		}
		srcMap := decodeSourceMap(hitMap["_source"])
		if srcMap == nil {
			return fmt.Errorf("illegal_argument_exception: path not supported for [%s]: [_source.%s].", thName, rawField) //nolint:staticcheck // Exact Elasticsearch error message
		}
		val, found := lookupRawPathValueRound61(srcMap, fieldSegs)
		if !found || val == nil {
			return fmt.Errorf("illegal_argument_exception: path not supported for [%s]: [_source.%s].", thName, rawField) //nolint:staticcheck // Exact Elasticsearch error message
		}
		return nil
	}
	validateTopHitsBucket := func(b map[string]any, subAggs map[string]esast.AggSpec, bucketsPath map[string]string) error {
		for _, bpVal := range bucketsPath {
			segs := normalizeBucketsPath(bpVal)
			if len(segs) < 2 {
				continue
			}
			thName := segs[0]
			thSpec, okTH := subAggs[thName]
			if !okTH || thSpec.TopHits == nil {
				continue
			}
			thObj, okObj := b[thName].(map[string]any)
			if !okObj {
				continue
			}
			hitsEnv, _ := thObj["hits"].(map[string]any)
			if hitsEnv == nil {
				continue
			}
			var firstHit map[string]any
			switch hs := hitsEnv["hits"].(type) {
			case []map[string]any:
				if len(hs) > 0 {
					firstHit = hs[0]
				}
			case []any:
				if len(hs) > 0 {
					firstHit, _ = hs[0].(map[string]any)
				}
			}
			if firstHit == nil {
				continue
			}
			if err := checkHitHasSourcePath(firstHit, thName, bpVal); err != nil {
				return err
			}
		}
		return nil
	}
	validatePrunedTopHitsFromRows := func(fullParentPath string, subAggs map[string]esast.AggSpec, bucketsPath map[string]string) error {
		for _, bpVal := range bucketsPath {
			segs := normalizeBucketsPath(bpVal)
			if len(segs) < 2 {
				continue
			}
			thName := segs[0]
			thSpec, okTH := subAggs[thName]
			if !okTH || thSpec.TopHits == nil {
				continue
			}
			thRows := rowsByAgg[fullParentPath+"."+thName]
			if len(thRows) == 0 {
				continue
			}
			grouped := make(map[string][]AggRow)
			for _, r := range thRows {
				if strings.HasPrefix(r.BucketKey, "__agg_") {
					continue
				}
				pKey := ""
				cp := r
				if sep := strings.LastIndex(r.BucketKey, "\x1f"); sep >= 0 {
					pKey = r.BucketKey[:sep]
					cp.BucketKey = r.BucketKey[sep+1:]
				}
				grouped[pKey] = append(grouped[pKey], cp)
			}
			for _, grpRows := range grouped {
				thList := buildTopHitsList("", grpRows, thSpec.TopHits, docLookup)
				if len(thList) == 0 {
					continue
				}
				if err := checkHitHasSourcePath(thList[0], thName, bpVal); err != nil {
					return err
				}
			}
		}
		return nil
	}
	validateScriptSpecOnBuckets := func(fullParentPath string, buckets []map[string]any, subAggs map[string]esast.AggSpec, spec esast.AggSpec) error {
		var pSpec *esast.BucketSelectorAggSpec
		isSelector := false
		if spec.BucketScript != nil {
			pSpec = spec.BucketScript
		} else if spec.BucketSelector != nil {
			pSpec = spec.BucketSelector
			isSelector = true
		} else {
			return nil
		}
		if err := validatePrunedTopHitsFromRows(fullParentPath, subAggs, pSpec.BucketsPath); err != nil {
			return err
		}
		src, scriptParams := extractScriptSourceAndParams(pSpec.Script)
		if src == "" {
			return nil
		}
		insertZeros := strings.EqualFold(pSpec.GapPolicy, "insert_zeros")
		keepValues := strings.EqualFold(pSpec.GapPolicy, "keep_values")
		if len(buckets) == 0 {
			if isSelector && aggHasBucketRows(fullParentPath) {
				dummyParams := make(map[string]any, len(pSpec.BucketsPath)+len(scriptParams))
				for k, v := range scriptParams {
					bindNestedPainlessParam(dummyParams, k, v)
				}
				for k := range pSpec.BucketsPath {
					bindNestedPainlessParam(dummyParams, k, 0.0)
				}
				if unboundNullParamInBucketScriptR65(src, dummyParams) {
					return fmt.Errorf("script_exception: NullPointerException: cannot access null property")
				}
				if _, err := painless.EvalFilter(map[string]any{}, src, dummyParams); err != nil {
					return fmt.Errorf("script_exception: %w", err)
				}
			}
			return nil
		}
		for _, b := range buckets {
			if err := validateTopHitsBucket(b, subAggs, pSpec.BucketsPath); err != nil {
				return err
			}
			painlessParams := make(map[string]any, len(pSpec.BucketsPath)+len(scriptParams))
			for k, v := range scriptParams {
				bindNestedPainlessParam(painlessParams, k, v)
			}
			hasSkippedGap := false
			for k, bpVal := range pSpec.BucketsPath {
				if val, ok := extractBucketMetricByPath(b, bpVal); ok {
					bindNestedPainlessParam(painlessParams, k, val)
					continue
				}
				if mVal, okMap := extractBucketMetricMapByPath(b, bpVal); okMap {
					bindNestedPainlessParam(painlessParams, k, mVal)
					continue
				}
				if insertZeros {
					bindNestedPainlessParam(painlessParams, k, 0.0)
				} else if keepValues {
					bindNestedPainlessParam(painlessParams, k, nil)
				} else {
					hasSkippedGap = true
					break
				}
			}
			if hasSkippedGap {
				continue
			}
			if unboundNullParamInBucketScriptR65(src, painlessParams) {
				return fmt.Errorf("script_exception: NullPointerException: cannot access null property")
			}
			if isSelector {
				if _, err := painless.EvalFilter(map[string]any{}, src, painlessParams); err != nil {
					return fmt.Errorf("script_exception: %w", err)
				}
			} else if !strings.ContainsAny(src, ";{}") && !strings.Contains(src, "def ") && !strings.Contains(src, "if ") && !strings.Contains(src, "if(") {
				// Arithmetic expressions may use painless.Eval or evalBucketArithmeticExprDepth.
				if _, err := painless.Eval(map[string]any{}, src, painlessParams); err != nil {
					return fmt.Errorf("script_exception: %w", err)
				}
			} else {
				if _, err := painless.Eval(map[string]any{}, src, painlessParams); err != nil {
					return fmt.Errorf("script_exception: %w", err)
				}
			}
		}
		return nil
	}

	var walk func(prefix string, currAggs map[string]esast.AggSpec, currOut map[string]any) error
	walk = func(prefix string, currAggs map[string]esast.AggSpec, currOut map[string]any) error {
		for aggName, spec := range currAggs {
			subAggs := spec.SubAggs()
			if len(subAggs) == 0 {
				continue
			}
			subMap, ok := currOut[aggName].(map[string]any)
			if !ok {
				continue
			}
			fullPath := aggName
			if prefix != "" {
				fullPath = prefix + "." + aggName
			}
			switch rawB := subMap["buckets"].(type) {
			case []map[string]any:
				for _, ss := range subAggs {
					if err := validateScriptSpecOnBuckets(fullPath, rawB, subAggs, ss); err != nil {
						return err
					}
				}
				for _, b := range rawB {
					if err := walk(fullPath, subAggs, b); err != nil {
						return err
					}
				}
			case []any:
				conv := make([]map[string]any, 0, len(rawB))
				for _, item := range rawB {
					if m, okM := item.(map[string]any); okM {
						conv = append(conv, m)
					}
				}
				for _, ss := range subAggs {
					if err := validateScriptSpecOnBuckets(fullPath, conv, subAggs, ss); err != nil {
						return err
					}
				}
				for _, m := range conv {
					if err := walk(fullPath, subAggs, m); err != nil {
						return err
					}
				}
			case map[string]any:
				for _, item := range rawB {
					if m, okM := item.(map[string]any); okM {
						if err := walk(fullPath, subAggs, m); err != nil {
							return err
						}
					}
				}
			default:
				if err := walk(fullPath, subAggs, subMap); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk("", aggs, aggsOut)
}

func aggsHaveRuntimeEvalR65(aggs map[string]esast.AggSpec) bool {
	return aggsHaveRuntimeScript(aggs) ||
		aggsHaveStringStatsR65(aggs) ||
		aggsHaveSignificantTextR63(aggs) ||
		aggsHaveHDRPercentilesRound60(aggs) ||
		aggsHaveCategorizeOrFISR71(aggs) ||
		aggsHavePValueSignificantTermsR71(aggs)
}

func emitRuntimeHistogramFieldHDRRawRowsR65(
	fullKey string,
	parentBucketKey string,
	pSpec *esast.PercentilesAggSpec,
	docs []runtimeMatchedDoc,
	aggRows []AggRow,
) []AggRow {
	if pSpec == nil {
		return aggRows
	}
	rawKey := transpiler.RawValuesAggPrefix + fullKey
	kept := make([]AggRow, 0, len(aggRows))
	for _, r := range aggRows {
		if r.AggName == rawKey && (parentBucketKey == "" || r.BucketKey == parentBucketKey || strings.HasPrefix(r.BucketKey, parentBucketKey+"\x1f") || strings.HasPrefix(r.BucketKey, parentBucketKey+"\x00")) {
			continue
		}
		kept = append(kept, r)
	}
	mSpec := &esast.MetricAggSpec{
		Field:   pSpec.Field,
		Missing: pSpec.Missing,
		Script:  pSpec.Script,
	}
	const maxTotalHDRSamplesR66 = 1000000
	var vals []float64
	for _, d := range docs {
		rem := maxTotalHDRSamplesR66 - len(vals)
		if rem <= 0 {
			break
		}
		docVals := extractDocNumericValuesForMetric(d, mSpec)
		if len(docVals) > rem {
			docVals = docVals[:rem]
		}
		vals = append(vals, docVals...)
		if len(vals) >= maxTotalHDRSamplesR66 {
			break
		}
	}
	if len(vals) == 0 {
		return kept
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = strconv.FormatFloat(v, 'g', -1, 64)
	}
	bKey := "_vals:" + strings.Join(parts, ",")
	if parentBucketKey != "" {
		bKey = parentBucketKey + "\x1f" + bKey
	}
	kept = append(kept, AggRow{
		AggName:   rawKey,
		BucketKey: bKey,
		DocCount:  int64(len(vals)),
	})
	return kept
}

func resolveDateHistogramWithSchemaFormatR65(dh *esast.DateHistogramAggSpec, idxSchema *schema.IndexSchema, docLookup func(string) *HitRow) *esast.DateHistogramAggSpec {
	if dh == nil || dh.Format != "" || dh.Field == "" {
		return dh
	}
	b := resolveFieldAcrossDocLookupAndSchemaR65(dh.Field, idxSchema, docLookup)
	if b.Format == "" {
		return dh
	}
	firstFmt := strings.TrimSpace(strings.Split(b.Format, "||")[0])
	if firstFmt == "" || firstFmt == "strict_date_optional_time" || firstFmt == "date_optional_time" || firstFmt == "epoch_millis" || firstFmt == "epoch_second" {
		return dh
	}
	cp := *dh
	cp.Format = firstFmt
	return &cp
}

func extractRawHistBoundsFromBodyR65(rawBody []byte) map[string]transpiler.RawHistParamStrings {
	if len(bytes.TrimSpace(rawBody)) == 0 {
		return nil
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		return nil
	}
	out := make(map[string]transpiler.RawHistParamStrings)
	var walk func(prefix string, aggs map[string]any)
	walk = func(prefix string, aggs map[string]any) {
		for name, rawSpec := range aggs {
			specMap, ok := rawSpec.(map[string]any)
			if !ok {
				continue
			}
			fullKey := name
			if prefix != "" {
				fullKey = prefix + "." + name
			}
			if histMap, okH := specMap["histogram"].(map[string]any); okH {
				var p transpiler.RawHistParamStrings
				if jn, okI := histMap["interval"].(json.Number); okI {
					p.Interval = jn.String()
				}
				if jn, okO := histMap["offset"].(json.Number); okO {
					p.Offset = jn.String()
				}
				if p.Interval != "" || p.Offset != "" {
					out[fullKey] = p
				}
			}
			if compMap, okC := specMap["composite"].(map[string]any); okC {
				if srcs, okS := compMap["sources"].([]any); okS {
					for _, srcAny := range srcs {
						srcMap, okSM := srcAny.(map[string]any)
						if !okSM {
							continue
						}
						for srcName, srcSpecAny := range srcMap {
							if srcSpecMap, okSS := srcSpecAny.(map[string]any); okSS {
								if histMap, okH := srcSpecMap["histogram"].(map[string]any); okH {
									var p transpiler.RawHistParamStrings
									if jn, okI := histMap["interval"].(json.Number); okI {
										p.Interval = jn.String()
									}
									if jn, okO := histMap["offset"].(json.Number); okO {
										p.Offset = jn.String()
									}
									if p.Interval != "" || p.Offset != "" {
										out[fullKey+"."+srcName] = p
									}
								}
							}
						}
					}
				}
			}
			if subAggs, okA := specMap["aggs"].(map[string]any); okA {
				walk(fullKey, subAggs)
			}
			if subAggs, okA := specMap["aggregations"].(map[string]any); okA {
				walk(fullKey, subAggs)
			}
		}
	}
	if a, okA := root["aggs"].(map[string]any); okA {
		walk("", a)
	}
	if a, okA := root["aggregations"].(map[string]any); okA {
		walk("", a)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) injectZeroFieldTermsAggRowsR65(
	ctx context.Context,
	req *esast.SearchRequest,
	targets []string,
	aliasFilters map[string]*esast.Query,
	allAggRows []AggRow,
) []AggRow {
	if s == nil || req == nil {
		return allAggRows
	}
	effAggs := req.EffectiveAggs()
	if len(effAggs) == 0 {
		return allAggRows
	}
	for aggName, spec := range effAggs {
		t := spec.EffectiveTerms()
		if t == nil || t.Field == "" || t.Field == "_index" || t.Script != nil || t.MinDocCount == nil || *t.MinDocCount != 0 || t.Include != nil || t.Exclude != nil || strings.HasPrefix(t.Field, "_") {
			continue
		}
		existing := make(map[string]bool)
		for _, r := range allAggRows {
			if r.AggName == aggName {
				existing[r.BucketKey] = true
			}
		}
		clean := strings.TrimSuffix(strings.TrimSuffix(t.Field, ".keyword"), ".ngram")
		for _, idxName := range targets {
			sc := s.getOrCompileReadOnlySchema(ctx, idxName)
			if sc == nil || !indexSchemaHasField(sc, t.Field) {
				continue
			}
			b := sc.ResolveField(t.Field)
			if b.NestedPath != "" {
				continue
			}
			pathSegs := strings.Split(clean, ".")
			if len(b.SourceJSONPath) > 0 {
				pathSegs = b.SourceJSONPath
			}
			docs := s.collectIndexedDocsWithIDsRound61(ctx, idxName, aliasFilters[idxName])
			for _, d := range docs {
				for _, rv := range collectSchemaAwareScalarValues(d.Source, t.Field, pathSegs, sc) {
					if rv == nil {
						continue
					}
					key := fmt.Sprintf("%v", rv)
					if key == "" || existing[key] {
						continue
					}
					existing[key] = true
					allAggRows = append(allAggRows, AggRow{
						AggName:   aggName,
						BucketKey: key,
						DocCount:  0,
					})
				}
			}
		}
	}
	return allAggRows
}

func schemaHasDerivedDocFieldsR68(s *schema.IndexSchema) bool {
	if s == nil {
		return false
	}
	if s.DefaultIgnoreMalformed != nil && *s.DefaultIgnoreMalformed {
		return true
	}
	if s.RawMapping == nil {
		return false
	}
	return propsHaveDerivedDocFieldsWithSubfieldR69(s.RawMapping.Properties, false)
}

func propsHaveDerivedDocFieldsWithSubfieldR69(props map[string]esast.FieldProperty, isSubfield bool) bool {
	for name, p := range props {
		if p.Script != nil || p.CopyTo != nil || p.NullValue != nil || (p.IgnoreMalformed != nil && *p.IgnoreMalformed) {
			return true
		}
		if p.IgnoreAbove > 0 {
			isStdKeywordSubfield := isSubfield && name == "keyword" && strings.EqualFold(strings.TrimSpace(p.Type), "keyword") && p.IgnoreAbove == 256
			if !isStdKeywordSubfield {
				return true
			}
		}
		if len(p.Properties) > 0 && propsHaveDerivedDocFieldsWithSubfieldR69(p.Properties, false) {
			return true
		}
		if len(p.Fields) > 0 && propsHaveDerivedDocFieldsWithSubfieldR69(p.Fields, true) {
			return true
		}
	}
	return false
}
