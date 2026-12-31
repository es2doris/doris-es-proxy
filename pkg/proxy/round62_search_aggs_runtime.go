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
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// F28: Server.Close() Global Registry Cleanup
// ============================================================================

func (s *Server) cleanupGlobalServerRegistriesR62Search() {
	if s == nil {
		return
	}
	CleanupAdminAndCRUDRegistriesOnCloseR62Admin(s)

	serverIngestStatsRegistryRound61.Delete(s)
	serverRemoteReindexTransportsRound61.Delete(s)
	serverRemoteReindexSecurityConfigRound62.Delete(s)
	mlExtrasMap.Delete(s)
}

// ============================================================================
// F26: Thread-Safe Copy-on-Write AutoDims, Dynamic Vectors & LegacyTypeName
// ============================================================================

func vectorOrShredErrorTypeForReqR62Search(err error, isES8 bool) string {
	et := vectorOrShredErrorTypeR62Search(err)
	if !isES8 && et == "document_parsing_exception" && err != nil {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "date_nanos") || strings.Contains(lower, "1970") || strings.Contains(lower, "2262") {
			return "mapper_parsing_exception"
		}
	}
	return et
}

func vectorOrShredErrorTypeR62Search(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, pfx := range []string{
		"document_parsing_exception:",
		"mapper_parsing_exception:",
		"illegal_argument_exception:",
		"strict_dynamic_mapping_exception:",
	} {
		if strings.HasPrefix(msg, pfx) {
			return strings.TrimSuffix(pfx, ":")
		}
	}
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "vector") && (strings.Contains(lower, "dimension") ||
		strings.Contains(lower, "length") ||
		strings.Contains(lower, "magnitude") ||
		strings.Contains(lower, "nan") ||
		strings.Contains(lower, "inf") ||
		strings.Contains(lower, "byte") ||
		strings.Contains(lower, "bit") ||
		strings.Contains(lower, "hex")) {
		if strings.Contains(lower, "zero-magnitude") || strings.Contains(lower, "requires [dims]") {
			return "mapper_parsing_exception"
		}
		return "document_parsing_exception"
	}
	return shredErrorType(err)
}

func trimSchemaErrorPrefixR62Search(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, pfx := range []string{
		"document_parsing_exception: ",
		"mapper_parsing_exception: ",
		"illegal_argument_exception: ",
		"strict_dynamic_mapping_exception: ",
	} {
		if strings.HasPrefix(msg, pfx) {
			return strings.TrimPrefix(msg, pfx)
		}
	}
	return msg
}

func extractIndexModeSettingR62Search(m map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	for _, k := range []string{"index.mode", "mode"} {
		if v, ok := m[k]; ok && v != nil {
			if s, okS := v.(string); okS {
				return strings.TrimSpace(s)
			}
		}
	}
	if idxSub, ok := m["index"].(map[string]any); ok {
		if v, okM := idxSub["mode"]; okM && v != nil {
			if s, okS := v.(string); okS {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func isBenignAddColumnErrorR62Search(err error) bool {
	if err == nil {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "duplicate column") ||
		strings.Contains(lower, "already exists") ||
		strings.Contains(lower, "column exists")
}

// applyCopyOnWriteAutoDimsR62Search inspects `rawDocs` for unlocked `AutoDims` vector fields
// and ES8 dynamic float `[128..2048]` vectors without mutating `current` in place. When new
// dimensions or dynamic vector bindings are discovered, it acquires `s.mu.Lock()`, re-verifies
// against the latest `s.indices[indexName]`, clones via `CloneWithAutoDimsAndDynamicVectors`,
// executes `ALTER TABLE ADD COLUMN` DDL, and atomically swaps `s.indices[indexName]`.
func (s *Server) applyCopyOnWriteAutoDimsR62Search(
	ctx context.Context,
	indexName string,
	current *schema.IndexSchema,
	rawDocs [][]byte,
) (*schema.IndexSchema, error) {
	if s == nil || current == nil || len(rawDocs) == 0 {
		return current, nil
	}
	lockedDims, newDynVecs, err := schema.InspectAutoDimsAndDynamicVectors(current, rawDocs)
	if err != nil {
		return nil, err
	}
	if len(lockedDims) == 0 && len(newDynVecs) == 0 {
		return current, nil
	}

	unlockDDL := s.LockIndexDDL(indexName)
	defer unlockDDL()

	s.mu.RLock()
	latest := s.indices[indexName]
	if latest == nil {
		latest = current
	}
	s.mu.RUnlock()

	locked2, dyn2, err2 := schema.InspectAutoDimsAndDynamicVectors(latest, rawDocs)
	if err2 != nil {
		return nil, err2
	}
	if len(locked2) == 0 && len(dyn2) == 0 {
		return latest, nil
	}
	cloned, addedBindings := latest.CloneWithAutoDimsAndDynamicVectors(locked2, dyn2)
	ddlStmts := schema.GenerateAddColumnsDDL(cloned, addedBindings)
	for _, stmt := range ddlStmts {
		if ddlErr := s.backend.ExecDDL(ctx, stmt); ddlErr != nil && !isBenignAddColumnErrorR62Search(ddlErr) {
			return nil, ddlErr
		}
	}

	s.mu.Lock()
	if curLatest := s.indices[indexName]; curLatest != nil && curLatest != latest {
		// Re-merge newly committed dims onto whatever schema was published while DDL ran.
		l3, d3, err3 := schema.InspectAutoDimsAndDynamicVectors(curLatest, rawDocs)
		if err3 == nil && (len(l3) > 0 || len(d3) > 0) {
			cloned, _ = curLatest.CloneWithAutoDimsAndDynamicVectors(l3, d3)
		} else {
			cloned = curLatest
		}
	}
	s.indices[indexName] = cloned
	s.mu.Unlock()

	s.persistIndex(ctx, indexName, cloned)
	return cloned, nil
}

func (s *Server) persistLegacyTypeCopyOnWriteR62Search(
	ctx context.Context,
	indexName string,
	current *schema.IndexSchema,
	docType string,
) *schema.IndexSchema {
	docType = strings.TrimSpace(docType)
	if s == nil || current == nil || current.ES8Mode || docType == "" || docType == "_doc" {
		return current
	}
	if current.LegacyTypeName == docType {
		return current
	}
	s.mu.Lock()
	latest := s.indices[indexName]
	if latest == nil {
		latest = current
	}
	if latest.LegacyTypeName != "" {
		s.mu.Unlock()
		return latest
	}
	cloned := latest.CloneIndexSchema()
	cloned.LegacyTypeName = docType
	s.indices[indexName] = cloned
	s.mu.Unlock()

	s.persistIndex(ctx, indexName, cloned)
	return cloned
}

// ============================================================================
// Bulk Extended Action Metadata (`require_data_stream`, `dynamic_templates`, trailing action)
// ============================================================================

type bulkItemPreMetaR62Search struct {
	hasRequireDataStream bool
	requireDataStream    bool
	badRequireDSRaw      string
	dynamicTemplates     map[string]string
	rawAction            string
	explicitOpType       string
}

// extractAndStripBulkExtendedMetaR62Search extracts `require_data_stream` and `dynamic_templates`
// per bulk operation while also stripping a trailing dangling `{"index":{}}` line after >=1 valid
// pairs (`aggregations/date_histogram.yml` setup line 82) so downstream `validateBulkDeprecatedParams`
// and `preprocessBulkNDJSONRound60` succeed cleanly.
func extractAndStripBulkExtendedMetaR62Search(rawBulk []byte) ([]byte, []bulkItemPreMetaR62Search) {
	hasExtMarker := bytes.Contains(rawBulk, []byte("require_data_stream")) ||
		bytes.Contains(rawBulk, []byte("dynamic_templates"))
	if !hasExtMarker {
		trimmed := bytes.TrimRight(rawBulk, " \t\r\n")
		if len(trimmed) == 0 {
			return rawBulk, nil
		}
		// Only run the full pass if there is a trailing dangling action line (odd number of non-empty lines).
		nonEmpty := 0
		for _, ln := range bytes.Split(trimmed, []byte{'\n'}) {
			if len(bytes.TrimSpace(ln)) > 0 {
				nonEmpty++
			}
		}
		if nonEmpty%2 == 0 {
			return rawBulk, nil
		}
	}
	lines := bytes.Split(rawBulk, []byte{'\n'})
	// Trim trailing whitespace-only lines
	for len(lines) > 0 && len(bytes.TrimSpace(lines[len(lines)-1])) == 0 {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return rawBulk, nil
	}

	var outBuf bytes.Buffer
	outBuf.Grow(len(rawBulk))
	var metas []bulkItemPreMetaR62Search
	completedOps := 0

	for i := 0; i < len(lines); {
		rawLine := bytes.TrimRight(lines[i], "\r")
		trimmed := bytes.TrimSpace(rawLine)
		if len(trimmed) == 0 {
			i++
			continue
		}
		var actionObj map[string]any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&actionObj); err != nil || len(actionObj) != 1 {
			// Pass malformed line verbatim so preprocessBulkNDJSONRound60 produces exact error
			for j := i; j < len(lines); j++ {
				outBuf.Write(lines[j])
				outBuf.WriteByte('\n')
			}
			return outBuf.Bytes(), metas
		}
		var actName string
		var rawMeta any
		for k, v := range actionObj {
			actName = k
			rawMeta = v
		}
		metaMap, okM := rawMeta.(map[string]any)
		if !okM {
			for j := i; j < len(lines); j++ {
				outBuf.Write(lines[j])
				outBuf.WriteByte('\n')
			}
			return outBuf.Bytes(), metas
		}

		// Upstream ES BulkRequestParser silently breaks on a trailing empty-metadata `{"index":{}}`
		// at EOF after >= 1 complete action pairs (`date_histogram.yml:82`).
		if actName != "delete" && i+1 >= len(lines) && completedOps >= 1 && len(metaMap) == 0 {
			break
		}

		var itemMeta bulkItemPreMetaR62Search
		itemMeta.rawAction = actName
		rewroteMeta := false
		if ot, okOT := metaMap["op_type"].(string); okOT {
			itemMeta.explicitOpType = strings.ToLower(strings.TrimSpace(ot))
			if actName == "index" && itemMeta.explicitOpType == "create" {
				actName = "create"
				delete(metaMap, "op_type")
				rewroteMeta = true
			}
		}
		if rawRDS, hasRDS := metaMap["require_data_stream"]; hasRDS {
			itemMeta.hasRequireDataStream = true
			switch bv := rawRDS.(type) {
			case bool:
				itemMeta.requireDataStream = bv
			case string:
				parsed, okB := parseStrictESBoolValueRound59(bv)
				if okB {
					itemMeta.requireDataStream = parsed
				} else {
					itemMeta.badRequireDSRaw = bv
				}
			default:
				itemMeta.badRequireDSRaw = fmt.Sprintf("%v", rawRDS)
			}
			delete(metaMap, "require_data_stream")
			rewroteMeta = true
		}
		if rawDT, hasDT := metaMap["dynamic_templates"]; hasDT && rawDT != nil {
			if dtMap, okDTM := rawDT.(map[string]any); okDTM && len(dtMap) > 0 {
				itemMeta.dynamicTemplates = make(map[string]string, len(dtMap))
				for fk, tv := range dtMap {
					itemMeta.dynamicTemplates[fk] = fmt.Sprintf("%v", tv)
				}
			}
			delete(metaMap, "dynamic_templates")
			rewroteMeta = true
		}

		if rewroteMeta {
			if b, mErr := json.Marshal(map[string]any{actName: metaMap}); mErr == nil {
				outBuf.Write(b)
				outBuf.WriteByte('\n')
			} else {
				outBuf.Write(rawLine)
				outBuf.WriteByte('\n')
			}
		} else {
			outBuf.Write(rawLine)
			outBuf.WriteByte('\n')
		}
		metas = append(metas, itemMeta)
		i++
		if actName != "delete" {
			for i < len(lines) && len(bytes.TrimSpace(lines[i])) == 0 {
				i++
			}
			if i < len(lines) {
				outBuf.Write(bytes.TrimRight(lines[i], "\r"))
				outBuf.WriteByte('\n')
				i++
				completedOps++
			}
		} else {
			completedOps++
		}
	}
	return outBuf.Bytes(), metas
}

func formatJavaMapPreviewR62Search(m map[string]any) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v := m[k]
		if sub, ok := v.(map[string]any); ok {
			parts = append(parts, k+"="+formatJavaMapPreviewR62Search(sub))
		} else {
			parts = append(parts, fmt.Sprintf("%s=%v", k, v))
		}
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

func expandDottedDocForPreviewR62Search(doc map[string]any) map[string]any {
	out := make(map[string]any, len(doc))
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := doc[k]
		if subM, okM := v.(map[string]any); okM {
			v = expandDottedDocForPreviewR62Search(subM)
		}
		if dot := strings.IndexByte(k, '.'); dot > 0 {
			head := k[:dot]
			tail := k[dot+1:]
			sub := expandDottedDocForPreviewR62Search(map[string]any{tail: v})
			if ex, okEx := out[head].(map[string]any); okEx {
				for sk, sv := range sub {
					ex[sk] = sv
				}
			} else {
				out[head] = sub
			}
			continue
		}
		out[k] = v
	}
	return out
}

func lookupDocPathExpandedR62Search(expanded map[string]any, fieldPath string) (any, bool) {
	curr := any(expanded)
	for _, seg := range strings.Split(fieldPath, ".") {
		m, ok := curr.(map[string]any)
		if !ok {
			return nil, false
		}
		v, exists := m[seg]
		if !exists {
			return nil, false
		}
		curr = v
	}
	return curr, true
}

func isFieldAlreadyMappedInSchemaR62Search(sc *schema.IndexSchema, fieldPath string) bool {
	if sc == nil || fieldPath == "" {
		return false
	}
	if _, ok := sc.Fields[fieldPath]; ok {
		return true
	}
	pfx := fieldPath + "."
	for k := range sc.Fields {
		if strings.HasPrefix(k, pfx) {
			return true
		}
	}
	if sc.RawMapping != nil && len(sc.RawMapping.Properties) > 0 {
		curr := sc.RawMapping.Properties
		segs := strings.Split(fieldPath, ".")
		for i, seg := range segs {
			p, ok := curr[seg]
			if !ok {
				break
			}
			if i == len(segs)-1 {
				return true
			}
			curr = p.Properties
		}
	}
	return false
}

func findNamedDynamicTemplatePropR62Search(sc *schema.IndexSchema, tplName string) (esast.FieldProperty, bool) {
	if sc == nil || sc.RawMapping == nil {
		return esast.FieldProperty{}, false
	}
	for _, entry := range sc.RawMapping.DynamicTemplates {
		rawRule, ok := entry[tplName]
		if !ok {
			continue
		}
		ruleMap, okM := rawRule.(map[string]any)
		if !okM {
			continue
		}
		rawMapping, hasMap := ruleMap["mapping"]
		if !hasMap || rawMapping == nil {
			return esast.FieldProperty{Type: "keyword"}, true
		}
		b, _ := json.Marshal(rawMapping)
		var fp esast.FieldProperty
		if err := json.Unmarshal(b, &fp); err != nil {
			return esast.FieldProperty{}, false
		}
		return fp, true
	}
	return esast.FieldProperty{}, false
}

// applyBulkActionDynamicTemplatesR62Search applies per-item `dynamic_templates` from bulk action metadata
// (`bulk/11_dynamic_templates.yml`) using thread-safe copy-on-write on `s.indices[indexName]`.
func (s *Server) applyBulkActionDynamicTemplatesR62Search(
	ctx context.Context,
	indexName, docID string,
	current *schema.IndexSchema,
	dynTemplates map[string]string,
	rawDoc []byte,
) (*schema.IndexSchema, int, string, string) {
	if s == nil || current == nil || len(dynTemplates) == 0 || len(bytes.TrimSpace(rawDoc)) == 0 {
		return current, 0, "", ""
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawDoc))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return current, 0, "", ""
	}
	expanded := expandDottedDocForPreviewR62Search(doc)

	fieldPaths := make([]string, 0, len(dynTemplates))
	for fp := range dynTemplates {
		fieldPaths = append(fieldPaths, fp)
	}
	sort.Strings(fieldPaths)

	s.mu.Lock()
	latest := s.indices[indexName]
	if latest == nil {
		latest = current
	}

	var propsToAdd map[string]esast.FieldProperty
	for _, fieldPath := range fieldPaths {
		if isFieldAlreadyMappedInSchemaR62Search(latest, fieldPath) {
			continue
		}
		valAtPath, present := lookupDocPathExpandedR62Search(expanded, fieldPath)
		if !present || valAtPath == nil {
			continue
		}
		tplName := dynTemplates[fieldPath]
		tplProp, foundTpl := findNamedDynamicTemplatePropR62Search(latest, tplName)
		if !foundTpl {
			s.mu.Unlock()
			return latest, http.StatusBadRequest, "document_parsing_exception",
				fmt.Sprintf("[1:1] failed to parse: Can't find dynamic template for dynamic template name [%s] of field [%s]", tplName, fieldPath)
		}
		pType := strings.ToLower(strings.TrimSpace(tplProp.Type))
		if subObj, isObj := valAtPath.(map[string]any); isObj && pType != "" && pType != "object" && pType != "nested" && pType != "flattened" && pType != "geo_point" && pType != "geo_shape" && pType != "aggregate_metric_double" && pType != "histogram" && pType != "sparse_vector" && pType != "rank_features" {
			s.mu.Unlock()
			return latest, http.StatusBadRequest, "document_parsing_exception",
				fmt.Sprintf("[1:1] failed to parse field [%s] of type [%s] in document with id '%s'. Preview of field's value: '%s'",
					fieldPath, pType, docID, formatJavaMapPreviewR62Search(subObj))
		}
		if propsToAdd == nil {
			propsToAdd = make(map[string]esast.FieldProperty)
		}
		propsToAdd[fieldPath] = tplProp
	}
	if len(propsToAdd) == 0 {
		s.mu.Unlock()
		return latest, 0, "", ""
	}

	cloned := latest.CloneIndexSchema()
	addSpec := &esast.MappingSpec{Properties: make(map[string]esast.FieldProperty)}
	for fp, prop := range propsToAdd {
		segs := strings.Split(fp, ".")
		curr := addSpec.Properties
		for i := 0; i < len(segs)-1; i++ {
			sub, ok := curr[segs[i]]
			if !ok {
				sub = esast.FieldProperty{Properties: make(map[string]esast.FieldProperty)}
			} else if sub.Properties == nil {
				sub.Properties = make(map[string]esast.FieldProperty)
			}
			curr[segs[i]] = sub
			curr = sub.Properties
		}
		curr[segs[len(segs)-1]] = prop
	}
	mergedMap := schema.MergeMappingSpecs(cloned.RawMapping, addSpec)
	recompiled := schema.CompileIndexSchema(cloned.DorisDB, indexName, mergedMap)
	recompiled.DorisTable = cloned.DorisTable
	recompiled.ES8Mode = cloned.ES8Mode
	recompiled.LegacyTypeName = cloned.LegacyTypeName
	recompiled.IndexMode = cloned.IndexMode
	recompiled.RoutingPath = append([]string(nil), cloned.RoutingPath...)
	recompiled.TimeSeriesStartTime = cloned.TimeSeriesStartTime
	recompiled.TimeSeriesEndTime = cloned.TimeSeriesEndTime
	recompiled.SyntheticSource = cloned.SyntheticSource
	recompiled.SourceMode = cloned.SourceMode
	recompiled.CopyIndexMappingSettingsFrom(cloned)
	schema.ApplyIndexModeDefaults(recompiled)

	var addedBindings []schema.FieldBinding
	for fk, fb := range recompiled.Fields {
		if oldFB, existed := latest.Fields[fk]; !existed || (oldFB.ColumnName == "" && fb.ColumnName != "") {
			addedBindings = append(addedBindings, fb)
		}
	}
	for _, stmt := range schema.GenerateAddColumnsDDL(recompiled, addedBindings) {
		if ddlErr := s.backend.ExecDDL(ctx, stmt); ddlErr != nil && !isBenignAddColumnErrorR62Search(ddlErr) {
			s.mu.Unlock()
			return latest, http.StatusInternalServerError, "doris_ddl_exception", ddlErr.Error()
		}
	}
	s.indices[indexName] = recompiled
	s.mu.Unlock()

	s.persistIndex(ctx, indexName, recompiled)
	return recompiled, 0, "", ""
}

// ============================================================================
// Date-Math Index / Alias Name Resolution (`<logs_http_{2022-12-31||/d{yyyy-MM-dd}}>`)
// ============================================================================

func resolveESIndexDateMathR62Search(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "<") || !strings.HasSuffix(trimmed, ">") || len(trimmed) < 4 {
		return raw
	}
	inner := trimmed[1 : len(trimmed)-1]
	openBrace := strings.IndexByte(inner, '{')
	if openBrace < 0 {
		return inner
	}
	// Find matching closing '}' accounting for nested `{format|tz}`
	depth := 0
	closeBrace := -1
	for i := openBrace; i < len(inner); i++ {
		switch inner[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				closeBrace = i
			}
		}
		if closeBrace >= 0 {
			break
		}
	}
	if closeBrace < 0 {
		return raw
	}
	prefix := inner[:openBrace]
	suffix := inner[closeBrace+1:]
	expr := inner[openBrace+1 : closeBrace]

	fmtPattern := "yyyy.MM.dd"
	tzLoc := time.UTC
	if nestedOpen := strings.IndexByte(expr, '{'); nestedOpen >= 0 && strings.HasSuffix(expr, "}") {
		nestedInner := expr[nestedOpen+1 : len(expr)-1]
		expr = expr[:nestedOpen]
		if pipeIdx := strings.IndexByte(nestedInner, '|'); pipeIdx >= 0 {
			if strings.TrimSpace(nestedInner[:pipeIdx]) != "" {
				fmtPattern = strings.TrimSpace(nestedInner[:pipeIdx])
			}
			tzName := strings.TrimSpace(nestedInner[pipeIdx+1:])
			if tzName != "" {
				if loc, err := time.LoadLocation(tzName); err == nil {
					tzLoc = loc
				} else if off, okOff := parseFixedOffsetTZR62Search(tzName); okOff {
					tzLoc = off
				}
			}
		} else if strings.TrimSpace(nestedInner) != "" {
			fmtPattern = strings.TrimSpace(nestedInner)
		}
	}

	resolvedTime, ok := parseESDateMathBaseAndOpsR62Search(expr, fmtPattern, tzLoc)
	if !ok {
		return raw
	}
	formatted := formatESDateMathJavaPatternR62Search(resolvedTime.In(tzLoc), fmtPattern)
	return prefix + formatted + suffix
}

func parseFixedOffsetTZR62Search(tz string) (*time.Location, bool) {
	s := strings.TrimSpace(tz)
	if s == "Z" || strings.EqualFold(s, "UTC") {
		return time.UTC, true
	}
	if len(s) >= 3 && (s[0] == '+' || s[0] == '-') {
		sign := 1
		if s[0] == '-' {
			sign = -1
		}
		rest := s[1:]
		parts := strings.Split(rest, ":")
		var hh, mm int
		if len(parts) == 2 {
			h, err1 := strconv.Atoi(parts[0])
			m, err2 := strconv.Atoi(parts[1])
			if err1 == nil && err2 == nil {
				hh, mm = h, m
				return time.FixedZone(s, sign*(hh*3600+mm*60)), true
			}
		} else if len(rest) == 4 {
			h, err1 := strconv.Atoi(rest[:2])
			m, err2 := strconv.Atoi(rest[2:])
			if err1 == nil && err2 == nil {
				hh, mm = h, m
				return time.FixedZone(s, sign*(hh*3600+mm*60)), true
			}
		} else if h, err := strconv.Atoi(rest); err == nil {
			return time.FixedZone(s, sign*h*3600), true
		}
	}
	return nil, false
}

func parseESDateMathBaseAndOpsR62Search(expr, fmtPattern string, loc *time.Location) (time.Time, bool) {
	expr = strings.TrimSpace(expr)
	var base time.Time
	var ops string
	if strings.HasPrefix(expr, "now") {
		base = time.Now().In(loc)
		ops = expr[3:]
	} else if idx := strings.Index(expr, "||"); idx >= 0 {
		dateStr := strings.TrimSpace(expr[:idx])
		ops = expr[idx+2:]
		goLayout := javaDatePatternToGoLayoutR62Search(fmtPattern)
		if t, err := time.ParseInLocation(goLayout, dateStr, loc); err == nil {
			base = t
		} else if ms, okMS := schema.ParseESDateWithFormatToEpochMillis(dateStr, "", time.Now().UTC()); okMS {
			base = time.UnixMilli(ms).In(loc)
		} else {
			return time.Time{}, false
		}
	} else {
		return time.Time{}, false
	}

	cur := base
	for i := 0; i < len(ops); {
		op := ops[i]
		if op == '/' {
			if i+1 >= len(ops) {
				return time.Time{}, false
			}
			unit := ops[i+1]
			cur = applyESDateMathRoundR62Search(cur, unit)
			i += 2
			continue
		}
		if op == '+' || op == '-' {
			sign := 1
			if op == '-' {
				sign = -1
			}
			i++
			j := i
			for j < len(ops) && ops[j] >= '0' && ops[j] <= '9' {
				j++
			}
			num := 1
			if j > i {
				n, err := strconv.Atoi(ops[i:j])
				if err != nil {
					return time.Time{}, false
				}
				num = n
			}
			if j >= len(ops) {
				return time.Time{}, false
			}
			unit := ops[j]
			i = j + 1
			switch unit {
			case 'y', 'Y':
				cur = cur.AddDate(sign*num, 0, 0)
			case 'M':
				cur = cur.AddDate(0, sign*num, 0)
			case 'w':
				cur = cur.AddDate(0, 0, sign*num*7)
			case 'd':
				cur = cur.AddDate(0, 0, sign*num)
			case 'h', 'H':
				cur = cur.Add(time.Duration(sign*num) * time.Hour)
			case 'm':
				cur = cur.Add(time.Duration(sign*num) * time.Minute)
			case 's':
				cur = cur.Add(time.Duration(sign*num) * time.Second)
			default:
				return time.Time{}, false
			}
			continue
		}
		i++
	}
	return cur, true
}

func applyESDateMathRoundR62Search(t time.Time, unit byte) time.Time {
	loc := t.Location()
	switch unit {
	case 'y', 'Y':
		return time.Date(t.Year(), 1, 1, 0, 0, 0, 0, loc)
	case 'M':
		return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, loc)
	case 'w':
		wd := int(t.Weekday())
		if wd == 0 {
			wd = 7
		}
		d := t.AddDate(0, 0, -(wd - 1))
		return time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, loc)
	case 'd':
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
	case 'h', 'H':
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, loc)
	case 'm':
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), 0, 0, loc)
	case 's':
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, loc)
	default:
		return t
	}
}

func javaDatePatternToGoLayoutR62Search(pat string) string {
	r := strings.NewReplacer(
		"uuuu", "2006",
		"yyyy", "2006",
		"yy", "06",
		"MM", "01",
		"dd", "02",
		"HH", "15",
		"mm", "04",
		"ss", "05",
	)
	return r.Replace(pat)
}

func formatESDateMathJavaPatternR62Search(t time.Time, pat string) string {
	return t.Format(javaDatePatternToGoLayoutR62Search(pat))
}

func resolveCommaDateMathTokensR62Search(raw string) string {
	if !strings.Contains(raw, "<") {
		return raw
	}
	parts := strings.Split(raw, ",")
	for i, p := range parts {
		trimmed := strings.TrimSpace(p)
		neg := false
		if strings.HasPrefix(trimmed, "-") && strings.HasPrefix(trimmed[1:], "<") {
			neg = true
			trimmed = trimmed[1:]
		}
		res := resolveESIndexDateMathR62Search(trimmed)
		if neg {
			parts[i] = "-" + res
		} else {
			parts[i] = res
		}
	}
	return strings.Join(parts, ",")
}

// ============================================================================
// Wave-1 Server Hooks: Deprecated Index Settings, GET /{index}, _flush, _forcemerge, _stats
// ============================================================================

func (s *Server) validateIndexDeprecatedSettingsR62Search(w http.ResponseWriter, r *http.Request, indexName string, settings map[string]any) (int, string, string) {
	if len(settings) == 0 {
		return 0, "", ""
	}
	flat := make(map[string]any)
	flattenSettingsInput("", settings, flat)
	isES8 := s != nil && s.isES8Mode(r)

	for _, k := range []string{"soft_deletes.enabled", "index.soft_deletes.enabled", "settings.soft_deletes.enabled", "settings.index.soft_deletes.enabled"} {
		if raw, ok := flat[k]; ok && raw != nil {
			valStr := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", raw)))
			if valStr == "false" {
				if isES8 {
					return http.StatusBadRequest, "illegal_argument_exception",
						"Creating indices with soft-deletes disabled is not supported. Indices must have soft-deletes enabled in Elasticsearch 8.0 and later."
				}
				msg := "Creating indices with soft-deletes disabled is deprecated and will be removed in future Elasticsearch versions. Please do not specify value for setting [index.soft_deletes.enabled] of index."
				if strings.TrimSpace(indexName) != "" {
					msg = fmt.Sprintf("Creating indices with soft-deletes disabled is deprecated and will be removed in future Elasticsearch versions. Please do not specify value for setting [index.soft_deletes.enabled] of index [%s].", indexName)
				}
				emitESDeprecationWarningRound61(w, s, r, msg)
			}
		}
	}
	hasTranslogRetention := false
	hasHTMLStripDeprecated := false
	for k, raw := range flat {
		if raw == nil {
			continue
		}
		clean := strings.TrimPrefix(strings.TrimPrefix(k, "settings."), "index.")
		if clean == "translog.retention.age" || clean == "translog.retention.size" {
			if isES8 {
				return http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("index.translog.retention.* settings are removed; invalid setting [index.%s]", clean)
			}
			hasTranslogRetention = true
		}
		if strings.Contains(clean, "analysis.") && strings.Contains(fmt.Sprintf("%v", raw), "htmlStrip") {
			hasHTMLStripDeprecated = true
		}
	}
	if hasTranslogRetention && !isES8 {
		emitESDeprecationWarningRound61(w, s, r,
			"Translog retention settings [index.translog.retention.age] and [index.translog.retention.size] are deprecated and effectively ignored. They will be removed in a future version.")
	}
	if hasHTMLStripDeprecated && !isES8 {
		emitESDeprecationWarningRound61(w, s, r,
			"The [htmpStrip] char filter name is deprecated and will be removed in a future version. Please change the filter name to [html_strip] instead.")
	}
	return 0, "", ""
}

func isIndexGetFeaturesSegmentR62Search(seg string) bool {
	if !strings.Contains(seg, ",") {
		return false
	}
	for _, part := range strings.Split(seg, ",") {
		switch strings.TrimSpace(part) {
		case "_settings", "_mappings", "_mapping", "_aliases", "_alias":
		default:
			return false
		}
	}
	return true
}

func parseIndexGetFeaturesR62Search(r *http.Request, pathFeatureSeg string) (wantAliases, wantMappings, wantSettings, hasFilter bool) {
	raw := strings.TrimSpace(pathFeatureSeg)
	if raw == "" && r != nil && r.URL != nil {
		raw = strings.TrimSpace(r.URL.Query().Get("features"))
	}
	if raw == "" {
		return true, true, true, false
	}
	for _, part := range strings.Split(raw, ",") {
		switch strings.TrimPrefix(strings.ToLower(strings.TrimSpace(part)), "_") {
		case "alias", "aliases":
			wantAliases = true
		case "mapping", "mappings":
			wantMappings = true
		case "setting", "settings":
			wantSettings = true
		}
	}
	return wantAliases, wantMappings, wantSettings, true
}

func (s *Server) handleGetIndexR62Search(w http.ResponseWriter, r *http.Request, pathFeatureSeg string) {
	incType, _, okInc := checkIncludeTypeNameParamR61CRUD(w, s, r, "get index")
	if !okInc {
		return
	}
	rawIndex := resolveCommaDateMathTokensR62Search(strings.TrimSpace(r.PathValue("index")))
	if rawIndex != "" && rawIndex != "_all" {
		for _, part := range strings.Split(rawIndex, ",") {
			p := strings.TrimSpace(part)
			if strings.HasPrefix(p, "_") && p != "_all" {
				writeESError(w, http.StatusBadRequest, "invalid_index_name_exception",
					fmt.Sprintf("Invalid index name [%s], must not start with '_'", p))
				return
			}
		}
	}
	targets, _, ok := s.resolveValidatedReadTargets(w, r, rawIndex)
	if !ok {
		return
	}
	targets, ok = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"read", "view_index_metadata", "manage"})
	if !ok {
		return
	}
	flsRules := s.resolveFLSRulesForRequestR70(r.WithContext(withRequestedTargetCtxR71(r.Context(), rawIndex)), targets)
	wantAliases, wantMappings, wantSettings, hasFeatureFilter := parseIndexGetFeaturesR62Search(r, pathFeatureSeg)
	human := isTruthyBoolQueryParam(r, "human")
	flat := isTruthyBoolQueryParam(r, "flat_settings")
	verNum := s.effectiveClusterESVersionNumber(r)
	if s.isES8Mode(r) {
		verNum = "8.15.5"
	}

	s.mu.RLock()
	resp := make(map[string]any, len(targets))
	for _, indexName := range targets {
		idx, okIdx := s.indices[indexName]
		if !okIdx {
			continue
		}
		entry := make(map[string]any, 4)
		if dsOwner := s.findOwningDataStreamLockedR62Search(indexName); dsOwner != "" {
			entry["data_stream"] = dsOwner
		}
		if wantAliases {
			idxAliases := make(map[string]any)
			for alias, aliasTargets := range s.aliases {
				for _, t := range aliasTargets {
					if t == indexName {
						idxAliases[alias] = s.getAliasMetaMapLocked(alias, indexName)
					}
				}
			}
			entry["aliases"] = idxAliases
		} else if hasFeatureFilter {
			entry["aliases"] = map[string]any{}
		}
		if wantMappings {
			mBody := buildMappingResponseMapRound59(idx)
			if rule, hasFLS := flsRules[indexName]; hasFLS {
				mBody = pruneMappingResponseByFLSR83(mBody, rule)
			}
			entry["mappings"] = wrapMappingsResponseForTypeR61CRUD(idx, mBody, incType, "")
		} else if hasFeatureFilter {
			entry["mappings"] = map[string]any{}
		}
		if wantSettings {
			shortFlat := s.buildIndexSettingsMapLocked(indexName)
			if human {
				if cdRaw, okCD := shortFlat["creation_date"]; okCD {
					if ms, err := strconv.ParseInt(strings.TrimSpace(fmt.Sprintf("%v", cdRaw)), 10, 64); err == nil {
						shortFlat["creation_date_string"] = time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
					}
				}
				shortFlat["version.created_string"] = verNum
			}
			entry["settings"] = formatIndexSettingsOutput(shortFlat, flat)
		} else if hasFeatureFilter {
			entry["settings"] = map[string]any{}
		}
		resp[indexName] = entry
	}
	s.mu.RUnlock()
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

func (s *Server) handleIndexStatsR62Search(w http.ResponseWriter, r *http.Request) {
	rec := newBufferedResponseWriter()
	s.handleIndexStatsRound60(rec, r)
	copyRecorderHeadersSetR63(w, rec.Header())
	if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	var payload map[string]any
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil || payload == nil {
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	// Preserve true `flush.total: 0` when an index has not been flushed since creation (`indices.flush/10_basic.yml`),
	// and overwrite `request_cache` stats from authoritative shard request cache counters (`querycache.go`).
	indicesObj, _ := payload["indices"].(map[string]any)
	var sumFlush int64
	var sumRCHits, sumRCMisses, sumRCEvicts, sumRCBytes int64
	adjustedAny := false
	s.mu.RLock()
	for idxName, rawIdxVal := range indicesObj {
		idxMap, okM := rawIdxVal.(map[string]any)
		if !okM {
			continue
		}
		st := s.indexStats[idxName]
		actualFlush := int64(1)
		if st != nil {
			actualFlush = st.flushTotal.Load()
		}
		sumFlush += actualFlush
		if st != nil && actualFlush == 0 {
			for _, secKey := range []string{"primaries", "total"} {
				if secMap, okS := idxMap[secKey].(map[string]any); okS {
					if flMap, okF := secMap["flush"].(map[string]any); okF {
						flMap["total"] = int64(0)
						adjustedAny = true
					}
				}
			}
		}
		rcHits, rcMisses, rcEvicts, rcBytes := s.getShardRequestCacheStatsR63(idxName)
		sumRCHits += rcHits
		sumRCMisses += rcMisses
		sumRCEvicts += rcEvicts
		sumRCBytes += rcBytes
		for _, secKey := range []string{"primaries", "total"} {
			if secMap, okS := idxMap[secKey].(map[string]any); okS {
				if rcMap, okRC := secMap["request_cache"].(map[string]any); okRC {
					rcMap["hit_count"] = rcHits
					rcMap["miss_count"] = rcMisses
					rcMap["evictions"] = rcEvicts
					rcMap["memory_size_in_bytes"] = rcBytes
					adjustedAny = true
				}
			}
		}
	}
	s.mu.RUnlock()
	if adjustedAny {
		if allMap, okA := payload["_all"].(map[string]any); okA {
			for _, secKey := range []string{"primaries", "total"} {
				if secMap, okS := allMap[secKey].(map[string]any); okS {
					if flMap, okF := secMap["flush"].(map[string]any); okF {
						flMap["total"] = sumFlush
					}
					if rcMap, okRC := secMap["request_cache"].(map[string]any); okRC {
						rcMap["hit_count"] = sumRCHits
						rcMap["miss_count"] = sumRCMisses
						rcMap["evictions"] = sumRCEvicts
						rcMap["memory_size_in_bytes"] = sumRCBytes
					}
				}
			}
		}
		writeJSONWithRequest(w, r, http.StatusOK, payload)
		return
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

func (s *Server) clearUnmergedOverwrittenSourcesForTargetsR83(targets []string) {
	if s == nil || len(targets) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.unmergedDeletedSources) == 0 {
		return
	}
	for _, idxName := range targets {
		s.clearUnmergedOverwrittenSourcesLockedR97(idxName)
	}
}

func (s *Server) handleRefreshFlushForceMergeR62Search(w http.ResponseWriter, r *http.Request) {
	trimmedPath := strings.Trim(r.URL.Path, "/")
	isFlush := strings.HasSuffix(trimmedPath, "_flush") || strings.Contains(r.URL.Path, "/_flush/")
	isForceMerge := strings.HasSuffix(trimmedPath, "_forcemerge") || strings.Contains(r.URL.Path, "/_forcemerge/")

	if isFlush && r != nil && r.URL != nil {
		q := r.URL.Query()
		if isTruthyBoolQueryParam(r, "force") && q.Has("wait_if_ongoing") && !isTruthyBoolQueryParam(r, "wait_if_ongoing") {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
				"Validation Failed: 1: wait_if_ongoing must be true for a force flush;")
			return
		}
	}
	if isForceMerge && r != nil && r.URL != nil {
		q := r.URL.Query()
		if q.Has("only_expunge_deletes") && isTruthyBoolQueryParam(r, "only_expunge_deletes") && q.Has("max_num_segments") {
			if s.isES8Mode(r) {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
					"Validation Failed: 1: cannot set only_expunge_deletes and max_num_segments at the same time, those two parameters are mutually exclusive;")
				return
			}
			emitESDeprecationWarningRound61(w, s, r,
				"setting only_expunge_deletes and max_num_segments at the same time is deprecated and will be rejected in a future version")
		}
		if q.Has("wait_for_completion") && !isTruthyBoolQueryParam(r, "wait_for_completion") {
			rawFM := strings.TrimSpace(r.PathValue("index"))
			fmTargets := s.resolveTargetIndices(rawFM)
			if !s.callerHasClusterPrivilegeR78(r, []string{"manage", "all"}) {
				var okFM bool
				fmTargets, okFM = s.filterAuthorizedTargetsForRequestR68(w, r, rawFM, fmTargets, []string{"write", "index", "create_index", "delete", "delete_index", "manage"})
				if !okFM {
					return
				}
			}
			s.clearUnmergedOverwrittenSourcesForTargetsR83(fmTargets)
			ownerUsername := ""
			if sp := securityPrincipalFromRequestR67(r); sp != nil {
				ownerUsername = principalIdentityKeyR96(sp)
			}
			reg := s.getTaskRegistry()
			entry := reg.registerWithOwner("indices:admin/forcemerge", "force-merge", -1, extractTaskHeadersFromRequest(r), func() {}, ownerUsername)
			entry.markDone(map[string]any{
				"_shards": map[string]any{"total": 1, "successful": 1, "failed": 0},
			}, nil)
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"task": entry.fullID})
			return
		}
	}
	s.handleRefresh(w, r)
}

func (s *Server) handleFlushSyncedR62Search(w http.ResponseWriter, r *http.Request, rawIndex string) {
	if !s.isES8Mode(r) {
		emitESDeprecationWarningRound61(w, s, r,
			"Synced flush is deprecated and will be removed in 8.0; use flush at /_flush or /{index}/_flush instead.")
	}
	s.handleFlushSyncedRound57(w, r, rawIndex)
}

func (s *Server) handleClusterHealthR62Search(w http.ResponseWriter, r *http.Request) {
	// On a 1-node cluster, ES data-stream backing indices use `auto_expand_replicas: 0-1` (0 replicas on 1 node),
	// so `GET /_cluster/health?wait_for_status=green` succeeds immediately (`data_stream/10_basic.yml`, `150_tsdb.yml`)!
	if r != nil && r.URL != nil && strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("wait_for_status")), "green") {
		allReplicaIndicesAreDataStreamBacking := true
		hasAnyDSBacking := false
		s.mu.RLock()
		for idxName := range s.indices {
			if s.closedIndices[idxName] {
				continue
			}
			cs := s.indexCustomSettings[idxName]
			reps := 0
			if cs != nil {
				for _, k := range []string{"number_of_replicas", "index.number_of_replicas"} {
					if raw, ok := cs[k]; ok && raw != nil {
						if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", raw))); err == nil {
							reps = n
							break
						}
					}
				}
			}
			if reps > 0 {
				if strings.HasPrefix(idxName, ".ds-") || strings.HasPrefix(idxName, ".fs-") || s.findOwningDataStreamLockedR62Search(idxName) != "" {
					hasAnyDSBacking = true
				} else {
					allReplicaIndicesAreDataStreamBacking = false
					break
				}
			}
		}
		s.mu.RUnlock()
		if hasAnyDSBacking && allReplicaIndicesAreDataStreamBacking {
			rec := newBufferedResponseWriter()
			rCopy := r.Clone(r.Context())
			q := rCopy.URL.Query()
			q.Set("wait_for_status", "yellow")
			rCopy.URL.RawQuery = q.Encode()
			s.handleClusterHealthR61Admin(rec, rCopy)
			copyRecorderHeadersSetR63(w, rec.Header())
			var payload map[string]any
			if json.Unmarshal(rec.Body.Bytes(), &payload) == nil && payload != nil {
				payload["status"] = "green"
				payload["unassigned_shards"] = 0
				payload["active_shards_percent_as_number"] = 100.0
				if indicesMap, okI := payload["indices"].(map[string]any); okI {
					for _, iv := range indicesMap {
						if im, okM := iv.(map[string]any); okM {
							im["status"] = "green"
							im["unassigned_shards"] = 0
							im["number_of_replicas"] = 0
						}
					}
				}
				writeJSONWithRequest(w, r, http.StatusOK, payload)
				return
			}
		}
	}
	s.handleClusterHealthR61Admin(w, r)
}

// ============================================================================
// Wave-1 Alias Enhancements: Date-Math, Data-Stream Aliases, `must_exist` & `action_results`
// ============================================================================

func (s *Server) handleUpdateAliasesR62Search(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	bodyBytes = normalizeAliasActionsBodyRound60(bodyBytes)
	type aliasActionItemR62Search struct {
		Index         string          `json:"index"`
		Indices       []string        `json:"indices"`
		Alias         string          `json:"alias"`
		Aliases       []string        `json:"aliases"`
		Filter        *esast.Query    `json:"filter,omitempty"`
		RawFilter     json.RawMessage `json:"-"`
		IsWriteIndex  *bool           `json:"is_write_index,omitempty"`
		IsHidden      *bool           `json:"is_hidden,omitempty"`
		MustExist     *bool           `json:"must_exist,omitempty"`
		Routing       string          `json:"routing,omitempty"`
		IndexRouting  string          `json:"index_routing,omitempty"`
		SearchRouting string          `json:"search_routing,omitempty"`
	}
	var rawPayload struct {
		Actions []map[string]json.RawMessage `json:"actions"`
	}
	if err := json.Unmarshal(bodyBytes, &rawPayload); err != nil {
		writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
		return
	}

	parsedActions := make([]map[string]aliasActionItemR62Search, len(rawPayload.Actions))
	for i, rawActMap := range rawPayload.Actions {
		if len(rawActMap) == 0 {
			writeESError(w, http.StatusBadRequest, "parsing_exception", "action object must specify one of [add, remove, remove_index]")
			return
		}
		parsedActions[i] = make(map[string]aliasActionItemR62Search, len(rawActMap))
		for actType, rawSpecBytes := range rawActMap {
			if actType != "add" && actType != "remove" && actType != "remove_index" {
				writeESError(w, http.StatusBadRequest, "parsing_exception", fmt.Sprintf("unknown alias action [%s]", actType))
				return
			}
			var item aliasActionItemR62Search
			if err := json.Unmarshal(rawSpecBytes, &item); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
			var rawFields map[string]json.RawMessage
			if json.Unmarshal(rawSpecBytes, &rawFields) == nil {
				if rf, hasF := rawFields["filter"]; hasF && len(bytes.TrimSpace(rf)) > 0 && !bytes.Equal(bytes.TrimSpace(rf), []byte("null")) {
					item.RawFilter = rf
				}
			}
			parsedActions[i][actType] = item
		}
	}

	isES8 := s.isES8Mode(r)
	_ = s.syncCatalogFromBackend(r.Context())
	modifiedAliases := make(map[string][]string)
	var removedIndices []string
	var tablesToDrop []*schema.IndexSchema

	s.mu.Lock()
	expandTargetsFromSet := func(rawList []string, targetSet map[string]bool) []string {
		resolvedRaw := make([]string, 0, len(rawList))
		for _, tok := range rawList {
			resolvedRaw = append(resolvedRaw, resolveCommaDateMathTokensR62Search(tok))
		}
		universe := make([]string, 0, len(targetSet))
		for name := range targetSet {
			// Exclude hidden `.ds-*` / `.fs-*` backing indices from wildcard `*` unless explicitly matched by dot pattern!
			if strings.HasPrefix(name, ".ds-") || strings.HasPrefix(name, ".fs-") {
				hasExplicitDot := false
				for _, rt := range resolvedRaw {
					if strings.HasPrefix(strings.TrimSpace(rt), ".") {
						hasExplicitDot = true
						break
					}
				}
				if !hasExplicitDot {
					continue
				}
			}
			universe = append(universe, name)
		}
		expanded := expandNamesWithExclusions(resolvedRaw, universe)
		sort.Strings(expanded)
		return expanded
	}
	resolveAliasTokens := func(rawList []string) []string {
		out := make([]string, 0, len(rawList))
		for _, tok := range splitCommaTrimmedTokens(rawList) {
			out = append(out, resolveESIndexDateMathR62Search(tok))
		}
		return out
	}

	// Universe includes BOTH concrete indices AND data streams (`data_stream/140_data_stream_aliases.yml`)!
	simulatedTargets := make(map[string]bool, len(s.indices)+len(s.dataStreams))
	for k := range s.indices {
		simulatedTargets[k] = true
	}
	for dsName := range s.dataStreams {
		simulatedTargets[dsName] = true
	}
	simulatedAliases := make(map[string]map[string]bool, len(s.aliases))
	for al, tList := range s.aliases {
		m := make(map[string]bool, len(tList))
		for _, t := range tList {
			m[t] = true
		}
		simulatedAliases[al] = m
	}

	indicesRemovedInTx := make(map[string]bool)
	for _, action := range parsedActions {
		if remIdx, ok := action["remove_index"]; ok {
			if remIdx.MustExist != nil {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "parsing_exception", "Failed to parse [must_exist]: unsupported parameter for [remove_index]")
				return
			}
			rawIndices := append([]string(nil), remIdx.Indices...)
			if remIdx.Index != "" {
				rawIndices = append(rawIndices, remIdx.Index)
			}
			for _, idxName := range expandTargetsFromSet(splitCommaTrimmedTokens(rawIndices), simulatedTargets) {
				indicesRemovedInTx[idxName] = true
			}
		}
	}

	type actionExecResultR62Search struct {
		status    int
		actType   string
		indices   []string
		aliases   []string
		errType   string
		errReason string
		skipApply bool
	}
	actionResults := make([]actionExecResultR62Search, len(parsedActions))
	hasPartialActionError := false
	writeIndexSetForAlias := make(map[string]string)

	for actIdx, action := range parsedActions {
		if add, ok := action["add"]; ok {
			if add.MustExist != nil {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "parsing_exception", "Failed to parse [must_exist]: unsupported parameter for [add]")
				return
			}
			rawIndices := append([]string(nil), add.Indices...)
			if add.Index != "" {
				rawIndices = append(rawIndices, add.Index)
			}
			rawIndices = splitCommaTrimmedTokens(rawIndices)
			for i := range rawIndices {
				rawIndices[i] = resolveESIndexDateMathR62Search(rawIndices[i])
			}
			rawAliases := append([]string(nil), add.Aliases...)
			if add.Alias != "" {
				rawAliases = append(rawAliases, add.Alias)
			}
			rawAliases = resolveAliasTokens(rawAliases)
			if len(rawIndices) == 0 || len(rawAliases) == 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: index and alias are required for [add];")
				return
			}
			for _, pat := range rawIndices {
				if pat != "" && !strings.HasPrefix(pat, "-") && !strings.ContainsAny(pat, "*?") && pat != "_all" && !simulatedTargets[pat] {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+pat+"]")
					return
				}
			}
			targets := expandTargetsFromSet(rawIndices, simulatedTargets)
			if len(targets) == 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+strings.Join(rawIndices, ",")+"]")
				return
			}
			for _, tName := range targets {
				if !s.checkItemRBACLockedR70(r, tName, []string{"manage"}) {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:admin/aliases] is unauthorized for index [%s]", tName))
					return
				}
				if blocked, reason := s.isIndexMetadataBlockedLocked(tName, false); blocked {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
					return
				}
				if sc := s.indices[tName]; sc != nil && sc.IndexMode == "time_series" {
					if err := validateAliasNoRoutingOnTSDBR61CRUD(AliasMetadata{
						Filter:        add.Filter,
						IsWriteIndex:  add.IsWriteIndex,
						IsHidden:      add.IsHidden,
						Routing:       add.Routing,
						IndexRouting:  add.IndexRouting,
						SearchRouting: add.SearchRouting,
					}); err != nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
						return
					}
				}
			}
			var cleanAliases []string
			for _, al := range rawAliases {
				if strings.HasPrefix(al, "-") {
					continue
				}
				cleanAliases = append(cleanAliases, al)
				if reason, validName := validateESIndexName(al); !validName {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "invalid_alias_name_exception",
						strings.Replace(reason, "Invalid index name", "Invalid alias name", 1))
					return
				}
				if s.indices[al] != nil && !indicesRemovedInTx[al] {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "invalid_alias_name_exception", fmt.Sprintf("Invalid alias name [%s], an index exists with the same name as the alias", al))
					return
				}
				if _, isDS := s.dataStreams[al]; isDS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "invalid_alias_name_exception", fmt.Sprintf("Invalid alias name [%s], a data stream exists with the same name as the alias", al))
					return
				}
				if add.IsWriteIndex != nil && *add.IsWriteIndex {
					if len(targets) > 1 {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Alias [%s] has more than one write index", al))
						return
					}
					if prevIdx, hadPrev := writeIndexSetForAlias[al]; hadPrev && prevIdx != targets[0] {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Alias [%s] has more than one write index [%s, %s]", al, prevIdx, targets[0]))
						return
					}
					writeIndexSetForAlias[al] = targets[0]
				}
				if simulatedAliases[al] == nil {
					simulatedAliases[al] = make(map[string]bool)
				}
				for _, tName := range targets {
					simulatedAliases[al][tName] = true
				}
			}
			actionResults[actIdx] = actionExecResultR62Search{
				status:  http.StatusOK,
				actType: "add",
				indices: targets,
				aliases: cleanAliases,
			}
		}

		if rem, ok := action["remove"]; ok {
			rawIndices := append([]string(nil), rem.Indices...)
			if rem.Index != "" {
				rawIndices = append(rawIndices, rem.Index)
			}
			rawIndices = splitCommaTrimmedTokens(rawIndices)
			for i := range rawIndices {
				rawIndices[i] = resolveESIndexDateMathR62Search(rawIndices[i])
			}
			rawAliases := append([]string(nil), rem.Aliases...)
			if rem.Alias != "" {
				rawAliases = append(rawAliases, rem.Alias)
			}
			rawAliases = resolveAliasTokens(rawAliases)
			if len(rawIndices) == 0 || len(rawAliases) == 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: index and alias are required for [remove];")
				return
			}
			strictMustExist := false
			if rem.MustExist != nil {
				strictMustExist = *rem.MustExist
			} else if !isES8 || len(parsedActions) == 1 {
				// In ES < 8.14 (and single-action requests), missing alias fails 404; in ES 8.14+ multi-action
				// requests with must_exist=null or must_exist=false, partial success records 404 in action_results!
				strictMustExist = !isES8
			}
			for _, pat := range rawIndices {
				if pat != "" && !strings.HasPrefix(pat, "-") && !strings.ContainsAny(pat, "*?") && pat != "_all" && !simulatedTargets[pat] {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+pat+"]")
					return
				}
			}
			targets := expandTargetsFromSet(rawIndices, simulatedTargets)
			for _, tName := range targets {
				if !s.checkItemRBACLockedR70(r, tName, []string{"manage"}) {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:admin/aliases] is unauthorized for index [%s]", tName))
					return
				}
			}
			for _, tName := range targets {
				if blocked, reason := s.isIndexMetadataBlockedLocked(tName, false); blocked {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
					return
				}
			}

			var missingAl string
			hasAliasExclusion := false
			for _, al := range rawAliases {
				if strings.HasPrefix(al, "-") && len(al) > 1 {
					hasAliasExclusion = true
					break
				}
			}
			if hasAliasExclusion {
				var simUniv []string
				for simAl, idxMap := range simulatedAliases {
					if len(idxMap) > 0 {
						simUniv = append(simUniv, simAl)
					}
				}
				for _, tok := range rawAliases {
					if !strings.HasPrefix(tok, "-") && !strings.ContainsAny(tok, "*?") && tok != "_all" {
						hasMatch := false
						if idxMap := simulatedAliases[tok]; idxMap != nil {
							for _, idx := range targets {
								if idxMap[idx] {
									hasMatch = true
									break
								}
							}
						}
						if !hasMatch && missingAl == "" {
							missingAl = tok
						}
					}
				}
				expandedAliases := expandNamesWithExclusions(rawAliases, simUniv)
				foundAny := false
				for _, simAl := range expandedAliases {
					if idxMap := simulatedAliases[simAl]; idxMap != nil {
						for _, idx := range targets {
							if idxMap[idx] {
								foundAny = true
								delete(idxMap, idx)
							}
						}
					}
				}
				if !foundAny && missingAl == "" {
					missingAl = strings.Join(rawAliases, ",")
				}
			} else {
				for _, al := range rawAliases {
					if al == "" {
						continue
					}
					foundOnTarget := false
					if strings.ContainsAny(al, "*?") || al == "_all" {
						for simAl, idxMap := range simulatedAliases {
							if al == "_all" || al == "*" || matchWildcardPattern(al, simAl) {
								for _, idx := range targets {
									if idxMap[idx] {
										foundOnTarget = true
										delete(idxMap, idx)
									}
								}
							}
						}
					} else if idxMap := simulatedAliases[al]; idxMap != nil {
						for _, idx := range targets {
							if idxMap[idx] {
								foundOnTarget = true
								delete(idxMap, idx)
							}
						}
					}
					if !foundOnTarget && missingAl == "" {
						missingAl = al
					}
				}
			}

			if missingAl != "" {
				if strictMustExist || (rem.MustExist == nil && len(parsedActions) == 1) {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "aliases_not_found_exception", fmt.Sprintf("aliases [%s] missing", missingAl))
					return
				}
				hasPartialActionError = true
				actionResults[actIdx] = actionExecResultR62Search{
					status:    http.StatusNotFound,
					actType:   "remove",
					indices:   targets,
					aliases:   rawAliases,
					errType:   "aliases_not_found_exception",
					errReason: fmt.Sprintf("aliases [%s] missing", missingAl),
					skipApply: true,
				}
			} else {
				actionResults[actIdx] = actionExecResultR62Search{
					status:  http.StatusOK,
					actType: "remove",
					indices: targets,
					aliases: rawAliases,
				}
			}
		}

		if remIdx, ok := action["remove_index"]; ok {
			rawIndices := append([]string(nil), remIdx.Indices...)
			if remIdx.Index != "" {
				rawIndices = append(rawIndices, remIdx.Index)
			}
			rawIndices = splitCommaTrimmedTokens(rawIndices)
			for i := range rawIndices {
				rawIndices[i] = resolveESIndexDateMathR62Search(rawIndices[i])
			}
			if len(rawIndices) == 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: index is required for [remove_index];")
				return
			}
			for _, pat := range rawIndices {
				if pat != "" && !strings.HasPrefix(pat, "-") && !strings.ContainsAny(pat, "*?") && pat != "_all" && !simulatedTargets[pat] {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+pat+"]")
					return
				}
			}
			targets := expandTargetsFromSet(rawIndices, simulatedTargets)
			for _, indexName := range targets {
				if !s.checkItemRBACLockedR70(r, indexName, []string{"delete_index", "manage"}) {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:admin/aliases] is unauthorized for index [%s]", indexName))
					return
				}
				if blocked, reason := s.isIndexMetadataBlockedLocked(indexName, true); blocked {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
					return
				}
				delete(simulatedTargets, indexName)
				for _, idxMap := range simulatedAliases {
					delete(idxMap, indexName)
				}
			}
			actionResults[actIdx] = actionExecResultR62Search{
				status:  http.StatusOK,
				actType: "remove_index",
				indices: targets,
			}
		}
	}

	// If every single action failed (no action succeeded), return the first 404 error directly.
	if hasPartialActionError {
		anyOK := false
		for _, ar := range actionResults {
			if ar.status == http.StatusOK {
				anyOK = true
				break
			}
		}
		if !anyOK {
			s.mu.Unlock()
			writeESError(w, actionResults[0].status, actionResults[0].errType, actionResults[0].errReason)
			return
		}
	}

	liveTargetsSet := func() map[string]bool {
		m := make(map[string]bool, len(s.indices)+len(s.dataStreams))
		for k := range s.indices {
			m[k] = true
		}
		for dsName := range s.dataStreams {
			m[dsName] = true
		}
		return m
	}
	expandAliasListLocked := func(rawList []string) []string {
		universe := make([]string, 0, len(s.aliases))
		for alName := range s.aliases {
			universe = append(universe, alName)
		}
		return expandNamesWithExclusions(rawList, universe)
	}

	for actIdx, action := range parsedActions {
		if actionResults[actIdx].skipApply {
			continue
		}
		if add, ok := action["add"]; ok {
			targets := actionResults[actIdx].indices
			var rawFilterMap map[string]any
			if len(add.RawFilter) > 0 {
				dec := json.NewDecoder(bytes.NewReader(add.RawFilter))
				dec.UseNumber()
				_ = dec.Decode(&rawFilterMap)
			}
			meta := AliasMetadata{
				Filter:        add.Filter,
				RawFilter:     rawFilterMap,
				IsWriteIndex:  add.IsWriteIndex,
				IsHidden:      add.IsHidden,
				Routing:       add.Routing,
				IndexRouting:  add.IndexRouting,
				SearchRouting: add.SearchRouting,
			}
			for _, al := range actionResults[actIdx].aliases {
				for _, tName := range targets {
					s.addAliasWithMetaLocked(al, tName, meta)
				}
				modifiedAliases[al] = append([]string(nil), s.aliases[al]...)
			}
		}
		if rem, ok := action["remove"]; ok {
			rawIndices := append([]string(nil), rem.Indices...)
			if rem.Index != "" {
				rawIndices = append(rawIndices, rem.Index)
			}
			rawIndicesNorm := splitCommaTrimmedTokens(rawIndices)
			for i := range rawIndicesNorm {
				rawIndicesNorm[i] = resolveESIndexDateMathR62Search(rawIndicesNorm[i])
			}
			aliases := expandAliasListLocked(actionResults[actIdx].aliases)
			hasAllIdx := len(rawIndicesNorm) == 1 && (rawIndicesNorm[0] == "*" || rawIndicesNorm[0] == "_all")
			targets := expandTargetsFromSet(rawIndicesNorm, liveTargetsSet())
			for _, al := range aliases {
				if hasAllIdx {
					delete(s.aliases, al)
					delete(s.aliasMeta, al)
				} else {
					for _, tName := range targets {
						s.removeAliasTargetLocked(al, tName)
					}
				}
				modifiedAliases[al] = append([]string(nil), s.aliases[al]...)
			}
		}
		if _, ok := action["remove_index"]; ok {
			for _, indexName := range actionResults[actIdx].indices {
				if idx, exists := s.indices[indexName]; exists {
					tablesToDrop = append(tablesToDrop, idx)
				}
				delete(s.indices, indexName)
				delete(s.docRouting, indexName)
				delete(s.docVersions, indexName)
				delete(s.indexDefaultPipelines, indexName)
				delete(s.indexFinalPipelines, indexName)
				delete(s.closedIndices, indexName)
				delete(s.indexCustomSettings, indexName)
				delete(s.indexNextSeqNo, indexName)
				delete(s.docSeqNos, indexName)
				delete(s.docDeleted, indexName)
				delete(s.docExtTombstones, indexName)
				delete(s.unrefreshedDocs, indexName)
				delete(s.indexStats, indexName)
				removedIndices = append(removedIndices, indexName)
				for alias := range s.aliases {
					s.removeAliasTargetLocked(alias, indexName)
					modifiedAliases[alias] = append([]string(nil), s.aliases[alias]...)
				}
			}
		}
	}
	s.mu.Unlock()

	for _, indexName := range removedIndices {
		s.deleteCatalogEntity(r.Context(), "index", indexName)
		s.deleteCatalogEntity(r.Context(), "index_seq_state", indexName)
	}
	for al, targets := range modifiedAliases {
		s.persistAlias(r.Context(), al, targets)
	}
	for _, idx := range tablesToDrop {
		ddl := fmt.Sprintf("DROP TABLE IF EXISTS `%s`.`%s`;", schema.EscapeDorisBacktickIdent(idx.DorisDB), schema.EscapeDorisBacktickIdent(idx.DorisTable))
		_ = s.backend.ExecDDL(r.Context(), ddl)
	}
	s.queryCache.InvalidateAll()

	resp := map[string]any{"acknowledged": true}
	if isES8 && hasPartialActionError {
		resp["errors"] = true
		arOut := make([]any, 0, len(actionResults))
		for _, ar := range actionResults {
			actDesc := map[string]any{
				"type":    ar.actType,
				"indices": ar.indices,
			}
			if len(ar.aliases) > 0 {
				actDesc["aliases"] = ar.aliases
			}
			item := map[string]any{
				"status": ar.status,
				"action": actDesc,
				"error":  nil,
			}
			if ar.errType != "" {
				item["error"] = map[string]any{
					"type":   ar.errType,
					"reason": ar.errReason,
				}
			}
			arOut = append(arOut, item)
		}
		resp["action_results"] = arOut
	}
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

func (s *Server) handleGetAliasesR62Search(w http.ResponseWriter, r *http.Request) {
	if rawName := r.PathValue("name"); strings.Contains(rawName, "<") {
		r.SetPathValue("name", resolveCommaDateMathTokensR62Search(rawName))
	}
	if rawIdx := r.PathValue("index"); strings.Contains(rawIdx, "<") {
		r.SetPathValue("index", resolveCommaDateMathTokensR62Search(rawIdx))
	}
	if r != nil && r.Method == http.MethodHead {
		s.handleGetAliasesR61CRUD(w, r)
		return
	}
	rec := newBufferedResponseWriter()
	s.handleGetAliasesR61CRUD(rec, r)
	copyRecorderHeadersSetR63(w, rec.Header())
	if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
		w.WriteHeader(rec.Code)
		// #nosec G705 -- re-emitting already-encoded proxy JSON error response bytes
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	// Augment GET /_alias response with data-stream alias entries (`data_stream/140_data_stream_aliases.yml`)!
	rawAliasPat := strings.TrimSpace(r.PathValue("name"))
	aliasPrivs := []string{"read", "view_index_metadata", "manage"}
	s.mu.RLock()
	hasDS := len(s.dataStreams) > 0
	dsAliasesOut := make(map[string]map[string]any)
	if hasDS {
		for dsName := range s.dataStreams {
			okDS, _ := s.callerAuthorizedForTargetLockedR69(r, dsName, aliasPrivs, true)
			matchedAl := make(map[string]any)
			for al, targets := range s.aliases {
				if rawAliasPat != "" && rawAliasPat != "*" && rawAliasPat != "_all" && !matchMultiWildcardWithExclusions(rawAliasPat, al) {
					continue
				}
				okAl, _ := s.callerAuthorizedForTargetLockedR69(r, al, aliasPrivs, true)
				if !okDS && !okAl {
					continue
				}
				for _, t := range targets {
					if t == dsName {
						matchedAl[al] = s.getAliasMetaMapLocked(al, dsName)
					}
				}
			}
			if len(matchedAl) > 0 {
				dsAliasesOut[dsName] = map[string]any{"aliases": matchedAl}
			}
		}
	}
	s.mu.RUnlock()

	if len(dsAliasesOut) > 0 {
		var payload map[string]any
		if rec.Code == http.StatusOK {
			dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
			dec.UseNumber()
			_ = dec.Decode(&payload)
		}
		if payload == nil {
			payload = make(map[string]any)
		}
		// Remove hidden `.ds-*` / `.fs-*` entries if not explicitly requested
		for k := range payload {
			if strings.HasPrefix(k, ".ds-") || strings.HasPrefix(k, ".fs-") {
				delete(payload, k)
			}
		}
		for dsName, v := range dsAliasesOut {
			payload[dsName] = v
		}
		writeJSONWithRequest(w, r, http.StatusOK, payload)
		return
	}
	if rec.Code == http.StatusOK {
		var payload map[string]any
		dec := json.NewDecoder(bytes.NewReader(rec.Body.Bytes()))
		dec.UseNumber()
		if dec.Decode(&payload) == nil && payload != nil {
			removedHidden := false
			for k := range payload {
				if strings.HasPrefix(k, ".ds-") || strings.HasPrefix(k, ".fs-") {
					delete(payload, k)
					removedHidden = true
				}
			}
			if removedHidden {
				writeJSONWithRequest(w, r, http.StatusOK, payload)
				return
			}
		}
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

func (s *Server) handleGetIndexAliasesR62Search(w http.ResponseWriter, r *http.Request) {
	if rawIdx := r.PathValue("index"); strings.Contains(rawIdx, "<") {
		r.SetPathValue("index", resolveCommaDateMathTokensR62Search(rawIdx))
	}
	s.handleGetIndexAliasesR61CRUD(w, r)
}

func (s *Server) handleIndexAliasByNameR62Search(w http.ResponseWriter, r *http.Request) {
	if rawIdx := r.PathValue("index"); strings.Contains(rawIdx, "<") {
		r.SetPathValue("index", resolveCommaDateMathTokensR62Search(rawIdx))
	}
	if rawName := r.PathValue("name"); strings.Contains(rawName, "<") {
		r.SetPathValue("name", resolveCommaDateMathTokensR62Search(rawName))
	}
	s.handleIndexAliasByNameR61CRUD(w, r)
}

// ============================================================================
// Wave-1 Search Slice (`scroll/12_slices.yml`), Index Default Sort & `.tasks` Search
// ============================================================================

func normalizeSearchSliceBodyR62Search(bodyBytes []byte) []byte {
	if !bytes.Contains(bodyBytes, []byte(`"slice"`)) {
		return bodyBytes
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(bodyBytes))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		return bodyBytes
	}
	sliceMap, ok := root["slice"].(map[string]any)
	if !ok {
		return bodyBytes
	}
	changed := false
	for _, k := range []string{"id", "max"} {
		if sv, isStr := sliceMap[k].(string); isStr {
			if iv, err := strconv.Atoi(strings.TrimSpace(sv)); err == nil {
				sliceMap[k] = iv
				changed = true
			}
		}
	}
	if !changed {
		return bodyBytes
	}
	out, _ := json.Marshal(root)
	return out
}

func validateSearchSliceMaxPerScrollR62Search(req *esast.SearchRequest, customSettingsByIdx map[string]map[string]any) (int, string, string) {
	if req == nil || req.Slice == nil {
		return 0, "", ""
	}
	maxLimit := 1024
	for _, cs := range customSettingsByIdx {
		for _, k := range []string{"max_slices_per_scroll", "index.max_slices_per_scroll"} {
			if raw, ok := cs[k]; ok && raw != nil {
				if v, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", raw))); err == nil && v > 0 {
					maxLimit = v
				}
			}
		}
	}
	if req.Slice.Max > maxLimit {
		return http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("The number of slices [%d] is too large. It must be less than or equal to [%d]. This limit can be set by changing the [index.max_slices_per_scroll] index level setting.",
				req.Slice.Max, maxLimit)
	}
	return 0, "", ""
}

func bitMix64R62Search(z uint64) uint64 {
	z = (z ^ (z >> 32)) * 0x4cd6944c5cc20b6d
	z = (z ^ (z >> 29)) * 0xfc12c5b19d3259e9
	return z ^ (z >> 32)
}

// docMatchesScrollSliceR62Search implements Elasticsearch's deterministic slice partitioning:
//   - When `sliceField == ""` (or `"_id"`) and `s != nil` with `numShards >= sliceMax`:
//     assigns shard `esMurmur3Shard(routingOrID, numShards, routingShards)` to slice `shard % sliceMax`
//     (matching `scroll/12_slices.yml`: `"2", "3", "4"` in slice 0 and `"1"` in slice 1 on 5 shards!).
//   - When `sliceField != ""` (or `sliceMax > numShards`):
//     uses `BitMixer.mix64` (numeric doc values) or `murmur3_x86_32` (`TermsSliceQuery`), partitioning
//     every document into `[0, sliceMax)` with zero overlap and 100% coverage!
func docMatchesScrollSliceR62Search(s *Server, indexName, docID, routing, sliceField string, docSource json.RawMessage, sliceID, sliceMax int) bool {
	if sliceMax <= 1 {
		return sliceID == 0
	}
	sf := strings.TrimSpace(sliceField)
	if s != nil && indexName != "" {
		numShards, _, routingShards := s.getIndexShardAndReplicaCounts(indexName)
		if numShards >= sliceMax {
			effRt := strings.TrimSpace(routing)
			if effRt == "" {
				effRt = docID
			}
			shard := esMurmur3Shard(effRt, numShards, routingShards)
			return shard%sliceMax == sliceID
		}
	}
	if sf != "" && sf != "_id" && len(docSource) > 0 {
		var docMap map[string]any
		dec := json.NewDecoder(bytes.NewReader(docSource))
		dec.UseNumber()
		if dec.Decode(&docMap) == nil && docMap != nil {
			if v, ok := getIngestPath(docMap, sf); ok && v != nil {
				if iv, okI := toInt64(v); okI {
					mixed := int64(bitMix64R62Search(uint64(iv)) & 0x7fffffff) // #nosec G115 -- masked positive 31-bit integer
					return int(mixed)%sliceMax == sliceID
				}
				h := transpiler.LuceneMurmurHash3X8632([]byte(fmt.Sprintf("%v", v)), 0)
				return esFloorMod(int(h), sliceMax) == sliceID
			}
			return false
		}
	}
	h := transpiler.LuceneMurmurHash3X8632([]byte(docID), 0)
	return esFloorMod(int(h), sliceMax) == sliceID
}

// applyIndexDefaultSortR62Search rewrites `sort: ["_doc"]` (and scoreless searches on `logsdb` /
// `index.sort.field` indices) to sort by the configured index segment sort order (`indices.sort/10_basic.yml`,
// `380_sort_segments_on_timestamp.yml`, `logsdb`).
func (s *Server) applyIndexDefaultSortR62Search(indexName string, idxSchema *schema.IndexSchema, req *esast.SearchRequest) *esast.SearchRequest {
	if s == nil || req == nil {
		return req
	}
	hasExplicitDocSort := len(req.Sort) == 1 && req.Sort[0].Entry.Field == "_doc"
	isScorelessNoSort := len(req.Sort) == 0 && (req.Query == nil || req.Query.MatchAll != nil)
	if !hasExplicitDocSort && !isScorelessNoSort {
		return req
	}

	var sortFields []string
	var sortOrders []string
	s.mu.RLock()
	cs := s.indexCustomSettings[indexName]
	if cs != nil {
		for _, fk := range []string{"sort.field", "index.sort.field"} {
			if rawF, ok := cs[fk]; ok && rawF != nil {
				switch tv := rawF.(type) {
				case string:
					for _, p := range strings.Split(tv, ",") {
						if p = strings.TrimSpace(p); p != "" {
							sortFields = append(sortFields, p)
						}
					}
				case []any:
					for _, el := range tv {
						if p := strings.TrimSpace(fmt.Sprintf("%v", el)); p != "" {
							sortFields = append(sortFields, p)
						}
					}
				case []string:
					sortFields = append(sortFields, tv...)
				}
				break
			}
		}
		for _, okKey := range []string{"sort.order", "index.sort.order"} {
			if rawO, ok := cs[okKey]; ok && rawO != nil {
				switch tv := rawO.(type) {
				case string:
					for _, p := range strings.Split(tv, ",") {
						if p = strings.TrimSpace(p); p != "" {
							sortOrders = append(sortOrders, strings.ToLower(p))
						}
					}
				case []any:
					for _, el := range tv {
						if p := strings.TrimSpace(fmt.Sprintf("%v", el)); p != "" {
							sortOrders = append(sortOrders, strings.ToLower(p))
						}
					}
				case []string:
					for _, p := range tv {
						sortOrders = append(sortOrders, strings.ToLower(strings.TrimSpace(p)))
					}
				}
				break
			}
		}
	}
	s.mu.RUnlock()

	if len(sortFields) == 0 && idxSchema != nil {
		if strings.EqualFold(idxSchema.IndexMode, "logsdb") {
			for _, lf := range schema.LogsDBDefaultSortFields() {
				if _, ok := idxSchema.Fields[lf]; ok {
					sortFields = append(sortFields, lf)
					if lf == "@timestamp" {
						sortOrders = append(sortOrders, "desc")
					} else {
						sortOrders = append(sortOrders, "asc")
					}
				}
			}
		} else if hasExplicitDocSort && idxSchema.ES8Mode {
			if tsB, ok := idxSchema.Fields["@timestamp"]; ok && (tsB.ESType == "date" || tsB.ESType == "date_nanos") && !tsB.DocValuesFalse {
				sortFields = []string{"@timestamp"}
				sortOrders = []string{"desc"}
			}
		}
	}
	if len(sortFields) == 0 {
		return req
	}
	// Only apply index.sort automatically when `sort: _doc` is requested (segment order)!
	if !hasExplicitDocSort {
		return req
	}
	cp := *req
	newSorts := make(esast.SortSlice, 0, len(sortFields)+1)
	for i, sf := range sortFields {
		ord := "asc"
		if i < len(sortOrders) && (sortOrders[i] == "asc" || sortOrders[i] == "desc") {
			ord = sortOrders[i]
		}
		newSorts = append(newSorts, esast.SortSpec{
			Entry: esast.SortFieldSpec{
				Field: sf,
				Order: ord,
			},
		})
	}
	newSorts = append(newSorts, esast.SortSpec{
		Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"},
	})
	cp.Sort = newSorts
	return &cp
}

func (s *Server) synthesizeTasksIndexHitsR62Search(r *http.Request) []HitRow {
	if s == nil {
		return nil
	}
	reg := s.getTaskRegistry()
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	var ids []string
	for id := range reg.tasks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []HitRow
	for _, id := range ids {
		e := reg.tasks[id]
		if e == nil || !s.callerCanAccessTaskR78(r, e) {
			continue
		}
		e.mu.Lock()
		done := e.completed
		resp := e.response
		act := e.action
		desc := e.description
		numID := e.id
		e.mu.Unlock()
		if !done {
			continue
		}
		docMap := map[string]any{
			"completed": true,
			"task": map[string]any{
				"node":        taskLocalNodeID,
				"id":          numID,
				"type":        "transport",
				"action":      act,
				"description": desc,
			},
		}
		if resp != nil {
			docMap["response"] = resp
		}
		srcBytes, _ := json.Marshal(docMap)
		out = append(out, HitRow{
			Index:     ".tasks",
			ID:        id,
			Score:     1.0,
			Version:   1,
			SeqNo:     int64(len(out)),
			HasSeqNo:  true,
			Source:    srcBytes,
			RawSource: srcBytes,
		})
	}
	return out
}
