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
	"net/http"
	"sort"
	"strings"
	"time"
)

// ============================================================================
// F6: Data Streams `.ds-<stream>-YYYY.MM.DD-000001` & Failure Store `.fs-*`
// ============================================================================

func formatDataStreamBackingIndexNameR62Search(streamName string, gen int, useDatedFormat bool) string {
	if gen <= 0 {
		gen = 1
	}
	if !useDatedFormat {
		return fmt.Sprintf(".ds-%s-%06d", streamName, gen)
	}
	return fmt.Sprintf(".ds-%s-%s-%06d", streamName, time.Now().UTC().Format("2006.01.02"), gen)
}

func formatFailureStoreBackingIndexNameR62Search(streamName string, gen int) string {
	if gen <= 0 {
		gen = 1
	}
	return fmt.Sprintf(".fs-%s-%s-%06d", streamName, time.Now().UTC().Format("2006.01.02"), gen)
}

func (s *Server) findOwningDataStreamLockedR62Search(backingIndex string) string {
	if backingIndex == "" || len(s.dataStreams) == 0 {
		return ""
	}
	for dsName, ds := range s.dataStreams {
		if rawIndices, ok := ds["indices"].([]any); ok {
			for _, item := range rawIndices {
				if m, okM := item.(map[string]any); okM {
					if m["index_name"] == backingIndex {
						return dsName
					}
				}
			}
		}
		if fsObj, okFS := ds["failure_store"].(map[string]any); okFS {
			if fsIndices, okFI := fsObj["indices"].([]any); okFI {
				for _, item := range fsIndices {
					if m, okM := item.(map[string]any); okM {
						if m["index_name"] == backingIndex {
							return dsName
						}
					}
				}
			}
		}
	}
	return ""
}

func (s *Server) findWinningDataStreamTemplateLockedR62Search(streamName string) (string, esast.IndexTemplateRequest, bool) {
	bestName := ""
	var bestTpl esast.IndexTemplateRequest
	bestPrio := -1
	found := false
	for tplName, tpl := range s.templates {
		if tpl.DataStream == nil {
			continue
		}
		if !matchesTemplateIndexPatterns(streamName, tpl.EffectivePatterns()) {
			continue
		}
		prio := tpl.EffectivePriority()
		if !found || prio > bestPrio || (prio == bestPrio && tplName < bestName) {
			found = true
			bestName = tplName
			bestTpl = tpl
			bestPrio = prio
		}
	}
	return bestName, bestTpl, found
}

func extractTemplateDataStreamFlagsR62Search(dsBlock map[string]any) (hidden, allowCustomRouting, failureStoreEnabled bool) {
	if len(dsBlock) == 0 {
		return false, false, false
	}
	if h, ok := parseOptionalBoolAny(dsBlock["hidden"]); ok {
		hidden = h
	}
	if acr, ok := parseOptionalBoolAny(dsBlock["allow_custom_routing"]); ok {
		allowCustomRouting = acr
	}
	switch fs := dsBlock["failure_store"].(type) {
	case bool:
		failureStoreEnabled = fs
	case map[string]any:
		if en, ok := parseOptionalBoolAny(fs["enabled"]); ok {
			failureStoreEnabled = en
		}
	}
	return hidden, allowCustomRouting, failureStoreEnabled
}

func extractILMPolicyFromSettingsR62Search(st map[string]any) (policy string, preferILM bool, hasPreferILM bool) {
	if len(st) == 0 {
		return "", false, false
	}
	flat := make(map[string]any)
	flattenSettingsInput("", st, flat)
	for _, k := range []string{"lifecycle.name", "index.lifecycle.name", "settings.lifecycle.name", "settings.index.lifecycle.name"} {
		if v, ok := flat[k]; ok && v != nil {
			if s := strings.TrimSpace(fmt.Sprintf("%v", v)); s != "" {
				policy = s
				break
			}
		}
	}
	for _, k := range []string{"lifecycle.prefer_ilm", "index.lifecycle.prefer_ilm", "settings.lifecycle.prefer_ilm", "settings.index.lifecycle.prefer_ilm"} {
		if v, ok := flat[k]; ok && v != nil {
			if b, okB := parseOptionalBoolAny(v); okB {
				preferILM = b
				hasPreferILM = true
				break
			}
		}
	}
	return policy, preferILM, hasPreferILM
}

func (s *Server) createPhysicalBackingIndexR62Search(
	ctx context.Context,
	streamName, backingName string,
	isFailureStore bool,
	overrideSettings map[string]any,
	overrideMappings *esast.MappingSpec,
	isES8 bool,
) (*schema.IndexSchema, error) {
	s.mu.RLock()
	tplMappings, tplDefPipe, hasTplDefPipe, tplFinPipe, hasFinP, _, tplCustomSettings, winComp := s.matchingTemplateFullConfigLocked(streamName)
	s.mu.RUnlock()
	if winComp == nil && !isFailureStore {
		if _, stackTpl, _, okStack := matchingBuiltinAPMOrStackTemplateR69(s, streamName); okStack {
			tplMappings = stackTpl.EffectiveMappings()
			rawStackSettings := stackTpl.EffectiveSettings()
			tplCustomSettings = extractCustomIndexSettings(rawStackSettings)
			if dp, foundDP := extractDefaultPipelineFromSettings(rawStackSettings); foundDP {
				tplDefPipe = dp
				hasTplDefPipe = true
			}
			if fp, foundFP := extractFinalPipelineFromSettings(rawStackSettings); foundFP {
				tplFinPipe = fp
				hasFinP = true
			}
		}
	}

	var effMappings *esast.MappingSpec
	if isFailureStore {
		effMappings = &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date"},
			},
		}
	} else {
		tsMapping := &esast.MappingSpec{
			DataStreamTimestamp: map[string]any{"enabled": true},
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date"},
			},
		}
		effMappings = schema.MergeMappingSpecs(tsMapping, tplMappings)
		if overrideMappings != nil {
			effMappings = schema.MergeMappingSpecs(effMappings, overrideMappings)
		}
	}

	mergedSettings := make(map[string]any)
	if !isFailureStore {
		for k, v := range tplCustomSettings {
			mergedSettings[k] = v
		}
	}
	for k, v := range overrideSettings {
		mergedSettings[k] = v
	}
	mergedSettings["hidden"] = "true"
	if isFailureStore {
		delete(mergedSettings, "default_pipeline")
		delete(mergedSettings, "index.default_pipeline")
		delete(mergedSettings, "final_pipeline")
		delete(mergedSettings, "index.final_pipeline")
		mergedSettings["failure_store.version"] = "1"
	}

	compiled := schema.CompileIndexSchema(s.dorisDB, backingName, effMappings)
	compiled.ES8Mode = isES8
	_ = parseAndApplyIndexMappingSettingsRound59(mergedSettings, compiled)
	_ = compiled.SetAnalysisSettings(normalizeJSONNumbersForAnalysisR65(mergedSettings))
	if !isFailureStore {
		if mode, routingPath, startTime, endTime, tsErr := schema.ExtractTSDBSettings(mergedSettings); tsErr == nil && mode == "time_series" {
			compiled.IndexMode = "time_series"
			compiled.RoutingPath = routingPath
			compiled.TimeSeriesStartTime = startTime
			compiled.TimeSeriesEndTime = endTime
			compiled.SyntheticSource = true
			if compiled.TimeSeriesStartTime == "" {
				compiled.TimeSeriesStartTime = time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
			}
			if compiled.TimeSeriesEndTime == "" {
				compiled.TimeSeriesEndTime = time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
			}
		}
	}
	schema.ApplyIndexModeDefaults(compiled)
	if compiled.IndexMode == "time_series" {
		if compiled.RawMapping == nil {
			compiled.RawMapping = &esast.MappingSpec{}
		}
		if compiled.RawMapping.Source == nil && !compiled.SourceDisabled() {
			compiled.RawMapping.Source = map[string]any{"mode": "synthetic"}
		}
	}
	if err := schema.ValidateIndexSortFields(compiled, mergedSettings); err != nil {
		return nil, err
	}

	ddl := schema.GenerateCreateTableDDL(compiled)
	if err := s.backend.ExecDDL(ctx, ddl); err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.indices[backingName] = compiled
	if !isFailureStore {
		if hasTplDefPipe && tplDefPipe != "" {
			s.indexDefaultPipelines[backingName] = tplDefPipe
		}
		if hasFinP && tplFinPipe != "" {
			s.indexFinalPipelines[backingName] = tplFinPipe
		}
		if p, okP := extractDefaultPipelineFromSettings(overrideSettings); okP && p != "" {
			s.indexDefaultPipelines[backingName] = p
		}
	}
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	if s.indexCustomSettings[backingName] == nil {
		s.indexCustomSettings[backingName] = make(map[string]any)
	}
	for k, v := range extractCustomIndexSettings(mergedSettings) {
		if k == "default_pipeline" || k == "final_pipeline" || v == nil {
			continue
		}
		if isFailureStore && (strings.HasSuffix(k, "default_pipeline") || strings.HasSuffix(k, "final_pipeline")) {
			continue
		}
		s.indexCustomSettings[backingName][k] = normalizeCustomSettingValue(v)
	}
	s.ensureIndexCreationDateLocked(backingName)
	if s.indexStats == nil {
		s.indexStats = make(map[string]*indexLiveStats)
	}
	st := &indexLiveStats{}
	st.refreshTotal.Store(1)
	st.flushTotal.Store(0)
	s.indexStats[backingName] = st
	s.mu.Unlock()

	s.persistIndex(ctx, backingName, compiled)
	return compiled, nil
}

func validateDataStreamNameR62Search(name string, allowDotHidden bool) (int, string, string) {
	if name == "" {
		return http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;"
	}
	if strings.Contains(name, "#") {
		return http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("data_stream [%s] must not contain '#'", name)
	}
	if strings.HasPrefix(name, ".ds-") || strings.HasPrefix(name, ".fs-") {
		return http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("data_stream [%s] must not start with '.ds-' or '.fs-'", name)
	}
	if strings.HasPrefix(name, ".") {
		if !allowDotHidden {
			return http.StatusBadRequest, "invalid_index_name_exception", fmt.Sprintf("Invalid data stream name [%s], must not start with '.'", name)
		}
		rest := strings.TrimPrefix(name, ".")
		if reason, ok := validateESIndexName(rest); !ok {
			return http.StatusBadRequest, "invalid_index_name_exception", strings.Replace(reason, rest, name, 1)
		}
		return 0, "", ""
	}
	if reason, ok := validateESIndexName(name); !ok {
		return http.StatusBadRequest, "invalid_index_name_exception", reason
	}
	return 0, "", ""
}

func formatTSDBTemporalInstantMillisR62Search(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	return s
}

func (s *Server) createOrAutoCreateDataStreamR62Search(
	ctx context.Context,
	streamName string,
	explicitLifecycle map[string]any,
	explicitFailureStore *bool,
	isES8 bool,
	initFailureStoreAtGen1 bool,
) (map[string]any, int, string, string) {
	s.mu.RLock()
	if existing, ok := s.dataStreams[streamName]; ok {
		cp := deepCloneDocMap(existing)
		s.mu.RUnlock()
		return cp, 0, "", ""
	}
	_, idxExists := s.indices[streamName]
	aliasExists := len(s.aliases[streamName]) > 0
	tplName, winTpl, hasDS := s.findWinningDataStreamTemplateLockedR62Search(streamName)
	tplLC := s.extractMatchingTemplateLifecycleLocked(streamName)
	_, _, _, _, _, _, tplCustomSettings, winComp := s.matchingTemplateFullConfigLocked(streamName)
	s.mu.RUnlock()
	if !hasDS && winComp == nil {
		if stName, stTpl, stLC, okStack := matchingBuiltinAPMOrStackTemplateR69(s, streamName); okStack {
			tplName = stName
			winTpl = stTpl
			hasDS = true
			if tplLC == nil {
				tplLC = stLC
			}
			if len(tplCustomSettings) == 0 {
				tplCustomSettings = stTpl.EffectiveSettings()
			}
		}
	}

	if idxExists || aliasExists {
		return nil, http.StatusBadRequest, "resource_already_exists_exception", "index or alias [" + streamName + "] already exists"
	}
	if strings.Contains(streamName, "#") || strings.HasPrefix(streamName, ".ds-") || strings.HasPrefix(streamName, ".fs-") {
		if st, et, er := validateDataStreamNameR62Search(streamName, true); st != 0 {
			return nil, st, et, er
		}
	}
	if !hasDS && s.hasExplicitTargetESVersion() {
		return nil, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("no matching index template found for data stream [%s]", streamName)
	}
	hidden, allowCustomRouting, fsEnabled := extractTemplateDataStreamFlagsR62Search(winTpl.DataStream)
	if st, et, er := validateDataStreamNameR62Search(streamName, hidden); st != 0 {
		return nil, st, et, er
	}
	if explicitFailureStore != nil {
		fsEnabled = *explicitFailureStore
	}

	backingName := formatDataStreamBackingIndexNameR62Search(streamName, 1, s.hasExplicitTargetESVersion())
	backingSchema, err := s.createPhysicalBackingIndexR62Search(ctx, streamName, backingName, false, nil, nil, isES8)
	if err != nil {
		return nil, http.StatusInternalServerError, "doris_ddl_exception", err.Error()
	}

	ilmPol, preferILM, hasPreferILM := extractILMPolicyFromSettingsR62Search(tplCustomSettings)
	if !hasPreferILM {
		preferILM = true
	}
	var effLC map[string]any
	if explicitLifecycle != nil {
		effLC = explicitLifecycle
	} else if len(tplLC) > 0 {
		effLC = tplLC
	}
	dslEnabled := true
	if effLC != nil {
		if en, okB := parseOptionalBoolAny(effLC["enabled"]); okB {
			dslEnabled = en
		}
	}

	managedBy := "Unmanaged"
	nextManagedBy := "Unmanaged"
	if ilmPol != "" && (preferILM || !dslEnabled) {
		managedBy = "Index Lifecycle Management"
		nextManagedBy = "Index Lifecycle Management"
	} else if effLC != nil && dslEnabled {
		managedBy = "Data stream lifecycle"
		nextManagedBy = "Data stream lifecycle"
	}

	idxEntry := map[string]any{
		"index_name": backingName,
		"index_uuid": indexUUIDForNameRound61(backingName),
		"prefer_ilm": preferILM,
		"managed_by": managedBy,
	}
	if ilmPol != "" {
		idxEntry["ilm_policy"] = ilmPol
	}

	fsIndices := []any{}
	if fsEnabled && initFailureStoreAtGen1 {
		fsBacking := formatFailureStoreBackingIndexNameR62Search(streamName, 1)
		if _, fsErr := s.createPhysicalBackingIndexR62Search(ctx, streamName, fsBacking, true, nil, nil, isES8); fsErr == nil {
			fsIndices = append(fsIndices, map[string]any{
				"index_name": fsBacking,
				"index_uuid": indexUUIDForNameRound61(fsBacking),
				"managed_by": "Data stream lifecycle",
			})
		}
	}

	dsObj := map[string]any{
		"name":                       streamName,
		"timestamp_field":            map[string]any{"name": "@timestamp"},
		"indices":                    []any{idxEntry},
		"generation":                 1,
		"status":                     "GREEN",
		"template":                   tplName,
		"hidden":                     hidden,
		"system":                     strings.HasPrefix(streamName, "."),
		"allow_custom_routing":       allowCustomRouting,
		"replicated":                 false,
		"prefer_ilm":                 preferILM,
		"next_generation_managed_by": nextManagedBy,
		"failure_store": map[string]any{
			"enabled": fsEnabled,
			"indices": fsIndices,
		},
	}
	if ilmPol != "" {
		dsObj["ilm_policy"] = ilmPol
	}
	if winTpl.Meta != nil {
		dsObj["_meta"] = deepCloneDocMap(winTpl.Meta)
	}
	if effLC != nil {
		if dslEnabled && effLC["rollover"] == nil {
			lcCopy := deepCloneDocMap(effLC)
			lcCopy["rollover"] = map[string]any{"max_age": "7d", "max_primary_shard_size": "50gb"}
			effLC = lcCopy
		}
		dsObj["lifecycle"] = effLC
	}
	if backingSchema != nil && backingSchema.IndexMode == "time_series" {
		dsObj["time_series"] = map[string]any{
			"temporal_ranges": []any{
				map[string]any{
					"start": formatTSDBTemporalInstantMillisR62Search(backingSchema.TimeSeriesStartTime),
					"end":   formatTSDBTemporalInstantMillisR62Search(backingSchema.TimeSeriesEndTime),
				},
			},
		}
	}

	s.mu.Lock()
	if s.dataStreams == nil {
		s.dataStreams = make(map[string]map[string]any)
	}
	if _, exists := s.dataStreams[streamName]; !exists && len(s.dataStreams) >= maxAdminStoreEntriesR67 {
		s.mu.Unlock()
		return nil, http.StatusTooManyRequests, "es_rejected_execution_exception", "maximum number of data streams exceeded"
	}
	var maxSeq int64
	for _, existing := range s.dataStreams {
		if seq, okS := toInt64(existing["__created_seq"]); okS && seq > maxSeq {
			maxSeq = seq
		}
	}
	dsObj["__created_seq"] = maxSeq + 1
	s.dataStreams[streamName] = dsObj
	snap := deepCloneDocMap(dsObj)
	s.mu.Unlock()
	s.persistDataStream(ctx, streamName, snap)
	return deepCloneDocMap(snap), 0, "", ""
}

func (s *Server) enrichDataStreamResponseMapLockedR62Search(ds map[string]any) map[string]any {
	cp := deepCloneDocMap(ds)
	delete(cp, "__lazy_rollover")
	streamName, _ := cp["name"].(string)
	if _, hasFS := cp["failure_store"]; !hasFS {
		cp["failure_store"] = map[string]any{
			"enabled": false,
			"indices": []any{},
		}
	} else if fsMap, okFS := cp["failure_store"].(map[string]any); okFS {
		delete(fsMap, "__lazy_rollover")
		if fsMap["indices"] == nil {
			fsMap["indices"] = []any{}
		}
	}
	if _, hasACR := cp["allow_custom_routing"]; !hasACR {
		cp["allow_custom_routing"] = false
	}
	if _, hasTpl := cp["template"]; !hasTpl && streamName != "" {
		if tplName, winTpl, ok := s.findWinningDataStreamTemplateLockedR62Search(streamName); ok {
			cp["template"] = tplName
			if winTpl.Meta != nil && cp["_meta"] == nil {
				cp["_meta"] = deepCloneDocMap(winTpl.Meta)
			}
		}
	}
	// Refresh temporal_ranges from backing TSDB schemas if present
	if rawIndices, okI := cp["indices"].([]any); okI {
		var ranges []any
		for _, item := range rawIndices {
			if m, okM := item.(map[string]any); okM {
				bName, _ := m["index_name"].(string)
				if sc := s.indices[bName]; sc != nil && sc.IndexMode == "time_series" && sc.TimeSeriesStartTime != "" {
					ranges = append(ranges, map[string]any{
						"start": formatTSDBTemporalInstantMillisR62Search(sc.TimeSeriesStartTime),
						"end":   formatTSDBTemporalInstantMillisR62Search(sc.TimeSeriesEndTime),
					})
				}
			}
		}
		if len(ranges) > 0 {
			cp["time_series"] = map[string]any{"temporal_ranges": ranges}
		}
	}
	refreshDataStreamLifecycleManagedByLockedR63(s, cp)
	return cp
}

// validateDataStreamWriteTimestampR62Search enforces `@timestamp` presence, single-value scalar,
// and valid date format on writes targeting a data stream (`10_basic.yml`, `110_index_and_bulk_api.yml`, `150_tsdb.yml`).
func validateDataStreamWriteTimestampR62Search(rawDoc []byte, idxSchema *schema.IndexSchema) (int64, int, string, string, map[string]any) {
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawDoc))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return 0, http.StatusBadRequest, "mapper_parsing_exception", "failed to parse document body", nil
	}
	expanded := expandDottedDocForPreviewR62Search(doc)
	rawTS, exists := expanded["@timestamp"]
	if !exists || rawTS == nil {
		return 0, http.StatusBadRequest, "mapper_parsing_exception",
			"Error extracting data stream timestamp field: Failed to parse object: expecting token of type [VALUE_NUMBER, VALUE_STRING] but found [NULL]",
			map[string]any{
				"type":   "illegal_argument_exception",
				"reason": "data stream timestamp field [@timestamp] is missing",
			}
	}
	if arr, isArr := rawTS.([]any); isArr {
		if len(arr) == 0 {
			return 0, http.StatusBadRequest, "mapper_parsing_exception",
				"Error extracting data stream timestamp field: Failed to parse object: expecting token of type [VALUE_NUMBER, VALUE_STRING] but found [NULL]",
				map[string]any{
					"type":   "illegal_argument_exception",
					"reason": "data stream timestamp field [@timestamp] is missing",
				}
		}
		if len(arr) > 1 {
			return 0, http.StatusBadRequest, "mapper_parsing_exception",
				"Error extracting data stream timestamp field: data stream timestamp field [@timestamp] encountered multiple values",
				map[string]any{
					"type":   "illegal_argument_exception",
					"reason": "data stream timestamp field [@timestamp] encountered multiple values",
				}
		}
		rawTS = arr[0]
	}
	if _, isObj := rawTS.(map[string]any); isObj {
		return 0, http.StatusBadRequest, "mapper_parsing_exception",
			"Error extracting data stream timestamp field: Failed to parse object: expecting token of type [VALUE_NUMBER, VALUE_STRING] but found [START_OBJECT]",
			nil
	}
	var fmtSpec string
	if idxSchema != nil {
		if b, ok := idxSchema.Fields["@timestamp"]; ok {
			fmtSpec = b.Format
		}
	}
	valStr := strings.TrimSpace(fmt.Sprintf("%v", rawTS))
	ms, okTS := schema.ParseESDateWithFormatToEpochMillis(valStr, fmtSpec, time.Now().UTC())
	if !okTS {
		if fmtSpec == "" {
			fmtSpec = "strict_date_optional_time_nanos||strict_date_optional_time||epoch_millis"
		}
		return 0, http.StatusBadRequest, "mapper_parsing_exception",
			fmt.Sprintf("Error extracting data stream timestamp field: failed to parse date field [%s] with format [%s]", valStr, fmtSpec),
			nil
	}
	return ms, 0, "", "", nil
}

// validateDirectBackingIndexWriteR62Search blocks direct `op_type=create` or non-OCC `op_type=index`
// writes targeting `.ds-*` backing indices (`data_stream/10_basic.yml:917-925`).
func (s *Server) validateDirectBackingIndexWriteR62Search(rawTarget string, isCreate bool, hasIfSeqNoAndTerm bool) (int, string, string) {
	trimmed := strings.TrimSpace(rawTarget)
	if !strings.HasPrefix(trimmed, ".ds-") {
		return 0, "", ""
	}
	s.mu.RLock()
	owner := s.findOwningDataStreamLockedR62Search(trimmed)
	s.mu.RUnlock()
	if owner == "" {
		return 0, "", ""
	}
	if isCreate {
		return http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("index request with op_type=create targeting backing indices is disallowed, target corresponding data stream [%s] instead", owner)
	}
	if !hasIfSeqNoAndTerm {
		return http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("index request with op_type=index and no if_primary_term and if_seq_no set targeting backing indices is disallowed, target corresponding data stream [%s] instead", owner)
	}
	return 0, "", ""
}

// validateRequireDataStreamParamR62Search enforces `?require_data_stream=true` (and bulk metadata `require_data_stream`)
// per `data_stream/190_require_data_stream.yml`.
func (s *Server) validateRequireDataStreamParamR62Search(ctx context.Context, rawTarget string, isES8 bool) (bool, int, string, string) {
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return false, 0, "", ""
	}
	s.mu.RLock()
	_, isDS := s.dataStreams[target]
	_, isIdx := s.indices[target]
	aliasTargets := append([]string(nil), s.aliases[target]...)
	_, _, hasDSTpl := s.findWinningDataStreamTemplateLockedR62Search(target)
	s.mu.RUnlock()

	if isDS {
		return true, 0, "", ""
	}
	if len(aliasTargets) > 0 {
		s.mu.RLock()
		allDS := true
		for _, at := range aliasTargets {
			if s.dataStreams[at] == nil {
				allDS = false
				break
			}
		}
		s.mu.RUnlock()
		if allDS {
			return true, 0, "", ""
		}
		return false, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[%s] is not a data stream", target)
	}
	if isIdx {
		return false, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[%s] is not a data stream", target)
	}
	if !hasDSTpl {
		return false, http.StatusNotFound, "index_not_found_exception",
			fmt.Sprintf("no such index [%s] and the index creation request requires a data stream, but no matching index template with data stream template was found for it", target)
	}
	if _, st, et, er := s.createOrAutoCreateDataStreamR62Search(ctx, target, nil, nil, isES8, false); st != 0 {
		return false, st, et, er
	}
	return true, 0, "", ""
}

func (s *Server) recordMaxDataStreamTimestampR62Search(streamName string, tsMillis int64) {
	if s == nil || streamName == "" || tsMillis <= 0 {
		return
	}
	s.mu.Lock()
	ds := s.dataStreams[streamName]
	if ds == nil {
		s.mu.Unlock()
		return
	}
	prev, _ := toInt64(ds["__max_timestamp_ms"])
	var snap map[string]any
	if tsMillis > prev {
		ds["__max_timestamp_ms"] = tsMillis
		snap = deepCloneDocMap(ds)
	}
	s.mu.Unlock()
	if snap != nil {
		s.persistDataStream(context.Background(), streamName, snap)
	}
}

// isDataStreamFailureStoreEnabledR62Search checks whether `target` is an existing data stream with
// `failure_store.enabled: true` OR a not-yet-created stream matching a data-stream template with `failure_store` enabled.
func (s *Server) isDataStreamFailureStoreEnabledR62Search(target string) (enabled bool, existed bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if ds := s.dataStreams[target]; ds != nil {
		if fsObj, ok := ds["failure_store"].(map[string]any); ok {
			en, _ := parseOptionalBoolAny(fsObj["enabled"])
			return en, true
		}
		return false, true
	}
	if s.indices[target] != nil || len(s.aliases[target]) > 0 {
		return false, true
	}
	if _, winTpl, hasDS := s.findWinningDataStreamTemplateLockedR62Search(target); hasDS {
		_, _, fsEn := extractTemplateDataStreamFlagsR62Search(winTpl.DataStream)
		return fsEn, false
	}
	return false, false
}

// recordFailureStoreDocumentR62Search redirects a failed ingest or mapper/shard document into
// `.fs-<stream>-YYYY.MM.DD-00000X` when `failure_store` is enabled (`10_basic.yml`, `190_failure_store_redirection.yml`).
func (s *Server) recordFailureStoreDocumentR62Search(
	ctx context.Context,
	streamName, explicitDocID string,
	origDocBytes []byte,
	errType, errMessage string,
	executedPipelines []string,
	syncRefresh bool,
	isES8 bool,
	isIngestPreAutoCreate bool,
) (fsBackingIndex, fsDocID string, fsSeqNo int64, ok bool) {
	fsEnabled, streamExisted := s.isDataStreamFailureStoreEnabledR62Search(streamName)
	if !fsEnabled {
		return "", "", 0, false
	}
	if !streamExisted {
		if _, st, _, _ := s.createOrAutoCreateDataStreamR62Search(ctx, streamName, nil, nil, isES8, isIngestPreAutoCreate); st != 0 {
			return "", "", 0, false
		}
	}

	s.mu.Lock()
	ds := s.dataStreams[streamName]
	if ds == nil {
		s.mu.Unlock()
		return "", "", 0, false
	}
	fsObj, _ := ds["failure_store"].(map[string]any)
	if fsObj == nil {
		fsObj = map[string]any{"enabled": true, "indices": []any{}}
		ds["failure_store"] = fsObj
	}
	fsIndices, _ := fsObj["indices"].([]any)
	lazyRollover, _ := fsObj["__lazy_rollover"].(bool)
	needNewFS := len(fsIndices) == 0 || lazyRollover
	var targetFSName string
	var nextGen int
	if !needNewFS {
		if lastMap, okM := fsIndices[len(fsIndices)-1].(map[string]any); okM {
			targetFSName, _ = lastMap["index_name"].(string)
		}
		if targetFSName == "" {
			needNewFS = true
		}
	}
	if needNewFS {
		curGen, _ := toInt64(ds["generation"])
		if isIngestPreAutoCreate && len(fsIndices) == 0 && curGen <= 1 {
			nextGen = 1
		} else {
			nextGen = int(curGen) + 1
			if nextGen < 1 {
				nextGen = 1
			}
		}
		targetFSName = formatFailureStoreBackingIndexNameR62Search(streamName, nextGen)
		ds["generation"] = nextGen
		delete(fsObj, "__lazy_rollover")
		fsIndices = append(fsIndices, map[string]any{
			"index_name": targetFSName,
			"index_uuid": indexUUIDForNameRound61(targetFSName),
			"managed_by": "Data stream lifecycle",
		})
		fsObj["indices"] = fsIndices
	}
	dsSnap := deepCloneDocMap(ds)
	s.mu.Unlock()

	if needNewFS {
		if _, cErr := s.createPhysicalBackingIndexR62Search(ctx, streamName, targetFSName, true, nil, nil, isES8); cErr != nil {
			return "", "", 0, false
		}
		s.persistDataStream(ctx, streamName, dsSnap)
	}

	var srcVal any
	dec := json.NewDecoder(bytes.NewReader(origDocBytes))
	dec.UseNumber()
	if err := dec.Decode(&srcVal); err != nil || srcVal == nil {
		srcVal = string(origDocBytes)
	}
	docBlock := map[string]any{
		"index":  streamName,
		"source": srcVal,
	}
	if explicitDocID != "" {
		docBlock["id"] = explicitDocID
	}
	genID := esast.NextAutoID()
	msgDocID := explicitDocID
	if msgDocID == "" {
		msgDocID = genID
	}
	cleanMsg := enrichMapperFieldErrorWithDocIDAndPreviewR63(trimSchemaErrorPrefixR62Search(fmt.Errorf("%s", errMessage)), msgDocID, origDocBytes)
	var resolvedProcType, resolvedProcTag string
	if len(executedPipelines) > 0 {
		failPipe := executedPipelines[len(executedPipelines)-1]
		s.mu.RLock()
		pipeDef := s.pipelines[failPipe]
		s.mu.RUnlock()
		resolvedProcType, resolvedProcTag = extractFailingProcessorTypeAndTagR62Search(pipeDef, errType)
		if resolvedProcType == "fail" && errType == "ingest_processor_exception" {
			errType = "fail_processor_exception"
		}
	}
	javaExc := "org.elasticsearch.index.mapper.DocumentParsingException"
	if errType == "fail_processor_exception" || strings.Contains(errType, "processor") {
		javaExc = "org.elasticsearch.ingest.common.FailProcessorException"
	} else if errType == "mapper_parsing_exception" {
		errType = "document_parsing_exception"
	}
	errBlock := map[string]any{
		"type":        errType,
		"message":     cleanMsg,
		"stack_trace": fmt.Sprintf("%s: %s", javaExc, cleanMsg),
	}
	if len(executedPipelines) > 0 {
		failPipe := executedPipelines[len(executedPipelines)-1]
		errBlock["pipeline"] = failPipe
		errBlock["pipeline_trace"] = executedPipelines
		if resolvedProcType != "" {
			errBlock["processor_type"] = resolvedProcType
		}
		if resolvedProcTag != "" {
			errBlock["processor_tag"] = resolvedProcTag
		}
	}

	failDoc := map[string]any{
		"@timestamp": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"document":   docBlock,
		"error":      errBlock,
	}
	failBytes, mErr := json.Marshal(failDoc)
	if mErr != nil {
		return "", "", 0, false
	}
	fsSchema := s.getOrCompileReadOnlySchema(ctx, targetFSName)
	if fsSchema == nil {
		return "", "", 0, false
	}
	shredded, sErr := schema.ShredDocument(fsSchema, genID, 1, false, failBytes)
	if sErr != nil {
		return "", "", 0, false
	}
	if lErr := s.streamLoad(ctx, fsSchema.DorisTable, append(shredded, '\n'), syncRefresh); lErr != nil {
		return "", "", 0, false
	}
	seqNo := s.allocIndexSeqNo(ctx, targetFSName)
	s.recordDocWriteMetaRound60(targetFSName, genID, 1, seqNo)
	if st := s.getOrCreateIndexLiveStats(targetFSName); st != nil {
		st.indexTotal.Add(1)
	}
	return targetFSName, genID, seqNo, true
}

func extractFailingProcessorTypeAndTagR62Search(pipe map[string]any, errType string) (string, string) {
	if pipe == nil {
		if errType == "fail_processor_exception" {
			return "fail", ""
		}
		return "", ""
	}
	procs, _ := pipe["processors"].([]any)
	for _, p := range procs {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		pType, pTag, _, _, _, _ := extractIngestProcessorSpecRound60(pm)
		if pType == "pipeline" {
			continue
		}
		if errType == "fail_processor_exception" && pType != "fail" {
			continue
		}
		return pType, pTag
	}
	if errType == "fail_processor_exception" {
		return "fail", ""
	}
	return "", ""
}

func (s *Server) handleDataStreamR62Search(w http.ResponseWriter, r *http.Request) {
	_ = s.syncCatalogFromBackend(r.Context())
	name := resolveCommaDateMathTokensR62Search(strings.TrimSpace(r.PathValue("name")))
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if name == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
			return
		}
		var explicitLifecycle map[string]any
		var explicitFS *bool
		if r.Body != nil && r.ContentLength != 0 {
			bodyBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				var reqMap map[string]any
				if err := json.Unmarshal(bodyBytes, &reqMap); err != nil {
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", err.Error())
					return
				}
				if lcRaw, okLC := reqMap["lifecycle"].(map[string]any); okLC {
					lcNorm, err := normalizeAndValidateDataStreamLifecycle(lcRaw)
					if err != nil {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
						return
					}
					explicitLifecycle = lcNorm
				}
				if fsRaw, hasFS := reqMap["failure_store"]; hasFS && fsRaw != nil {
					if fsMap, okM := fsRaw.(map[string]any); okM {
						if en, okB := parseOptionalBoolAny(fsMap["enabled"]); okB {
							explicitFS = &en
						}
					} else if en, okB := parseOptionalBoolAny(fsRaw); okB {
						explicitFS = &en
					}
				}
			}
		}
		s.mu.RLock()
		_, dsExists := s.dataStreams[name]
		s.mu.RUnlock()
		if dsExists {
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", "data_stream ["+name+"] already exists")
			return
		}
		if _, st, et, er := s.createOrAutoCreateDataStreamR62Search(r.Context(), name, explicitLifecycle, explicitFS, s.isES8Mode(r), false); st != 0 {
			writeESError(w, st, et, er)
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodDelete:
		if name == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
			return
		}
		_, _, ewHidden, _, ewErr := parseExpandWildcardsFlags(r.URL.Query().Get("expand_wildcards"))
		if ewErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", ewErr.Error())
			return
		}
		// DELETE /_data_stream defaults expand_wildcards to open,hidden when explicit dot prefix or expand_wildcards includes hidden
		isWildcardOrAll := strings.ContainsAny(name, "*?") || name == "_all"
		s.mu.Lock()
		for _, tok := range strings.Split(name, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" || strings.HasPrefix(tok, "-") || strings.ContainsAny(tok, "*?") || tok == "_all" {
				continue
			}
			if okAuth, _ := s.callerAuthorizedForTargetLockedR69(r, tok, []string{"delete_index", "manage"}, false); !okAuth {
				s.mu.Unlock()
				writeESError(w, http.StatusForbidden, "security_exception", "action [indices:admin/data_stream/delete] is unauthorized for data stream ["+tok+"]")
				return
			}
		}
		var matched []string
		var unauthorizedMatched string
		var backingIndices []string
		seenBacking := make(map[string]bool)
		addBacking := func(idx string) {
			if idx != "" && !seenBacking[idx] {
				seenBacking[idx] = true
				backingIndices = append(backingIndices, idx)
			}
		}
		var missingConcrete string
		for _, tok := range strings.Split(name, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" || strings.HasPrefix(tok, "-") || strings.ContainsAny(tok, "*?") || tok == "_all" {
				continue
			}
			if _, ok := s.dataStreams[tok]; !ok && missingConcrete == "" {
				missingConcrete = tok
			}
		}
		if missingConcrete != "" && !isTruthyBoolQueryParam(r, "ignore_unavailable") {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "data_streams ["+missingConcrete+"] missing")
			return
		}
		for k, ds := range s.dataStreams {
			isHid, _ := ds["hidden"].(bool)
			if isHid && !ewHidden && isWildcardOrAll && !strings.HasPrefix(name, ".") && k != name {
				// Hidden data streams excluded from wildcard delete unless expand_wildcards=open,hidden or pattern starts with '.'
				if !strings.HasPrefix(strings.TrimSpace(name), ".") {
					continue
				}
			}
			if matchMultiWildcardWithExclusions(name, k) {
				if okAuth, _ := s.callerAuthorizedForTargetLockedR69(r, k, []string{"delete_index", "manage"}, false); !okAuth {
					if unauthorizedMatched == "" {
						unauthorizedMatched = k
					}
					continue
				}
				matched = append(matched, k)
				addBacking(k)
				if rawIndices, ok := ds["indices"].([]any); ok {
					for _, item := range rawIndices {
						if m, okM := item.(map[string]any); okM {
							if idxName, okS := m["index_name"].(string); okS {
								addBacking(idxName)
							}
						}
					}
				}
				if fsObj, okFS := ds["failure_store"].(map[string]any); okFS {
					if fsIndices, okFI := fsObj["indices"].([]any); okFI {
						for _, item := range fsIndices {
							if m, okM := item.(map[string]any); okM {
								if idxName, okS := m["index_name"].(string); okS {
									addBacking(idxName)
								}
							}
						}
					}
				}
			}
		}
		if len(matched) == 0 {
			s.mu.Unlock()
			if unauthorizedMatched != "" {
				writeESError(w, http.StatusForbidden, "security_exception", "action [indices:admin/data_stream/delete] is unauthorized for data stream ["+unauthorizedMatched+"]")
				return
			}
			if isWildcardOrAll || isTruthyBoolQueryParam(r, "ignore_unavailable") || isTruthyBoolQueryParam(r, "allow_no_indices") {
				writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "data_streams ["+name+"] missing")
			return
		}
		var tablesToDrop []*schema.IndexSchema
		modifiedAliases := make(map[string][]string)
		for _, k := range matched {
			delete(s.dataStreams, k)
			for alias := range s.aliases {
				s.removeAliasTargetLocked(alias, k)
				modifiedAliases[alias] = append([]string(nil), s.aliases[alias]...)
			}
		}
		for _, idxName := range backingIndices {
			if idx, ok := s.indices[idxName]; ok {
				tablesToDrop = append(tablesToDrop, idx)
			}
			delete(s.indices, idxName)
			delete(s.docRouting, idxName)
			delete(s.docVersions, idxName)
			delete(s.indexDefaultPipelines, idxName)
			delete(s.indexFinalPipelines, idxName)
			delete(s.closedIndices, idxName)
			delete(s.indexCustomSettings, idxName)
			delete(s.indexNextSeqNo, idxName)
			delete(s.docSeqNos, idxName)
			delete(s.docDeleted, idxName)
			delete(s.docExtTombstones, idxName)
			delete(s.unrefreshedDocs, idxName)
			delete(s.indexStats, idxName)
			for alias := range s.aliases {
				s.removeAliasTargetLocked(alias, idxName)
				modifiedAliases[alias] = append([]string(nil), s.aliases[alias]...)
			}
		}
		s.mu.Unlock()

		for _, k := range matched {
			s.deleteDataStreamCatalog(r.Context(), k)
		}
		for _, idxName := range backingIndices {
			s.deleteCatalogEntity(r.Context(), "index", idxName)
		}
		for alias, aliasTargets := range modifiedAliases {
			s.persistAlias(r.Context(), alias, aliasTargets)
		}
		for _, idx := range tablesToDrop {
			ddl := fmt.Sprintf("DROP TABLE IF EXISTS `%s`.`%s`;", schema.EscapeDorisBacktickIdent(idx.DorisDB), schema.EscapeDorisBacktickIdent(idx.DorisTable))
			_ = s.backend.ExecDDL(r.Context(), ddl)
		}
		s.queryCache.InvalidateAll()
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodHead, http.MethodGet:
		_, _, ewHidden, ewNone, ewErr := parseExpandWildcardsFlags(r.URL.Query().Get("expand_wildcards"))
		if ewErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", ewErr.Error())
			return
		}
		includeDefaults := isTruthyBoolQueryParam(r, "include_defaults")
		s.mu.RLock()
		var missingConcrete string
		concreteRequested := make(map[string]bool)
		if name != "" && name != "*" && name != "_all" {
			for _, part := range strings.Split(name, ",") {
				part = strings.TrimSpace(part)
				if part == "" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") || part == "_all" {
					continue
				}
				if okAuth, _ := s.callerAuthorizedForTargetLockedR69(r, part, []string{"view_index_metadata", "read", "monitor", "manage"}, true); !okAuth {
					s.mu.RUnlock()
					writeESError(w, http.StatusForbidden, "security_exception", "action [indices:admin/data_stream/get] is unauthorized for data stream ["+part+"]")
					return
				}
				concreteRequested[part] = true
				if _, exists := s.dataStreams[part]; !exists && missingConcrete == "" {
					missingConcrete = part
				}
			}
		}
		var list []any
		var names []string
		if !ewNone || len(concreteRequested) > 0 {
			for k, ds := range s.dataStreams {
				if ewNone && !concreteRequested[k] {
					continue
				}
				if okAuth, _ := s.callerAuthorizedForTargetLockedR69(r, k, []string{"view_index_metadata", "read", "monitor", "manage"}, true); !okAuth {
					continue
				}
				isHid, _ := ds["hidden"].(bool)
				if isHid && !ewHidden && !concreteRequested[k] {
					hasDotPat := false
					for _, p := range strings.Split(name, ",") {
						if strings.HasPrefix(strings.TrimSpace(p), ".") {
							hasDotPat = true
							break
						}
					}
					if !hasDotPat {
						continue
					}
				}
				if name == "" || matchMultiWildcardWithExclusions(name, k) {
					names = append(names, k)
				}
			}
		}
		sort.Strings(names)
		for _, k := range names {
			item := s.enrichDataStreamResponseMapLockedR62Search(s.dataStreams[k])
			delete(item, "__max_timestamp_ms")
			delete(item, "__created_seq")
			if includeDefaults && item["lifecycle"] == nil {
				item["lifecycle"] = map[string]any{"enabled": true}
			}
			list = append(list, item)
		}
		s.mu.RUnlock()

		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			if missingConcrete != "" || (name != "" && len(list) == 0) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		if missingConcrete != "" {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", "data_streams ["+missingConcrete+"] missing")
			return
		}
		if name != "" && !strings.ContainsAny(name, "*?") && !strings.HasPrefix(name, "-") && name != "_all" && len(list) == 0 {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", "data_streams ["+name+"] missing")
			return
		}
		if list == nil {
			list = []any{}
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"data_streams": list})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
	}
}

func (s *Server) handleModifyDataStreamR62Search(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var payload struct {
		Actions []map[string]map[string]any `json:"actions"`
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &payload); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
	}
	if len(payload.Actions) == 0 {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: actions are missing;")
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())

	// Validate all actions up front so multi-action modify is atomic (`170_modify_data_stream.yml`).
	s.mu.Lock()
	for _, action := range payload.Actions {
		if len(action) != 1 {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "parsing_exception", "each action must specify exactly one operation")
			return
		}
		for op, spec := range action {
			dsName, _ := spec["data_stream"].(string)
			dsName = strings.TrimSpace(dsName)
			switch op {
			case "add_backing_index", "remove_backing_index":
				idxName, _ := spec["index"].(string)
				idxName = strings.TrimSpace(idxName)
				if dsName == "" || idxName == "" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
						fmt.Sprintf("Validation Failed: 1: data_stream and index are required for [%s];", op))
					return
				}
				if !s.checkItemRBACLockedR70(r, dsName, []string{"manage"}) || !s.checkItemRBACLockedR70(r, idxName, []string{"manage"}) {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:admin/data_stream/modify] is unauthorized for data_stream [%s] and index [%s]", dsName, idxName))
					return
				}
				if op == "add_backing_index" && (!s.checkItemRBACLockedR70(r, idxName, []string{"read", "manage"}) || s.callerHasDLSOrFLSOnIndexLockedR82(r, idxName)) {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:admin/data_stream/modify] is unauthorized to attach index [%s] to data_stream [%s]", idxName, dsName))
					return
				}
				if rawFS, hasFS := spec["failure_store"]; hasFS {
					if _, okB := parseOptionalBoolAny(rawFS); !okB {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "failure_store must be a boolean")
						return
					}
				}
				isFS, _ := parseOptionalBoolAny(spec["failure_store"])
				if op == "add_backing_index" {
					if _, exists := s.indices[idxName]; !exists {
						s.mu.Unlock()
						writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+idxName+"]")
						return
					}
					if owner := s.findOwningDataStreamLockedR62Search(idxName); owner != "" {
						isOwnerFS := isFailureStoreBackingIndexLockedR63(s, owner, idxName)
						s.mu.Unlock()
						kindLabel := "backing index"
						if isOwnerFS {
							kindLabel = "failure store index"
						}
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
							fmt.Sprintf("cannot add index [%s] to data stream [%s] because it is already a %s on data stream [%s]", idxName, dsName, kindLabel, owner))
						return
					}
					for alName, alTargets := range s.aliases {
						for _, t := range alTargets {
							if t == idxName {
								s.mu.Unlock()
								writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
									fmt.Sprintf("cannot add index [%s] to data stream [%s] until its alias [%s] is removed", idxName, dsName, alName))
								return
							}
						}
					}
				} else {
					ds := s.dataStreams[dsName]
					if ds == nil {
						s.mu.Unlock()
						writeESError(w, http.StatusNotFound, "resource_not_found_exception", "data_stream ["+dsName+"] missing")
						return
					}
					if isFS {
						foundInFS := false
						if fsObj, okFS := ds["failure_store"].(map[string]any); okFS {
							fsIndices, _ := fsObj["indices"].([]any)
							for _, item := range fsIndices {
								if m, okM := item.(map[string]any); okM && m["index_name"] == idxName {
									foundInFS = true
									break
								}
							}
						}
						if !foundInFS {
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
								fmt.Sprintf("index [%s] not found in data stream [%s]", idxName, dsName))
							return
						}
					} else {
						rawIndices, _ := ds["indices"].([]any)
						foundInDS := false
						for _, item := range rawIndices {
							if m, okM := item.(map[string]any); okM && m["index_name"] == idxName {
								foundInDS = true
								break
							}
						}
						if len(rawIndices) > 0 {
							if lastM, okM := rawIndices[len(rawIndices)-1].(map[string]any); okM && lastM["index_name"] == idxName {
								s.mu.Unlock()
								writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
									fmt.Sprintf("cannot remove backing index [%s] of data stream [%s] because it is the write index", idxName, dsName))
								return
							}
						}
						if !foundInDS {
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
								fmt.Sprintf("index [%s] not found in data stream [%s]", idxName, dsName))
							return
						}
					}
				}
			case "data_stream_options":
				if dsName == "" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: data_stream is required;")
					return
				}
				if !s.checkItemRBACLockedR70(r, dsName, []string{"manage"}) {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:admin/data_stream/modify] is unauthorized for data stream [%s]", dsName))
					return
				}
				if s.dataStreams[dsName] == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "data_stream ["+dsName+"] missing")
					return
				}
				for sk, sv := range spec {
					switch sk {
					case "data_stream":
					case "failure_store":
						if fsMap, okM := sv.(map[string]any); okM {
							for fk := range fsMap {
								if fk != "enabled" {
									s.mu.Unlock()
									writeESError(w, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("unknown field [%s] in failure_store", fk))
									return
								}
							}
							if _, okB := parseOptionalBoolAny(fsMap["enabled"]); !okB {
								s.mu.Unlock()
								writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "failure_store.enabled must be a boolean")
								return
							}
						} else if _, okB := parseOptionalBoolAny(sv); !okB {
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "failure_store must be a boolean or object")
							return
						}
					default:
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("[data_stream_options] unknown field [%s]", sk))
						return
					}
				}
			default:
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("unknown modify data stream action [%s]", op))
				return
			}
		}
	}

	modifiedDS := make(map[string]map[string]any)
	modifiedIdxHidden := make(map[string]bool)
	for _, action := range payload.Actions {
		for op, spec := range action {
			dsName := strings.TrimSpace(fmt.Sprintf("%v", spec["data_stream"]))
			switch op {
			case "add_backing_index":
				idxName := strings.TrimSpace(fmt.Sprintf("%v", spec["index"]))
				isFS, _ := parseOptionalBoolAny(spec["failure_store"])
				ds := s.dataStreams[dsName]
				if ds == nil {
					ds = map[string]any{
						"name":            dsName,
						"timestamp_field": map[string]any{"name": "@timestamp"},
						"indices":         []any{},
						"generation":      1,
						"status":          "GREEN",
						"hidden":          false,
						"system":          false,
						"replicated":      false,
						"failure_store":   map[string]any{"enabled": isFS, "indices": []any{}},
					}
					s.dataStreams[dsName] = ds
				}
				if isFS {
					fsObj, _ := ds["failure_store"].(map[string]any)
					if fsObj == nil {
						fsObj = map[string]any{"enabled": true, "indices": []any{}}
					}
					curFS, _ := fsObj["indices"].([]any)
					newFSEntry := map[string]any{
						"index_name": idxName,
						"index_uuid": indexUUIDForNameRound61(idxName),
						"managed_by": "Unmanaged",
					}
					updatedFS := make([]any, 0, len(curFS)+1)
					updatedFS = append(updatedFS, newFSEntry)
					updatedFS = append(updatedFS, curFS...)
					fsObj["indices"] = updatedFS
					ds["failure_store"] = fsObj
				} else {
					curIndices, _ := ds["indices"].([]any)
					newEntry := map[string]any{
						"index_name": idxName,
						"index_uuid": indexUUIDForNameRound61(idxName),
						"prefer_ilm": true,
						"managed_by": "Unmanaged",
					}
					updated := make([]any, 0, len(curIndices)+1)
					updated = append(updated, newEntry)
					updated = append(updated, curIndices...)
					ds["indices"] = updated
				}
				if s.indexCustomSettings == nil {
					s.indexCustomSettings = make(map[string]map[string]any)
				}
				if s.indexCustomSettings[idxName] == nil {
					s.indexCustomSettings[idxName] = make(map[string]any)
				}
				s.indexCustomSettings[idxName]["hidden"] = "true"
				modifiedIdxHidden[idxName] = true
				modifiedDS[dsName] = deepCloneDocMap(ds)

			case "remove_backing_index":
				idxName := strings.TrimSpace(fmt.Sprintf("%v", spec["index"]))
				isFS, _ := parseOptionalBoolAny(spec["failure_store"])
				ds := s.dataStreams[dsName]
				if isFS {
					if fsObj, okFS := ds["failure_store"].(map[string]any); okFS {
						if rawFS, okI := fsObj["indices"].([]any); okI {
							kept := make([]any, 0, len(rawFS))
							for _, item := range rawFS {
								if m, okM := item.(map[string]any); okM && m["index_name"] == idxName {
									continue
								}
								kept = append(kept, item)
							}
							fsObj["indices"] = kept
						}
					}
				} else if rawIndices, okI := ds["indices"].([]any); okI {
					kept := make([]any, 0, len(rawIndices))
					for _, item := range rawIndices {
						if m, okM := item.(map[string]any); okM && m["index_name"] == idxName {
							continue
						}
						kept = append(kept, item)
					}
					ds["indices"] = kept
				}
				if s.indexCustomSettings[idxName] != nil {
					s.indexCustomSettings[idxName]["hidden"] = "false"
				}
				modifiedDS[dsName] = deepCloneDocMap(ds)

			case "data_stream_options":
				ds := s.dataStreams[dsName]
				var en bool
				if fsMap, okM := spec["failure_store"].(map[string]any); okM {
					en, _ = parseOptionalBoolAny(fsMap["enabled"])
				} else {
					en, _ = parseOptionalBoolAny(spec["failure_store"])
				}
				fsObj, _ := ds["failure_store"].(map[string]any)
				if fsObj == nil {
					fsObj = map[string]any{"indices": []any{}}
				}
				fsObj["enabled"] = en
				if fsObj["indices"] == nil {
					fsObj["indices"] = []any{}
				}
				ds["failure_store"] = fsObj
				modifiedDS[dsName] = deepCloneDocMap(ds)
			}
		}
	}
	if s.hasExplicitTargetESVersion() {
		for dsName := range modifiedDS {
			if ds := s.dataStreams[dsName]; ds != nil {
				incrementDataStreamGenLockedR63(ds)
				modifiedDS[dsName] = deepCloneDocMap(ds)
			}
		}
	}
	s.mu.Unlock()

	for dsName, snap := range modifiedDS {
		s.persistDataStream(r.Context(), dsName, snap)
	}
	s.queryCache.InvalidateAll()
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
}

func (s *Server) handleRolloverR62Search(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	alias := resolveESIndexDateMathR62Search(strings.TrimSpace(r.PathValue("alias")))
	explicitNewIndex := resolveESIndexDateMathR62Search(strings.TrimSpace(r.PathValue("new_index")))
	targetFailureStore := isTruthyBoolQueryParam(r, "target_failure_store")
	lazyFlag := isTruthyBoolQueryParam(r, "lazy")
	dryRun, _, dryErr := parseStrictQueryBoolParamRound59(r, "dry_run")
	if dryErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", dryErr.Error())
		return
	}

	_ = s.syncCatalogFromBackend(r.Context())
	s.mu.RLock()
	rawDS, isDS := s.dataStreams[alias]
	var dsObj map[string]any
	if isDS && rawDS != nil {
		dsObj = deepCloneDocMap(rawDS)
	}
	s.mu.RUnlock()

	if !isDS {
		if targetFailureStore {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("target_failure_store=true is only supported on data streams, but [%s] is not a data stream", alias))
			return
		}
		s.handleRollover(w, r)
		return
	}
	if explicitNewIndex != "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "rollover with new_index_name is not supported for data streams")
		return
	}

	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var reqBody struct {
		Conditions map[string]any `json:"conditions"`
		DryRun     *bool          `json:"dry_run,omitempty"`
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		var rawMap map[string]any
		if err := json.Unmarshal(bodyBytes, &rawMap); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		for k := range rawMap {
			if k != "conditions" && k != "dry_run" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("data stream rollover does not support [%s]", k))
				return
			}
		}
		if err := json.Unmarshal(bodyBytes, &reqBody); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
	}
	if reqBody.DryRun != nil && *reqBody.DryRun {
		dryRun = true
	}

	if targetFailureStore {
		s.mu.RLock()
		curDS := s.dataStreams[alias]
		if curDS == nil {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "data_stream ["+alias+"] missing")
			return
		}
		var fsIndices []any
		if fsMap, okFS := curDS["failure_store"].(map[string]any); okFS {
			fsIndices, _ = fsMap["indices"].([]any)
		}
		curGen, _ := toInt64(curDS["generation"])
		s.mu.RUnlock()

		if len(fsIndices) == 0 && len(reqBody.Conditions) > 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"Rolling over/initializing an empty failure store is only supported without conditions.")
			return
		}
		oldFS := "_none_"
		if len(fsIndices) > 0 {
			if m, okM := fsIndices[len(fsIndices)-1].(map[string]any); okM {
				oldFS, _ = m["index_name"].(string)
			}
		}
		if lazyFlag {
			if len(reqBody.Conditions) > 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"lazy rollover does not support conditions")
				return
			}
			if !dryRun {
				var lazySnap map[string]any
				s.mu.Lock()
				if liveDS := s.dataStreams[alias]; liveDS != nil {
					fsMap, _ := liveDS["failure_store"].(map[string]any)
					if fsMap == nil {
						fsMap = map[string]any{"enabled": true, "indices": []any{}}
						liveDS["failure_store"] = fsMap
					}
					fsMap["__lazy_rollover"] = true
					lazySnap = deepCloneDocMap(liveDS)
				}
				s.mu.Unlock()
				if lazySnap != nil {
					s.persistDataStream(r.Context(), alias, lazySnap)
				}
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"acknowledged":        true,
				"shards_acknowledged": false,
				"old_index":           oldFS,
				"new_index":           nil,
				"rolled_over":         false,
				"dry_run":             dryRun,
				"conditions":          map[string]bool{},
			})
			return
		}

		condResults := make(map[string]bool)
		shouldRoll := len(reqBody.Conditions) == 0
		if len(reqBody.Conditions) > 0 {
			evalIdx := oldFS
			if evalIdx == "_none_" {
				evalIdx = ""
			}
			var condErr error
			condResults, shouldRoll, condErr = s.evaluateRolloverConditionsRound59(r.Context(), evalIdx, reqBody.Conditions)
			if condErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", condErr.Error())
				return
			}
		}
		nextGen := int(curGen) + 1
		newFS := formatFailureStoreBackingIndexNameR62Search(alias, nextGen)
		if dryRun || !shouldRoll {
			ack := dryRun
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"acknowledged":        ack,
				"shards_acknowledged": false,
				"old_index":           oldFS,
				"new_index":           newFS,
				"rolled_over":         false,
				"dry_run":             dryRun,
				"conditions":          condResults,
			})
			return
		}
		if _, err := s.createPhysicalBackingIndexR62Search(r.Context(), alias, newFS, true, nil, nil, s.isES8Mode(r)); err != nil {
			writeESError(w, http.StatusInternalServerError, "doris_ddl_exception", err.Error())
			return
		}
		s.mu.Lock()
		liveDS := s.dataStreams[alias]
		if liveDS == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "data_stream ["+alias+"] missing")
			return
		}
		liveDS["generation"] = nextGen
		fsMap, _ := liveDS["failure_store"].(map[string]any)
		if fsMap == nil {
			fsMap = map[string]any{"enabled": false, "indices": []any{}}
			liveDS["failure_store"] = fsMap
		}
		delete(fsMap, "__lazy_rollover")
		curFSList, _ := fsMap["indices"].([]any)
		curFSList = append(curFSList, map[string]any{
			"index_name": newFS,
			"index_uuid": indexUUIDForNameRound61(newFS),
			"managed_by": "Data stream lifecycle",
		})
		fsMap["indices"] = curFSList
		snap := deepCloneDocMap(liveDS)
		s.mu.Unlock()
		s.persistDataStream(r.Context(), alias, snap)
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"acknowledged":        true,
			"shards_acknowledged": true,
			"old_index":           oldFS,
			"new_index":           newFS,
			"rolled_over":         true,
			"dry_run":             false,
			"conditions":          condResults,
		})
		return
	}

	// Normal data stream rollover (`.ds-<stream>-YYYY.MM.DD-00000X`)
	var oldIdx string
	if rawIndices, okI := dsObj["indices"].([]any); okI && len(rawIndices) > 0 {
		if m, okM := rawIndices[len(rawIndices)-1].(map[string]any); okM {
			oldIdx, _ = m["index_name"].(string)
		}
	}
	if oldIdx == "" {
		oldIdx = alias
	}
	if lazyFlag {
		if len(reqBody.Conditions) > 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"lazy rollover does not support conditions")
			return
		}
		if !dryRun {
			var lazySnap map[string]any
			s.mu.Lock()
			if liveDS := s.dataStreams[alias]; liveDS != nil {
				liveDS["__lazy_rollover"] = true
				lazySnap = deepCloneDocMap(liveDS)
			}
			s.mu.Unlock()
			if lazySnap != nil {
				s.persistDataStream(r.Context(), alias, lazySnap)
			}
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"acknowledged":        true,
			"shards_acknowledged": false,
			"old_index":           oldIdx,
			"new_index":           nil,
			"rolled_over":         false,
			"dry_run":             dryRun,
			"conditions":          map[string]bool{},
		})
		return
	}

	condResults := make(map[string]bool)
	shouldRoll := len(reqBody.Conditions) == 0
	var condErr error
	if len(reqBody.Conditions) > 0 {
		condResults, shouldRoll, condErr = s.evaluateRolloverConditionsRound59(r.Context(), oldIdx, reqBody.Conditions)
	}
	if condErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", condErr.Error())
		return
	}
	curGen, _ := toInt64(dsObj["generation"])
	nextGen := int(curGen) + 1
	if nextGen < 2 {
		nextGen = 2
	}
	newIdx := formatDataStreamBackingIndexNameR62Search(alias, nextGen, s.hasExplicitTargetESVersion())
	if dryRun || !shouldRoll {
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"acknowledged":        dryRun,
			"shards_acknowledged": false,
			"old_index":           oldIdx,
			"new_index":           newIdx,
			"rolled_over":         false,
			"dry_run":             dryRun,
			"conditions":          condResults,
		})
		return
	}

	newSchema, err := s.createPhysicalBackingIndexR62Search(r.Context(), alias, newIdx, false, nil, nil, s.isES8Mode(r))
	if err != nil {
		writeESError(w, http.StatusInternalServerError, "doris_ddl_exception", err.Error())
		return
	}

	s.mu.Lock()
	liveDS := s.dataStreams[alias]
	if liveDS == nil {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "data_stream ["+alias+"] missing")
		return
	}
	liveDS["generation"] = nextGen
	preferILM, _ := liveDS["prefer_ilm"].(bool)
	nextManagedBy, _ := liveDS["next_generation_managed_by"].(string)
	if nextManagedBy == "" {
		nextManagedBy = "Unmanaged"
	}
	newEntry := map[string]any{
		"index_name": newIdx,
		"index_uuid": indexUUIDForNameRound61(newIdx),
		"prefer_ilm": preferILM,
		"managed_by": nextManagedBy,
	}
	if ilmPol, okP := liveDS["ilm_policy"].(string); okP && ilmPol != "" {
		newEntry["ilm_policy"] = ilmPol
	}
	curIndices, _ := liveDS["indices"].([]any)
	liveDS["indices"] = append(curIndices, newEntry)
	appendDataStreamTemporalRangeLockedR66(liveDS, newSchema)
	snap := deepCloneDocMap(liveDS)
	s.mu.Unlock()

	s.persistDataStream(r.Context(), alias, snap)
	s.queryCache.InvalidateAll()
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"acknowledged":        true,
		"shards_acknowledged": true,
		"old_index":           oldIdx,
		"new_index":           newIdx,
		"rolled_over":         true,
		"dry_run":             false,
		"conditions":          condResults,
	})
}

func (s *Server) handleMigrateToDataStreamR62Search(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())
	s.mu.Lock()
	if !s.checkItemRBACLockedR70(r, name, []string{"manage"}) {
		s.mu.Unlock()
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/data_stream/migrate] is unauthorized for [%s]", name))
		return
	}
	if _, alreadyDS := s.dataStreams[name]; alreadyDS {
		s.mu.Unlock()
		writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", "data_stream ["+name+"] already exists")
		return
	}
	if _, isConcreteIdx := s.indices[name]; isConcreteIdx {
		s.mu.Unlock()
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[%s] is an index, not an alias", name))
		return
	}
	targets := append([]string(nil), s.aliases[name]...)
	for _, tgt := range targets {
		if !s.checkItemRBACLockedR70(r, tgt, []string{"manage"}) {
			s.mu.Unlock()
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:admin/data_stream/migrate] is unauthorized on index [%s]", tgt))
			return
		}
	}
	if len(targets) == 0 {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "index_not_found_exception", "alias ["+name+"] missing")
		return
	}
	tplName, winTpl, hasDSTpl := s.findWinningDataStreamTemplateLockedR62Search(name)
	if !hasDSTpl && s.hasExplicitTargetESVersion() {
		s.mu.Unlock()
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("no matching index template found for data stream [%s]", name))
		return
	}
	// Verify alias has a write index if multiple indices exist
	metaByIdx := s.aliasMeta[name]
	writeIdx := ""
	if len(targets) == 1 {
		if metaByIdx != nil && metaByIdx[targets[0]].IsWriteIndex != nil && !*metaByIdx[targets[0]].IsWriteIndex {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("no write index is defined for alias [%s]", name))
			return
		}
		writeIdx = targets[0]
	} else {
		for _, t := range targets {
			if metaByIdx != nil && metaByIdx[t].IsWriteIndex != nil && *metaByIdx[t].IsWriteIndex {
				writeIdx = t
				break
			}
		}
		if writeIdx == "" {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("no write index is defined for alias [%s]", name))
			return
		}
	}
	// Order targets with writeIdx last
	ordered := make([]string, 0, len(targets))
	for _, t := range targets {
		if t != writeIdx {
			ordered = append(ordered, t)
		}
	}
	sort.Strings(ordered)
	ordered = append(ordered, writeIdx)

	idxList := make([]any, 0, len(ordered))
	for _, t := range ordered {
		idxList = append(idxList, map[string]any{
			"index_name": t,
			"index_uuid": indexUUIDForNameRound61(t),
			"prefer_ilm": true,
			"managed_by": "Unmanaged",
		})
		if s.indexCustomSettings == nil {
			s.indexCustomSettings = make(map[string]map[string]any)
		}
		if s.indexCustomSettings[t] == nil {
			s.indexCustomSettings[t] = make(map[string]any)
		}
		s.indexCustomSettings[t]["hidden"] = "true"
	}
	hidden, allowCR, fsEn := extractTemplateDataStreamFlagsR62Search(winTpl.DataStream)
	dsObj := map[string]any{
		"name":                       name,
		"timestamp_field":            map[string]any{"name": "@timestamp"},
		"indices":                    idxList,
		"generation":                 len(ordered),
		"status":                     "GREEN",
		"template":                   tplName,
		"hidden":                     hidden,
		"system":                     false,
		"allow_custom_routing":       allowCR,
		"replicated":                 false,
		"prefer_ilm":                 true,
		"next_generation_managed_by": "Unmanaged",
		"failure_store": map[string]any{
			"enabled": fsEn,
			"indices": []any{},
		},
	}
	if s.dataStreams == nil {
		s.dataStreams = make(map[string]map[string]any)
	}
	if _, exists := s.dataStreams[name]; !exists && len(s.dataStreams) >= maxAdminStoreEntriesR67 {
		s.mu.Unlock()
		writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "maximum number of data streams exceeded")
		return
	}
	migratedSchemas := make(map[string]*schema.IndexSchema, len(ordered))
	for _, t := range ordered {
		if sc := s.indices[t]; sc != nil {
			migratedSchemas[t] = sc
		}
	}
	s.dataStreams[name] = dsObj
	dsSnap := deepCloneDocMap(dsObj)
	delete(s.aliases, name)
	delete(s.aliasMeta, name)
	s.mu.Unlock()

	for t, sc := range migratedSchemas {
		s.persistIndex(r.Context(), t, sc)
	}
	s.persistDataStream(r.Context(), name, dsSnap)
	s.persistAlias(r.Context(), name, nil)
	s.queryCache.InvalidateAll()
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
}

func (s *Server) handleDataStreamsStatsR62Search(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())
	pattern := strings.TrimSpace(r.PathValue("name"))
	if pattern == "" {
		pattern = "*"
	}
	human := isTruthyBoolQueryParam(r, "human")

	s.mu.RLock()
	var missingConcrete string
	if pattern != "*" && pattern != "_all" {
		for _, p := range strings.Split(pattern, ",") {
			p = strings.TrimSpace(p)
			if p == "" || strings.HasPrefix(p, "-") || strings.ContainsAny(p, "*?") || p == "_all" {
				continue
			}
			if okAuth, _ := s.callerAuthorizedForTargetLockedR69(r, p, []string{"monitor", "view_index_metadata", "read", "manage"}, true); !okAuth {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception", "action [indices:monitor/data_stream/stats] is unauthorized for data stream ["+p+"]")
				return
			}
			if s.dataStreams[p] == nil && missingConcrete == "" {
				missingConcrete = p
			}
		}
	}
	if missingConcrete != "" && !isTruthyBoolQueryParam(r, "ignore_unavailable") {
		s.mu.RUnlock()
		writeESError(w, http.StatusNotFound, "index_not_found_exception", "data_streams ["+missingConcrete+"] missing")
		return
	}
	var names []string
	for k := range s.dataStreams {
		if matchMultiWildcardWithExclusions(pattern, k) {
			if okAuth, _ := s.callerAuthorizedForTargetLockedR69(r, k, []string{"monitor", "view_index_metadata", "read", "manage"}, true); !okAuth {
				continue
			}
			names = append(names, k)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		si, _ := toInt64(s.dataStreams[names[i]]["__created_seq"])
		sj, _ := toInt64(s.dataStreams[names[j]]["__created_seq"])
		if si != sj {
			return si < sj
		}
		return names[i] < names[j]
	})
	dsSnapshots := make(map[string]map[string]any, len(names))
	for _, n := range names {
		dsSnapshots[n] = deepCloneDocMap(s.dataStreams[n])
	}
	s.mu.RUnlock()

	var totalBacking, totalShards, totalStoreBytes int64
	streamsOut := make([]any, 0, len(names))
	for _, n := range names {
		ds := dsSnapshots[n]
		rawIndices, _ := ds["indices"].([]any)
		var bCount int64
		var sBytes int64
		maxTS, _ := toInt64(ds["__max_timestamp_ms"])
		for _, item := range rawIndices {
			m, okM := item.(map[string]any)
			if !okM {
				continue
			}
			bIdx, _ := m["index_name"].(string)
			if bIdx == "" {
				continue
			}
			bCount++
			numShards, numReplicas, _ := s.getIndexShardAndReplicaCounts(bIdx)
			totalShards += int64(numShards * (1 + numReplicas))
			_, idxBytes := s.computeLiveIndexDocCountAndStoreBytesRound59(r.Context(), bIdx, true)
			sBytes += idxBytes
		}
		if fsObj, okFS := ds["failure_store"].(map[string]any); okFS {
			if fsIndices, okFI := fsObj["indices"].([]any); okFI {
				for _, item := range fsIndices {
					if m, okM := item.(map[string]any); okM {
						fIdx, _ := m["index_name"].(string)
						if fIdx != "" {
							numShards, numReplicas, _ := s.getIndexShardAndReplicaCounts(fIdx)
							totalShards += int64(numShards * (1 + numReplicas))
						}
					}
				}
			}
		}
		totalBacking += bCount
		totalStoreBytes += sBytes
		entry := map[string]any{
			"data_stream":        n,
			"backing_indices":    bCount,
			"store_size_bytes":   sBytes,
			"maximum_timestamp":  maxTS,
			"total_store_size":   fmt.Sprintf("%db", sBytes),
			"failure_store_size": int64(0),
		}
		if human {
			entry["store_size"] = fmt.Sprintf("%db", sBytes)
			if maxTS > 0 {
				entry["maximum_timestamp_string"] = time.UnixMilli(maxTS).UTC().Format("2006-01-02T15:04:05.000Z")
			}
		}
		if !human {
			delete(entry, "total_store_size")
		}
		streamsOut = append(streamsOut, entry)
	}
	if totalShards == 0 && len(names) > 0 {
		totalShards = int64(len(names))
	}
	resp := map[string]any{
		"_shards": map[string]any{
			"total":      totalShards,
			"successful": totalShards,
			"failed":     0,
		},
		"data_stream_count":      len(names),
		"backing_indices":        totalBacking,
		"total_store_size_bytes": totalStoreBytes,
		"data_streams":           streamsOut,
	}
	if human {
		resp["total_store_size"] = fmt.Sprintf("%db", totalStoreBytes)
	}
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

func (s *Server) handleResolveIndexR62Search(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	rawName := strings.TrimSpace(r.PathValue("name"))
	if rawName == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
		return
	}
	rawName = resolveCommaDateMathTokensR62Search(rawName)
	rawEW := strings.TrimSpace(r.URL.Query().Get("expand_wildcards"))
	if rawEW == "" {
		rawEW = "open"
	}
	ewOpen, ewClosed, ewHidden, ewNone, ewErr := parseExpandWildcardsFlags(rawEW)
	if ewErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", ewErr.Error())
		return
	}

	_ = s.syncCatalogFromBackend(r.Context())
	if strings.Contains(rawName, ":") {
		s.handleResolveIndexRound58(w, r)
		return
	}

	tokens := splitCommaTrimmedTokens([]string{rawName})
	var posPats, negPats []string
	concretePos := make(map[string]bool)
	hasExplicitDotPos := false
	for _, tok := range tokens {
		if strings.HasPrefix(tok, "-") && len(tok) > 1 {
			negPats = append(negPats, tok[1:])
		} else {
			posPats = append(posPats, tok)
			if strings.HasPrefix(tok, ".") {
				hasExplicitDotPos = true
			}
			if !strings.ContainsAny(tok, "*?") && tok != "_all" {
				concretePos[tok] = true
			}
		}
	}
	matchesExpr := func(candidate string) bool {
		if ewNone {
			if !concretePos[candidate] {
				return false
			}
		} else {
			matched := false
			for _, p := range posPats {
				if p == "_all" || p == "*" || matchWildcardPattern(p, candidate) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
		for _, np := range negPats {
			if np == "_all" || np == "*" || matchWildcardPattern(np, candidate) {
				return false
			}
		}
		return true
	}

	s.mu.RLock()
	indicesOut := make([]map[string]any, 0)
	aliasesOut := make([]map[string]any, 0)
	dataStreamsOut := make([]map[string]any, 0)

	var idxNames []string
	for k := range s.indices {
		idxNames = append(idxNames, k)
	}
	sort.Strings(idxNames)
	resolvePrivs := []string{"view_index_metadata", "read", "manage"}
	for _, idxName := range idxNames {
		if !matchesExpr(idxName) {
			continue
		}
		if okAuth, _ := s.callerAuthorizedForTargetLockedR69(r, idxName, resolvePrivs, false); !okAuth {
			continue
		}
		isClosed := s.closedIndices[idxName]
		dsOwner := s.findOwningDataStreamLockedR62Search(idxName)
		isHidden := s.isIndexExplicitlyHiddenLocked(idxName) ||
			strings.HasPrefix(idxName, ".") ||
			dsOwner != ""
		if !concretePos[idxName] {
			if isHidden && !ewHidden && !hasExplicitDotPos {
				continue
			}
			if isClosed && !ewClosed {
				continue
			}
			if !isClosed && !ewOpen {
				continue
			}
		}
		var attrs []string
		if isHidden {
			attrs = append(attrs, "hidden")
		}
		if isClosed {
			attrs = append(attrs, "closed")
		} else {
			attrs = append(attrs, "open")
		}
		sort.Strings(attrs)
		entry := map[string]any{
			"name":       idxName,
			"attributes": attrs,
			"open":       !isClosed,
		}
		if !s.hasExplicitTargetESVersion() {
			if isClosed {
				entry["state"] = "close"
			} else {
				entry["state"] = "open"
			}
			entry["hidden"] = isHidden
		}
		var matchingAliases []string
		for al, alTargets := range s.aliases {
			for _, t := range alTargets {
				if t == idxName {
					isAlHidden := false
					if metaByIdx := s.aliasMeta[al]; metaByIdx != nil && metaByIdx[idxName].IsHidden != nil && *metaByIdx[idxName].IsHidden {
						isAlHidden = true
					}
					if isAlHidden && !ewHidden && !hasExplicitDotPos && !concretePos[al] {
						continue
					}
					matchingAliases = append(matchingAliases, al)
				} else if dsOwner != "" && t == dsOwner {
					matchingAliases = append(matchingAliases, al)
				}
			}
		}
		if len(matchingAliases) > 0 {
			sort.Strings(matchingAliases)
			entry["aliases"] = matchingAliases
		}
		if dsOwner != "" {
			entry["data_stream"] = dsOwner
		}
		indicesOut = append(indicesOut, entry)
	}

	var aliasNames []string
	for al := range s.aliases {
		if len(s.aliases[al]) > 0 {
			aliasNames = append(aliasNames, al)
		}
	}
	sort.Strings(aliasNames)
	for _, al := range aliasNames {
		if !matchesExpr(al) {
			continue
		}
		targets := append([]string(nil), s.aliases[al]...)
		sort.Strings(targets)
		anyOpen, anyClosed := false, false
		allHidden := len(targets) > 0
		for _, t := range targets {
			if ds := s.dataStreams[t]; ds != nil {
				anyOpen = true
				if h, _ := ds["hidden"].(bool); !h {
					allHidden = false
				}
				continue
			}
			if s.closedIndices[t] {
				anyClosed = true
			} else {
				anyOpen = true
			}
			isTHidden := s.isIndexExplicitlyHiddenLocked(t) || strings.HasPrefix(t, ".")
			if metaByIdx := s.aliasMeta[al]; metaByIdx != nil && metaByIdx[t].IsHidden != nil && *metaByIdx[t].IsHidden {
				isTHidden = true
			}
			if !isTHidden {
				allHidden = false
			}
		}
		if !concretePos[al] {
			if allHidden && !ewHidden && !hasExplicitDotPos {
				continue
			}
			if (!anyOpen || !ewOpen) && (!anyClosed || !ewClosed) {
				continue
			}
		}
		aliasesOut = append(aliasesOut, map[string]any{
			"name":    al,
			"indices": targets,
		})
	}
	var filteredAliasesOut []map[string]any
	for _, aEntry := range aliasesOut {
		alName, _ := aEntry["name"].(string)
		okAlias, _ := s.callerAuthorizedForTargetLockedR69(r, alName, resolvePrivs, false)
		var authTargets []string
		for _, t := range aEntry["indices"].([]string) {
			if okAuth, _ := s.callerAuthorizedForTargetLockedR69(r, t, resolvePrivs, false); okAuth || okAlias {
				authTargets = append(authTargets, t)
			}
		}
		if okAlias || len(authTargets) > 0 {
			aEntry["indices"] = authTargets
			filteredAliasesOut = append(filteredAliasesOut, aEntry)
		}
	}
	if filteredAliasesOut == nil {
		filteredAliasesOut = []map[string]any{}
	}
	aliasesOut = filteredAliasesOut

	var dsNames []string
	for dsName := range s.dataStreams {
		dsNames = append(dsNames, dsName)
	}
	sort.Strings(dsNames)
	for _, dsName := range dsNames {
		if !matchesExpr(dsName) {
			continue
		}
		if okAuth, _ := s.callerAuthorizedForTargetLockedR69(r, dsName, resolvePrivs, false); !okAuth {
			continue
		}
		ds := s.dataStreams[dsName]
		isDSHidden, _ := ds["hidden"].(bool)
		if strings.HasPrefix(dsName, ".") {
			isDSHidden = true
		}
		if !concretePos[dsName] {
			if !ewOpen {
				continue
			}
			if isDSHidden && !ewHidden && !hasExplicitDotPos {
				continue
			}
		}
		backing := extractDataStreamBackingIndexNames(ds)
		if len(backing) == 0 {
			backing = []string{}
		}
		dsEntry := map[string]any{
			"name":            dsName,
			"backing_indices": backing,
			"timestamp_field": "@timestamp",
		}
		var dsAliases []string
		for al, targets := range s.aliases {
			for _, t := range targets {
				if t == dsName {
					dsAliases = append(dsAliases, al)
					break
				}
			}
		}
		if len(dsAliases) > 0 {
			sort.Strings(dsAliases)
			dsEntry["aliases"] = dsAliases
		}
		dataStreamsOut = append(dataStreamsOut, dsEntry)
	}
	s.mu.RUnlock()

	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"indices":      indicesOut,
		"aliases":      aliasesOut,
		"data_streams": dataStreamsOut,
	})
}

func (s *Server) shredDocumentCopyOnWriteAutoDimsWithRoutingR71(
	ctx context.Context,
	indexName string,
	idxSchema *schema.IndexSchema,
	docID string,
	nextVer int64,
	isDelete bool,
	docPayload json.RawMessage,
	routing string,
) ([]byte, *schema.IndexSchema, error) {
	if !isDelete && len(docPayload) > 0 && idxSchema != nil {
		updated, err := s.applyCopyOnWriteAutoDimsR62Search(ctx, indexName, idxSchema, [][]byte{docPayload})
		if err != nil {
			return nil, idxSchema, err
		}
		idxSchema = updated
	}
	shredded, err := schema.ShredDocumentWithOptions(idxSchema, docID, nextVer, isDelete, docPayload, time.Time{}, routing)
	if err != nil {
		return nil, idxSchema, err
	}
	if !isDelete {
		shredded = s.postProcessShreddedRowWave3R63(indexName, idxSchema, docPayload, routing, shredded)
	}
	return shredded, idxSchema, nil
}

func appendDataStreamTemporalRangeLockedR66(liveDS map[string]any, newSchema *schema.IndexSchema) {
	if liveDS == nil || newSchema == nil || newSchema.IndexMode != "time_series" {
		return
	}
	tsObj, ok := liveDS["time_series"].(map[string]any)
	if !ok || tsObj == nil {
		tsObj = make(map[string]any)
		liveDS["time_series"] = tsObj
	}
	var ranges []any
	if existing, okR := tsObj["temporal_ranges"].([]any); okR {
		ranges = make([]any, 0, len(existing)+1)
		ranges = append(ranges, existing...)
	} else {
		ranges = make([]any, 0, 1)
	}
	ranges = append(ranges, map[string]any{
		"start": newSchema.TimeSeriesStartTime,
		"end":   newSchema.TimeSeriesEndTime,
	})
	tsObj["temporal_ranges"] = ranges
}

func (s *Server) maybePerformLazyRolloverR66(ctx context.Context, r *http.Request, target string) (int, string, string) {
	var needFast bool
	s.mu.RLock()
	if dsObj := s.dataStreams[target]; dsObj != nil {
		needFast, _ = dsObj["__lazy_rollover"].(bool)
	}
	s.mu.RUnlock()
	if !needFast {
		return 0, "", ""
	}

	s.lazyRolloverMu.Lock()
	defer s.lazyRolloverMu.Unlock()

	var needLazyRollover bool
	var nextGen int
	s.mu.RLock()
	if dsObj := s.dataStreams[target]; dsObj != nil {
		if lazy, _ := dsObj["__lazy_rollover"].(bool); lazy {
			needLazyRollover = true
			curGen, _ := toInt64(dsObj["generation"])
			nextGen = int(curGen) + 1
			if nextGen < 2 {
				nextGen = 2
			}
		}
	}
	s.mu.RUnlock()
	if !needLazyRollover {
		return 0, "", ""
	}

	newIdx := formatDataStreamBackingIndexNameR62Search(target, nextGen, s.hasExplicitTargetESVersion())
	newSchema, ddlErr := s.createPhysicalBackingIndexR62Search(ctx, target, newIdx, false, nil, nil, s.isES8Mode(r))
	if ddlErr != nil {
		return http.StatusInternalServerError, "doris_ddl_exception", ddlErr.Error()
	}

	s.mu.Lock()
	liveDS := s.dataStreams[target]
	if liveDS == nil {
		s.mu.Unlock()
		return 0, "", ""
	}
	if lazy, _ := liveDS["__lazy_rollover"].(bool); !lazy {
		s.mu.Unlock()
		return 0, "", ""
	}
	delete(liveDS, "__lazy_rollover")
	liveDS["generation"] = nextGen
	preferILM, _ := liveDS["prefer_ilm"].(bool)
	nextManagedBy, _ := liveDS["next_generation_managed_by"].(string)
	if nextManagedBy == "" {
		nextManagedBy = "Unmanaged"
	}
	newEntry := map[string]any{
		"index_name": newIdx,
		"index_uuid": indexUUIDForNameRound61(newIdx),
		"prefer_ilm": preferILM,
		"managed_by": nextManagedBy,
	}
	if ilmPol, okP := liveDS["ilm_policy"].(string); okP && ilmPol != "" {
		newEntry["ilm_policy"] = ilmPol
	}
	curIndices, _ := liveDS["indices"].([]any)
	nextIndices := make([]any, 0, len(curIndices)+1)
	nextIndices = append(nextIndices, curIndices...)
	liveDS["indices"] = append(nextIndices, newEntry)
	appendDataStreamTemporalRangeLockedR66(liveDS, newSchema)
	snap := deepCloneDocMap(liveDS)
	s.mu.Unlock()

	s.persistDataStream(ctx, target, snap)
	s.queryCache.InvalidateAll()
	return 0, "", ""
}

func (s *Server) prepareAutoCreateTargetR62Search(
	ctx context.Context,
	r *http.Request,
	rawTarget string,
	isCreateOp bool,
) (int, string, string) {
	target := strings.TrimSpace(rawTarget)
	if target == "" || strings.ContainsAny(target, "*?,") || strings.HasPrefix(target, "<") {
		return 0, "", ""
	}
	_ = s.syncCatalogFromBackend(ctx)
	s.mu.RLock()
	_, isIdx := s.indices[target]
	isAlias := len(s.aliases[target]) > 0
	_, isDS := s.dataStreams[target]
	_, _, _, _, _, _, _, winComp := s.matchingTemplateFullConfigLocked(target)
	s.mu.RUnlock()
	if winComp == nil {
		if _, stTpl, _, okStack := matchingBuiltinAPMOrStackTemplateR69(s, target); okStack {
			winComp = &stTpl
		}
	}

	if isDS {
		if !s.checkItemRBACR68(r, target, []string{"write", "index", "create_doc", "manage", "all"}) {
			return http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/write/index] is unauthorized for index [%s]", target)
		}
		if !isCreateOp && s.isDataStream(target) {
			return http.StatusBadRequest, "illegal_argument_exception", "only write ops with an op_type of create are allowed in data streams"
		}
		return s.maybePerformLazyRolloverR66(ctx, r, target)
	}
	if !isIdx && !isAlias && !isDS {
		if !s.checkItemRBACR68(r, target, []string{"auto_configure", "create_index", "manage", "all"}) {
			return http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:admin/auto_create] is unauthorized for index [%s]", target)
		}
		if stCode, errType, errReason := s.checkAutoCreateIndexClusterSettingRound60(target); stCode != 0 {
			return stCode, errType, errReason
		}
	}
	if isIdx || isAlias || winComp == nil {
		return 0, "", ""
	}
	if winComp.AllowAutoCreate != nil && !*winComp.AllowAutoCreate {
		return http.StatusNotFound, "index_not_found_exception",
			fmt.Sprintf("no such index [%s] and [allow_auto_create] is [false] on matching index template", target)
	}
	if winComp.DataStream != nil {
		if !isCreateOp {
			return http.StatusBadRequest, "illegal_argument_exception", "only write ops with an op_type of create are allowed in data streams"
		}
		if _, st, et, er := s.createOrAutoCreateDataStreamR62Search(ctx, target, nil, nil, s.isES8Mode(r), false); st != 0 {
			return st, et, er
		}
	}
	return 0, "", ""
}

func writeESErrorWithCausedByR62Search(w http.ResponseWriter, status int, errType, reason string, causedBy map[string]any) {
	if causedBy == nil {
		writeESError(w, status, errType, reason)
		return
	}
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"root_cause": []map[string]any{
				{
					"type":   errType,
					"reason": reason,
				},
			},
			"type":      errType,
			"reason":    reason,
			"caused_by": causedBy,
		},
		"status": status,
	})
}

func validateMGetForceSyntheticSourceR62Search(idxSchema *schema.IndexSchema, forceSynth bool) (string, bool) {
	if !forceSynth || idxSchema == nil || idxSchema.RawMapping == nil {
		return "", true
	}
	cp := *idxSchema.RawMapping
	cp.Source = map[string]any{"mode": "synthetic"}
	if err := schema.ValidateSyntheticSourceMapping(&cp); err != nil {
		_, rsn := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
		return rsn, false
	}
	return "", true
}
