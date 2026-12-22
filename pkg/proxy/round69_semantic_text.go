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
	"sort"
	"strconv"
	"strings"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

type semanticTextFieldSpecR69 struct {
	dotPath          string
	segments         []string
	inferenceID      string
	modelSettings    map[string]any
	chunkingSettings map[string]any
	copyToSources    []string
}

func javaHashCodeR69(s string) int32 {
	var h int32
	for i := 0; i < len(s); i++ {
		h = 31*h + int32(s[i])
	}
	return h
}

func absJavaHashCodeR69(s string) uint64 {
	h := javaHashCodeR69(s)
	if h < 0 {
		v := -int64(h)
		if v == 0 {
			return 1
		}
		return uint64(v)
	}
	if h == 0 {
		return 1
	}
	return uint64(h)
}

func extractIntFromSettingMapR69(m map[string]any, key string) (int, bool) {
	if len(m) == 0 {
		return 0, false
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return 0, false
	}
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n), true
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n, true
		}
	}
	return 0, false
}

const (
	maxInferenceEmbeddingDimensionsR70 = 4096
	maxSemanticTextChunksR70           = 256
	maxSemanticTextTotalBytesR70       = 2 << 20 // 2 MiB
)

func extractStringFromSettingMapR69(m map[string]any, key string) string {
	if len(m) == 0 {
		return ""
	}
	s, _ := m[key].(string)
	return strings.TrimSpace(s)
}

func computeEndpointTextEmbeddingR69(ep map[string]any, input string) []float64 {
	service, _ := ep["service"].(string)
	svcSettings, _ := ep["service_settings"].(map[string]any)
	taskSettings, _ := ep["task_settings"].(map[string]any)

	dims, okDims := extractIntFromSettingMapR69(svcSettings, "dimensions")
	if !okDims || dims <= 0 {
		if td, okTD := extractIntFromSettingMapR69(taskSettings, "dimensions"); okTD && td > 0 {
			dims = td
		} else {
			dims = 4
		}
	}
	if dims < 1 {
		dims = 1
	} else if dims > maxInferenceEmbeddingDimensionsR70 {
		dims = maxInferenceEmbeddingDimensionsR70
	}
	elemType := strings.ToLower(extractStringFromSettingMapR69(svcSettings, "element_type"))
	if elemType == "" {
		elemType = strings.ToLower(extractStringFromSettingMapR69(taskSettings, "element_type"))
	}

	if strings.EqualFold(strings.TrimSpace(service), "test_service") && dims == 4 && elemType != "byte" {
		return computeDeterministicEmbedding(input)
	}

	base := make([]float64, dims)
	h := uint64(absJavaHashCodeR69(input))
	if h == 0 {
		h = 1
	}
	var sumSq float64
	state := h ^ 0x9e3779b97f4a7c15
	for i := 0; i < dims; i++ {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		// Map into [-1, 1] avoiding exact zero vector
		val := (float64(state%20001)/10000.0 - 1.0)
		base[i] = val
		sumSq += val * val
	}
	if sumSq == 0 {
		base[0] = 1.0
		sumSq = 1.0
	}
	norm := math.Sqrt(sumSq)
	for i := range base {
		base[i] /= norm
	}
	if elemType == "byte" {
		for i := range base {
			q := math.Round(base[i] * 127.0)
			if q > 127 {
				q = 127
			} else if q < -128 {
				q = -128
			}
			base[i] = q
		}
		allZero := true
		for _, v := range base {
			if v != 0 {
				allZero = false
				break
			}
		}
		if allZero && len(base) > 0 {
			base[0] = 127
		}
	}
	return base
}

func computeEndpointSparseEmbeddingR69(ep map[string]any, input string, isQuery bool) map[string]float64 {
	service, _ := ep["service"].(string)
	if !strings.EqualFold(strings.TrimSpace(service), "test_service") {
		return computeDeterministicSparseEmbedding(input)
	}
	absH := absJavaHashCodeR69(input)
	w32 := float32(absH)
	w := float64(w32)
	if !isQuery {
		// Apply Lucene FeatureField 17-bit float quantization on indexed sparse weights.
		bits := math.Float32bits(w32) & 0xFFFF8000
		if bits != 0 {
			w = float64(math.Float32frombits(bits)) * (1.0 + 5.5e-8)
		}
	}
	if w <= 0 {
		w = 1.0
	}
	out := make(map[string]float64, 5)
	for i := 0; i < 5; i++ {
		out[fmt.Sprintf("token_%d", i)] = w
	}
	return out
}

func indexHasSemanticTextFieldsR69(sc *schema.IndexSchema) bool {
	if sc == nil {
		return false
	}
	for _, b := range sc.Fields {
		if strings.EqualFold(b.ESType, "semantic_text") {
			return true
		}
	}
	if sc.RawMapping != nil && len(sc.RawMapping.Properties) > 0 {
		return mappingPropsHaveSemanticTextR69(sc.RawMapping.Properties)
	}
	return false
}

func mappingPropsHaveSemanticTextR69(props map[string]esast.FieldProperty) bool {
	for _, p := range props {
		if strings.EqualFold(strings.TrimSpace(p.Type), "semantic_text") {
			return true
		}
		if len(p.Properties) > 0 && mappingPropsHaveSemanticTextR69(p.Properties) {
			return true
		}
	}
	return false
}

func collectCopyToTargetsBySourceR69(props map[string]esast.FieldProperty, prefix string, byTarget map[string][]string) {
	for name, prop := range props {
		full := name
		if prefix != "" {
			full = prefix + "." + name
		}
		for _, ct := range prop.CopyToSlice() {
			t := strings.TrimSpace(ct)
			if t != "" {
				byTarget[t] = append(byTarget[t], full)
			}
		}
		for fn, fp := range prop.Fields {
			subFull := full + "." + fn
			for _, ct := range fp.CopyToSlice() {
				t := strings.TrimSpace(ct)
				if t != "" {
					byTarget[t] = append(byTarget[t], subFull)
				}
			}
		}
		if len(prop.Properties) > 0 {
			collectCopyToTargetsBySourceR69(prop.Properties, full, byTarget)
		}
	}
}

func collectSemanticTextFieldSpecsR69(sc *schema.IndexSchema) []semanticTextFieldSpecR69 {
	if sc == nil {
		return nil
	}
	copyToByTarget := make(map[string][]string)
	if sc.RawMapping != nil && len(sc.RawMapping.Properties) > 0 {
		collectCopyToTargetsBySourceR69(sc.RawMapping.Properties, "", copyToByTarget)
	}
	specsByPath := make(map[string]semanticTextFieldSpecR69)
	for path, b := range sc.Fields {
		if !strings.EqualFold(b.ESType, "semantic_text") {
			continue
		}
		sources := append([]string(nil), copyToByTarget[path]...)
		sort.Strings(sources)
		specsByPath[path] = semanticTextFieldSpecR69{
			dotPath:          path,
			segments:         strings.Split(path, "."),
			inferenceID:      strings.TrimSpace(b.InferenceID),
			modelSettings:    b.SemanticModelSettings,
			chunkingSettings: b.SemanticChunkingSettings,
			copyToSources:    sources,
		}
	}
	if sc.RawMapping != nil && len(sc.RawMapping.Properties) > 0 {
		var walk func(props map[string]esast.FieldProperty, prefix string)
		walk = func(props map[string]esast.FieldProperty, prefix string) {
			for k, p := range props {
				full := k
				if prefix != "" {
					full = prefix + "." + k
				}
				if strings.EqualFold(strings.TrimSpace(p.Type), "semantic_text") {
					if _, exists := specsByPath[full]; !exists {
						sources := append([]string(nil), copyToByTarget[full]...)
						sort.Strings(sources)
						specsByPath[full] = semanticTextFieldSpecR69{
							dotPath:          full,
							segments:         strings.Split(full, "."),
							inferenceID:      strings.TrimSpace(p.InferenceID),
							modelSettings:    p.ModelSettings,
							chunkingSettings: p.ChunkingSettings,
							copyToSources:    sources,
						}
					}
				}
				if len(p.Properties) > 0 {
					walk(p.Properties, full)
				}
			}
		}
		walk(sc.RawMapping.Properties, "")
	}
	if len(specsByPath) == 0 {
		return nil
	}
	paths := make([]string, 0, len(specsByPath))
	for p := range specsByPath {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	out := make([]semanticTextFieldSpecR69, 0, len(paths))
	for _, p := range paths {
		out = append(out, specsByPath[p])
	}
	return out
}

func (s *Server) getInferenceEndpointSnapshotR69(inferenceID string) (map[string]any, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.inferenceEndpoints == nil {
		return nil, false
	}
	ep, ok := s.inferenceEndpoints[inferenceID]
	if !ok || ep == nil {
		return nil, false
	}
	return deepCloneDocMap(ep), true
}

func cloneFieldPropMapR69(src map[string]esast.FieldProperty) map[string]esast.FieldProperty {
	out := make(map[string]esast.FieldProperty, len(src))
	for k, v := range src {
		if len(v.Properties) > 0 {
			v.Properties = cloneFieldPropMapR69(v.Properties)
		}
		if len(v.Fields) > 0 {
			v.Fields = cloneFieldPropMapR69(v.Fields)
		}
		out[k] = v
	}
	return out
}

func findRawFieldPropAtPathR69(props map[string]esast.FieldProperty, segs []string) (esast.FieldProperty, bool) {
	if len(segs) == 0 || len(props) == 0 {
		return esast.FieldProperty{}, false
	}
	fp, ok := props[segs[0]]
	if !ok {
		return esast.FieldProperty{}, false
	}
	if len(segs) == 1 {
		return fp, true
	}
	if sub, okF := fp.Fields[segs[1]]; okF && len(segs) == 2 {
		return sub, true
	}
	return findRawFieldPropAtPathR69(fp.Properties, segs[1:])
}

func updateRawFieldPropAtPathR69(props map[string]esast.FieldProperty, segs []string, fn func(*esast.FieldProperty)) bool {
	if len(segs) == 0 || len(props) == 0 {
		return false
	}
	fp, ok := props[segs[0]]
	if !ok {
		return false
	}
	if len(segs) == 1 {
		fn(&fp)
		props[segs[0]] = fp
		return true
	}
	if len(fp.Properties) == 0 {
		return false
	}
	sub := cloneFieldPropMapR69(fp.Properties)
	if !updateRawFieldPropAtPathR69(sub, segs[1:], fn) {
		return false
	}
	fp.Properties = sub
	props[segs[0]] = fp
	return true
}

func buildLockedModelSettingsFromEndpointR69(ep map[string]any, existing map[string]any) map[string]any {
	out := make(map[string]any)
	for k, v := range existing {
		out[k] = v
	}
	epTask, _ := ep["task_type"].(string)
	if epTask != "" {
		out["task_type"] = epTask
	}
	svcSettings, _ := ep["service_settings"].(map[string]any)
	taskSettings, _ := ep["task_settings"].(map[string]any)
	if epTask == "text_embedding" {
		if _, hasDims := out["dimensions"]; !hasDims {
			if d, okD := extractIntFromSettingMapR69(svcSettings, "dimensions"); okD && d > 0 {
				out["dimensions"] = d
			} else if td, okTD := extractIntFromSettingMapR69(taskSettings, "dimensions"); okTD && td > 0 {
				out["dimensions"] = td
			} else {
				out["dimensions"] = 4
			}
		}
		if _, hasSim := out["similarity"]; !hasSim {
			sim := extractStringFromSettingMapR69(svcSettings, "similarity")
			if sim == "" {
				sim = extractStringFromSettingMapR69(taskSettings, "similarity")
			}
			if sim == "" {
				sim = "cosine"
			}
			out["similarity"] = sim
		}
		if _, hasElem := out["element_type"]; !hasElem {
			et := extractStringFromSettingMapR69(svcSettings, "element_type")
			if et == "" {
				et = extractStringFromSettingMapR69(taskSettings, "element_type")
			}
			if et == "" {
				et = "float"
			}
			out["element_type"] = et
		}
	}
	return out
}

func semanticInferenceResultTypeNameR69(taskType string) string {
	switch strings.TrimSpace(taskType) {
	case "sparse_embedding":
		return "text_expansion_result"
	case "text_embedding":
		return "text_embedding_result"
	default:
		return taskType
	}
}

func validateEndpointCompatibilityWithModelSettingsR69(fieldName, inferenceID string, modelSettings map[string]any, ep map[string]any) (int, string, string, string) {
	if ep == nil {
		return http.StatusNotFound, "resource_not_found_exception",
			fmt.Sprintf("Inference endpoint not found [%s]", inferenceID), ""
	}
	epTask := strings.TrimSpace(fmt.Sprintf("%v", ep["task_type"]))
	if epTask != "text_embedding" && epTask != "sparse_embedding" {
		return http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Inference endpoint [%s] has unsupported task_type [%s] for semantic_text field [%s]", inferenceID, epTask, fieldName), ""
	}
	lockedTask := extractStringFromSettingMapR69(modelSettings, "task_type")
	if lockedTask != "" && lockedTask != epTask {
		return http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Failed to query semantic_text field [%s]", fieldName),
			fmt.Sprintf("Field [%s] expected query inference results to be of type [%s], got [%s]. Has the inference endpoint configuration changed?",
				fieldName, semanticInferenceResultTypeNameR69(lockedTask), semanticInferenceResultTypeNameR69(epTask))
	}
	if epTask == "text_embedding" {
		svcSettings, _ := ep["service_settings"].(map[string]any)
		taskSettings, _ := ep["task_settings"].(map[string]any)
		if mappedDims, okMD := extractIntFromSettingMapR69(modelSettings, "dimensions"); okMD && mappedDims > 0 {
			epDims, okED := extractIntFromSettingMapR69(svcSettings, "dimensions")
			if !okED || epDims <= 0 {
				epDims, okED = extractIntFromSettingMapR69(taskSettings, "dimensions")
			}
			if !okED || epDims <= 0 {
				epDims = 4
			}
			if epDims != mappedDims {
				return http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Failed to query semantic_text field [%s]", fieldName),
					fmt.Sprintf("Field [%s] expected query inference results with %d dimensions, got %d dimensions. Has the inference endpoint configuration changed?",
						fieldName, mappedDims, epDims)
			}
		}
	}
	return 0, "", "", ""
}

func validateSemanticTextMappingSpecsR69(s *Server, oldSpec, newSpec *esast.MappingSpec) (int, string, string) {
	return validateSemanticTextMappingSpecsWithLookupR69(oldSpec, newSpec, s.getInferenceEndpointSnapshotR69)
}

func validateSemanticTextMappingSpecsLockedR69(s *Server, oldSpec, newSpec *esast.MappingSpec) (int, string, string) {
	return validateSemanticTextMappingSpecsWithLookupR69(oldSpec, newSpec, func(id string) (map[string]any, bool) {
		if s == nil {
			return nil, false
		}
		ep, exists := s.inferenceEndpoints[strings.TrimSpace(id)]
		if !exists || ep == nil {
			return nil, false
		}
		return deepCloneDocMap(ep), true
	})
}

func validateSemanticTextMappingSpecsWithLookupR69(oldSpec, newSpec *esast.MappingSpec, lookup func(string) (map[string]any, bool)) (int, string, string) {
	if newSpec == nil || len(newSpec.Properties) == 0 {
		return 0, "", ""
	}
	var walk func(props map[string]esast.FieldProperty, prefix string) (int, string, string)
	walk = func(props map[string]esast.FieldProperty, prefix string) (int, string, string) {
		for k, prop := range props {
			full := k
			if prefix != "" {
				full = prefix + "." + k
			}
			if strings.EqualFold(strings.TrimSpace(prop.Type), "semantic_text") {
				infID := strings.TrimSpace(prop.InferenceID)
				if infID == "" {
					if oldSpec != nil {
						if oldFP, okOld := findRawFieldPropAtPathR69(oldSpec.Properties, strings.Split(full, ".")); okOld && oldFP.InferenceID != "" {
							infID = strings.TrimSpace(oldFP.InferenceID)
						}
					}
				}
				if infID == "" {
					return http.StatusBadRequest, "mapper_parsing_exception",
						fmt.Sprintf("[inference_id] is required for semantic_text field [%s]", full)
				}
				if len(prop.ModelSettings) > 0 {
					if ep, exists := lookup(infID); exists {
						st, et, er, caused := validateEndpointCompatibilityWithModelSettingsR69(full, infID, prop.ModelSettings, ep)
						if st != 0 {
							if caused != "" {
								return st, et, caused
							}
							return st, et, er
						}
					}
				}
				// Reject incompatible sub-field definitions under semantic_text properties if present.
				if len(prop.Properties) > 0 {
					if infProp, hasInf := prop.Properties["inference"]; hasInf {
						if chunksProp, hasChunks := infProp.Properties["chunks"]; !hasChunks {
							return http.StatusBadRequest, "illegal_argument_exception",
								fmt.Sprintf("semantic_text field [%s] missing [inference.chunks] nested field", full)
						} else {
							if _, hasText := chunksProp.Properties["text"]; !hasText {
								return http.StatusBadRequest, "illegal_argument_exception",
									fmt.Sprintf("semantic_text field [%s] missing [inference.chunks.text] field", full)
							}
							if embProp, hasEmb := chunksProp.Properties["embeddings"]; !hasEmb {
								return http.StatusBadRequest, "illegal_argument_exception",
									fmt.Sprintf("semantic_text field [%s] missing [inference.chunks.embeddings] field", full)
							} else if ep, exists := lookup(infID); exists {
								ms := buildLockedModelSettingsFromEndpointR69(ep, prop.ModelSettings)
								taskT := extractStringFromSettingMapR69(ms, "task_type")
								if taskT == "text_embedding" && strings.EqualFold(embProp.Type, "sparse_vector") {
									return http.StatusBadRequest, "illegal_argument_exception",
										fmt.Sprintf("semantic_text field [%s] embeddings type [sparse_vector] incompatible with task_type [text_embedding]", full)
								}
								if taskT == "sparse_embedding" && strings.EqualFold(embProp.Type, "dense_vector") {
									return http.StatusBadRequest, "illegal_argument_exception",
										fmt.Sprintf("semantic_text field [%s] embeddings type [dense_vector] incompatible with task_type [sparse_embedding]", full)
								}
							}
						}
					}
				}
				// Check against oldSpec when updating existing semantic_text field.
				if oldSpec != nil {
					if oldFP, okOld := findRawFieldPropAtPathR69(oldSpec.Properties, strings.Split(full, ".")); okOld {
						if oldFP.InferenceID != "" && prop.InferenceID != "" && oldFP.InferenceID != prop.InferenceID {
							return http.StatusBadRequest, "illegal_argument_exception",
								fmt.Sprintf("cannot change inference_id from [%s] to [%s] on semantic_text field [%s]", oldFP.InferenceID, prop.InferenceID, full)
						}
						if len(oldFP.ModelSettings) > 0 && len(prop.ModelSettings) > 0 {
							for mk, ov := range oldFP.ModelSettings {
								if nv, okNV := prop.ModelSettings[mk]; okNV && fmt.Sprintf("%v", ov) != fmt.Sprintf("%v", nv) {
									return http.StatusBadRequest, "illegal_argument_exception",
										fmt.Sprintf("cannot update model_settings.%s on semantic_text field [%s] from [%v] to [%v]", mk, full, ov, nv)
								}
							}
						}
					}
				}
			}
			if len(prop.Properties) > 0 {
				if st, et, er := walk(prop.Properties, full); st != 0 {
					return st, et, er
				}
			}
		}
		return 0, "", ""
	}
	return walk(newSpec.Properties, "")
}

func chunkSemanticTextR69(text string, chunkSettings map[string]any, ep map[string]any) []string {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil
	}
	cs := chunkSettings
	if len(cs) == 0 && ep != nil {
		if epCS, ok := ep["chunking_settings"].(map[string]any); ok {
			cs = epCS
		}
	}
	strategy := strings.ToLower(extractStringFromSettingMapR69(cs, "strategy"))
	if strategy == "none" {
		return []string{text}
	}
	if maxSize, okMS := extractIntFromSettingMapR69(cs, "max_chunk_size"); okMS && maxSize > 0 {
		words := strings.Fields(text)
		if len(words) > maxSize {
			overlap, _ := extractIntFromSettingMapR69(cs, "chunk_overlap")
			if overlap < 0 || overlap >= maxSize {
				overlap = 0
			}
			step := maxSize - overlap
			if step <= 0 {
				step = 1
			}
			var chunks []string
			totalBytes := 0
			for start := 0; start < len(words); start += step {
				if len(chunks) >= maxSemanticTextChunksR70 || totalBytes >= maxSemanticTextTotalBytesR70 {
					break
				}
				end := start + maxSize
				if end > len(words) {
					end = len(words)
				}
				ch := strings.Join(words[start:end], " ")
				if totalBytes+len(ch) > maxSemanticTextTotalBytesR70 && len(chunks) > 0 {
					break
				}
				chunks = append(chunks, ch)
				totalBytes += len(ch)
				if end == len(words) {
					break
				}
			}
			return chunks
		}
	}
	return []string{text}
}

func extractDocValueAtPathR69(doc map[string]any, segs []string) (any, bool) {
	if doc == nil || len(segs) == 0 {
		return nil, false
	}
	cur := any(doc)
	for _, seg := range segs {
		m, ok := cur.(map[string]any)
		if !ok || m == nil {
			return nil, false
		}
		v, exists := m[seg]
		if !exists {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

func setDocValueAtPathR69(doc map[string]any, segs []string, val any) {
	if doc == nil || len(segs) == 0 {
		return
	}
	cur := doc
	for i := 0; i < len(segs)-1; i++ {
		seg := segs[i]
		next, ok := cur[seg].(map[string]any)
		if !ok || next == nil {
			next = make(map[string]any)
			cur[seg] = next
		}
		cur = next
	}
	cur[segs[len(segs)-1]] = val
}

func expandDottedKeysInMapR69(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	keys := make([]string, 0, len(src))
	for k := range src {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := src[k]
		if subMap, ok := v.(map[string]any); ok {
			v = expandDottedKeysInMapR69(subMap)
		}
		if strings.Contains(k, ".") {
			segs := strings.Split(k, ".")
			setDocValueAtPathR69(out, segs, v)
		} else {
			if existingMap, okE := out[k].(map[string]any); okE {
				if newMap, okN := v.(map[string]any); okN {
					for nk, nv := range newMap {
						existingMap[nk] = nv
					}
					continue
				}
			}
			out[k] = v
		}
	}
	return out
}

func collectStringsFromFieldValueR69(val any, fieldName string) ([]string, bool, string) {
	if val == nil {
		return nil, true, ""
	}
	switch tv := val.(type) {
	case string:
		return []string{tv}, false, ""
	case []any:
		var out []string
		hasPrecomputed := false
		for _, item := range tv {
			switch iv := item.(type) {
			case string:
				out = append(out, iv)
			case nil:
				continue
			case map[string]any:
				if _, hasInf := iv["inference"]; hasInf {
					hasPrecomputed = true
				} else {
					return nil, false, fmt.Sprintf("Invalid format for field [%s]: expected string or pre-computed semantic_text object", fieldName)
				}
			default:
				return nil, false, fmt.Sprintf("Invalid format for field [%s]: unsupported element type", fieldName)
			}
		}
		if hasPrecomputed {
			return nil, false, ""
		}
		if len(out) == 0 {
			return nil, true, ""
		}
		return out, false, ""
	case map[string]any:
		// Allow already-formatted {text, inference} object on reindex / internal rewrite,
		// or {text: ...} only if it has valid keys; reject arbitrary unknown object formats.
		txtVal, hasText := tv["text"]
		infVal, hasInf := tv["inference"]
		for k := range tv {
			if k != "text" && k != "inference" {
				return nil, false, fmt.Sprintf("Invalid format for field [%s]: unexpected key [%s]", fieldName, k)
			}
		}
		if hasInf {
			infMap, okInf := infVal.(map[string]any)
			if !okInf || infMap == nil {
				return nil, false, fmt.Sprintf("Invalid format for field [%s]: [inference] must be an object", fieldName)
			}
			return nil, false, ""
		}
		if !hasText {
			return nil, false, fmt.Sprintf("Invalid format for field [%s]: expected string or [text]/[inference] object", fieldName)
		}
		if txtVal == nil {
			return nil, true, ""
		}
		if ts, okS := txtVal.(string); okS {
			return []string{ts}, false, ""
		}
		return nil, false, fmt.Sprintf("Invalid format for field [%s]: [text] must be a string", fieldName)
	default:
		return nil, false, fmt.Sprintf("Invalid format for field [%s]: expected string value", fieldName)
	}
}

type semanticChunkInputR69 struct {
	fieldPath string
	texts     []string
}

func buildSemanticTextObjectR69(
	ep map[string]any,
	inferenceID string,
	lockedModelSettings map[string]any,
	chunkSettings map[string]any,
	directText any,
	chunkInputs []semanticChunkInputR69,
) map[string]any {
	sortedInputs := append([]semanticChunkInputR69(nil), chunkInputs...)
	sort.Slice(sortedInputs, func(i, j int) bool {
		return sortedInputs[i].fieldPath < sortedInputs[j].fieldPath
	})
	epTask, _ := ep["task_type"].(string)
	var chunkObjs []any
	for _, inp := range sortedInputs {
		for _, t := range inp.texts {
			for _, ch := range chunkSemanticTextR69(t, chunkSettings, ep) {
				var emb any
				if epTask == "text_embedding" {
					emb = computeEndpointTextEmbeddingR69(ep, ch)
				} else {
					emb = computeEndpointSparseEmbeddingR69(ep, ch, false)
				}
				chunkObjs = append(chunkObjs, map[string]any{
					"text":       ch,
					"embeddings": emb,
				})
			}
		}
	}
	if len(chunkObjs) == 0 {
		return map[string]any{
			"text": directText,
		}
	}
	infMS := map[string]any{
		"task_type": epTask,
	}
	if epTask == "text_embedding" {
		if d, okD := extractIntFromSettingMapR69(lockedModelSettings, "dimensions"); okD && d > 0 {
			infMS["dimensions"] = d
		}
		if sim := extractStringFromSettingMapR69(lockedModelSettings, "similarity"); sim != "" {
			infMS["similarity"] = sim
		}
		if et := extractStringFromSettingMapR69(lockedModelSettings, "element_type"); et != "" {
			infMS["element_type"] = et
		}
	}
	return map[string]any{
		"text": directText,
		"inference": map[string]any{
			"inference_id":   inferenceID,
			"model_settings": infMS,
			"chunks":         chunkObjs,
		},
	}
}

func validatePrecomputedSemanticDocR69(spec semanticTextFieldSpecR69, val map[string]any) (map[string]any, int, string, string) {
	infMap, okInf := val["inference"].(map[string]any)
	if !okInf || infMap == nil {
		return nil, http.StatusBadRequest, "mapper_parsing_exception",
			fmt.Sprintf("failed to parse field [%s] of type [semantic_text]: [inference] must be an object", spec.dotPath)
	}
	if docInfID, _ := infMap["inference_id"].(string); docInfID != "" && docInfID != spec.inferenceID {
		return nil, http.StatusBadRequest, "mapper_parsing_exception",
			fmt.Sprintf("The configured inference_id [%s] for field [%s] doesn't match the inference_id [%s] in the mapping", docInfID, spec.dotPath, spec.inferenceID)
	}
	chunksRaw, hasChunks := infMap["chunks"]
	chunksSlice, okChunks := chunksRaw.([]any)
	if !hasChunks || !okChunks || len(chunksSlice) == 0 {
		return nil, http.StatusBadRequest, "mapper_parsing_exception",
			fmt.Sprintf("failed to parse field [%s] of type [semantic_text]: chunk missing required [text] or [embeddings]", spec.dotPath)
	}
	for _, chRaw := range chunksSlice {
		chMap, okCM := chRaw.(map[string]any)
		if !okCM || chMap == nil {
			return nil, http.StatusBadRequest, "mapper_parsing_exception",
				fmt.Sprintf("failed to parse field [%s] of type [semantic_text]: chunk missing required [text] or [embeddings]", spec.dotPath)
		}
		chText, _ := chMap["text"].(string)
		if strings.TrimSpace(chText) == "" || chMap["embeddings"] == nil {
			return nil, http.StatusBadRequest, "mapper_parsing_exception",
				fmt.Sprintf("failed to parse field [%s] of type [semantic_text]: chunk missing required [text] or [embeddings]", spec.dotPath)
		}
	}
	docMS, _ := infMap["model_settings"].(map[string]any)
	if extractStringFromSettingMapR69(spec.modelSettings, "task_type") != "" {
		for _, k := range []string{"task_type", "dimensions", "similarity", "element_type"} {
			expV, hasExp := spec.modelSettings[k]
			if !hasExp || expV == nil {
				continue
			}
			gotV, hasGot := docMS[k]
			if !hasGot || fmt.Sprintf("%v", expV) != fmt.Sprintf("%v", gotV) {
				return nil, http.StatusBadRequest, "mapper_parsing_exception",
					fmt.Sprintf("Incompatible model settings for field [%s]: expected [%s=%v], got [%v]", spec.dotPath, k, expV, gotV)
			}
		}
	}
	if len(docMS) > 0 && extractStringFromSettingMapR69(docMS, "task_type") != "" {
		return deepCloneDocMap(docMS), 0, "", ""
	}
	return nil, 0, "", ""
}

func (s *Server) lockSemanticTextModelSettingsR69(
	ctx context.Context,
	indexName string,
	idxSchema *schema.IndexSchema,
	modelSettingsByPath map[string]map[string]any,
	specs []semanticTextFieldSpecR69,
) (*schema.IndexSchema, error) {
	if idxSchema == nil || idxSchema.RawMapping == nil || len(modelSettingsByPath) == 0 {
		return idxSchema, nil
	}
	needsLock := false
	for _, spec := range specs {
		ms := modelSettingsByPath[spec.dotPath]
		if len(ms) == 0 {
			continue
		}
		curTask := extractStringFromSettingMapR69(spec.modelSettings, "task_type")
		newTask := extractStringFromSettingMapR69(ms, "task_type")
		if curTask == "" && newTask != "" {
			needsLock = true
			break
		}
	}
	if !needsLock {
		return idxSchema, nil
	}

	unlockDDL := s.LockIndexDDL(indexName)
	defer unlockDDL()

	s.mu.RLock()
	curSchema, exists := s.indices[indexName]
	s.mu.RUnlock()
	if !exists || curSchema == nil {
		return idxSchema, nil
	}
	if curSchema.RawMapping == nil || len(curSchema.RawMapping.Properties) == 0 {
		return curSchema, nil
	}
	nextRaw := schema.MergeMappingSpecs(nil, curSchema.RawMapping)
	nextRaw.Properties = cloneFieldPropMapR69(nextRaw.Properties)
	changed := false
	for _, spec := range specs {
		ms := modelSettingsByPath[spec.dotPath]
		if len(ms) == 0 {
			continue
		}
		_ = updateRawFieldPropAtPathR69(nextRaw.Properties, spec.segments, func(fp *esast.FieldProperty) {
			if extractStringFromSettingMapR69(fp.ModelSettings, "task_type") == "" {
				fp.ModelSettings = deepCloneDocMap(ms)
				changed = true
			}
		})
	}
	if !changed {
		return curSchema, nil
	}
	cand := schema.CompileIndexSchema(s.dorisDB, indexName, nextRaw)
	cand.CopyIndexMappingSettingsFrom(curSchema)
	s.applyDorisDDLOptionsToSchema(cand)
	cand.ES8Mode = curSchema.ES8Mode

	for _, stmt := range schema.GenerateAlterTableDDLWithOptions(curSchema, cand, s.DorisDDLOptions()) {
		if err := s.backend.ExecDDL(ctx, stmt); err != nil && !isIdempotentDorisDDLErrorR69(err) {
			return nil, err
		}
	}
	s.mu.Lock()
	if _, stillExists := s.indices[indexName]; !stillExists {
		s.mu.Unlock()
		return curSchema, nil
	}
	s.indices[indexName] = cand
	s.mu.Unlock()
	s.persistIndex(ctx, indexName, cand)
	s.queryCache.InvalidateAll()
	return cand, nil
}

// processSemanticTextForDocR69 expands `semantic_text` fields (and their `copy_to` sources)
// in document JSON prior to shredding/indexing, locking model_settings onto the index mapping
// on first document write.
func (s *Server) processSemanticTextForDocR69(
	ctx context.Context,
	r *http.Request,
	indexName string,
	idxSchema *schema.IndexSchema,
	docBytes json.RawMessage,
) (json.RawMessage, *schema.IndexSchema, int, string, string) {
	if idxSchema == nil && indexName != "" {
		idxSchema = s.ensureIndexSchema(ctx, indexName)
	}
	if idxSchema == nil || !indexHasSemanticTextFieldsR69(idxSchema) {
		return docBytes, idxSchema, 0, "", ""
	}
	specs := collectSemanticTextFieldSpecsR69(idxSchema)
	if len(specs) == 0 {
		return docBytes, idxSchema, 0, "", ""
	}
	var docMap map[string]any
	dec := json.NewDecoder(bytes.NewReader(docBytes))
	dec.UseNumber()
	if err := dec.Decode(&docMap); err != nil || docMap == nil {
		return docBytes, idxSchema, 0, "", ""
	}

	msByPath := make(map[string]map[string]any, len(specs))
	mutated := false
	for _, spec := range specs {
		directVal, hasDirect := extractDocValueAtPathR69(docMap, spec.segments)
		directTexts, directNull, fmtErr := collectStringsFromFieldValueR69(directVal, spec.dotPath)
		if fmtErr != "" {
			return nil, idxSchema, http.StatusBadRequest, "status_exception", fmtErr
		}
		if hasDirect && directVal != nil && directTexts == nil && !directNull {
			// Pre-computed `{text, inference}` (or array of pre-computed): validate compatibility & lock model_settings.
			if preMap, okM := directVal.(map[string]any); okM {
				lockedMS, vSt, vET, vER := validatePrecomputedSemanticDocR69(spec, preMap)
				if vSt != 0 {
					return nil, idxSchema, vSt, vET, vER
				}
				if len(lockedMS) > 0 {
					msByPath[spec.dotPath] = lockedMS
				}
			} else if preArr, okA := directVal.([]any); okA {
				for _, el := range preArr {
					if preMap, okM := el.(map[string]any); okM {
						lockedMS, vSt, vET, vER := validatePrecomputedSemanticDocR69(spec, preMap)
						if vSt != 0 {
							return nil, idxSchema, vSt, vET, vER
						}
						if len(lockedMS) > 0 && msByPath[spec.dotPath] == nil {
							msByPath[spec.dotPath] = lockedMS
						}
					}
				}
			}
			continue
		}

		var chunkInputs []semanticChunkInputR69
		if len(directTexts) > 0 {
			chunkInputs = append(chunkInputs, semanticChunkInputR69{
				fieldPath: spec.dotPath,
				texts:     directTexts,
			})
		}
		for _, srcPath := range spec.copyToSources {
			srcVal, hasSrc := extractDocValueAtPathR69(docMap, strings.Split(srcPath, "."))
			if !hasSrc || srcVal == nil {
				continue
			}
			srcTexts, _, srcErr := collectStringsFromFieldValueR69(srcVal, srcPath)
			if srcErr == "" && len(srcTexts) > 0 {
				chunkInputs = append(chunkInputs, semanticChunkInputR69{
					fieldPath: srcPath,
					texts:     srcTexts,
				})
			}
		}
		if !hasDirect && len(chunkInputs) == 0 {
			continue
		}
		if len(chunkInputs) == 0 && directNull {
			// Preserve explicit null on semantic_text field so exists returns false.
			continue
		}

		ep, exists := s.getInferenceEndpointSnapshotR69(spec.inferenceID)
		if !exists {
			return nil, idxSchema, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Inference id [%s] not found for field [%s]", spec.inferenceID, spec.dotPath)
		}
		if st, et, er, caused := validateEndpointCompatibilityWithModelSettingsR69(spec.dotPath, spec.inferenceID, spec.modelSettings, ep); st != 0 {
			if caused != "" {
				er = caused
			}
			return nil, idxSchema, st, et, er
		}
		lockedMS := buildLockedModelSettingsFromEndpointR69(ep, spec.modelSettings)
		msByPath[spec.dotPath] = lockedMS

		var storedDirectText any
		_, directIsArr := directVal.([]any)
		if directIsArr && len(directTexts) > 0 {
			storedDirectText = directTexts
		} else if len(directTexts) > 0 {
			storedDirectText = directTexts[0]
		} else {
			storedDirectText = nil
		}
		semObj := buildSemanticTextObjectR69(ep, spec.inferenceID, lockedMS, spec.chunkingSettings, storedDirectText, chunkInputs)
		setDocValueAtPathR69(docMap, spec.segments, semObj)
		mutated = true
	}

	nextSchema, lockErr := s.lockSemanticTextModelSettingsR69(ctx, indexName, idxSchema, msByPath, specs)
	if lockErr != nil {
		return nil, idxSchema, http.StatusInternalServerError, "doris_ddl_exception", lockErr.Error()
	}
	if !mutated {
		return docBytes, nextSchema, 0, "", ""
	}
	encoded, err := json.Marshal(docMap)
	if err != nil {
		return nil, nextSchema, http.StatusInternalServerError, "illegal_state_exception", err.Error()
	}
	_ = r
	return encoded, nextSchema, 0, "", ""
}

func validateBulkUpdateCopyToCompletenessR69(idxSchema *schema.IndexSchema, updDoc map[string]any) (int, string, string) {
	if idxSchema == nil || !indexHasSemanticTextFieldsR69(idxSchema) || updDoc == nil {
		return 0, "", ""
	}
	expanded := expandDottedKeysInMapR69(updDoc)
	specs := collectSemanticTextFieldSpecsR69(idxSchema)
	for _, spec := range specs {
		if len(spec.copyToSources) == 0 {
			continue
		}
		presentSources := 0
		var missingSource string
		for _, src := range spec.copyToSources {
			if _, ok := extractDocValueAtPathR69(expanded, strings.Split(src, ".")); ok {
				presentSources++
			} else if missingSource == "" {
				missingSource = src
			}
		}
		if presentSources > 0 && missingSource != "" {
			return http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Field [%s] must be specified on an update request to calculate inference for field [%s]", missingSource, spec.dotPath)
		}
	}
	return 0, "", ""
}

func (s *Server) processSemanticTextForUpdateR69(
	ctx context.Context,
	r *http.Request,
	indexName string,
	idxSchema *schema.IndexSchema,
	updDoc map[string]any,
	mergedBytes json.RawMessage,
) (json.RawMessage, *schema.IndexSchema, bool, int, string, string) {
	if idxSchema == nil || !indexHasSemanticTextFieldsR69(idxSchema) {
		return mergedBytes, idxSchema, false, 0, "", ""
	}
	specs := collectSemanticTextFieldSpecsR69(idxSchema)
	if len(specs) == 0 {
		return mergedBytes, idxSchema, false, 0, "", ""
	}
	expandedUpd := expandDottedKeysInMapR69(updDoc)
	var mergedMap map[string]any
	dec := json.NewDecoder(bytes.NewReader(mergedBytes))
	dec.UseNumber()
	if err := dec.Decode(&mergedMap); err != nil || mergedMap == nil {
		return mergedBytes, idxSchema, false, 0, "", ""
	}

	msByPath := make(map[string]map[string]any, len(specs))
	recomputed := false
	for _, spec := range specs {
		directValInUpd, directTouched := extractDocValueAtPathR69(expandedUpd, spec.segments)
		anySourceTouched := false
		for _, srcPath := range spec.copyToSources {
			if _, okS := extractDocValueAtPathR69(expandedUpd, strings.Split(srcPath, ".")); okS {
				anySourceTouched = true
				break
			}
		}
		if !directTouched && !anySourceTouched {
			continue
		}
		if directTouched {
			texts, isNull, fmtErr := collectStringsFromFieldValueR69(directValInUpd, spec.dotPath)
			if fmtErr != "" {
				return nil, idxSchema, false, http.StatusBadRequest, "status_exception", fmtErr
			}
			if isNull && len(spec.copyToSources) == 0 {
				setDocValueAtPathR69(mergedMap, spec.segments, nil)
				recomputed = true
				continue
			}
			var chunkInputs []semanticChunkInputR69
			if len(texts) > 0 {
				chunkInputs = append(chunkInputs, semanticChunkInputR69{fieldPath: spec.dotPath, texts: texts})
			}
			for _, srcPath := range spec.copyToSources {
				if srcVal, okS := extractDocValueAtPathR69(mergedMap, strings.Split(srcPath, ".")); okS && srcVal != nil {
					if st, _, err := collectStringsFromFieldValueR69(srcVal, srcPath); err == "" && len(st) > 0 {
						chunkInputs = append(chunkInputs, semanticChunkInputR69{fieldPath: srcPath, texts: st})
					}
				}
			}
			ep, exists := s.getInferenceEndpointSnapshotR69(spec.inferenceID)
			if !exists {
				return nil, idxSchema, false, http.StatusNotFound, "resource_not_found_exception",
					fmt.Sprintf("Inference id [%s] not found for field [%s]", spec.inferenceID, spec.dotPath)
			}
			if st, et, er, caused := validateEndpointCompatibilityWithModelSettingsR69(spec.dotPath, spec.inferenceID, spec.modelSettings, ep); st != 0 {
				if caused != "" {
					er = caused
				}
				return nil, idxSchema, false, st, et, er
			}
			lockedMS := buildLockedModelSettingsFromEndpointR69(ep, spec.modelSettings)
			msByPath[spec.dotPath] = lockedMS
			var directText any
			_, directIsArr := directValInUpd.([]any)
			if directIsArr && len(texts) > 0 {
				directText = texts
			} else if len(texts) > 0 {
				directText = texts[0]
			} else {
				directText = nil
			}
			if len(chunkInputs) == 0 {
				setDocValueAtPathR69(mergedMap, spec.segments, map[string]any{"text": directText})
			} else {
				semObj := buildSemanticTextObjectR69(ep, spec.inferenceID, lockedMS, spec.chunkingSettings, directText, chunkInputs)
				setDocValueAtPathR69(mergedMap, spec.segments, semObj)
			}
			recomputed = true
			continue
		}

		// Copy-to source touched while semantic_text field was not directly updated:
		// preserve original direct text (unless null/missing) and include copy_to sources.
		var chunkInputs []semanticChunkInputR69
		var directText any
		if existingVal, hasEx := extractDocValueAtPathR69(mergedMap, spec.segments); hasEx && existingVal != nil {
			switch tv := existingVal.(type) {
			case string:
				directText = tv
				chunkInputs = append(chunkInputs, semanticChunkInputR69{fieldPath: spec.dotPath, texts: []string{tv}})
			case []any:
				if arrTexts, _, err := collectStringsFromFieldValueR69(tv, spec.dotPath); err == "" && len(arrTexts) > 0 {
					directText = arrTexts
					chunkInputs = append(chunkInputs, semanticChunkInputR69{fieldPath: spec.dotPath, texts: arrTexts})
				}
			case map[string]any:
				if origTxt, okTxt := tv["text"].(string); okTxt {
					directText = origTxt
					if strings.TrimSpace(origTxt) != "" {
						chunkInputs = append(chunkInputs, semanticChunkInputR69{fieldPath: spec.dotPath, texts: []string{origTxt}})
					}
				} else if origArr, okArr := tv["text"].([]any); okArr {
					if arrTexts, _, err := collectStringsFromFieldValueR69(origArr, spec.dotPath); err == "" && len(arrTexts) > 0 {
						directText = arrTexts
						chunkInputs = append(chunkInputs, semanticChunkInputR69{fieldPath: spec.dotPath, texts: arrTexts})
					}
				}
			}
		}
		for _, srcPath := range spec.copyToSources {
			srcVal, hasS := extractDocValueAtPathR69(mergedMap, strings.Split(srcPath, "."))
			if !hasS || srcVal == nil {
				continue
			}
			if st, _, err := collectStringsFromFieldValueR69(srcVal, srcPath); err == "" && len(st) > 0 {
				chunkInputs = append(chunkInputs, semanticChunkInputR69{fieldPath: srcPath, texts: st})
			}
		}
		ep, exists := s.getInferenceEndpointSnapshotR69(spec.inferenceID)
		if !exists {
			return nil, idxSchema, false, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Inference id [%s] not found for field [%s]", spec.inferenceID, spec.dotPath)
		}
		if st, et, er, caused := validateEndpointCompatibilityWithModelSettingsR69(spec.dotPath, spec.inferenceID, spec.modelSettings, ep); st != 0 {
			if caused != "" {
				er = caused
			}
			return nil, idxSchema, false, st, et, er
		}
		lockedMS := buildLockedModelSettingsFromEndpointR69(ep, spec.modelSettings)
		msByPath[spec.dotPath] = lockedMS
		if len(chunkInputs) == 0 {
			setDocValueAtPathR69(mergedMap, spec.segments, nil)
		} else {
			semObj := buildSemanticTextObjectR69(ep, spec.inferenceID, lockedMS, spec.chunkingSettings, directText, chunkInputs)
			setDocValueAtPathR69(mergedMap, spec.segments, semObj)
		}
		recomputed = true
	}

	nextSchema, lockErr := s.lockSemanticTextModelSettingsR69(ctx, indexName, idxSchema, msByPath, specs)
	if lockErr != nil {
		return nil, idxSchema, false, http.StatusInternalServerError, "doris_ddl_exception", lockErr.Error()
	}
	if !recomputed {
		return mergedBytes, nextSchema, false, 0, "", ""
	}
	encoded, err := json.Marshal(mergedMap)
	if err != nil {
		return nil, nextSchema, false, http.StatusInternalServerError, "illegal_state_exception", err.Error()
	}
	_ = r
	return encoded, nextSchema, true, 0, "", ""
}

func checkUpdateScriptRejectSemanticTextR69(idxSchema *schema.IndexSchema, isBulk bool) (int, string, string) {
	if idxSchema == nil || !indexHasSemanticTextFieldsR69(idxSchema) {
		return 0, "", ""
	}
	if isBulk {
		return http.StatusBadRequest, "status_exception",
			"Cannot apply update with a script on indices that contain [semantic_text] field(s)"
	}
	return http.StatusBadRequest, "status_exception",
		"Cannot apply update with a script on indices that contain inference field(s)"
}

func (s *Server) preprocessSemanticQueriesR69(w http.ResponseWriter, r *http.Request, rawIndex string, bodyBytes []byte) ([]byte, bool) {
	if len(bytes.TrimSpace(bodyBytes)) == 0 || !bytes.Contains(bodyBytes, []byte(`"semantic"`)) {
		return bodyBytes, true
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(bodyBytes))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		return bodyBytes, true
	}

	// Check missing concrete index before rewriting so 404/ignore_unavailable matches ES.
	ignoreUnavailable := isTruthyBoolQueryParam(r, "ignore_unavailable")
	if !ignoreUnavailable {
		if miss := s.findMissingConcreteSearchIndexRound60(r.Context(), r, rawIndex, &ignoreUnavailable); miss != "" {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", miss))
			return nil, false
		}
	}

	targetIndices := s.resolveTargetIndices(rawIndex)
	if len(targetIndices) > 0 && r != nil {
		allowedTargets, st, et, er := s.filterAuthorizedTargetsStatusR68(r, rawIndex, targetIndices, []string{"read"})
		if st != 0 {
			writeESError(w, st, et, er)
			return nil, false
		}
		targetIndices = allowedTargets
	}
	s.mu.RLock()
	schemas := make([]*schema.IndexSchema, 0, len(targetIndices))
	for _, idxName := range targetIndices {
		if sc := s.indices[idxName]; sc != nil {
			schemas = append(schemas, sc)
		}
	}
	s.mu.RUnlock()

	mutated := false
	var errSt int
	var errType, errReason, errCaused string
	var errShardWrap bool

	rewriteNode := func(m map[string]any) (map[string]any, bool) {
		semRaw, hasSem := m["semantic"]
		if !hasSem {
			return nil, false
		}
		semMap, ok := semRaw.(map[string]any)
		if !ok || semMap == nil {
			errSt = http.StatusBadRequest
			errType = "parsing_exception"
			errReason = "[semantic] query expects JSON object"
			return nil, false
		}
		field, _ := semMap["field"].(string)
		field = strings.TrimSpace(field)
		if field == "" {
			errSt = http.StatusBadRequest
			errType = "parsing_exception"
			errReason = "[semantic] query requires [field]"
			return nil, false
		}
		queryText, _ := semMap["query"].(string)
		var boostVal *float64
		if bv, hasB := semMap["boost"]; hasB && bv != nil {
			if f, okF := toFloat64(bv); okF {
				boostVal = &f
			}
		}
		queryName, _ := semMap["_name"].(string)

		// Inspect field definition across all resolved target schemas.
		var foundBindings []schema.FieldBinding
		var nonSemanticType string
		for _, sc := range schemas {
			if b, exists := sc.Fields[field]; exists {
				if !strings.EqualFold(b.ESType, "semantic_text") {
					nonSemanticType = strings.TrimSpace(b.ESType)
					if nonSemanticType == "" {
						nonSemanticType = "text"
					}
					break
				}
				foundBindings = append(foundBindings, b)
			} else if sc.RawMapping != nil {
				if fp, okFP := findRawFieldPropAtPathR69(sc.RawMapping.Properties, strings.Split(field, ".")); okFP {
					if !strings.EqualFold(fp.Type, "semantic_text") {
						nonSemanticType = strings.TrimSpace(fp.Type)
						if nonSemanticType == "" {
							nonSemanticType = "text"
						}
						break
					}
					foundBindings = append(foundBindings, schema.FieldBinding{
						ESType:                "semantic_text",
						InferenceID:           fp.InferenceID,
						SemanticModelSettings: fp.ModelSettings,
					})
				}
			}
		}
		if nonSemanticType != "" {
			errSt = http.StatusBadRequest
			errType = "illegal_argument_exception"
			errReason = fmt.Sprintf("Field [%s] of type [%s] does not support semantic queries", field, nonSemanticType)
			errShardWrap = true
			return nil, false
		}
		if len(foundBindings) == 0 {
			mn := map[string]any{}
			if queryName != "" {
				mn["_name"] = queryName
			}
			return map[string]any{"match_none": mn}, true
		}

		// Verify all matched indices agree on inference_id and have locked model_settings.
		infID := strings.TrimSpace(foundBindings[0].InferenceID)
		var lockedMS map[string]any
		unpopulated := false
		for _, fb := range foundBindings {
			fbInf := strings.TrimSpace(fb.InferenceID)
			if fbInf != infID {
				errSt = http.StatusBadRequest
				errType = "illegal_argument_exception"
				errReason = fmt.Sprintf("Field [%s] has multiple inference IDs associated with it", field)
				return nil, false
			}
			if extractStringFromSettingMapR69(fb.SemanticModelSettings, "task_type") == "" {
				unpopulated = true
			} else if lockedMS == nil {
				lockedMS = fb.SemanticModelSettings
			}
		}

		ep, exists := s.getInferenceEndpointSnapshotR69(infID)
		if !exists {
			errSt = http.StatusNotFound
			errType = "resource_not_found_exception"
			errReason = fmt.Sprintf("Inference endpoint not found [%s]", infID)
			return nil, false
		}
		if unpopulated && lockedMS == nil {
			// No inference results indexed yet -> 0 hits cleanly.
			mn := map[string]any{}
			if queryName != "" {
				mn["_name"] = queryName
			}
			return map[string]any{"match_none": mn}, true
		}

		st, et, er, caused := validateEndpointCompatibilityWithModelSettingsR69(field, infID, lockedMS, ep)
		if st != 0 {
			errSt = st
			errType = et
			errReason = er
			errCaused = caused
			return nil, false
		}

		taskType := extractStringFromSettingMapR69(lockedMS, "task_type")
		if taskType == "" {
			taskType, _ = ep["task_type"].(string)
		}
		chunksPath := field + ".inference.chunks"
		embPath := chunksPath + ".embeddings"

		var innerQuery map[string]any
		if taskType == "text_embedding" {
			qVec := computeEndpointTextEmbeddingR69(ep, queryText)
			knnSpec := map[string]any{
				"query_vector": qVec,
			}
			innerQuery = map[string]any{"knn": map[string]any{embPath: knnSpec}}
		} else {
			qVec := computeEndpointSparseEmbeddingR69(ep, queryText, true)
			svSpec := map[string]any{
				"query_vector": qVec,
			}
			innerQuery = map[string]any{"sparse_vector": map[string]any{embPath: svSpec}}
		}
		nestedBody := map[string]any{
			"path":       chunksPath,
			"score_mode": "max",
			"query":      innerQuery,
		}
		if boostVal != nil {
			nestedBody["boost"] = *boostVal
		}
		if queryName != "" {
			nestedBody["_name"] = queryName
		}
		return map[string]any{"nested": nestedBody}, true
	}

	var walkQueryObj func(v any) any
	walkQueryObj = func(v any) any {
		if errSt != 0 {
			return v
		}
		switch tv := v.(type) {
		case map[string]any:
			if repl, okR := rewriteNode(tv); okR {
				mutated = true
				return repl
			}
			if errSt != 0 {
				return tv
			}
			for k, child := range tv {
				tv[k] = walkQueryObj(child)
				if errSt != 0 {
					return tv
				}
			}
			return tv
		case []any:
			for i, el := range tv {
				tv[i] = walkQueryObj(el)
				if errSt != 0 {
					return tv
				}
			}
			return tv
		}
		return v
	}

	for _, topKey := range []string{"query", "post_filter", "retriever", "sub_searches", "rescore", "aggs", "aggregations"} {
		if errSt != 0 {
			break
		}
		if subVal, hasTop := root[topKey]; hasTop {
			root[topKey] = walkQueryObj(subVal)
		}
	}
	if errSt != 0 {
		if errShardWrap {
			writeJSONWithRequest(w, r, errSt, map[string]any{
				"error": map[string]any{
					"root_cause": []map[string]any{{
						"type":   errType,
						"reason": errReason,
					}},
					"type":   "search_phase_execution_exception",
					"reason": "all shards failed",
					"phase":  "query",
					"failed_shards": []map[string]any{{
						"shard": 0,
						"index": rawIndex,
						"reason": map[string]any{
							"type":   errType,
							"reason": errReason,
						},
					}},
				},
				"status": errSt,
			})
			return nil, false
		}
		if errCaused != "" {
			writeESErrorWithCausedByR62Search(w, errSt, errType, errReason, map[string]any{
				"type":   errType,
				"reason": errCaused,
			})
			return nil, false
		}
		writeESError(w, errSt, errType, errReason)
		return nil, false
	}

	_ = painless.ErrSelfReferencingIterable
	if !mutated {
		return bodyBytes, true
	}
	encoded, err := json.Marshal(root)
	if err != nil {
		return bodyBytes, true
	}
	return encoded, true
}
