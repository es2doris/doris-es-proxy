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
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// F21-F24: Runtime Fields Lazy DFS, `on_script_error`, Index-Time Scripts,
// Composite Runtime Fields, `scripted_metric` Allow-List & Explain Trees
// ============================================================================

func init() {
	schema.RegisterIndexFieldScriptWithSchemaEvaluator(evalIndexTimeFieldScriptWithSchemaR63Search)
}

func hasMappedPropertyScriptsR62Search(props map[string]esast.FieldProperty) bool {
	for _, p := range props {
		if p.Script != nil {
			return true
		}
		if len(p.Fields) > 0 && hasMappedPropertyScriptsR62Search(p.Fields) {
			return true
		}
		if len(p.Properties) > 0 && hasMappedPropertyScriptsR62Search(p.Properties) {
			return true
		}
	}
	return false
}

func shredDocumentWithActiveSchemaAndRoutingR71(s *schema.IndexSchema, id string, version int64, deleted bool, rawSource []byte, routing string) ([]byte, error) {
	return schema.ShredDocumentWithOptions(s, id, version, deleted, rawSource, time.Time{}, routing)
}

func collectMappedScriptPropsR62Search(props map[string]esast.FieldProperty, prefix string, out map[string]esast.FieldProperty) {
	for k, p := range props {
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		if p.Script != nil && (p.Enabled == nil || *p.Enabled) {
			out[full] = p
		}
		if len(p.Properties) > 0 {
			collectMappedScriptPropsR62Search(p.Properties, full, out)
		}
	}
}

func buildStoredFieldsParamMapR62Search(idxSchema *schema.IndexSchema, doc map[string]any) map[string]any {
	if idxSchema == nil || doc == nil {
		return nil
	}
	storeTrue := collectExplicitStoreTrueFieldsR61Search(idxSchema)
	if len(storeTrue) == 0 {
		return nil
	}
	out := make(map[string]any, len(storeTrue))
	for fn := range storeTrue {
		vals := extractRawStoredValuesForFieldR61Search(doc, fn, idxSchema)
		if len(vals) == 0 {
			continue
		}
		out[fn] = map[string]any{
			"values": vals,
			"value":  vals[0],
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func evalSingleIndexTimeOrRuntimePropR62Search(
	idxSchema *schema.IndexSchema,
	fieldPath string,
	prop esast.FieldProperty,
	evalDoc map[string]any,
	sourceDoc map[string]any,
	fieldsParam map[string]any,
	ftMap map[string]string,
	isES8 bool,
	nowUTC time.Time,
) ([]any, error) {
	return evalSingleIndexTimeOrRuntimePropWithOptsR63Search(
		idxSchema, fieldPath, prop, evalDoc, sourceDoc, fieldsParam, ftMap, isES8, nowUTC, false,
	)
}

// evalIndexTimeMappedFieldsForHitR62Search evaluates `mappings.properties.<f>.script` on a hit's
// `_source` when requested by `fields`, `docvalue_fields`, or `highlight` (`*_calculated_at_index.yml`).
func evalIndexTimeMappedFieldsForHitR62Search(idxSchema *schema.IndexSchema, sourceDoc map[string]any) map[string][]any {
	if idxSchema == nil || idxSchema.RawMapping == nil || !hasMappedPropertyScriptsR62Search(idxSchema.RawMapping.Properties) {
		return nil
	}
	scriptProps := make(map[string]esast.FieldProperty)
	collectMappedScriptPropsR62Search(idxSchema.RawMapping.Properties, "", scriptProps)
	if len(scriptProps) == 0 {
		return nil
	}
	roots := make([]string, 0, len(scriptProps))
	for k := range scriptProps {
		roots = append(roots, k)
	}
	sort.Strings(roots)
	order, err := resolveLazyRuntimeMappingsOrderR62Search(scriptProps, roots)
	if err != nil {
		order = roots
	}
	workingDoc := deepCloneDocMap(sourceDoc)
	if workingDoc == nil {
		workingDoc = make(map[string]any)
	}
	isES8 := idxSchema.ES8Mode
	evalDoc := PrepareDocForRuntimeScriptRound61(idxSchema, workingDoc, isES8)
	ftMap, _ := evalDoc["__field_types"].(map[string]string)
	if ftMap == nil {
		ftMap = make(map[string]string)
		evalDoc["__field_types"] = ftMap
	}
	for fn, sp := range scriptProps {
		t := strings.ToLower(strings.TrimSpace(sp.Type))
		if t == "" {
			t = "keyword"
		}
		ftMap[fn] = t
	}
	fieldsParam := buildStoredFieldsParamMapR62Search(idxSchema, sourceDoc)
	nowUTC := time.Now().UTC()
	out := make(map[string][]any, len(order))
	for _, fn := range order {
		sp := scriptProps[fn]
		coerced, evalErr := evalSingleIndexTimeOrRuntimePropR62Search(
			idxSchema, fn, sp, evalDoc, sourceDoc, fieldsParam, ftMap, isES8, nowUTC,
		)
		if evalErr != nil || len(coerced) == 0 {
			continue
		}
		out[fn] = coerced
		var val any = coerced
		if len(coerced) == 1 {
			val = coerced[0]
		}
		workingDoc[fn] = val
		if strings.Contains(fn, ".") {
			setIngestPath(workingDoc, fn, val)
		}
		evalDoc[fn] = val
		if strings.Contains(fn, ".") {
			setRuntimeScriptDocPath(evalDoc, strings.Split(fn, "."), val)
		}
	}
	return out
}

func normalizeSingleScriptSpecR62Search(raw any) any {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		return map[string]any{
			"source": v,
			"lang":   "painless",
		}
	case map[string]any:
		cp := make(map[string]any, len(v)+1)
		for k, val := range v {
			cp[k] = val
		}
		if _, hasLang := cp["lang"]; !hasLang {
			if _, hasID := cp["id"]; !hasID {
				cp["lang"] = "painless"
			}
		}
		return cp
	case *esast.ScriptSpec:
		if v == nil {
			return nil
		}
		if v.ID != "" {
			out := map[string]any{"id": v.ID}
			if len(v.Params) > 0 {
				out["params"] = v.Params
			}
			return out
		}
		lang := v.Lang
		if lang == "" {
			lang = "painless"
		}
		out := map[string]any{
			"source": v.Source,
			"lang":   lang,
		}
		if len(v.Params) > 0 {
			out["params"] = v.Params
		}
		return out
	case esast.ScriptSpec:
		return normalizeSingleScriptSpecR62Search(&v)
	}
	return raw
}

func normalizeFieldPropsScriptsR62Search(props map[string]esast.FieldProperty) {
	for k, prop := range props {
		changed := false
		if prop.Script != nil {
			prop.Script = normalizeSingleScriptSpecR62Search(prop.Script)
			changed = true
		}
		if len(prop.Fields) > 0 {
			normalizeFieldPropsScriptsR62Search(prop.Fields)
			changed = true
		}
		if len(prop.Properties) > 0 {
			normalizeFieldPropsScriptsR62Search(prop.Properties)
			changed = true
		}
		if changed {
			props[k] = prop
		}
	}
}

func normalizeMappingScriptsInPlaceR62Search(m *esast.MappingSpec) {
	if m == nil {
		return
	}
	if len(m.Properties) > 0 {
		normalizeFieldPropsScriptsR62Search(m.Properties)
	}
	if len(m.Runtime) > 0 {
		normalizeFieldPropsScriptsR62Search(m.Runtime)
	}
}

func validateMappedPropertyScriptsR62Search(m *esast.MappingSpec) error {
	if m == nil || len(m.Properties) == 0 {
		return nil
	}
	var walk func(props map[string]esast.FieldProperty, prefix string) error
	walk = func(props map[string]esast.FieldProperty, prefix string) error {
		for k, prop := range props {
			full := k
			if prefix != "" {
				full = prefix + "." + k
			}
			if onErr := strings.ToLower(strings.TrimSpace(prop.OnScriptError)); onErr != "" && onErr != "fail" && onErr != "continue" {
				return fmt.Errorf("mapper_parsing_exception: Invalid [on_script_error] value [%s] on field [%s]: must be [fail] or [continue]", prop.OnScriptError, full)
			}
			if prop.Script != nil {
				if src, ok := extractPainlessSourceIfApplicableRound60(prop.Script); ok {
					if err := painless.CompileValidate(src); err != nil {
						return err
					}
				}
			}
			if len(prop.Fields) > 0 {
				if err := walk(prop.Fields, full); err != nil {
					return err
				}
			}
			if len(prop.Properties) > 0 {
				if err := walk(prop.Properties, full); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(m.Properties, "")
}

func resolveLazyRuntimeMappingsOrderR62Search(
	rtMap map[string]esast.FieldProperty,
	rootFields []string,
) ([]string, error) {
	if len(rtMap) == 0 || len(rootFields) == 0 {
		return nil, nil
	}
	candidates := make(map[string]bool, len(rtMap))
	for k := range rtMap {
		candidates[k] = true
	}

	resolvedSet := make(map[string]bool, len(rtMap))
	var postOrder []string

	var dfs func(cur string, stack []string) error
	dfs = func(cur string, stack []string) error {
		for idx, prev := range stack {
			if prev == cur {
				cycle := append(append([]string(nil), stack[idx:]...), cur)
				return fmt.Errorf("illegal_argument_exception: Cyclic dependency detected while resolving runtime fields: %s", strings.Join(cycle, " -> "))
			}
		}
		nextStack := append(append([]string(nil), stack...), cur)
		if len(nextStack) > 5 {
			return fmt.Errorf("illegal_argument_exception: Field requires resolving too many dependent fields: %s", strings.Join(nextStack, " -> "))
		}
		prop, exists := rtMap[cur]
		if !exists {
			return nil
		}
		if prop.Script != nil {
			scriptSrc, _ := extractScriptSourceAndParams(prop.Script)
			deps := ExtractRuntimeScriptFieldDepsRound61(scriptSrc, candidates)
			for _, dep := range deps {
				if err := dfs(dep, nextStack); err != nil {
					return err
				}
			}
		}
		if !resolvedSet[cur] {
			resolvedSet[cur] = true
			postOrder = append(postOrder, cur)
		}
		return nil
	}

	for _, root := range rootFields {
		if !candidates[root] {
			continue
		}
		if err := dfs(root, nil); err != nil {
			return nil, err
		}
	}
	return postOrder, nil
}

func collectQueryFieldRefsR62Search(q *esast.Query, rtCandidates map[string]bool, addField func(string)) {
	if q == nil {
		return
	}
	for f := range q.Term {
		addField(f)
	}
	if q.Terms != nil {
		for f := range q.Terms.Fields {
			addField(f)
		}
	}
	for f, entry := range q.TermsSet {
		addField(f)
		addField(entry.MinimumShouldMatchField)
		if entry.MinimumShouldMatchScript != nil {
			src, _ := extractScriptSourceAndParams(entry.MinimumShouldMatchScript)
			for _, dep := range ExtractRuntimeScriptFieldDepsRound61(src, rtCandidates) {
				addField(dep)
			}
		}
	}
	for f := range q.Match {
		addField(f)
	}
	for f := range q.MatchPhrase {
		addField(f)
	}
	for f := range q.MatchPhrasePrefix {
		addField(f)
	}
	for f := range q.MatchBoolPrefix {
		addField(f)
	}
	for f := range q.Common {
		addField(f)
	}
	for f := range q.Range {
		addField(f)
	}
	for f := range q.Prefix {
		addField(f)
	}
	for f := range q.Wildcard {
		addField(f)
	}
	for f := range q.Regexp {
		addField(f)
	}
	for f := range q.Fuzzy {
		addField(f)
	}
	for f := range q.Intervals {
		addField(f)
	}
	if q.Exists != nil {
		addField(q.Exists.Field)
	}
	if q.MultiMatch != nil {
		if len(q.MultiMatch.Fields) == 0 {
			for rt := range rtCandidates {
				addField(rt)
			}
		} else {
			for _, f := range q.MultiMatch.Fields {
				if idx := strings.IndexByte(f, '^'); idx > 0 {
					f = f[:idx]
				}
				addField(f)
			}
		}
	}
	if q.QueryString != nil {
		if len(q.QueryString.Fields) > 0 {
			for _, f := range q.QueryString.Fields {
				if idx := strings.IndexByte(f, '^'); idx > 0 {
					f = f[:idx]
				}
				addField(f)
			}
		} else if q.QueryString.DefaultField != "" {
			addField(q.QueryString.DefaultField)
		} else {
			for rt := range rtCandidates {
				if strings.Contains(q.QueryString.Query, rt+":") || !strings.Contains(q.QueryString.Query, ":") {
					addField(rt)
				}
			}
		}
	}
	if q.SimpleQueryString != nil {
		if len(q.SimpleQueryString.Fields) > 0 {
			for _, f := range q.SimpleQueryString.Fields {
				if idx := strings.IndexByte(f, '^'); idx > 0 {
					f = f[:idx]
				}
				addField(f)
			}
		} else {
			for rt := range rtCandidates {
				addField(rt)
			}
		}
	}
	if q.GeoGrid != nil {
		addField(q.GeoGrid.Field)
	}
	if q.GeoBoundingBox != nil {
		addField(q.GeoBoundingBox.Field)
	}
	if q.GeoDistance != nil {
		addField(q.GeoDistance.Field)
	}
	if q.GeoPolygon != nil {
		addField(q.GeoPolygon.Field)
	}
	if q.GeoShape != nil {
		addField(q.GeoShape.Field)
	}
	if q.DistanceFeature != nil {
		addField(q.DistanceFeature.Field)
	}
	if q.Script != nil && q.Script.Script != nil {
		src, _ := extractScriptSourceAndParams(q.Script.Script)
		for _, dep := range ExtractRuntimeScriptFieldDepsRound61(src, rtCandidates) {
			addField(dep)
		}
	}
	if q.ScriptScore != nil {
		if q.ScriptScore.Script != nil {
			src, _ := extractScriptSourceAndParams(q.ScriptScore.Script)
			for _, dep := range ExtractRuntimeScriptFieldDepsRound61(src, rtCandidates) {
				addField(dep)
			}
		}
		collectQueryFieldRefsR62Search(q.ScriptScore.Query, rtCandidates, addField)
	}
	if q.FunctionScore != nil {
		if q.FunctionScore.ScriptScore != nil && q.FunctionScore.ScriptScore.Script != nil {
			src, _ := extractScriptSourceAndParams(q.FunctionScore.ScriptScore.Script)
			for _, dep := range ExtractRuntimeScriptFieldDepsRound61(src, rtCandidates) {
				addField(dep)
			}
		}
		if q.FunctionScore.FieldValueFactor != nil {
			addField(q.FunctionScore.FieldValueFactor.Field)
		}
		for i := range q.FunctionScore.Functions {
			fn := &q.FunctionScore.Functions[i]
			collectQueryFieldRefsR62Search(fn.Filter, rtCandidates, addField)
			if fn.ScriptScore != nil && fn.ScriptScore.Script != nil {
				src, _ := extractScriptSourceAndParams(fn.ScriptScore.Script)
				for _, dep := range ExtractRuntimeScriptFieldDepsRound61(src, rtCandidates) {
					addField(dep)
				}
			}
			if fn.FieldValueFactor != nil {
				addField(fn.FieldValueFactor.Field)
			}
		}
		collectQueryFieldRefsR62Search(q.FunctionScore.Query, rtCandidates, addField)
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			collectQueryFieldRefsR62Search(&q.Bool.Must[i], rtCandidates, addField)
		}
		for i := range q.Bool.Filter {
			collectQueryFieldRefsR62Search(&q.Bool.Filter[i], rtCandidates, addField)
		}
		for i := range q.Bool.Should {
			collectQueryFieldRefsR62Search(&q.Bool.Should[i], rtCandidates, addField)
		}
		for i := range q.Bool.MustNot {
			collectQueryFieldRefsR62Search(&q.Bool.MustNot[i], rtCandidates, addField)
		}
	}
	if q.ConstantScore != nil {
		collectQueryFieldRefsR62Search(&q.ConstantScore.Filter, rtCandidates, addField)
	}
	if q.Boosting != nil {
		collectQueryFieldRefsR62Search(&q.Boosting.Positive, rtCandidates, addField)
		collectQueryFieldRefsR62Search(&q.Boosting.Negative, rtCandidates, addField)
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			collectQueryFieldRefsR62Search(&q.DisMax.Queries[i], rtCandidates, addField)
		}
	}
	if q.Nested != nil {
		collectQueryFieldRefsR62Search(&q.Nested.Query, rtCandidates, addField)
		if q.Nested.InnerHits != nil {
			for _, fs := range q.Nested.InnerHits.Fields {
				addField(fs.Field)
			}
			for _, dv := range q.Nested.InnerHits.DocvalueFields {
				addField(dv.Field)
			}
			for _, s := range q.Nested.InnerHits.Sort {
				addField(s.Entry.Field)
			}
		}
	}
	if q.HasChild != nil {
		collectQueryFieldRefsR62Search(&q.HasChild.Query, rtCandidates, addField)
	}
	if q.HasParent != nil {
		collectQueryFieldRefsR62Search(&q.HasParent.Query, rtCandidates, addField)
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		collectQueryFieldRefsR62Search(q.Wrapper.Decoded, rtCandidates, addField)
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		collectQueryFieldRefsR62Search(q.Pinned.Organic, rtCandidates, addField)
	}
}

func collectAggFieldRefsR62Search(aggs map[string]esast.AggSpec, rtCandidates map[string]bool, addField func(string)) {
	addScript := func(raw any) {
		if raw == nil {
			return
		}
		src, _ := extractScriptSourceAndParams(raw)
		for _, dep := range ExtractRuntimeScriptFieldDepsRound61(src, rtCandidates) {
			addField(dep)
		}
	}
	names := make([]string, 0, len(aggs))
	for k := range aggs {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		spec := aggs[name]
		if t := spec.EffectiveTerms(); t != nil {
			addField(t.Field)
			addScript(t.Script)
		}
		if spec.CountedTerms != nil {
			addField(spec.CountedTerms.Field)
			addScript(spec.CountedTerms.Script)
		}
		if spec.RareTerms != nil {
			addField(spec.RareTerms.Field)
		}
		if spec.MultiTerms != nil {
			for _, mt := range spec.MultiTerms.Terms {
				addField(mt.Field)
				addScript(mt.Script)
			}
		}
		if spec.Histogram != nil {
			addField(spec.Histogram.Field)
			addScript(spec.Histogram.Script)
		}
		if spec.VariableWidthHistogram != nil {
			addField(spec.VariableWidthHistogram.Field)
		}
		if spec.DateHistogram != nil {
			addField(spec.DateHistogram.Field)
			addScript(spec.DateHistogram.Script)
		}
		if spec.AutoDateHistogram != nil {
			addField(spec.AutoDateHistogram.Field)
			addScript(spec.AutoDateHistogram.Script)
		}
		if r := spec.EffectiveRange(); r != nil {
			addField(r.Field)
			addScript(r.Script)
		}
		if spec.IPPrefix != nil {
			addField(spec.IPPrefix.Field)
		}
		if spec.Filter != nil {
			collectQueryFieldRefsR62Search(spec.Filter, rtCandidates, addField)
		}
		if spec.Filters != nil {
			for _, fq := range spec.Filters.Filters {
				qCopy := fq
				collectQueryFieldRefsR62Search(&qCopy, rtCandidates, addField)
			}
			for i := range spec.Filters.AnonymousFilters {
				collectQueryFieldRefsR62Search(&spec.Filters.AnonymousFilters[i], rtCandidates, addField)
			}
		}
		if spec.Missing != nil {
			addField(spec.Missing.Field)
		}
		if spec.CategorizeText != nil {
			addField(spec.CategorizeText.Field)
		}
		if spec.FrequentItemSets != nil {
			for _, f := range spec.FrequentItemSets.Fields {
				addField(f.Field)
			}
			if spec.FrequentItemSets.Filter != nil {
				collectQueryFieldRefsR62Search(spec.FrequentItemSets.Filter, rtCandidates, addField)
			}
		}
		if spec.Composite != nil {
			for _, srcMap := range spec.Composite.Sources {
				for _, cs := range srcMap {
					if cs.Terms != nil {
						addField(cs.Terms.Field)
						addScript(cs.Terms.Script)
					}
					if cs.Histogram != nil {
						addField(cs.Histogram.Field)
						addScript(cs.Histogram.Script)
					}
					if cs.DateHistogram != nil {
						addField(cs.DateHistogram.Field)
						addScript(cs.DateHistogram.Script)
					}
					if cs.GeotileGrid != nil {
						addField(cs.GeotileGrid.Field)
					}
				}
			}
		}
		for _, m := range []*esast.MetricAggSpec{
			spec.Avg, spec.Sum, spec.Min, spec.Max,
			spec.EffectiveStats(), spec.ValueCount, spec.Cardinality,
			spec.Boxplot, spec.MedianAbsoluteDeviation,
		} {
			if m != nil {
				addField(m.Field)
				addScript(m.Script)
			}
		}
		if spec.WeightedAvg != nil {
			addField(spec.WeightedAvg.Value.Field)
			addScript(spec.WeightedAvg.Value.Script)
			addField(spec.WeightedAvg.Weight.Field)
			addScript(spec.WeightedAvg.Weight.Script)
		}
		if spec.Percentiles != nil {
			addField(spec.Percentiles.Field)
			addScript(spec.Percentiles.Script)
		}
		if spec.PercentileRanks != nil {
			addField(spec.PercentileRanks.Field)
			addScript(spec.PercentileRanks.Script)
		}
		if spec.StringStats != nil {
			addField(spec.StringStats.Field)
			addScript(spec.StringStats.Script)
		}
		if spec.Rate != nil {
			addField(spec.Rate.Field)
			addScript(spec.Rate.Script)
		}
		if spec.GeoBounds != nil {
			addField(spec.GeoBounds.Field)
		}
		if spec.GeoCentroid != nil {
			addField(spec.GeoCentroid.Field)
		}
		if spec.CartesianBounds != nil {
			addField(spec.CartesianBounds.Field)
		}
		if spec.CartesianCentroid != nil {
			addField(spec.CartesianCentroid.Field)
		}
		if spec.GeoLine != nil {
			addField(spec.GeoLine.Point.Field)
			if spec.GeoLine.Sort != nil {
				addField(spec.GeoLine.Sort.Field)
			}
		}
		if spec.GeoDistance != nil {
			addField(spec.GeoDistance.Field)
		}
		if spec.GeohashGrid != nil {
			addField(spec.GeohashGrid.Field)
		}
		if spec.GeotileGrid != nil {
			addField(spec.GeotileGrid.Field)
		}
		if spec.GeoHexGrid != nil {
			addField(spec.GeoHexGrid.Field)
		}
		if spec.MatrixStats != nil {
			for _, f := range spec.MatrixStats.Fields {
				addField(f)
			}
		}
		if spec.TopHits != nil {
			for _, fs := range spec.TopHits.Fields {
				addField(fs.Field)
			}
			for _, dv := range spec.TopHits.DocvalueFields {
				addField(dv.Field)
			}
			for _, s := range spec.TopHits.Sort {
				addField(s.Entry.Field)
				if s.Entry.Field == "_script" {
					addScript(s.Entry.Script)
				}
			}
			for _, sf := range spec.TopHits.ScriptFields {
				addScript(sf)
			}
		}
		if spec.TopMetrics != nil {
			for _, m := range spec.TopMetrics.Metrics {
				addField(m.Field)
			}
			for _, s := range spec.TopMetrics.Sort {
				addField(s.Entry.Field)
			}
		}
		if spec.ScriptedMetric != nil {
			addScript(spec.ScriptedMetric.MapScript)
		}
		if sm := spec.EffectiveSampler(); sm != nil {
			addField(sm.Field)
			addScript(sm.Script)
		}
		if len(spec.SubAggs()) > 0 {
			collectAggFieldRefsR62Search(spec.SubAggs(), rtCandidates, addField)
		}
	}
}

func collectReferencedRuntimeRootFieldsR62Search(
	idxSchema *schema.IndexSchema,
	req *esast.SearchRequest,
	aliasFilter *esast.Query,
) []string {
	if req == nil {
		return nil
	}
	rtMap := effectiveRuntimeMappings(idxSchema, req.RuntimeMappings)
	if len(rtMap) == 0 {
		return nil
	}
	rtCandidates := make(map[string]bool, len(rtMap))
	rtNamesSorted := make([]string, 0, len(rtMap))
	for k := range rtMap {
		rtCandidates[k] = true
		rtNamesSorted = append(rtNamesSorted, k)
	}
	sort.Strings(rtNamesSorted)

	seen := make(map[string]bool)
	var roots []string
	recordRoot := func(rtName string) {
		if rtCandidates[rtName] && !seen[rtName] {
			seen[rtName] = true
			roots = append(roots, rtName)
		}
	}

	addFieldOrPattern := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if strings.ContainsAny(raw, "*?") {
			for _, rtName := range rtNamesSorted {
				if matchWildcardPattern(raw, rtName) {
					recordRoot(rtName)
					continue
				}
				prop := rtMap[rtName]
				if prop.IsCompositeRuntime() {
					for subName := range prop.Fields {
						if matchWildcardPattern(raw, rtName+"."+subName) {
							recordRoot(rtName)
							break
						}
					}
				}
			}
			return
		}
		if rtCandidates[raw] {
			recordRoot(raw)
			return
		}
		trimmed := strings.TrimSuffix(raw, ".keyword")
		if trimmed != raw && rtCandidates[trimmed] {
			recordRoot(trimmed)
			return
		}
		// Check composite runtime subfield `<rtName>.<subName>`
		for _, rtName := range rtNamesSorted {
			if strings.HasPrefix(raw, rtName+".") {
				prop := rtMap[rtName]
				if prop.IsCompositeRuntime() {
					sub := strings.TrimSuffix(strings.TrimPrefix(raw, rtName+"."), ".keyword")
					if _, ok := prop.Fields[sub]; ok {
						recordRoot(rtName)
						return
					}
				}
			}
		}
	}

	collectQueryFieldRefsR62Search(aliasFilter, rtCandidates, addFieldOrPattern)
	collectQueryFieldRefsR62Search(req.Query, rtCandidates, addFieldOrPattern)
	collectQueryFieldRefsR62Search(req.PostFilter, rtCandidates, addFieldOrPattern)
	for i := range req.KNN {
		for j := range req.KNN[i].Filter {
			collectQueryFieldRefsR62Search(&req.KNN[i].Filter[j], rtCandidates, addFieldOrPattern)
		}
	}
	for i := range req.Rescore {
		if req.Rescore[i].Query != nil {
			collectQueryFieldRefsR62Search(req.Rescore[i].Query.RescoreQuery, rtCandidates, addFieldOrPattern)
		}
	}
	collectAggFieldRefsR62Search(req.EffectiveAggs(), rtCandidates, addFieldOrPattern)
	for _, s := range req.Sort {
		if s.Entry.Field == "_script" && s.Entry.Script != nil {
			src, _ := extractScriptSourceAndParams(s.Entry.Script)
			for _, dep := range ExtractRuntimeScriptFieldDepsRound61(src, rtCandidates) {
				recordRoot(dep)
			}
			continue
		}
		if s.Entry.Field == "_geo_distance" {
			if gm, ok := s.Entry.Script.(map[string]any); ok {
				for k := range gm {
					if k != "distance_type" && k != "mode" && k != "unit" && k != "validation_method" && k != "ignore_unmapped" && k != "order" {
						addFieldOrPattern(k)
					}
				}
			}
			continue
		}
		addFieldOrPattern(s.Entry.Field)
	}
	for _, fs := range req.Fields {
		addFieldOrPattern(fs.Field)
	}
	for _, dv := range req.DocvalueFields {
		addFieldOrPattern(dv.Field)
	}
	for _, sf := range req.ScriptFields {
		src, _ := extractScriptSourceAndParams(sf)
		for _, dep := range ExtractRuntimeScriptFieldDepsRound61(src, rtCandidates) {
			recordRoot(dep)
		}
	}
	if req.Collapse != nil && req.Collapse.Field != "" {
		addFieldOrPattern(req.Collapse.Field)
	}
	if req.Highlight != nil {
		for hf := range req.Highlight.Fields {
			addFieldOrPattern(hf)
		}
	}
	return roots
}

func augmentSchemaWithCompositeRuntimeR62Search(
	base *schema.IndexSchema,
	rtMap map[string]esast.FieldProperty,
) *schema.IndexSchema {
	if base == nil || len(rtMap) == 0 {
		return base
	}
	hasComposite := false
	for _, prop := range rtMap {
		if prop.IsCompositeRuntime() {
			hasComposite = true
			break
		}
	}
	if !hasComposite {
		return base
	}
	orderedSet := make(map[string]bool, len(base.OrderedFields))
	for _, ob := range base.OrderedFields {
		orderedSet[ob.ESFieldPath] = true
	}
	for fName, prop := range rtMap {
		if !prop.IsCompositeRuntime() {
			continue
		}
		subNames := make([]string, 0, len(prop.Fields))
		for sn := range prop.Fields {
			subNames = append(subNames, sn)
		}
		sort.Strings(subNames)
		for _, subName := range subNames {
			subProp := prop.Fields[subName]
			fullPath := fName + "." + subName
			subType := strings.ToLower(strings.TrimSpace(subProp.Type))
			if subType == "" {
				subType = "keyword"
			}
			dType := schema.DorisString
			switch subType {
			case "long", "integer", "short", "byte", "unsigned_long", "date", "date_nanos":
				dType = schema.DorisBigInt
			case "double", "float", "half_float", "scaled_float":
				dType = schema.DorisDouble
			case "boolean":
				dType = schema.DorisBoolean
			}
			binding := schema.FieldBinding{
				ESFieldPath:    fullPath,
				ESType:         subType,
				Format:         subProp.Format,
				Kind:           schema.StoragePromotedArray,
				ColumnName:     "f__" + schema.SanitizeDorisIdentifier(fullPath),
				DorisType:      dType,
				IsMultiValued:  true,
				FromRuntime:    true,
				FromScript:     prop.Script != nil,
				SourceJSONPath: []string{fullPath},
			}
			base.Fields[fullPath] = binding
			if !orderedSet[fullPath] {
				base.OrderedFields = append(base.OrderedFields, binding)
				orderedSet[fullPath] = true
			}
			if subType == "keyword" || subType == "text" {
				kwB := binding
				kwB.ESFieldPath = fullPath + ".keyword"
				kwB.ESType = "keyword"
				base.Fields[fullPath+".keyword"] = kwB
			}
		}
	}
	return base
}

func evalRuntimeMappingsOrderedOnDocR62Search(
	idxSchema *schema.IndexSchema,
	rtMap map[string]esast.FieldProperty,
	rtOrder []string,
	doc map[string]any,
	isES8 bool,
) (map[string]any, bool, string, error) {
	evalDoc, _, modified, scriptSrc, err := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSchema, rtMap, rtOrder, doc, isES8)
	return evalDoc, modified, scriptSrc, err
}

func evalRuntimeMappingsOrderedOnDocWithOutR62Search(
	idxSchema *schema.IndexSchema,
	rtMap map[string]esast.FieldProperty,
	rtOrder []string,
	doc map[string]any,
	isES8 bool,
) (map[string]any, map[string]any, bool, string, error) {
	rtOut := make(map[string]any, len(rtOrder))
	evalDoc := PrepareDocForRuntimeScriptRound61(idxSchema, doc, isES8)
	if len(rtMap) == 0 || len(rtOrder) == 0 {
		return evalDoc, rtOut, false, "", nil
	}

	ftMap, _ := evalDoc["__field_types"].(map[string]string)
	if ftMap == nil {
		ftMap = make(map[string]string, len(rtMap))
		evalDoc["__field_types"] = ftMap
	}
	fmtMap, _ := evalDoc["__field_formats"].(map[string]string)
	if fmtMap == nil {
		fmtMap = make(map[string]string)
		evalDoc["__field_formats"] = fmtMap
	}
	strictSet, hasStrict := evalDoc["__strict_doc_fields"].(map[string]bool)

	for _, fName := range rtOrder {
		prop := rtMap[fName]
		esT := strings.ToLower(strings.TrimSpace(prop.Type))
		if esT == "" {
			esT = "keyword"
		}
		if prop.IsCompositeRuntime() {
			for subName, subProp := range prop.Fields {
				full := fName + "." + subName
				st := strings.ToLower(strings.TrimSpace(subProp.Type))
				if st == "" {
					st = "keyword"
				}
				ftMap[full] = st
				if strings.TrimSpace(subProp.Format) != "" {
					fmtMap[full] = strings.TrimSpace(subProp.Format)
				}
				if hasStrict && strictSet != nil {
					strictSet[full] = true
				}
			}
			continue
		}
		ftMap[fName] = esT
		if strings.TrimSpace(prop.Format) != "" {
			fmtMap[fName] = strings.TrimSpace(prop.Format)
		}
		if hasStrict && strictSet != nil {
			strictSet[fName] = true
		}
	}

	fieldsParam := buildStoredFieldsParamMapR62Search(idxSchema, doc)
	nowUTC := time.Now().UTC()
	modified := false

	for _, fName := range rtOrder {
		prop := rtMap[fName]
		esType := strings.ToLower(strings.TrimSpace(prop.Type))
		if esType == "" {
			esType = "keyword"
		}
		onErrContinue := strings.EqualFold(strings.TrimSpace(prop.OnScriptError), "continue")

		// Check if `<nestedRoot>.<subField>` targets a nested object array (`150_nested_runtime_fields.yml`, `20_long.yml:201`)
		if idxSchema != nil && len(idxSchema.NestedRoots) > 0 && strings.Contains(fName, ".") && !prop.IsCompositeRuntime() {
			var matchedNestedRoot, relSubField string
			parts := strings.Split(fName, ".")
			for k := len(parts) - 1; k >= 1; k-- {
				candRoot := strings.Join(parts[:k], ".")
				if idxSchema.NestedRoots[candRoot] != "" {
					matchedNestedRoot = candRoot
					relSubField = strings.Join(parts[k:], ".")
					break
				}
			}
			if matchedNestedRoot != "" && relSubField != "" {
				rootSegs := strings.Split(matchedNestedRoot, ".")
				cands := extractNestedElementsAtPath(doc, rootSegs)
				nestedSchema := deriveNestedEvalSchema(idxSchema, matchedNestedRoot)
				for _, cand := range cands {
					if cand.obj == nil {
						continue
					}
					elemDoc := buildSingleNestedElementDoc(rootSegs, cand.obj)
					elemEvalDoc := PrepareDocForRuntimeScriptRound61(nestedSchema, elemDoc, isES8)
					var rawNestedVals []any
					if prop.Script == nil {
						switch esType {
						case "geo_point", "point":
							for _, pt := range extractGeoPointsAtPathR62Search(cand.obj, strings.Split(relSubField, ".")) {
								rawNestedVals = append(rawNestedVals, map[string]any{"lat": pt[1], "lon": pt[0]})
							}
						case "geo_shape", "shape":
							if sv, ok := lookupNestedMapPathR61Search(cand.obj, strings.Split(relSubField, ".")); ok && sv != nil {
								rawNestedVals = flattenAnyToSliceR61Search(sv)
							}
						default:
							rawNestedVals = collectScalarValuesAtPath(cand.obj, strings.Split(relSubField, "."))
							if len(rawNestedVals) == 0 {
								if sv, ok := cand.obj[relSubField]; ok && sv != nil {
									rawNestedVals = flattenAnyToSliceR61Search(sv)
								}
							}
						}
					} else {
						scriptSrc, scriptParams := extractScriptSourceAndParams(prop.Script)
						if strings.TrimSpace(scriptSrc) == "" {
							continue
						}
						p := make(map[string]any, len(scriptParams)+6)
						for pk, pv := range scriptParams {
							p[pk] = pv
						}
						p["_source"] = cand.obj
						p["__keep_boolean_dups"] = isES8
						p["__quantize_geo_point"] = true
						if strings.TrimSpace(prop.Format) != "" {
							p["__runtime_date_format"] = strings.TrimSpace(prop.Format)
						}
						if fieldsParam != nil {
							p["_fields"] = fieldsParam
						}
						elemFT, _ := elemEvalDoc["__field_types"].(map[string]string)
						if emitCtx, okCtx := runtimeFieldTypeToEmitContextR64(esType); okCtx && strings.Contains(scriptSrc, "emit(") {
							emitted, errEmit := painless.EvalEmitContext(scriptSrc, emitCtx, elemEvalDoc, cand.obj, p, elemFT)
							if errEmit != nil {
								if onErrContinue {
									continue
								}
								return evalDoc, rtOut, modified, scriptSrc, errEmit
							}
							rawNestedVals = emitted
						} else {
							res, evalErr := painless.Eval(elemEvalDoc, scriptSrc, p)
							if evalErr != nil {
								if onErrContinue {
									continue
								}
								return evalDoc, rtOut, modified, scriptSrc, evalErr
							}
							if emitted, ok := p["__emitted_vals"].([]any); ok && len(emitted) > 0 {
								rawNestedVals = emitted
							} else if res != nil {
								rawNestedVals = flattenAnyToSliceR61Search(res)
							}
						}
					}
					coerced := coerceRuntimeValuesWithScriptFlagR62Search(esType, prop.Format, rawNestedVals, nowUTC, prop.Script != nil)
					if len(coerced) > 0 {
						var fv any = coerced
						if len(coerced) == 1 {
							fv = coerced[0]
						}
						setNestedMapPathR61Search(cand.obj, strings.Split(relSubField, "."), fv)
						prevNested := flattenAnyToSliceR61Search(rtOut[fName])
						rtOut[fName] = append(prevNested, coerced...)
						modified = true
					}
				}
				continue
			}
		}

		srcForScript := doc
		if idxSchema != nil && idxSchema.SyntheticSource && doc != nil {
			if synthMap := schema.ReconstructSyntheticSource(idxSchema, doc, nil); synthMap != nil {
				srcForScript = synthMap
			}
		}

		// Composite runtime field (`110_composite.yml`, `111_search_time_composite.yml`, `114_composite_errors.yml`)
		if prop.IsCompositeRuntime() {
			if prop.Script == nil {
				continue
			}
			scriptSrc, scriptParams := extractScriptSourceAndParams(prop.Script)
			if strings.TrimSpace(scriptSrc) == "" {
				continue
			}
			p := make(map[string]any, len(scriptParams)+6)
			for k, v := range scriptParams {
				p[k] = v
			}
			p["_source"] = srcForScript
			p["__keep_boolean_dups"] = isES8
			p["__quantize_geo_point"] = true
			if fieldsParam != nil {
				p["_fields"] = fieldsParam
			}
			emitted, errEmit := painless.EvalEmitContext(scriptSrc, "composite", evalDoc, srcForScript, p, ftMap)
			if errEmit != nil {
				if onErrContinue {
					continue
				}
				return evalDoc, rtOut, modified, scriptSrc, errEmit
			}
			mergedSubMap := painless.MergeCompositeEmittedMaps(emitted)
			for subName, subProp := range prop.Fields {
				rawSubVals := flattenAnyToSliceR61Search(mergedSubMap[subName])
				if len(rawSubVals) == 0 {
					continue
				}
				subType := strings.ToLower(strings.TrimSpace(subProp.Type))
				if subType == "" {
					subType = "keyword"
				}
				coerced := coerceRuntimeValuesWithScriptFlagR62Search(subType, subProp.Format, rawSubVals, nowUTC, true)
				if len(coerced) == 0 {
					continue
				}
				var finalSubVal any = coerced
				if len(coerced) == 1 {
					finalSubVal = coerced[0]
				}
				fullSub := fName + "." + subName
				if doc != nil {
					doc[fullSub] = finalSubVal
					setIngestPathIfNoScalarConflictR62Search(doc, fullSub, finalSubVal)
				}
				rtOut[fullSub] = finalSubVal
				evalDoc[fullSub] = finalSubVal
				setRuntimeScriptDocPath(evalDoc, strings.Split(fullSub, "."), finalSubVal)
				modified = true
			}
			continue
		}

		// Standard scalar / geo_point runtime field (scriptless or Painless `emit(...)`)
		var rawVals []any
		var activeScriptSrc string
		if prop.Script == nil {
			if doc != nil {
				switch esType {
				case "geo_point", "point":
					var pts [][2]float64
					if v, ok := doc[fName]; ok && v != nil {
						pts = extractGeoPointsFromRawNodeR61Search(v)
					}
					if len(pts) == 0 {
						pts = extractGeoPointsAtPathR62Search(doc, strings.Split(fName, "."))
					}
					for _, pt := range pts {
						rawVals = append(rawVals, map[string]any{"lat": pt[1], "lon": pt[0]})
					}
				case "geo_shape", "shape":
					if v, ok := doc[fName]; ok && v != nil {
						rawVals = flattenAnyToSliceR61Search(v)
					} else if v, ok := lookupNestedMapPathR61Search(doc, strings.Split(fName, ".")); ok && v != nil {
						rawVals = flattenAnyToSliceR61Search(v)
					}
				default:
					if v, ok := doc[fName]; ok && v != nil {
						rawVals = flattenAnyToSliceR61Search(v)
					}
					if len(rawVals) == 0 {
						rawVals = collectScalarValuesAtPath(doc, strings.Split(fName, "."))
					}
				}
			}
			if len(rawVals) == 0 {
				continue
			}
		} else {
			scriptSrc, scriptParams := extractScriptSourceAndParams(prop.Script)
			activeScriptSrc = scriptSrc
			if strings.TrimSpace(scriptSrc) == "" {
				continue
			}
			p := make(map[string]any, len(scriptParams)+6)
			for k, v := range scriptParams {
				p[k] = v
			}
			p["_source"] = srcForScript
			p["__keep_boolean_dups"] = isES8
			p["__quantize_geo_point"] = true
			if strings.TrimSpace(prop.Format) != "" {
				p["__runtime_date_format"] = strings.TrimSpace(prop.Format)
			}
			if fieldsParam != nil {
				p["_fields"] = fieldsParam
			}

			if emitCtx, okCtx := runtimeFieldTypeToEmitContextR64(prop.Type); okCtx && strings.Contains(scriptSrc, "emit(") {
				emitted, errEmit := painless.EvalEmitContext(scriptSrc, emitCtx, evalDoc, srcForScript, p, ftMap)
				if errEmit != nil {
					if onErrContinue {
						continue
					}
					return evalDoc, rtOut, modified, activeScriptSrc, errEmit
				}
				if len(emitted) > 0 {
					rawVals = emitted
				}
			} else {
				res, evalErr := painless.Eval(evalDoc, scriptSrc, p)
				if evalErr != nil {
					if onErrContinue {
						continue
					}
					return evalDoc, rtOut, modified, activeScriptSrc, evalErr
				}
				if emitted, ok := p["__emitted_vals"].([]any); ok && len(emitted) > 0 {
					rawVals = emitted
				} else if res != nil {
					if arr, ok := res.([]any); ok {
						rawVals = arr
					} else {
						rawVals = []any{res}
					}
				}
			}
		}
		if len(rawVals) == 0 {
			// When a scriptless runtime field shadows a _source field that fails coercion (or emits nothing),
			// ensure stale uncoerced _source values don't masquerade as valid runtime values if Script != nil.
			if prop.Script != nil && doc != nil {
				if _, had := doc[fName]; had {
					delete(doc, fName)
					modified = true
				}
			}
			continue
		}
		coercedVals := coerceRuntimeValuesWithScriptFlagR62Search(esType, prop.Format, rawVals, nowUTC, prop.Script != nil)
		if len(coercedVals) == 0 {
			if doc != nil {
				if _, had := doc[fName]; had {
					delete(doc, fName)
					modified = true
				}
			}
			continue
		}
		var finalVal any
		if len(coercedVals) == 1 {
			finalVal = coercedVals[0]
		} else {
			finalVal = coercedVals
		}
		if doc != nil {
			doc[fName] = finalVal
			if strings.Contains(fName, ".") {
				setIngestPathIfNoScalarConflictR62Search(doc, fName, finalVal)
			}
		}
		rtOut[fName] = finalVal
		evalDoc[fName] = finalVal
		if strings.Contains(fName, ".") {
			setRuntimeScriptDocPath(evalDoc, strings.Split(fName, "."), finalVal)
		}
		modified = true
	}
	return evalDoc, rtOut, modified, "", nil
}

func extractGeoPointsAtPathR62Search(node any, segs []string) [][2]float64 {
	if node == nil {
		return nil
	}
	if len(segs) == 0 {
		return extractGeoPointsFromRawNodeR61Search(node)
	}
	switch cur := node.(type) {
	case map[string]any:
		var out [][2]float64
		if next, ok := cur[segs[0]]; ok {
			out = append(out, extractGeoPointsAtPathR62Search(next, segs[1:])...)
		}
		for i := 2; i <= len(segs); i++ {
			if next, ok := cur[strings.Join(segs[:i], ".")]; ok {
				out = append(out, extractGeoPointsAtPathR62Search(next, segs[i:])...)
			}
		}
		return out
	case []any:
		var out [][2]float64
		for _, elem := range cur {
			out = append(out, extractGeoPointsAtPathR62Search(elem, segs)...)
		}
		return out
	}
	return nil
}

func setIngestPathIfNoScalarConflictR62Search(doc map[string]any, dottedPath string, val any) {
	if doc == nil || dottedPath == "" {
		return
	}
	segs := strings.Split(dottedPath, ".")
	if len(segs) <= 1 {
		doc[dottedPath] = val
		return
	}
	cur := doc
	for i := 0; i < len(segs)-1; i++ {
		seg := segs[i]
		existing, exists := cur[seg]
		if !exists || existing == nil {
			next := make(map[string]any)
			cur[seg] = next
			cur = next
			continue
		}
		nextMap, ok := existing.(map[string]any)
		if !ok {
			// Do not clobber an existing scalar or array field (e.g. `voltage: 5.2` when writing `voltage.rating`)!
			return
		}
		cur = nextMap
	}
	cur[segs[len(segs)-1]] = val
}

func evalRuntimeMappingsOnDocLazyForReqR62Search(
	idxSchema *schema.IndexSchema,
	reqMappings map[string]esast.FieldProperty,
	req *esast.SearchRequest,
	doc map[string]any,
	isES8 bool,
) (map[string]any, bool, error) {
	rtMap := effectiveRuntimeMappings(idxSchema, reqMappings)
	if len(rtMap) == 0 {
		return PrepareDocForRuntimeScriptRound61(idxSchema, doc, isES8), false, nil
	}
	var roots []string
	if req != nil {
		roots = collectReferencedRuntimeRootFieldsR62Search(idxSchema, req, nil)
		if len(roots) == 0 {
			return PrepareDocForRuntimeScriptRound61(idxSchema, doc, isES8), false, nil
		}
	} else {
		roots = make([]string, 0, len(rtMap))
		for k := range rtMap {
			roots = append(roots, k)
		}
		sort.Strings(roots)
	}
	rtOrder, err := resolveLazyRuntimeMappingsOrderR62Search(rtMap, roots)
	if err != nil {
		return PrepareDocForRuntimeScriptRound61(idxSchema, doc, isES8), false, err
	}
	evalDoc, modified, _, rtErr := evalRuntimeMappingsOrderedOnDocR62Search(idxSchema, rtMap, rtOrder, doc, isES8)
	return evalDoc, modified, rtErr
}

// EvalRuntimeMappingsOnHitRowsLazyR62Search resolves ONLY the runtime fields referenced by `req`
// (or all runtime fields if `req == nil`) via lazy DFS (`90_loops.yml`), evaluates them on `hits`
// honoring `on_script_error: "continue" | "fail"` (`*_errors.yml`), and returns `(failedScriptSrc, err)`.
func (s *Server) EvalRuntimeMappingsOnHitRowsLazyR62Search(
	r *http.Request,
	idxSchema *schema.IndexSchema,
	reqMappings map[string]esast.FieldProperty,
	req *esast.SearchRequest,
	aliasFilter *esast.Query,
	hits []HitRow,
) (string, error) {
	rtMap := effectiveRuntimeMappings(idxSchema, reqMappings)
	if len(rtMap) == 0 {
		return "", nil
	}
	var roots []string
	if req != nil {
		roots = collectReferencedRuntimeRootFieldsR62Search(idxSchema, req, aliasFilter)
		if len(roots) == 0 {
			return "", nil
		}
	} else {
		roots = make([]string, 0, len(rtMap))
		for k := range rtMap {
			roots = append(roots, k)
		}
		sort.Strings(roots)
	}

	rtOrder, err := resolveLazyRuntimeMappingsOrderR62Search(rtMap, roots)
	if err != nil {
		return "", err
	}
	if len(hits) == 0 || len(rtOrder) == 0 {
		return "", nil
	}

	var extraTargets []string
	if idxSchema != nil && idxSchema.IndexName != "" {
		extraTargets = []string{idxSchema.IndexName}
	}
	flsRules, flsTargets := resolveFLSRulesForHitsR70(s, r, hits, extraTargets)

	isES8 := s == nil || s.isES8Mode(r)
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
		if len(flsRules) > 0 {
			hitIdx := h.Index
			if hitIdx == "" && idxSchema != nil {
				hitIdx = idxSchema.IndexName
			}
			doc = redactDocMapForFLSR70(doc, hitIdx, flsTargets, flsRules)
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
		if h.HasSeqNo {
			doc["__meta_seq_no"] = h.SeqNo
		}
		effSch := idxSchema
		if h.Schema != nil {
			effSch = h.Schema
		}
		_, rtOut, modified, scriptSrc, rtErr := evalRuntimeMappingsOrderedOnDocWithOutR62Search(effSch, rtMap, rtOrder, doc, isES8)
		if rtErr != nil {
			return scriptSrc, rtErr
		}
		h.RuntimeFields = rtOut
		if modified {
			delete(doc, "__meta_id")
			delete(doc, "__meta_index")
			delete(doc, "__meta_version")
			delete(doc, "__meta_seq_no")
			delete(doc, "__meta_primary_term")
			if updatedBytes, mErr := json.Marshal(doc); mErr == nil {
				h.RawSource = updatedBytes
			}
		}
		h.Schema = effSch
	}
	return "", nil
}

// validateScriptedMetricAllowListR62Search enforces ES 8.15+ cluster settings:
//   - `search.aggs.only_allowed_metric_scripts`
//   - `search.aggs.allowed_inline_metric_scripts`
//   - `search.aggs.allowed_stored_metric_scripts`
//
// BEFORE `resolveStoredScriptsInSearchRequest` expands `{id: ...}` into `{source: ...}` (`scripted_metric_allow_list.yml`).
func validateScriptedMetricAllowListR62Search(s *Server, aggs map[string]esast.AggSpec) (int, string, string) {
	return validateScriptedMetricAllowListR63Search(s, aggs)
}

func compareTermsKeysSchemaAwareR62Search(a, b, esType string) bool {
	switch strings.ToLower(strings.TrimSpace(esType)) {
	case "_tsid":
		ha, hb := transpiler.DecodeTSIDRawHex(a), transpiler.DecodeTSIDRawHex(b)
		if ha != hb {
			return ha < hb
		}
	case "ip":
		addrA, errA := netip.ParseAddr(strings.TrimSpace(a))
		addrB, errB := netip.ParseAddr(strings.TrimSpace(b))
		if errA == nil && errB == nil {
			return addrA.Unmap().Compare(addrB.Unmap()) < 0
		}
	case "long", "integer", "short", "byte", "date", "date_nanos":
		ia, errA := strconv.ParseInt(strings.TrimSpace(a), 10, 64)
		ib, errB := strconv.ParseInt(strings.TrimSpace(b), 10, 64)
		if errA == nil && errB == nil && ia != ib {
			return ia < ib
		}
	case "unsigned_long":
		ua, errA := strconv.ParseUint(strings.TrimSpace(a), 10, 64)
		ub, errB := strconv.ParseUint(strings.TrimSpace(b), 10, 64)
		if errA == nil && errB == nil && ua != ub {
			return ua < ub
		}
	case "double", "float", "half_float", "scaled_float":
		fa, okA := parseFiniteFloat(strings.TrimSpace(a))
		fb, okB := parseFiniteFloat(strings.TrimSpace(b))
		if okA && okB && fa != fb {
			return fa < fb
		}
	}
	return a < b
}

func formatRuntimeTermValueForExplainR62Search(val any, prop esast.FieldProperty) string {
	esT := strings.ToLower(strings.TrimSpace(prop.Type))
	switch esT {
	case "date":
		if ms, ok := parseEpochMillisExactR61Search(val, prop.Format); ok {
			return strconv.FormatInt(ms, 10)
		}
	case "double", "float", "half_float":
		if fv, ok := toFloat64(val); ok {
			return formatJavaDoubleRound60(fv)
		}
	case "long", "integer", "short", "byte":
		if iv, ok := parseExactInt64R61Search(val, true); ok {
			return strconv.FormatInt(iv, 10)
		}
	case "ip":
		if addr, err := netip.ParseAddr(strings.TrimSpace(fmt.Sprintf("%v", val))); err == nil {
			return addr.Unmap().String()
		}
	case "boolean":
		if bv, ok := parseStrictESBoolValueRound59(val); ok {
			if bv {
				return "true"
			}
			return "false"
		}
	}
	return fmt.Sprintf("%v", val)
}

func buildRuntimeTermExplainNodeR62Search(field string, val any, boost float64, prop esast.FieldProperty) map[string]any {
	if boost == 0 {
		boost = 1.0
	}
	valStr := formatRuntimeTermValueForExplainR62Search(val, prop)
	desc := field + ":" + valStr
	if boost != 1.0 {
		desc += "^" + formatJavaDoubleRound60(boost)
	}
	return map[string]any{
		"value":       boost,
		"description": desc,
		"details": []map[string]any{
			{
				"value":       boost,
				"description": "boost * runtime_field_score",
				"details": []map[string]any{
					{
						"value":       boost,
						"description": "boost",
						"details":     []map[string]any{},
					},
					{
						"value":       1.0,
						"description": "runtime_field_score is always 1",
						"details":     []map[string]any{},
					},
				},
			},
		},
	}
}

func buildSearchHitExplanationR62Search(
	hitIdx string,
	h HitRow,
	idxSchema *schema.IndexSchema,
	req *esast.SearchRequest,
) map[string]any {
	if req == nil || req.Query == nil {
		return map[string]any{
			"value":       h.Score,
			"description": "ConstantScore(*:*)^1.0",
			"details":     []map[string]any{},
		}
	}
	doc := decodeHitDocMapRound60(h)
	rtMap := effectiveRuntimeMappings(idxSchema, req.RuntimeMappings)

	var buildForQuery func(q *esast.Query, fallbackScore float64) map[string]any
	buildForQuery = func(q *esast.Query, fallbackScore float64) map[string]any {
		if q == nil {
			return map[string]any{
				"value":       fallbackScore,
				"description": "*:*",
				"details":     []map[string]any{},
			}
		}
		// 1. `script_score` (`110_script_score_boost.yml`)
		if q.ScriptScore != nil && q.ScriptScore.Script != nil {
			var subExp map[string]any
			if q.ScriptScore.Query != nil {
				subScore := scoreNonScriptClauseOnDoc(idxSchema, doc, q.ScriptScore.Query)
				subExp = buildForQuery(q.ScriptScore.Query, subScore)
			}
			src, params := extractScriptSourceAndParams(q.ScriptScore.Script)
			boost := 1.0
			if q.ScriptScore.Boost != nil {
				boost = *q.ScriptScore.Boost
			}
			unboosted := fallbackScore
			if boost != 0 && boost != 1.0 {
				unboosted = fallbackScore / boost
			}
			innerNode := BuildScriptScoreExplainNodeRound61(unboosted, src, params, subExp)
			if boost != 1.0 {
				return map[string]any{
					"value":       fallbackScore,
					"description": fmt.Sprintf("script score function, computed with script:\"%s\"", src),
					"details": []map[string]any{
						{
							"value":       boost,
							"description": "boost",
							"details":     []map[string]any{},
						},
						innerNode,
					},
				}
			}
			return innerNode
		}

		// 2. `script` filter/query (`10_keyword.yml` script explain)
		if q.Script != nil && q.Script.Script != nil {
			src, params := extractScriptSourceAndParams(q.Script.Script)
			boost := 1.0
			if q.Script.Boost != nil {
				boost = *q.Script.Boost
			}
			paramStr := "{}"
			if len(params) > 0 {
				keys := make([]string, 0, len(params))
				for k := range params {
					if !strings.HasPrefix(k, "__") && k != "_score" {
						keys = append(keys, k)
					}
				}
				sort.Strings(keys)
				if len(keys) > 0 {
					parts := make([]string, 0, len(keys))
					for _, k := range keys {
						parts = append(parts, fmt.Sprintf("%s=%v", k, params[k]))
					}
					paramStr = "{" + strings.Join(parts, ", ") + "}"
				}
			}
			return map[string]any{
				"value":       boost,
				"description": fmt.Sprintf("ScriptQuery(Script{type=inline, lang='painless', idOrCode='%s', options={}, params=%s})", src, paramStr),
				"details":     []map[string]any{},
			}
		}

		// 3. Single `term` or `match` on runtime field vs concrete BM25 field
		if len(q.Term) == 1 {
			for f, te := range q.Term {
				boost := 1.0
				if te.HasBoost || te.Boost != 0 {
					boost = te.Boost
				}
				if rtProp, isRT := rtMap[f]; isRT {
					return buildRuntimeTermExplainNodeR62Search(f, te.Value, boost, rtProp)
				}
				return map[string]any{
					"value":       fallbackScore,
					"description": formatTermWeightExplainDescriptionR61Search(f, fmt.Sprintf("%v", te.Value), 0),
					"details":     []map[string]any{},
				}
			}
		}
		if len(q.Match) == 1 {
			for f, me := range q.Match {
				boost := 1.0
				if me.HasBoost || me.Boost != 0 {
					boost = me.Boost
				}
				if rtProp, isRT := rtMap[f]; isRT {
					return buildRuntimeTermExplainNodeR62Search(f, me.Query, boost, rtProp)
				}
				return map[string]any{
					"value":       fallbackScore,
					"description": formatTermWeightExplainDescriptionR61Search(f, fmt.Sprintf("%v", me.Query), 0),
					"details":     []map[string]any{},
				}
			}
		}
		if f, termStr, okTM := extractSingleTermOrMatchForExplainR61Search(q); okTM {
			if rtProp, isRT := rtMap[f]; isRT {
				return buildRuntimeTermExplainNodeR62Search(f, termStr, fallbackScore, rtProp)
			}
			return map[string]any{
				"value":       fallbackScore,
				"description": formatTermWeightExplainDescriptionR61Search(f, termStr, 0),
				"details":     []map[string]any{},
			}
		}
		return map[string]any{
			"value":       fallbackScore,
			"description": "ConstantScore(*:*)",
			"details":     []map[string]any{},
		}
	}

	primaryScore := h.Score
	if h.HasPreRescoreScore {
		primaryScore = h.PreRescoreScore
	}
	primaryExp := buildForQuery(req.Query, primaryScore)
	if len(req.Rescore) > 0 {
		curExp := primaryExp
		for rIdx, rs := range req.Rescore {
			if rs.Query == nil || rs.Query.RescoreQuery == nil {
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
			if mode == "" {
				mode = "total"
			}
			primaryWeightedVal := toFloatOrDefaultR62Search(curExp["value"], primaryScore) * qWeight
			primaryWeighted := map[string]any{
				"value":       primaryWeightedVal,
				"description": "primaryWeight, product of:",
				"details": []map[string]any{
					curExp,
					{"value": qWeight, "description": "queryWeight", "details": []map[string]any{}},
				},
			}
			if h.HasPreRescoreScore && rIdx < len(h.RescoreWindowFlags) && !h.RescoreWindowFlags[rIdx] {
				curExp = primaryWeighted
				continue
			}
			rScore, matched := (*Server)(nil).evalHitRescoreQuery(h, rs.Query.RescoreQuery, idxSchema)
			if !matched {
				curExp = primaryWeighted
				continue
			}
			weightedRescoreVal := rScore * rWeight
			rescoreSubExp := buildForQuery(rs.Query.RescoreQuery, rScore)
			secondaryWeighted := map[string]any{
				"value":       weightedRescoreVal,
				"description": "rescoreWeight, product of:",
				"details": []map[string]any{
					rescoreSubExp,
					{"value": rWeight, "description": "rescoreQueryWeight", "details": []map[string]any{}},
				},
			}
			combinedVal := primaryWeightedVal + weightedRescoreVal
			switch mode {
			case "multiply":
				combinedVal = primaryWeightedVal * weightedRescoreVal
			case "avg":
				combinedVal = (primaryWeightedVal + weightedRescoreVal) / 2.0
			case "max":
				combinedVal = math.Max(primaryWeightedVal, weightedRescoreVal)
			case "min":
				combinedVal = math.Min(primaryWeightedVal, weightedRescoreVal)
			}
			curExp = map[string]any{
				"value":       combinedVal,
				"description": fmt.Sprintf("rescore(%s), result of:", mode),
				"details":     []map[string]any{primaryWeighted, secondaryWeighted},
			}
		}
		return curExp
	}
	return primaryExp
}

func toFloatOrDefaultR62Search(v any, def float64) float64 {
	if f, ok := toFloat64(v); ok {
		return f
	}
	return def
}

// effectiveTranspileOptsForIndexR62Search enriches `s.effectiveTranspileOptsR61CRUD(r)` with:
//   - `DisallowExpensiveQueries` (`search.allow_expensive_queries == false` in cluster or index settings)
//   - `AnalysisConfig` & `AnalysisOpts` (`pkg/analysis` per-index analyzers/normalizers + `_synonyms` resolver)
//   - `RuntimeMappings` (`effectiveRuntimeMappings(idxSchema, reqMappings)`)
//   - Dynamic cluster search limits (`search.max_buckets`, `indices.query.bool.max_clause_count`, etc.)
func (s *Server) effectiveTranspileOptsForIndexR62Search(
	r *http.Request,
	indexName string,
	idxSchema *schema.IndexSchema,
	reqMappings map[string]esast.FieldProperty,
) transpiler.TranspilerOptions {
	opts := s.effectiveTranspileOptsR61CRUD(r)
	opts.RuntimeMappings = effectiveRuntimeMappings(idxSchema, reqMappings)
	if s == nil {
		return opts
	}

	s.mu.RLock()
	var idxCustom map[string]any
	resolvedIdx := strings.TrimSpace(indexName)
	if commaIdx := strings.IndexByte(resolvedIdx, ','); commaIdx > 0 {
		resolvedIdx = strings.TrimSpace(resolvedIdx[:commaIdx])
	}
	if targets, ok := s.aliases[resolvedIdx]; ok && len(targets) > 0 {
		resolvedIdx = targets[0]
	}
	if resolvedIdx != "" && s.indexCustomSettings != nil {
		if cs := s.indexCustomSettings[resolvedIdx]; len(cs) > 0 {
			idxCustom = deepCloneDocMap(cs)
		}
	}
	if resolvedIdx != "" && s.implicitTimestampSortEligible != nil {
		opts.ImplicitTimestampSort = s.implicitTimestampSortEligible[resolvedIdx]
	}
	lookupCluster := func(key string) (any, bool) {
		if v, ok := lookupNestedClusterSettingR62Admin(s.clusterTransientSettings, key); ok {
			return v, true
		}
		if v, ok := lookupNestedClusterSettingR62Admin(s.clusterPersistentSettings, key); ok {
			return v, true
		}
		return nil, false
	}
	if rawAllowExp, ok := lookupCluster("search.allow_expensive_queries"); ok {
		if b, okB := parseOptionalBoolAny(rawAllowExp); okB {
			opts.DisallowExpensiveQueries = !b
		}
	}
	if rawMaxBuckets, ok := lookupCluster("search.max_buckets"); ok {
		if iv, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", rawMaxBuckets))); err == nil && iv > 0 {
			opts.MaxAggBuckets = iv
		}
	}
	s.mu.RUnlock()

	if idxCustom != nil {
		if rawV, ok := lookupRawIndexSettingPresenceR62Admin(idxCustom, "search.allow_expensive_queries"); ok && rawV != nil {
			if b, okB := parseOptionalBoolAny(rawV); okB {
				opts.DisallowExpensiveQueries = !b
			}
		}
		if rawV, ok := lookupRawIndexSettingPresenceR62Admin(idxCustom, "max_docvalue_fields_search"); ok && rawV != nil {
			if iv, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", rawV))); err == nil && iv > 0 {
				opts.MaxDocvalueFieldsSearch = iv
			}
		}
		if rawV, ok := lookupRawIndexSettingPresenceR62Admin(idxCustom, "max_script_fields"); ok && rawV != nil {
			if iv, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", rawV))); err == nil && iv > 0 {
				opts.MaxScriptFields = iv
			}
		}
		if rawV, ok := lookupRawIndexSettingPresenceR62Admin(idxCustom, "max_regex_length"); ok && rawV != nil {
			if iv, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", rawV))); err == nil && iv > 0 {
				opts.MaxRegexLength = iv
			}
		}
		if rawV, ok := lookupRawIndexSettingPresenceR62Admin(idxCustom, "top_metrics_max_size"); ok && rawV != nil {
			if iv, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", rawV))); err == nil && iv > 0 {
				opts.TopMetricsMaxSize = iv
			}
		}
		if rawV, ok := lookupRawIndexSettingPresenceR62Admin(idxCustom, "search.synonyms_phrase_query"); ok && rawV != nil {
			if b, okB := parseOptionalBoolAny(rawV); okB && !b {
				opts.DisableSynonymsPhraseQuery = true
			}
		}
	}
	cfg, anOpts := s.buildIndexAnalysisConfigR62Admin(resolvedIdx)
	opts.AnalysisConfig = cfg
	opts.AnalysisOpts = anOpts
	opts.StrictTextTermRouting = s.hasExplicitTargetESVersion()
	opts.DynamicTextFields = s.dynamicTextFieldsCopyWave3R63(resolvedIdx)
	nShards, _, _ := s.getIndexShardAndReplicaCounts(resolvedIdx)
	opts.NumberOfShards = nShards
	if mb, ok := s.backend.(*MemoryBackend); ok && idxSchema != nil && idxSchema.DorisTable != "" {
		tbl := idxSchema.DorisTable
		opts.TermDocFreqFn = func(colExpr string, terms []string, caseSensitive bool) (int, map[string]int) {
			return mb.QueryTermDocFreqs(tbl, colExpr, terms, caseSensitive)
		}
	}
	return opts
}

func enrichSourceBytesWithMappedScriptsR62Search(idxSchema *schema.IndexSchema, rawSrc []byte) []byte {
	if idxSchema == nil || idxSchema.RawMapping == nil || !hasMappedPropertyScriptsR62Search(idxSchema.RawMapping.Properties) {
		return rawSrc
	}
	var doc map[string]any
	if len(rawSrc) > 0 {
		dec := json.NewDecoder(bytes.NewReader(rawSrc))
		dec.UseNumber()
		_ = dec.Decode(&doc)
	}
	if doc == nil {
		doc = make(map[string]any)
	}
	computed := evalIndexTimeMappedFieldsForHitR62Search(idxSchema, doc)
	if len(computed) == 0 {
		return rawSrc
	}
	cp := deepCloneDocMap(doc)
	if cp == nil {
		cp = make(map[string]any)
	}
	for fn, vals := range computed {
		if len(vals) == 1 {
			setIngestPath(cp, fn, vals[0])
		} else if len(vals) > 1 {
			setIngestPath(cp, fn, vals)
		}
	}
	if b, err := json.Marshal(cp); err == nil {
		return b
	}
	return rawSrc
}

func (s *Server) handlePutMappingNormalizedR62Search(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Body != nil {
		bodyBytes, err := jsonReadAllBodyR62Search(r)
		if err != nil {
			if isMaxBytesBodyErrorR63(err) {
				writeESError(w, http.StatusRequestEntityTooLarge, "circuit_breaking_exception", "request body exceeded max allowed size: "+err.Error())
				return
			}
			writeESError(w, http.StatusBadRequest, "parsing_exception", "failed to read request body: "+err.Error())
			return
		}
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			var probe esast.MappingSpec
			if json.Unmarshal(bodyBytes, &probe) == nil {
				if vErr := validateMappedPropertyScriptsR62Search(&probe); vErr != nil {
					et, er := splitSchemaErrorPrefixR61CRUD(vErr, "illegal_argument_exception")
					writeESError(w, http.StatusBadRequest, et, er)
					return
				}
			}
		}
	}
	rec := newBufferedResponseWriter()
	s.handlePutMappingR61CRUD(rec, r)
	respBytes := rec.Body.Bytes()
	if rec.Code >= 200 && rec.Code < 300 && r != nil {
		rawTarget := strings.TrimSpace(r.PathValue("index"))
		if rawTarget == "" {
			rawTarget = "_all"
		}
		targets := s.resolveTargetIndices(rawTarget)
		if len(targets) > 0 {
			s.mu.Lock()
			for _, target := range targets {
				if sch := s.indices[target]; sch != nil && sch.RawMapping != nil {
					cloned := sch.CloneIndexSchema()
					normalizeMappingScriptsInPlaceR62Search(cloned.RawMapping)
					s.indices[target] = cloned
				}
			}
			s.mu.Unlock()
		}
	}
	copyRecorderHeadersSetR63(w, rec.Header())
	w.WriteHeader(rec.Code)
	// #nosec G705 -- JSON response proxied from internal mapping handler with nosniff/JSON Content-Type
	_, _ = w.Write(respBytes)
}

func jsonReadAllBodyR62Search(r *http.Request) ([]byte, error) {
	if r == nil || r.Body == nil {
		return nil, nil
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r.Body); err != nil {
		return nil, err
	}
	data := buf.Bytes()
	r.Body = nopReadCloserBytesR62Search{Reader: bytes.NewReader(data)}
	return data, nil
}

type nopReadCloserBytesR62Search struct {
	*bytes.Reader
}

func (nopReadCloserBytesR62Search) Close() error { return nil }

// ============================================================================
// F11–F19: Aggregation Stitchers, Partitioning, AutoDateHistogram, Lookup & Profile
// ============================================================================

func buildIPPrefixAggObjectR62Search(
	indexName string,
	fullKey string,
	parentBucketKey string,
	spec *esast.IPPrefixAggSpec,
	subAggs map[string]esast.AggSpec,
	rows []AggRow,
	bucketsByAgg map[string][]AggRow,
	docLookup func(string) *HitRow,
	idxSchema *schema.IndexSchema,
) map[string]any {
	if spec == nil {
		return map[string]any{"buckets": []map[string]any{}}
	}
	var matchingRows []AggRow
	if parentBucketKey == "" {
		matchingRows = append(matchingRows, rows...)
	} else {
		for _, r := range rows {
			if childKey, ok := trimSubAggBucketPrefix(r.BucketKey, parentBucketKey); ok {
				cp := r
				cp.BucketKey = childKey
				matchingRows = append(matchingRows, cp)
			}
		}
	}

	// Merge duplicate network keys (e.g. across multiple indices)
	mergedCounts := make(map[string]int64, len(matchingRows))
	var uniqueKeys []string
	for _, r := range matchingRows {
		if r.BucketKey == "" {
			continue
		}
		if _, exists := mergedCounts[r.BucketKey]; !exists {
			uniqueKeys = append(uniqueKeys, r.BucketKey)
		}
		mergedCounts[r.BucketKey] += r.effectiveCount()
	}

	minCnt := int64(spec.EffectiveMinDocCount())
	filteredKeys := make([]string, 0, len(uniqueKeys))
	for _, k := range uniqueKeys {
		if mergedCounts[k] >= minCnt {
			filteredKeys = append(filteredKeys, k)
		}
	}

	sort.SliceStable(filteredKeys, func(i, j int) bool {
		hi := transpiler.CanonicalIPPrefixSortHex(filteredKeys[i])
		hj := transpiler.CanonicalIPPrefixSortHex(filteredKeys[j])
		if hi != hj {
			return hi < hj
		}
		return filteredKeys[i] < filteredKeys[j]
	})

	var netmaskVal any
	if !spec.IsIPv6 {
		netmaskVal = transpiler.IPv4PrefixNetmask(spec.PrefixLength)
	}

	buckets := make([]map[string]any, 0, len(filteredKeys))
	for _, k := range filteredKeys {
		cnt := mergedCounts[k]
		bMap := map[string]any{
			"key":           k,
			"doc_count":     cnt,
			"is_ipv6":       spec.IsIPv6,
			"prefix_length": spec.PrefixLength,
			"netmask":       netmaskVal,
		}
		if len(subAggs) > 0 {
			childParentKey := k
			if parentBucketKey != "" {
				childParentKey = parentBucketKey + "\x1f" + k
			}
			attachSubAggsToBucketWithSchema(indexName, bMap, fullKey, childParentKey, subAggs, bucketsByAgg, docLookup, idxSchema)
			evaluateSiblingPipelineAggs(subAggs, bMap)
		}
		buckets = append(buckets, bMap)
	}
	if len(subAggs) > 0 {
		buckets = evaluateChildPipelineAggs(buckets, subAggs)
	}
	return formatKeyedBuckets(buckets, spec.EffectiveKeyed(), "key")
}

func emitRuntimeIPPrefixAggRowsR62Search(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	spec := aggSpec.IPPrefix
	if spec == nil {
		return
	}
	appendLen := spec.EffectiveAppendPrefixLength()
	byBucket := make(map[string][]runtimeMatchedDoc)
	var keys []string
	clean := strings.TrimSuffix(strings.TrimSuffix(spec.Field, ".keyword"), ".ngram")
	for _, md := range docs {
		effSchema := md.EffectiveSchema(idxSchema)
		pathSegs := strings.Split(clean, ".")
		if effSchema != nil {
			if b := effSchema.ResolveField(spec.Field); len(b.SourceJSONPath) > 0 {
				pathSegs = b.SourceJSONPath
			}
		}
		seen := make(map[string]bool)
		for _, rv := range collectSchemaAwareScalarValues(md.doc, spec.Field, pathSegs, effSchema) {
			bk, ok := transpiler.FormatIPPrefixBucketKey(fmt.Sprintf("%v", rv), spec.PrefixLength, spec.IsIPv6, appendLen)
			if !ok || seen[bk] {
				continue
			}
			seen[bk] = true
			if _, exists := byBucket[bk]; !exists {
				keys = append(keys, bk)
			}
			byBucket[bk] = append(byBucket[bk], md)
		}
	}
	sort.SliceStable(keys, func(i, j int) bool {
		return transpiler.CanonicalIPPrefixSortHex(keys[i]) < transpiler.CanonicalIPPrefixSortHex(keys[j])
	})
	subAggs := aggSpec.SubAggs()
	for _, k := range keys {
		bDocs := byBucket[k]
		rowKey := k
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + k
		}
		cnt := sumDocCountFieldForMatchedDocsR63(bDocs)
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

func canonicalTSKeyStringR62Search(keyMap map[string]any) string {
	if len(keyMap) == 0 {
		return "{}"
	}
	ks := make([]string, 0, len(keyMap))
	for k := range keyMap {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	var sb strings.Builder
	for i, k := range ks {
		if i > 0 {
			sb.WriteByte('\x00')
		}
		sb.WriteString(k)
		sb.WriteByte('=')
		fmt.Fprintf(&sb, "%v", keyMap[k])
	}
	return sb.String()
}

func buildTimeSeriesAggObjectR62Search(
	indexName string,
	fullKey string,
	parentBucketKey string,
	spec *esast.TimeSeriesAggSpec,
	subAggs map[string]esast.AggSpec,
	rows []AggRow,
	bucketsByAgg map[string][]AggRow,
	docLookup func(string) *HitRow,
	idxSchema *schema.IndexSchema,
) map[string]any {
	if spec == nil {
		return map[string]any{"buckets": map[string]any{}}
	}
	type tsGroup struct {
		tsid       string
		rawSortHex string
		canonKey   string
		keyMap     map[string]any
		docCount   int64
		rawKeys    []string
	}
	byCanon := make(map[string]*tsGroup)
	var order []*tsGroup

	for _, r := range rows {
		childKey := r.BucketKey
		if parentBucketKey != "" {
			ck, ok := trimSubAggBucketPrefix(r.BucketKey, parentBucketKey)
			if !ok {
				continue
			}
			childKey = ck
		}
		if childKey == "" {
			continue
		}
		tsid, keyMap := transpiler.ParseTimeSeriesBucketKey(childKey)
		ckStr := canonicalTSKeyStringR62Search(keyMap)
		if ckStr == "{}" && tsid != "" {
			ckStr = "tsid:" + tsid
		}
		g, exists := byCanon[ckStr]
		if !exists {
			if tsid == "" {
				tsid = ckStr
			}
			g = &tsGroup{
				tsid:       tsid,
				rawSortHex: transpiler.DecodeTSIDRawHex(tsid),
				canonKey:   ckStr,
				keyMap:     keyMap,
			}
			byCanon[ckStr] = g
			order = append(order, g)
		}
		g.docCount += r.effectiveCount()
		g.rawKeys = append(g.rawKeys, childKey)
	}

	// Stage 1: Shard collection order is binary `_tsid` (including 4-byte routing hash prefix), capped at `size`.
	sort.SliceStable(order, func(i, j int) bool {
		if order[i].rawSortHex != order[j].rawSortHex {
			return order[i].rawSortHex < order[j].rawSortHex
		}
		return order[i].canonKey < order[j].canonKey
	})
	limit := spec.EffectiveSize()
	if limit > 0 && len(order) > limit {
		order = order[:limit]
	}

	// Stage 2: Reduction sorts surviving series by canonical dimension key order (`bar`, `baz`, `foo`).
	sort.SliceStable(order, func(i, j int) bool {
		if order[i].canonKey != order[j].canonKey {
			return order[i].canonKey < order[j].canonKey
		}
		return order[i].tsid < order[j].tsid
	})

	buckets := make([]map[string]any, 0, len(order))
	tsidForIdx := make([]string, 0, len(order))
	for _, g := range order {
		km := g.keyMap
		if km == nil {
			km = map[string]any{}
		}
		bMap := map[string]any{
			"key":       km,
			"doc_count": g.docCount,
		}
		if len(subAggs) > 0 && len(g.rawKeys) > 0 {
			childParentKey := g.rawKeys[0]
			if parentBucketKey != "" {
				childParentKey = parentBucketKey + "\x1f" + g.rawKeys[0]
			}
			attachSubAggsToBucketWithSchema(indexName, bMap, fullKey, childParentKey, subAggs, bucketsByAgg, docLookup, idxSchema)
			evaluateSiblingPipelineAggs(subAggs, bMap)
		}
		buckets = append(buckets, bMap)
		tsidForIdx = append(tsidForIdx, g.tsid)
	}
	if len(subAggs) > 0 {
		buckets = evaluateChildPipelineAggs(buckets, subAggs)
	}
	if spec.EffectiveKeyed() {
		keyedMap := make(map[string]any, len(buckets))
		for i, bMap := range buckets {
			tk := fmt.Sprintf("ts_%d", i)
			if bKeyMap, okM := bMap["key"].(map[string]any); okM && len(bKeyMap) > 0 {
				tk = formatTimeSeriesJavaKeyR64(bKeyMap)
			} else if i < len(tsidForIdx) && tsidForIdx[i] != "" {
				tk = tsidForIdx[i]
			}
			keyedMap[tk] = bMap
		}
		return map[string]any{"buckets": keyedMap}
	}
	return map[string]any{"buckets": buckets}
}

// applyIPRangeCIDRMaskR62Search computes Elasticsearch `ip_range` CIDR `from` (inclusive masked start IP)
// and `to` (exclusive `lastIP + 1`, or omitted if `lastIP` is all-ones max IPv4/IPv6) for both IPv4 and IPv6!
func applyIPRangeCIDRMaskR62Search(maskStr string, entry map[string]any) (startAddr netip.Addr, endAddrInclusive netip.Addr, ok bool) {
	return applyIPRangeCIDRMaskWithStrictR63(false, maskStr, entry)
}

func applyIPRangeCIDRMaskWithStrictR63(strictConformance bool, maskStr string, entry map[string]any) (startAddr netip.Addr, endAddrInclusive netip.Addr, ok bool) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(maskStr))
	if err != nil {
		return netip.Addr{}, netip.Addr{}, false
	}
	masked := pfx.Masked()
	addr := masked.Addr()
	bits := pfx.Bits()

	if addr.Is4() {
		b4 := addr.As4()
		v := binary.BigEndian.Uint32(b4[:])
		var hostMask uint32
		if bits < 32 {
			hostMask = (uint32(1) << (32 - bits)) - 1
		}
		lastV := v | hostMask
		var endB4 [4]byte
		binary.BigEndian.PutUint32(endB4[:], lastV)
		endInclusive := netip.AddrFrom4(endB4)
		entry["from"] = addr.String()
		if !strictConformance {
			entry["to"] = endInclusive.String()
		} else if lastV < math.MaxUint32 {
			var exclB4 [4]byte
			binary.BigEndian.PutUint32(exclB4[:], lastV+1)
			entry["to"] = netip.AddrFrom4(exclB4).String()
		}
		return addr, endInclusive, true
	}

	b16 := addr.As16()
	startInt := new(big.Int).SetBytes(b16[:])
	hostBits := 128 - bits
	endInt := new(big.Int).Set(startInt)
	if hostBits > 0 {
		maskInt := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), uint(hostBits)), big.NewInt(1))
		endInt.Or(endInt, maskInt)
	}
	var endB16 [16]byte
	endInt.FillBytes(endB16[:])
	endInclusive := netip.AddrFrom16(endB16)

	entry["from"] = addr.String()
	maxIPv6 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	if !strictConformance {
		entry["to"] = endInclusive.String()
	} else if endInt.Cmp(maxIPv6) < 0 {
		exclInt := new(big.Int).Add(endInt, big.NewInt(1))
		var exclB16 [16]byte
		exclInt.FillBytes(exclB16[:])
		entry["to"] = netip.AddrFrom16(exclB16).String()
	}
	return addr, endInclusive, true
}

func ipAddrTo16BytesR62Search(raw string) ([16]byte, bool) {
	var out [16]byte
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return out, false
	}
	ip16 := ip.To16()
	copy(out[:], ip16)
	return out, true
}

func ipInCIDRMaskOrBoundsR62Search(rawIP string, rng esast.RangeAggBucket) bool {
	cand, ok := ipAddrTo16BytesR62Search(rawIP)
	if !ok {
		return false
	}
	if strings.TrimSpace(rng.Mask) != "" {
		dummy := make(map[string]any, 2)
		startA, endInclA, okM := applyIPRangeCIDRMaskR62Search(rng.Mask, dummy)
		if !okM {
			return false
		}
		lo, _ := ipAddrTo16BytesR62Search(startA.String())
		hi, _ := ipAddrTo16BytesR62Search(endInclA.String())
		return bytes.Compare(cand[:], lo[:]) >= 0 && bytes.Compare(cand[:], hi[:]) <= 0
	}
	if s, okF := rng.From.(string); okF && strings.TrimSpace(s) != "" {
		if lo, okL := ipAddrTo16BytesR62Search(s); okL {
			if bytes.Compare(cand[:], lo[:]) < 0 {
				return false
			}
		}
	}
	if s, okT := rng.To.(string); okT && strings.TrimSpace(s) != "" {
		if hi, okH := ipAddrTo16BytesR62Search(s); okH {
			if bytes.Compare(cand[:], hi[:]) >= 0 {
				return false
			}
		}
	}
	return true
}

// bitMixerMix64R62Search implements CarrotSearch HPPC `BitMixer.mix64(long)` used by ES `IncludeExclude`.
func bitMixerMix64R62Search(z int64) int64 {
	u := uint64(z) // #nosec G115 -- intentional two's-complement bit reinterpretation matching HPPC BitMixer.mix64
	u = (u ^ (u >> 32)) * 0x4cd6944c5cc20b6d
	u = (u ^ (u >> 29)) * 0xfc12c5b19d3259e9
	u = u ^ (u >> 32)
	return int64(u) // #nosec G115 -- intentional signed 64-bit two's-complement return matching Java long
}

// bitMixerMix32R62Search implements CarrotSearch HPPC `BitMixer.mix32(int)` used by ES `IncludeExclude`.
func bitMixerMix32R62Search(k int32) int32 {
	u := uint32(k) // #nosec G115 -- intentional two's-complement bit reinterpretation matching HPPC BitMixer.mix32
	u = (u ^ (u >> 16)) * 0x85ebca6b
	u = (u ^ (u >> 13)) * 0xc2b2ae35
	u = u ^ (u >> 16)
	return int32(u) // #nosec G115 -- intentional signed 32-bit two's-complement return matching Java int
}

func javaFloorMod64R62Search(x, y int64) int64 {
	if y <= 0 {
		return 0
	}
	r := x % y
	if r < 0 {
		r += y
	}
	return r
}

// matchesTermsPartitionR62Search implements Elasticsearch `IncludeExclude` partition routing
// across numeric (HPPC `BitMixer.mix64`) and string (Lucene `murmurhash3_x86_32` + `BitMixer.mix32`) terms.
func matchesTermsPartitionR62Search(key string, fv map[string]any, fieldType string) bool {
	numPart, okNP := toInt64(fv["num_partitions"])
	part, okP := toInt64(fv["partition"])
	if !okNP || !okP || numPart <= 0 || part < 0 || part >= numPart {
		return false
	}
	var seed int64
	if rawSeed, hasS := fv["seed"]; hasS && rawSeed != nil {
		seed, _ = toInt64(rawSeed)
	}
	ft := strings.ToLower(strings.TrimSpace(fieldType))
	switch ft {
	case "long", "integer", "short", "byte", "date", "date_nanos", "unsigned_long":
		if iv, err := strconv.ParseInt(strings.TrimSpace(key), 10, 64); err == nil {
			h := bitMixerMix64R62Search(iv + seed)
			return javaFloorMod64R62Search(h, numPart) == part
		}
	case "double", "float", "half_float", "scaled_float":
		if fvNum, okF := parseFiniteFloat(strings.TrimSpace(key)); okF {
			bits := int64(math.Float64bits(fvNum)) // #nosec G115 -- intentional IEEE-754 doubleToRawLongBits reinterpretation
			h := bitMixerMix64R62Search(bits + seed)
			return javaFloorMod64R62Search(h, numPart) == part
		}
	}
	seedU32 := uint32(uint64(seed) & 0xffffffff) // #nosec G115 -- intentional low-32-bit Java `(int) seed` narrowing
	mh := transpiler.LuceneMurmurHash3X8632([]byte(key), seedU32)
	mixed := bitMixerMix32R62Search(mh)
	return javaFloorMod64R62Search(int64(mixed), numPart) == part
}

func matchesTermsFilterPrecompiledWithSchemaR62Search(key string, filter any, precompiled *regexp.Regexp, fieldType string) bool {
	if fv, isMap := filter.(map[string]any); isMap {
		return matchesTermsPartitionR62Search(key, fv, fieldType)
	}
	ft := strings.ToLower(strings.TrimSpace(fieldType))
	if ft == "date" || ft == "date_nanos" {
		nowUTC := time.Now().UTC()
		var keyMs int64
		hasKeyMs := false
		if iv, err := strconv.ParseInt(strings.TrimSpace(key), 10, 64); err == nil {
			keyMs = iv
			hasKeyMs = true
		} else if ms, ok := schema.ParseESDateToEpochMillis(strings.TrimSpace(key), nowUTC); ok {
			keyMs = ms
			hasKeyMs = true
		}
		if hasKeyMs {
			switch tv := filter.(type) {
			case []any:
				for _, el := range tv {
					s := strings.TrimSpace(fmt.Sprintf("%v", el))
					if iv, err := strconv.ParseInt(s, 10, 64); err == nil && iv == keyMs {
						return true
					}
					if ms, ok := schema.ParseESDateToEpochMillis(s, nowUTC); ok && ms == keyMs {
						return true
					}
				}
				return false
			case []string:
				for _, s := range tv {
					s = strings.TrimSpace(s)
					if iv, err := strconv.ParseInt(s, 10, 64); err == nil && iv == keyMs {
						return true
					}
					if ms, ok := schema.ParseESDateToEpochMillis(s, nowUTC); ok && ms == keyMs {
						return true
					}
				}
				return false
			case string:
				if precompiled != nil {
					iso := formatDateHistogramKeyAsStringRound59(keyMs, &esast.DateHistogramAggSpec{})
					if precompiled.MatchString(iso) || precompiled.MatchString(key) {
						return true
					}
					return false
				}
			}
		}
	}
	return matchesTermsFilterPrecompiledWithSchemaRound60(key, filter, precompiled, fieldType)
}

// formatHistogramKeyWithPatternR62Search formats a numeric `histogram` bucket key according to
// Java `DecimalFormat` patterns including literal prefixes/suffixes (e.g. `"Value is ##0.0"` -> `"Value is 50.0"`).
func formatHistogramKeyWithPatternR62Search(val float64, pattern string) string {
	if pattern == "" {
		return strconv.FormatFloat(val, 'f', -1, 64)
	}
	firstPat := -1
	lastPat := -1
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '0' || ch == '#' || ch == '.' || ch == ',' {
			if firstPat < 0 {
				firstPat = i
			}
			lastPat = i
		}
	}
	if firstPat < 0 {
		return pattern
	}
	prefix := strings.ReplaceAll(pattern[:firstPat], "'", "")
	core := pattern[firstPat : lastPat+1]
	suffix := strings.ReplaceAll(pattern[lastPat+1:], "'", "")
	return prefix + formatTermsNumericPattern(val, core) + suffix
}

func sortHistogramBucketsR62Search(buckets []map[string]any, order any) []map[string]any {
	if order == nil || len(buckets) <= 1 {
		return buckets
	}
	normalizeOrder := func(raw any) any {
		switch v := raw.(type) {
		case map[string]any:
			cp := make(map[string]any, len(v))
			for k, val := range v {
				if k == "_time" {
					cp["_key"] = val
				} else {
					cp[k] = val
				}
			}
			return cp
		case []any:
			out := make([]any, len(v))
			for i, el := range v {
				if m, ok := el.(map[string]any); ok {
					cp := make(map[string]any, len(m))
					for k, val := range m {
						if k == "_time" {
							cp["_key"] = val
						} else {
							cp[k] = val
						}
					}
					out[i] = cp
				} else {
					out[i] = el
				}
			}
			return out
		}
		return raw
	}
	return sortHistogramBuckets(buckets, normalizeOrder(order))
}

type autoDateIntervalR62Search struct {
	fixedMs        int64
	calDaysInMonth int
	calMonth       int
	calYear        int
	label          string
}

var autoDateCandidatesR62Search = []autoDateIntervalR62Search{
	{fixedMs: 1000, label: "1s"},
	{fixedMs: 5000, label: "5s"},
	{fixedMs: 10000, label: "10s"},
	{fixedMs: 30000, label: "30s"},
	{fixedMs: 60000, label: "1m"},
	{fixedMs: 300000, label: "5m"},
	{fixedMs: 600000, label: "10m"},
	{fixedMs: 1800000, label: "30m"},
	{fixedMs: 3600000, label: "1h"},
	{fixedMs: 10800000, label: "3h"},
	{fixedMs: 43200000, label: "12h"},
	{fixedMs: 86400000, label: "1d"},
	{calDaysInMonth: 7, label: "7d"},
	{calMonth: 1, label: "1M"},
	{calMonth: 3, label: "3M"},
	{calYear: 1, label: "1y"},
	{calYear: 5, label: "5y"},
	{calYear: 10, label: "10y"},
	{calYear: 20, label: "20y"},
	{calYear: 50, label: "50y"},
	{calYear: 100, label: "100y"},
}

func resolveAutoDateTimeZoneLocR62Search(tzRaw string) *time.Location {
	tzRaw = strings.TrimSpace(tzRaw)
	if tzRaw == "" || tzRaw == "Z" || strings.EqualFold(tzRaw, "UTC") {
		return time.UTC
	}
	if loc, _, _, err := esast.ParseESTimeZone(tzRaw); err == nil && loc != nil {
		return loc
	}
	return time.UTC
}

func floorAutoDateCandMillisR62Search(epochMs int64, cand autoDateIntervalR62Search, loc *time.Location) int64 {
	if loc == nil {
		loc = time.UTC
	}
	if cand.calYear > 0 {
		t := time.UnixMilli(epochMs).In(loc)
		y := t.Year()
		if cand.calYear > 1 {
			rem := y % cand.calYear
			if rem < 0 {
				rem += cand.calYear
			}
			y -= rem
		}
		return time.Date(y, time.January, 1, 0, 0, 0, 0, loc).UnixMilli()
	}
	if cand.calMonth > 0 {
		t := time.UnixMilli(epochMs).In(loc)
		m0 := int(t.Month()) - 1
		mFloor := (m0 / cand.calMonth) * cand.calMonth
		return time.Date(t.Year(), time.Month(mFloor+1), 1, 0, 0, 0, 0, loc).UnixMilli()
	}
	if cand.calDaysInMonth > 0 {
		t := time.UnixMilli(epochMs).In(loc)
		dFloor := ((t.Day()-1)/cand.calDaysInMonth)*cand.calDaysInMonth + 1
		return time.Date(t.Year(), t.Month(), dFloor, 0, 0, 0, 0, loc).UnixMilli()
	}
	if cand.fixedMs <= 0 {
		return epochMs
	}
	if loc != time.UTC {
		_, offSec := time.UnixMilli(epochMs).In(loc).Zone()
		offMs := int64(offSec) * 1000
		shifted := epochMs + offMs
		b := int64(math.Floor(float64(shifted)/float64(cand.fixedMs))) * cand.fixedMs
		if cand.fixedMs < 86400000 {
			return b - offMs
		}
		wall := time.UnixMilli(b).UTC()
		return time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(), wall.Minute(), wall.Second(), wall.Nanosecond(), loc).UnixMilli()
	}
	return int64(math.Floor(float64(epochMs)/float64(cand.fixedMs))) * cand.fixedMs
}

func stepAutoDateCandMillisR62Search(epochMs int64, cand autoDateIntervalR62Search, loc *time.Location) int64 {
	if loc == nil {
		loc = time.UTC
	}
	if cand.calYear > 0 {
		t := time.UnixMilli(epochMs).In(loc)
		return time.Date(t.Year()+cand.calYear, time.January, 1, 0, 0, 0, 0, loc).UnixMilli()
	}
	if cand.calMonth > 0 {
		t := time.UnixMilli(epochMs).In(loc)
		return time.Date(t.Year(), t.Month()+time.Month(cand.calMonth), 1, 0, 0, 0, 0, loc).UnixMilli()
	}
	if cand.calDaysInMonth > 0 {
		t := time.UnixMilli(epochMs).In(loc)
		lastDayOfMonth := time.Date(t.Year(), t.Month()+1, 0, 0, 0, 0, 0, loc).Day()
		nextDay := t.Day() + cand.calDaysInMonth
		if nextDay <= lastDayOfMonth {
			return time.Date(t.Year(), t.Month(), nextDay, 0, 0, 0, 0, loc).UnixMilli()
		}
		return time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, loc).UnixMilli()
	}
	if cand.fixedMs <= 0 {
		return epochMs + 1000
	}
	if loc != time.UTC && cand.fixedMs >= 86400000 && cand.fixedMs%86400000 == 0 {
		t := time.UnixMilli(epochMs).In(loc)
		days := int(cand.fixedMs / 86400000)
		nxt := time.Date(t.Year(), t.Month(), t.Day()+days, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), loc).UnixMilli()
		if nxt > epochMs {
			return nxt
		}
		return epochMs + cand.fixedMs
	}
	if loc != time.UTC && cand.fixedMs >= 3600000 && cand.fixedMs%3600000 == 0 {
		t := time.UnixMilli(epochMs).In(loc)
		hours := int(cand.fixedMs / 3600000)
		nxt := time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+hours, t.Minute(), t.Second(), t.Nanosecond(), loc).UnixMilli()
		if nxt > epochMs {
			return nxt
		}
		return epochMs + cand.fixedMs
	}
	return epochMs + cand.fixedMs
}

func countAutoDateCandBucketsR62Search(minTS, maxTS int64, cand autoDateIntervalR62Search, loc *time.Location) int64 {
	firstB := floorAutoDateCandMillisR62Search(minTS, cand, loc)
	lastB := floorAutoDateCandMillisR62Search(maxTS, cand, loc)
	if lastB <= firstB {
		return 1
	}
	if cand.fixedMs > 0 {
		if loc != nil && loc != time.UTC && cand.fixedMs >= 3600000 && cand.fixedMs%3600000 == 0 && (lastB-firstB)/cand.fixedMs <= 5000 {
			cnt := int64(1)
			for cur := firstB; cur < lastB; {
				nxt := stepAutoDateCandMillisR62Search(cur, cand, loc)
				if nxt <= cur {
					break
				}
				cnt++
				cur = nxt
			}
			return cnt
		}
		return (lastB-firstB)/cand.fixedMs + 1
	}
	t1 := time.UnixMilli(firstB).In(loc)
	t2 := time.UnixMilli(lastB).In(loc)
	if cand.calYear > 0 {
		return int64((t2.Year()-t1.Year())/cand.calYear) + 1
	}
	if cand.calDaysInMonth > 0 {
		months := (t2.Year()-t1.Year())*12 + int(t2.Month()-t1.Month())
		if months > 240 {
			return int64(months)*5 + 1
		}
		cnt := int64(1)
		for cur := firstB; cur < lastB; {
			nxt := stepAutoDateCandMillisR62Search(cur, cand, loc)
			if nxt <= cur {
				break
			}
			cnt++
			cur = nxt
		}
		return cnt
	}
	months := (t2.Year()-t1.Year())*12 + int(t2.Month()-t1.Month())
	return int64(months/cand.calMonth) + 1
}

func selectAutoDateCandR62Search(minTS, maxTS int64, targetBuckets int, minInterval string, loc *time.Location) autoDateIntervalR62Search {
	if targetBuckets <= 0 {
		targetBuckets = 10
	}
	minIdx := 0
	if trimmed := strings.TrimSpace(minInterval); trimmed != "" {
		switch trimmed {
		case "year", "1y":
			trimmed = "1y"
		case "month", "1M":
			trimmed = "1M"
		case "day", "1d":
			trimmed = "1d"
		case "hour", "1h":
			trimmed = "1h"
		case "minute", "1m":
			trimmed = "1m"
		case "second", "1s":
			trimmed = "1s"
		}
		for i, c := range autoDateCandidatesR62Search {
			if c.label == trimmed {
				minIdx = i
				break
			}
		}
	}
	if maxTS <= minTS {
		return autoDateCandidatesR62Search[minIdx]
	}
	for i := minIdx; i < len(autoDateCandidatesR62Search); i++ {
		c := autoDateCandidatesR62Search[i]
		if countAutoDateCandBucketsR62Search(minTS, maxTS, c, loc) <= int64(targetBuckets) {
			return c
		}
	}
	return autoDateCandidatesR62Search[len(autoDateCandidatesR62Search)-1]
}

func selectAutoDateHistogramIntervalR62Search(minTS, maxTS int64, targetBuckets int, minInterval, timeZone string) (int64, string) {
	loc := resolveAutoDateTimeZoneLocR62Search(timeZone)
	cand := selectAutoDateCandR62Search(minTS, maxTS, targetBuckets, minInterval, loc)
	approxMs := cand.fixedMs
	if cand.calDaysInMonth > 0 {
		approxMs = int64(cand.calDaysInMonth) * 86400 * 1000
	} else if cand.calMonth > 0 {
		approxMs = int64(cand.calMonth) * 30 * 86400 * 1000
	} else if cand.calYear > 0 {
		approxMs = int64(cand.calYear) * 365 * 86400 * 1000
	}
	return approxMs, cand.label
}

func emitRuntimeAutoDateHistogramAggRowsR62Search(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	docs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	adh := aggSpec.AutoDateHistogram
	if adh == nil {
		return
	}
	targetBuckets := adh.EffectiveBuckets()
	loc := resolveAutoDateTimeZoneLocR62Search(adh.TimeZone)
	nowUTC := time.Now().UTC()
	var minTS, maxTS int64
	hasTS := false
	type docTS struct {
		md     runtimeMatchedDoc
		tsList []int64
	}
	var allDocTS []docTS
	for _, md := range docs {
		tsList := extractDocDateMillisForBucket(idxSchema, md, adh.Field, adh.Missing, adh.Script, nowUTC)
		if len(tsList) == 0 {
			continue
		}
		allDocTS = append(allDocTS, docTS{md: md, tsList: tsList})
		for _, ts := range tsList {
			if !hasTS || ts < minTS {
				minTS = ts
			}
			if !hasTS || ts > maxTS {
				maxTS = ts
			}
			hasTS = true
		}
	}
	if !hasTS {
		return
	}
	cand := selectAutoDateCandR62Search(minTS, maxTS, targetBuckets, adh.MinimumInterval, loc)
	byBucket := make(map[string][]runtimeMatchedDoc)
	bucketTS := make(map[string]int64)
	for _, d := range allDocTS {
		seenDocB := make(map[string]bool, len(d.tsList))
		for _, ts := range d.tsList {
			b := floorAutoDateCandMillisR62Search(ts, cand, loc)
			k := strconv.FormatInt(b, 10)
			if !seenDocB[k] {
				seenDocB[k] = true
				bucketTS[k] = b
				byBucket[k] = append(byBucket[k], d.md)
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
	if len(keys) >= 2 {
		firstTS := bucketTS[keys[0]]
		lastTS := bucketTS[keys[len(keys)-1]]
		if countAutoDateCandBucketsR62Search(firstTS, lastTS, cand, loc) <= 10000 {
			for b := stepAutoDateCandMillisR62Search(firstTS, cand, loc); b < lastTS; {
				k := strconv.FormatInt(b, 10)
				if _, exists := byBucket[k]; !exists {
					byBucket[k] = nil
					bucketTS[k] = b
					keys = append(keys, k)
				}
				nextB := stepAutoDateCandMillisR62Search(b, cand, loc)
				if nextB <= b {
					break
				}
				b = nextB
			}
			sort.Slice(keys, func(i, j int) bool {
				return bucketTS[keys[i]] < bucketTS[keys[j]]
			})
		}
	}
	subAggs := aggSpec.SubAggs()
	for _, k := range keys {
		bDocs := byBucket[k]
		rowKey := k
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + k
		}
		cnt := sumDocCountFieldForMatchedDocsR63(bDocs)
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

func aggsHaveAutoDateOrSignificantTextR62Search(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.AutoDateHistogram != nil || spec.SignificantText != nil || spec.CategorizeText != nil || spec.FrequentItemSets != nil ||
			(spec.IsSignificantTerms() && spec.EffectiveTerms() != nil && (spec.EffectiveTerms().BackgroundFilter != nil || spec.EffectiveTerms().PValue != nil)) {
			return true
		}
		if spec.Composite != nil {
			for _, sm := range spec.Composite.Sources {
				for _, cs := range sm {
					if cs.GeotileGrid != nil {
						return true
					}
				}
			}
		}
		if len(spec.SubAggs()) > 0 && aggsHaveAutoDateOrSignificantTextR62Search(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func parseGeotileTripleR62Search(s string) (z, x, y int64, ok bool) {
	parts := strings.Split(strings.TrimSpace(s), "/")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	zv, errZ := strconv.ParseInt(parts[0], 10, 64)
	xv, errX := strconv.ParseInt(parts[1], 10, 64)
	yv, errY := strconv.ParseInt(parts[2], 10, 64)
	if errZ != nil || errX != nil || errY != nil {
		return 0, 0, 0, false
	}
	return zv, xv, yv, true
}

func compareGeotileStringsR62Search(a, b string) int {
	za, xa, ya, okA := parseGeotileTripleR62Search(a)
	zb, xb, yb, okB := parseGeotileTripleR62Search(b)
	if okA && okB {
		if za != zb {
			if za < zb {
				return -1
			}
			return 1
		}
		if xa != xb {
			if xa < xb {
				return -1
			}
			return 1
		}
		if ya != yb {
			if ya < yb {
				return -1
			}
			return 1
		}
		return 0
	}
	return strings.Compare(a, b)
}

func validateCompositeAggSourcesR62Search(aggs map[string]esast.AggSpec) (int, string, string) {
	for _, spec := range aggs {
		if spec.Composite != nil {
			for _, srcMap := range spec.Composite.Sources {
				for _, cs := range srcMap {
					if cs.Terms != nil && strings.TrimSpace(cs.Terms.MissingOrder) != "" && !cs.Terms.MissingBucket {
						return http.StatusBadRequest, "illegal_argument_exception",
							"missingOrder can only be set if missingBucket is true"
					}
					if cs.Histogram != nil && strings.TrimSpace(cs.Histogram.MissingOrder) != "" && !cs.Histogram.MissingBucket {
						return http.StatusBadRequest, "illegal_argument_exception",
							"missingOrder can only be set if missingBucket is true"
					}
					if cs.DateHistogram != nil {
						if strings.TrimSpace(cs.DateHistogram.MissingOrder) != "" && !cs.DateHistogram.MissingBucket {
							return http.StatusBadRequest, "illegal_argument_exception",
								"missingOrder can only be set if missingBucket is true"
						}
						if fmtStr := strings.TrimSpace(cs.DateHistogram.Format); fmtStr != "" {
							// Week-year `YYYY` without week-of-year `w` cannot round-trip calendar dates in ES `composite`!
							if strings.Contains(fmtStr, "Y") && !strings.Contains(fmtStr, "w") {
								return http.StatusBadRequest, "search_phase_execution_exception",
									fmt.Sprintf("all_shards_failed|illegal_argument_exception|date format [%s] created output it couldn't parse", fmtStr)
							}
							ivMs := cs.DateHistogram.EffectiveIntervalMs()
							isFullNamedFmt := fmtStr == "iso8601" || fmtStr == "epoch_millis" || fmtStr == "epoch_second" ||
								strings.HasPrefix(fmtStr, "strict_date") || strings.HasPrefix(fmtStr, "basic_date") ||
								fmtStr == "date" || fmtStr == "date_time" || fmtStr == "date_time_no_millis" || fmtStr == "date_optional_time"
							if ivMs > 0 && ivMs <= 86400000 && !strings.ContainsAny(fmtStr, "dD") && !isFullNamedFmt {
								return http.StatusBadRequest, "search_phase_execution_exception",
									fmt.Sprintf("all_shards_failed|illegal_argument_exception|date format [%s] created output it couldn't parse", fmtStr)
							}
						}
					}
				}
			}
		}
		if len(spec.SubAggs()) > 0 {
			if st, et, er := validateCompositeAggSourcesR62Search(spec.SubAggs()); st != 0 {
				return st, et, er
			}
		}
	}
	return 0, "", ""
}

// rewriteSignificantHeuristicParseErrorR62Search rewrites `[terms] unknown field [<hk>]` into
// ES's `x_content_parse_exception: Unknown significance heuristic [<hk>] did you mean [...]?`
// when the raw body contains `significant_text` or `significant_terms`.
func rewriteSignificantHeuristicParseErrorR62Search(rawBody []byte, errMsg string) (string, string, bool) {
	if !bytes.Contains(rawBody, []byte("significant_text")) && !bytes.Contains(rawBody, []byte("significant_terms")) {
		return "", "", false
	}
	const marker = "[terms] unknown field ["
	idx := strings.Index(errMsg, marker)
	if idx < 0 {
		return "", "", false
	}
	rest := errMsg[idx+len(marker):]
	end := strings.IndexByte(rest, ']')
	if end <= 0 {
		return "", "", false
	}
	hk := rest[:end]
	knownHeuristics := []string{"jlh", "mutual_information", "chi_square", "gnd", "percentage", "script_heuristic", "p_value"}
	levDist := func(a, b string) int {
		dp := make([]int, len(b)+1)
		for j := range dp {
			dp[j] = j
		}
		for i := 1; i <= len(a); i++ {
			prev := dp[0]
			dp[0] = i
			for j := 1; j <= len(b); j++ {
				tmp := dp[j]
				cost := 0
				if a[i-1] != b[j-1] {
					cost = 1
				}
				v := dp[j] + 1
				if dp[j-1]+1 < v {
					v = dp[j-1] + 1
				}
				if prev+cost < v {
					v = prev + cost
				}
				dp[j] = v
				prev = tmp
			}
		}
		return dp[len(b)]
	}
	best := ""
	bestD := 99
	for _, kh := range knownHeuristics {
		if d := levDist(hk, kh); d < bestD {
			bestD = d
			best = kh
		}
	}
	isSigTerms := bytes.Contains(rawBody, []byte("significant_terms")) && !bytes.Contains(rawBody, []byte("significance_heuristics"))
	if best != "" && bestD <= 3 {
		if isSigTerms {
			return "parsing_exception", fmt.Sprintf("[significant_terms] unknown field [%s] did you mean [%s]?", hk, best), true
		}
		return "x_content_parse_exception", fmt.Sprintf("Unknown significance heuristic [%s] did you mean [%s]?", hk, best), true
	}
	if isSigTerms {
		return "parsing_exception", fmt.Sprintf("[significant_terms] unknown field [%s]", hk), true
	}
	return "x_content_parse_exception", fmt.Sprintf("Unknown significance heuristic [%s]", hk), true
}

// validateSignificantTextSpecsInAggsR62Search verifies `significant_text` field mapping compatibility.
func validateSignificantTextSpecsInAggsR62Search(aggs map[string]esast.AggSpec, schemas []*schema.IndexSchema) (int, string, string) {
	for _, spec := range aggs {
		if spec.SignificantText != nil {
			f := strings.TrimSpace(spec.SignificantText.Field)
			if f == "" {
				return http.StatusBadRequest, "parsing_exception", "[significant_text] requires [field] to be specified"
			}
			for _, sc := range schemas {
				if sc == nil {
					continue
				}
				if b, ok := sc.Fields[f]; ok && b.ESType != "" && b.ESType != "text" && b.ESType != "match_only_text" && b.ESType != "annotated-text" && b.ESType != "annotated_text" {
					return http.StatusBadRequest, "search_phase_execution_exception",
						fmt.Sprintf("all_shards_failed|illegal_argument_exception|Field [%s] of type [%s] is not supported for aggregation [significant_text]", f, b.ESType)
				}
			}
		}
		if len(spec.SubAggs()) > 0 {
			if st, et, er := validateSignificantTextSpecsInAggsR62Search(spec.SubAggs(), schemas); st != 0 {
				return st, et, er
			}
		}
	}
	return 0, "", ""
}

type sigHeuristicSpecR62Search struct {
	kind   string
	params map[string]any
}

func computeSignificantScoreWithSupersetR62Search(heur sigHeuristicSpecR62Search, fgCount, fgTotal, bgCount, bgTotal int64, defaultSuperset bool) float64 {
	if fgCount <= 0 || fgTotal <= 0 || bgTotal <= 0 {
		return 0
	}
	bgIsSuperset := defaultSuperset
	if b, ok := heur.params["background_is_superset"].(bool); ok {
		bgIsSuperset = b
	}
	if bgIsSuperset {
		if bgCount < fgCount {
			bgCount = fgCount
		}
		if bgTotal < fgTotal {
			bgTotal = fgTotal
		}
	}
	fgFreq := float64(fgCount) / float64(fgTotal)
	bgFreq := float64(bgCount) / float64(bgTotal)
	if bgFreq <= 0 && heur.kind != "jlh" && heur.kind != "percentage" && heur.kind != "gnd" && heur.kind != "chi_square" {
		return 0
	}
	switch heur.kind {
	case "percentage":
		if bgCount <= 0 {
			return float64(fgCount)
		}
		return float64(fgCount) / float64(bgCount)
	case "gnd":
		if fgFreq < bgFreq {
			return 0
		}
		effBgFreqCount := float64(bgCount)
		effBgTotalCount := float64(bgTotal)
		if !bgIsSuperset {
			effBgFreqCount += float64(fgCount)
			effBgTotalCount += float64(fgTotal)
		}
		if effBgFreqCount <= 0 || effBgTotalCount <= 0 {
			return 0
		}
		logX := math.Log(float64(fgTotal))
		logY := math.Log(effBgFreqCount)
		logXY := math.Log(float64(fgCount))
		logN := math.Log(effBgTotalCount)
		denom := logN - math.Min(logX, logY)
		if denom <= 0 {
			return 0
		}
		gnd := (math.Max(logX, logY) - logXY) / denom
		if gnd < 0 {
			gnd = 0
		}
		return math.Exp(-2.0 * gnd)
	case "mutual_information":
		includeNeg := false
		if b, ok := heur.params["include_negatives"].(bool); ok {
			includeNeg = b
		}
		if !includeNeg && fgFreq <= bgFreq {
			return 0
		}
		var allDocs, otherSubTotal, otherTermCount float64
		if bgIsSuperset {
			allDocs = float64(bgTotal)
			otherSubTotal = float64(bgTotal - fgTotal)
			otherTermCount = float64(bgCount - fgCount)
		} else {
			allDocs = float64(bgTotal + fgTotal)
			otherSubTotal = float64(bgTotal)
			otherTermCount = float64(bgCount)
		}
		if allDocs <= 0 {
			return 0
		}
		termWith := float64(fgCount)
		termWithout := float64(fgTotal - fgCount)
		otherWithout := otherSubTotal - otherTermCount
		miTerm := func(joint, rowSum, colSum float64) float64 {
			if joint <= 0 || rowSum <= 0 || colSum <= 0 {
				return 0
			}
			return (joint / allDocs) * math.Log2((allDocs*joint)/(rowSum*colSum))
		}
		tSum := termWith + otherTermCount
		noTSum := termWithout + otherWithout
		fgSum := float64(fgTotal)
		return miTerm(termWith, fgSum, tSum) +
			miTerm(otherTermCount, otherSubTotal, tSum) +
			miTerm(termWithout, fgSum, noTSum) +
			miTerm(otherWithout, otherSubTotal, noTSum)
	case "chi_square":
		includeNeg := false
		if b, ok := heur.params["include_negatives"].(bool); ok {
			includeNeg = b
		}
		if !includeNeg && fgFreq <= bgFreq {
			return 0
		}
		exp := float64(fgTotal) * bgFreq
		if exp <= 0 {
			return 0
		}
		diff := float64(fgCount) - exp
		return (diff * diff) / exp
	case "p_value":
		return computePValueSignificanceScoreR71(fgCount, fgTotal, bgCount, bgTotal, bgIsSuperset)
	default:
		// Default JLH score: `(fgFreq - bgFreq) * (fgFreq / bgFreq)`
		if fgFreq <= bgFreq {
			return 0
		}
		return (fgFreq - bgFreq) * (fgFreq / bgFreq)
	}
}

func emitRuntimeSignificantTextAggRowsR62Search(
	fullAggName string,
	parentBucketKey string,
	aggSpec esast.AggSpec,
	fgDocs []runtimeMatchedDoc,
	allCorpusDocs []runtimeMatchedDoc,
	out *[]AggRow,
	idxSchema *schema.IndexSchema,
) {
	stSpec := aggSpec.SignificantText
	tSpec := aggSpec.EffectiveTerms()
	isSigTerms := stSpec == nil && aggSpec.IsSignificantTerms() && tSpec != nil
	if stSpec == nil && !isSigTerms {
		return
	}
	fieldName := ""
	aggSize := 10
	var minDocCnt *int
	var bgFilter *esast.Query
	var incFilter, excFilter any
	var sourceFields []string
	filterDup := false
	if stSpec != nil {
		fieldName = stSpec.Field
		if stSpec.Size > 0 {
			aggSize = stSpec.Size
		}
		minDocCnt = stSpec.MinDocCount
		bgFilter = stSpec.BackgroundFilter
		incFilter = stSpec.Include
		excFilter = stSpec.Exclude
		sourceFields = stSpec.SourceFields
		filterDup = stSpec.FilterDuplicateText != nil && *stSpec.FilterDuplicateText
	} else {
		fieldName = tSpec.Field
		if tSpec.Size > 0 {
			aggSize = tSpec.Size
		}
		minDocCnt = tSpec.MinDocCount
		bgFilter = tSpec.BackgroundFilter
		incFilter = tSpec.Include
		excFilter = tSpec.Exclude
	}
	bgDocs := allCorpusDocs
	scope := scopeFromMatchedDocsR63(fgDocs, allCorpusDocs)
	if (len(bgDocs) == 0 || (parentBucketKey != "" && len(bgDocs) == len(fgDocs))) && idxSchema != nil && idxSchema.IndexName != "" && scope != nil && scope.srv != nil {
		var bgFilterQuery *esast.Query
		if m := searchExecMetaFromCtxR61Search(scope.ctx); m != nil && m.httpReq != nil {
			bgFilterQuery = scope.srv.applyDynamicDLSFiltersR67(m.httpReq, []string{idxSchema.IndexName}, nil)[idxSchema.IndexName]
		}
		rawCorpus := scope.srv.collectIndexedDocsWithIDsRound61(scope.ctx, idxSchema.IndexName, bgFilterQuery)
		if len(rawCorpus) > 0 {
			var bgFLSRules map[string]flsRuleR68
			var bgFLSActive bool
			if m := searchExecMetaFromCtxR61Search(scope.ctx); m != nil && m.httpReq != nil {
				scope.srv.mu.RLock()
				bgFLSRules = scope.srv.effectiveFLSRulesLockedR82(m.httpReq, []string{idxSchema.IndexName}, idxSchema.IndexName)
				scope.srv.mu.RUnlock()
				if r, okR := bgFLSRules[idxSchema.IndexName]; okR {
					bgFLSActive = flsRuleIsActiveR78(r)
				}
			}
			bgDocs = make([]runtimeMatchedDoc, 0, len(rawCorpus))
			for _, d := range rawCorpus {
				dm := deepCloneDocMap(d.Source)
				if dm == nil {
					dm = make(map[string]any)
				}
				if bgFLSActive {
					dm = redactDocMapForFLSR70(dm, idxSchema.IndexName, []string{idxSchema.IndexName}, bgFLSRules)
				}
				dm["__meta_id"] = d.ID
				bgDocs = append(bgDocs, runtimeMatchedDoc{
					hit:        HitRow{ID: d.ID, Schema: idxSchema, SearchScope: scope},
					doc:        dm,
					rootDoc:    dm,
					rootSchema: idxSchema,
				})
			}
		}
	}
	if len(bgDocs) == 0 {
		bgDocs = fgDocs
	}
	if bgFilter != nil {
		filteredBG := make([]runtimeMatchedDoc, 0, len(bgDocs))
		for _, md := range bgDocs {
			if evalBranchMatchesDoc(md.EffectiveSchema(idxSchema), md.doc, bgFilter) {
				filteredBG = append(filteredBG, md)
			}
		}
		bgDocs = filteredBG
	}

	analyzerName := "standard"
	fieldESType := ""
	if idxSchema != nil {
		b := idxSchema.ResolveField(fieldName)
		if b.Analyzer != "" {
			analyzerName = b.Analyzer
		}
		fieldESType = b.ESType
	}
	var anCfg *analysis.IndexAnalysisConfig
	if idxSchema != nil && idxSchema.IndexName != "" && scope != nil && scope.srv != nil {
		srv := scope.srv
		srv.mu.RLock()
		cs := deepCloneDocMap(srv.indexCustomSettings[idxSchema.IndexName])
		srv.mu.RUnlock()
		if len(cs) > 0 {
			anCfg, _ = analysis.ParseIndexAnalysisConfig(cs, analysis.Options{})
		}
	}
	if anCfg == nil {
		anCfg = analysis.DefaultIndexAnalysisConfig()
	}

	if len(sourceFields) == 0 {
		sourceFields = []string{fieldName}
	}

	extractDocTokens := func(md runtimeMatchedDoc) ([]string, string) {
		if isSigTerms && fieldESType != "text" && fieldESType != "match_only_text" {
			vals := extractDocRawValuesForMetric(md, &esast.MetricAggSpec{
				Field:   fieldName,
				Missing: tSpec.Missing,
				Script:  tSpec.Script,
			})
			seen := make(map[string]bool, len(vals))
			var toks []string
			for _, v := range vals {
				s := fmt.Sprintf("%v", v)
				if s != "" && !seen[s] {
					seen[s] = true
					toks = append(toks, s)
				}
			}
			return toks, strings.Join(toks, " ")
		}
		var rawTexts []string
		effSc := md.EffectiveSchema(idxSchema)
		for _, sf := range sourceFields {
			segs := strings.Split(sf, ".")
			if effSc != nil {
				if b := effSc.ResolveField(sf); len(b.SourceJSONPath) > 0 {
					segs = b.SourceJSONPath
				}
			}
			vals := collectStringValuesAtPath(md.doc, segs)
			if len(vals) == 0 && effSc != nil && effSc.RawMapping != nil {
				for _, ctSrc := range collectCopyToSourcePaths(effSc.RawMapping.Properties, "", sf) {
					vals = append(vals, collectStringValuesAtPath(md.doc, strings.Split(ctSrc, "."))...)
				}
			}
			rawTexts = append(rawTexts, vals...)
		}
		isAnnotatedField := effSc != nil && func() bool {
			fType := effSc.ResolveField(fieldName).ESType
			return fType == "annotated_text" || fType == "annotated-text"
		}()
		var analyzeTexts []string
		if isAnnotatedField {
			analyzeTexts = make([]string, 0, len(rawTexts))
			for _, rt := range rawTexts {
				segs := parseAnnotatedTextSegmentsWave3R63(rt)
				if len(segs) == 0 {
					analyzeTexts = append(analyzeTexts, rt)
					continue
				}
				var sb strings.Builder
				for _, seg := range segs {
					sb.WriteString(seg.visible)
				}
				analyzeTexts = append(analyzeTexts, sb.String())
			}
		} else {
			analyzeTexts = rawTexts
		}
		joined := strings.Join(analyzeTexts, " ")
		if strings.TrimSpace(joined) == "" && !isAnnotatedField {
			return nil, ""
		}
		seen := make(map[string]bool)
		var toks []string
		if isAnnotatedField {
			for _, rt := range rawTexts {
				for _, ann := range extractAnnotatedTextAnnotationsWave3R63(rt) {
					if ann != "" && !seen[ann] {
						seen[ann] = true
						toks = append(toks, ann)
					}
				}
			}
		}
		if strings.TrimSpace(joined) != "" {
			graph, err := analysis.AnalyzeForQuery(joined, analyzerName, anCfg, analysis.Options{})
			if err != nil || graph.IsEmpty() {
				for _, tk := range transpiler.TokenizeByAnalyzer(joined, analyzerName) {
					if tk != "" && !seen[tk] {
						seen[tk] = true
						toks = append(toks, tk)
					}
				}
				return toks, joined
			}
			for _, pos := range graph.Positions {
				for _, tk := range pos.Terms {
					if !seen[tk] {
						seen[tk] = true
						toks = append(toks, tk)
					}
				}
			}
		}
		return toks, joined
	}
	rawFgDocFreq := make(map[string]int64)
	fgDeduplicated := make([]runtimeMatchedDoc, 0, len(fgDocs))
	fgTokensByDoc := make([][]string, 0, len(fgDocs))
	seenTextHash := make(map[string]bool)
	seenShingle6 := make(map[string]bool)
	for _, md := range fgDocs {
		toks, rawJoined := extractDocTokens(md)
		if filterDup {
			seenRaw := make(map[string]bool, len(toks))
			for _, tk := range toks {
				if !seenRaw[tk] {
					seenRaw[tk] = true
					rawFgDocFreq[tk]++
				}
			}
		}
		if filterDup && rawJoined != "" {
			normTxt := strings.TrimSpace(rawJoined)
			if seenTextHash[normTxt] {
				continue
			}
			rawSeq := transpiler.TokenizeByAnalyzer(normTxt, analyzerName)
			if len(rawSeq) >= 6 {
				dupShingle := false
				for k := 0; k <= len(rawSeq)-6; k++ {
					sh := strings.Join(rawSeq[k:k+6], "\x00")
					if seenShingle6[sh] {
						dupShingle = true
						break
					}
				}
				if dupShingle {
					continue
				}
				for k := 0; k <= len(rawSeq)-6; k++ {
					seenShingle6[strings.Join(rawSeq[k:k+6], "\x00")] = true
				}
			}
			seenTextHash[normTxt] = true
		}
		fgDeduplicated = append(fgDeduplicated, md)
		fgTokensByDoc = append(fgTokensByDoc, toks)
	}

	bgDocFreq := make(map[string]int64)
	for _, md := range bgDocs {
		toks, _ := extractDocTokens(md)
		seen := make(map[string]bool, len(toks))
		for _, tk := range toks {
			if !seen[tk] {
				seen[tk] = true
				bgDocFreq[tk]++
			}
		}
	}
	var unmergedBGExtra int64
	if bgFilter == nil && scope != nil && scope.srv != nil && idxSchema != nil && idxSchema.IndexName != "" {
		unmergedList := scope.srv.getUnmergedOverwrittenSourcesR66(idxSchema.IndexName)
		for _, rawSrc := range unmergedList {
			var docMap map[string]any
			if len(rawSrc) > 0 {
				dec := json.NewDecoder(bytes.NewReader(rawSrc))
				dec.UseNumber()
				_ = dec.Decode(&docMap)
			}
			if docMap == nil {
				docMap = make(map[string]any)
			}
			unmergedBGExtra++
			md := runtimeMatchedDoc{
				hit:        HitRow{Schema: idxSchema, SearchScope: scope},
				doc:        docMap,
				rootDoc:    docMap,
				rootSchema: idxSchema,
			}
			toks, _ := extractDocTokens(md)
			seen := make(map[string]bool, len(toks))
			for _, tk := range toks {
				if !seen[tk] {
					seen[tk] = true
					bgDocFreq[tk]++
				}
			}
		}
	}

	fgDocsByTerm := make(map[string][]runtimeMatchedDoc)
	for i, md := range fgDeduplicated {
		seen := make(map[string]bool, len(fgTokensByDoc[i]))
		for _, tk := range fgTokensByDoc[i] {
			if !seen[tk] {
				seen[tk] = true
				fgDocsByTerm[tk] = append(fgDocsByTerm[tk], md)
			}
		}
	}

	minCnt := int64(3)
	if minDocCnt != nil {
		minCnt = int64(*minDocCnt)
	}
	var incRe, excRe *regexp.Regexp
	if s, ok := incFilter.(string); ok {
		incRe, _ = painless.CompileBoundedRawRegex("^(?:" + s + ")$")
	}
	if s, ok := excFilter.(string); ok {
		excRe, _ = painless.CompileBoundedRawRegex("^(?:" + s + ")$")
	}

	heur := extractSigHeuristicForAggFromRawR63(scopeRawBodyR63(scope), fullAggName)
	if tSpec != nil && tSpec.PValue != nil {
		heur.kind = "p_value"
		if pm, ok := tSpec.PValue.(map[string]any); ok {
			heur.params = pm
		}
	}
	includeNeg, _ := heur.params["include_negatives"].(bool)
	bgIsSuperset := bgFilter == nil
	type sigCand struct {
		term    string
		fgCount int64
		bgCount int64
		score   float64
		docs    []runtimeMatchedDoc
	}
	fgTotal := int64(len(fgDeduplicated))
	bgTotal := int64(len(bgDocs)) + unmergedBGExtra
	var cands []sigCand
	for term, tDocs := range fgDocsByTerm {
		fgCnt := int64(len(tDocs))
		effFgCnt := fgCnt
		if filterDup && minDocCnt == nil {
			if fgCnt < 2 {
				continue
			}
			effFgCnt = rawFgDocFreq[term]
		}
		if effFgCnt < minCnt {
			continue
		}
		if incFilter != nil && !matchesTermsFilterPrecompiledWithSchemaR62Search(term, incFilter, incRe, "keyword") {
			continue
		}
		if excFilter != nil && matchesTermsFilterPrecompiledWithSchemaR62Search(term, excFilter, excRe, "keyword") {
			continue
		}
		bgCnt := bgDocFreq[term]
		if bgIsSuperset && bgCnt < fgCnt {
			bgCnt = fgCnt
		}
		sc := computeSignificantScoreWithSupersetR62Search(heur, fgCnt, fgTotal, bgCnt, bgTotal, bgIsSuperset)
		if !bgIsSuperset && bgCnt == 0 && (heur.kind == "jlh" || heur.kind == "") {
			fgFreq := float64(fgCnt) / math.Max(1, float64(fgTotal))
			effBgFreq := 1.0 / float64(bgTotal+1)
			sc = math.Max(fgFreq/effBgFreq, (fgFreq-effBgFreq)*(fgFreq/effBgFreq))
		}
		if sc <= 0 && (!includeNeg || (heur.kind != "mutual_information" && heur.kind != "chi_square" && heur.kind != "gnd")) && heur.kind != "percentage" {
			continue
		}
		cands = append(cands, sigCand{
			term:    term,
			fgCount: fgCnt,
			bgCount: bgCnt,
			score:   sc,
			docs:    tDocs,
		})
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		if cands[i].fgCount != cands[j].fgCount {
			return cands[i].fgCount > cands[j].fgCount
		}
		return cands[i].term > cands[j].term
	})
	limit := aggSize
	if limit <= 0 {
		limit = 10
	}
	if len(cands) > limit {
		cands = cands[:limit]
	}

	// Store total bgCount in synthetic row `__SIG_BG_COUNT__` so stitcher emits `bg_count`!
	bgMetaKey := "__SIG_BG_COUNT__"
	if parentBucketKey != "" {
		bgMetaKey = parentBucketKey + "\x1f__SIG_BG_COUNT__"
	}
	*out = append(*out, AggRow{
		AggName:   fullAggName + ".__sig_bg",
		BucketKey: bgMetaKey,
		DocCount:  bgTotal,
		Value:     float64(bgTotal),
	})

	subAggs := aggSpec.SubAggs()
	for _, c := range cands {
		rowKey := c.term
		if parentBucketKey != "" {
			rowKey = parentBucketKey + "\x1f" + c.term
		}
		*out = append(*out, AggRow{
			AggName:   fullAggName,
			BucketKey: rowKey,
			DocCount:  c.fgCount,
			Value:     c.score,
			Weight:    c.bgCount,
		})
		if len(subAggs) > 0 {
			emitRuntimeAllSubAggRows(fullAggName, rowKey, subAggs, c.docs, out, idxSchema)
		}
	}
}

// resolveLookupRuntimeFieldFetchR62Search implements ES 8.15 `type: "lookup"` runtime fields
// (`search/390_lookup_fields.yml`), joining local `input_field` values against `target_index` `target_field`
// and extracting `fetch_fields` into `[{"<subField>": [...] }]`.
func (s *Server) resolveLookupRuntimeFieldFetchR62Search(
	ctx context.Context,
	doc map[string]any,
	runtimeDoc map[string]any,
	idxSchema *schema.IndexSchema,
	fieldName string,
	rtDefProp esast.FieldProperty,
) ([]any, int, string, string) {
	if s == nil {
		return nil, 0, "", ""
	}
	scope := activeSearchScopeFromCtxR63(ctx)
	ls, ok := resolveLookupRuntimeSpecForFieldR63Search(scope, idxSchema, fieldName, rtDefProp)
	if !ok {
		return nil, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("lookup field [%s] requires [target_index], [input_field], [target_field], and [fetch_fields]", fieldName)
	}
	targetIdx := strings.TrimSpace(ls.TargetIndex)
	inputField := strings.TrimSpace(ls.InputField)
	targetField := strings.TrimSpace(ls.TargetField)
	if targetIdx == "" || inputField == "" || targetField == "" || len(ls.FetchFields) == 0 {
		return nil, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("lookup field [%s] requires [target_index], [input_field], [target_field], and [fetch_fields]", fieldName)
	}

	var inputVals []any
	if runtimeDoc != nil {
		if v, ok := runtimeDoc[inputField]; ok && v != nil {
			inputVals = flattenAnyToSliceR61Search(v)
		}
	}
	if len(inputVals) == 0 {
		segs := strings.Split(inputField, ".")
		if idxSchema != nil {
			if b := idxSchema.ResolveField(inputField); len(b.SourceJSONPath) > 0 {
				segs = b.SourceJSONPath
			}
		}
		inputVals = collectSchemaAwareScalarValues(doc, inputField, segs, idxSchema)
	}
	if len(inputVals) == 0 {
		return nil, 0, "", ""
	}

	var httpReq *http.Request
	if m := searchExecMetaFromCtxR61Search(ctx); m != nil && m.httpReq != nil {
		httpReq = m.httpReq
	} else if scope != nil {
		if m := searchExecMetaFromCtxR61Search(scope.ctx); m != nil && m.httpReq != nil {
			httpReq = m.httpReq
		} else {
			httpReq = httpRequestFromContextR69(scope.ctx)
		}
	}
	if httpReq == nil {
		httpReq = httpRequestFromContextR69(ctx)
	}
	if s.hasAuthConfiguredR68() && httpReq == nil {
		return nil, 0, "", ""
	}
	if httpReq != nil && idxSchema != nil && idxSchema.IndexName != "" {
		srcRules := s.resolveFLSRulesForRequestR70(httpReq, []string{idxSchema.IndexName})
		if srcRule, hasSrcRule := srcRules[idxSchema.IndexName]; hasSrcRule && !flsRuleAllowsFieldR74(inputField, srcRule) {
			return nil, 0, "", ""
		}
	}

	targets, aliasFilters := s.resolveTargetIndicesWithFilters(targetIdx)
	if len(targets) == 0 {
		return nil, 0, "", ""
	}
	if httpReq != nil {
		authTargets, authSt, _, _ := s.filterAuthorizedTargetsStatusR68(httpReq, targetIdx, targets, []string{"read"})
		if authSt != 0 || len(authTargets) == 0 {
			return nil, 0, "", ""
		}
		targets = authTargets
		dlsReq := httpReq.WithContext(withRequestedTargetCtxR71(httpReq.Context(), targetIdx))
		aliasFilters = s.applyDynamicDLSFiltersR67(dlsReq, targets, aliasFilters)
	}
	targetFLSRules := s.resolveFLSRulesForRequestR70(httpReq, targets)

	fetchSize := 100
	subReq := &esast.SearchRequest{
		Size: &fetchSize,
		Query: &esast.Query{
			Terms: &esast.TermsQuery{
				Fields: map[string][]any{targetField: inputVals},
			},
		},
	}
	for _, f := range ls.FetchFields {
		subReq.Fields = append(subReq.Fields, esast.FieldRequestSpec{Field: f})
	}

	var results []any
	for _, tName := range targets {
		if s.isIndexClosed(tName) {
			continue
		}
		tRule, hasTRule := targetFLSRules[tName]
		if hasTRule && !flsRuleAllowsFieldR74(targetField, tRule) {
			continue
		}
		effSubReq := subReq
		if hasTRule {
			allowedFetch := make([]esast.FieldRequestSpec, 0, len(subReq.Fields))
			for _, rf := range subReq.Fields {
				if flsRuleAllowsFieldR74(rf.Field, tRule) {
					allowedFetch = append(allowedFetch, rf)
				}
			}
			if len(allowedFetch) == 0 {
				continue
			}
			cpSub := *subReq
			cpSub.Fields = allowedFetch
			effSubReq = &cpSub
		}
		tSchema := s.getOrCompileReadOnlySchema(ctx, tName)
		if tSchema == nil {
			continue
		}
		_ = s.coalescer.FlushTable(ctx, tSchema.DorisTable)
		var hits []HitRow
		if targetField == "_id" {
			seenIDs := make(map[string]bool, len(inputVals))
			batchIDs := make([]string, 0, len(inputVals))
			for _, iv := range inputVals {
				idStr := strings.TrimSpace(fmt.Sprintf("%v", iv))
				if idStr == "" || seenIDs[idStr] {
					continue
				}
				seenIDs[idStr] = true
				batchIDs = append(batchIDs, idStr)
			}
			if len(batchIDs) > 0 {
				if docsByID, gErr := s.backend.GetDocsByIDs(s.pointLookupCtxR79(ctx, tSchema), tSchema.DorisDB, tSchema.DorisTable, batchIDs); gErr == nil {
					af := aliasFilters[tName]
					for _, idStr := range batchIDs {
						h, ok := docsByID[idStr]
						if !ok {
							continue
						}
						if af != nil && !s.docMatchesAliasFilter(ctx, tName, idStr, h.Source, af) {
							continue
						}
						hits = append(hits, h)
					}
				}
			}
		} else {
			effSub := applyIndexAliasFilter(effSubReq, aliasFilters[tName])
			trOpts := s.effectiveTranspileOptsForIndexR62Search(httpReq, tName, tSchema, nil)
			plan, pErr := transpiler.NewTranspiler(tSchema, trOpts).BuildSearchPlan(effSub)
			if pErr != nil || plan.HitsSQL == "" {
				continue
			}
			qHits, hErr := s.backend.QueryHits(ctx, plan.HitsSQL)
			if hErr != nil {
				continue
			}
			af := aliasFilters[tName]
			if af != nil && queryHasRuntimeScript(af) {
				for _, qh := range qHits {
					if s.docMatchesAliasFilter(ctx, tName, qh.ID, qh.EffectiveSource(), af) {
						hits = append(hits, qh)
					}
				}
			} else {
				hits = qHits
			}
		}
		for _, h := range hits {
			if hasTRule {
				raw := h.EffectiveSource()
				if len(raw) == 0 {
					raw = h.Source
				}
				var dm map[string]any
				if len(raw) > 0 {
					dec := json.NewDecoder(bytes.NewReader(raw))
					dec.UseNumber()
					if dec.Decode(&dm) == nil && dm != nil {
						dm = filterMapByFLSR67(dm, "", tRule.grants, tRule.excepts)
						if encoded, errM := json.Marshal(dm); errM == nil {
							h.Source = encoded
							h.RawSource = nil
						} else {
							h.Source = json.RawMessage(`{}`)
							h.RawSource = nil
						}
					}
				}
			}
			fOut, st, _, _ := extractUnifiedFieldsR61Search(h, tName, effSubReq, tSchema, nil)
			if st != 0 || len(fOut) == 0 {
				continue
			}
			entry := make(map[string]any, len(fOut))
			for fk, fv := range fOut {
				entry[fk] = fv
			}
			if len(entry) > 0 {
				results = append(results, entry)
			}
		}
	}
	return results, 0, "", ""
}

func detectLookupQueryKindR62Search(q *esast.Query, lookupFields map[string]bool) (string, string) {
	if q == nil {
		return "", ""
	}
	for f := range q.Match {
		if lookupFields[f] {
			return f, "match"
		}
	}
	for f := range q.Term {
		if lookupFields[f] {
			return f, "term"
		}
	}
	if q.Terms != nil {
		for f := range q.Terms.Fields {
			if lookupFields[f] {
				return f, "terms"
			}
		}
	}
	for f := range q.Range {
		if lookupFields[f] {
			return f, "range"
		}
	}
	for f := range q.Prefix {
		if lookupFields[f] {
			return f, "prefix"
		}
	}
	for f := range q.Wildcard {
		if lookupFields[f] {
			return f, "wildcard"
		}
	}
	var badF string
	collectQueryFieldRefsR62Search(q, lookupFields, func(f string) {
		if lookupFields[strings.TrimSpace(f)] && badF == "" {
			badF = strings.TrimSpace(f)
		}
	})
	if badF != "" {
		return badF, "match"
	}
	return "", ""
}

func validateNoLookupFieldsInQueryOrAggsR62Search(
	idxSchemas []*schema.IndexSchema,
	req *esast.SearchRequest,
) (int, string, string) {
	if req == nil {
		return 0, "", ""
	}
	lookupFields := make(map[string]bool)
	for k, p := range req.RuntimeMappings {
		if strings.EqualFold(strings.TrimSpace(p.Type), "lookup") {
			lookupFields[k] = true
		}
	}
	for _, sc := range idxSchemas {
		if sc != nil && sc.RawMapping != nil {
			for k, p := range sc.RawMapping.Runtime {
				if strings.EqualFold(strings.TrimSpace(p.Type), "lookup") {
					lookupFields[k] = true
				}
			}
		}
	}
	if len(lookupFields) == 0 {
		return 0, "", ""
	}
	if badF, qKind := detectLookupQueryKindR62Search(req.Query, lookupFields); badF != "" {
		return http.StatusBadRequest, "search_phase_execution_exception",
			fmt.Sprintf("all_shards_failed|query_shard_exception|Field [%s] of type [lookup] does not support %s queries", badF, qKind)
	}
	if badF, qKind := detectLookupQueryKindR62Search(req.PostFilter, lookupFields); badF != "" {
		return http.StatusBadRequest, "search_phase_execution_exception",
			fmt.Sprintf("all_shards_failed|query_shard_exception|Field [%s] of type [lookup] does not support %s queries", badF, qKind)
	}
	var badField string
	check := func(f string) {
		clean := strings.TrimSpace(f)
		if lookupFields[clean] && badField == "" {
			badField = clean
		}
	}
	collectAggFieldRefsR62Search(req.EffectiveAggs(), lookupFields, check)
	for _, sSpec := range req.Sort {
		check(sSpec.Entry.Field)
	}
	for _, dv := range req.DocvalueFields {
		check(dv.Field)
	}
	if badField != "" {
		return http.StatusBadRequest, "search_phase_execution_exception",
			fmt.Sprintf("all_shards_failed|illegal_argument_exception|Fielddata is not supported on field [%s] of type [lookup]", badField)
	}
	return 0, "", ""
}

func extractRangeOrJoinFieldObjectsR62Search(
	doc map[string]any,
	fieldName string,
	b schema.FieldBinding,
	esType string,
	format string,
	isDocvalue bool,
) ([]any, bool, int, string, string) {
	switch esType {
	case "integer_range", "long_range", "float_range", "double_range", "date_range", "ip_range":
		if isDocvalue && format != "" && esType != "date_range" {
			return nil, true, http.StatusBadRequest, "illegal_argument_exception",
				formatUnsupportedErrorMsgR61Search(fieldName, fieldName, esType)
		}
		segs := effectiveSourceSegsR61Search(fieldName, b)
		rawNode, ok := lookupNestedMapPathR61Search(doc, segs)
		if !ok || rawNode == nil {
			return nil, true, 0, "", ""
		}
		var out []any
		var collectMaps func(v any)
		collectMaps = func(v any) {
			switch tv := v.(type) {
			case map[string]any:
				cp := make(map[string]any, len(tv))
				for k, mv := range tv {
					if jn, okJ := mv.(json.Number); okJ {
						if iv, errI := jn.Int64(); errI == nil {
							cp[k] = iv
						} else if fv, errF := jn.Float64(); errF == nil {
							cp[k] = fv
						} else {
							cp[k] = jn.String()
						}
					} else {
						cp[k] = mv
					}
				}
				if len(cp) > 0 {
					out = append(out, cp)
				}
			case []any:
				for _, el := range tv {
					collectMaps(el)
				}
			}
		}
		collectMaps(rawNode)
		return out, true, 0, "", ""

	case "join":
		if isDocvalue {
			segs := effectiveSourceSegsR61Search(fieldName, b)
			rawNode, ok := lookupNestedMapPathR61Search(doc, segs)
			if !ok || rawNode == nil {
				return nil, true, 0, "", ""
			}
			switch tv := rawNode.(type) {
			case string:
				return []any{tv}, true, 0, "", ""
			case map[string]any:
				if nm, okN := tv["name"].(string); okN {
					return []any{nm}, true, 0, "", ""
				}
			}
			return nil, true, 0, "", ""
		}
		segs := effectiveSourceSegsR61Search(fieldName, b)
		rawNode, ok := lookupNestedMapPathR61Search(doc, segs)
		if !ok || rawNode == nil {
			return nil, true, 0, "", ""
		}
		switch tv := rawNode.(type) {
		case string:
			return []any{tv}, true, 0, "", ""
		case map[string]any:
			return []any{tv}, true, 0, "", ""
		}
		return nil, true, 0, "", ""
	}
	return nil, false, 0, "", ""
}

// validateSearchLimitsAndParamsR62Search enforces ES search request parameter limits (`30_limits.yml`,
// `40_indices_boost.yml`, `90_search_after.yml`, `120_batch_reduce_size.yml`, `140_pre_filter_search_shards.yml`).
func (s *Server) validateSearchLimitsAndParamsR62Search(
	ctx context.Context,
	r *http.Request,
	req *esast.SearchRequest,
	rawSchemas []*schema.IndexSchema,
	customSettings map[string]map[string]any,
	hasScroll bool,
) (int, string, string) {
	if r != nil && r.URL != nil {
		q := r.URL.Query()
		if q.Has("batched_reduce_size") {
			raw := strings.TrimSpace(q.Get("batched_reduce_size"))
			n, err := strconv.Atoi(raw)
			if err != nil {
				return http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Failed to parse int parameter [batched_reduce_size] with value [%s]", raw)
			}
			if n < 2 {
				return http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("batched_reduce_size must be >= 2, got [%d]", n)
			}
		}
		if q.Has("pre_filter_shard_size") {
			raw := strings.TrimSpace(q.Get("pre_filter_shard_size"))
			n, err := strconv.Atoi(raw)
			if err != nil {
				return http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Failed to parse int parameter [pre_filter_shard_size] with value [%s]", raw)
			}
			if n < 1 {
				return http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("pre_filter_shard_size must be >= 1, got [%d]", n)
			}
		}
		if q.Has("max_concurrent_shard_requests") {
			raw := strings.TrimSpace(q.Get("max_concurrent_shard_requests"))
			n, err := strconv.Atoi(raw)
			if err != nil {
				return http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Failed to parse int parameter [max_concurrent_shard_requests] with value [%s]", raw)
			}
			if n < 1 {
				return http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("max_concurrent_shard_requests must be >= 1, got [%d]", n)
			}
		}
	}

	if req == nil {
		return 0, "", ""
	}
	if req.From != nil && *req.From < 0 {
		return http.StatusBadRequest, "search_phase_execution_exception",
			fmt.Sprintf("all_shards_failed|illegal_argument_exception|[from] parameter cannot be negative but was [%d]", *req.From)
	}
	if req.Size != nil && *req.Size < 0 {
		return http.StatusBadRequest, "search_phase_execution_exception",
			fmt.Sprintf("all_shards_failed|illegal_argument_exception|[size] parameter cannot be negative, found [%d]", *req.Size)
	}
	if hasScroll && req.Size != nil {
		maxWin := transpiler.DefaultMaxResultWindow
		for _, sc := range rawSchemas {
			if sc != nil && sc.MaxResultWindow > 0 && sc.MaxResultWindow < maxWin {
				maxWin = sc.MaxResultWindow
			}
		}
		if *req.Size > maxWin {
			return http.StatusBadRequest, "search_phase_execution_exception",
				fmt.Sprintf("all_shards_failed|illegal_argument_exception|Batch size is too large, size must be less than or equal to: [%d] but was [%d]. Scroll batch sizes cost as much memory as result windows so they are controlled by the [index.max_result_window] index level setting.", maxWin, *req.Size)
		}
	}

	// Enforce `index.max_docvalue_fields_search` (default 100) and `index.max_script_fields` (default 32)
	maxDV := 100
	maxSF := 32
	for _, cs := range customSettings {
		if n, ok := extractIntSettingR62Search(cs, "index.max_docvalue_fields_search", "max_docvalue_fields_search"); ok && n >= 0 {
			maxDV = n
		}
		if n, ok := extractIntSettingR62Search(cs, "index.max_script_fields", "max_script_fields"); ok && n >= 0 {
			maxSF = n
		}
	}
	if len(req.DocvalueFields) > maxDV {
		return http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Trying to retrieve too many docvalue_fields. Must be less than or equal to: [%d] but was [%d]. This limit can be set by changing the [index.max_docvalue_fields_search] index level setting.", maxDV, len(req.DocvalueFields))
	}
	if len(req.ScriptFields) > maxSF {
		return http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Trying to retrieve too many script_fields. Must be less than or equal to: [%d] but was [%d]. This limit can be set by changing the [index.max_script_fields] index level setting.", maxSF, len(req.ScriptFields))
	}

	// Enforce `_shard_doc` sort requires `pit` (`90_search_after.yml`)
	if req.PIT == nil {
		for _, sSpec := range req.Sort {
			if sSpec.Entry.Field == "_shard_doc" {
				return http.StatusBadRequest, "search_phase_execution_exception",
					"all_shards_failed|illegal_argument_exception|[_shard_doc] sort field cannot be used without [point in time]"
			}
		}
	}
	if rxSt, rxEt, rxEr := validateQueryMaxRegexAndPrefixLengthR63(req, customSettings); rxSt != 0 {
		return rxSt, rxEt, rxEr
	}
	if csSt, csEt, csEr := validateCrossIndexSortTypesR63(req.Sort, rawSchemas); csSt != 0 {
		return csSt, csEt, csEr
	}

	// Validate strict date `format` on `search_after` values when `Sort[i].Entry.Format != ""`
	if len(req.SearchAfter) > 0 && len(req.Sort) > 0 {
		nowUTC := time.Now().UTC()
		for i := 0; i < len(req.SearchAfter) && i < len(req.Sort); i++ {
			fmtStr := strings.TrimSpace(req.Sort[i].Entry.Format)
			if fmtStr == "" {
				continue
			}
			saStr, isStr := req.SearchAfter[i].(string)
			if !isStr {
				continue
			}
			if _, ok := schema.ParseESDateWithFormatToEpochMillis(saStr, fmtStr, nowUTC); !ok {
				return http.StatusBadRequest, "search_phase_execution_exception",
					fmt.Sprintf("all_shards_failed|parse_exception|failed to parse date field [%s] with format [%s]", saStr, fmtStr)
			}
		}
	}

	// Validate concrete `indices_boost` targets exist unless `ignore_unavailable=true` (`40_indices_boost.yml`)
	if len(req.IndicesBoost) > 0 && s != nil {
		ignoreUnavail := isTruthyBoolQueryParam(r, "ignore_unavailable")
		for _, boostMap := range parseOrderedIndicesBoostFromRawR63(scopeRawBodyR63(activeSearchScopeFromCtxR63(ctx)), req.IndicesBoost) {
			for pat := range boostMap {
				if missing := s.findMissingConcreteSearchIndexRound60(ctx, r, pat, &ignoreUnavail); missing != "" {
					return http.StatusNotFound, "index_not_found_exception", "no such index [" + missing + "]"
				}
			}
		}
	}

	if st, et, er := validateNoLookupFieldsInQueryOrAggsR62Search(rawSchemas, req); st != 0 {
		return st, et, er
	}
	if st, et, er := validateCompositeAggSourcesR62Search(req.EffectiveAggs()); st != 0 {
		return st, et, er
	}
	if s == nil || s.hasExplicitTargetESVersion() {
		if st, et, er := validateSignificantTextSpecsInAggsR62Search(req.EffectiveAggs(), rawSchemas); st != 0 {
			return st, et, er
		}
	}
	if s != nil && s.hasExplicitTargetESVersion() {
		verNum := s.getTargetESVersion()
		if !esVersionAtLeastR65(verNum, 8, 11, 0) && queryHasPinnedDocsMissingIndexR65(req.Query) {
			return http.StatusBadRequest, "parsing_exception", "[pinned.docs] [_index] must not be null or empty"
		}
		if strings.HasPrefix(verNum, "8.") {
			for _, sSpec := range req.Sort {
				if sSpec.Entry.WasLegacyNestedPath {
					return http.StatusBadRequest, "parsing_exception", "[nested_path] has been removed in favour of the [nested] parameter"
				}
				if sSpec.Entry.WasLegacyNestedFilter {
					return http.StatusBadRequest, "parsing_exception", "[nested_filter] has been removed in favour of the [nested] parameter"
				}
			}
			if st, et, er := validateRemovedES8SearchConstructsR65(req); st != 0 {
				return st, et, er
			}
		}
	}
	return 0, "", ""
}

func esVersionAtLeastR65(ver string, maj, min, pat int) bool {
	parts := strings.Split(strings.TrimSpace(ver), ".")
	parsePart := func(idx int) int {
		if idx >= len(parts) {
			return 0
		}
		p := strings.TrimSpace(parts[idx])
		if dash := strings.IndexAny(p, "-+"); dash >= 0 {
			p = p[:dash]
		}
		v, _ := strconv.Atoi(p)
		return v
	}
	vmaj, vmin, vpat := parsePart(0), parsePart(1), parsePart(2)
	if vmaj != maj {
		return vmaj > maj
	}
	if vmin != min {
		return vmin > min
	}
	return vpat >= pat
}

func queryHasPinnedDocsMissingIndexR65(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.Pinned != nil && q.Pinned.HasDocsMissingIndex {
		return true
	}
	if q.Pinned != nil && queryHasPinnedDocsMissingIndexR65(q.Pinned.Organic) {
		return true
	}
	if q.ConstantScore != nil && queryHasPinnedDocsMissingIndexR65(&q.ConstantScore.Filter) {
		return true
	}
	if q.Boosting != nil {
		if queryHasPinnedDocsMissingIndexR65(&q.Boosting.Positive) || queryHasPinnedDocsMissingIndexR65(&q.Boosting.Negative) {
			return true
		}
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryHasPinnedDocsMissingIndexR65(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.FunctionScore != nil && queryHasPinnedDocsMissingIndexR65(q.FunctionScore.Query) {
		return true
	}
	if q.ScriptScore != nil && queryHasPinnedDocsMissingIndexR65(q.ScriptScore.Query) {
		return true
	}
	if q.Nested != nil && queryHasPinnedDocsMissingIndexR65(&q.Nested.Query) {
		return true
	}
	if q.HasChild != nil && queryHasPinnedDocsMissingIndexR65(&q.HasChild.Query) {
		return true
	}
	if q.HasParent != nil && queryHasPinnedDocsMissingIndexR65(&q.HasParent.Query) {
		return true
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil && queryHasPinnedDocsMissingIndexR65(q.Wrapper.Decoded) {
		return true
	}
	if q.Bool != nil {
		for _, cl := range [][]esast.Query{q.Bool.Must, q.Bool.Filter, q.Bool.Should, q.Bool.MustNot} {
			for i := range cl {
				if queryHasPinnedDocsMissingIndexR65(&cl[i]) {
					return true
				}
			}
		}
	}
	return false
}

func validateRemovedES8SearchConstructsR65(req *esast.SearchRequest) (int, string, string) {
	if req == nil {
		return 0, "", ""
	}
	var walkQuery func(q *esast.Query) (int, string, string)
	walkQuery = func(q *esast.Query) (int, string, string) {
		if q == nil {
			return 0, "", ""
		}
		if len(q.Common) > 0 {
			return http.StatusBadRequest, "parsing_exception",
				"Common Terms Query usage is not supported. Use [match] query which can efficiently skip blocks of documents if the total number of hits is not tracked."
		}
		if q.MultiMatch != nil && q.MultiMatch.CutoffFrequency != 0 {
			return http.StatusBadRequest, "parsing_exception",
				"cutoff_freqency is not supported. The [multi_match] query can skip block of documents efficiently if the total number of hits is not tracked"
		}
		for _, entry := range q.Match {
			if entry.CutoffFrequency != 0 {
				return http.StatusBadRequest, "parsing_exception",
					"cutoff_freqency is not supported. The [match] query can skip block of documents efficiently if the total number of hits is not tracked"
			}
		}
		if q.ConstantScore != nil {
			if st, et, er := walkQuery(&q.ConstantScore.Filter); st != 0 {
				return st, et, er
			}
		}
		if q.Boosting != nil {
			if st, et, er := walkQuery(&q.Boosting.Positive); st != 0 {
				return st, et, er
			}
			if st, et, er := walkQuery(&q.Boosting.Negative); st != 0 {
				return st, et, er
			}
		}
		if q.DisMax != nil {
			for i := range q.DisMax.Queries {
				if st, et, er := walkQuery(&q.DisMax.Queries[i]); st != 0 {
					return st, et, er
				}
			}
		}
		if q.FunctionScore != nil {
			if st, et, er := walkQuery(q.FunctionScore.Query); st != 0 {
				return st, et, er
			}
			for _, fn := range q.FunctionScore.Functions {
				if st, et, er := walkQuery(fn.Filter); st != 0 {
					return st, et, er
				}
			}
		}
		if q.ScriptScore != nil {
			if st, et, er := walkQuery(q.ScriptScore.Query); st != 0 {
				return st, et, er
			}
		}
		if q.Nested != nil {
			if st, et, er := walkQuery(&q.Nested.Query); st != 0 {
				return st, et, er
			}
		}
		if q.HasChild != nil {
			if st, et, er := walkQuery(&q.HasChild.Query); st != 0 {
				return st, et, er
			}
		}
		if q.HasParent != nil {
			if st, et, er := walkQuery(&q.HasParent.Query); st != 0 {
				return st, et, er
			}
		}
		if q.Pinned != nil {
			if st, et, er := walkQuery(q.Pinned.Organic); st != 0 {
				return st, et, er
			}
		}
		if q.Wrapper != nil && q.Wrapper.Decoded != nil {
			if st, et, er := walkQuery(q.Wrapper.Decoded); st != 0 {
				return st, et, er
			}
		}
		if q.Bool != nil {
			for _, cl := range [][]esast.Query{q.Bool.Must, q.Bool.Filter, q.Bool.Should, q.Bool.MustNot} {
				for i := range cl {
					if st, et, er := walkQuery(&cl[i]); st != 0 {
						return st, et, er
					}
				}
			}
		}
		return 0, "", ""
	}
	if st, et, er := walkQuery(req.Query); st != 0 {
		return st, et, er
	}
	if st, et, er := walkQuery(req.PostFilter); st != 0 {
		return st, et, er
	}
	var walkAggs func(aggs map[string]esast.AggSpec) (int, string, string)
	walkAggs = func(aggs map[string]esast.AggSpec) (int, string, string) {
		for _, spec := range aggs {
			if spec.MovingAvg != nil {
				return http.StatusBadRequest, "parsing_exception",
					"Moving Average aggregation usage is not supported. Use the [moving_fn] aggregation instead."
			}
			if spec.Filter != nil {
				if st, et, er := walkQuery(spec.Filter); st != 0 {
					return st, et, er
				}
			}
			if sub := spec.SubAggs(); len(sub) > 0 {
				if st, et, er := walkAggs(sub); st != 0 {
					return st, et, er
				}
			}
		}
		return 0, "", ""
	}
	return walkAggs(req.EffectiveAggs())
}

func extractIntSettingR62Search(m map[string]any, keys ...string) (int, bool) {
	if len(m) == 0 {
		return 0, false
	}
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if iv, okI := toInt64(v); okI {
				return int(iv), true
			}
			if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", v))); err == nil {
				return n, true
			}
		}
	}
	if idxSub, ok := m["index"].(map[string]any); ok {
		return extractIntSettingR62Search(idxSub, keys...)
	}
	return 0, false
}

// resolveIndexBoostFirstMatchR62Search returns the boost factor from `req.IndicesBoost` using
// ES first-matching entry semantics (`40_indices_boost.yml`: first entry in array matching concrete
// index name, alias pointing to `indexName`, or wildcard pattern wins!).
func (s *Server) resolveIndexBoostFirstMatchR62Search(rawBody []byte, indexName string, indicesBoostMap map[string]float64) (float64, bool) {
	indicesBoost := parseOrderedIndicesBoostFromRawR63(rawBody, indicesBoostMap)
	if len(indicesBoost) == 0 {
		return 1.0, false
	}
	var indexAliases []string
	if s != nil {
		s.mu.RLock()
		for aliasName, idxList := range s.aliases {
			for _, t := range idxList {
				if t == indexName {
					indexAliases = append(indexAliases, aliasName)
					break
				}
			}
		}
		s.mu.RUnlock()
	}
	for _, boostMap := range indicesBoost {
		for pat, boostVal := range boostMap {
			if pat == indexName || matchWildcardPattern(pat, indexName) {
				return boostVal, true
			}
			for _, al := range indexAliases {
				if pat == al || matchWildcardPattern(pat, al) {
					return boostVal, true
				}
			}
		}
	}
	return 1.0, false
}

// enrichSearchProfilePayloadR62Search upgrades `buildSearchProfilePayloadR61Search` with exact
// ES 8.15 aggregator class names (`StringTermsAggregatorFromFilters`, `GlobalOrdinalsStringTermsAggregator`,
// `MapStringTermsAggregator`, `NumericTermsAggregator`, `NumericHistogramAggregator`, `TimeSeriesAggregator`,
// `AutoDateHistogramAggregator.FromSingle`), `collect_count`, `debug` blocks, and `_routing` in `stored_fields`!
func enrichSearchProfilePayloadR62Search(
	srv *Server,
	profilePayload map[string]any,
	idxSchema *schema.IndexSchema,
	req *esast.SearchRequest,
	aggsOut map[string]any,
	matchedDocCount int64,
	allHits []HitRow,
) map[string]any {
	if profilePayload == nil || req == nil {
		return profilePayload
	}
	shards, ok := profilePayload["shards"].([]map[string]any)
	if !ok || len(shards) == 0 {
		return profilePayload
	}
	shard := shards[0]

	// Add `_routing` to `fetch.debug.stored_fields` when index requires routing or hits carry routing (`370_profile.yml`)
	if fetchProf, okF := shard["fetch"].(map[string]any); okF && !req.HasStoredFieldsNone() {
		hasRouting := idxSchema != nil && idxSchema.RawMapping != nil && idxSchema.RawMapping.Routing != nil && idxSchema.RawMapping.Routing.Required
		if !hasRouting {
			for _, h := range allHits {
				if h.Routing != "" {
					hasRouting = true
					break
				}
			}
		}
		if hasRouting {
			if dbg, okD := fetchProf["debug"].(map[string]any); okD {
				if sf, okS := dbg["stored_fields"].([]string); okS {
					foundR := false
					for _, s := range sf {
						if s == "_routing" {
							foundR = true
							break
						}
					}
					if !foundR {
						dbg["stored_fields"] = append(sf, "_routing")
					}
				}
			}
		}
	}

	if len(allHits) == 0 && srv != nil && idxSchema != nil && idxSchema.DorisTable != "" {
		sampleLim := 100
		if p, pErr := transpiler.NewTranspiler(idxSchema, transpiler.TranspilerOptions{MaxResultWindow: sampleLim}).BuildSearchPlan(&esast.SearchRequest{Size: &sampleLim, TrackTotalHits: false}); pErr == nil && p.HitsSQL != "" {
			if sHits, qErr := srv.backend.QueryHits(context.Background(), p.HitsSQL); qErr == nil && len(sHits) > 0 {
				allHits = sHits
			}
		}
	}

	multiValuedStringField := make(map[string]bool)
	allValuesPerField := make(map[string][]string)
	hasDocCountField := idxSchema != nil && (idxSchema.Fields["_doc_count"].ESType != "" || idxSchema.Fields["_doc_count"].ColumnName != "")
	for _, h := range allHits {
		doc := decodeHitDocMapRound60(h)
		if _, hasDC := doc["_doc_count"]; hasDC {
			hasDocCountField = true
		}
		for k, v := range doc {
			if arr, okA := v.([]any); okA && len(arr) > 1 {
				multiValuedStringField[k] = true
				multiValuedStringField[k+".keyword"] = true
			}
			allValuesPerField[k] = append(allValuesPerField[k], collectStringValuesAtPath(doc, []string{k})...)
		}
	}
	isES8Prof := srv == nil || srv.isES8Mode(nil)
	rewriteToFilterByFilter := isES8Prof
	if srv != nil && isES8Prof {
		srv.mu.RLock()
		for _, m := range []map[string]any{srv.clusterTransientSettings, srv.clusterPersistentSettings} {
			if m != nil {
				if rawOpt, ok := m["search.aggs.rewrite_to_filter_by_filter"]; ok && rawOpt != nil {
					if bv, okB := parseOptionalBoolAny(rawOpt); okB {
						rewriteToFilterByFilter = bv
						break
					}
				}
			}
		}
		srv.mu.RUnlock()
	}

	var buildAggNode func(aggName string, spec esast.AggSpec, outObj map[string]any, isTopLevel bool, parentSpec *esast.AggSpec, parentOut map[string]any) map[string]any
	buildAggNode = func(aggName string, spec esast.AggSpec, outObj map[string]any, isTopLevel bool, parentSpec *esast.AggSpec, parentOut map[string]any) map[string]any {
		aggType := profileAggClassR62Search(spec, req, idxSchema, isTopLevel, rewriteToFilterByFilter, hasDocCountField)
		if !isES8Prof && aggType == "StringTermsAggregatorFromFilters" {
			aggType = "GlobalOrdinalsStringTermsAggregator"
		}
		collectCount := matchedDocCount
		debugMap := make(map[string]any)

		subAggs := spec.SubAggs()
		subNames := make([]string, 0, len(subAggs))
		for sn := range subAggs {
			subNames = append(subNames, sn)
		}
		sort.Strings(subNames)

		bucketCount := 0
		nonEmptyBucketCount := 0
		var bucketKeys []string
		if outObj != nil {
			switch bs := outObj["buckets"].(type) {
			case []map[string]any:
				bucketCount = len(bs)
				for _, b := range bs {
					bucketKeys = append(bucketKeys, fmt.Sprintf("%v", b["key"]))
					if dc, okDC := toInt64(b["doc_count"]); okDC && dc > 0 {
						nonEmptyBucketCount++
					}
				}
			case []any:
				bucketCount = len(bs)
				for _, el := range bs {
					if bm, ok := el.(map[string]any); ok {
						bucketKeys = append(bucketKeys, fmt.Sprintf("%v", bm["key"]))
						if dc, okDC := toInt64(bm["doc_count"]); okDC && dc > 0 {
							nonEmptyBucketCount++
						}
					}
				}
			case map[string]any:
				bucketCount = len(bs)
				for k, v := range bs {
					bucketKeys = append(bucketKeys, k)
					if bm, ok := v.(map[string]any); ok {
						if dc, okDC := toInt64(bm["doc_count"]); okDC && dc > 0 {
							nonEmptyBucketCount++
						}
					}
				}
				sort.Strings(bucketKeys)
			}
		}

		switch aggType {
		case "StringTermsAggregatorFromFilters":
			collectCount = 0
			sortedTerms := append([]string(nil), bucketKeys...)
			if len(sortedTerms) == 0 && spec.Terms != nil {
				seenT := make(map[string]bool)
				for _, tv := range allValuesPerField[spec.Terms.Field] {
					if !seenT[tv] {
						seenT[tv] = true
						sortedTerms = append(sortedTerms, tv)
					}
				}
			}
			sort.Strings(sortedTerms)
			filters := make([]map[string]any, 0, len(sortedTerms))
			field := ""
			if spec.Terms != nil {
				field = spec.Terms.Field
			}
			for _, tk := range sortedTerms {
				filters = append(filters, map[string]any{
					"query":               fmt.Sprintf("%s:%s", field, tk),
					"specialized_for":     "PointInSetQuery",
					"segments_counted_in": 0,
				})
			}
			debugMap["delegate"] = "FilterByFilterAggregator"
			debugMap["delegate_debug"] = map[string]any{
				"filters": filters,
			}
		case "GlobalOrdinalsStringTermsAggregator":
			if len(subNames) > 0 && spec.Terms != nil && strings.EqualFold(spec.Terms.CollectMode, "breadth_first") {
				debugMap["deferred_aggregators"] = subNames
			}
			debugMap["collection_strategy"] = "remap using many bucket ords"
			debugMap["result_strategy"] = "terms"
			isMV := spec.Terms != nil && (multiValuedStringField[spec.Terms.Field] ||
				multiValuedStringField[strings.TrimSuffix(spec.Terms.Field, ".keyword")] ||
				fieldIsMultiValuedInSchemaR61Search(idxSchema, spec.Terms.Field) ||
				fieldIsMultiValuedInSchemaR61Search(idxSchema, strings.TrimSuffix(spec.Terms.Field, ".keyword")))
			if isMV {
				debugMap["segments_with_single_valued_ords"] = 0
				debugMap["segments_with_multi_valued_ords"] = 1
			} else {
				debugMap["segments_with_single_valued_ords"] = 1
				debugMap["segments_with_multi_valued_ords"] = 0
			}
			debugMap["has_filter"] = spec.Terms != nil && (spec.Terms.Include != nil || spec.Terms.Exclude != nil)
			debugMap["total_buckets"] = bucketCount
		case "MapStringTermsAggregator":
			if spec.SignificantText != nil {
				stDbg := computeSignificantTextProfileDebugR66(srv, idxSchema, spec.SignificantText, allHits, parentSpec, parentOut, bucketCount)
				for dk, dv := range stDbg {
					debugMap[dk] = dv
				}
			} else {
				if len(subNames) > 0 && spec.Terms != nil && strings.EqualFold(spec.Terms.CollectMode, "breadth_first") {
					debugMap["deferred_aggregators"] = subNames
				}
				debugMap["result_strategy"] = "terms"
				debugMap["total_buckets"] = bucketCount
			}
		case "NumericTermsAggregator":
			strategy := "long_terms"
			if spec.Terms != nil && idxSchema != nil {
				b := idxSchema.ResolveField(spec.Terms.Field)
				if b.ESType == "double" || b.ESType == "float" || b.ESType == "half_float" {
					strategy = "double_terms"
				}
			}
			debugMap["result_strategy"] = strategy
			debugMap["total_buckets"] = bucketCount
		case "AutoDateHistogramAggregator.FromSingle":
			surviving := bucketCount
			if spec.AutoDateHistogram != nil && spec.AutoDateHistogram.Field != "" && len(allHits) > 0 {
				distinctTS := make(map[int64]bool)
				nowUTC := time.Now().UTC()
				for _, h := range allHits {
					md := runtimeMatchedDoc{
						hit: h,
						doc: decodeHitDocMapRound60(h),
					}
					for _, ts := range extractDocDateMillisForBucket(idxSchema, md, spec.AutoDateHistogram.Field, spec.AutoDateHistogram.Missing, spec.AutoDateHistogram.Script, nowUTC) {
						distinctTS[ts] = true
					}
				}
				if len(distinctTS) > surviving {
					surviving = len(distinctTS)
				}
			}
			debugMap["surviving_buckets"] = surviving
			debugMap["total_buckets"] = bucketCount
		case "CardinalityAggregator":
			hintLower := ""
			esT := ""
			if spec.Cardinality != nil {
				hintLower = strings.ToLower(strings.TrimSpace(spec.Cardinality.ExecutionHint))
				if idxSchema != nil && spec.Cardinality.Field != "" {
					b := idxSchema.ResolveField(spec.Cardinality.Field)
					esT = b.ESType
					if esT == "" {
						switch b.DorisType {
						case schema.DorisBigInt, schema.DorisInt, schema.DorisLargeInt:
							esT = "long"
						case schema.DorisDouble:
							esT = "double"
						case schema.DorisVarchar, schema.DorisString:
							esT = "keyword"
						}
					}
				}
			}
			isNumericCard := false
			switch esT {
			case "long", "integer", "short", "byte", "unsigned_long", "double", "float", "half_float", "scaled_float", "date", "date_nanos", "boolean":
				isNumericCard = true
			}
			debugMap["empty_collectors_used"] = 0
			debugMap["ordinals_collectors_overhead_too_high"] = 0
			switch {
			case isNumericCard:
				debugMap["numeric_collectors_used"] = 1
				debugMap["ordinals_collectors_used"] = 0
				debugMap["string_hashing_collectors_used"] = 0
			case hintLower == "direct":
				debugMap["numeric_collectors_used"] = 0
				debugMap["ordinals_collectors_used"] = 0
				debugMap["string_hashing_collectors_used"] = 1
			default:
				debugMap["numeric_collectors_used"] = 0
				debugMap["ordinals_collectors_used"] = 1
				debugMap["string_hashing_collectors_used"] = 0
			}
		case "GlobalOrdCardinalityAggregator":
			debugMap["empty_collectors_used"] = 0
			debugMap["ordinals_collectors_used"] = 1
			debugMap["built_global_ordinals"] = 0
			debugMap["hash_collectors_used"] = 0
		case "NumericHistogramAggregator", "DateHistogramAggregator":
			debugMap["total_buckets"] = nonEmptyBucketCount
		default:
			if bucketCount > 0 {
				debugMap["total_buckets"] = bucketCount
			}
		}

		children := make([]map[string]any, 0, len(subNames))
		for _, sn := range subNames {
			subSpec := subAggs[sn]
			if isSiblingPipelineAggSpec(subSpec) || subSpec.EffectiveCumulative() != nil || subSpec.Derivative != nil ||
				subSpec.EffectiveMovingAvg() != nil || subSpec.MovingPercentiles != nil || subSpec.SerialDiff != nil || subSpec.Normalize != nil ||
				subSpec.BucketScript != nil || subSpec.BucketSelector != nil || subSpec.BucketSort != nil {
				continue
			}
			var sampleSubOut map[string]any
			if outObj != nil {
				if bs, okB := outObj["buckets"].([]map[string]any); okB && len(bs) > 0 {
					sampleSubOut, _ = bs[0][sn].(map[string]any)
				} else if subM, okM := outObj[sn].(map[string]any); okM {
					sampleSubOut = subM
				}
			}
			children = append(children, buildAggNode(sn, subSpec, sampleSubOut, false, &spec, outObj))
		}

		node := map[string]any{
			"type":          aggType,
			"description":   aggName,
			"time_in_nanos": int64(100),
			"breakdown": map[string]any{
				"reduce":                     int64(10),
				"reduce_count":               int64(1),
				"build_aggregation":          int64(10),
				"build_aggregation_count":    int64(1),
				"build_leaf_collector":       int64(10),
				"build_leaf_collector_count": int64(1),
				"post_collection":            int64(5),
				"post_collection_count":      int64(1),
				"initialize":                 int64(5),
				"initialize_count":           int64(1),
				"collect":                    int64(10),
				"collect_count":              collectCount,
			},
			"children": children,
		}
		if len(debugMap) > 0 {
			node["debug"] = debugMap
		}
		return node
	}

	aggs := req.EffectiveAggs()
	if len(aggs) > 0 {
		aggNames := make([]string, 0, len(aggs))
		for k := range aggs {
			aggNames = append(aggNames, k)
		}
		sort.Strings(aggNames)
		aggProfiles := make([]map[string]any, 0, len(aggNames))
		for _, an := range aggNames {
			spec := aggs[an]
			if isSiblingPipelineAggSpec(spec) {
				continue
			}
			var subOut map[string]any
			if aggsOut != nil {
				subOut, _ = aggsOut[an].(map[string]any)
			}
			aggProfiles = append(aggProfiles, buildAggNode(an, spec, subOut, true, nil, nil))
		}
		shard["aggregations"] = aggProfiles
	}
	return profilePayload
}

func computeSignificantTextProfileDebugR66(
	srv *Server,
	idxSchema *schema.IndexSchema,
	stSpec *esast.SignificantTextAggSpec,
	allHits []HitRow,
	parentSpec *esast.AggSpec,
	parentOut map[string]any,
	fallbackBuckets int,
) map[string]any {
	debugMap := map[string]any{
		"collection_strategy": "analyze text from _source",
		"result_strategy":     "significant_terms",
		"total_buckets":       fallbackBuckets,
	}
	if stSpec == nil {
		return debugMap
	}
	fieldName := stSpec.Field
	sourceFields := stSpec.SourceFields
	if len(sourceFields) == 0 && fieldName != "" {
		sourceFields = []string{fieldName}
	}
	analyzerName := "standard"
	isAnnotatedField := false
	if idxSchema != nil {
		b := idxSchema.ResolveField(fieldName)
		if b.Analyzer != "" {
			analyzerName = b.Analyzer
		}
		if b.ESType == "annotated_text" || b.ESType == "annotated-text" {
			isAnnotatedField = true
		}
	}
	var anCfg *analysis.IndexAnalysisConfig
	if idxSchema != nil && idxSchema.IndexName != "" && srv != nil {
		srv.mu.RLock()
		cs := deepCloneDocMap(srv.indexCustomSettings[idxSchema.IndexName])
		srv.mu.RUnlock()
		if len(cs) > 0 {
			anCfg, _ = analysis.ParseIndexAnalysisConfig(cs, analysis.Options{})
		}
	}
	if anCfg == nil {
		anCfg = analysis.DefaultIndexAnalysisConfig()
	}

	var valuesFetched, charsFetched, extractCount, collectAnalyzedCount, extractNs, collectAnalyzedNs int64
	uniqueTermsPerDoc := make([][]string, len(allHits))
	docMaps := make([]map[string]any, len(allHits))
	allUniqueTerms := make(map[string]bool)

	for i, h := range allHits {
		doc := decodeHitDocMapRound60(h)
		docMaps[i] = doc
		effSc := h.Schema
		if effSc == nil {
			effSc = idxSchema
		}

		tExt := time.Now()
		var rawTexts []string
		for _, sf := range sourceFields {
			segs := strings.Split(sf, ".")
			if effSc != nil {
				if b := effSc.ResolveField(sf); len(b.SourceJSONPath) > 0 {
					segs = b.SourceJSONPath
				}
			}
			vals := collectStringValuesAtPath(doc, segs)
			if len(vals) == 0 && effSc != nil && effSc.RawMapping != nil {
				for _, ctSrc := range collectCopyToSourcePaths(effSc.RawMapping.Properties, "", sf) {
					vals = append(vals, collectStringValuesAtPath(doc, strings.Split(ctSrc, "."))...)
				}
			}
			rawTexts = append(rawTexts, vals...)
		}
		extractNs += time.Since(tExt).Nanoseconds()
		valuesFetched += int64(len(rawTexts))
		extractCount += int64(len(rawTexts))
		for _, rt := range rawTexts {
			charsFetched += int64(len(rt))
		}

		tAna := time.Now()
		analyzeTexts := rawTexts
		if isAnnotatedField {
			analyzeTexts = make([]string, 0, len(rawTexts))
			for _, rt := range rawTexts {
				segs := parseAnnotatedTextSegmentsWave3R63(rt)
				if len(segs) == 0 {
					analyzeTexts = append(analyzeTexts, rt)
					continue
				}
				var sb strings.Builder
				for _, seg := range segs {
					sb.WriteString(seg.visible)
				}
				analyzeTexts = append(analyzeTexts, sb.String())
			}
		}
		joined := strings.Join(analyzeTexts, " ")
		seenDoc := make(map[string]bool)
		var docToks []string
		if isAnnotatedField {
			for _, rt := range rawTexts {
				for _, ann := range extractAnnotatedTextAnnotationsWave3R63(rt) {
					if ann != "" {
						collectAnalyzedCount++
						if !seenDoc[ann] {
							seenDoc[ann] = true
							docToks = append(docToks, ann)
							allUniqueTerms[ann] = true
						}
					}
				}
			}
		}
		if strings.TrimSpace(joined) != "" {
			graph, err := analysis.AnalyzeForQuery(joined, analyzerName, anCfg, analysis.Options{})
			if err != nil || graph.IsEmpty() {
				tokSeq := transpiler.TokenizeByAnalyzer(joined, analyzerName)
				collectAnalyzedCount += int64(len(tokSeq))
				for _, tk := range tokSeq {
					if tk != "" && !seenDoc[tk] {
						seenDoc[tk] = true
						docToks = append(docToks, tk)
						allUniqueTerms[tk] = true
					}
				}
			} else {
				for _, pos := range graph.Positions {
					if len(pos.Terms) > 0 {
						collectAnalyzedCount++
					}
					for _, tk := range pos.Terms {
						if !seenDoc[tk] {
							seenDoc[tk] = true
							docToks = append(docToks, tk)
							allUniqueTerms[tk] = true
						}
					}
				}
			}
		}
		collectAnalyzedNs += time.Since(tAna).Nanoseconds()
		uniqueTermsPerDoc[i] = docToks
	}

	totalBuckets := len(allUniqueTerms)
	if parentSpec != nil && parentSpec.Terms != nil && parentOut != nil {
		parentField := parentSpec.Terms.Field
		parentKeys := make(map[string]map[string]bool)
		switch bs := parentOut["buckets"].(type) {
		case []map[string]any:
			for _, b := range bs {
				parentKeys[fmt.Sprintf("%v", b["key"])] = make(map[string]bool)
			}
		case []any:
			for _, el := range bs {
				if bm, ok := el.(map[string]any); ok {
					parentKeys[fmt.Sprintf("%v", bm["key"])] = make(map[string]bool)
				}
			}
		case map[string]any:
			for k := range bs {
				parentKeys[k] = make(map[string]bool)
			}
		}
		if len(parentKeys) > 0 && parentField != "" {
			segs := strings.Split(parentField, ".")
			for i, doc := range docMaps {
				effSc := allHits[i].Schema
				if effSc == nil {
					effSc = idxSchema
				}
				fSegs := segs
				if effSc != nil {
					if b := effSc.ResolveField(parentField); len(b.SourceJSONPath) > 0 {
						fSegs = b.SourceJSONPath
					} else if strings.HasSuffix(parentField, ".keyword") {
						base := strings.TrimSuffix(parentField, ".keyword")
						if bBase := effSc.ResolveField(base); len(bBase.SourceJSONPath) > 0 {
							fSegs = bBase.SourceJSONPath
						} else {
							fSegs = strings.Split(base, ".")
						}
					}
				}
				pVals := collectStringValuesAtPath(doc, fSegs)
				for _, pv := range pVals {
					if termSet, ok := parentKeys[pv]; ok {
						for _, tk := range uniqueTermsPerDoc[i] {
							termSet[tk] = true
						}
					}
				}
			}
			sumB := 0
			for _, termSet := range parentKeys {
				sumB += len(termSet)
			}
			totalBuckets = sumB
		}
	}

	if extractNs <= 0 {
		extractNs = 1
	}
	if collectAnalyzedNs <= 0 {
		collectAnalyzedNs = 1
	}
	debugMap["total_buckets"] = totalBuckets
	debugMap["values_fetched"] = valuesFetched
	debugMap["chars_fetched"] = charsFetched
	debugMap["extract_ns"] = extractNs
	debugMap["extract_count"] = extractCount
	debugMap["collect_analyzed_ns"] = collectAnalyzedNs
	debugMap["collect_analyzed_count"] = collectAnalyzedCount
	return debugMap
}

func profileAggClassR62Search(
	spec esast.AggSpec,
	req *esast.SearchRequest,
	idxSchema *schema.IndexSchema,
	isTopLevel bool,
	rewriteToFilterByFilter bool,
	hasDocCountField bool,
) string {
	switch {
	case spec.SignificantText != nil:
		return "MapStringTermsAggregator"
	case spec.Terms != nil:
		tSpec := spec.Terms
		vt := strings.ToLower(strings.TrimSpace(tSpec.ValueType))
		esType := vt
		if esType == "" && idxSchema != nil && tSpec.Field != "" {
			b := idxSchema.ResolveField(tSpec.Field)
			esType = b.ESType
			if esType == "" {
				switch b.DorisType {
				case schema.DorisBigInt, schema.DorisInt, schema.DorisLargeInt:
					esType = "long"
				case schema.DorisDouble:
					esType = "double"
				case schema.DorisBoolean:
					esType = "boolean"
				}
			}
		}
		switch esType {
		case "long", "integer", "short", "byte", "unsigned_long", "double", "float", "half_float", "scaled_float", "date", "date_nanos", "boolean":
			return "NumericTermsAggregator"
		}
		if strings.EqualFold(tSpec.ExecutionHint, "map") || tSpec.Script != nil {
			return "MapStringTermsAggregator"
		}
		isMatchAll := req == nil || req.Query == nil || req.Query.MatchAll != nil
		if isTopLevel && strings.EqualFold(tSpec.CollectMode, "breadth_first") {
			return "StringTermsAggregatorFromFilters"
		}
		if isTopLevel && rewriteToFilterByFilter && isMatchAll && len(spec.SubAggs()) == 0 &&
			tSpec.ExecutionHint == "" && tSpec.Include == nil && tSpec.Exclude == nil &&
			(req != nil && req.Size != nil && *req.Size == 0) {
			return "StringTermsAggregatorFromFilters"
		}
		return "GlobalOrdinalsStringTermsAggregator"
	case spec.Filters != nil:
		totalF := len(spec.Filters.Filters) + len(spec.Filters.AnonymousFilters)
		if totalF == 1 {
			return "FilterByFilterAggregator"
		}
		if hasDocCountField && totalF > 1 {
			return "FiltersAggregator.Compatible"
		}
		return "FiltersAggregator"
	case spec.Cardinality != nil:
		if spec.Cardinality.Field != "" &&
			!strings.EqualFold(spec.Cardinality.ExecutionHint, "direct") &&
			!strings.EqualFold(spec.Cardinality.ExecutionHint, "segment_ordinals") {
			esT := ""
			if idxSchema != nil {
				b := idxSchema.ResolveField(spec.Cardinality.Field)
				esT = b.ESType
				if esT == "" && (b.DorisType == schema.DorisVarchar || b.DorisType == schema.DorisString) {
					esT = "keyword"
				}
			}
			if esT == "keyword" || esT == "constant_keyword" || esT == "wildcard" || esT == "ip" || strings.HasSuffix(spec.Cardinality.Field, ".keyword") {
				return "GlobalOrdCardinalityAggregator"
			}
		}
		return "CardinalityAggregator"
	case spec.RareTerms != nil:
		return "RareTermsAggregator"
	case spec.MultiTerms != nil:
		return "MultiTermsAggregator"
	case spec.Histogram != nil:
		return "NumericHistogramAggregator"
	case spec.VariableWidthHistogram != nil:
		return "VariableWidthHistogramAggregator"
	case spec.DateHistogram != nil:
		return "DateHistogramAggregator"
	case spec.AutoDateHistogram != nil:
		return "AutoDateHistogramAggregator.FromSingle"
	case spec.TimeSeries != nil:
		return "TimeSeriesAggregator"
	case spec.IPPrefix != nil:
		return "IpPrefixAggregator"
	case spec.IPRange != nil:
		return "BinaryRangeAggregator"
	case spec.DateRange != nil, spec.Range != nil:
		return "RangeAggregator"
	case spec.Composite != nil:
		return "CompositeAggregator"
	case spec.Filter != nil:
		return "FilterAggregator"
	case spec.Global != nil:
		return "GlobalAggregator"
	case spec.Missing != nil:
		return "MissingAggregator"
	case spec.Nested != nil:
		return "NestedAggregator"
	case spec.ReverseNested != nil:
		return "ReverseNestedAggregator"
	case spec.RandomSampler != nil:
		return "RandomSamplerAggregator"
	case spec.DiversifiedSampler != nil:
		return "DiversifiedSamplerAggregator"
	case spec.Sampler != nil:
		return "SamplerAggregator"
	case spec.Avg != nil:
		return "AvgAggregator"
	case spec.WeightedAvg != nil:
		return "WeightedAvgAggregator"
	case spec.Sum != nil:
		return "SumAggregator"
	case spec.Min != nil:
		return "MinAggregator"
	case spec.Max != nil:
		return "MaxAggregator"
	case spec.Stats != nil:
		return "StatsAggregator"
	case spec.ExtendedStats != nil:
		return "ExtendedStatsAggregator"
	case spec.ValueCount != nil:
		return "ValueCountAggregator"
	case spec.Percentiles != nil:
		return "TDigestPercentilesAggregator"
	case spec.PercentileRanks != nil:
		return "TDigestPercentileRanksAggregator"
	case spec.Boxplot != nil:
		return "BoxplotAggregator"
	case spec.MedianAbsoluteDeviation != nil:
		return "MedianAbsoluteDeviationAggregator"
	case spec.StringStats != nil:
		return "StringStatsAggregator"
	case spec.TopHits != nil:
		return "TopHitsAggregator"
	case spec.TopMetrics != nil:
		return "TopMetricsAggregator"
	case spec.ScriptedMetric != nil:
		return "ScriptedMetricAggregator"
	case spec.MatrixStats != nil:
		return "MatrixStatsAggregator"
	case spec.TTest != nil:
		return "TTestAggregator"
	default:
		return "Aggregator"
	}
}
