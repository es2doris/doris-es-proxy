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
	"encoding/json"
	"sort"
	"strings"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

type apmTemplateSpecR69 struct {
	name            string
	indexPatterns   []string
	matchPrefix     string
	matchGlob       string
	defaultPipeline string
	customComps     []string
	kind            string // traces | logs_app | logs_error | metrics_app | metrics_internal | metrics_agg
}

func apmTemplateSpecsR69() []apmTemplateSpecR69 {
	specs := []apmTemplateSpecR69{
		{
			name:            "traces-apm.rum@template",
			indexPatterns:   []string{"traces-apm.rum-*"},
			matchPrefix:     "traces-apm.rum-",
			defaultPipeline: "traces-apm.rum@pipeline",
			customComps:     []string{"traces@custom", "traces-apm.rum@custom"},
			kind:            "traces",
		},
		{
			name:            "traces-apm.sampled@template",
			indexPatterns:   []string{"traces-apm.sampled-*"},
			matchPrefix:     "traces-apm.sampled-",
			defaultPipeline: "traces-apm.sampled@pipeline",
			customComps:     []string{"traces@custom", "traces-apm.sampled@custom"},
			kind:            "traces",
		},
		{
			name:            "traces-apm@template",
			indexPatterns:   []string{"traces-apm-*"},
			matchPrefix:     "traces-apm-",
			defaultPipeline: "traces-apm@pipeline",
			customComps:     []string{"traces@custom", "traces-apm@custom"},
			kind:            "traces",
		},
		{
			name:            "logs-apm.app@template",
			indexPatterns:   []string{"logs-apm.app.*-*"},
			matchGlob:       "logs-apm.app.*-*",
			defaultPipeline: "logs-apm.app@pipeline",
			customComps:     []string{"logs@custom", "logs-apm.app@custom"},
			kind:            "logs_app",
		},
		{
			name:            "logs-apm.error@template",
			indexPatterns:   []string{"logs-apm.error-*"},
			matchPrefix:     "logs-apm.error-",
			defaultPipeline: "logs-apm.error@pipeline",
			customComps:     []string{"logs@custom", "logs-apm.error@custom"},
			kind:            "logs_error",
		},
		{
			name:            "metrics-apm.app@template",
			indexPatterns:   []string{"metrics-apm.app.*-*"},
			matchGlob:       "metrics-apm.app.*-*",
			defaultPipeline: "metrics-apm.app@pipeline",
			customComps:     []string{"metrics@custom", "metrics-apm.app@custom"},
			kind:            "metrics_app",
		},
		{
			name:            "metrics-apm.internal@template",
			indexPatterns:   []string{"metrics-apm.internal-*"},
			matchPrefix:     "metrics-apm.internal-",
			defaultPipeline: "metrics-apm.internal@pipeline",
			customComps:     []string{"metrics@custom", "metrics-apm.internal@custom"},
			kind:            "metrics_internal",
		},
	}
	for _, metricKind := range []string{
		"service_destination",
		"service_summary",
		"service_transaction",
		"transaction",
	} {
		for _, interval := range []string{"1m", "10m", "60m"} {
			dsPrefix := "metrics-apm." + metricKind + "." + interval + "-"
			specs = append(specs, apmTemplateSpecR69{
				name:            "metrics-apm." + metricKind + "." + interval + "@template",
				indexPatterns:   []string{dsPrefix + "*"},
				matchPrefix:     dsPrefix,
				defaultPipeline: "metrics-apm." + metricKind + "@pipeline",
				customComps:     []string{"metrics@custom", "metrics-apm." + metricKind + "@custom"},
				kind:            "metrics_agg",
			})
		}
	}
	return specs
}

func buildAPMMappingForSpecR69(spec apmTemplateSpecR69) *esast.MappingSpec {
	fFalse := false
	baseProps := map[string]esast.FieldProperty{
		"@timestamp": {Type: "date"},
		"data_stream": {
			Properties: map[string]esast.FieldProperty{
				"type":      {Type: "constant_keyword"},
				"dataset":   {Type: "constant_keyword"},
				"namespace": {Type: "constant_keyword"},
			},
		},
		"numeric_labels": {Type: "object"},
	}
	numericLabelsDT := map[string]any{
		"numeric_labels": map[string]any{
			"path_match": "numeric_labels.*",
			"mapping":    map[string]any{"type": "double"},
		},
	}

	switch spec.kind {
	case "traces":
		baseProps["processor"] = esast.FieldProperty{
			Properties: map[string]esast.FieldProperty{
				"event": {Type: "keyword"},
			},
		}
		baseProps["event"] = esast.FieldProperty{
			Properties: map[string]esast.FieldProperty{
				"duration":      {Type: "long"},
				"outcome":       {Type: "keyword"},
				"success_count": {Type: "long"},
			},
		}
		baseProps["span"] = esast.FieldProperty{
			Properties: map[string]esast.FieldProperty{
				"duration":   {Properties: map[string]esast.FieldProperty{"us": {Type: "long"}}},
				"stacktrace": {Type: "object", Enabled: &fFalse},
			},
		}
		baseProps["transaction"] = esast.FieldProperty{
			Properties: map[string]esast.FieldProperty{
				"duration": {Properties: map[string]esast.FieldProperty{"us": {Type: "long"}}},
				"type":     {Type: "keyword"},
				"custom":   {Type: "object", Enabled: &fFalse},
			},
		}
		baseProps["http"] = esast.FieldProperty{
			Properties: map[string]esast.FieldProperty{
				"request": {
					Properties: map[string]esast.FieldProperty{
						"headers": {Type: "flattened"},
						"body":    {Type: "object", Enabled: &fFalse},
						"cookies": {Type: "object", Enabled: &fFalse},
						"env":     {Type: "object", Enabled: &fFalse},
					},
				},
				"response": {
					Properties: map[string]esast.FieldProperty{
						"headers": {Type: "flattened"},
					},
				},
			},
		}
		return &esast.MappingSpec{
			Properties:       baseProps,
			DynamicTemplates: []map[string]any{numericLabelsDT},
		}

	case "logs_error":
		baseProps["error"] = esast.FieldProperty{
			Properties: map[string]esast.FieldProperty{
				"grouping_name": {Type: "keyword"},
				"custom":        {Type: "object", Enabled: &fFalse},
				"log": {
					Properties: map[string]esast.FieldProperty{
						"message":    {Type: "keyword"},
						"stacktrace": {Type: "object", Enabled: &fFalse},
					},
				},
				"exception": {
					Properties: map[string]esast.FieldProperty{
						"message":    {Type: "keyword"},
						"stacktrace": {Type: "object", Enabled: &fFalse},
						"attributes": {Type: "object", Enabled: &fFalse},
					},
				},
			},
		}
		baseProps["http"] = esast.FieldProperty{
			Properties: map[string]esast.FieldProperty{
				"request": {
					Properties: map[string]esast.FieldProperty{
						"headers": {Type: "flattened"},
						"body":    {Type: "object", Enabled: &fFalse},
						"cookies": {Type: "object", Enabled: &fFalse},
					},
				},
				"response": {
					Properties: map[string]esast.FieldProperty{
						"headers": {Type: "flattened"},
					},
				},
			},
		}
		return &esast.MappingSpec{
			Properties:       baseProps,
			DynamicTemplates: []map[string]any{numericLabelsDT},
		}

	case "logs_app":
		baseProps["message"] = esast.FieldProperty{Type: "match_only_text"}
		return &esast.MappingSpec{
			Properties:       baseProps,
			DynamicTemplates: []map[string]any{numericLabelsDT},
		}

	case "metrics_app":
		idxFalse := false
		baseProps["metricset"] = esast.FieldProperty{
			Properties: map[string]esast.FieldProperty{
				"name":    {Type: "keyword"},
				"samples": {Type: "object", Enabled: &fFalse},
			},
		}
		return &esast.MappingSpec{
			Properties: baseProps,
			DynamicTemplates: []map[string]any{
				{
					"double": map[string]any{
						"match_mapping_type": "double",
						"mapping":            map[string]any{"type": "double", "index": idxFalse},
					},
				},
				{
					"summary": map[string]any{
						"match_mapping_type": "object",
						"mapping": map[string]any{
							"type":           "aggregate_metric_double",
							"metrics":        []string{"sum", "value_count"},
							"default_metric": "value_count",
						},
					},
				},
				{
					"histogram": map[string]any{
						"match_mapping_type": "object",
						"mapping":            map[string]any{"type": "histogram"},
					},
				},
			},
		}

	default:
		baseProps["metricset"] = esast.FieldProperty{
			Properties: map[string]esast.FieldProperty{
				"name":     {Type: "keyword"},
				"interval": {Type: "keyword"},
			},
		}
		return &esast.MappingSpec{
			Properties: baseProps,
		}
	}
}

func buildAPMIndexTemplateFromSpecR69(spec apmTemplateSpecR69) esast.IndexTemplateRequest {
	prio := 200
	return esast.IndexTemplateRequest{
		IndexPatterns: append([]string(nil), spec.indexPatterns...),
		DataStream:    map[string]any{},
		Priority:      &prio,
		ComposedOf:    append([]string(nil), spec.customComps...),
		Template: &esast.IndexCreateRequest{
			Settings: map[string]any{
				"index.default_pipeline":                                 spec.defaultPipeline,
				"index.mapping.ignore_malformed":                         true,
				"index.mapping.total_fields.ignore_dynamic_beyond_limit": true,
			},
			Mappings: buildAPMMappingForSpecR69(spec),
		},
		Meta: map[string]any{"managed": true},
	}
}

func builtinAPMIndexTemplatesR69() map[string]esast.IndexTemplateRequest {
	specs := apmTemplateSpecsR69()
	out := make(map[string]esast.IndexTemplateRequest, len(specs))
	for _, sp := range specs {
		out[sp.name] = buildAPMIndexTemplateFromSpecR69(sp)
	}
	return out
}

func builtinAPMIndexTemplateR69(name string) (esast.IndexTemplateRequest, bool) {
	for _, sp := range apmTemplateSpecsR69() {
		if sp.name == name {
			return buildAPMIndexTemplateFromSpecR69(sp), true
		}
	}
	return esast.IndexTemplateRequest{}, false
}

func matchAPMTemplateSpecR69(target string) (apmTemplateSpecR69, bool) {
	for _, sp := range apmTemplateSpecsR69() {
		if sp.matchPrefix != "" && strings.HasPrefix(target, sp.matchPrefix) && len(target) > len(sp.matchPrefix) {
			return sp, true
		}
		if sp.matchGlob != "" && matchesTemplateIndexPatterns(target, []string{sp.matchGlob}) {
			return sp, true
		}
	}
	return apmTemplateSpecR69{}, false
}

func splitAnyDataStreamTripletR69(target string) (dsType, dataset, namespace string, ok bool) {
	if dsType, dataset, namespace, okS := splitStackDataStreamTripletR68(target); okS {
		return dsType, dataset, namespace, true
	}
	if strings.HasPrefix(target, "traces-") {
		rest := strings.TrimPrefix(target, "traces-")
		dashIdx := strings.IndexByte(rest, '-')
		if dashIdx > 0 && dashIdx < len(rest)-1 {
			return "traces", rest[:dashIdx], rest[dashIdx+1:], true
		}
	}
	return "", "", "", false
}

func builtinAPMDataStreamTemplateForTargetLockedR69(s *Server, target string) (string, esast.IndexTemplateRequest, map[string]any, bool) {
	spec, matched := matchAPMTemplateSpecR69(target)
	if !matched {
		return "", esast.IndexTemplateRequest{}, nil, false
	}
	tpl := buildAPMIndexTemplateFromSpecR69(spec)
	if s != nil && len(s.componentTemplates) > 0 && tpl.Template != nil {
		for _, compName := range spec.customComps {
			compRaw, exists := s.componentTemplates[compName]
			if !exists || len(compRaw) == 0 {
				continue
			}
			rawBytes, err := json.Marshal(compRaw)
			if err != nil {
				continue
			}
			var compTpl esast.IndexTemplateRequest
			if err := json.Unmarshal(rawBytes, &compTpl); err != nil {
				continue
			}
			if cm := compTpl.EffectiveMappings(); cm != nil {
				tpl.Template.Mappings = schema.MergeMappingSpecs(tpl.Template.Mappings, cm)
			}
			if cs := extractCustomIndexSettings(compTpl.EffectiveSettings()); len(cs) > 0 {
				if tpl.Template.Settings == nil {
					tpl.Template.Settings = make(map[string]any, len(cs))
				}
				for k, v := range cs {
					tpl.Template.Settings["index."+k] = v
				}
			}
		}
	}
	if dsType, dataset, namespace, okT := splitAnyDataStreamTripletR69(target); okT && tpl.Template != nil && tpl.Template.Mappings != nil {
		if tpl.Template.Mappings.Properties == nil {
			tpl.Template.Mappings.Properties = make(map[string]esast.FieldProperty)
		}
		tpl.Template.Mappings.Properties["data_stream"] = esast.FieldProperty{
			Properties: map[string]esast.FieldProperty{
				"type":      {Type: "constant_keyword", Value: dsType},
				"dataset":   {Type: "constant_keyword", Value: dataset},
				"namespace": {Type: "constant_keyword", Value: namespace},
			},
		}
	}
	return spec.name, tpl, nil, true
}

func builtinAPMDataStreamTemplateForTargetR69(s *Server, target string) (string, esast.IndexTemplateRequest, map[string]any, bool) {
	if s != nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
	}
	return builtinAPMDataStreamTemplateForTargetLockedR69(s, target)
}

func matchingBuiltinAPMOrStackTemplateR69(s *Server, target string) (string, esast.IndexTemplateRequest, map[string]any, bool) {
	if name, tpl, lc, ok := builtinAPMDataStreamTemplateForTargetR69(s, target); ok {
		return name, tpl, lc, true
	}
	return builtinStackDataStreamTemplateForTargetR68(target)
}

func matchingBuiltinAPMOrStackTemplateLockedR69(s *Server, target string) (string, esast.IndexTemplateRequest, map[string]any, bool) {
	if name, tpl, lc, ok := builtinAPMDataStreamTemplateForTargetLockedR69(s, target); ok {
		return name, tpl, lc, true
	}
	return builtinStackDataStreamTemplateForTargetR68(target)
}

func makeAPMIgnoreMissingPipelineProcR69(name string, cond string) map[string]any {
	spec := map[string]any{
		"name":                    name,
		"ignore_missing_pipeline": true,
	}
	if cond != "" {
		spec["if"] = cond
	}
	return map[string]any{"pipeline": spec}
}

func builtinAPMIngestPipelineR69(id string) (map[string]any, bool) {
	switch id {
	case "traces-apm@pipeline", "traces-apm.rum@pipeline", "traces-apm.sampled@pipeline":
		customDS := strings.TrimSuffix(id, "@pipeline") + "@custom"
		scriptSrc := `
if (ctx.processor == null) { ctx.processor = [:]; }
if (ctx.processor.event == null) {
  if (ctx.transaction != null && ctx.transaction.type != null) {
    ctx.processor.event = 'transaction';
  } else {
    ctx.processor.event = 'span';
  }
}
long us = 0L;
boolean hadDur = false;
if (ctx.event != null && ctx.event.duration != null) {
  us = ((Number) ctx.event.duration).longValue() / 1000L;
  hadDur = true;
}
if (ctx.processor.event == 'transaction') {
  if (ctx.transaction == null) { ctx.transaction = [:]; }
  if (ctx.transaction.duration == null) { ctx.transaction.duration = [:]; }
  if (ctx.transaction.duration.us == null) {
    ctx.transaction.duration.us = us;
  }
} else {
  if (ctx.span == null) { ctx.span = [:]; }
  if (ctx.span.duration == null) { ctx.span.duration = [:]; }
  if (ctx.span.duration.us == null) {
    ctx.span.duration.us = us;
  }
}
if (ctx.event != null) {
  if (hadDur) {
    ctx.event.remove('duration');
  }
  if (ctx.event.outcome == 'success') {
    ctx.event.success_count = 1;
  } else if (ctx.event.outcome == 'failure') {
    ctx.event.success_count = 0;
  }
  if (ctx.event.isEmpty()) {
    ctx.remove('event');
  }
}
`
		return map[string]any{
			"description": "APM traces built-in pipeline",
			"processors": []any{
				map[string]any{"script": map[string]any{"lang": "painless", "source": scriptSrc}},
				makeAPMIgnoreMissingPipelineProcR69("global@custom", ""),
				makeAPMIgnoreMissingPipelineProcR69("traces@custom", ""),
				makeAPMIgnoreMissingPipelineProcR69(customDS, ""),
			},
		}, true

	case "logs-apm.error@pipeline":
		scriptSrc := `
if (ctx.error != null && ctx.error.grouping_name == null) {
  String gn = null;
  if (ctx.error.log != null && ctx.error.log.message != null && ctx.error.log.message != '') {
    gn = ctx.error.log.message;
  } else if (ctx.error.exception != null && ctx.error.exception.size() > 0 && ctx.error.exception[0] != null && ctx.error.exception[0].message != null && ctx.error.exception[0].message != '') {
    gn = ctx.error.exception[0].message;
  }
  if (gn != null) {
    ctx.error.grouping_name = gn;
  }
}
`
		return map[string]any{
			"description": "APM error logs built-in pipeline",
			"processors": []any{
				map[string]any{"script": map[string]any{"lang": "painless", "source": scriptSrc}},
				makeAPMIgnoreMissingPipelineProcR69("global@custom", ""),
				makeAPMIgnoreMissingPipelineProcR69("logs@custom", ""),
				makeAPMIgnoreMissingPipelineProcR69("logs-apm.error@custom", ""),
			},
		}, true

	case "logs-apm.app@pipeline":
		return map[string]any{
			"description": "APM application logs built-in pipeline",
			"processors": []any{
				makeAPMIgnoreMissingPipelineProcR69("global@custom", ""),
				makeAPMIgnoreMissingPipelineProcR69("logs@custom", ""),
				makeAPMIgnoreMissingPipelineProcR69("logs-apm.app@custom", ""),
			},
		}, true

	case "metrics-apm.app@pipeline":
		scriptSrc := `
if (ctx.metricset != null && ctx.metricset.samples != null) {
  if (ctx._dynamic_templates == null) {
    ctx._dynamic_templates = [:];
  }
  for (s in ctx.metricset.samples) {
    if (s != null && s.name != null) {
      String mName = s.name;
      String mType = s.type;
      if (mType == 'summary') {
        ctx.put(mName, ['value_count': s.value_count, 'sum': s.sum]);
        ctx._dynamic_templates.put(mName, 'summary');
      } else if (mType == 'histogram') {
        ctx.put(mName, ['counts': s.counts, 'values': s.values]);
        ctx._dynamic_templates.put(mName, 'histogram');
      } else {
        ctx.put(mName, s.value);
        ctx._dynamic_templates.put(mName, 'double');
      }
    }
  }
}
`
		return map[string]any{
			"description": "APM app metrics built-in pipeline",
			"processors": []any{
				map[string]any{"script": map[string]any{"lang": "painless", "source": scriptSrc}},
				makeAPMIgnoreMissingPipelineProcR69("global@custom", ""),
				makeAPMIgnoreMissingPipelineProcR69("metrics@custom", ""),
				makeAPMIgnoreMissingPipelineProcR69("metrics-apm.app@custom", ""),
			},
		}, true

	case "metrics-apm.internal@pipeline":
		scriptSrc := `
if (ctx.data_stream == null) { ctx.data_stream = [:]; }
if (ctx.containsKey('data_stream.type')) {
  if (ctx.data_stream.type == null) { ctx.data_stream.type = ctx.get('data_stream.type'); }
  ctx.remove('data_stream.type');
}
if (ctx.containsKey('data_stream.dataset')) {
  if (ctx.data_stream.dataset == null) { ctx.data_stream.dataset = ctx.get('data_stream.dataset'); }
  ctx.remove('data_stream.dataset');
}
if (ctx.containsKey('data_stream.namespace')) {
  if (ctx.data_stream.namespace == null) { ctx.data_stream.namespace = ctx.get('data_stream.namespace'); }
  ctx.remove('data_stream.namespace');
}
if (ctx.metricset != null && (ctx.metricset.name == 'transaction' || ctx.metricset.name == 'service_destination' || ctx.metricset.name == 'service_summary' || ctx.metricset.name == 'service_transaction')) {
  if (ctx.metricset.interval == null) {
    ctx.metricset.interval = '1m';
  }
  ctx.data_stream.dataset = 'apm.' + ctx.metricset.name + '.' + ctx.metricset.interval;
}
`
		rerouteCond := "ctx.metricset != null && (ctx.metricset.name == 'transaction' || ctx.metricset.name == 'service_destination' || ctx.metricset.name == 'service_summary' || ctx.metricset.name == 'service_transaction')"
		customCond := "ctx.metricset == null || (ctx.metricset.name != 'transaction' && ctx.metricset.name != 'service_destination' && ctx.metricset.name != 'service_summary' && ctx.metricset.name != 'service_transaction')"
		return map[string]any{
			"description": "APM internal metrics built-in pipeline",
			"processors": []any{
				map[string]any{"script": map[string]any{"lang": "painless", "source": scriptSrc}},
				map[string]any{
					"reroute": map[string]any{
						"if":          rerouteCond,
						"destination": "metrics-apm.{{metricset.name}}.{{metricset.interval}}-{{data_stream.namespace}}",
					},
				},
				makeAPMIgnoreMissingPipelineProcR69("global@custom", customCond),
				makeAPMIgnoreMissingPipelineProcR69("metrics@custom", customCond),
				makeAPMIgnoreMissingPipelineProcR69("metrics-apm.internal@custom", customCond),
			},
		}, true

	case "metrics-apm.service_destination@pipeline",
		"metrics-apm.service_summary@pipeline",
		"metrics-apm.service_transaction@pipeline",
		"metrics-apm.transaction@pipeline":
		customComp := strings.TrimSuffix(id, "@pipeline") + "@custom"
		return map[string]any{
			"description": "APM metrics built-in pipeline",
			"processors": []any{
				makeAPMIgnoreMissingPipelineProcR69("global@custom", ""),
				makeAPMIgnoreMissingPipelineProcR69("metrics@custom", ""),
				makeAPMIgnoreMissingPipelineProcR69(customComp, ""),
			},
		}, true
	}
	return nil, false
}

func appendMatchingBuiltinAPMTemplatesR69(pattern string, store map[string]esast.IndexTemplateRequest, extra map[string]esast.IndexTemplateRequest, names []string) []string {
	if !strings.Contains(strings.ToLower(pattern), "apm") {
		return names
	}
	allAPM := builtinAPMIndexTemplatesR69()
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		seen[n] = true
	}
	apmNames := make([]string, 0, len(allAPM))
	for k := range allAPM {
		apmNames = append(apmNames, k)
	}
	sort.Strings(apmNames)
	for _, k := range apmNames {
		if _, inStore := store[k]; inStore || seen[k] {
			continue
		}
		if matchMultiWildcardWithExclusions(pattern, k) {
			extra[k] = allAPM[k]
			names = append(names, k)
			seen[k] = true
		}
	}
	return names
}
