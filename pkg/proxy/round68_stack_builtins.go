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
	"fmt"
	"net/http"
	"strings"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func (s *Server) isSnapshotIndexWithDateTimestampR68(indexName string, idxSchema *schema.IndexSchema) bool {
	if s == nil || idxSchema == nil {
		return false
	}
	b := idxSchema.ResolveField("@timestamp")
	if b.ESType != "date" && b.ESType != "date_nanos" {
		return false
	}
	s.mu.RLock()
	cs := s.indexCustomSettings[indexName]
	isSnap := cs != nil && cs["store.type"] == "snapshot"
	s.mu.RUnlock()
	return isSnap
}

func (s *Server) anySnapshotTargetR68(targets []string) bool {
	if s == nil || len(targets) == 0 {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range targets {
		if cs := s.indexCustomSettings[t]; cs != nil && cs["store.type"] == "snapshot" {
			return true
		}
	}
	return false
}

func isDateFieldInSchemasR68(field string, schemasByIndex map[string]*schema.IndexSchema, primarySchema *schema.IndexSchema) bool {
	clean := strings.TrimSuffix(field, ".keyword")
	for _, sc := range schemasByIndex {
		if sc == nil {
			continue
		}
		b := sc.ResolveField(clean)
		if b.ESType == "date" || b.ESType == "date_nanos" {
			return true
		}
	}
	if primarySchema != nil {
		b := primarySchema.ResolveField(clean)
		if b.ESType == "date" || b.ESType == "date_nanos" {
			return true
		}
	}
	return false
}

func queryHasDateRangeOnMappedDateR68(q *esast.Query, schemasByIndex map[string]*schema.IndexSchema, primarySchema *schema.IndexSchema) bool {
	if q == nil {
		return false
	}
	for k := range q.Range {
		if isDateFieldInSchemasR68(k, schemasByIndex, primarySchema) {
			return true
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryHasDateRangeOnMappedDateR68(&q.Bool.Must[i], schemasByIndex, primarySchema) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryHasDateRangeOnMappedDateR68(&q.Bool.Filter[i], schemasByIndex, primarySchema) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryHasDateRangeOnMappedDateR68(&q.Bool.Should[i], schemasByIndex, primarySchema) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryHasDateRangeOnMappedDateR68(&q.Bool.MustNot[i], schemasByIndex, primarySchema) {
				return true
			}
		}
	}
	if q.ConstantScore != nil {
		if queryHasDateRangeOnMappedDateR68(&q.ConstantScore.Filter, schemasByIndex, primarySchema) {
			return true
		}
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		if queryHasDateRangeOnMappedDateR68(q.FunctionScore.Query, schemasByIndex, primarySchema) {
			return true
		}
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		if queryHasDateRangeOnMappedDateR68(q.ScriptScore.Query, schemasByIndex, primarySchema) {
			return true
		}
	}
	if q.Nested != nil {
		if queryHasDateRangeOnMappedDateR68(&q.Nested.Query, schemasByIndex, primarySchema) {
			return true
		}
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryHasDateRangeOnMappedDateR68(&q.DisMax.Queries[i], schemasByIndex, primarySchema) {
				return true
			}
		}
	}
	if q.Boosting != nil {
		if queryHasDateRangeOnMappedDateR68(&q.Boosting.Positive, schemasByIndex, primarySchema) {
			return true
		}
		if queryHasDateRangeOnMappedDateR68(&q.Boosting.Negative, schemasByIndex, primarySchema) {
			return true
		}
	}
	return false
}

func builtinStackILMPolicyR68(name string) (map[string]any, bool) {
	switch name {
	case "logs", "logs@lifecycle", "metrics", "metrics@lifecycle", "synthetics", "synthetics@lifecycle":
		return map[string]any{
			"version":       1,
			"modified_date": "2024-01-01T00:00:00.000Z",
			"policy": map[string]any{
				"_meta": map[string]any{
					"managed":     true,
					"description": "built-in ILM policy for " + name,
				},
				"phases": map[string]any{
					"hot": map[string]any{
						"min_age": "0ms",
						"actions": map[string]any{
							"rollover": map[string]any{
								"max_primary_shard_size": "50gb",
							},
						},
					},
				},
			},
		}, true
	default:
		return nil, false
	}
}

func builtinStackComponentTemplateR68(name string) (map[string]any, bool) {
	switch name {
	case "data-streams-mappings", "data-streams@mappings":
		return map[string]any{
			"template": map[string]any{
				"mappings": map[string]any{
					"properties": map[string]any{
						"@timestamp": map[string]any{"type": "date"},
						"data_stream": map[string]any{
							"properties": map[string]any{
								"type":      map[string]any{"type": "constant_keyword"},
								"dataset":   map[string]any{"type": "constant_keyword"},
								"namespace": map[string]any{"type": "constant_keyword"},
							},
						},
					},
				},
			},
			"version": 1,
			"_meta":   map[string]any{"managed": true},
		}, true
	case "logs-mappings", "logs@mappings":
		return map[string]any{
			"template": map[string]any{
				"mappings": map[string]any{
					"properties": map[string]any{
						"message": map[string]any{"type": "match_only_text"},
						"source":  map[string]any{"properties": map[string]any{"ip": map[string]any{"type": "ip"}}},
						"log":     map[string]any{"properties": map[string]any{"file": map[string]any{"properties": map[string]any{"path": map[string]any{"type": "keyword"}}}}},
					},
				},
			},
			"version": 1,
			"_meta":   map[string]any{"managed": true},
		}, true
	case "logs-settings", "logs@settings":
		return map[string]any{
			"template": map[string]any{
				"settings": map[string]any{
					"index": map[string]any{"lifecycle": map[string]any{"name": "logs"}},
				},
			},
			"version": 1,
			"_meta":   map[string]any{"managed": true},
		}, true
	case "metrics-mappings", "metrics@mappings", "synthetics-mappings", "synthetics@mappings":
		return map[string]any{
			"template": map[string]any{
				"mappings": map[string]any{
					"properties": map[string]any{
						"source": map[string]any{"properties": map[string]any{"ip": map[string]any{"type": "ip"}}},
					},
				},
			},
			"version": 1,
			"_meta":   map[string]any{"managed": true},
		}, true
	case "metrics-settings", "metrics@settings":
		return map[string]any{
			"template": map[string]any{
				"settings": map[string]any{
					"index": map[string]any{"lifecycle": map[string]any{"name": "metrics"}},
				},
			},
			"version": 1,
			"_meta":   map[string]any{"managed": true},
		}, true
	case "metrics-tsdb-settings", "metrics@tsdb-settings":
		return map[string]any{
			"template": map[string]any{
				"settings": map[string]any{
					"index": map[string]any{"mode": "time_series"},
				},
			},
			"version": 1,
			"_meta":   map[string]any{"managed": true},
		}, true
	case "synthetics-settings", "synthetics@settings":
		return map[string]any{
			"template": map[string]any{
				"settings": map[string]any{
					"index": map[string]any{"lifecycle": map[string]any{"name": "synthetics"}},
				},
			},
			"version": 1,
			"_meta":   map[string]any{"managed": true},
		}, true
	default:
		return nil, false
	}
}

func builtinStackIndexTemplateR68(name string) (esast.IndexTemplateRequest, map[string]any, bool) {
	prio := 100
	switch name {
	case "logs":
		return esast.IndexTemplateRequest{
			IndexPatterns: []string{"logs-*-*"},
			DataStream:    map[string]any{},
			Priority:      &prio,
			ComposedOf:    []string{"logs-mappings", "data-streams-mappings", "logs-settings"},
			Template: &esast.IndexCreateRequest{
				Settings: map[string]any{"index.lifecycle.name": "logs"},
			},
		}, nil, true
	case "metrics":
		return esast.IndexTemplateRequest{
			IndexPatterns: []string{"metrics-*-*"},
			DataStream:    map[string]any{},
			Priority:      &prio,
			ComposedOf:    []string{"metrics-mappings", "data-streams-mappings", "metrics-settings"},
			Template: &esast.IndexCreateRequest{
				Settings: map[string]any{"index.lifecycle.name": "metrics"},
			},
		}, nil, true
	case "synthetics":
		return esast.IndexTemplateRequest{
			IndexPatterns: []string{"synthetics-*-*"},
			DataStream:    map[string]any{},
			Priority:      &prio,
			ComposedOf:    []string{"synthetics-mappings", "data-streams-mappings", "synthetics-settings"},
			Template: &esast.IndexCreateRequest{
				Settings: map[string]any{"index.lifecycle.name": "synthetics"},
			},
		}, nil, true
	case ".kibana-reporting":
		return esast.IndexTemplateRequest{
			IndexPatterns: []string{".kibana-reporting-*"},
			DataStream:    map[string]any{"hidden": true},
			Priority:      &prio,
			Template: &esast.IndexCreateRequest{
				Mappings: &esast.MappingSpec{
					Properties: map[string]esast.FieldProperty{
						"@timestamp": {Type: "date"},
						"meta": {
							Properties: map[string]esast.FieldProperty{
								"objectType": {Type: "text"},
								"layout":     {Type: "text"},
							},
						},
					},
				},
			},
		}, map[string]any{"enabled": true}, true
	default:
		return esast.IndexTemplateRequest{}, nil, false
	}
}

func splitStackDataStreamTripletR68(target string) (dsType, dataset, namespace string, ok bool) {
	for _, prefix := range []string{"logs-", "metrics-", "synthetics-"} {
		if !strings.HasPrefix(target, prefix) {
			continue
		}
		rest := strings.TrimPrefix(target, prefix)
		dashIdx := strings.IndexByte(rest, '-')
		if dashIdx <= 0 || dashIdx >= len(rest)-1 {
			return "", "", "", false
		}
		return strings.TrimSuffix(prefix, "-"), rest[:dashIdx], rest[dashIdx+1:], true
	}
	return "", "", "", false
}

func builtinStackDataStreamTemplateForTargetR68(target string) (string, esast.IndexTemplateRequest, map[string]any, bool) {
	if dsType, dataset, namespace, ok := splitStackDataStreamTripletR68(target); ok {
		prio := 100
		props := map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"data_stream": {
				Properties: map[string]esast.FieldProperty{
					"type":      {Type: "constant_keyword", Value: dsType},
					"dataset":   {Type: "constant_keyword", Value: dataset},
					"namespace": {Type: "constant_keyword", Value: namespace},
				},
			},
			"source": {
				Properties: map[string]esast.FieldProperty{
					"ip": {Type: "ip"},
				},
			},
		}
		var dynTemplates []map[string]any
		switch dsType {
		case "logs":
			props["message"] = esast.FieldProperty{Type: "match_only_text"}
			props["log"] = esast.FieldProperty{
				Properties: map[string]esast.FieldProperty{
					"file": {
						Properties: map[string]esast.FieldProperty{
							"path": {Type: "keyword"},
						},
					},
				},
			}
		case "metrics":
			idxFalse := false
			dynTemplates = []map[string]any{
				{
					"metrics_long_unindexed": map[string]any{
						"match_mapping_type": "long",
						"mapping":            map[string]any{"type": "long", "index": idxFalse},
					},
				},
				{
					"metrics_double_unindexed": map[string]any{
						"match_mapping_type": "double",
						"mapping":            map[string]any{"type": "float", "index": idxFalse},
					},
				},
			}
		}
		return dsType, esast.IndexTemplateRequest{
			IndexPatterns: []string{dsType + "-*-*"},
			DataStream:    map[string]any{},
			Priority:      &prio,
			Template: &esast.IndexCreateRequest{
				Settings: map[string]any{"index.lifecycle.name": dsType},
				Mappings: &esast.MappingSpec{
					Properties:       props,
					DynamicTemplates: dynTemplates,
				},
			},
		}, nil, true
	}
	if strings.HasPrefix(target, ".kibana-reporting-") && len(target) > len(".kibana-reporting-") {
		tpl, lc, ok := builtinStackIndexTemplateR68(".kibana-reporting")
		return ".kibana-reporting", tpl, lc, ok
	}
	return "", esast.IndexTemplateRequest{}, nil, false
}

func validateBuiltinStackDataStreamTypeR68(target string, rawDoc []byte) (int, string, string) {
	expectedType, _, _, ok := splitStackDataStreamTripletR68(strings.TrimSpace(target))
	if !ok || len(rawDoc) == 0 {
		return 0, "", ""
	}
	var doc map[string]any
	if err := json.Unmarshal(rawDoc, &doc); err != nil || doc == nil {
		return 0, "", ""
	}
	var gotType string
	if dsMap, okM := doc["data_stream"].(map[string]any); okM && dsMap != nil {
		if tStr, okS := dsMap["type"].(string); okS {
			gotType = strings.TrimSpace(tStr)
		}
	}
	if gotType == "" {
		if tStr, okS := doc["data_stream.type"].(string); okS {
			gotType = strings.TrimSpace(tStr)
		}
	}
	if gotType != "" && gotType != expectedType {
		return http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("document field [data_stream.type] with value [%s] does not match expected constant_keyword value [%s] for data stream [%s]", gotType, expectedType, target)
	}
	return 0, "", ""
}
