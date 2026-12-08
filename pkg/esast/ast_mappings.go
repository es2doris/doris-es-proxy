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

package esast

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type SourceFilter struct {
	Fetch    bool     `json:"-"`
	Disabled bool     `json:"-"`
	Includes []string `json:"includes,omitempty"`
	Excludes []string `json:"excludes,omitempty"`
}

func (sf SourceFilter) MarshalJSON() ([]byte, error) {
	if sf.Disabled {
		return []byte("false"), nil
	}
	if len(sf.Includes) == 0 && len(sf.Excludes) == 0 {
		return []byte("true"), nil
	}
	return json.Marshal(struct {
		Includes []string `json:"includes,omitempty"`
		Excludes []string `json:"excludes,omitempty"`
	}{
		Includes: sf.Includes,
		Excludes: sf.Excludes,
	})
}

func parseStrictSourceStringSlice(v any, field string) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	switch val := v.(type) {
	case string:
		return []string{val}, nil
	case []string:
		return val, nil
	case []any:
		out := make([]string, 0, len(val))
		for _, el := range val {
			s, ok := el.(string)
			if !ok {
				return nil, fmt.Errorf("parsing_exception: [_source] [%s] array elements must be strings", field)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("parsing_exception: [_source] [%s] expected string or array of strings, got %T", field, v)
	}
}

func (sf *SourceFilter) UnmarshalJSON(data []byte) error {
	sf.Fetch = true
	sf.Disabled = false
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if bytes.Equal(trimmed, []byte("false")) {
		sf.Fetch = false
		sf.Disabled = true
		return nil
	}
	if bytes.Equal(trimmed, []byte("true")) {
		return nil
	}
	if trimmed[0] == '"' {
		var single string
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return err
		}
		sf.Includes = []string{single}
		return nil
	}
	if trimmed[0] == '[' {
		var rawArr []any
		if err := json.Unmarshal(trimmed, &rawArr); err != nil {
			return fmt.Errorf("parsing_exception: [_source] invalid array: %w", err)
		}
		out := make([]string, 0, len(rawArr))
		for _, el := range rawArr {
			s, ok := el.(string)
			if !ok {
				return fmt.Errorf("parsing_exception: [_source] array elements must be strings")
			}
			out = append(out, s)
		}
		sf.Includes = out
		return nil
	}
	if trimmed[0] == '{' {
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMap); err != nil {
			return err
		}
		for k := range rawMap {
			switch k {
			case "includes", "excludes", "include", "exclude":
			default:
				return fmt.Errorf("parsing_exception: [_source] unknown field [%s]", k)
			}
		}
		var obj struct {
			Includes any `json:"includes"`
			Excludes any `json:"excludes"`
			Include  any `json:"include"`
			Exclude  any `json:"exclude"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return err
		}
		inc1, err := parseStrictSourceStringSlice(obj.Includes, "includes")
		if err != nil {
			return err
		}
		inc2, err := parseStrictSourceStringSlice(obj.Include, "include")
		if err != nil {
			return err
		}
		exc1, err := parseStrictSourceStringSlice(obj.Excludes, "excludes")
		if err != nil {
			return err
		}
		exc2, err := parseStrictSourceStringSlice(obj.Exclude, "exclude")
		if err != nil {
			return err
		}
		sf.Includes = append(inc1, inc2...)
		sf.Excludes = append(exc1, exc2...)
		return nil
	}
	return fmt.Errorf("parsing_exception: [_source] must be a boolean, string, array of strings, or object")
}

// IndexCreateRequest models `PUT /<index>` with `settings`, `mappings`, and `aliases`.
type IndexCreateRequest struct {
	Settings map[string]any            `json:"settings,omitempty"`
	Mappings *MappingSpec              `json:"mappings,omitempty"`
	Aliases  map[string]map[string]any `json:"aliases,omitempty"`
}

// LegacyTemplateSpec is an alias for IndexTemplateRequest supporting legacy PUT /_template/<name>.
type LegacyTemplateSpec = IndexTemplateRequest

// IndexTemplateRequest models `PUT /_index_template/<name>` and `PUT /_template/<name>`.
type IndexTemplateRequest struct {
	IndexPatterns   []string                  `json:"index_patterns,omitempty"`
	Patterns        []string                  `json:"patterns,omitempty"`
	Priority        *int                      `json:"priority,omitempty"`
	Order           *int                      `json:"order,omitempty"`
	Version         *int                      `json:"version,omitempty"`
	ComposedOf      []string                  `json:"composed_of,omitempty"`
	Template        *IndexCreateRequest       `json:"template,omitempty"`
	Mappings        *MappingSpec              `json:"mappings,omitempty"`
	Settings        map[string]any            `json:"settings,omitempty"`
	Aliases         map[string]map[string]any `json:"aliases,omitempty"`
	Meta            map[string]any            `json:"_meta,omitempty"`
	DataStream      map[string]any            `json:"data_stream,omitempty"`
	AllowAutoCreate *bool                     `json:"allow_auto_create,omitempty"`
	Legacy          bool                      `json:"-"`
}

func (t *IndexTemplateRequest) UnmarshalJSON(data []byte) error {
	return unmarshalIndexTemplateRequest(t, data)
}

func (t *IndexTemplateRequest) EffectivePatterns() []string {
	if len(t.IndexPatterns) > 0 {
		return t.IndexPatterns
	}
	return t.Patterns
}

func (t IndexTemplateRequest) EffectivePriority() int {
	if t.Priority != nil {
		return *t.Priority
	}
	if t.Order != nil {
		return *t.Order
	}
	return 0
}

func (t *IndexTemplateRequest) EffectiveMappings() *MappingSpec {
	if t.Template != nil && t.Template.Mappings != nil {
		return t.Template.Mappings
	}
	return t.Mappings
}

func (t *IndexTemplateRequest) EffectiveSettings() map[string]any {
	if t.Template != nil && len(t.Template.Settings) > 0 {
		return t.Template.Settings
	}
	return t.Settings
}

func (t *IndexTemplateRequest) EffectiveAliases() map[string]map[string]any {
	if t.Template != nil && len(t.Template.Aliases) > 0 {
		return t.Template.Aliases
	}
	return t.Aliases
}

// RoutingMetaSpec models the `_routing` block in an Elasticsearch mapping.
type RoutingMetaSpec struct {
	Required bool `json:"required,omitempty"`
}

// MappingSpec models an Elasticsearch `_mapping` payload.
type MappingSpec struct {
	Dynamic             any                      `json:"dynamic,omitempty"`
	Enabled             *bool                    `json:"enabled,omitempty"`
	Subobjects          *bool                    `json:"subobjects,omitempty"`
	Routing             *RoutingMetaSpec         `json:"_routing,omitempty"`
	Size                map[string]any           `json:"_size,omitempty"`
	Meta                map[string]any           `json:"_meta,omitempty"`
	Source              map[string]any           `json:"_source,omitempty"`
	DataStreamTimestamp any                      `json:"_data_stream_timestamp,omitempty"`
	DynamicTemplates    []map[string]any         `json:"dynamic_templates,omitempty"`
	DateDetection       *bool                    `json:"date_detection,omitempty"`
	NumericDetection    *bool                    `json:"numeric_detection,omitempty"`
	DynamicDateFormats  []string                 `json:"dynamic_date_formats,omitempty"`
	Runtime             map[string]FieldProperty `json:"runtime,omitempty"`
	Properties          map[string]FieldProperty `json:"properties,omitempty"`
}

type FieldProperty struct {
	Type                     string                   `json:"type,omitempty"`
	Dynamic                  any                      `json:"dynamic,omitempty"`
	Subobjects               *bool                    `json:"subobjects,omitempty"`
	Enabled                  *bool                    `json:"enabled,omitempty"`
	Index                    *bool                    `json:"index,omitempty"`
	DocValues                *bool                    `json:"doc_values,omitempty"`
	Store                    *bool                    `json:"store,omitempty"`
	StoreArraySource         *bool                    `json:"store_array_source,omitempty"`
	IncludeInParent          *bool                    `json:"include_in_parent,omitempty"`
	IncludeInRoot            *bool                    `json:"include_in_root,omitempty"`
	SyntheticSourceKeep      string                   `json:"synthetic_source_keep,omitempty"`
	TimeSeriesDimension      *bool                    `json:"time_series_dimension,omitempty"`
	TimeSeriesDimensions     []string                 `json:"time_series_dimensions,omitempty"`
	TimeSeriesMetric         string                   `json:"time_series_metric,omitempty"`
	TargetIndex              string                   `json:"target_index,omitempty"`
	InputField               string                   `json:"input_field,omitempty"`
	TargetField              string                   `json:"target_field,omitempty"`
	KeyField                 string                   `json:"key_field,omitempty"`
	FetchFields              []map[string]any         `json:"fetch_fields,omitempty"`
	Metrics                  []string                 `json:"metrics,omitempty"`
	DefaultMetric            string                   `json:"default_metric,omitempty"`
	Path                     string                   `json:"path,omitempty"`
	Value                    any                      `json:"value,omitempty"`
	Script                   any                      `json:"script,omitempty"`
	OnScriptError            string                   `json:"on_script_error,omitempty"`
	Analyzer                 string                   `json:"analyzer,omitempty"`
	SearchAnalyzer           string                   `json:"search_analyzer,omitempty"`
	SearchQuoteAnalyzer      string                   `json:"search_quote_analyzer,omitempty"`
	Normalizer               string                   `json:"normalizer,omitempty"`
	Format                   string                   `json:"format,omitempty"`
	Locale                   string                   `json:"locale,omitempty"`
	TimeZone                 string                   `json:"time_zone,omitempty"`
	Dims                     int                      `json:"dims,omitempty"`
	Dimension                int                      `json:"dimension,omitempty"`
	ExplicitDims             bool                     `json:"-"`
	Similarity               string                   `json:"similarity,omitempty"`
	ElementType              string                   `json:"element_type,omitempty"`
	MultiValued              bool                     `json:"multi_valued,omitempty"`
	UpgradedArray            bool                     `json:"upgraded_array,omitempty"`
	CopyTo                   any                      `json:"copy_to,omitempty"`
	NullValue                any                      `json:"null_value,omitempty"`
	IgnoreAbove              int                      `json:"ignore_above,omitempty"`
	IgnoreMalformed          *bool                    `json:"ignore_malformed,omitempty"`
	Coerce                   *bool                    `json:"coerce,omitempty"`
	ScalingFactor            float64                  `json:"scaling_factor,omitempty"`
	Meta                     map[string]string        `json:"meta,omitempty"`
	Contexts                 []CompletionContextDef   `json:"contexts,omitempty"`
	IndexPrefixes            map[string]any           `json:"index_prefixes,omitempty"`
	IndexPhrases             *bool                    `json:"index_phrases,omitempty"`
	IndexOptions             any                      `json:"index_options,omitempty"`
	Norms                    *bool                    `json:"norms,omitempty"`
	Boost                    any                      `json:"boost,omitempty"`
	EagerGlobalOrdinals      *bool                    `json:"eager_global_ordinals,omitempty"`
	Fielddata                any                      `json:"fielddata,omitempty"`
	SplitQueriesOnWhitespace *bool                    `json:"split_queries_on_whitespace,omitempty"`
	EnablePositionIncrements *bool                    `json:"enable_position_increments,omitempty"`
	PositiveScoreImpact      *bool                    `json:"positive_score_impact,omitempty"`
	MaxShingleSize           *int                     `json:"max_shingle_size,omitempty"`
	DepthLimit               *int                     `json:"depth_limit,omitempty"`
	Priority                 *int                     `json:"priority,omitempty"`
	TermVector               string                   `json:"term_vector,omitempty"`
	Relations                map[string]any           `json:"relations,omitempty"`
	InferenceID              string                   `json:"inference_id,omitempty"`
	ModelSettings            map[string]any           `json:"model_settings,omitempty"`
	ChunkingSettings         map[string]any           `json:"chunking_settings,omitempty"`
	Fields                   map[string]FieldProperty `json:"fields,omitempty"`
	Properties               map[string]FieldProperty `json:"properties,omitempty"`
}

func (fp *FieldProperty) UnmarshalJSON(data []byte) error {
	return unmarshalFieldPropertyRound60(fp, data)
}

func (fp FieldProperty) EffectiveDims() int {
	if fp.Dims > 0 {
		return fp.Dims
	}
	return fp.Dimension
}

// CopyToSlice normalizes FieldProperty.CopyTo (string, []string, or []any) into a string slice.
func (fp FieldProperty) CopyToSlice() []string {
	switch v := fp.CopyTo.(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []string:
		return v
	case []any:
		var out []string
		for _, elem := range v {
			if s, ok := elem.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// BulkOperation represents a single parsed action from an Elasticsearch `/_bulk` NDJSON stream.
type BulkOperation struct {
	Action          string          // "index", "create", "update", "delete"
	OpType          string          `json:"op_type,omitempty"`
	Index           string          // Target index name
	ID              string          // Document _id
	HasID           bool            `json:"-"` // True when "_id" was explicitly specified in bulk metadata
	AutoGeneratedID bool            `json:"-"` // True when _id was omitted and generated via NextAutoID()
	Pipeline        string          // Optional per-item ingest pipeline override
	Routing         string          // Optional per-item routing value
	IfSeqNo         *int64          // Optional optimistic concurrency _seq_no
	IfPrimaryTerm   *int64          // Optional optimistic concurrency _primary_term
	Version         *int64          // Optional external/internal version check
	VersionType     string          // Optional version_type ("internal", "external", "external_gte")
	RetryOnConflict *int            // Optional retry_on_conflict count
	RequireAlias    *bool           `json:"require_alias,omitempty"`
	DocAsUpsert     *bool           `json:"doc_as_upsert,omitempty"`
	DetectNoop      *bool           `json:"detect_noop,omitempty"`
	SourceFilter    *SourceFilter   `json:"_source,omitempty"`
	SourceIncludes  any             `json:"_source_includes,omitempty"`
	SourceExcludes  any             `json:"_source_excludes,omitempty"`
	Source          json.RawMessage // Verbatim raw JSON line for `_source` (or update payload)
	ParseErr        string          // Per-item validation or JSON error (isolated to this bulk item)
}

// BulkActionMeta models the metadata object inside an Elasticsearch `/_bulk` action line.
type BulkActionMeta struct {
	Index             string        `json:"_index"`
	ID                string        `json:"_id,omitempty"`
	HasID             bool          `json:"-"`
	OpType            string        `json:"op_type,omitempty"`
	Pipeline          string        `json:"pipeline,omitempty"`
	Routing           string        `json:"routing,omitempty"`
	UnderscoreRouting string        `json:"_routing,omitempty"`
	IfSeqNo           *int64        `json:"if_seq_no,omitempty"`
	UnderscoreIfSeqNo *int64        `json:"_if_seq_no,omitempty"`
	IfPrimaryTerm     *int64        `json:"if_primary_term,omitempty"`
	UnderscorePrimTrm *int64        `json:"_if_primary_term,omitempty"`
	Version           *int64        `json:"version,omitempty"`
	UnderscoreVersion *int64        `json:"_version,omitempty"`
	VersionType       string        `json:"version_type,omitempty"`
	UnderscoreVerType string        `json:"_version_type,omitempty"`
	RetryOnConflict   *int          `json:"retry_on_conflict,omitempty"`
	UnderscoreRetry   *int          `json:"_retry_on_conflict,omitempty"`
	RequireAlias      any           `json:"require_alias,omitempty"`
	DocAsUpsert       any           `json:"doc_as_upsert,omitempty"`
	DetectNoop        any           `json:"detect_noop,omitempty"`
	SourceFilter      *SourceFilter `json:"_source,omitempty"`
	SourceIncludes    any           `json:"_source_includes,omitempty"`
	SourceExcludes    any           `json:"_source_excludes,omitempty"`
}

type bulkActionMeta = BulkActionMeta

func (m *BulkActionMeta) UnmarshalJSON(data []byte) error {
	return unmarshalBulkActionMeta(m, data)
}

func parseBulkSourcePatternList(raw any) []string {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		var out []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	case []string:
		return v
	case []any:
		var out []string
		for _, item := range v {
			if s := strings.TrimSpace(formatFlexibleScalarString(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

type bulkActionLine struct {
	Index  *bulkActionMeta `json:"index,omitempty"`
	Create *bulkActionMeta `json:"create,omitempty"`
	Update *bulkActionMeta `json:"update,omitempty"`
	Delete *bulkActionMeta `json:"delete,omitempty"`
}

// ParseBulkNDJSON parses an Elasticsearch `/_bulk` two-line NDJSON stream while preserving
// the exact byte slice of each document line as `json.RawMessage` for zero-copy `_source` fidelity.
func ParseBulkNDJSON(r io.Reader, defaultIndex string) ([]BulkOperation, error) {
	scanner := bufio.NewScanner(r)
	// Allow up to 32 MiB per single NDJSON line for large OpenMetadata/DataHub entity documents.
	scanner.Buffer(make([]byte, 64*1024), 32*1024*1024)

	var ops []BulkOperation
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var rawActionObj map[string]json.RawMessage
		if err := json.Unmarshal(line, &rawActionObj); err != nil {
			return nil, fmt.Errorf("invalid bulk action metadata line: %w", err)
		}
		if len(rawActionObj) == 0 {
			return nil, fmt.Errorf("Malformed action/metadata line [%d], expected FIELD_NAME but found [END_OBJECT]", lineNum) //nolint:staticcheck // ES exact bulk error string
		}
		if len(rawActionObj) > 1 {
			return nil, fmt.Errorf("Malformed action/metadata line [%d], expected END_OBJECT but found [FIELD_NAME]", lineNum) //nolint:staticcheck // ES exact bulk error string
		}
		var actionLine bulkActionLine
		if err := json.Unmarshal(line, &actionLine); err != nil {
			return nil, err
		}
		var op BulkOperation
		var meta *bulkActionMeta
		switch {
		case actionLine.Index != nil:
			op.Action = "index"
			meta = actionLine.Index
		case actionLine.Create != nil:
			op.Action = "create"
			meta = actionLine.Create
		case actionLine.Update != nil:
			op.Action = "update"
			meta = actionLine.Update
		case actionLine.Delete != nil:
			op.Action = "delete"
			meta = actionLine.Delete
		default:
			return nil, fmt.Errorf("invalid bulk action metadata line: missing index/create/update/delete action")
		}
		if meta.OpType != "" {
			if op.Action != "index" {
				return nil, fmt.Errorf("illegal_argument_exception: Action/metadata line [%d] contains an unknown parameter [op_type]", lineNum)
			}
			switch strings.ToLower(strings.TrimSpace(meta.OpType)) {
			case "create":
				op.Action = "create"
				op.OpType = "create"
			case "index":
				op.OpType = "index"
			default:
				return nil, fmt.Errorf("illegal_argument_exception: invalid op_type [%s], must be [index] or [create]", meta.OpType)
			}
		}
		op.Index = meta.Index
		if op.Index == "" {
			op.Index = defaultIndex
		}
		op.ID = meta.ID
		op.HasID = meta.HasID
		op.Pipeline = meta.Pipeline
		op.Routing = meta.Routing
		if op.Routing == "" {
			op.Routing = meta.UnderscoreRouting
		}
		op.IfSeqNo = meta.IfSeqNo
		if op.IfSeqNo == nil {
			op.IfSeqNo = meta.UnderscoreIfSeqNo
		}
		op.IfPrimaryTerm = meta.IfPrimaryTerm
		if op.IfPrimaryTerm == nil {
			op.IfPrimaryTerm = meta.UnderscorePrimTrm
		}
		op.Version = meta.Version
		if op.Version == nil {
			op.Version = meta.UnderscoreVersion
		}
		op.VersionType = meta.VersionType
		if op.VersionType == "" {
			op.VersionType = meta.UnderscoreVerType
		}
		op.RetryOnConflict = meta.RetryOnConflict
		if op.RetryOnConflict == nil {
			op.RetryOnConflict = meta.UnderscoreRetry
		}
		if meta.RequireAlias != nil {
			if b, err := parseFlexibleBool(meta.RequireAlias); err == nil {
				op.RequireAlias = &b
			}
		}
		if meta.DocAsUpsert != nil {
			if b, err := parseFlexibleBool(meta.DocAsUpsert); err == nil {
				op.DocAsUpsert = &b
			}
		}
		if meta.DetectNoop != nil {
			if b, err := parseFlexibleBool(meta.DetectNoop); err == nil {
				op.DetectNoop = &b
			}
		}
		op.SourceFilter = meta.SourceFilter
		op.SourceIncludes = meta.SourceIncludes
		op.SourceExcludes = meta.SourceExcludes
		incList := parseBulkSourcePatternList(meta.SourceIncludes)
		excList := parseBulkSourcePatternList(meta.SourceExcludes)
		if len(incList) > 0 || len(excList) > 0 {
			if op.SourceFilter == nil {
				op.SourceFilter = &SourceFilter{}
			}
			op.SourceFilter.Includes = append(op.SourceFilter.Includes, incList...)
			op.SourceFilter.Excludes = append(op.SourceFilter.Excludes, excList...)
		}
		if op.ID == "" {
			if op.Action == "index" || op.Action == "create" {
				op.ID = NextAutoID()
				op.AutoGeneratedID = true
			} else {
				op.ParseErr = fmt.Sprintf("missing _id for bulk %s action", op.Action)
			}
		}
		if op.Action != "delete" {
			if !scanner.Scan() {
				return nil, fmt.Errorf("unexpected EOF waiting for bulk source line after %q action", op.Action)
			}
			lineNum++
			srcLine := bytes.TrimSpace(scanner.Bytes())
			if !json.Valid(srcLine) {
				op.ParseErr = "failed to parse bulk document source: invalid JSON"
			}
			rawCopy := make([]byte, len(srcLine))
			copy(rawCopy, srcLine)
			op.Source = json.RawMessage(rawCopy)
		}
		ops = append(ops, op)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return ops, nil
}
