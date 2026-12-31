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

package transpiler

import (
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

const internalRawRE2Flag = "\x00raw_re2"

// CompiledQuery holds the compiled Doris SQL `WHERE` predicate and projection-safe `_score` expression.
type CompiledQuery struct {
	WhereSQL          string
	SafeWhereSQL      string
	ScoreSQL          string
	UsesFulltextMatch bool
}

// EffectiveSafeWhere returns a boolean SQL condition that is guaranteed not to contain `MATCH_*`
// predicates, making it safe inside `SELECT`, `CASE WHEN`, `COALESCE`, and `array_exists` lambdas.
func (c CompiledQuery) EffectiveSafeWhere() string {
	if c.SafeWhereSQL != "" {
		return c.SafeWhereSQL
	}
	if c.UsesFulltextMatch {
		return fmt.Sprintf("(%s) > 0", c.ScoreSQL)
	}
	if c.WhereSQL == "" {
		return "TRUE"
	}
	return c.WhereSQL
}

const (
	DefaultMaxResultWindow = 10_000
	DefaultMaxAggBuckets   = 10_000
	maxQueryCompileDepth   = 64
	maxCompiledSQLBytes    = 2 << 20
	maxTotalCompiledBytes  = 8 << 20
)

// ExecutionPlan represents the Doris SQL queries generated for an Elasticsearch `/_search` request.
type ExecutionPlan struct {
	// Query 1: Paginated Top-K hits + window total count (empty when `size == 0`)
	HitsSQL string
	// Query 2: Consolidated Nereids Multi-Cast CTE query for all aggregations (or total count if `size == 0`)
	AggsSQL string
	// UnindexedVariantFields lists dynamic `_doc[...]` fields accessed by this query that are not yet
	// promoted to physical `f__*` columns with `USING INVERTED` indexes.
	UnindexedVariantFields []string
	// CollapseMaxScoreSQL computes the pre-collapse `MAX(_score) AS _overall_max_score` without altering
	// `HitsSQL`'s 5-column projection expected by backend row scanners.
	CollapseMaxScoreSQL string
	// TotalCountSQL computes the exact total matching row count when native Doris `score()` pushdown
	// omits `COUNT(*) OVER()` from `HitsSQL` (`track_total_hits` enabled and no `AggsSQL` is generated).
	TotalCountSQL string
	// NeedsRuntimeEval is true when the generated SQL contains a sound superset pre-filter
	// (e.g., two-sided multi-valued nested range inside a Doris 4.1.x lambda) requiring Go-side
	// runtime evaluation to eliminate false-positive candidates.
	NeedsRuntimeEval bool
}

// BM25FieldTermStats provides corpus-wide field statistics (`TotalDocs`, `AvgDL`, and per-term `TermDocFreq`)
// so live Doris BM25 scoring can compute exact Lucene IDF and average document length normalization.
type BM25FieldTermStats struct {
	TotalDocs   int64
	AvgDL       float64
	TermDocFreq map[string]int64
}

// BM25QueryRequirement identifies a field/column and analyzed query terms requiring corpus BM25 stats.
type BM25QueryRequirement struct {
	Field         string
	ColExpr       string
	CaseSensitive bool
	Terms         []string
}

// RawHistParamStrings preserves unrounded JSON integer strings for `histogram`
// `interval`/`offset` so `unsigned_long` values above 2^53 do not lose precision in `float64`.
type RawHistParamStrings struct {
	Interval string
	Offset   string
}

// TranspilerOptions configures dialect features for the Doris SQL compiler.
type TranspilerOptions struct {
	// UseDoris4SearchFunc enables pushing `query_string` / `simple_query_string` directly to
	// Apache Doris 4.0's native `SEARCH('<dsl>', '<default_field>', '<default_op>')` function
	// and `score()` projection.
	UseDoris4SearchFunc        bool
	ES8Compat                  bool
	StrictTextTermRouting      bool
	LegacyFlatMatchScore       bool
	DynamicTextFields          map[string]bool
	CallerSize                 int
	MaxResultWindow            int
	MaxAggBuckets              int
	TopMetricsMaxSize          int
	MaxDocvalueFieldsSearch    int
	MaxScriptFields            int
	MaxRegexLength             int
	EnforceResultWindowError   bool
	DisallowExpensiveQueries   bool
	DisableSynonymsPhraseQuery bool
	ImplicitTimestampSort      bool
	NumberOfShards             int
	RuntimeMappings            map[string]esast.FieldProperty
	AnalysisConfig             *analysis.IndexAnalysisConfig
	AnalysisOpts               analysis.Options
	Similarities               map[string]SimilarityConfig
	TermDocFreqFn              func(colExpr string, terms []string, caseSensitive bool) (int, map[string]int)
	CorpusBM25Stats            map[string]*BM25FieldTermStats
	RawHistBounds              map[string]RawHistParamStrings
	VectorANNMode              string // "", "off", "hnsw", "ivf"
	AllowANNPushdown           bool
	AllowCosineANNPushdown     bool
	MultiIndex                 bool
	SkipSourceColumn           bool
}

type Transpiler struct {
	Schema                     *schema.IndexSchema
	Opts                       TranspilerOptions
	unindexedFields            map[string]bool
	collectedBM25Reqs          []BM25QueryRequirement
	searchErr                  error
	inFilterAggQuery           bool
	inLenientQuery             bool
	inTopLevelKNN              bool
	topLevelQueryKNN           *esast.KNNQuery
	inSpanQuery                bool
	activeRequestSize          int
	activeAliasWhere           string
	activeMainScoreSQL         string
	activeHasKNN               bool
	activeHasRescoreOrMinScore bool
	luceneDepth                int
	queryDepth                 int
	compiledSQLBytes           int
	budgetExceeded             bool
	inQueryString              bool
	inGeoGridQuery             bool
	autoGenSynPhraseQuery      *bool
	hasRuntimeOnlyNested       bool
}

func NewTranspiler(s *schema.IndexSchema, opts TranspilerOptions) *Transpiler {
	return &Transpiler{
		Schema:          s,
		Opts:            opts,
		unindexedFields: make(map[string]bool),
	}
}

// CollectBM25QueryRequirements dry-compiles a request's scoring queries and returns the deduplicated
// set of fields, Doris SQL column expressions, and analyzed tokens needing corpus BM25 statistics.
func CollectBM25QueryRequirements(req *esast.SearchRequest, sc *schema.IndexSchema, opts TranspilerOptions) []BM25QueryRequirement {
	if req == nil {
		return nil
	}
	collectOpts := opts
	collectOpts.CorpusBM25Stats = nil
	tr := NewTranspiler(sc, collectOpts)
	if req.Query != nil {
		_ = tr.CompileQuery(req.Query, true, nil)
	}
	for i := range req.Rescore {
		if req.Rescore[i].Query != nil && req.Rescore[i].Query.RescoreQuery != nil {
			_ = tr.CompileQuery(req.Rescore[i].Query.RescoreQuery, true, nil)
		}
	}
	if len(tr.collectedBM25Reqs) == 0 {
		return nil
	}
	type reqKey struct {
		field         string
		colExpr       string
		caseSensitive bool
	}
	idxByKey := make(map[reqKey]int, len(tr.collectedBM25Reqs))
	seenTermsByIdx := make([]map[string]struct{}, 0, len(tr.collectedBM25Reqs))
	out := make([]BM25QueryRequirement, 0, len(tr.collectedBM25Reqs))
	for _, r := range tr.collectedBM25Reqs {
		k := reqKey{field: r.Field, colExpr: r.ColExpr, caseSensitive: r.CaseSensitive}
		idx, exists := idxByKey[k]
		if !exists {
			idx = len(out)
			idxByKey[k] = idx
			seenTermsByIdx = append(seenTermsByIdx, make(map[string]struct{}, len(r.Terms)))
			out = append(out, BM25QueryRequirement{
				Field:         r.Field,
				ColExpr:       r.ColExpr,
				CaseSensitive: r.CaseSensitive,
			})
		}
		termSet := seenTermsByIdx[idx]
		for _, tk := range r.Terms {
			if _, ok := termSet[tk]; !ok {
				termSet[tk] = struct{}{}
				out[idx].Terms = append(out[idx].Terms, tk)
			}
		}
	}
	return out
}

func (t *Transpiler) isES8DocValuesSearchEnabled() bool {
	return t.Opts.ES8Compat || (t.Schema != nil && t.Schema.ES8Mode)
}

func (t *Transpiler) maxTopMetricsSize() int {
	if t.Opts.TopMetricsMaxSize > 0 {
		return t.Opts.TopMetricsMaxSize
	}
	return 10
}

func (t *Transpiler) runtimeFieldDefR65(field string) (esast.FieldProperty, bool) {
	clean := strings.TrimSpace(field)
	if clean == "" {
		return esast.FieldProperty{}, false
	}
	if len(t.Opts.RuntimeMappings) > 0 {
		if fp, ok := t.Opts.RuntimeMappings[clean]; ok {
			return fp, true
		}
	}
	if t.Schema != nil && t.Schema.RawMapping != nil && len(t.Schema.RawMapping.Runtime) > 0 {
		if fp, ok := t.Schema.RawMapping.Runtime[clean]; ok {
			return fp, true
		}
	}
	return esast.FieldProperty{}, false
}

func isNumericTopMetricsSortTypeR65(esType string) bool {
	switch strings.ToLower(strings.TrimSpace(esType)) {
	case "long", "integer", "short", "byte", "unsigned_long",
		"double", "float", "half_float", "scaled_float",
		"date", "date_nanos", "token_count", "aggregate_metric_double":
		return true
	}
	return false
}

func (t *Transpiler) checkFieldSearchable(field string, b schema.FieldBinding) bool {
	if field == "_tsid" {
		if !t.inLenientQuery && t.searchErr == nil {
			t.searchErr = esTranspilerError("query_shard_exception: failed to create query: Field [_tsid] is not searchable")
		}
		return false
	}
	if b.EnabledFalse {
		return false
	}
	if b.NotIndexed {
		if b.ESType == "constant_keyword" {
			return true
		}
		if b.ESType == "geo_shape" && !b.DocValuesFalse {
			return true
		}
		if t.inGeoGridQuery && !b.DocValuesFalse && (b.ESType == "geo_point" || b.ESType == "geo_shape" || b.ESType == "point" || b.ESType == "shape") {
			return true
		}
		if t.isES8DocValuesSearchEnabled() && schema.SupportsDocValuesQueriesInES8(b) {
			return true
		}
		if t.searchErr == nil {
			if (b.ESType == "geo_shape" || b.ESType == "geo_point") && b.DocValuesFalse {
				t.searchErr = esTranspilerError(fmt.Sprintf("all_shards_failed|query_shard_exception|failed to create query: Cannot search on field [%s] since it is not indexed nor has doc values.", field))
			} else {
				t.searchErr = fmt.Errorf("cannot search on field [%s] since it is not indexed", field)
			}
		}
		return false
	}
	return true
}

func (t *Transpiler) checkFieldPositionalSearchable(field string, b schema.FieldBinding) bool {
	if field == "_tsid" {
		if !t.inLenientQuery && t.searchErr == nil {
			t.searchErr = esTranspilerError("query_shard_exception: failed to create query: Field [_tsid] is not searchable")
		}
		return false
	}
	if t.inSpanQuery && !t.checkSpanFieldNotMatchOnlyText(field, b) {
		return false
	}
	if b.EnabledFalse {
		return false
	}
	if b.NotIndexed {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("cannot search on field [%s] since it is not indexed", field)
		}
		return false
	}
	return true
}

func (t *Transpiler) checkFieldDocValues(field string, b schema.FieldBinding) bool {
	if b.EnabledFalse {
		return false
	}
	if b.DocValuesFalse {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("illegal_argument_exception: cannot use field [%s] for doc_values operations because doc_values is disabled", field)
		}
		return false
	}
	return true
}

func (t *Transpiler) checkScriptDocValues(script any, nctx *nestedCtx) {
	s, _, ok := normalizeScriptSourceAndParams(script)
	if !ok || s == "" {
		return
	}
	rest := s
	for {
		idx := strings.Index(rest, "doc[")
		if idx < 0 {
			break
		}
		sub := rest[idx:]
		if field, _, okF := parseDocFieldAccess(sub); okF && field != "" && !strings.HasPrefix(field, "_") {
			resolved, b := t.resolveFieldInNestedCtx(field, true, nctx)
			t.checkFieldDocValues(resolved, b)
		}
		rest = sub[4:]
	}
}

func (t *Transpiler) isNonStandardQueryRestrictedField(field string, b schema.FieldBinding, queryKind string) bool {
	switch b.ESType {
	case "rank_feature", "rank_features":
		if !t.inLenientQuery && t.searchErr == nil {
			t.searchErr = fmt.Errorf("query_shard_exception: [%s] query is not supported on [%s] field [%s]; use [rank_feature] query instead", queryKind, b.ESType, field)
		}
		return true
	case "histogram":
		if queryKind != "range" && queryKind != "exists" {
			if !t.inLenientQuery && t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: [%s] query is not supported on [histogram] field [%s]", queryKind, field)
			}
			return true
		}
	}
	return false
}

func (t *Transpiler) validateAggsDocValues(aggs map[string]esast.AggSpec, nctx *nestedCtx) {
	t.validateAggsDocValuesDepthWithParent(aggs, nctx, 0, false)
}

func (t *Transpiler) validateAggsDocValuesDepthWithParent(aggs map[string]esast.AggSpec, nctx *nestedCtx, depth int, onlyNestedAncestors bool) {
	if len(aggs) == 0 {
		return
	}
	checkFieldForAgg := func(field string, aggKind string, hasScript bool, curNCtx *nestedCtx) {
		if field == "" || strings.HasPrefix(field, "_") {
			return
		}
		resolved, b := t.resolveFieldInNestedCtx(field, true, curNCtx)
		if b.ESType == "rank_feature" || b.ESType == "rank_features" {
			if t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: Aggregations are not supported on [%s] field [%s]", b.ESType, field)
			}
			return
		}
		if b.ESType == "histogram" {
			switch aggKind {
			case "min", "max", "sum", "avg", "value_count", "stats", "percentiles", "percentile_ranks", "boxplot", "histogram", "missing", "top_hits", "rate", "range":
			default:
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: Field [%s] of type [histogram] is not supported for aggregation [%s]", field, aggKind)
				}
				return
			}
		}
		if !hasScript && b.ESType == "geo_point" && strings.EqualFold(b.TimeSeriesMetric, "position") && isNumericMetricAggKind(aggKind) {
			if t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: Field [%s] of type [geo_point] is not supported for aggregation [%s]", field, aggKind)
			}
			return
		}
		if !hasScript && b.ESType == "aggregate_metric_double" {
			switch aggKind {
			case "min", "max", "sum", "avg", "value_count", "stats", "missing", "top_hits", "top_hits_sort", "aggregation":
			default:
				if t.searchErr == nil {
					t.searchErr = esTranspilerError(fmt.Sprintf("all_shards_failed|unsupported_aggregation_on_downsampled_index|Field [%s] of type [aggregate_metric_double] is not supported for aggregation [%s]", field, aggKind))
				}
				return
			}
		}
		if !hasScript && b.ESType != "" && isNumericMetricAggKind(aggKind) && isUnsupportedNumericMetricESType(b.ESType) {
			if t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: Field [%s] of type [%s] is not supported for aggregation [%s]", field, b.ESType, aggKind)
			}
			return
		}
		t.checkFieldDocValues(resolved, b)
	}
	checkField := func(field string, curNCtx *nestedCtx) {
		checkFieldForAgg(field, "aggregation", false, curNCtx)
	}
	for name, spec := range aggs {
		if termsSpec := spec.EffectiveTerms(); termsSpec != nil && spec.SignificantText == nil {
			effField := termsSpec.Field
			if effField == "" && termsSpec.Script != nil {
				if df, ok := extractSimpleDocFieldFromScript(termsSpec.Script); ok {
					effField = df
				}
			}
			checkFieldForAgg(effField, "terms", termsSpec.Script != nil, nctx)
			if _, _, isPart, errPart := ParseTermsIncludePartition(termsSpec.Include); isPart && errPart != nil && t.searchErr == nil {
				t.searchErr = errPart
			}
			if effField != "" {
				_, bTerms := t.resolveFieldInNestedCtx(effField, true, nctx)
				if errIE := validateTermsIncludeExcludeForBindingNamed(name, effField, bTerms, termsSpec); errIE != nil && t.searchErr == nil {
					t.searchErr = errIE
				}
			}
			t.checkScriptDocValues(termsSpec.Script, nctx)
		}
		if spec.RareTerms != nil && spec.RareTerms.Field != "" {
			checkFieldForAgg(spec.RareTerms.Field, "rare_terms", false, nctx)
			_, bRT := t.resolveFieldInNestedCtx(spec.RareTerms.Field, true, nctx)
			if errIE := validateTermsIncludeExcludeForBindingNamed(name, spec.RareTerms.Field, bRT, &esast.TermsAggSpec{
				Field:   spec.RareTerms.Field,
				Include: spec.RareTerms.Include,
				Exclude: spec.RareTerms.Exclude,
			}); errIE != nil && t.searchErr == nil {
				t.searchErr = errIE
			}
		}
		if spec.SignificantText != nil {
			checkFieldForAgg(spec.SignificantText.Field, "significant_text", false, nctx)
		}
		if spec.Histogram != nil {
			checkFieldForAgg(spec.Histogram.Field, "histogram", spec.Histogram.Script != nil, nctx)
			t.checkScriptDocValues(spec.Histogram.Script, nctx)
			t.validateHistogramBoundsSpec(spec.Histogram.ExtendedBounds, "extended_bounds", name)
			t.validateHistogramBoundsSpec(spec.Histogram.HardBounds, "hard_bounds", name)
		}
		if spec.DateHistogram != nil {
			checkFieldForAgg(spec.DateHistogram.Field, "date_histogram", spec.DateHistogram.Script != nil, nctx)
			t.checkScriptDocValues(spec.DateHistogram.Script, nctx)
			t.validateDateHistogramSpec(spec.DateHistogram, name, nctx)
		}
		if rSpec := spec.EffectiveRange(); rSpec != nil {
			checkFieldForAgg(rSpec.Field, "range", rSpec.Script != nil, nctx)
			t.checkScriptDocValues(rSpec.Script, nctx)
		}
		if spec.Composite != nil {
			if depth > 0 && !onlyNestedAncestors {
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: [composite] aggregation cannot be used with a parent aggregation")
				}
			}
			if spec.Composite.Size > t.maxAggBuckets() {
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: [composite] Trying to create too many buckets. Must be less than or equal to: [%d] but was [%d]", t.maxAggBuckets(), spec.Composite.Size)
				}
			}
			for _, srcMap := range spec.Composite.Sources {
				t.validateAggsDocValuesDepthWithParent(srcMap, nctx, 0, false)
			}
		}
		if spec.Cardinality != nil {
			checkFieldForAgg(spec.Cardinality.Field, "cardinality", spec.Cardinality.Script != nil, nctx)
			t.checkScriptDocValues(spec.Cardinality.Script, nctx)
		}
		if spec.ValueCount != nil {
			checkFieldForAgg(spec.ValueCount.Field, "value_count", spec.ValueCount.Script != nil, nctx)
			t.checkScriptDocValues(spec.ValueCount.Script, nctx)
		}
		if spec.Avg != nil {
			checkFieldForAgg(spec.Avg.Field, "avg", spec.Avg.Script != nil, nctx)
			t.checkScriptDocValues(spec.Avg.Script, nctx)
		}
		if spec.Sum != nil {
			checkFieldForAgg(spec.Sum.Field, "sum", spec.Sum.Script != nil, nctx)
			t.checkScriptDocValues(spec.Sum.Script, nctx)
		}
		if spec.Min != nil {
			checkFieldForAgg(spec.Min.Field, "min", spec.Min.Script != nil, nctx)
			t.checkScriptDocValues(spec.Min.Script, nctx)
		}
		if spec.Max != nil {
			checkFieldForAgg(spec.Max.Field, "max", spec.Max.Script != nil, nctx)
			t.checkScriptDocValues(spec.Max.Script, nctx)
		}
		if stSpec := spec.EffectiveStats(); stSpec != nil {
			aggKind := "stats"
			if spec.ExtendedStats != nil {
				aggKind = "extended_stats"
			}
			checkFieldForAgg(stSpec.Field, aggKind, stSpec.Script != nil, nctx)
			t.checkScriptDocValues(stSpec.Script, nctx)
		}
		if spec.StringStats != nil {
			checkFieldForAgg(spec.StringStats.Field, "string_stats", spec.StringStats.Script != nil, nctx)
			t.checkScriptDocValues(spec.StringStats.Script, nctx)
		}
		if spec.Boxplot != nil {
			checkFieldForAgg(spec.Boxplot.Field, "boxplot", spec.Boxplot.Script != nil, nctx)
			t.checkScriptDocValues(spec.Boxplot.Script, nctx)
		}
		if spec.Percentiles != nil {
			checkFieldForAgg(spec.Percentiles.Field, "percentiles", spec.Percentiles.Script != nil, nctx)
			t.checkScriptDocValues(spec.Percentiles.Script, nctx)
		}
		if spec.PercentileRanks != nil {
			checkFieldForAgg(spec.PercentileRanks.Field, "percentile_ranks", spec.PercentileRanks.Script != nil, nctx)
			t.checkScriptDocValues(spec.PercentileRanks.Script, nctx)
		}
		if spec.Rate != nil {
			checkFieldForAgg(spec.Rate.Field, "rate", spec.Rate.Script != nil, nctx)
			t.checkScriptDocValues(spec.Rate.Script, nctx)
		}
		if spec.ScriptedMetric != nil {
			t.checkScriptDocValues(spec.ScriptedMetric.InitScript, nctx)
			t.checkScriptDocValues(spec.ScriptedMetric.MapScript, nctx)
			t.checkScriptDocValues(spec.ScriptedMetric.CombineScript, nctx)
			t.checkScriptDocValues(spec.ScriptedMetric.ReduceScript, nctx)
		}
		if spec.TopMetrics != nil {
			for _, mf := range spec.TopMetrics.EffectiveMetricFields() {
				checkFieldForAgg(mf, "top_metrics", false, nctx)
			}
			for _, s := range spec.TopMetrics.Sort {
				var sortNCtx *nestedCtx
				if deepest := deepestNestedSortPath(s.Entry.Nested); deepest != "" {
					sortNCtx = &nestedCtx{nestedPath: deepest}
				} else {
					sortNCtx = nctx
				}
				checkFieldForAgg(s.Entry.Field, "top_metrics", false, sortNCtx)
				if s.Entry.Field == "_script" {
					t.checkScriptDocValues(s.Entry.Script, sortNCtx)
				}
			}
			if t.searchErr == nil {
				maxTM := t.maxTopMetricsSize()
				if spec.TopMetrics.Size != nil && *spec.TopMetrics.Size > maxTM {
					t.searchErr = fmt.Errorf("illegal_argument_exception: [top_metrics.size] must not be more than [%d] but was [%d]. This limit can be set by changing the [index.top_metrics_max_size] index level setting.", maxTM, *spec.TopMetrics.Size) //nolint:staticcheck // Exact Elasticsearch error message
					return
				}
				for _, mf := range spec.TopMetrics.EffectiveMetricFields() {
					if fp, isRT := t.runtimeFieldDefR65(mf); isRT && strings.EqualFold(strings.TrimSpace(fp.Type), "keyword") {
						t.searchErr = fmt.Errorf("illegal_argument_exception: top_metrics can only collect bytes that have segment ordinals but Field [%s] of type [keyword] does not", mf)
						return
					}
				}
				idxName := ""
				if t.Schema != nil {
					idxName = t.Schema.IndexName
				}
				for _, s := range spec.TopMetrics.Sort {
					sf := s.Entry.Field
					if sf == "_script" {
						if st := strings.ToLower(strings.TrimSpace(s.Entry.Type)); st != "" && st != "number" {
							t.searchErr = fmt.Errorf("illegal_argument_exception: error building sort for [_script]: script sorting only supported on [numeric] scripts but was [%s]", st)
							return
						}
						continue
					}
					if sf == "" || sf == "_score" || sf == "_doc" || sf == "_shard_doc" || sf == "_geo_distance" {
						continue
					}
					var sortNCtx *nestedCtx
					if deepest := deepestNestedSortPath(s.Entry.Nested); deepest != "" {
						sortNCtx = &nestedCtx{nestedPath: deepest}
					} else {
						sortNCtx = nctx
					}
					_, sortB := t.resolveFieldInNestedCtx(sf, true, sortNCtx)
					sortType := strings.ToLower(strings.TrimSpace(sortB.ESType))
					if sortType == "" {
						if fp, isRT := t.runtimeFieldDefR65(sf); isRT {
							sortType = normalizeRuntimeESType(fp.Type)
						}
					}
					if sortType != "" && !isNumericTopMetricsSortTypeR65(sortType) {
						t.searchErr = fmt.Errorf("illegal_argument_exception: error building sort for field [%s] of type [%s] in index [%s]: only supported on numeric fields", sf, sortType, idxName)
						return
					}
				}
			}
		}
		if spec.TopHits != nil {
			if errLim := t.validateDocvalueAndScriptFieldLimits(spec.TopHits.DocvalueFields, spec.TopHits.ScriptFields); errLim != nil && t.searchErr == nil {
				t.searchErr = errLim
			}
			for _, dvf := range spec.TopHits.DocvalueFields {
				checkFieldForAgg(dvf.Field, "top_hits", false, nctx)
			}
			for _, sf := range spec.TopHits.ScriptFields {
				t.checkScriptDocValues(sf, nctx)
			}
			for _, s := range spec.TopHits.Sort {
				var sortNCtx *nestedCtx
				if deepest := deepestNestedSortPath(s.Entry.Nested); deepest != "" {
					sortNCtx = &nestedCtx{nestedPath: deepest}
				} else {
					sortNCtx = nctx
				}
				checkFieldForAgg(s.Entry.Field, "top_hits_sort", false, sortNCtx)
				if s.Entry.Field == "_script" {
					t.checkScriptDocValues(s.Entry.Script, sortNCtx)
				}
			}
		}
		if sampSpec := spec.EffectiveSampler(); sampSpec != nil {
			checkFieldForAgg(sampSpec.Field, "diversified_sampler", sampSpec.Script != nil, nctx)
			t.checkScriptDocValues(sampSpec.Script, nctx)
		}
		if spec.MultiTerms != nil {
			for _, mt := range spec.MultiTerms.Terms {
				checkFieldForAgg(mt.Field, "multi_terms", mt.Script != nil, nctx)
				t.checkScriptDocValues(mt.Script, nctx)
			}
		}
		if spec.RareTerms != nil {
			checkFieldForAgg(spec.RareTerms.Field, "rare_terms", false, nctx)
		}
		if spec.AutoDateHistogram != nil {
			checkFieldForAgg(spec.AutoDateHistogram.Field, "auto_date_histogram", spec.AutoDateHistogram.Script != nil, nctx)
			t.checkScriptDocValues(spec.AutoDateHistogram.Script, nctx)
		}
		if spec.VariableWidthHistogram != nil {
			checkFieldForAgg(spec.VariableWidthHistogram.Field, "variable_width_histogram", spec.VariableWidthHistogram.Script != nil, nctx)
			t.checkScriptDocValues(spec.VariableWidthHistogram.Script, nctx)
		}
		if spec.MedianAbsoluteDeviation != nil {
			if spec.MedianAbsoluteDeviation.Compression != nil && *spec.MedianAbsoluteDeviation.Compression <= 0 {
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: [compression] must be greater than 0. Found [%v] in [%s]", *spec.MedianAbsoluteDeviation.Compression, name)
				}
			}
			checkFieldForAgg(spec.MedianAbsoluteDeviation.Field, "median_absolute_deviation", spec.MedianAbsoluteDeviation.Script != nil, nctx)
			t.checkScriptDocValues(spec.MedianAbsoluteDeviation.Script, nctx)
		}
		if spec.WeightedAvg != nil {
			checkFieldForAgg(spec.WeightedAvg.Value.Field, "weighted_avg", spec.WeightedAvg.Value.Script != nil, nctx)
			t.checkScriptDocValues(spec.WeightedAvg.Value.Script, nctx)
			checkFieldForAgg(spec.WeightedAvg.Weight.Field, "weighted_avg", spec.WeightedAvg.Weight.Script != nil, nctx)
			t.checkScriptDocValues(spec.WeightedAvg.Weight.Script, nctx)
		}
		if spec.MatrixStats != nil {
			for _, f := range spec.MatrixStats.Fields {
				checkField(f, nctx)
			}
		}
		if spec.TTest != nil {
			checkFieldForAgg(spec.TTest.A.Field, "t_test", spec.TTest.A.Script != nil, nctx)
			t.checkScriptDocValues(spec.TTest.A.Script, nctx)
			if spec.TTest.A.Filter != nil {
				_ = t.CompileQuery(spec.TTest.A.Filter, false, nctx)
			}
			checkFieldForAgg(spec.TTest.B.Field, "t_test", spec.TTest.B.Script != nil, nctx)
			t.checkScriptDocValues(spec.TTest.B.Script, nctx)
			if spec.TTest.B.Filter != nil {
				_ = t.CompileQuery(spec.TTest.B.Filter, false, nctx)
			}
		}
		if spec.GeoBounds != nil {
			checkFieldForAgg(spec.GeoBounds.Field, "geo_bounds", false, nctx)
		}
		if spec.GeoCentroid != nil {
			checkFieldForAgg(spec.GeoCentroid.Field, "geo_centroid", spec.GeoCentroid.Script != nil, nctx)
			t.checkScriptDocValues(spec.GeoCentroid.Script, nctx)
		}
		if spec.GeoDistance != nil {
			checkFieldForAgg(spec.GeoDistance.Field, "geo_distance", false, nctx)
		}
		if spec.GeohashGrid != nil {
			checkFieldForAgg(spec.GeohashGrid.Field, "geohash_grid", false, nctx)
		}
		if spec.GeotileGrid != nil {
			checkFieldForAgg(spec.GeotileGrid.Field, "geohash_grid", false, nctx)
		}
		if spec.Missing != nil {
			checkFieldForAgg(spec.Missing.Field, "missing", false, nctx)
		}
		t.validateMLAggsDepthR71(name, spec, nctx)
		if spec.Nested != nil && spec.Nested.Path != "" {
			t.validateAggsDocValuesDepthWithParent(spec.SubAggs(), &nestedCtx{nestedPath: spec.Nested.Path}, depth+1, depth == 0 || onlyNestedAncestors)
		} else if spec.Filter != nil || spec.Global != nil || spec.EffectiveSampler() != nil {
			t.validateAggsDocValuesDepthWithParent(spec.SubAggs(), nctx, depth+1, depth == 0 || onlyNestedAncestors)
		} else if spec.ReverseNested != nil {
			var rnNCtx *nestedCtx
			if rnPath, _ := spec.ReverseNested["path"].(string); strings.TrimSpace(rnPath) != "" {
				rnNCtx = &nestedCtx{nestedPath: strings.TrimSpace(rnPath)}
			}
			t.validateAggsDocValuesDepthWithParent(spec.SubAggs(), rnNCtx, depth+1, false)
		} else {
			t.validateAggsDocValuesDepthWithParent(spec.SubAggs(), nctx, depth+1, false)
		}
	}
}

type nestedCtx struct {
	nestedPath string
	elemVar    string
	inLambda   bool
	parent     *nestedCtx
}

func isInLambdaCtxR67(nctx *nestedCtx) bool {
	return nctx != nil && nctx.inLambda
}

func injectMultilineFlagRE2R67(pat string) string {
	if strings.HasPrefix(pat, "(?i)") {
		return "(?im)" + pat[4:]
	}
	if strings.HasPrefix(pat, "(?im)") || strings.HasPrefix(pat, "(?m)") || strings.HasPrefix(pat, "(?mi)") {
		return pat
	}
	return "(?m)" + pat
}

func flatArrayRegexpSQLR67(arrExpr, pat string) string {
	return fmt.Sprintf("(%s IS NOT NULL AND COALESCE(ARRAY_JOIN(%s, '\\n'), '') REGEXP %s)",
		arrExpr, arrExpr, quoteStr(injectMultilineFlagRE2R67(pat)))
}

func flatArrayExactCISQLR67(arrExpr, val string) string {
	pat := quoteStr("%\x1f" + escapeLikeLiteral(strings.ToLower(val)) + "\x1f%")
	return fmt.Sprintf("(%s IS NOT NULL AND CONCAT('\\x1f', lower(COALESCE(ARRAY_JOIN(%s, '\\x1f'), '')), '\\x1f') LIKE %s)",
		arrExpr, arrExpr, pat)
}

func (t *Transpiler) isBoundToNestedCtx(field string, b schema.FieldBinding, nctx *nestedCtx) bool {
	if nctx == nil || nctx.elemVar == "" || nctx.nestedPath == "" {
		return false
	}
	effField := field
	if b.AliasTarget != "" {
		effField = b.AliasTarget
	}
	return (b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath) ||
		strings.HasPrefix(effField, nctx.nestedPath+".")
}

// BuildSearchPlan compiles an Elasticsearch `SearchRequest` into a Doris `ExecutionPlan`.
func (t *Transpiler) BuildSearchPlan(req *esast.SearchRequest) (*ExecutionPlan, error) {
	t.unindexedFields = make(map[string]bool)
	t.searchErr = nil
	t.hasRuntimeOnlyNested = false
	if req != nil && req.Retriever != nil {
		esast.LowerRetrieverToSearchRequest(req)
	}
	if req != nil && req.Query == nil && len(req.SubSearches) > 0 {
		var shoulds []esast.Query
		for i := range req.SubSearches {
			if req.SubSearches[i].Query != nil {
				shoulds = append(shoulds, *req.SubSearches[i].Query)
			}
		}
		if len(shoulds) == 1 {
			qCopy := shoulds[0]
			req.Query = &qCopy
		} else if len(shoulds) > 1 {
			req.Query = &esast.Query{
				Bool: &esast.BoolQuery{
					Should:             shoulds,
					MinimumShouldMatch: 1,
				},
			}
		}
	}

	if req != nil && len(req.RuntimeMappings) > 0 {
		merged := make(map[string]esast.FieldProperty, len(t.Opts.RuntimeMappings)+len(req.RuntimeMappings))
		for k, v := range t.Opts.RuntimeMappings {
			merged[k] = v
		}
		for k, v := range req.RuntimeMappings {
			merged[k] = v
		}
		t.Opts.RuntimeMappings = merged
	}
	if err := t.validateDisallowExpensiveQueries(req); err != nil {
		return nil, err
	}

	from := 0
	if req.From != nil && *req.From > 0 {
		from = *req.From
	}
	size := 10
	if req.Size != nil {
		size = *req.Size
	}
	if size < 0 {
		size = 0
	}
	t.activeRequestSize = size

	aliasWhere := ""
	var afCompiled CompiledQuery
	if req.AliasFilter != nil {
		afQ := esast.Query(*req.AliasFilter)
		afCompiled = t.CompileQuery(&afQ, false, nil)
		if afCompiled.WhereSQL != "" && afCompiled.WhereSQL != "TRUE" {
			aliasWhere = afCompiled.WhereSQL
		}
	}
	t.activeAliasWhere = aliasWhere
	t.activeHasKNN = req != nil && (len(req.KNN) > 0 || queryContainsKNNTreeR63(req.Query))
	t.activeHasRescoreOrMinScore = req != nil && (len(req.Rescore) > 0 || req.MinScore != nil)

	mainQ := CompiledQuery{
		WhereSQL: "TRUE",
		ScoreSQL: "1.0",
	}
	safeScoreSQL := "1.0"
	nonScoreMainScoreSQL := "1.0"
	if req.Query != nil {
		prevTopLevelQueryKNN := t.topLevelQueryKNN
		if len(req.KNN) == 0 {
			t.topLevelQueryKNN = extractSoleKNNQueryR77(req.Query)
		} else {
			t.topLevelQueryKNN = nil
		}
		mainQ = t.CompileQuery(req.Query, true, nil)
		t.topLevelQueryKNN = prevTopLevelQueryKNN
		safeScoreSQL = mainQ.ScoreSQL
		nonScoreMainScoreSQL = mainQ.ScoreSQL
	}
	if len(req.KNN) > 0 {
		var knnWheres, knnSafeWheres, knnScores []string
		knnUsesFT := false
		prevTopKNN := t.inTopLevelKNN
		t.inTopLevelKNN = true
		for i := range req.KNN {
			kc := t.compileKNN(&req.KNN[i], true, nil)
			knnWheres = append(knnWheres, fmt.Sprintf("(%s)", kc.WhereSQL))
			knnSafeWheres = append(knnSafeWheres, fmt.Sprintf("(%s)", kc.EffectiveSafeWhere()))
			knnScores = append(knnScores, kc.ScoreSQL)
			knnUsesFT = knnUsesFT || kc.UsesFulltextMatch
		}
		t.inTopLevelKNN = prevTopKNN
		knnWhere := strings.Join(knnWheres, " OR ")
		knnSafeWhere := strings.Join(knnSafeWheres, " OR ")
		knnScore := strings.Join(knnScores, " + ")
		if req.Query == nil || mainQ.WhereSQL == "TRUE" {
			scoreSQL := knnScore
			if req.Query != nil && mainQ.ScoreSQL != "1.0" && mainQ.ScoreSQL != "0.0" {
				scoreSQL = fmt.Sprintf("((%s) + (%s))", mainQ.ScoreSQL, knnScore)
			}
			if req.Query != nil && nonScoreMainScoreSQL != "1.0" && nonScoreMainScoreSQL != "0.0" {
				nonScoreMainScoreSQL = fmt.Sprintf("((%s) + (%s))", nonScoreMainScoreSQL, knnScore)
			} else {
				nonScoreMainScoreSQL = knnScore
			}
			mainQ = CompiledQuery{
				WhereSQL:          knnWhere,
				SafeWhereSQL:      knnSafeWhere,
				ScoreSQL:          scoreSQL,
				UsesFulltextMatch: knnUsesFT,
			}
		} else {
			nonScoreMainScoreSQL = fmt.Sprintf("((%s) + (%s))", nonScoreMainScoreSQL, knnScore)
			mainQ = CompiledQuery{
				WhereSQL:          fmt.Sprintf("((%s) OR (%s))", mainQ.WhereSQL, knnWhere),
				SafeWhereSQL:      fmt.Sprintf("((%s) OR (%s))", mainQ.EffectiveSafeWhere(), knnSafeWhere),
				ScoreSQL:          fmt.Sprintf("((%s) + (%s))", mainQ.ScoreSQL, knnScore),
				UsesFulltextMatch: mainQ.UsesFulltextMatch || knnUsesFT,
			}
		}
		safeScoreSQL = nonScoreMainScoreSQL
	}

	userWhere := mainQ.EffectiveSafeWhere()
	if req.MinScore != nil && !queryContainsScript(req.Query) && !queryContainsNestedScoring(req.Query) {
		// Never emit Doris `score()` inside `mainQ.WhereSQL`, `mainQ.SafeWhereSQL`, or CTE
		// `base_matched` filters: Doris rejects `score()` in WHERE clauses and CTE predicates.
		minCond := fmt.Sprintf("(CAST(%s AS DOUBLE) >= %s)", nonScoreMainScoreSQL, strconv.FormatFloat(*req.MinScore, 'f', -1, 64))
		prevSafeWhere := mainQ.EffectiveSafeWhere()
		if mainQ.WhereSQL == "" || mainQ.WhereSQL == "TRUE" {
			mainQ.WhereSQL = minCond
			mainQ.SafeWhereSQL = minCond
		} else {
			mainQ.WhereSQL = fmt.Sprintf("((%s) AND %s)", mainQ.WhereSQL, minCond)
			mainQ.SafeWhereSQL = fmt.Sprintf("((%s) AND %s)", prevSafeWhere, minCond)
		}
		userWhere = mainQ.EffectiveSafeWhere()
	}
	if req != nil && req.Slice != nil {
		if sliceCond, okSlice := t.compileSlicePredicateR78(req.Slice); okSlice {
			if mainQ.WhereSQL == "" || mainQ.WhereSQL == "TRUE" {
				mainQ.WhereSQL = sliceCond
				mainQ.SafeWhereSQL = sliceCond
			} else {
				mainQ.WhereSQL = fmt.Sprintf("((%s) AND %s)", mainQ.WhereSQL, sliceCond)
				mainQ.SafeWhereSQL = fmt.Sprintf("((%s) AND %s)", mainQ.EffectiveSafeWhere(), sliceCond)
			}
			userWhere = mainQ.EffectiveSafeWhere()
		}
	}
	if aliasWhere != "" {
		if mainQ.WhereSQL == "" || mainQ.WhereSQL == "TRUE" {
			mainQ.WhereSQL = aliasWhere
			mainQ.SafeWhereSQL = afCompiled.EffectiveSafeWhere()
		} else {
			mainQ.WhereSQL = fmt.Sprintf("((%s) AND (%s))", mainQ.WhereSQL, aliasWhere)
			mainQ.SafeWhereSQL = fmt.Sprintf("((%s) AND (%s))", mainQ.EffectiveSafeWhere(), afCompiled.EffectiveSafeWhere())
		}
	}

	postFilterSQL := "TRUE"
	postFilterSafeSQL := "TRUE"
	pfUsesFulltextMatch := false
	if req.PostFilter != nil {
		pfCompiled := t.CompileQuery(req.PostFilter, false, nil)
		postFilterSQL = pfCompiled.WhereSQL
		postFilterSafeSQL = pfCompiled.EffectiveSafeWhere()
		pfUsesFulltextMatch = pfCompiled.UsesFulltextMatch
	}

	maxWin := t.effectiveMaxResultWindow()
	if len(req.SearchAfter) > 0 {
		if size > maxWin {
			return nil, fmt.Errorf("illegal_argument_exception: Result window is too large, from + size must be less than or equal to: [%d] but was [%d]. See the scroll api for a more efficient way to request large data sets. This limit can be set by changing the [index.max_result_window] index level setting.", maxWin, size) //nolint:staticcheck // ES exact error message
		}
	} else if from > maxWin || size > maxWin || from > maxWin-size {
		actualWin := new(big.Int).Add(big.NewInt(int64(from)), big.NewInt(int64(size)))
		return nil, fmt.Errorf("illegal_argument_exception: Result window is too large, from + size must be less than or equal to: [%d] but was [%s]. See the scroll api for a more efficient way to request large data sets. This limit can be set by changing the [index.max_result_window] index level setting.", maxWin, actualWin.String()) //nolint:staticcheck // ES exact error message
	}
	if err := t.validateDocvalueAndScriptFieldLimits(req.DocvalueFields, req.ScriptFields); err != nil {
		return nil, err
	}
	if err := t.validateCollapseRequest(req); err != nil {
		return nil, err
	}

	for _, dvf := range req.DocvalueFields {
		if dvf.Field != "" && !strings.HasPrefix(dvf.Field, "_") && !strings.ContainsAny(dvf.Field, "*?") {
			b := t.Schema.ResolveEffectiveField(dvf.Field, true)
			t.checkFieldDocValues(dvf.Field, b)
		}
	}
	for _, sf := range req.ScriptFields {
		t.checkScriptDocValues(sf, nil)
	}
	if req.Collapse != nil {
		for _, ih := range req.Collapse.InnerHits {
			for _, dvf := range ih.DocvalueFields {
				if dvf.Field != "" && !strings.HasPrefix(dvf.Field, "_") && !strings.ContainsAny(dvf.Field, "*?") {
					b := t.Schema.ResolveEffectiveField(dvf.Field, true)
					t.checkFieldDocValues(dvf.Field, b)
				}
			}
			for _, sf := range ih.ScriptFields {
				t.checkScriptDocValues(sf, nil)
			}
		}
	}
	effSorts := t.effectiveSortsForRequest(req)
	orderBy := t.compileOrderByWithAfter(effSorts, req.SearchAfter)
	if req.Collapse != nil && req.Collapse.Field != "" {
		bCollapse := t.Schema.ResolveEffectiveField(req.Collapse.Field, true)
		t.checkFieldDocValues(req.Collapse.Field, bCollapse)
	}

	plan := &ExecutionPlan{}
	var flatTotalHitsExpr string
	if size > 0 {
		scoreExpr := mainQ.ScoreSQL
		useDorisScore := !t.activeHasKNN && !t.activeHasRescoreOrMinScore && len(req.KNN) == 0 && len(req.Rescore) == 0 && mainQ.UsesFulltextMatch &&
			!afCompiled.UsesFulltextMatch && !pfUsesFulltextMatch &&
			t.Opts.UseDoris4SearchFunc &&
			req.MinScore == nil && req.Collapse == nil && req.PIT == nil &&
			len(req.SearchAfter) == 0 && isScorePrimarySortR81(effSorts) &&
			!queryHasCustomScoringWrapperR83(req.Query) &&
			querySupportsNativeDorisScoreForSchemaWithRTR89(req.Query, t.Schema, t.Opts.RuntimeMappings)
		if useDorisScore {
			scoreExpr = "score()"
		}
		escapedDB := schema.EscapeDorisBacktickIdent(t.Schema.DorisDB)
		escapedTable := schema.EscapeDorisBacktickIdent(t.Schema.DorisTable)
		totalHitsExpr := "COUNT(*) OVER() AS `_total_hits`"
		if !req.ShouldTrackTotalHits() {
			totalHitsExpr = "CAST(-1 AS BIGINT) AS `_total_hits`"
		}
		var saPred string
		if len(req.SearchAfter) > 0 {
			from = 0
			saScoreExpr := "`_score`"
			saPred = t.compileSearchAfterPredicate(effSorts, req.SearchAfter, saScoreExpr)
		}
		if req.Collapse != nil && req.Collapse.Field != "" {
			bCollapse := t.Schema.ResolveEffectiveField(req.Collapse.Field, true)
			collapseCol := t.sqlColumnRef(req.Collapse.Field, true, nil)
			if t.isAutoPartitionDateField(bCollapse) {
				collapseCol = t.autoPartitionEpochExprForBinding(req.Collapse.Field, bCollapse)
			} else if bCollapse.Kind == schema.StoragePromotedArray || bCollapse.Kind == schema.StorageNestedSubfield {
				if arrCol := bCollapse.EffectiveArrayColumn(true); arrCol != "" {
					collapseCol = fmt.Sprintf("element_at(`%s`, 1)", arrCol)
				}
			}
			preCollapseWhere := fmt.Sprintf("`__DORIS_DELETE_SIGN__` = 0 AND (%s) AND (%s)", mainQ.WhereSQL, postFilterSQL)
			outerCollapseWhere := fmt.Sprintf("`_collapse_rn` = 1 OR %s IS NULL", collapseCol)
			if saPred != "" && saPred != "TRUE" {
				outerCollapseWhere = fmt.Sprintf("(%s) AND (%s)", outerCollapseWhere, saPred)
			}
			plan.CollapseMaxScoreSQL = fmt.Sprintf(
				"SELECT CAST(MAX(`_score`) AS DOUBLE) AS `_overall_max_score` FROM (SELECT CAST(%s AS DOUBLE) AS `_score` FROM `%s`.`%s` WHERE %s) `_scored`",
				nonScoreMainScoreSQL,
				escapedDB,
				escapedTable,
				preCollapseWhere,
			)
			winCols := t.collectWindowSelectColsR80(collapseCol, orderBy, saPred)
			plan.HitsSQL = fmt.Sprintf(
				"SELECT `_id`, `_version`, %s, `_score`, `_total_hits` "+
					"FROM ("+
					"SELECT %s, `_score`, `_total_hits`, "+
					"ROW_NUMBER() OVER (PARTITION BY %s ORDER BY %s) AS `_collapse_rn` "+
					"FROM ("+
					"SELECT %s, CAST(%s AS DOUBLE) AS `_score`, %s "+
					"FROM `%s`.`%s` "+
					"WHERE %s"+
					") `_scored`"+
					") `_collapsed` "+
					"WHERE %s "+
					"ORDER BY %s "+
					"LIMIT %d OFFSET %d",
				t.hitsSourceSelectExprR80(),
				winCols,
				collapseCol,
				orderBy,
				winCols,
				nonScoreMainScoreSQL,
				totalHitsExpr,
				escapedDB,
				escapedTable,
				preCollapseWhere,
				outerCollapseWhere,
				orderBy,
				size,
				from,
			)
		} else if saPred != "" && saPred != "TRUE" && !strings.Contains(saPred, "`_score`") {
			whereClause := fmt.Sprintf("`__DORIS_DELETE_SIGN__` = 0 AND (%s) AND (%s) AND (%s)", mainQ.WhereSQL, postFilterSQL, saPred)
			flatTotalHitsExpr = totalHitsExpr
			if req.ShouldTrackTotalHits() {
				flatTotalHitsExpr = "CAST(-1 AS BIGINT) AS `_total_hits`"
			}
			plan.HitsSQL = fmt.Sprintf(
				"SELECT `_id`, `_version`, %s, CAST(%s AS DOUBLE) AS `_score`, "+
					"%s "+
					"FROM `%s`.`%s` "+
					"WHERE %s "+
					"ORDER BY %s "+
					"LIMIT %d OFFSET 0",
				t.hitsSourceSelectExprR80(),
				scoreExpr,
				flatTotalHitsExpr,
				escapedDB,
				escapedTable,
				whereClause,
				orderBy,
				size,
			)
		} else if saPred != "" && saPred != "TRUE" {
			preAfterWhere := fmt.Sprintf("`__DORIS_DELETE_SIGN__` = 0 AND (%s) AND (%s)", mainQ.WhereSQL, postFilterSQL)
			winCols := t.collectWindowSelectColsR80("", orderBy, saPred)
			plan.HitsSQL = fmt.Sprintf(
				"SELECT `_id`, `_version`, %s, `_score`, `_total_hits` "+
					"FROM ("+
					"SELECT %s, CAST(%s AS DOUBLE) AS `_score`, %s "+
					"FROM `%s`.`%s` "+
					"WHERE %s"+
					") `_scored` "+
					"WHERE %s "+
					"ORDER BY %s "+
					"LIMIT %d OFFSET %d",
				t.hitsSourceSelectExprR80(),
				winCols,
				nonScoreMainScoreSQL,
				totalHitsExpr,
				escapedDB,
				escapedTable,
				preAfterWhere,
				saPred,
				orderBy,
				size,
				from,
			)
		} else {
			whereClause := fmt.Sprintf("`__DORIS_DELETE_SIGN__` = 0 AND (%s) AND (%s)", mainQ.WhereSQL, postFilterSQL)
			flatTotalHitsExpr = totalHitsExpr
			hitsOrderBy := orderBy
			if useDorisScore {
				// Doris 4.1 Nereids rejects `COUNT(*) OVER()` in the same SELECT block as native `score()`,
				// and its `score()` TopN pushdown requires exactly one ordering expression (`ORDER BY `_score` DESC`).
				flatTotalHitsExpr = "CAST(-1 AS BIGINT) AS `_total_hits`"
				hitsOrderBy = "`_score` DESC"
			}
			scoreSelect := fmt.Sprintf("CAST(%s AS DOUBLE) AS `_score`", scoreExpr)
			if scoreExpr == "score()" {
				scoreSelect = "score() AS `_score`"
			}
			plan.HitsSQL = fmt.Sprintf(
				"SELECT `_id`, `_version`, %s, %s, "+
					"%s "+
					"FROM `%s`.`%s` "+
					"WHERE %s "+
					"ORDER BY %s "+
					"LIMIT %d OFFSET %d",
				t.hitsSourceSelectExprR80(),
				scoreSelect,
				flatTotalHitsExpr,
				escapedDB,
				escapedTable,
				whereClause,
				hitsOrderBy,
				size,
				from,
			)
		}
	}

	t.activeMainScoreSQL = safeScoreSQL
	aggs := req.EffectiveAggs()
	t.validateAggsDocValues(aggs, nil)
	t.validateRound62AggTree(aggs, nil, nil)
	if len(aggs) > 0 || size == 0 {
		plan.AggsSQL = t.buildAggsCTESQL(mainQ.WhereSQL, userWhere, aliasWhere, postFilterSafeSQL, aggs)
	}
	if plan.AggsSQL == "" && req.ShouldTrackTotalHits() && flatTotalHitsExpr == "CAST(-1 AS BIGINT) AS `_total_hits`" {
		plan.TotalCountSQL = t.buildAggsCTESQL(mainQ.WhereSQL, userWhere, aliasWhere, postFilterSafeSQL, nil)
	}

	if len(t.unindexedFields) > 0 {
		fields := make([]string, 0, len(t.unindexedFields))
		for f := range t.unindexedFields {
			fields = append(fields, f)
		}
		sort.Strings(fields)
		plan.UnindexedVariantFields = fields
	}
	if t.searchErr != nil {
		return nil, t.searchErr
	}
	plan.NeedsRuntimeEval = t.hasRuntimeOnlyNested
	if len(plan.HitsSQL)+len(plan.AggsSQL)+len(plan.CollapseMaxScoreSQL) > maxTotalCompiledBytes {
		return nil, esTranspilerError(fmt.Sprintf("too_many_clauses: generated SQL plan size exceeds maximum (%d bytes)", maxTotalCompiledBytes))
	}

	return plan, nil
}

func extractSoleKNNQueryR77(q *esast.Query) *esast.KNNQuery {
	var found *esast.KNNQuery
	var count int
	var walk func(cur *esast.Query, depth int)
	walk = func(cur *esast.Query, depth int) {
		if cur == nil || depth > 16 || count > 1 {
			return
		}
		if cur.KNN != nil {
			found = cur.KNN
			count++
			return
		}
		if cur.ConstantScore != nil {
			f := cur.ConstantScore.Filter
			walk(&f, depth+1)
			return
		}
		if cur.Bool != nil {
			if len(cur.Bool.Should) > 0 {
				count = 2
				return
			}
			for i := range cur.Bool.Must {
				walk(&cur.Bool.Must[i], depth+1)
			}
			for i := range cur.Bool.Filter {
				walk(&cur.Bool.Filter[i], depth+1)
			}
		}
	}
	walk(q, 0)
	if count == 1 {
		return found
	}
	return nil
}

func (t *Transpiler) compileSlicePredicateR78(s *esast.SliceSpec) (string, bool) {
	if t == nil || t.Schema == nil || s == nil || s.Max <= 1 || s.ID < 0 || s.ID >= s.Max {
		return "", false
	}
	sf := strings.TrimSpace(s.Field)
	if sf == "" || sf == "_id" {
		return fmt.Sprintf("(ABS(CAST(MURMUR_HASH3_32(`_id`) AS BIGINT)) %% %d = %d)", s.Max, s.ID), true
	}
	b := t.Schema.ResolveEffectiveField(sf, false)
	if b.Kind != schema.StoragePromotedScalar || b.ColumnName == "" || t.isAutoPartitionDateField(b) {
		return "", false
	}
	colRef := "`" + schema.EscapeDorisBacktickIdent(b.ColumnName) + "`"
	argExpr := colRef
	switch strings.ToLower(strings.TrimSpace(b.ESType)) {
	case "keyword", "text", "ip", "constant_keyword":
	default:
		argExpr = fmt.Sprintf("CAST(%s AS STRING)", colRef)
	}
	return fmt.Sprintf("(%s IS NOT NULL AND ABS(CAST(MURMUR_HASH3_32(%s) AS BIGINT)) %% %d = %d)", colRef, argExpr, s.Max, s.ID), true
}

func (t *Transpiler) hitsSourceSelectExprR80() string {
	if t != nil && t.Opts.SkipSourceColumn {
		return "'' AS `_source`"
	}
	return "`_source`"
}

func isScorePrimarySortR81(effSorts []esast.SortSpec) bool {
	if len(effSorts) == 0 {
		return true
	}
	return len(effSorts) == 1 && effSorts[0].Entry.Field == "_score" && !strings.EqualFold(effSorts[0].Entry.Order, "asc")
}

func (t *Transpiler) collectWindowSelectColsR80(exprs ...string) string {
	cols := []string{"`_id`", "`_version`"}
	seen := map[string]bool{"_id": true, "_version": true}
	if t == nil || !t.Opts.SkipSourceColumn {
		cols = append(cols, "`_source`")
		seen["_source"] = true
	}
	var allowedCols map[string]bool
	if t != nil && t.Schema != nil {
		allowedCols = make(map[string]bool, len(t.Schema.Fields)+len(t.Schema.NestedRoots)+12)
		allowedCols["_source"] = true
		allowedCols["_doc"] = true
		allowedCols["_routing"] = true
		allowedCols["_indexed_at"] = true
		allowedCols["_all_text"] = true
		allowedCols["_ignored"] = true
		allowedCols["__tsid"] = true
		allowedCols["__tsid_key"] = true
		allowedCols["__DORIS_DELETE_SIGN__"] = true
		for _, b := range t.Schema.Fields {
			if b.ColumnName != "" {
				allowedCols[b.ColumnName] = true
			}
			if b.KeywordCompanion != "" {
				allowedCols[b.KeywordCompanion] = true
			}
			if b.PrefilterArrayCol != "" {
				allowedCols[b.PrefilterArrayCol] = true
			}
		}
		for _, corrCol := range t.Schema.NestedRoots {
			if corrCol != "" {
				allowedCols[corrCol] = true
			}
		}
	}
	isAllowedIdent := func(ident string) bool {
		if ident == "" || seen[ident] {
			return false
		}
		if allowedCols != nil && allowedCols[ident] {
			return true
		}
		switch ident {
		case "_source", "_doc", "_routing", "_indexed_at", "_all_text", "_ignored", "__tsid", "__tsid_key", "__DORIS_DELETE_SIGN__":
			return true
		}
		return strings.HasPrefix(ident, "f__") || strings.HasPrefix(ident, "n__") || strings.HasPrefix(ident, "r__")
	}
	for _, ex := range exprs {
		inSingle := false
		for i := 0; i < len(ex); i++ {
			ch := ex[i]
			if inSingle {
				if ch == '\\' && i+1 < len(ex) {
					i++
					continue
				}
				if ch == '\'' {
					if i+1 < len(ex) && ex[i+1] == '\'' {
						i++
						continue
					}
					inSingle = false
				}
				continue
			}
			if ch == '\'' {
				inSingle = true
				continue
			}
			if ch == '`' {
				j := i + 1
				for j < len(ex) {
					if ex[j] == '`' {
						if j+1 < len(ex) && ex[j+1] == '`' {
							j += 2
							continue
						}
						break
					}
					j++
				}
				if j < len(ex) {
					ident := strings.ReplaceAll(ex[i+1:j], "``", "`")
					if isAllowedIdent(ident) {
						seen[ident] = true
						cols = append(cols, "`"+schema.EscapeDorisBacktickIdent(ident)+"`")
					}
					i = j
				}
			}
		}
	}
	return strings.Join(cols, ", ")
}

func nonUnitBoostR83(b *float64) bool {
	return b != nil && *b != 1.0
}

func (t *Transpiler) autoPartitionEpochExprForBinding(field string, b schema.FieldBinding) string {
	if b.ESType == "date_nanos" {
		return t.autoPartitionEpochScaledSQLExpr(field, b, 1_000_000)
	}
	return t.autoPartitionEpochMillisSQLExpr(field, b)
}

func fieldEntryHasCaretBoostR85(fields []string) bool {
	for _, f := range fields {
		if strings.Contains(f, "^") {
			return true
		}
	}
	return false
}

// QueryCanUseNativeDorisScoreForSchemaWithRTR93 returns true when the request can use
// Doris 4.1 native `score()` pushdown under `idxSchema` and the effective runtime mappings
// (merging `runtimeMappings` with request-level `req.RuntimeMappings`, where request-level wins).
func QueryCanUseNativeDorisScoreForSchemaWithRTR93(req *esast.SearchRequest, idxSchema *schema.IndexSchema, runtimeMappings map[string]esast.FieldProperty) bool {
	if idxSchema == nil || !QueryCanUseNativeDorisScoreR86(req) {
		return false
	}
	effRT := runtimeMappings
	if len(req.RuntimeMappings) > 0 {
		if len(effRT) == 0 {
			effRT = req.RuntimeMappings
		} else {
			merged := make(map[string]esast.FieldProperty, len(effRT)+len(req.RuntimeMappings))
			for k, v := range effRT {
				merged[k] = v
			}
			for k, v := range req.RuntimeMappings {
				merged[k] = v
			}
			effRT = merged
		}
	}
	return querySupportsNativeDorisScoreForSchemaWithRTR89(req.Query, idxSchema, effRT)
}

func hasNonZeroFuzzinessR88(f any) bool {
	if f == nil {
		return false
	}
	switch tv := f.(type) {
	case string:
		s := strings.TrimSpace(tv)
		return s != "" && s != "0"
	case float64:
		return tv != 0
	case int:
		return tv != 0
	case int64:
		return tv != 0
	case json.Number:
		s := strings.TrimSpace(tv.String())
		return s != "" && s != "0"
	default:
		return true
	}
}

func isDorisNativeAnalyzerR88(idxSchema *schema.IndexSchema, effAnalyzer string) bool {
	an := strings.ToLower(strings.TrimSpace(effAnalyzer))
	if an == "" {
		return true
	}
	if idxSchema != nil && idxSchema.AnalysisConfig != nil {
		if _, isCustom := idxSchema.AnalysisConfig.AnalyzerDefs[effAnalyzer]; isCustom {
			return false
		}
		if _, isCustom := idxSchema.AnalysisConfig.AnalyzerDefs[an]; isCustom {
			return false
		}
	}
	switch an {
	case "standard", "simple", "english", "stop":
		return true
	default:
		return false
	}
}

func isRuntimeShadowedR90(rawField, strippedField string, runtimeMappings map[string]esast.FieldProperty, idxSchema *schema.IndexSchema) bool {
	checkMap := func(m map[string]esast.FieldProperty) bool {
		if len(m) == 0 {
			return false
		}
		if rawField != "" {
			if _, ok := m[rawField]; ok {
				return true
			}
		}
		if strippedField != "" {
			if _, ok := m[strippedField]; ok {
				return true
			}
			if _, ok := m[strings.TrimSuffix(strippedField, ".keyword")]; ok {
				return true
			}
		}
		return false
	}
	if checkMap(runtimeMappings) {
		return true
	}
	if idxSchema != nil && idxSchema.RawMapping != nil && checkMap(idxSchema.RawMapping.Runtime) {
		return true
	}
	return false
}

func hasUnsupportedNativeScoreQuerySyntaxR96(q string) bool {
	if containsUnitSepR95(q) || strings.ContainsAny(q, "~:*?/[]{-!") {
		return true
	}
	for _, tok := range strings.FieldsFunc(q, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '(' || r == ')' || r == '+' || r == '|'
	}) {
		if tok == "NOT" {
			return true
		}
	}
	return false
}

func isDorisNativeScoreFieldWithRTR89(idxSchema *schema.IndexSchema, runtimeMappings map[string]esast.FieldProperty, rawField, explicitAnalyzer string, queryVal any) bool {
	if queryVal != nil && containsUnitSepR95(fmt.Sprintf("%v", queryVal)) {
		return false
	}
	trimmedRaw := strings.TrimSpace(rawField)
	field := strings.TrimSpace(strings.SplitN(rawField, "^", 2)[0])
	if isRuntimeShadowedR90(trimmedRaw, field, runtimeMappings, idxSchema) {
		return false
	}
	if field == "" || strings.Contains(field, "*") {
		return false
	}
	if field == "_all_text" {
		return isDorisNativeAnalyzerR88(idxSchema, explicitAnalyzer)
	}
	if idxSchema == nil {
		return false
	}
	b := idxSchema.ResolveEffectiveField(field, strings.HasSuffix(field, ".keyword"))
	if b.NotIndexed || b.EnabledFalse || b.Kind != schema.StoragePromotedScalar || b.ColumnName == "" {
		return false
	}
	if !schema.IsTextLikeESType(b.ESType) {
		return false
	}
	if isExactKeywordField(field, b) {
		return false
	}
	effAn := strings.TrimSpace(explicitAnalyzer)
	if effAn == "" {
		effAn = effectiveFieldSearchAnalyzer(b)
	}
	if !isDorisNativeAnalyzerR88(idxSchema, effAn) {
		return false
	}
	if queryVal != nil && (effAn == "" || strings.EqualFold(effAn, "standard")) {
		qStr := fmt.Sprintf("%v", queryVal)
		if hasInternalUnderscoreToken(TokenizeByAnalyzer(qStr, effAn)) {
			return false
		}
	}
	return true
}

func isNativePhraseScoreFieldR91(idxSchema *schema.IndexSchema, runtimeMappings map[string]esast.FieldProperty, rawField, explicitAnalyzer string, queryVal any, isPrefix bool) bool {
	if !isDorisNativeScoreFieldWithRTR89(idxSchema, runtimeMappings, rawField, explicitAnalyzer, queryVal) {
		return false
	}
	field := strings.TrimSpace(strings.SplitN(rawField, "^", 2)[0])
	if field == "_all_text" {
		return !strings.EqualFold(strings.TrimSpace(explicitAnalyzer), "english")
	}
	b := idxSchema.ResolveEffectiveField(field, strings.HasSuffix(field, ".keyword"))
	if isPrefix && b.ESType == "search_as_you_type" {
		return false
	}
	effAn := strings.TrimSpace(explicitAnalyzer)
	if effAn == "" {
		effAn = effectiveFieldSearchAnalyzer(b)
	}
	return !strings.EqualFold(effAn, "english")
}

func querySupportsNativeDorisScoreForSchemaWithRTR89(q *esast.Query, idxSchema *schema.IndexSchema, runtimeMappings map[string]esast.FieldProperty) bool {
	if q == nil {
		return true
	}
	for field, m := range q.Match {
		if hasNonZeroFuzzinessR88(m.Fuzziness) || !isDorisNativeScoreFieldWithRTR89(idxSchema, runtimeMappings, field, m.Analyzer, m.Query) {
			return false
		}
	}
	for field, p := range q.MatchPhrase {
		if strings.Contains(p.Query, "~") || !isNativePhraseScoreFieldR91(idxSchema, runtimeMappings, field, p.Analyzer, p.Query, false) {
			return false
		}
	}
	for field, p := range q.MatchPhrasePrefix {
		if p.Slop > 0 || strings.Contains(p.Query, "~") || !isNativePhraseScoreFieldR91(idxSchema, runtimeMappings, field, p.Analyzer, p.Query, true) {
			return false
		}
	}
	for field, m := range q.MatchBoolPrefix {
		if hasNonZeroFuzzinessR88(m.Fuzziness) || !isDorisNativeScoreFieldWithRTR89(idxSchema, runtimeMappings, field, m.Analyzer, m.Query) {
			return false
		}
	}
	for field, m := range q.Common {
		if !isDorisNativeScoreFieldWithRTR89(idxSchema, runtimeMappings, field, m.Analyzer, m.Query) {
			return false
		}
	}
	if q.MultiMatch != nil {
		mmType := strings.ToLower(strings.TrimSpace(q.MultiMatch.Type))
		mmIsPhrase := mmType == "phrase" || mmType == "phrase_prefix"
		mmQueryStr := fmt.Sprintf("%v", q.MultiMatch.Query)
		if hasNonZeroFuzzinessR88(q.MultiMatch.Fuzziness) || len(q.MultiMatch.Fields) == 0 || q.MultiMatch.Slop > 0 || (q.MultiMatch.Query != nil && strings.Contains(mmQueryStr, "~")) {
			return false
		}
		for _, f := range q.MultiMatch.Fields {
			if mmIsPhrase {
				if !isNativePhraseScoreFieldR91(idxSchema, runtimeMappings, f, q.MultiMatch.Analyzer, q.MultiMatch.Query, mmType == "phrase_prefix") {
					return false
				}
			} else if !isDorisNativeScoreFieldWithRTR89(idxSchema, runtimeMappings, f, q.MultiMatch.Analyzer, q.MultiMatch.Query) {
				return false
			}
		}
	}
	if q.CombinedFields != nil {
		if len(q.CombinedFields.Fields) == 0 {
			return false
		}
		for _, f := range q.CombinedFields.Fields {
			if !isDorisNativeScoreFieldWithRTR89(idxSchema, runtimeMappings, f, "", q.CombinedFields.Query) {
				return false
			}
		}
	}
	if q.QueryString != nil {
		if hasNonZeroFuzzinessR88(q.QueryString.Fuzziness) ||
			strings.TrimSpace(q.QueryString.QuoteAnalyzer) != "" ||
			q.QueryString.PhraseSlop > 0 ||
			hasUnsupportedNativeScoreQuerySyntaxR96(q.QueryString.Query) ||
			hasInternalUnderscoreToken(TokenizeByAnalyzer(q.QueryString.Query, q.QueryString.Analyzer)) {
			return false
		}
		fields := q.QueryString.Fields
		if len(fields) == 0 && q.QueryString.DefaultField != "" {
			fields = []string{q.QueryString.DefaultField}
		}
		if len(fields) == 0 {
			return false
		}
		for _, f := range fields {
			if !isDorisNativeScoreFieldWithRTR89(idxSchema, runtimeMappings, f, q.QueryString.Analyzer, q.QueryString.Query) {
				return false
			}
		}
	}
	if q.SimpleQueryString != nil {
		if hasNonZeroFuzzinessR88(q.SimpleQueryString.Fuzziness) ||
			strings.TrimSpace(q.SimpleQueryString.QuoteAnalyzer) != "" ||
			q.SimpleQueryString.PhraseSlop > 0 ||
			hasUnsupportedNativeScoreQuerySyntaxR96(q.SimpleQueryString.Query) ||
			hasInternalUnderscoreToken(TokenizeByAnalyzer(q.SimpleQueryString.Query, q.SimpleQueryString.Analyzer)) {
			return false
		}
		fields := q.SimpleQueryString.Fields
		if len(fields) == 0 && q.SimpleQueryString.DefaultField != "" {
			fields = []string{q.SimpleQueryString.DefaultField}
		}
		if len(fields) == 0 {
			return false
		}
		for _, f := range fields {
			if !isDorisNativeScoreFieldWithRTR89(idxSchema, runtimeMappings, f, q.SimpleQueryString.Analyzer, q.SimpleQueryString.Query) {
				return false
			}
		}
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		if !querySupportsNativeDorisScoreForSchemaWithRTR89(q.Wrapper.Decoded, idxSchema, runtimeMappings) {
			return false
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if !querySupportsNativeDorisScoreForSchemaWithRTR89(&q.Bool.Must[i], idxSchema, runtimeMappings) {
				return false
			}
		}
		for i := range q.Bool.Should {
			if !querySupportsNativeDorisScoreForSchemaWithRTR89(&q.Bool.Should[i], idxSchema, runtimeMappings) {
				return false
			}
		}
		for i := range q.Bool.Filter {
			if queryContainsAnyFulltextR97(&q.Bool.Filter[i]) {
				return false
			}
		}
		for i := range q.Bool.MustNot {
			if queryContainsAnyFulltextR97(&q.Bool.MustNot[i]) {
				return false
			}
		}
	}
	return true
}

func queryContainsAnyFulltextR97(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if len(q.Match) > 0 || len(q.MatchPhrase) > 0 || len(q.MatchPhrasePrefix) > 0 ||
		len(q.MatchBoolPrefix) > 0 || q.MultiMatch != nil || q.QueryString != nil ||
		q.SimpleQueryString != nil || q.CombinedFields != nil || len(q.Common) > 0 ||
		q.MoreLikeThis != nil || q.Intervals != nil || q.SpanTerm != nil ||
		q.SpanNear != nil || q.SpanOr != nil || q.SpanNot != nil ||
		q.SpanFirst != nil || q.SpanMulti != nil || q.SpanContaining != nil ||
		q.SpanWithin != nil || q.FieldMaskingSpan != nil {
		return true
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryContainsAnyFulltextR97(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryContainsAnyFulltextR97(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryContainsAnyFulltextR97(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryContainsAnyFulltextR97(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		return queryContainsAnyFulltextR97(q.FunctionScore.Query)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		return queryContainsAnyFulltextR97(q.ScriptScore.Query)
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		return queryContainsAnyFulltextR97(q.Pinned.Organic)
	}
	if q.ConstantScore != nil {
		return queryContainsAnyFulltextR97(&q.ConstantScore.Filter)
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryContainsAnyFulltextR97(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil {
		return queryContainsAnyFulltextR97(&q.Boosting.Positive) || queryContainsAnyFulltextR97(&q.Boosting.Negative)
	}
	if q.Nested != nil {
		return queryContainsAnyFulltextR97(&q.Nested.Query)
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		return queryContainsAnyFulltextR97(q.Wrapper.Decoded)
	}
	return false
}

func QueryCanUseNativeDorisScoreR86(req *esast.SearchRequest) bool {
	if req == nil || req.Query == nil {
		return false
	}
	if len(req.KNN) > 0 || len(req.Rescore) > 0 || req.MinScore != nil || req.Collapse != nil || req.PIT != nil || len(req.SearchAfter) > 0 {
		return false
	}
	if req.PostFilter != nil && queryContainsAnyFulltextR97(req.PostFilter) {
		return false
	}
	if req.AliasFilter != nil && queryContainsAnyFulltextR97(req.AliasFilter) {
		return false
	}
	if !isScorePrimarySortR81(req.Sort) && len(req.Sort) > 0 {
		return false
	}
	return queryContainsFulltextMatchR86(req.Query) && !queryHasCustomScoringWrapperR83(req.Query)
}

func queryHasCustomScoringWrapperR83(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.FunctionScore != nil || q.ScriptScore != nil || q.Boosting != nil ||
		q.RankFeature != nil || q.DistanceFeature != nil || q.Pinned != nil ||
		q.Hybrid != nil || q.DisMax != nil || q.Nested != nil ||
		q.KNN != nil || q.HasChild != nil || q.HasParent != nil ||
		q.SparseVector != nil || q.MoreLikeThis != nil || q.Percolate != nil || q.Rule != nil ||
		q.Intervals != nil || q.SpanTerm != nil || q.SpanNear != nil || q.SpanOr != nil ||
		q.SpanNot != nil || q.SpanFirst != nil || q.SpanMulti != nil ||
		q.SpanContaining != nil || q.SpanWithin != nil || q.FieldMaskingSpan != nil {
		return true
	}
	if q.ConstantScore != nil {
		return true
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		if queryHasCustomScoringWrapperR83(q.Wrapper.Decoded) {
			return true
		}
	}
	if q.MultiMatch != nil {
		if nonUnitBoostR83(q.MultiMatch.Boost) || fieldEntryHasCaretBoostR85(q.MultiMatch.Fields) || q.MultiMatch.TieBreaker != nil {
			return true
		}
		mmType := strings.ToLower(strings.TrimSpace(q.MultiMatch.Type))
		if mmType == "" || mmType == "best_fields" || mmType == "cross_fields" {
			if len(q.MultiMatch.Fields) > 1 {
				return true
			}
			for _, f := range q.MultiMatch.Fields {
				if strings.Contains(f, "*") {
					return true
				}
			}
		}
	}
	if q.CombinedFields != nil && (nonUnitBoostR83(q.CombinedFields.Boost) || fieldEntryHasCaretBoostR85(q.CombinedFields.Fields)) {
		return true
	}
	if q.MatchBoolPrefix != nil {
		for _, m := range q.MatchBoolPrefix {
			if (m.HasBoost && m.Boost != 1.0) || (m.Boost != 0 && m.Boost != 1.0) {
				return true
			}
		}
	}
	if q.Common != nil {
		for _, m := range q.Common {
			if (m.HasBoost && m.Boost != 1.0) || (m.Boost != 0 && m.Boost != 1.0) {
				return true
			}
		}
	}
	if q.QueryString != nil && (nonUnitBoostR83(q.QueryString.Boost) || q.QueryString.TieBreaker != nil || fieldEntryHasCaretBoostR85(q.QueryString.Fields) || strings.Contains(q.QueryString.Query, "^")) {
		return true
	}
	if q.SimpleQueryString != nil && (nonUnitBoostR83(q.SimpleQueryString.Boost) || q.SimpleQueryString.TieBreaker != nil || fieldEntryHasCaretBoostR85(q.SimpleQueryString.Fields) || strings.Contains(q.SimpleQueryString.Query, "^")) {
		return true
	}
	for _, m := range q.Match {
		if (m.HasBoost && m.Boost != 1.0) || (m.Boost != 0 && m.Boost != 1.0) {
			return true
		}
	}
	for _, p := range q.MatchPhrase {
		if (p.HasBoost && p.Boost != 1.0) || (p.Boost != 0 && p.Boost != 1.0) {
			return true
		}
	}
	for _, p := range q.MatchPhrasePrefix {
		if (p.HasBoost && p.Boost != 1.0) || (p.Boost != 0 && p.Boost != 1.0) {
			return true
		}
	}
	for _, ts := range q.TermsSet {
		if ts.Boost != nil && *ts.Boost != 1.0 {
			return true
		}
	}
	if q.Type != nil && nonUnitBoostR83(q.Type.Boost) {
		return true
	}
	if q.ParentID != nil && nonUnitBoostR83(q.ParentID.Boost) {
		return true
	}
	for _, tm := range q.Term {
		if (tm.HasBoost && tm.Boost != 1.0) || (tm.Boost != 0 && tm.Boost != 1.0) {
			return true
		}
	}
	if q.Terms != nil && ((q.Terms.HasBoost && q.Terms.Boost != 1.0) || (q.Terms.Boost != 0 && q.Terms.Boost != 1.0)) {
		return true
	}
	for _, pr := range q.Prefix {
		if (pr.HasBoost && pr.Boost != 1.0) || (pr.Boost != 0 && pr.Boost != 1.0) {
			return true
		}
	}
	for _, wc := range q.Wildcard {
		if (wc.HasBoost && wc.Boost != 1.0) || (wc.Boost != 0 && wc.Boost != 1.0) {
			return true
		}
	}
	for _, rx := range q.Regexp {
		if (rx.HasBoost && rx.Boost != 1.0) || (rx.Boost != 0 && rx.Boost != 1.0) {
			return true
		}
	}
	for _, fz := range q.Fuzzy {
		if (fz.HasBoost && fz.Boost != 1.0) || (fz.Boost != 0 && fz.Boost != 1.0) {
			return true
		}
	}
	for _, rg := range q.Range {
		if rg.Boost != nil && *rg.Boost != 1.0 {
			return true
		}
	}
	if q.Exists != nil && nonUnitBoostR83(q.Exists.Boost) {
		return true
	}
	if q.Ids != nil && nonUnitBoostR83(q.Ids.Boost) {
		return true
	}
	if q.MatchAll != nil {
		if bv, ok := q.MatchAll["boost"]; ok {
			switch bt := bv.(type) {
			case float64:
				if bt != 1.0 {
					return true
				}
			case json.Number:
				if bf, err := bt.Float64(); err == nil && bf != 1.0 {
					return true
				}
			}
		}
	}
	if q.Bool != nil {
		if nonUnitBoostR83(q.Bool.Boost) {
			return true
		}
		if len(q.Bool.Should) > 0 && parseMinShouldMatch(q.Bool.MinimumShouldMatch, len(q.Bool.Should), len(q.Bool.Must) == 0 && len(q.Bool.Filter) == 0) == 0 {
			return true
		}
		for i := range q.Bool.Must {
			if queryHasCustomScoringWrapperR83(&q.Bool.Must[i]) {
				return true
			}
		}
		if len(q.Bool.Should) > 1 {
			hasFT := false
			hasNonFT := false
			for i := range q.Bool.Should {
				if queryContainsFulltextMatchR86(&q.Bool.Should[i]) {
					hasFT = true
				} else {
					hasNonFT = true
				}
				if hasFT && hasNonFT {
					return true
				}
			}
		}
		for i := range q.Bool.Should {
			if queryHasCustomScoringWrapperR83(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryContainsAnyFulltextR97(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryContainsAnyFulltextR97(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	return false
}

func queryContainsFulltextMatchR86(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if len(q.Match) > 0 || len(q.MatchPhrase) > 0 || len(q.MatchPhrasePrefix) > 0 ||
		len(q.MatchBoolPrefix) > 0 || q.MultiMatch != nil || q.QueryString != nil ||
		q.SimpleQueryString != nil || q.CombinedFields != nil || len(q.Common) > 0 ||
		q.MoreLikeThis != nil || q.Intervals != nil || q.SpanTerm != nil ||
		q.SpanNear != nil || q.SpanOr != nil || q.SpanNot != nil ||
		q.SpanFirst != nil || q.SpanMulti != nil || q.SpanContaining != nil ||
		q.SpanWithin != nil || q.FieldMaskingSpan != nil {
		return true
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryContainsFulltextMatchR86(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryContainsFulltextMatchR86(&q.Bool.Should[i]) {
				return true
			}
		}
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		return queryContainsFulltextMatchR86(q.FunctionScore.Query)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		return queryContainsFulltextMatchR86(q.ScriptScore.Query)
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		return queryContainsFulltextMatchR86(q.Pinned.Organic)
	}
	if q.ConstantScore != nil {
		return queryContainsFulltextMatchR86(&q.ConstantScore.Filter)
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryContainsFulltextMatchR86(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil {
		return queryContainsFulltextMatchR86(&q.Boosting.Positive) || queryContainsFulltextMatchR86(&q.Boosting.Negative)
	}
	if q.Nested != nil {
		return queryContainsFulltextMatchR86(&q.Nested.Query)
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		return queryContainsFulltextMatchR86(q.Wrapper.Decoded)
	}
	return false
}
