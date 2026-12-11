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
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func buildRound77TranspilerSchema(t *testing.T) *schema.IndexSchema {
	t.Helper()
	raw := `{
		"settings": {
			"analysis": {
				"analyzer": {
					"r77_syn_stop": {
						"type": "custom",
						"tokenizer": "standard",
						"filter": ["lowercase", "r77_stop", "r77_syn", "porter_stem"]
					},
					"r77_ws_syn": {
						"type": "custom",
						"tokenizer": "whitespace",
						"filter": ["r77_syn"]
					}
				},
				"filter": {
					"r77_stop": {"type": "stop", "stopwords": ["the", "and"]},
					"r77_syn": {
						"type": "synonym_graph",
						"synonyms": [
							"ny, new york",
							"fast => quick"
						]
					}
				}
			}
		},
		"properties": {
			"title": {"type": "text", "analyzer": "standard", "fields": {"kw": {"type": "keyword"}}},
			"eng": {"type": "text", "analyzer": "english"},
			"stop_f": {"type": "text", "analyzer": "stop"},
			"ws_f": {"type": "text", "analyzer": "whitespace"},
			"syn_f": {"type": "text", "analyzer": "r77_syn_stop"},
			"sayt": {"type": "search_as_you_type", "analyzer": "standard"},
			"sayt_ws": {"type": "search_as_you_type", "analyzer": "whitespace"},
			"kw": {"type": "keyword"},
			"kw_alias": {"type": "alias", "path": "kw"},
			"ver": {"type": "version", "ignore_above": 16},
			"ip": {"type": "ip"},
			"ul": {"type": "unsigned_long"},
			"dt": {"type": "date", "format": "epoch_second||strict_date_optional_time"},
			"dn": {"type": "date_nanos"},
			"flag": {"type": "boolean"},
			"dbl": {"type": "double"},
			"flat": {"type": "flattened"},
			"hist": {"type": "histogram"},
			"vec": {"type": "dense_vector", "dims": 2},
			"nested_items": {
				"type": "nested",
				"properties": {
					"n_ver": {"type": "version"},
					"n_ip": {"type": "ip"},
					"n_dbl": {"type": "double"},
					"n_kw": {"type": "keyword"},
					"n_kw_alias": {"type": "alias", "path": "nested_items.n_kw"},
					"n_num": {"type": "long"}
				}
			}
		},
		"runtime": {
			"rt_kw": {"type": "keyword"},
			"rt_dbl": {"type": "double"},
			"rt_long": {"type": "long"},
			"rt_bool": {"type": "boolean"}
		}
	}`
	var parsed struct {
		Settings map[string]any `json:"settings"`
		esast.MappingSpec
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal mapping: %v", err)
	}
	return schema.CompileIndexSchemaWithSettings("es_db", "r77_idx", &parsed.MappingSpec, parsed.Settings)
}

func TestRound77Cov_MatchBoolPrefixAndCommonTerms(t *testing.T) {
	t.Parallel()

	idx := buildRound77TranspilerSchema(t)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// Custom analyzer: synonym graph + zero_terms_query: all + fuzziness + operator and/or + msm
	fFalse := false
	fTrue := true
	q := tr.compileMatchBoolPrefixRound62Opts("syn_f", esast.PhraseEntry{
		Query: "the and",
		Boost: 1.5,
	}, nil, true, nil)
	if q.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for all-stopword custom analyzer, got %s", q.WhereSQL)
	}
	q = tr.compileMatchBoolPrefixRound62Opts("syn_f", esast.PhraseEntry{
		Query:          "the",
		ZeroTermsQuery: "all",
		Boost:          2.0,
	}, nil, true, nil)
	if q.WhereSQL != "TRUE" {
		t.Fatalf("expected TRUE for zero_terms_query=all, got %s", q.WhereSQL)
	}
	q = tr.compileMatchBoolPrefixRound62Opts("syn_f", esast.PhraseEntry{
		Query:     "ny express",
		Fuzziness: 1,
		Operator:  "and",
		Boost:     1.2,
	}, &fFalse, true, nil)
	if q.WhereSQL == "" || q.WhereSQL == "FALSE" {
		t.Fatalf("expected valid SQL for syn_f autoSynPhrase=false, got %s", q.WhereSQL)
	}
	q = tr.compileMatchBoolPrefixRound62Opts("syn_f", esast.PhraseEntry{
		Query:              "ny express",
		Operator:           "or",
		MinimumShouldMatch: 99,
	}, &fTrue, true, nil)
	if q.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE when msm exceeds segments, got %s", q.WhereSQL)
	}

	// Non-custom analyzer zero_terms_query=all, fuzziness on leading token, msm > clauses
	q = tr.compileMatchBoolPrefixRound62Opts("stop_f", esast.PhraseEntry{
		Query:          "the",
		ZeroTermsQuery: "all",
		Boost:          1.5,
	}, nil, true, nil)
	if q.WhereSQL != "TRUE" {
		t.Fatalf("expected TRUE for stop_f zero_terms_query=all, got %s", q.WhereSQL)
	}
	q = tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{
		Query:     "hello wor",
		Fuzziness: 1,
	}, nil, true, nil)
	if q.WhereSQL == "FALSE" {
		t.Fatalf("unexpected FALSE for fuzzy match_bool_prefix")
	}
	q = tr.compileMatchBoolPrefixRound62Opts("title", esast.PhraseEntry{
		Query:              "hello wor",
		MinimumShouldMatch: 10,
	}, nil, true, nil)
	if q.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for impossible msm on match_bool_prefix, got %s", q.WhereSQL)
	}
	// Virtual SAYT shingle too short for 3gram
	q = tr.compileMatchBoolPrefixRound62Opts("sayt._3gram", esast.PhraseEntry{Query: "one two"}, nil, true, nil)
	if q.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for short _3gram input, got %s", q.WhereSQL)
	}

	// Invalid custom analyzer error path in match_bool_prefix
	trErr := NewTranspiler(idx, TranspilerOptions{})
	_ = trErr.compileMatchBoolPrefixRound62Opts("syn_f", esast.PhraseEntry{Query: "hi", Analyzer: "no_such_analyzer"}, nil, true, nil)
	if trErr.searchErr == nil {
		t.Fatal("expected searchErr for unknown analyzer")
	}

	// compileCommonTermsQueryR64 with TermDocFreqFn
	trFreq := NewTranspiler(idx, TranspilerOptions{
		TermDocFreqFn: func(colExpr string, terms []string, cs bool) (int, map[string]int) {
			return 100, map[string]int{"common": 80, "verycommon": 90, "rare": 2}
		},
	})
	// Only high-freq tokens + high_freq msm + scoring
	cq, ok := trFreq.compileCommonTermsQueryR64("title", "common verycommon", "or", "or", 0.5, map[string]any{"high_freq": 1}, "", "", 2.0, true, nil, true)
	if !ok || cq.WhereSQL == "FALSE" {
		t.Fatalf("expected highFreq with msm=1 to compile, ok=%v cq=%+v", ok, cq)
	}
	// Impossible high_freq msm -> FALSE
	cq, ok = trFreq.compileCommonTermsQueryR64("title", "common verycommon", "or", "or", 0.5, map[string]any{"high_freq": 10}, "", "", 1.0, true, nil, true)
	if !ok || cq.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for impossible high_freq msm, got %+v", cq)
	}
	// Both low and high with highRequired only, and neither required (both OR) + boost != 1
	cq, ok = trFreq.compileCommonTermsQueryR64("title", "rare common", "or", "and", 0.5, nil, "", "", 1.5, true, nil, true)
	if !ok || cq.WhereSQL == "FALSE" {
		t.Fatalf("expected highRequired to compile, got %+v", cq)
	}
	cq, ok = trFreq.compileCommonTermsQueryR64("title", "rare common", "or", "or", 0.5, nil, "", "", 1.5, true, nil, true)
	if !ok || cq.WhereSQL == "FALSE" {
		t.Fatalf("expected optional low+high OR to compile, got %+v", cq)
	}
}

func TestRound77Cov_QueryInnerTermTermsRangePhrase(t *testing.T) {
	t.Parallel()

	idx := buildRound77TranspilerSchema(t)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// compileQueryInner: Regexp on _ignored empty, wildcard matching 0 fields vs _all_text, MatchPhrase/MatchPhrasePrefix stopwords
	trEmpty := NewTranspiler(nil, TranspilerOptions{})
	res := trEmpty.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"*": {Value: "abc.*", Boost: 1.5, HasBoost: true},
		},
	}, true, nil)
	if res.WhereSQL == "FALSE" {
		t.Fatalf("expected _all_text fallback for empty schema wildcard regexp, got %+v", res)
	}

	res = tr.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{
			"_ignored": {Value: "#", Flags: "ALL"},
		},
	}, false, nil)
	if res.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE for empty-language _ignored regexp, got %s", res.WhereSQL)
	}

	// MatchPhrase & MatchPhrasePrefix all stopwords + zero_terms_query
	for _, ztq := range []string{"all", "none"} {
		mp := tr.CompileQuery(&esast.Query{
			MatchPhrase: map[string]esast.PhraseEntry{"stop_f": {Query: "the and", ZeroTermsQuery: ztq}},
		}, true, nil)
		mpp := tr.CompileQuery(&esast.Query{
			MatchPhrasePrefix: map[string]esast.PhraseEntry{"stop_f": {Query: "the and", ZeroTermsQuery: ztq}},
		}, true, nil)
		if ztq == "all" && (mp.WhereSQL != "TRUE" || mpp.WhereSQL != "TRUE") {
			t.Fatalf("expected TRUE for ztq=all: mp=%s mpp=%s", mp.WhereSQL, mpp.WhereSQL)
		}
		if ztq == "none" && (mp.WhereSQL != "FALSE" || mpp.WhereSQL != "FALSE") {
			t.Fatalf("expected FALSE for ztq=none: mp=%s mpp=%s", mp.WhereSQL, mpp.WhereSQL)
		}
	}

	// compileMatchPhraseField: english analyzer with stopword gap, isPrefix on whitespace vs standard, wildcard empty schema
	mpEng := tr.compileMatchPhraseField("eng", "running and jumping", 1, 1.0, false, true, nil)
	if mpEng.WhereSQL == "FALSE" {
		t.Fatalf("expected english match_phrase to compile, got %+v", mpEng)
	}
	mpPfx := tr.compileMatchPhraseField("ws_f", "Hello Wor", 0, 1.0, true, true, nil)
	if mpPfx.WhereSQL == "FALSE" {
		t.Fatalf("expected ws_f prefix phrase to compile, got %+v", mpPfx)
	}
	mpWildEmpty := trEmpty.compileMatchPhraseField("*", "hello world", 0, 1.0, false, true, nil)
	if mpWildEmpty.WhereSQL == "FALSE" {
		t.Fatalf("expected _all_text match_phrase fallback, got %+v", mpWildEmpty)
	}

	// Common fallback when field is keyword (compileCommonTermsQueryR64 returns false) and only high-freq stopwords
	comKW := tr.CompileQuery(&esast.Query{
		Common: map[string]esast.CommonTermsEntry{
			"kw": {Query: "the and", CutoffFrequency: 0.1},
		},
	}, true, nil)
	if comKW.WhereSQL == "" {
		t.Fatal("expected non-empty SQL for keyword common fallback")
	}

	// compileTermPredicate & compileTermsPredicateWithCI edge cases
	if s := tr.compileTermPredicate("sayt_ws._2gram", "foo bar", false, nil); s == "" {
		t.Fatal("expected SQL for sayt_ws._2gram")
	}
	if s := tr.compileTermPredicate("dt", "1700000000", false, nil); !strings.Contains(s, "1700000000") {
		t.Fatalf("expected epoch int parse in dt term, got %s", s)
	}
	if s := tr.compileTermPredicate("ul", "18446744073709551615", false, nil); s == "FALSE" {
		t.Fatalf("expected large uint64 ul term, got %s", s)
	}
	if s := tr.compileTermPredicate("ul", json.Number("18446744073709551615"), false, nil); s == "FALSE" {
		t.Fatalf("expected json.Number uint64 ul term, got %s", s)
	}
	if s := tr.compileTermPredicate("vec", "x", false, nil); s != "FALSE" {
		t.Fatalf("expected FALSE for dense_vector term, got %s", s)
	}
	// Nested multivalued numeric & CI string
	nCtx := &nestedCtx{nestedPath: "nested_items", elemVar: "`_nel`"}
	// Nested field inside lambda context
	lambdaCtx := &nestedCtx{nestedPath: "nested_items", elemVar: "`_nel`", inLambda: true}
	if s := tr.compileTermsPredicateWithCI("nested_items.n_ver", []any{"1.2.3"}, false, lambdaCtx); s == "FALSE" {
		t.Fatalf("expected lambda nested version terms SQL, got %s", s)
	}
	_ = nCtx

	// compileTermsPredicateWithCI: _ignored, rt_kw, sayt._index_prefix, version ignore_above, ip CIDR+IP, ul string/json.Number
	if s := tr.compileTermsPredicateWithCI("_ignored", []any{"foo"}, true, nil); !strings.Contains(s, "lower") {
		t.Fatalf("expected CI _ignored terms SQL, got %s", s)
	}
	if s := tr.compileTermsPredicateWithCI("rt_kw", []any{"a", "b"}, false, nil); s == "FALSE" {
		t.Fatalf("expected rt_kw terms SQL, got %s", s)
	}
	if s := tr.compileTermsPredicateWithCI("sayt._index_prefix", []any{"ab", "cd"}, false, nil); s == "FALSE" {
		t.Fatalf("expected sayt._index_prefix terms SQL, got %s", s)
	}
	if s := tr.compileTermsPredicateWithCI("ver", []any{"1.0.0-very-long-prerelease-exceeding-ignore-above"}, false, nil); s != "FALSE" {
		t.Fatalf("expected FALSE when all versions exceed ignore_above, got %s", s)
	}
	if s := tr.compileTermsPredicateWithCI("ip", []any{"10.0.0.1", "192.168.0.0/24"}, false, nil); !strings.Contains(s, "OR") {
		t.Fatalf("expected CIDR+IP terms SQL, got %s", s)
	}
	if s := tr.compileTermsPredicateWithCI("ul", []any{"10", json.Number("20"), "18446744073709551615", float64(30)}, false, nil); s == "FALSE" {
		t.Fatalf("expected ul terms SQL, got %s", s)
	}

	// compileRangeSingleField: version, ip, epoch_second, runtime fields
	if s := tr.compileRangeSingleField("ver", esast.RangeCond{GTE: "1.0.0", LTE: "2.0.0"}, nil); s == "FALSE" {
		t.Fatalf("expected version range SQL, got %s", s)
	}
	if s := tr.compileRangeSingleField("ip", esast.RangeCond{GTE: "10.0.0.1", LTE: "10.0.0.9"}, nil); s == "FALSE" {
		t.Fatalf("expected ip range SQL, got %s", s)
	}
	if s := tr.compileRangeSingleField("dt", esast.RangeCond{Format: "epoch_second", GTE: "1700000000", LTE: json.Number("1700000100")}, nil); s == "FALSE" {
		t.Fatalf("expected epoch_second range SQL, got %s", s)
	}
	if s := tr.compileRangeSingleField("dt", esast.RangeCond{Format: "epoch_second", GT: 10, LT: 20.5}, nil); s == "FALSE" {
		t.Fatalf("expected numeric epoch_second range SQL, got %s", s)
	}
	if s := tr.compileRangeSingleField("ul", esast.RangeCond{GTE: "100", LTE: "18446744073709551615"}, nil); s == "FALSE" {
		t.Fatalf("expected ul range SQL, got %s", s)
	}
	if s := tr.compileRangeSingleField("rt_dbl", esast.RangeCond{GTE: 1.0, LTE: 5.0}, nil); !strings.Contains(s, "TRY_CAST") {
		t.Fatalf("expected runtime double range SQL, got %s", s)
	}
	if s := tr.compileRangeSingleField("rt_long", esast.RangeCond{GTE: 1, LTE: 5}, nil); !strings.Contains(s, "BIGINT") {
		t.Fatalf("expected runtime long range SQL, got %s", s)
	}
	if s := tr.compileRangeSingleField("rt_bool", esast.RangeCond{GTE: false, LTE: true}, nil); !strings.Contains(s, "CASE WHEN") {
		t.Fatalf("expected runtime bool range SQL, got %s", s)
	}
	// Error paths on invalid version / ip range bounds
	trBad := NewTranspiler(idx, TranspilerOptions{})
	if s := trBad.compileRangeSingleField("ver", esast.RangeCond{LT: "not_a_ver"}, nil); s != "FALSE" || trBad.searchErr == nil {
		t.Fatalf("expected searchErr on bad version lt, s=%s err=%v", s, trBad.searchErr)
	}
}

func TestRound77Cov_LuceneAtomAndAggsAndIntervals(t *testing.T) {
	t.Parallel()

	// buildLuceneAtomQueryWithFlags uncovered branches
	noExpFlags := simpleQueryFlags{escape: true}
	q := buildLuceneAtomQueryWithFlags("title*:(foo bar)", "title", nil, "OR", 0, false, noExpFlags)
	if q.Bool == nil && q.Match == nil && q.MultiMatch == nil {
		t.Fatalf("unexpected query for field*:(...): %+v", q)
	}
	// explicitZeroFuzzy `foo~0`
	q = buildLuceneAtomQueryWithFlags("title:foo~0", "title", nil, "OR", 0, false, noExpFlags)
	if q.Match == nil || q.Match["title"].Fuzziness != 0 {
		t.Fatalf("expected Fuzziness=0 for foo~0, got %+v", q)
	}
	// `*` wildcard on field & defaultField with boost != 1 and == 1
	q = buildLuceneAtomQueryWithFlags("title:*^2", "title", nil, "OR", 0, false, noExpFlags)
	if q.ConstantScore == nil {
		t.Fatalf("expected ConstantScore for title:*^2, got %+v", q)
	}
	q = buildLuceneAtomQueryWithFlags("*:*", "title", nil, "OR", 0, false, noExpFlags)
	if q.MatchAll == nil {
		t.Fatalf("expected MatchAll for *:*, got %+v", q)
	}
	q = buildLuceneAtomQueryWithFlags("*", "title", nil, "OR", 0, false, noExpFlags)
	if q.Exists == nil {
		t.Fatalf("expected Exists for * with defaultField=title, got %+v", q)
	}
	// expandFields returning empty -> MatchNone
	emptyExp := simpleQueryFlags{
		expandFields:     func(pat string) []string { return nil },
		quoteFieldSuffix: ".kw",
	}
	for _, tok := range []string{"missing*:foo*", `missing*:""`, `title*:*`} {
		mq := buildLuceneAtomQueryWithFlags(tok, "title", nil, "OR", 0, false, emptyExp)
		if mq.MatchNone == nil {
			t.Fatalf("expected MatchNone for %s, got %+v", tok, mq)
		}
	}
	// Empty quoted string with targetFields & quoteFieldSuffix & boost
	multiExp := simpleQueryFlags{
		expandFields:     func(pat string) []string { return []string{"a^2", "b"} },
		quoteFieldSuffix: ".kw",
	}
	mq := buildLuceneAtomQueryWithFlags(`""`, "title", []string{"a^2", "b"}, "OR", 0, false, multiExp)
	if mq.MatchNone == nil && mq.Bool == nil {
		t.Fatalf("unexpected empty quoted multi-field result: %+v", mq)
	}
	// Unquoted single `*` across multi-fields with boost
	mq = buildLuceneAtomQueryWithFlags(`*^2`, "title", []string{"a^2", "b"}, "OR", 0, false, multiExp)
	if mq.Bool == nil {
		t.Fatalf("expected Bool for *^2 across multi-fields, got %+v", mq)
	}
	// Numeric range bound with trailing zero decimal like "1.50"
	if v := parseLuceneRangeBound("1.50"); v != "1.50" {
		t.Fatalf("parseLuceneRangeBound(1.50) = %v, want string 1.50", v)
	}

	// appendGroupedBucketSubAggsWithNested: alias under nested path & rate value_count with script & no field
	idx := buildRound77TranspilerSchema(t)
	tr := NewTranspiler(idx, TranspilerOptions{})
	var branches []string
	subIdx := 0
	nctx := &nestedCtx{nestedPath: "nested_items", elemVar: "`_nel`"}
	tr.appendGroupedBucketSubAggsWithNested(
		&branches,
		&subIdx,
		"top",
		"`bucket`",
		"`base_matched` LATERAL VIEW EXPLODE(`n__nested_items`) `_nt` AS `_nel`",
		"1=1",
		nctx,
		map[string]esast.AggSpec{
			"alias_sum": {Sum: &esast.MetricAggSpec{Field: "nested_items.n_kw_alias"}},
			"rate_vc":   {Rate: &esast.RateAggSpec{Mode: "value_count", Script: &esast.ScriptSpec{Source: "doc['nested_items.n_num'].value * 2"}}},
			"rate_cnt":  {Rate: &esast.RateAggSpec{Mode: "value_count", Field: "nested_items.n_num"}},
		},
	)
	if len(branches) != 3 {
		t.Fatalf("expected 3 grouped sub-agg branches, got %d", len(branches))
	}

	// EvaluateIntervalsRuleWithAnalysis edge branches
	lookup := func(f string) ([]string, string) {
		if f == "empty" {
			return nil, "standard"
		}
		return []string{"quick brown fox"}, "standard"
	}
	// nil rule / nil lookup
	if _, ok, err := EvaluateIntervalsRuleWithAnalysis("body", nil, lookup, nil, analysis.Options{}, nil); err != nil || ok {
		t.Fatalf("expected false,nil for nil rule, got ok=%v err=%v", ok, err)
	}
	if _, ok, err := EvaluateIntervalsRuleWithAnalysis("body", &esast.IntervalsRule{}, nil, nil, analysis.Options{}, nil); err != nil || ok {
		t.Fatalf("expected false,nil for nil lookup, got ok=%v err=%v", ok, err)
	}
	// Empty rule (all fields nil)
	if _, ok, err := EvaluateIntervalsRuleWithAnalysis("body", &esast.IntervalsRule{}, lookup, nil, analysis.Options{}, nil); err != nil || ok {
		t.Fatalf("expected false,nil for empty rule, got ok=%v err=%v", ok, err)
	}
	// Empty query graph with IndexAnalysisConfig
	cfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"std_stop": {"tokenizer": "standard", "filter": []any{"lowercase", "stop"}},
		},
	}
	if _, ok, err := EvaluateIntervalsRuleWithAnalysis("body", &esast.IntervalsRule{
		Match: &esast.IntervalsMatch{Query: "the and"},
	}, lookup, cfg, analysis.Options{}, nil); err != nil || ok {
		t.Fatalf("expected no match for all-stopword query, got ok=%v err=%v", ok, err)
	}
	// Empty stream on match / prefix / wildcard / fuzzy (including use_field: "empty")
	for _, r := range []*esast.IntervalsRule{
		{Match: &esast.IntervalsMatch{Query: "fox", UseField: "empty"}},
		{Prefix: &esast.IntervalsPrefix{Prefix: "fo", UseField: "empty"}},
		{Wildcard: &esast.IntervalsWildcard{Pattern: "f*", UseField: "empty"}},
		{Fuzzy: &esast.IntervalsFuzzy{Term: "fox", UseField: "empty"}},
	} {
		if _, ok, err := EvaluateIntervalsRuleWithAnalysis("", r, lookup, nil, analysis.Options{}, nil); err != nil || ok {
			t.Fatalf("expected no match for empty stream, got ok=%v err=%v", ok, err)
		}
	}
	// Error propagation inside AllOf / AnyOf via scriptEval error
	errBoom := errors.New("script boom")
	_, _, err := EvaluateIntervalsRuleWithAnalysis("body", &esast.IntervalsRule{
		AnyOf: &esast.IntervalsAnyOf{
			Intervals: []esast.IntervalsRule{
				{
					AllOf: &esast.IntervalsAllOf{
						Intervals: []esast.IntervalsRule{
							{Match: &esast.IntervalsMatch{Query: "quick"}},
							{Match: &esast.IntervalsMatch{Query: "fox"}},
						},
						Filter: &esast.IntervalsFilter{Script: &esast.ScriptSpec{Source: "err"}},
					},
				},
			},
		},
	}, lookup, nil, analysis.Options{}, func(script *esast.ScriptSpec, span IntervalsSpan) (bool, error) {
		return false, errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatalf("expected errBoom propagation, got %v", err)
	}
}

func boolPtrT77(v bool) *bool { return &v }

func TestRound77Cov_MatchBoolPrefixCommonTermsAndPhraseBranches(t *testing.T) {
	t.Parallel()

	idx := buildRound77TranspilerSchema(t)
	tr := NewTranspiler(idx, TranspilerOptions{})
	tr.autoGenSynPhraseQuery = boolPtrT77(false)

	// 1. compileMatchBoolPrefixRound62Opts with synonym graph alternatives, operator=and, fuzziness, shingles, keyword & error
	mbpQueries := []esast.Query{
		{MatchBoolPrefix: map[string]esast.PhraseEntry{"syn_f": {Query: "ny city", Operator: "and", Boost: 2.0, HasBoost: true}}},
		{MatchBoolPrefix: map[string]esast.PhraseEntry{"syn_f": {Query: "fast car", Operator: "or", Fuzziness: "AUTO"}}},
		{MatchBoolPrefix: map[string]esast.PhraseEntry{"ws_f": {Query: "ny", Operator: "and"}}},
		{MatchBoolPrefix: map[string]esast.PhraseEntry{"sayt._2gram": {Query: "one"}}},
		{MatchBoolPrefix: map[string]esast.PhraseEntry{"sayt._3gram": {Query: "one two"}}},
		{MatchBoolPrefix: map[string]esast.PhraseEntry{"sayt._4gram": {Query: "one two three"}}},
		{MatchBoolPrefix: map[string]esast.PhraseEntry{"kw": {Query: "EXACT"}}},
		{MatchBoolPrefix: map[string]esast.PhraseEntry{"kw": {Query: "", ZeroTermsQuery: "all"}}},
		{MatchBoolPrefix: map[string]esast.PhraseEntry{"title": {Query: "hello world", Analyzer: "missing_analyzer_r77"}}},
	}
	for _, q := range mbpQueries {
		cq := tr.CompileQuery(&q, true, nil)
		if cq.WhereSQL == "" {
			t.Fatalf("expected non-empty WhereSQL for %#v", q)
		}
	}
	tr.searchErr = nil

	// Also autoPhrase = true on MatchBoolPrefix & MatchGraph
	trAuto := NewTranspiler(idx, TranspilerOptions{})
	trAuto.autoGenSynPhraseQuery = boolPtrT77(true)
	_ = trAuto.CompileQuery(&esast.Query{
		MatchBoolPrefix: map[string]esast.PhraseEntry{"syn_f": {Query: "ny city", Boost: 1.5, HasBoost: true}},
	}, true, nil)
	_ = trAuto.CompileQuery(&esast.Query{
		Match: map[string]esast.MatchEntry{"syn_f": {Query: "ny city", Operator: "and", Fuzziness: "AUTO"}},
	}, true, nil)
	_ = trAuto.CompileQuery(&esast.Query{
		Match: map[string]esast.MatchEntry{"syn_f": {Query: "", ZeroTermsQuery: "all", Boost: 2.0, HasBoost: true}},
	}, true, nil)

	// 2. compileCommonTermsQueryR64 edge branches (high-freq MSM, boost on low-only, false high/low branch)
	commonQueries := []esast.Query{
		{Common: map[string]esast.CommonTermsEntry{"title": {Query: "the and", CutoffFrequency: 0.001, MinimumShouldMatch: map[string]any{"high_freq": 2}, Boost: 2.0, HasBoost: true}}},
		{Common: map[string]esast.CommonTermsEntry{"title": {Query: "the and", CutoffFrequency: 0.001, MinimumShouldMatch: map[string]any{"high_freq": 5}}}},
		{Common: map[string]esast.CommonTermsEntry{"title": {Query: "rare1 rare2", CutoffFrequency: 0.001, Boost: 2.5, HasBoost: true}}},
		{Common: map[string]esast.CommonTermsEntry{"title": {Query: "rare1 the", CutoffFrequency: 0.001, LowFreqOperator: "or", HighFreqOperator: "or", Boost: 1.5, HasBoost: true}}},
		{Common: map[string]esast.CommonTermsEntry{"title": {Query: "", Boost: 1.5, HasBoost: true}}},
	}
	for _, q := range commonQueries {
		cq := tr.CompileQuery(&q, true, nil)
		if cq.WhereSQL == "" {
			t.Fatalf("expected non-empty WhereSQL for common query %#v", q)
		}
	}
	// Direct call to compileCommonTermsQueryR64 with all zero/impossible branches
	tr.compileCommonTermsQueryR64("title", "", "or", "or", 0.001, nil, "", "all", 2.0, true, nil, false)
	tr.compileCommonTermsQueryR64("title", "the and", "or", "or", 0.001, map[string]any{"high_freq": 5}, "", "none", 2.0, true, nil, true)
	tr.compileCommonTermsQueryR64("title", "quick the", "or", "or", 0.001, map[string]any{"low_freq": 2, "high_freq": 1}, "", "none", 2.0, true, nil, true)

	// 3. compileMatchPhraseField & compileQueryInner MatchPhrase / MatchPhrasePrefix zero_terms_query & english stemming & prefix slop
	phraseQueries := []esast.Query{
		{MatchPhrase: map[string]esast.PhraseEntry{"eng": {Query: "the quick foxes", Boost: 1.5, HasBoost: true}}},
		{MatchPhrase: map[string]esast.PhraseEntry{"stop_f": {Query: "the and", ZeroTermsQuery: "all", Boost: 2.0, HasBoost: true}}},
		{MatchPhrase: map[string]esast.PhraseEntry{"stop_f": {Query: "the and"}}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{"eng": {Query: "the quick fox", Slop: 2, Boost: 1.5, HasBoost: true}}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{"stop_f": {Query: "the and", ZeroTermsQuery: "all", Boost: 2.0, HasBoost: true}}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{"stop_f": {Query: "the and"}}},
		{MatchPhrasePrefix: map[string]esast.PhraseEntry{"title": {Query: "alpha beta", Slop: 2}}},
	}
	for _, q := range phraseQueries {
		cq := tr.CompileQuery(&q, true, nil)
		if cq.WhereSQL == "" {
			t.Fatalf("expected non-empty WhereSQL for phrase query %#v", q)
		}
	}
}

func TestRound77Cov_RangesTermsLuceneNestedAndAggs(t *testing.T) {
	t.Parallel()

	// Build enriched schema with promoted arrays, auto_partition date, multi-level nested, dense_vector, integer, runtime
	raw := `{
		"settings": {
			"index": {
				"auto_partition_time_field": "dt_part"
			}
		},
		"properties": {
			"kw": {"type": "keyword"},
			"ver": {"type": "version"},
			"ver_arr": {"type": "version", "multi_valued": true},
			"ip": {"type": "ip"},
			"ip_arr": {"type": "ip", "multi_valued": true},
			"ul": {"type": "unsigned_long"},
			"ul_arr": {"type": "unsigned_long", "multi_valued": true},
			"i32": {"type": "integer"},
			"dbl": {"type": "double"},
			"dt": {"type": "date", "format": "epoch_second"},
			"dt_part": {"type": "date"},
			"dn": {"type": "date_nanos"},
			"flag": {"type": "boolean"},
			"hist": {"type": "histogram"},
			"sayt": {"type": "search_as_you_type", "analyzer": "standard"},
			"vec": {"type": "dense_vector", "dims": 2},
			"title": {"type": "text", "analyzer": "standard"},
			"l1": {
				"type": "nested",
				"properties": {
					"tag": {"type": "keyword"},
					"mv_num": {"type": "keyword", "multi_valued": true},
					"ip": {"type": "ip", "multi_valued": true},
					"ver": {"type": "version", "multi_valued": true},
					"dn": {"type": "date_nanos", "multi_valued": true},
					"l2": {
						"type": "nested",
						"properties": {
							"k": {"type": "keyword"}
						}
					}
				}
			}
		},
		"runtime": {
			"rt_kw": {"type": "keyword"}
		}
	}`
	var mp esast.MappingSpec
	var parsed struct {
		Settings   map[string]any                 `json:"settings"`
		Properties map[string]esast.FieldProperty `json:"properties"`
		Runtime    map[string]esast.FieldProperty `json:"runtime"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatal(err)
	}
	mp.Properties = parsed.Properties
	mp.Runtime = parsed.Runtime
	idx := schema.CompileIndexSchemaWithSettings("es_db", "r77_tr_rich", &mp, parsed.Settings)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// 1. compileRangeSingleField edge branches
	rangeCases := []map[string]esast.RangeCond{
		{"ver": {}},
		{"ver_arr": {}},
		{"ip": {}},
		{"ip_arr": {}},
		{"ip": {GTE: "not_an_ip"}},
		{"ul": {GTE: "9999999999999999999", LTE: "1e25"}},
		{"ul": {GT: "18446744073709551615.0", LT: json.Number("18446744073709551615")}},
		{"dbl": {GTE: "1e25", LTE: "-1e25"}},
		{"dbl": {GT: "3.14"}},
		{"i32": {GTE: "10", LTE: "20"}},
		{"dt": {GTE: "1700000000.5", LTE: json.Number("1700001000.5")}},
		{"dt": {GTE: int(1700000000), LTE: float64(1700002000)}},
		{"unmapped_dt": {GTE: "2025-01-01", LTE: "now/d", TimeZone: "+02:00"}},
	}
	for _, rc := range rangeCases {
		q := esast.Query{Range: rc}
		if cq := tr.CompileQuery(&q, false, nil); cq.WhereSQL == "" {
			t.Fatalf("empty range SQL for %#v", rc)
		}
	}
	tr.searchErr = nil

	// 2. compileTermPredicate & compileTermsPredicateWithCI edge branches
	termQueries := []esast.Query{
		{Term: map[string]esast.TermEntry{"vec": {Value: 1.0}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"vec": {1.0}}}},
		{Term: map[string]esast.TermEntry{"ul": {Value: json.Number("-1")}}},
		{Term: map[string]esast.TermEntry{"ul": {Value: json.Number("18446744073709551615")}}},
		{Term: map[string]esast.TermEntry{"ul": {Value: json.Number("100.0")}}},
		{Term: map[string]esast.TermEntry{"ul_arr": {Value: 42}}},
		{Term: map[string]esast.TermEntry{"kw": {Value: "AbC", CaseInsensitive: true}}},
		{Term: map[string]esast.TermEntry{"dt_part": {Value: "1970-01-01T00:00:00Z"}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"_ignored": {nil, "f1"}}, CaseInsensitive: true}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"_ignored": {nil}}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"_ignored": {"f1"}}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"rt_kw": {nil, "a"}}, CaseInsensitive: true}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"rt_kw": {nil}}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"rt_kw": {"a", "b"}}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"sayt._index_prefix": {"alp", "bet"}}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"ver_arr": {"1.2.3+b1", "2.0.0"}}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"ver": {"not_semver"}}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"ip": {"10.0.0.1", "10.0.0.0/24", nil}}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"ip": {""}}}},
		{Terms: &esast.TermsQuery{Fields: map[string][]any{"dn": {"2025-01-01T00:00:00Z", "bad-dn"}}}},
	}
	for _, q := range termQueries {
		cq := tr.CompileQuery(&q, false, nil)
		if cq.WhereSQL == "" {
			t.Fatalf("empty term/terms SQL for %#v", q)
		}
	}
	// Nested MultiValued term & terms inside l1
	tr.CompileQuery(&esast.Query{
		Nested: &esast.NestedQuery{
			Path: "l1",
			Query: esast.Query{
				Bool: &esast.BoolQuery{
					Must: []esast.Query{
						{Term: map[string]esast.TermEntry{"l1.mv_num": {Value: "123", CaseInsensitive: true}}},
						{Term: map[string]esast.TermEntry{"l1.mv_num": {Value: "456"}}},
						{Terms: &esast.TermsQuery{Fields: map[string][]any{"l1.ver": {"1.0.0", "2.0.0"}}}},
						{Terms: &esast.TermsQuery{Fields: map[string][]any{"l1.ip": {"10.0.0.1", "10.0.0.0/24"}}}},
					},
				},
			},
		},
	}, false, nil)

	// 3. buildLuceneAtomQueryWithFlags multi-field & boost edge branches
	luceneCases := []struct {
		token        string
		defaultField string
		fields       []string
		flags        simpleQueryFlags
	}{
		{"[* TO *]^2", "kw", nil, simpleQueryFlags{}},
		{"[* TO *]^2", "*", nil, simpleQueryFlags{}},
		{"[* TO *]", "*", nil, simpleQueryFlags{}},
		{"[* TO *]^2", "", []string{"kw^2", "title"}, simpleQueryFlags{}},
		{"[* TO *]^2", "", []string{"*^2"}, simpleQueryFlags{}},
		{"[2025-01-01 TO 2025-02-01]", "dt", []string{"dt^2", "dt_part"}, simpleQueryFlags{timeZone: "+02:00"}},
		{"/abc/", "kw", []string{"kw^2", "title"}, simpleQueryFlags{}},
		{`""`, "kw", []string{"kw^2", "title"}, simpleQueryFlags{}},
		{`""`, "kw", nil, simpleQueryFlags{}},
		{"foo~1", "title", []string{"title", "kw"}, simpleQueryFlags{lenient: boolPtrT77(true)}},
	}
	for _, tc := range luceneCases {
		q := buildLuceneAtomQueryWithFlags(tc.token, tc.defaultField, tc.fields, "or", 0, false, tc.flags)
		_ = tr.CompileQuery(&q, true, nil)
	}

	// 4. compileFlatNestedMatchingIDs multi-level nested branches
	multiNested := esast.Query{
		Nested: &esast.NestedQuery{
			Path: "l1",
			Query: esast.Query{
				DisMax: &esast.DisMaxQuery{
					Queries: []esast.Query{
						{DisMax: &esast.DisMaxQuery{}},
						{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{Nested: &esast.NestedQuery{Path: "l1.l2", Query: esast.Query{Term: map[string]esast.TermEntry{"l1.l2.k": {Value: "v1"}}}}}}},
						{Boosting: &esast.BoostingQuery{Positive: esast.Query{Nested: &esast.NestedQuery{Path: "l1.l2", Query: esast.Query{Term: map[string]esast.TermEntry{"l1.l2.k": {Value: "v2"}}}}}}},
						{FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{Nested: &esast.NestedQuery{Path: "l1.l2", Query: esast.Query{Term: map[string]esast.TermEntry{"l1.l2.k": {Value: "v3"}}}}}}},
						{Bool: &esast.BoolQuery{Must: []esast.Query{
							{Term: map[string]esast.TermEntry{"vec": {Value: 1.0}}},
							{Nested: &esast.NestedQuery{Path: "l1.l2", Query: esast.Query{Term: map[string]esast.TermEntry{"l1.l2.k": {Value: "v4"}}}}},
						}}},
					},
				},
			},
		},
	}
	if cq := tr.CompileQuery(&multiNested, false, nil); cq.WhereSQL == "" {
		t.Fatal("expected SQL for multiNested DisMax/Bool")
	}

	// 5. appendGroupedBucketSubAggsWithNested: composite script-only sources & nested ip/date_nanos range
	subAggJSON := `{
		"aggs": {
			"comp_script": {
				"composite": {
					"sources": [
						{"s_t": {"terms": {"script": {"source": "doc['kw'].value"}, "missing": "M"}}},
						{"s_d": {"date_histogram": {"script": {"source": "doc['dt'].value"}, "calendar_interval": "1d", "missing": "2025-01-01"}}},
						{"s_h": {"histogram": {"script": {"source": "doc['dbl'].value"}, "interval": 10}}}
					]
				}
			},
			"ip_arr_rng": {
				"range": {"field": "ip_arr", "ranges": [{"from": "10.0.0.1", "to": "10.0.0.10"}]}
			},
			"dn_rng": {
				"range": {"field": "dn", "ranges": [{"from": 0, "to": 1000000}]}
			}
		}
	}`
	var subAggReq esast.SearchRequest
	if err := json.Unmarshal([]byte(subAggJSON), &subAggReq); err != nil {
		t.Fatal(err)
	}
	var subBranches []string
	subAggIdx := 0
	tr.appendGroupedBucketSubAggsWithNested(&subBranches, &subAggIdx, "by_kw", "`bucket`", "`tbl`", "1=1", nil, subAggReq.Aggs)
	if len(subBranches) == 0 {
		t.Fatal("expected grouped sub-agg branches")
	}

	// 6. EvaluateIntervalsRule (round60_transpiler.go:1834)
	if spans, ok, err := EvaluateIntervalsRule(&esast.IntervalsRule{AllOf: &esast.IntervalsAllOf{}}, "quick brown fox", "standard", nil); err != nil || ok || len(spans) != 0 {
		t.Fatalf("expected empty AllOf, got %v %v %v", spans, ok, err)
	}
	if _, _, err := EvaluateIntervalsRule(&esast.IntervalsRule{
		AllOf: &esast.IntervalsAllOf{
			Intervals: []esast.IntervalsRule{
				{Match: &esast.IntervalsMatch{Query: "quick"}},
				{Match: &esast.IntervalsMatch{Query: "fox"}},
			},
			Filter: &esast.IntervalsFilter{Script: &esast.ScriptSpec{Source: "bad"}},
		},
	}, "quick brown fox", "standard", func(s *esast.ScriptSpec, sp IntervalsSpan) (bool, error) {
		return false, errors.New("boom")
	}); err == nil {
		t.Fatal("expected EvaluateIntervalsRule error")
	}
	if _, _, err := EvaluateIntervalsRule(&esast.IntervalsRule{
		AnyOf: &esast.IntervalsAnyOf{
			Intervals: []esast.IntervalsRule{
				{Match: &esast.IntervalsMatch{Query: "quick"}},
				{Match: &esast.IntervalsMatch{Query: "fox"}},
			},
			Filter: &esast.IntervalsFilter{Script: &esast.ScriptSpec{Source: "bad"}},
		},
	}, "quick brown fox", "standard", func(s *esast.ScriptSpec, sp IntervalsSpan) (bool, error) {
		return false, errors.New("boom2")
	}); err == nil {
		t.Fatal("expected EvaluateIntervalsRule AnyOf error")
	}
}

func TestRound77Cov_FunctionScoreLuceneExplainAndQueryStringBranches(t *testing.T) {
	t.Parallel()

	// 1. Empty schema Regexp "*" scoring -> _all_text (transpiler_queries.go:556-562)
	emptyIdx := schema.CompileIndexSchema("es_db", "r77_empty", &esast.MappingSpec{})
	emptyTr := NewTranspiler(emptyIdx, TranspilerOptions{})
	if cq := emptyTr.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{"*": {Value: "abc", Flags: "ALL"}},
	}, true, nil); cq.WhereSQL == "" {
		t.Fatal("expected _all_text regexp SQL")
	}
	_ = emptyTr.CompileQuery(&esast.Query{
		QueryString: &esast.QueryStringQuery{
			Query:             "hello",
			Fields:            []string{"*"},
			DefaultField:      "*",
			Escape:            boolPtrT77(true),
			SplitOnWhitespace: boolPtrT77(false),
		},
	}, true, nil)

	// 2. Rich schema for compileMatchPhraseWithAnalysisGraph, compileFunctionScore, compileMatchFieldWithAnalyzer, lucene token SQL
	richIdx := buildRound77TranspilerSchema(t)
	tr := NewTranspiler(richIdx, TranspilerOptions{})

	// Tokenized Lucene Regexp node (Complement + Intersection + Union + isAnyStr) on "title"
	_ = tr.CompileQuery(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{"title": {Value: "~foo&bar|@", Flags: "ALL"}},
	}, false, nil)

	// compileMatchPhraseWithAnalysisGraph: failing custom analyzer & zero_terms_query=all & synonym graph
	_ = tr.CompileQuery(&esast.Query{
		MatchPhrase: map[string]esast.PhraseEntry{
			"syn_f": {Query: "the and", ZeroTermsQuery: "all", Boost: 2.0, HasBoost: true},
		},
	}, true, nil)
	_ = tr.CompileQuery(&esast.Query{
		MatchPhrase: map[string]esast.PhraseEntry{
			"syn_f": {Query: "ny city", Boost: 1.5, HasBoost: true},
		},
	}, true, nil)
	_ = tr.CompileQuery(&esast.Query{
		MatchPhrase: map[string]esast.PhraseEntry{
			"title": {Query: "bad", Analyzer: "missing_r77_analyzer"},
		},
	}, false, nil)
	tr.searchErr = nil

	// compileMatchFieldWithAnalyzer on keyword with explicit non-keyword analyzer & whitespace empty
	_ = tr.CompileQuery(&esast.Query{
		Match: map[string]esast.MatchEntry{
			"kw":   {Query: "one two", Analyzer: "standard", Operator: "and"},
			"ws_f": {Query: "   "},
		},
	}, true, nil)
	_ = tr.CompileQuery(&esast.Query{
		Match: map[string]esast.MatchEntry{
			"kw": {Query: "   ", Analyzer: "standard"},
		},
	}, true, nil)

	// compileFunctionScore (avg/max/min/first + filter + min_score + max_boost + boost_mode replace)
	for _, sm := range []string{"avg", "max", "min", "first"} {
		for _, bm := range []string{"multiply", "sum", "avg", "max", "min", "replace"} {
			minSc := 0.5
			maxB := 5.0
			boostV := 2.0
			fsJSON := `{
				"query": {"term": {"kw": {"value": "x"}}},
				"score_mode": "` + sm + `",
				"boost_mode": "` + bm + `",
				"functions": [
					{"filter": {"term": {"kw": {"value": "a"}}}, "weight": 2.0},
					{"filter": {"term": {"kw": {"value": "b"}}}, "weight": 3.0}
				]
			}`
			var fs esast.FunctionScoreQuery
			if err := json.Unmarshal([]byte(fsJSON), &fs); err != nil {
				t.Fatal(err)
			}
			fs.MinScore = &minSc
			fs.MaxBoost = &maxB
			fs.Boost = &boostV
			_ = tr.CompileQuery(&esast.Query{FunctionScore: &fs}, true, nil)
		}
	}

	// tokenizeLuceneWithFlags & buildEmptyQuotedFieldQuery & compileQueryStringWithMode inside nested
	_ = tokenizeLuceneWithFlags(`foo(bar) a|b a||b a&&b`, false, simpleQueryFlags{precedence: true, or: true, and: true})
	_ = buildEmptyQuotedFieldQuery("title", 2.0, simpleQueryFlags{zeroTermsQuery: "all"})
	_ = tr.CompileQuery(&esast.Query{
		Nested: &esast.NestedQuery{
			Path: "nested_items",
			Query: esast.Query{
				QueryString: &esast.QueryStringQuery{
					Query:  "hello",
					Fields: []string{"nested_items.*^2", "missing_pat_*"},
				},
			},
		},
	}, true, nil)
	_ = tr.CompileQuery(&esast.Query{
		QueryString: &esast.QueryStringQuery{
			Query:  "hello",
			Fields: []string{"missing_pat_*"},
		},
	}, true, nil)

	// formatQueryStringLuceneExplain & formatAnalyzedBoolPrefixLuceneExplain & resolveDateHistogramBoundFloatPtr
	effCfg := tr.effectiveAnalysisConfig()
	_ = formatQueryStringLuceneExplain("title", `"hello*"`, "OR", "standard", effCfg, tr.Opts.AnalysisOpts)
	_ = formatQueryStringLuceneExplain("title", `kw:hello`, "OR", "standard", effCfg, tr.Opts.AnalysisOpts)
	_ = formatAnalyzedBoolPrefixLuceneExplain("syn_f", "city ny", "and", "r77_syn_stop", effCfg, tr.Opts.AnalysisOpts)
	_ = tr.resolveDateHistogramBoundFloatPtr(richIdx.Fields["dt"], "strict_date", nil)
	_ = tr.resolveDateHistogramBoundFloatPtr(richIdx.Fields["dt"], "strict_date", "2025-01-01")
}

func TestRound77Cov_ExplainBoundsNestedScoreGeoAndIPv6CIDR(t *testing.T) {
	t.Parallel()

	idx := buildRound77TranspilerSchema(t)
	tr := NewTranspiler(idx, TranspilerOptions{})

	// 1. FormatLuceneValidateExplanation
	defCfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"default_search": {"tokenizer": "standard"},
		},
	}
	defCfg2 := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"default": {"tokenizer": "standard"},
		},
	}
	for _, q := range []*esast.Query{
		nil,
		{MatchAll: map[string]any{}},
		{MatchNone: map[string]any{}},
		{Term: map[string]esast.TermEntry{"kw": {Value: "v"}}},
		{Prefix: map[string]esast.PrefixEntry{"kw": {Value: "v"}}},
		{Match: map[string]esast.MatchEntry{"unmapped_f": {Query: "hello"}}},
	} {
		_ = FormatLuceneValidateExplanation(q, idx, defCfg, tr.Opts.AnalysisOpts)
		_ = FormatLuceneValidateExplanation(q, nil, defCfg2, tr.Opts.AnalysisOpts)
	}

	// 2. foldNumericRangeBoundsOutOfBounds (scaled_float)
	sfB := schema.FieldBinding{ESType: "scaled_float", ScalingFactor: 100}
	_, _, _, _, imp1 := foldNumericRangeBoundsOutOfBounds(sfB, 1e18, nil, nil, nil)
	_, _, _, _, imp2 := foldNumericRangeBoundsOutOfBounds(sfB, nil, 1e18, nil, nil)
	_, _, _, _, imp3 := foldNumericRangeBoundsOutOfBounds(sfB, nil, nil, -1e18, nil)
	_, _, _, _, imp4 := foldNumericRangeBoundsOutOfBounds(sfB, nil, nil, nil, -1e18)
	if !imp1 || !imp2 || !imp3 || !imp4 {
		t.Fatalf("expected scaled_float out of bounds impossible=true, got %v %v %v %v", imp1, imp2, imp3, imp4)
	}
	_, _, _, _, imp5 := foldNumericRangeBoundsOutOfBounds(sfB, 1.234, 2.345, 9.876, 8.765)
	if imp5 {
		t.Fatal("expected valid scaled_float range")
	}

	// 3. compileNestedWithParent score modes (max/min/sum/avg/none) + Boost + FALSE inner
	for _, sm := range []string{"max", "min", "sum", "avg", "none"} {
		boostV := 2.0
		_ = tr.compileNestedWithParent(&esast.NestedQuery{
			Path:      "nested_items",
			ScoreMode: sm,
			Boost:     &boostV,
			Query:     esast.Query{Match: map[string]esast.MatchEntry{"nested_items.n_kw": {Query: "x"}}},
		}, true, nil)
	}
	_ = tr.compileNestedWithParent(&esast.NestedQuery{
		Path:  "nested_items",
		Query: esast.Query{MatchNone: map[string]any{}},
	}, true, nil)

	// 4. parseIPv6CIDRHexBounds
	if _, _, ok := parseIPv6CIDRHexBounds("2001:db8::/32"); !ok {
		t.Fatal("expected valid IPv6 CIDR")
	}
	if _, _, ok := parseIPv6CIDRHexBounds("::ffff:10.0.0.0/104"); !ok {
		t.Fatal("expected valid IPv4-mapped IPv6 CIDR")
	}
	if _, _, ok := parseIPv6CIDRHexBounds("not-a-cidr"); ok {
		t.Fatal("expected false for invalid CIDR")
	}

	// 5. analyzerCaseAndWhitespaceFlagsR63 + expandRewrittenAllOfIntervalsR63
	_, _ = analyzerCaseAndWhitespaceFlagsR63("keyword", defCfg, analysis.Options{})
	_, _ = analyzerCaseAndWhitespaceFlagsR63("whitespace", defCfg, analysis.Options{})
	wsCustom := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"my_ws": {"tokenizer": "whitespace"},
		},
	}
	if cs, isWS := analyzerCaseAndWhitespaceFlagsR63("my_ws", wsCustom, analysis.Options{}); !cs || !isWS {
		t.Fatalf("expected caseSensitive=true isWhitespace=true for whitespace tokenizer, got cs=%v ws=%v", cs, isWS)
	}
	if _, ok := expandRewrittenAllOfIntervalsR63(nil); ok {
		t.Fatal("expected false for nil AllOf")
	}
	// >64 combos cap
	bigAny := esast.IntervalsRule{
		AnyOf: &esast.IntervalsAnyOf{
			Intervals: []esast.IntervalsRule{
				{Match: &esast.IntervalsMatch{Query: "a"}},
				{Match: &esast.IntervalsMatch{Query: "b"}},
				{Match: &esast.IntervalsMatch{Query: "c"}},
				{Match: &esast.IntervalsMatch{Query: "d"}},
				{Match: &esast.IntervalsMatch{Query: "e"}},
			},
		},
	}
	if _, ok := expandRewrittenAllOfIntervalsR63(&esast.IntervalsAllOf{Intervals: []esast.IntervalsRule{bigAny, bigAny, bigAny}}); ok {
		t.Fatal("expected false when >64 combinations")
	}
	// Expandable 2x2 combinations
	twoAny := esast.IntervalsRule{
		AnyOf: &esast.IntervalsAnyOf{
			Intervals: []esast.IntervalsRule{
				{Match: &esast.IntervalsMatch{Query: "a"}},
				{Match: &esast.IntervalsMatch{Query: "b"}},
			},
		},
	}
	if brs, ok := expandRewrittenAllOfIntervalsR63(&esast.IntervalsAllOf{Intervals: []esast.IntervalsRule{twoAny, {Match: &esast.IntervalsMatch{Query: "c"}}}}); !ok || len(brs) != 2 {
		t.Fatalf("expected 2 rewritten branches, got ok=%v len=%d", ok, len(brs))
	}

	// 6. evalGeoPointPredForFieldWithRelationR63 (runtime geo_point WITHIN/INTERSECTS + array in lambda + unsearchable)
	geoMap := `{
		"properties": {
			"gp": {"type": "geo_point"},
			"gp_arr": {"type": "geo_point", "multi_valued": true},
			"gp_no": {"type": "geo_point", "index": false}
		},
		"runtime": {
			"rt_geo": {"type": "geo_point"}
		}
	}`
	var geoMP esast.MappingSpec
	if err := json.Unmarshal([]byte(geoMap), &geoMP); err != nil {
		t.Fatal(err)
	}
	geoIdx := schema.CompileIndexSchema("db", "geo77", &geoMP)
	geoTr := NewTranspiler(geoIdx, TranspilerOptions{})
	condFn := func(latExpr, lonExpr string) string { return latExpr + " > 0" }
	_ = geoTr.evalGeoPointPredForFieldWithRelationR63("rt_geo", "WITHIN", nil, condFn)
	_ = geoTr.evalGeoPointPredForFieldWithRelationR63("rt_geo", "INTERSECTS", nil, condFn)
	_ = geoTr.evalGeoPointPredForFieldWithRelationR63("gp_no", "INTERSECTS", nil, condFn)
	_ = geoTr.evalGeoPointPredForFieldWithRelationR63("gp_arr", "INTERSECTS", &nestedCtx{nestedPath: "other", elemVar: "_el", inLambda: true}, condFn)
}

func TestRound77Cov_MLTDistanceFeatureUnsignedRangeAndVectorScore(t *testing.T) {
	t.Parallel()

	// 1. ComputeESVectorScore across bit, l2_norm, dot_product (byte & float negative), max_inner_product (pos & neg), cosine (zero & neg)
	if _, ok := ComputeESVectorScore(nil, []float64{1}, "cosine", "float"); ok {
		t.Fatal("expected false on empty docVec")
	}
	if sc, ok := ComputeESVectorScore([]float64{1, 0}, []float64{1, 1}, "", "bit"); !ok || sc <= 0 {
		t.Fatalf("bit vector score unexpected: %v %v", sc, ok)
	}
	if sc, ok := ComputeESVectorScore([]float64{1, 2}, []float64{2, 4}, "l2_norm", "float"); !ok || sc <= 0 {
		t.Fatalf("l2 vector score unexpected: %v %v", sc, ok)
	}
	if sc, ok := ComputeESVectorScore([]float64{-128, -128}, []float64{127, 127}, "dot_product", "byte"); !ok || sc < 0 {
		t.Fatalf("byte dot_product unexpected: %v %v", sc, ok)
	}
	if sc, ok := ComputeESVectorScore([]float64{-10, -10}, []float64{10, 10}, "dot_product", "float"); !ok || sc != 0 {
		t.Fatalf("clamped negative dot_product unexpected: %v %v", sc, ok)
	}
	if sc, ok := ComputeESVectorScore([]float64{-2, 0}, []float64{2, 0}, "max_inner_product", "float"); !ok || sc >= 1 {
		t.Fatalf("neg max_inner_product unexpected: %v %v", sc, ok)
	}
	if sc, ok := ComputeESVectorScore([]float64{2, 0}, []float64{2, 0}, "max_inner_product", "float"); !ok || sc != 5 {
		t.Fatalf("pos max_inner_product unexpected: %v %v", sc, ok)
	}
	if _, ok := ComputeESVectorScore([]float64{0, 0}, []float64{1, 0}, "cosine", "float"); ok {
		t.Fatal("expected false on zero-norm cosine")
	}
	if sc, ok := ComputeESVectorScore([]float64{-1, 0}, []float64{1, 0}, "cosine", "float"); !ok || sc != 0 {
		t.Fatalf("negative cosine unexpected: %v %v", sc, ok)
	}

	// 2. NormalizeUnsignedLongRangeBoundsExactR63 edge branches
	for _, tc := range [][4]any{
		{nil, nil, 0, nil}, // lt: 0 -> impossible
		{10, 5, nil, nil},  // gt: 10, gte: 5
		{nil, nil, 10, 5},  // lt: 10, lte: 5
		{"18446744073709551615", nil, nil, nil},
		{nil, "18446744073709551615.5", nil, nil},
		{1.5, nil, nil, 20.5},
		{nil, -5, nil, "999999999999999999999999"},
	} {
		_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(tc[0], tc[1], tc[2], tc[3])
	}

	// 3. compileMoreLikeThisRound61 & compileDistanceFeature
	idx := buildRound77TranspilerSchema(t)
	tr := NewTranspiler(idx, TranspilerOptions{})
	_ = tr.compileMoreLikeThisRound61(nil, false, nil)
	_ = tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:   []string{"title^2", "dbl"},
		LikeText: "hello world",
	}, true, nil)
	tr.searchErr = nil
	_ = tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:                 []string{"title^2", "dbl*"},
		FailOnUnsupportedField: boolPtrT77(false),
		Docs:                   []map[string]any{{"_index": "idx", "_id": "1", "doc": map[string]any{"title": "hello"}}},
		Ids:                    []string{"2"},
		StopWords:              []string{"world"},
	}, true, nil)
	_ = tr.compileMoreLikeThisRound61(&esast.MoreLikeThisQuery{
		Fields:   []string{"dbl*"},
		LikeText: "hello",
	}, false, nil)
	tr.searchErr = nil

	// compileDistanceFeature on date / date_nanos / geo_point (scalar & promoted array & nested)
	dfJSONs := []string{
		`{"field": "dn", "origin": "1700000000", "pivot": "1d", "boost": 2.0}`,
		`{"field": "dn", "origin": 1700000000, "pivot": "1d"}`,
		`{"field": "dt", "origin": 1700000000.0, "pivot": "1h"}`,
	}
	for _, rawDF := range dfJSONs {
		var df esast.DistanceFeatureQuery
		if err := json.Unmarshal([]byte(rawDF), &df); err != nil {
			t.Fatal(err)
		}
		_ = tr.CompileQuery(&esast.Query{DistanceFeature: &df}, true, nil)
	}
}

func TestRound77Cov_RankFeatureExpensiveAggMLMADWildcardAndBM25(t *testing.T) {
	t.Parallel()

	// 1. resolveRankFeatureBindingAndNullValue
	rfRaw := `{
		"properties": {
			"reviews": {"type": "rank_features", "positive_score_impact": false},
			"rf": {"type": "rank_feature", "null_value": 1.5},
			"rf_alias": {"type": "alias", "path": "rf"},
			"txt": {"type": "text", "analyzer": "standard"},
			"kw": {"type": "keyword"},
			"num": {"type": "double"},
			"gp": {"type": "geo_point"},
			"nes": {"type": "nested", "properties": {"k": {"type": "keyword"}}}
		}
	}`
	var rfMP esast.MappingSpec
	if err := json.Unmarshal([]byte(rfRaw), &rfMP); err != nil {
		t.Fatal(err)
	}
	rfIdx := schema.CompileIndexSchema("db", "rf77", &rfMP)
	rfTr := NewTranspiler(rfIdx, TranspilerOptions{})
	_, rfB, _ := rfTr.resolveRankFeatureBindingAndNullValue("reviews.star1", nil)
	if rfB.ESType != "rank_features" {
		t.Fatalf("expected rank_features from parent, got %+v", rfB)
	}
	_, _, nv := rfTr.resolveRankFeatureBindingAndNullValue("rf_alias", nil)
	if nv == nil || *nv != 1.5 {
		t.Fatalf("expected null_value 1.5 via alias, got %v", nv)
	}

	// 2. checkExpensiveAggQueries & spanMultiTargetFields
	expAggJSON := `{
		"aggs": {
			"f": {"filter": {"term": {"kw": "a"}}, "aggs": {
				"fs": {"filters": {"filters": [{"term": {"kw": "b"}}]}},
				"nes": {"nested": {"path": "nes"}}
			}}
		}
	}`
	var expReq esast.SearchRequest
	if err := json.Unmarshal([]byte(expAggJSON), &expReq); err != nil {
		t.Fatal(err)
	}
	if err := rfTr.checkExpensiveAggQueries(expReq.EffectiveAggs(), nil); err == nil {
		t.Fatal("expected expensive query error for nested agg")
	}
	_ = spanMultiTargetFields(nil)
	_ = spanMultiTargetFields(&esast.Query{
		Prefix:   map[string]esast.PrefixEntry{"a": {Value: "x"}},
		Wildcard: map[string]esast.WildcardEntry{"b": {Value: "x*"}},
		Regexp:   map[string]esast.RegexpEntry{"c": {Value: "x"}},
		Fuzzy:    map[string]esast.FuzzyEntry{"d": {Value: "x"}},
		Term:     map[string]esast.TermEntry{"e": {Value: "x"}},
		Terms:    &esast.TermsQuery{Fields: map[string][]any{"f": {"x"}}},
		Range:    map[string]esast.RangeCond{"g": {GTE: 1}},
	})

	// 3. ComputeESMedianAbsoluteDeviationWithVersion & validateMLAggsDepthR71
	if v := ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 5, 8, 9}, 100, true); v == nil {
		t.Fatal("expected non-nil MAD")
	}
	if v := ComputeESMedianAbsoluteDeviationWithVersion(nil, 100, false); v != nil {
		t.Fatal("expected nil MAD for empty values")
	}
	for _, aggRaw := range []string{
		`{"cat": {"categorize_text": {"field": "num"}}}`,
		`{"fi": {"frequent_item_sets": {"fields": [{"field": "kw"}]}, "aggs": {"sub": {"terms": {"field": "kw"}}}}}`,
		`{"fi2": {"frequent_item_sets": {"fields": [{"field": "gp"}]}}}`,
	} {
		var m esast.SearchRequest
		if err := json.Unmarshal([]byte(`{"aggs":`+aggRaw+`}`), &m); err != nil {
			t.Fatal(err)
		}
		rfTr.searchErr = nil
		for k, spec := range m.Aggs {
			rfTr.validateMLAggsDepthR71(k, spec, nil)
		}
		if rfTr.searchErr == nil {
			t.Fatalf("expected validateMLAggsDepthR71 error for %s", aggRaw)
		}
	}
	rfTr.searchErr = nil

	// 4. hasLeadingLuceneWildcardDepth & parseUnion
	if !hasLeadingLuceneWildcardDepth("((*foo))", simpleQueryFlags{precedence: true}, 0) {
		t.Fatal("expected leading wildcard inside nested parens")
	}
	if !hasLeadingLuceneWildcardDepth("kw:(*bar)", simpleQueryFlags{precedence: true}, 0) {
		t.Fatal("expected leading wildcard inside field parens")
	}
	if hasLeadingLuceneWildcardDepth("*:*", simpleQueryFlags{}, 0) {
		t.Fatal("did not expect leading wildcard for *:*")
	}
	if hasLeadingLuceneWildcardDepth("a", simpleQueryFlags{}, esast.MaxQueryStringDepth+1) {
		t.Fatal("expected false beyond max depth")
	}
	for _, rePat := range []string{"#|foo", "#|#", "~a&b|c"} {
		_, _ = CompileLuceneRegexpToSQLPredicates(rePat, "ALL", false)
	}

	// 5. compileBM25MultiTokenMatchScoreR63
	rfTr.Opts.CorpusBM25Stats = map[string]*BM25FieldTermStats{"txt": {TotalDocs: 10, AvgDL: 5.0, TermDocFreq: map[string]int64{"foo": 2, "bar": 3}}}
	txtB := rfIdx.Fields["txt"]
	_, _ = rfTr.compileBM25MultiTokenMatchScoreR63("txt", "txt", txtB, []string{"foo", "bar"}, false, 1.0, "FALSE", nil)
	_, _ = rfTr.compileBM25MultiTokenMatchScoreR63("txt", "txt", txtB, []string{"foo", "bar"}, false, 0, "TRUE", nil)
	_, _ = rfTr.compileBM25MultiTokenMatchScoreR63("txt", "txt", txtB, []string{"foo", "  "}, false, 1.0, "TRUE", nil)
	_, _ = rfTr.compileBM25MultiTokenMatchScoreR63("txt", "txt", txtB, []string{"  "}, false, 1.0, "TRUE", nil)
}

func TestRound77Cov_Wave7QueriesLuceneAndHelpers(t *testing.T) {
	t.Parallel()

	idxSchema := buildRound77TranspilerSchema(t)
	tr := NewTranspiler(idxSchema, TranspilerOptions{})

	// 1. compileAnalyzedFieldPrefix & joinParentRoleCondOnAlias & validateMLAggsDepthR71
	if sql, ok := tr.compileAnalyzedFieldPrefix("title.keyword", "he", false, nil); ok || sql != "" {
		t.Fatalf("expected false for .keyword prefix, got %v %q", ok, sql)
	}
	// Alias to .keyword
	trAlias := NewTranspiler(&schema.IndexSchema{
		IndexName: "idx_w7",
		Fields: map[string]schema.FieldBinding{
			"a_kw":  {ESFieldPath: "a_kw", ESType: "alias", AliasTarget: "title.keyword"},
			"kw_tx": {ESFieldPath: "kw_tx", ESType: "text", Analyzer: "keyword", SearchAnalyzer: "keyword"},
			"mot":   {ESFieldPath: "mot", ESType: "match_only_text"},
			"sayt":  {ESFieldPath: "sayt", ESType: "search_as_you_type"},
			"num_f": {ESFieldPath: "num_f", ESType: "long"},
			"joinf": {ESFieldPath: "joinf", ESType: "join", Relations: map[string]any{
				"p_str":  "child",
				"p_slc":  []string{"other", "child"},
				"p_any":  []any{"child"},
				"p_miss": "nomatch",
			}},
		},
	}, TranspilerOptions{})
	if _, ok := trAlias.compileAnalyzedFieldPrefix("a_kw", "x", false, nil); ok {
		t.Fatal("expected false for alias to .keyword")
	}
	if _, ok := trAlias.compileAnalyzedFieldPrefix("kw_tx", "x", false, nil); ok {
		t.Fatal("expected false for keyword analyzer text")
	}
	if sql, ok := trAlias.compileAnalyzedFieldPrefix("mot", "", false, nil); !ok || sql == "" {
		t.Fatalf("expected exists predicate for empty prefix on match_only_text, got %v %q", ok, sql)
	}
	if cond := joinParentRoleCondOnAlias("p", "joinf", trAlias.Schema.Fields["joinf"], "child"); !strings.Contains(cond, "p_str") || !strings.Contains(cond, "p_slc") || !strings.Contains(cond, "p_any") {
		t.Fatalf("unexpected joinParentRoleCondOnAlias: %q", cond)
	}
	if cond := joinParentRoleCondOnAlias("p", "joinf", schema.FieldBinding{}, "child"); cond != "" {
		t.Fatalf("expected empty cond for empty relations, got %q", cond)
	}
	trAlias.validateMLAggsDepthR71("cat_bad", esast.AggSpec{CategorizeText: &esast.CategorizeTextAggSpec{Field: "num_f"}}, nil)
	if trAlias.searchErr == nil {
		t.Fatal("expected categorize_text on long field error")
	}
	trAlias.searchErr = nil
	trAlias.Opts.RuntimeMappings = map[string]esast.FieldProperty{"rt_num": {Type: "long"}}
	trAlias.validateMLAggsDepthR71("cat_rt", esast.AggSpec{CategorizeText: &esast.CategorizeTextAggSpec{Field: "rt_num"}}, nil)
	if trAlias.searchErr == nil {
		t.Fatal("expected categorize_text on runtime long error")
	}

	// 2. ParseTermsIncludePartition & compileAnalyzedTextTermPredicateR63
	intPtrR77T := func(v int) *int { return &v }
	for _, tc := range []any{
		&esast.TermsIncludePartition{Partition: 0, NumPartitions: 2},
		(*esast.TermsIncludePartition)(nil),
		esast.TermsIncludeExclude{Partition: intPtrR77T(0), NumPartitions: intPtrR77T(3)},
		esast.TermsIncludeExclude{Partition: intPtrR77T(0)},
		&esast.TermsIncludeExclude{Partition: intPtrR77T(1), NumPartitions: intPtrR77T(2)},
		(*esast.TermsIncludeExclude)(nil),
		map[string]any{"partition": 1},
		map[string]any{"partition": float64(1), "num_partitions": int64(4)},
	} {
		_, _, _, _ = ParseTermsIncludePartition(tc)
	}
	bTxt := schema.FieldBinding{ESFieldPath: "body", ESType: "text", Analyzer: "whitespace", Kind: schema.StoragePromotedArray, ColumnName: "a_body"}
	if pred, _, _, ok := tr.compileAnalyzedTextTermPredicateR63("body", "body", bTxt, nil, false, nil); !ok || pred != "FALSE" {
		t.Fatalf("expected FALSE for nil term value, got %v %q", ok, pred)
	}
	if pred, _, _, ok := tr.compileAnalyzedTextTermPredicateR63("body", "body", bTxt, "FOO", false, &nestedCtx{elemVar: "_el"}); !ok || pred == "" {
		t.Fatalf("expected lambda predicate for whitespace analyzed array, got %v %q", ok, pred)
	}
	bStd := schema.FieldBinding{ESFieldPath: "body", ESType: "text", Analyzer: "standard", Kind: schema.StoragePromotedArray, ColumnName: "a_body"}
	if pred, _, _, ok := tr.compileAnalyzedTextTermPredicateR63("body", "body", bStd, "Upper", false, nil); !ok || pred != "FALSE" {
		t.Fatalf("expected FALSE for uppercase token on standard analyzer, got %v %q", ok, pred)
	}
	if pred, _, _, ok := tr.compileAnalyzedTextTermPredicateR63("body", "body", schema.FieldBinding{ESFieldPath: "body", ESType: "text", Analyzer: "keyword"}, "x", false, nil); ok || pred != "" {
		t.Fatalf("expected unhandled for keyword analyzer, got %v %q", ok, pred)
	}

	// 3. compileMatchPhraseWithAnalysisGraph & projectionSafeTextMatchSQL & compileExistsPredicate
	trLen := NewTranspiler(idxSchema, TranspilerOptions{})
	trLen.inLenientQuery = true
	if cq, ok := trLen.compileMatchPhraseWithAnalysisGraph("syn_f", "   ", 0, "nonexistent_analyzer_r77", "", false, 1.0, true, nil); !ok || cq.WhereSQL != "FALSE" {
		t.Fatalf("expected FALSE on bad analyzer lenient, got %v %+v", ok, cq)
	}
	if cq, ok := tr.compileMatchPhraseWithAnalysisGraph("syn_f", "alpha the beta", 1, "", "all", false, 1.5, true, nil); !ok || cq.WhereSQL == "" {
		t.Fatalf("expected graph match_phrase sql, got %v %+v", ok, cq)
	}
	// Keyword array in lambda vs non-lambda in projectionSafeTextMatchSQL
	trArr := NewTranspiler(&schema.IndexSchema{
		IndexName: "idx_arr",
		Fields: map[string]schema.FieldBinding{
			"kw":      {ESFieldPath: "kw", ESType: "keyword", IgnoreAbove: 4, Kind: schema.StoragePromotedArray, ColumnName: "a_kw"},
			"kwl":     {ESFieldPath: "kwl", ESType: "keyword", LowercaseNormalizer: true, Kind: schema.StoragePromotedArray, ColumnName: "a_kwl"},
			"ws":      {ESFieldPath: "ws", ESType: "text", Analyzer: "whitespace", Kind: schema.StoragePromotedArray, ColumnName: "a_ws"},
			"ver":     {ESFieldPath: "ver", ESType: "version", Kind: schema.StorageNestedSubfield, NestedPath: "nst", PrefilterArrayCol: "a_ver", ColumnName: "a_ver"},
			"ip":      {ESFieldPath: "ip", ESType: "ip", Kind: schema.StorageNestedSubfield, NestedPath: "nst", PrefilterArrayCol: "a_ip", ColumnName: "a_ip"},
			"dis":     {ESFieldPath: "dis", ESType: "keyword", EnabledFalse: true},
			"al":      {ESFieldPath: "al", ESType: "alias", AliasTarget: "kwl.keyword"},
			"fl":      {ESFieldPath: "fl", ESType: "flattened", Kind: schema.StorageDynamicVariant, ColumnName: "v_fl"},
			"ul":      {ESFieldPath: "ul", ESType: "unsigned_long", Kind: schema.StoragePromotedScalar, DorisType: schema.DorisLargeInt, ColumnName: "f_ul"},
			"ck":      {ESFieldPath: "ck", ESType: "constant_keyword", Kind: schema.StoragePromotedScalar, ColumnName: "f_ck", HasConstantValue: true, ConstantValue: "fixed"},
			"aut":     {ESFieldPath: "aut", ESType: "date", Kind: schema.StoragePromotedScalar, ColumnName: "f_aut"},
			"dyn":     {ESFieldPath: "dyn", ESType: "keyword", Kind: schema.StorageDynamicVariant, ColumnName: "_source"},
			"dyn.sub": {ESFieldPath: "dyn.sub", ESType: "keyword", Kind: schema.StoragePromotedScalar, ColumnName: "f_dynsub"},
		},
		OrderedFields: []schema.FieldBinding{
			{ESFieldPath: "dyn.sub", ESType: "keyword", Kind: schema.StoragePromotedScalar, ColumnName: "f_dynsub"},
		},
		NestedRoots: map[string]string{"nst": "n_nst"},
	}, TranspilerOptions{})
	_ = trArr.projectionSafeTextMatchSQL("kw", "toolong", "or", nil)
	_ = trArr.projectionSafeTextMatchSQL("kwl", "AB", "or", &nestedCtx{elemVar: "_el"})
	_ = trArr.projectionSafeTextMatchSQL("kw", "AB", "or", &nestedCtx{elemVar: "_el"})
	_ = trArr.projectionSafeTextMatchSQL("kwl", "AB", "or", nil)
	_ = trArr.projectionSafeTextMatchSQL("ws", "a b", "and", &nestedCtx{elemVar: "_el"})
	_ = trArr.projectionSafeTextMatchSQL("ws", "a b", "and", nil)
	_ = trArr.compileExistsPredicate("dis", nil)
	_ = trArr.compileExistsPredicate("fl", nil)
	_ = trArr.compileExistsPredicate("dyn", nil)
	_ = trArr.compileExistsPredicate("nst", nil)
	_ = trArr.compileExistsPredicate("*", nil)

	// 4. extractNestedPrefilterWithLambda & sqlTypedColumnRef
	_ = trArr.extractNestedPrefilterWithLambda("nst", nil, false)
	_ = trArr.extractNestedPrefilterWithLambda("nst", &esast.Query{
		Term: map[string]esast.TermEntry{
			"ver": {Value: "1.2.3+b1"},
			"ip":  {Value: "10.0.0.0/8"},
		},
	}, false)
	_ = trArr.extractNestedPrefilterWithLambda("nst", &esast.Query{
		Term: map[string]esast.TermEntry{
			"ip": {Value: "2001:db8::/32"},
		},
	}, false)
	_ = trArr.extractNestedPrefilterWithLambda("nst", &esast.Query{
		Terms: &esast.TermsQuery{
			Fields: map[string][]any{
				"ver": {"1.2.3+b1", "2.0.0"},
				"ip":  {"10.0.0.1", "10.0.0.2"},
			},
		},
	}, false)
	_ = trArr.extractNestedPrefilterWithLambda("nst", &esast.Query{
		Terms: &esast.TermsQuery{
			Fields: map[string][]any{"ip": {"10.0.0.0/8"}},
		},
	}, false)
	_ = trArr.extractNestedPrefilterWithLambda("nst", &esast.Query{
		Exists: &esast.ExistsQuery{Field: "al"},
	}, false)
	_ = trArr.sqlTypedColumnRef("_all_text", nil, false, nil)
	_ = trArr.sqlTypedColumnRef("_version", nil, false, nil)
	_ = trArr.sqlTypedColumnRef("_routing", nil, false, nil)
	_ = trArr.sqlTypedColumnRef("_source", nil, false, nil)
	_ = trArr.sqlTypedColumnRef("_ignored", nil, false, nil)
	_ = trArr.sqlTypedColumnRef("_tsid", nil, false, nil)
	_ = trArr.sqlTypedColumnRef("_index", nil, false, nil)
	_ = trArr.sqlTypedColumnRef("ul", uint64(math.MaxUint64), false, nil)
	_ = trArr.sqlTypedColumnRef("ul", json.Number("1.5"), false, nil)
	_ = trArr.sqlTypedColumnRef("ul", json.Number("18446744073709551615"), false, nil)
	_ = trArr.sqlTypedColumnRef("ul", true, false, nil)
	_ = trArr.sqlTypedColumnRef("ck", "fixed", false, nil)
	_ = trArr.sqlTypedColumnRef("aut", float64(1.0), false, nil)
	_ = trArr.sqlTypedColumnRef("_size", nil, false, nil)

	// 5. lucene.go helpers (parseLuceneRangeToken, parseLuceneTokenSliceWithFlags, parseCharClass, parseRepeat, buildNumericIntervalRE2)
	_ = parseLuceneRangeToken(">=10", 2.0)
	_ = parseLuceneRangeToken("<=20", 1.0)
	_ = parseLuceneRangeToken(">5", 1.0)
	_ = parseLuceneRangeToken("<99", 1.0)
	_ = parseLuceneRangeToken("[1 TO 5]", 2.0)
	_ = parseLuceneTokenSliceWithFlags([]string{"NOT", "foo", "+", "bar", "(baz)", "-", "!"}, "msg", []string{"msg"}, "OR", "OR", 0, false, simpleQueryFlags{})
	_ = parseLuceneTokenSliceWithFlags([]string{"-"}, "msg", []string{"msg"}, "OR", "OR", 0, false, simpleQueryFlags{})
	_ = buildNumericIntervalRE2(5, 345, 4)
	_ = buildNumericIntervalRE2(0, 999, 3)
	pCls := &luceneRegexpParser{runes: []rune("[[:alpha:]a-z\\d\\]b]"), pos: 0, raw: "[[:alpha:]a-z\\d\\]b]"}
	if _, err := pCls.parseCharClass(); err != nil {
		t.Fatalf("unexpected parseCharClass error: %v", err)
	}
	pBadCls := &luceneRegexpParser{runes: []rune("[z-a]"), pos: 0, raw: "[z-a]"}
	if _, err := pBadCls.parseCharClass(); err == nil {
		t.Fatal("expected invalid char class error")
	}
	pRep := &luceneRegexpParser{runes: []rune("(){0,2}+"), pos: 0, raw: "(){0,2}+"}
	_, _ = pRep.parseRepeat()

	// 6. appendMetricAggBranchWithMissingAndScript
	var mBranches []string
	trHist := NewTranspiler(&schema.IndexSchema{
		IndexName: "idx_h",
		Fields: map[string]schema.FieldBinding{
			"hist": {ESFieldPath: "hist", ESType: "histogram", ColumnName: "f_hist", Kind: schema.StoragePromotedScalar},
			"arrd": {ESFieldPath: "arrd", ESType: "date_nanos", Kind: schema.StoragePromotedArray, ColumnName: "a_arrd"},
			"num":  {ESFieldPath: "num", ESType: "double", Kind: schema.StoragePromotedScalar, ColumnName: "f_num"},
		},
	}, TranspilerOptions{})
	trHist.appendMetricAggBranchWithMissingAndScript(&mBranches, "h_min", "MIN", "hist", "1=1", nil, nil)
	trHist.appendMetricAggBranchWithMissingAndScript(&mBranches, "h_max", "MAX", "hist", "", nil, nil)
	trHist.appendMetricAggBranchWithMissingAndScript(&mBranches, "h_sum", "SUM", "hist", "", nil, nil)
	trHist.appendMetricAggBranchWithMissingAndScript(&mBranches, "h_avg", "AVG", "hist", "", nil, nil)
	trHist.appendMetricAggBranchWithMissingAndScript(&mBranches, "a_avg", "AVG", "arrd", "1=1", float64(0), nil)
	trHist.appendMetricAggBranchWithMissingAndScript(&mBranches, "s_sum", "SUM", "", "", float64(1), map[string]any{"source": "doc['num'].value * 2"})
}

func TestRound77Cov_Wave8ANNGeotileExplainMLAggAndLucene(t *testing.T) {
	t.Parallel()

	// 1. validateNodeRE2 & tryParseAngleBracket
	if err := validateNodeRE2(nil, false, ""); err != nil {
		t.Fatal(err)
	}
	if err := validateNodeRE2(&luceneAutoNode{kind: luceneNodeCompl, child: &luceneAutoNode{kind: luceneNodeRE2, re2: "[bad"}}, true, "[bad"); err == nil {
		t.Fatal("expected invalid RE2 error")
	}
	if err := validateNodeRE2(&luceneAutoNode{kind: luceneNodeUnion, children: []*luceneAutoNode{{kind: luceneNodeRE2, re2: "[bad"}}}, false, "[bad"); err == nil {
		t.Fatal("expected invalid union RE2 error")
	}
	pAng := &luceneRegexpParser{runes: []rune("<999999999999999999999999-1>"), pos: 0, flags: luceneRegexpFlags{interval: true}, raw: "bad"}
	if _, _, err := pAng.tryParseAngleBracket(); err == nil {
		t.Fatal("expected uint64 overflow angle bracket error")
	}
	pAng2 := &luceneRegexpParser{runes: []rune("<a\\b"), pos: 0, flags: luceneRegexpFlags{interval: true}, raw: "<a\\b"}
	if _, ok, _ := pAng2.tryParseAngleBracket(); ok {
		t.Fatal("expected unclosed backslash false")
	}

	// 2. isQuantizedVectorForANNR67 & resolveKNNANNFuncR67
	if !isQuantizedVectorForANNR67(nil, "v", schema.FieldBinding{VectorIndexOptions: map[string]any{"type": "int8_hnsw"}}) {
		t.Fatal("expected int8_hnsw quantized without RawMapping")
	}
	sVec := &schema.IndexSchema{
		IndexName:             "idx_v",
		VectorANNActive:       true,
		VectorNormalizeCosine: true,
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"v_nil_opt": {Type: "dense_vector"},
				"v_hnsw":    {Type: "dense_vector", IndexOptions: map[string]any{"type": "hnsw"}},
			},
		},
		Fields: map[string]schema.FieldBinding{
			"v_hnsw": {ESFieldPath: "v_hnsw", ESType: "dense_vector", Kind: schema.StoragePromotedVector, ColumnName: "v_hnsw", VectorDims: 4, VectorIndexOptions: map[string]any{"type": "hnsw"}},
		},
	}
	if isQuantizedVectorForANNR67(sVec, "v_nil_opt", schema.FieldBinding{VectorIndexOptions: map[string]any{"type": "int8_hnsw"}}) {
		t.Fatal("expected false when prop.IndexOptions == nil")
	}
	if !isQuantizedVectorForANNR67(sVec, "missing", schema.FieldBinding{VectorIndexOptions: map[string]any{"type": "int8_hnsw"}}) {
		t.Fatal("expected true for missing property fallback")
	}
	kqTop := &esast.KNNQuery{Field: "v_hnsw", QueryVector: []float64{1, 0, 0, 0}}
	trKNN := NewTranspiler(sVec, TranspilerOptions{AllowANNPushdown: true, VectorANNMode: "hnsw", AllowCosineANNPushdown: true})
	trKNN.inTopLevelKNN = true
	bV := sVec.Fields["v_hnsw"]
	if fn, dir, ok := trKNN.resolveKNNANNFuncR67(kqTop, "v_hnsw", bV, "float", "l2_norm", nil, nil); !ok || fn != "l2_distance_approximate" || dir != "ASC" {
		t.Fatalf("unexpected l2_norm ANN: %q %q %v", fn, dir, ok)
	}
	if fn, dir, ok := trKNN.resolveKNNANNFuncR67(kqTop, "v_hnsw", bV, "float", "cosine", nil, nil); !ok || fn != "inner_product_approximate" || dir != "DESC" {
		t.Fatalf("unexpected cosine ANN: %q %q %v", fn, dir, ok)
	}
	if _, _, ok := trKNN.resolveKNNANNFuncR67(kqTop, "v_hnsw", bV, "float", "cosine", []string{"a LIKE 'x%'"}, nil); ok {
		t.Fatal("expected LIKE prefilter disallowed")
	}

	// 3. hasCustomQueryAnalysis & analyzerHasStemFilterR66
	trNoCfg := NewTranspiler(&schema.IndexSchema{}, TranspilerOptions{})
	if trNoCfg.hasCustomQueryAnalysis("") || !trNoCfg.hasCustomQueryAnalysis("english") {
		t.Fatal("unexpected no-cfg hasCustomQueryAnalysis")
	}
	trWithCfg := NewTranspiler(&schema.IndexSchema{}, TranspilerOptions{
		AnalysisConfig: &analysis.IndexAnalysisConfig{
			AnalyzerDefs: map[string]map[string]any{
				"default": {"type": "standard"},
				"custom_f": {
					"type":   "custom",
					"filter": []string{"my_stem"},
				},
			},
			FilterDefs: map[string]map[string]any{
				"my_stem": {"type": "porter_stem"},
			},
		},
	})
	if !trWithCfg.hasCustomQueryAnalysis("") {
		t.Fatal("expected default analyzer custom analysis true")
	}
	if !analyzerHasStemFilterR66("custom_f", trWithCfg.Opts.AnalysisConfig) {
		t.Fatal("expected custom_f stem filter true")
	}
	if analyzerHasStemFilterR66("", nil) {
		t.Fatal("expected empty analyzer stem filter false")
	}

	// 4. extractNestedKNNAndPostFiltersR63 & queryContainsKNNTreeR63 & buildParentAggWhereSQL
	_, _, _, _ = extractNestedKNNAndPostFiltersR63(nil)
	_, _, _, _ = extractNestedKNNAndPostFiltersR63(&esast.Query{Term: map[string]esast.TermEntry{"a": {Value: 1}}})
	_, post, _, okN := extractNestedKNNAndPostFiltersR63(&esast.Query{
		Bool: &esast.BoolQuery{
			Filter:             []esast.Query{{KNN: kqTop}, {Term: map[string]esast.TermEntry{"k": {Value: "v"}}}},
			Should:             []esast.Query{{Term: map[string]esast.TermEntry{"s": {Value: "v"}}}},
			MinimumShouldMatch: 1,
		},
	})
	if !okN || len(post) < 2 {
		t.Fatalf("expected filter knn + post filters, got ok=%v post=%d", okN, len(post))
	}
	_ = queryContainsKNNTreeR63(&esast.Query{Nested: &esast.NestedQuery{Query: esast.Query{KNN: kqTop}}})
	_ = queryContainsKNNTreeR63(&esast.Query{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{{Boosting: &esast.BoostingQuery{Positive: esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{KNN: kqTop}}}}}}}}}})

	trJoin := NewTranspiler(&schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"jf1": {ESFieldPath: "jf1", ESType: "join", Relations: map[string]any{"p1": "c1"}},
			"jf2": {ESFieldPath: "jf2", ESType: "join", Relations: map[string]any{"p2": "c1"}},
		},
	}, TranspilerOptions{})
	if w := trJoin.buildParentAggWhereSQL("missing", ""); w != "FALSE" {
		t.Fatalf("expected FALSE for missing childType, got %q", w)
	}
	if w := trJoin.buildParentAggWhereSQL("c1", "f = 1"); !strings.Contains(w, " OR ") {
		t.Fatalf("expected multi-join OR in buildParentAggWhereSQL, got %q", w)
	}

	// 5. compileScriptScore & splitTopLevelScriptToken
	trSC := NewTranspiler(&schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{"num": {ESFieldPath: "num", ESType: "double", Kind: schema.StoragePromotedScalar, ColumnName: "f_num"}},
	}, TranspilerOptions{})
	boost2 := 2.0
	min1 := 1.0
	cqSC := trSC.compileScriptScore(&esast.ScriptScoreQuery{
		Query:    &esast.Query{Term: map[string]esast.TermEntry{"num": {Value: 5}}},
		Script:   map[string]any{"source": "doc['num'].value * 2"},
		Boost:    &boost2,
		MinScore: &min1,
	}, true, nil)
	if !strings.Contains(cqSC.WhereSQL, ">=") {
		t.Fatalf("unexpected compileScriptScore: %+v", cqSC)
	}
	cqSCNil := trSC.compileScriptScore(&esast.ScriptScoreQuery{Boost: &boost2, MinScore: &min1}, false, nil)
	if cqSCNil.ScoreSQL != "1.0" {
		t.Fatalf("expected 1.0 when non-scoring, got %q", cqSCNil.ScoreSQL)
	}
	if parts := splitTopLevelScriptToken(`(a > 1) && "x\'y" >= b && c > d`, ">"); len(parts) != 2 {
		t.Fatalf("unexpected splitTopLevelScriptToken: %+v", parts)
	}

	// 6. appendRound63TopLevelAggBranch, appendRound63GroupedSubAggBranch, sortedRangeAggIndicesAscR63
	trCT := NewTranspiler(&schema.IndexSchema{
		IndexName: "idx_ct",
		Fields: map[string]schema.FieldBinding{
			"ct":  {ESFieldPath: "ct", ESType: "counted_keyword", Kind: schema.StoragePromotedArray, ColumnName: "f_ct", LowercaseNormalizer: true},
			"amd": {ESFieldPath: "amd", ESType: "aggregate_metric_double", Kind: schema.StorageDynamicVariant, ColumnName: "_source"},
		},
	}, TranspilerOptions{MaxAggBuckets: 10})
	var ctBranches []string
	subIdx := 0
	if !trCT.appendRound63TopLevelAggBranch(&ctBranches, &subIdx, "top_ct", "", "", esast.AggSpec{
		CountedTerms: &esast.CountedTermsAggSpec{Script: map[string]any{"source": "doc['ct'].value"}, Size: 25},
		Aggs:         map[string]esast.AggSpec{"sub_ct": {CountedTerms: &esast.CountedTermsAggSpec{Field: "ct", Size: 20}}},
	}) || len(ctBranches) < 2 {
		t.Fatalf("expected counted_terms branches: %+v", ctBranches)
	}
	trCT.appendRound63GroupedSubAggBranch(&ctBranches, &subIdx, "sub_vc", "b", "`base_matched`", "TRUE", "_st", "_se", nil, esast.AggSpec{
		ValueCount: &esast.MetricAggSpec{Field: "amd"},
	})
	trCT.appendRound63GroupedSubAggBranch(&ctBranches, &subIdx, "sub_st", "b", "`base_matched`", "TRUE", "_st", "_se", nil, esast.AggSpec{
		Stats: &esast.MetricAggSpec{Field: "amd"},
	})
	idxs := trCT.sortedRangeAggIndicesAscR63("num", &esast.RangeAggSpec{
		Ranges: []esast.RangeAggBucket{{From: "bad", To: "bad2"}, {From: 10.0, To: 20.0}},
	}, time.Now().UTC())
	if len(idxs) != 2 {
		t.Fatalf("unexpected sortedRangeAggIndicesAscR63: %+v", idxs)
	}

	// 7. EncodeGeotileKey, coerceDocVectorFloat64, formatAnalyzedPhraseLuceneExplain, compileGeoGrid
	if k, ok := EncodeGeotileKey(95, 0, 5); ok || k != "" {
		t.Fatal("expected out of range lat false")
	}
	_, _ = EncodeGeotileKey(89.9, -180, -1)
	_, _ = EncodeGeotileKey(-89.9, 180, 35)
	_, _ = EncodeGeotileKey(0, 0, 0)
	if v, ok := coerceDocVectorFloat64("FF", "bit"); !ok || len(v) == 0 {
		t.Fatalf("expected bit hex expand, got %v %v", ok, v)
	}
	if v, ok := coerceDocVectorFloat64("0102", "byte"); !ok || len(v) == 0 {
		t.Fatalf("expected byte hex expand, got %v %v", ok, v)
	}
	if _, ok := coerceDocVectorFloat64([]any{"bad_num"}, "float"); ok {
		t.Fatal("expected bad float false")
	}
	if v, ok := coerceDocVectorFloat64([]any{-1, int64(255)}, "bit"); !ok || len(v) != 16 {
		t.Fatalf("expected 16 expanded bits, got %v %v", ok, v)
	}
	anCfgR77 := NewTranspiler(buildRound77TranspilerSchema(t), TranspilerOptions{}).effectiveAnalysisConfig()
	_ = formatAnalyzedPhraseLuceneExplain("f", "quick", false, "standard", nil, analysis.Options{})
	_ = formatAnalyzedPhraseLuceneExplain("f", "alpha beta", true, "r77_syn_stop", anCfgR77, analysis.Options{})
	_ = formatAnalyzedBoolPrefixLuceneExplain("f", "alpha beta", "and", "r77_syn_stop", anCfgR77, analysis.Options{})

	trGeo := NewTranspiler(&schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"ni": {ESFieldPath: "ni", ESType: "geo_point", NotIndexed: true, DocValuesFalse: true},
			"kw": {ESFieldPath: "kw", ESType: "keyword"},
		},
	}, TranspilerOptions{})
	_ = trGeo.compileGeoGrid(&esast.GeoGridQuery{Field: "ni", Geohash: "u4pruydqqvj"}, false, nil)
	_ = trGeo.compileGeoGrid(&esast.GeoGridQuery{Field: "kw", Geohash: "u4pruydqqvj"}, false, nil)
	_ = trGeo.compileGeoGrid(&esast.GeoGridQuery{Field: "unm", IgnoreUnmapped: true, Geohash: "u4pruydqqvj"}, false, nil)
	_ = trGeo.compileGeoGrid(&esast.GeoGridQuery{Field: "gp", Geohex: "invalid_hex"}, false, nil)
}

func TestRound77Cov_Wave9MBPGraphPhraseTermsAndSearchAfter(t *testing.T) {
	t.Parallel()

	anCfg := &analysis.IndexAnalysisConfig{
		AnalyzerDefs: map[string]map[string]any{
			"syn_graph": {
				"type":   "custom",
				"filter": []string{"lowercase", "my_syn"},
			},
		},
		FilterDefs: map[string]map[string]any{
			"my_syn": {
				"type":     "synonym_graph",
				"synonyms": []any{"ny, new york", "hi => hello"},
			},
		},
	}
	sGraph := &schema.IndexSchema{
		IndexName: "idx_w9",
		Fields: map[string]schema.FieldBinding{
			"msg":     {ESFieldPath: "msg", ESType: "text", Analyzer: "syn_graph", Kind: schema.StoragePromotedScalar, ColumnName: "f_msg"},
			"msg_arr": {ESFieldPath: "msg_arr", ESType: "text", Analyzer: "syn_graph", Kind: schema.StoragePromotedArray, ColumnName: "a_msg"},
			"num":     {ESFieldPath: "num", ESType: "scaled_float", ScalingFactor: 10, Kind: schema.StoragePromotedScalar, ColumnName: "f_num"},
			"ul":      {ESFieldPath: "ul", ESType: "unsigned_long", Kind: schema.StoragePromotedScalar, DorisType: schema.DorisLargeInt, ColumnName: "f_ul"},
			"dn":      {ESFieldPath: "dn", ESType: "date_nanos", Kind: schema.StoragePromotedScalar, ColumnName: "f_dn"},
			"dt":      {ESFieldPath: "dt", ESType: "date", Kind: schema.StoragePromotedScalar, DorisType: schema.DorisBigInt, ColumnName: "f_dt"},
			"ip":      {ESFieldPath: "ip", ESType: "ip", Kind: schema.StoragePromotedScalar, ColumnName: "f_ip"},
			"b":       {ESFieldPath: "b", ESType: "boolean", Kind: schema.StoragePromotedScalar, DorisType: schema.DorisBoolean, ColumnName: "f_b"},
		},
	}
	trG := NewTranspiler(sGraph, TranspilerOptions{AnalysisConfig: anCfg})
	boolT := true
	boolF := false

	// 1. compileMatchBoolPrefixRound62Opts (multi-word alt with autoPhrase / AND / OR / scoring / fuzziness / wildcard)
	peAnd := esast.PhraseEntry{Query: "ny ny", Operator: "and", Fuzziness: "AUTO"}
	_ = trG.compileMatchBoolPrefixRound62Opts("msg", peAnd, &boolT, true, nil)
	_ = trG.compileMatchBoolPrefixRound62Opts("msg", esast.PhraseEntry{Query: "ny ny", Operator: "or"}, &boolF, true, nil)
	_ = trG.compileMatchBoolPrefixRound62Opts("msg_arr", esast.PhraseEntry{Query: "hello world", Operator: "and", MinimumShouldMatch: 2}, &boolT, true, nil)

	// 2. compileMatchGraphToSQLR64 (alternatives, fuzziness, autoPhrase, AND impossible, scoring)
	graphNy, _ := analysis.AnalyzeForQuery("ny ny", "syn_graph", anCfg, analysis.Options{})
	_ = trG.compileMatchGraphToSQLR64("msg", sGraph.Fields["msg"], "syn_graph", anCfg, graphNy, "or", nil, "", nil, 0, nil, &boolF, 1.0, true, nil)
	_ = trG.compileMatchGraphToSQLR64("msg", sGraph.Fields["msg"], "syn_graph", anCfg, graphNy, "and", nil, "", "AUTO", 1, &boolT, &boolT, 2.0, true, nil)
	_ = trG.compileMatchGraphToSQLR64("msg", sGraph.Fields["msg"], "syn_graph", anCfg, analysis.QueryTokenGraph{}, "or", nil, "all", nil, 0, nil, nil, 1.0, true, nil)

	// 3. compileMatchPhraseField wildcard/array fallback + empty expansion
	_ = trG.compileMatchPhraseField("missing_*", "hello world", 0, 1.0, false, true, nil)
	_ = trG.compileMatchPhraseField("*", "hello world", 0, 1.0, false, true, nil)
	_ = trG.compileMatchPhraseField("msg*", "hello world", 0, 1.0, false, true, nil)

	// 4. compileOrderByWithAfter with all sampleVal types (boolean, ip, date_nanos, date, bigint, unsigned_long json.Number, numeric_type casts, missing=_first)
	sorts := []esast.SortSpec{
		{Entry: esast.SortEntry{Field: "b", Missing: "_first", NumericType: "long"}},
		{Entry: esast.SortEntry{Field: "ip"}},
		{Entry: esast.SortEntry{Field: "dn", Format: "epoch_millis", NumericType: "date_nanos"}},
		{Entry: esast.SortEntry{Field: "dt", NumericType: "date"}},
		{Entry: esast.SortEntry{Field: "ul", NumericType: "double"}},
		{Entry: esast.SortEntry{Field: "num", NumericType: "long"}},
	}
	after := []any{
		"true",
		"10.0.0.1",
		"2025-01-01T00:00:00Z",
		"2025-01-01T00:00:00Z",
		json.Number("18446744073709551615"),
		json.Number("12"),
	}
	if ob := trG.compileOrderByWithAfter(sorts, after); !strings.Contains(ob, "NULLS FIRST") || !strings.Contains(ob, "`_id` ASC") {
		t.Fatalf("unexpected compileOrderByWithAfter: %q", ob)
	}
	if ob := trG.compileOrderByWithAfter([]esast.SortSpec{{Entry: esast.SortEntry{Field: "ul"}}}, []any{"18446744073709551615"}); ob == "" {
		t.Fatal("expected non-empty ul string search_after")
	}
	if ob := trG.compileOrderByWithAfter([]esast.SortSpec{{Entry: esast.SortEntry{Field: "dn"}}}, []any{json.Number("1700000000000000000")}); ob == "" {
		t.Fatal("expected non-empty dn json.Number search_after")
	}
}

func TestRound77Cov_Wave10PhraseSAYTRangeCommonRegexpAndNestedDouble(t *testing.T) {
	t.Parallel()

	// 1. compileMatchPhraseField with built-in "english" analyzer (no custom AnalysisConfig) + isPrefix slop>0
	trEng := NewTranspiler(&schema.IndexSchema{
		IndexName: "idx_eng",
		Fields: map[string]schema.FieldBinding{
			"eng":         {ESFieldPath: "eng", ESType: "text", Analyzer: "english", SearchAnalyzer: "english", Kind: schema.StoragePromotedScalar, ColumnName: "f_eng"},
			"std":         {ESFieldPath: "std", ESType: "text", Analyzer: "standard", Kind: schema.StoragePromotedScalar, ColumnName: "f_std"},
			"ul":          {ESFieldPath: "ul", ESType: "unsigned_long", Kind: schema.StoragePromotedScalar, DorisType: schema.DorisLargeInt, ColumnName: "f_ul"},
			"sayt._2gram": {ESFieldPath: "sayt._2gram", ESType: "text", IsVirtualSAYTSubfield: true, Kind: schema.StoragePromotedArray, ColumnName: "a_sayt2", Analyzer: "english"},
			"sayt._3gram": {ESFieldPath: "sayt._3gram", ESType: "text", IsVirtualSAYTSubfield: true, Kind: schema.StoragePromotedArray, ColumnName: "a_sayt3"},
			"sayt._4gram": {ESFieldPath: "sayt._4gram", ESType: "text", IsVirtualSAYTSubfield: true, Kind: schema.StoragePromotedArray, ColumnName: "a_sayt4"},
			"nst.dbl":     {ESFieldPath: "nst.dbl", ESType: "double", DorisType: schema.DorisDouble, Kind: schema.StorageNestedSubfield, NestedPath: "nst", ColumnName: "n_nst"},
		},
	}, TranspilerOptions{})
	if cq := trEng.compileMatchPhraseField("eng", "the running cats", 0, 1.0, false, true, nil); cq.WhereSQL == "" {
		t.Fatal("expected non-empty english match_phrase")
	}
	if cq := trEng.compileMatchPhraseField("std", "quick brown", 1, 1.0, true, true, nil); cq.WhereSQL == "" {
		t.Fatal("expected non-empty prefix slop match_phrase")
	}

	// 2. compileMatchBoolPrefixRound62Opts on virtual SAYT subfields (2gram/3gram/4gram, custom analyzer, english stopwords, ZeroTermsQuery=all)
	_ = trEng.compileMatchBoolPrefixRound62Opts("sayt._2gram", esast.PhraseEntry{Query: "the"}, nil, true, nil)
	_ = trEng.compileMatchBoolPrefixRound62Opts("sayt._3gram", esast.PhraseEntry{Query: "one two", ZeroTermsQuery: "all"}, nil, true, nil)
	_ = trEng.compileMatchBoolPrefixRound62Opts("sayt._4gram", esast.PhraseEntry{Query: "the", ZeroTermsQuery: "all"}, nil, true, nil)
	_ = trEng.compileMatchBoolPrefixRound62Opts("sayt._2gram", esast.PhraseEntry{Query: "one two three", Analyzer: "english"}, nil, true, nil)

	// 3. compileRangeSingleField (unsigned_long high strings/floats, unmapped date+time_zone)
	_ = trEng.compileRangeSingleField("ul", esast.RangeCond{GTE: "18446744073709551615", LTE: "1e30"}, nil)
	_ = trEng.compileRangeSingleField("ul", esast.RangeCond{GTE: "18446744073709551614.0", LTE: "9223372036854775809.0"}, nil)
	_ = trEng.compileRangeSingleField("unmapped_dt", esast.RangeCond{GTE: "2025-01-01||+1d", TimeZone: "+02:00"}, nil)

	// 4. compileQueryInner wildcard Regexp `*` on empty schema -> `_all_text`
	trEmpty := NewTranspiler(&schema.IndexSchema{IndexName: "idx_e"}, TranspilerOptions{})
	_ = trEmpty.compileQueryInner(&esast.Query{
		Regexp: map[string]esast.RegexpEntry{"*": {Value: "ab.*", Boost: 2.0, HasBoost: true}},
	}, true, nil)

	// 5. compileTermPredicate nested DorisDouble inside nestedCtx
	_ = trEng.compileTermPredicate("nst.dbl", 3.14, false, &nestedCtx{elemVar: "_el", nestedPath: "nst"})
}

func TestRound77Cov_Wave11TinyHelpersLuceneVectorsGeoAndPrefixes(t *testing.T) {
	t.Parallel()

	// 1. isSimplePrefixTokenWithFlags & ScoreIntervalsSpans
	for _, tc := range []struct {
		tok string
		esc bool
	}{
		{"a", false},
		{"a*b*", false},
		{"a*", false},
		{`a\*`, true},
		{`a\\*`, true},
	} {
		_ = isSimplePrefixTokenWithFlags(tc.tok, tc.esc)
	}
	if sc := ScoreIntervalsSpans(nil, 1.0); sc != 0 {
		t.Fatalf("expected 0 score for nil spans, got %v", sc)
	}
	if sc := ScoreIntervalsSpans([]IntervalsSpan{{Start: 0, End: 1, Gaps: -2}}, 2.0); sc <= 0 {
		t.Fatalf("expected positive score for negative-clamped gaps, got %v", sc)
	}

	// 2. lookupMappedFieldProperty & normalizeRuntimeESType & resolveDateHistogramBoundFloatPtr & flattenedRawVariantRef
	trMeta := NewTranspiler(&schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"real": {Type: "keyword"}},
		},
		Fields: map[string]schema.FieldBinding{
			"al":     {ESFieldPath: "al", AliasTarget: "real"},
			"fl":     {ESFieldPath: "fl", ESType: "flattened", Kind: schema.StorageDynamicVariant},
			"gs":     {ESFieldPath: "gs", ESType: "geo_shape", Kind: schema.StoragePromotedScalar, ColumnName: "f_gs"},
			"kw":     {ESFieldPath: "kw", ESType: "keyword", Kind: schema.StoragePromotedScalar, ColumnName: "f_kw"},
			"kw_alt": {ESFieldPath: "kw_alt", ESType: "keyword", Kind: schema.StoragePromotedScalar, ColumnName: "f_kwa"},
			"dt":     {ESFieldPath: "dt", ESType: "date", Kind: schema.StoragePromotedScalar, ColumnName: "f_dt"},
			"rt_geo": {ESFieldPath: "rt_geo", ESType: "geo_point", FromRuntime: true},
		},
	}, TranspilerOptions{})
	_, _ = trMeta.lookupMappedFieldProperty("", schema.FieldBinding{AliasTarget: "real"})
	_, _ = trMeta.lookupMappedFieldProperty("", schema.FieldBinding{ESFieldPath: "real"})
	_, _ = trMeta.lookupMappedFieldProperty("", schema.FieldBinding{})
	for _, rt := range []string{"wildcard", "byte", "scaled_float", "boolean", "ip", "date_nanos", "geo_shape", "unknown"} {
		_ = normalizeRuntimeESType(rt)
	}
	_ = trMeta.resolveDateHistogramBoundFloatPtr(trMeta.Schema.Fields["dt"], "", nil)
	_ = trMeta.resolveDateHistogramBoundFloatPtr(trMeta.Schema.Fields["dt"], "yyyy/MM/dd", "2025/02/03")
	_ = trMeta.flattenedRawVariantRef("fl.sub", schema.FieldBinding{ESFieldPath: "fl.sub", AliasTarget: "fl.real", NestedPath: "nst"}, &nestedCtx{elemVar: "_el", nestedPath: "nst"})
	_ = trMeta.flattenedRawVariantRef("fl.sub", schema.FieldBinding{ESFieldPath: "fl.sub"}, nil)

	// 3. compilePrefixPredicate & compileWildcardPredicate & BuildGeoPointOrShapeLatLonExprsR63 & analyzeTokensWithBuiltinGraphR63
	_ = trMeta.compilePrefixPredicate("kw*", "ab", false, nil)
	_ = trMeta.compilePrefixPredicate("nomatch*", "ab", false, nil)
	_ = trMeta.compileWildcardPredicate("kw*", "a*", false, nil)
	_ = trMeta.compileWildcardPredicate("nomatch*", "a*", false, nil)
	trEmp := NewTranspiler(&schema.IndexSchema{}, TranspilerOptions{})
	_ = trEmp.compilePrefixPredicate("*", "ab", true, nil)
	_ = trEmp.compileWildcardPredicate("*", "a*", true, nil)

	_, _, _ = trMeta.BuildGeoPointOrShapeLatLonExprsR63("kw", trMeta.Schema.Fields["kw"])
	_, _, _ = trMeta.BuildGeoPointOrShapeLatLonExprsR63("fl", schema.FieldBinding{ESType: "geo_shape", Kind: schema.StorageDynamicVariant})
	_, _, _ = trMeta.BuildGeoPointOrShapeLatLonExprsR63("gs", trMeta.Schema.Fields["gs"])
	_, _, _ = trMeta.BuildGeoPointOrShapeLatLonExprsR63("rt_geo", trMeta.Schema.Fields["rt_geo"])

	_, _ = analyzeTokensWithBuiltinGraphR63("hi", "")
	_, _ = analyzeTokensWithBuiltinGraphR63("hi", "standard")
	_, _ = analyzeTokensWithBuiltinGraphR63("the", "english")
	_, _ = analyzeTokensWithBuiltinGraphR63("running foxes", "english")
}

func TestRound77Cov_Wave12LowPctHelpersIntervalsVectorsAndGeo(t *testing.T) {
	t.Parallel()

	// 1. parseIPv6CIDRHexBounds, parseSimpleLuceneToASTWithFlags, resolveRangeAggMissingFloat, autoPartitionDatePresenceSQL
	if _, _, ok := parseIPv6CIDRHexBounds("not-cidr"); ok {
		t.Fatal("expected invalid CIDR false")
	}
	if _, _, ok := parseIPv6CIDRHexBounds("10.0.0.0/8"); ok {
		t.Fatal("expected IPv4 CIDR false for v6 helper")
	}
	if lo, hi, ok := parseIPv6CIDRHexBounds("2001:db8::/32"); !ok || lo == "" || hi == "" {
		t.Fatalf("expected valid IPv6 CIDR bounds: %q %q %v", lo, hi, ok)
	}
	_ = parseSimpleLuceneToASTWithFlags("a", "f", []string{"f"}, "OR", maxLuceneDepth+1, false, simpleQueryFlags{})
	_ = parseSimpleLuceneToASTWithFlags("   ", "f", []string{"f"}, "OR", 0, false, simpleQueryFlags{})

	trHelper := NewTranspiler(&schema.IndexSchema{
		IndexName: "idx_h12",
		Fields: map[string]schema.FieldBinding{
			"num": {ESFieldPath: "num", ESType: "double", Kind: schema.StoragePromotedScalar, ColumnName: "f_num"},
			"dt":  {ESFieldPath: "dt", ESType: "date", Kind: schema.StoragePromotedScalar, ColumnName: "f_dt"},
		},
	}, TranspilerOptions{})
	if f, ok := trHelper.resolveRangeAggMissingFloat("num", &esast.RangeAggSpec{Missing: float64(5)}, time.Now().UTC()); !ok || f != 5.0 {
		t.Fatalf("unexpected resolveRangeAggMissingFloat: %v %v", f, ok)
	}
	_ = trHelper.autoPartitionDatePresenceSQL("dt", trHelper.Schema.Fields["dt"])
	trDisabled := NewTranspiler(&schema.IndexSchema{SourceMode: "disabled"}, TranspilerOptions{})
	_ = trDisabled.autoPartitionDatePresenceSQL("dt", trHelper.Schema.Fields["dt"])

	// 2. ComputeESVectorScore (bit, byte dot_product, max_inner_product neg/pos, zero norm cosine, negative cosine clamp)
	if _, ok := ComputeESVectorScore(nil, []float64{1}, "cosine", "float"); ok {
		t.Fatal("expected empty vec false")
	}
	if sc, ok := ComputeESVectorScore([]float64{1, 0}, []float64{1, 1}, "", "bit"); !ok || sc <= 0 {
		t.Fatalf("unexpected bit vector score: %v %v", sc, ok)
	}
	if sc, ok := ComputeESVectorScore([]float64{-128, -128}, []float64{127, 127}, "dot_product", "byte"); !ok || sc < 0 {
		t.Fatalf("unexpected byte dot_product score: %v %v", sc, ok)
	}
	_, _ = ComputeESVectorScore([]float64{-5}, []float64{5}, "dot_product", "float")
	_, _ = ComputeESVectorScore([]float64{-2}, []float64{2}, "max_inner_product", "float")
	_, _ = ComputeESVectorScore([]float64{2}, []float64{2}, "max_inner_product", "float")
	if _, ok := ComputeESVectorScore([]float64{0, 0}, []float64{1, 1}, "cosine", "float"); ok {
		t.Fatal("expected zero norm false")
	}

	// 3. combineSubIntervals (len==0, empty sub, single list + maxGaps, ordered/unordered + maxGaps)
	_ = combineSubIntervals(nil, false, nil)
	_ = combineSubIntervals([][]IntervalsSpan{{}}, false, nil)
	mg0 := 0
	_ = combineSubIntervals([][]IntervalsSpan{{{Start: 0, End: 1, Gaps: 2}, {Start: 2, End: 3, Gaps: 0}}}, true, &mg0)
	_ = combineSubIntervals([][]IntervalsSpan{{{Start: 0, End: 1}}, {{Start: 0, End: 1}, {Start: 5, End: 6}}}, true, &mg0)
	_ = combineSubIntervals([][]IntervalsSpan{{{Start: 5, End: 6}}, {{Start: 0, End: 1}}}, false, &mg0)

	// 4. checkExpensiveAggQueries & ComputeESMedianAbsoluteDeviationWithVersion & NormalizeUnsignedLongRangeBoundsExactR63
	trExp := NewTranspiler(&schema.IndexSchema{}, TranspilerOptions{DisallowExpensiveQueries: true})
	if err := trExp.checkExpensiveAggQueries(map[string]esast.AggSpec{
		"s1": {Filters: &esast.FiltersAggSpec{AnonymousFilters: []esast.Query{{Prefix: map[string]esast.PrefixEntry{"k": {Value: "*bad"}}}}}},
	}, nil); err != nil {
		_ = err
	}
	if err := trExp.checkExpensiveAggQueries(map[string]esast.AggSpec{
		"s2": {Filters: &esast.FiltersAggSpec{AnonymousFilters: []esast.Query{{Fuzzy: map[string]esast.FuzzyEntry{"k": {Value: "abc"}}}}}},
	}, nil); err == nil {
		t.Fatal("expected expensive fuzzy agg error")
	}
	if err := trExp.checkExpensiveAggQueries(map[string]esast.AggSpec{
		"s3": {Children: &esast.ChildrenAggSpec{Type: "c"}},
	}, nil); err == nil {
		t.Fatal("expected expensive children agg error")
	}
	_ = ComputeESMedianAbsoluteDeviationWithVersion(nil, 100.0, true)
	_ = ComputeESMedianAbsoluteDeviationWithVersion([]float64{1, 2, 3, 4}, -1.0, false)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63("18446744073709551615", nil, nil, nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, nil, "0", nil)
	_, _, _, _, _ = NormalizeUnsignedLongRangeBoundsExactR63(nil, "18446744073709551614.5", "18446744073709551616", nil)
}

func TestRound77Cov_Wave13Tiny2StmtTranspilerHelpers(t *testing.T) {
	t.Parallel()

	// 1. parseCIDRBounds & clampFloat64ToInt64RangeBoundR65 & countNestedHops & parseDecayDateOriginMillis & isConstantScoreQueryTreeR66
	if _, _, ok := parseCIDRBounds("badcidr"); ok {
		t.Fatal("expected invalid CIDR false")
	}
	if _, _, ok := parseCIDRBounds("2001:db8::/32"); ok {
		t.Fatal("expected IPv6 CIDR false for v4 helper")
	}
	if lo, hi, ok := parseCIDRBounds("192.168.1.0/24"); !ok || lo >= hi {
		t.Fatalf("unexpected CIDR bounds: %d %d %v", lo, hi, ok)
	}
	_, _ = clampFloat64ToInt64RangeBoundR65(math.NaN(), true)
	_, _ = clampFloat64ToInt64RangeBoundR65(1e30, true)
	_, _ = clampFloat64ToInt64RangeBoundR65(-1e30, false)
	_, _ = clampFloat64ToInt64RangeBoundR65(1.7, true)
	_, _ = clampFloat64ToInt64RangeBoundR65(1.2, false)

	trNest := NewTranspiler(&schema.IndexSchema{
		NestedRoots: map[string]string{"a": "n_a", "a.b": "n_ab"},
		Fields: map[string]schema.FieldBinding{
			"sv":  {ESFieldPath: "sv", ESType: "sparse_vector", Kind: schema.StorageDynamicVariant, ColumnName: "_doc"},
			"sni": {ESFieldPath: "sni", ESType: "sparse_vector", NotIndexed: true},
			"mv":  {ESFieldPath: "mv", ESType: "keyword", IsMultiValued: true},
			"dt":  {ESFieldPath: "dt", ESType: "date", Kind: schema.StoragePromotedScalar, ColumnName: "f_dt"},
			"kw":  {ESFieldPath: "kw", ESType: "keyword", Kind: schema.StoragePromotedScalar, ColumnName: "f_kw"},
		},
	}, TranspilerOptions{})
	if h := trNest.countNestedHops("a", "a.x.b"); h != 1 {
		t.Fatalf("expected 1 hop, got %d", h)
	}
	if h := (NewTranspiler(&schema.IndexSchema{}, TranspilerOptions{})).countNestedHops("a", "a.b"); h != 1 {
		t.Fatalf("expected 1 hop when empty roots, got %d", h)
	}
	if _, ok := parseDecayDateOriginMillis(nil, "", time.Now().UTC()); ok {
		t.Fatal("expected false for nil origin")
	}
	if _, ok := parseDecayDateOriginMillis("2025-01-01T00:00:00Z", "", time.Now().UTC()); !ok {
		t.Fatal("expected valid origin date")
	}
	if !isConstantScoreQueryTreeR66(&esast.Query{Bool: &esast.BoolQuery{Filter: []esast.Query{{MatchAll: map[string]any{}}}}}) {
		t.Fatal("expected filter-only bool to be constant score")
	}
	if isConstantScoreQueryTreeR66(&esast.Query{Match: map[string]esast.MatchEntry{"kw": {Query: "a"}}}) {
		t.Fatal("expected match not constant score")
	}

	// 2. compileSparseVectorTermQueryR63 & scriptSideUsesOnlyScalarOrSize & parseUnsignedLongArbitraryRatR63 & resolveDateHistogramMissingMs
	_, _ = trNest.compileSparseVectorTermQueryR63("sni", "tok", 1.0, true, nil)
	_, _ = trNest.compileSparseVectorTermQueryR63("sv", "   ", 1.0, true, nil)
	_, _ = trNest.compileSparseVectorTermQueryR63("sv", "walk", 1.5, true, nil)
	if trNest.scriptSideUsesOnlyScalarOrSize("doc['mv'].value", nil) {
		t.Fatal("expected multivalue false")
	}
	if trNest.scriptSideUsesOnlyScalarOrSize("doc['unclosed", nil) {
		t.Fatal("expected bad doc[] false")
	}
	if _, _, ok := parseUnsignedLongArbitraryRatR63("bad_rat"); ok {
		t.Fatal("expected invalid rat false")
	}
	if _, _, ok := parseUnsignedLongArbitraryRatR63(json.Number("18446744073709551615")); !ok {
		t.Fatal("expected valid uint64 json.Number rat")
	}
	_, _ = trNest.resolveDateHistogramMissingMs("date", json.Number("100"))
	_, _ = trNest.resolveDateHistogramMissingMs("date", json.Number("100.5"))
	_, _ = trNest.resolveDateHistogramMissingMs("date", "2025-01-01||+1d")
	_, _ = trNest.resolveDateHistogramMissingMs("date", nil)

	// 3. canAcceptTrailingWSChunk, parseCompl, compilePolymorphicScriptExpr
	for _, tok := range []string{"", `"q"`, `a\:b:(x)`, `a\:b`, `foo~1`, `foo\~1`} {
		_ = canAcceptTrailingWSChunk(tok)
	}
	pC := &luceneRegexpParser{runes: []rune("~~a"), pos: 0, flags: luceneRegexpFlags{complement: true}, raw: "~~a"}
	_, _ = pC.parseCompl()
	_, _ = (&luceneRegexpParser{runes: []rune("~@"), pos: 0, flags: luceneRegexpFlags{complement: true, anystring: true}, raw: "~@"}).parseCompl()
	_, _ = trNest.compilePolymorphicScriptExpr(nil, "kw", "", nil)
	_, _ = trNest.compilePolymorphicScriptExpr(map[string]any{"source": "doc['kw'].value"}, "kw", "`override`", nil)
	_, _ = trNest.compilePolymorphicScriptExpr(map[string]any{"source": "doc['kw'].value + 'x'"}, "kw", "", nil)
}

func TestRound77Cov_Wave14NestedPathChecksAndLuceneRender(t *testing.T) {
	t.Parallel()

	// 1. schemaHasMappedNonNestedPathR66
	if schemaHasMappedNonNestedPathR66(nil, "a") {
		t.Fatal("expected nil false")
	}
	scNonNest := &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"obj":     {Type: "object", Properties: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}},
				"leafObj": {Type: "object"},
			},
		},
	}
	if !schemaHasMappedNonNestedPathR66(scNonNest, "obj.sub") || !schemaHasMappedNonNestedPathR66(scNonNest, "leafObj.any") || schemaHasMappedNonNestedPathR66(scNonNest, "missing") {
		t.Fatal("unexpected schemaHasMappedNonNestedPathR66")
	}

	// 2. resolveNestedCorrCol
	trFilter := NewTranspiler(&schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{"f": {ESFieldPath: "f"}},
	}, TranspilerOptions{})
	trFilter.inFilterAggQuery = true
	if cc, early := trFilter.resolveNestedCorrCol(&esast.NestedQuery{Path: "unm"}); early != nil || cc != "n__unm" {
		t.Fatalf("unexpected filter agg fallback: cc=%q early=%+v", cc, early)
	}
	if _, early := trFilter.resolveNestedCorrCol(&esast.NestedQuery{Path: "", IgnoreUnmapped: true}); early == nil {
		t.Fatal("expected early FALSE for empty ignore_unmapped")
	}

	// 3. renderLuceneAutoNodeTokenSQL
	if got := renderLuceneAutoNodeTokenSQL(&luceneAutoNode{kind: luceneNodeEmpty}, "col"); got != "FALSE" {
		t.Fatalf("expected FALSE for empty node, got %q", got)
	}
	if got := renderLuceneAutoNodeTokenSQL(&luceneAutoNode{kind: luceneNodeCompl, child: &luceneAutoNode{kind: luceneNodeRE2, re2: "abc", isAnyStr: true}}, "col"); !strings.Contains(got, "NOT (") {
		t.Fatalf("expected NOT ( for compl node, got %q", got)
	}
	_ = renderLuceneAutoNodeTokenSQL(&luceneAutoNode{kind: luceneNodeInter, children: []*luceneAutoNode{{kind: luceneNodeRE2, re2: "a"}}}, "col")
	_ = renderLuceneAutoNodeTokenSQL(&luceneAutoNode{kind: luceneNodeUnion, children: []*luceneAutoNode{{kind: luceneNodeRE2, re2: "a"}}}, "col")
}
