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
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type errBodyReaderR81S2 struct {
	err error
}

func (r *errBodyReaderR81S2) Read(_ []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	return 0, errors.New("forced read error r81s2")
}

func (r *errBodyReaderR81S2) Close() error { return nil }

type failingEQLExprR81S2 struct{}

func (*failingEQLExprR81S2) isEQLExpr() {}

func newTestServerR81S2() (*Server, *MemoryBackend) {
	mem := NewMemoryBackend(false)
	srv := NewServer("es_r81s2", mem, transpiler.TranspilerOptions{ES8Compat: true})
	return srv, mem
}

func doReqR81S2(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, raw
}

func doDirectR81S2(t *testing.T, fn http.HandlerFunc, method, path string, bodyReader io.Reader, pathVals map[string]string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, bodyReader)
	if bodyReader != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range pathVals {
		req.SetPathValue(k, v)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	fn(rec, req)
	raw := rec.Body.String()
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, raw
}

func buildBasicAuthHdrR81S2(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func encodeUTF16LER81S2(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	buf := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(buf[i*2:i*2+2], v)
	}
	return buf
}

func buildSyntheticOLE2R81S2(wordDoc []byte, summaryInfo []byte) []byte {
	const secSize = 512
	// Sectors: -1=Header, 0=FAT, 1=Dir, 2=MiniFAT, 3=MiniStream, 4..5=WordDocument (600B)
	const totalSectors = 6
	buf := make([]byte, (totalSectors+1)*secSize)

	// Header [0..512)
	copy(buf[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(buf[26:28], 3) // minor version
	binary.LittleEndian.PutUint16(buf[28:30], 0xFFFE)
	binary.LittleEndian.PutUint16(buf[30:32], 9)   // secShift = 9 (512B)
	binary.LittleEndian.PutUint16(buf[32:34], 6)   // miniShift = 6 (64B)
	binary.LittleEndian.PutUint32(buf[48:52], 1)   // firstDirSec = 1
	binary.LittleEndian.PutUint32(buf[56:60], 512) // miniCutoff = 512
	binary.LittleEndian.PutUint32(buf[60:64], 2)   // firstMiniFATSec = 2
	binary.LittleEndian.PutUint32(buf[72:76], 0)   // numDIFAT
	binary.LittleEndian.PutUint32(buf[76:80], 0)   // DIFAT[0] = FAT sector 0
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(buf[76+i*4:80+i*4], 0xFFFFFFFF)
	}

	// Sector 0: FAT
	fatOff := secSize
	for i := 0; i < secSize/4; i++ {
		binary.LittleEndian.PutUint32(buf[fatOff+i*4:fatOff+(i+1)*4], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(buf[fatOff+0*4:fatOff+1*4], 0xFFFFFFFD) // FATSECT
	binary.LittleEndian.PutUint32(buf[fatOff+1*4:fatOff+2*4], 0xFFFFFFFE) // Dir EOC
	binary.LittleEndian.PutUint32(buf[fatOff+2*4:fatOff+3*4], 0xFFFFFFFE) // MiniFAT EOC
	binary.LittleEndian.PutUint32(buf[fatOff+3*4:fatOff+4*4], 0xFFFFFFFE) // MiniStream EOC
	binary.LittleEndian.PutUint32(buf[fatOff+4*4:fatOff+5*4], 5)          // WordDoc sec 4 -> 5
	binary.LittleEndian.PutUint32(buf[fatOff+5*4:fatOff+6*4], 0xFFFFFFFE) // WordDoc EOC

	// Sector 1: Dir (4 entries * 128B)
	dirOff := 2 * secSize
	// Entry 0: Root Entry
	rootName := encodeUTF16LER81S2("Root Entry\x00")
	copy(buf[dirOff:dirOff+len(rootName)], rootName)
	binary.LittleEndian.PutUint16(buf[dirOff+64:dirOff+66], uint16(len(rootName)))
	buf[dirOff+66] = 5                                           // Root Storage
	binary.LittleEndian.PutUint32(buf[dirOff+116:dirOff+120], 3) // MiniStream startSec = 3
	miniStreamLen := len(summaryInfo)
	if miniStreamLen < 128 {
		miniStreamLen = 128
	}
	binary.LittleEndian.PutUint32(buf[dirOff+120:dirOff+124], uint32(miniStreamLen))

	// Entry 1: WordDocument (regular stream >= 512)
	e1 := dirOff + 128
	wdName := encodeUTF16LER81S2("WordDocument\x00")
	copy(buf[e1:e1+len(wdName)], wdName)
	binary.LittleEndian.PutUint16(buf[e1+64:e1+66], uint16(len(wdName)))
	buf[e1+66] = 2 // Stream
	binary.LittleEndian.PutUint32(buf[e1+116:e1+120], 4)
	wdSz := len(wordDoc)
	if wdSz < 512 {
		wdSz = 512
	}
	if wdSz > 1024 {
		wdSz = 1024
	}
	binary.LittleEndian.PutUint32(buf[e1+120:e1+124], uint32(wdSz))

	// Entry 2: \x05SummaryInformation (mini stream < 512)
	e2 := dirOff + 256
	sumName := encodeUTF16LER81S2("\x05SummaryInformation\x00")
	copy(buf[e2:e2+len(sumName)], sumName)
	binary.LittleEndian.PutUint16(buf[e2+64:e2+66], uint16(len(sumName)))
	buf[e2+66] = 2 // Stream
	binary.LittleEndian.PutUint32(buf[e2+116:e2+120], 0)
	binary.LittleEndian.PutUint32(buf[e2+120:e2+124], uint32(len(summaryInfo)))

	// Entry 3: Unknown stream to hit default switch branch
	e3 := dirOff + 384
	unkName := encodeUTF16LER81S2("OtherStream\x00")
	copy(buf[e3:e3+len(unkName)], unkName)
	binary.LittleEndian.PutUint16(buf[e3+64:e3+66], uint16(len(unkName)))
	buf[e3+66] = 2

	// Sector 2: MiniFAT (0 -> 1 -> 2 -> EOC)
	mfOff := 3 * secSize
	for i := 0; i < secSize/4; i++ {
		binary.LittleEndian.PutUint32(buf[mfOff+i*4:mfOff+(i+1)*4], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(buf[mfOff+0*4:mfOff+1*4], 1)
	binary.LittleEndian.PutUint32(buf[mfOff+1*4:mfOff+2*4], 2)
	binary.LittleEndian.PutUint32(buf[mfOff+2*4:mfOff+3*4], 0xFFFFFFFE)

	// Sector 3: MiniStream
	msOff := 4 * secSize
	copy(buf[msOff:msOff+secSize], summaryInfo)

	// Sectors 4..5: WordDocument
	copy(buf[5*secSize:7*secSize], wordDoc)
	return buf
}

func TestRound81S2_Round48_SpecialQueriesAndMLT(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServerR81S2()
	h := srv.Handler()

	// Create join index with parent/child relation + percolator index
	code, _, raw := doReqR81S2(t, h, http.MethodPut, "/r81s2_join", `{
		"mappings": {
			"properties": {
				"title": {"type": "text"},
				"weight": {"type": "double"},
				"rel": {"type": "join", "relations": {"parent": "child"}}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create join index failed: %d %s", code, raw)
	}
	for _, doc := range []struct {
		id   string
		body string
	}{
		{"p1", `{"title":"parent one","rel":{"name":"parent"}}`},
		{"p2", `{"title":"parent two","rel":{"name":"parent"}}`},
		{"c1", `{"title":"alpha","weight":2.0,"rel":{"name":"child","parent":"p1"}}`},
		{"c2", `{"title":"alpha","weight":5.0,"rel":{"name":"child","parent":"p1"}}`},
		{"c3", `{"title":"alpha","weight":8.0,"rel":{"name":"child","parent":"p2"}}`},
		{"c4", `{"title":"alpha","weight":3.0,"rel":{"name":"child","parent":"p2"}}`},
	} {
		c, _, r := doReqR81S2(t, h, http.MethodPut, "/r81s2_join/_doc/"+doc.id+"?refresh=true", doc.body, nil)
		if c >= 300 {
			t.Fatalf("index doc %s failed: %d %s", doc.id, c, r)
		}
	}

	// Empty schema target alongside join index to hit `sch == nil || len(sch.Fields) == 0` and nil schema skips
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_empty", `{}`, nil)

	// preResolveSpecialQueriesInQuery: has_child with max & min score_mode and differing child scores
	innerScoreQ := esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "alpha"}}},
			FieldValueFactor: &esast.FieldValueFactorSpec{
				Field: "weight",
			},
		},
	}
	targets := []string{"r81s2_missing", "r81s2_empty", "r81s2_join"}
	qMax, err := srv.preResolveSpecialQueriesInQuery(context.Background(), targets, &esast.Query{
		HasChild: &esast.HasChildQuery{
			Type:      "child",
			ScoreMode: "max",
			Query:     innerScoreQ,
		},
	})
	if err != nil || qMax == nil || qMax.Ids == nil || len(qMax.Ids.Values) != 2 {
		t.Fatalf("has_child max failed: q=%+v err=%v", qMax, err)
	}
	qMin, err := srv.preResolveSpecialQueriesInQuery(context.Background(), targets, &esast.Query{
		HasChild: &esast.HasChildQuery{
			Type:      "child",
			ScoreMode: "min",
			Query:     innerScoreQ,
		},
	})
	if err != nil || qMin == nil || qMin.Ids == nil || len(qMin.Ids.Values) != 2 {
		t.Fatalf("has_child min failed: q=%+v err=%v", qMin, err)
	}

	// has_parent with missing target in targets
	qParent, err := srv.preResolveSpecialQueriesInQuery(context.Background(), []string{"r81s2_missing", "r81s2_join"}, &esast.Query{
		HasParent: &esast.HasParentQuery{
			ParentType: "parent",
			Query:      esast.Query{Term: map[string]esast.TermEntry{"_id": {Value: "p1"}}},
		},
	})
	if err != nil || qParent == nil || qParent.Ids == nil {
		t.Fatalf("has_parent failed: q=%+v err=%v", qParent, err)
	}

	// Percolate by ID without explicit perc.Index (defaults to targets[0])
	code, _, raw = doReqR81S2(t, h, http.MethodPut, "/r81s2_perc", `{
		"mappings": {"properties": {"query": {"type": "percolator"}, "msg": {"type": "text"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create perc idx failed: %d %s", code, raw)
	}
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_perc/_doc/q1?refresh=true", `{"query":{"match":{"msg":"hello"}}}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_perc/_doc/d1?refresh=true", `{"msg":"hello world"}`, nil)
	qPerc, err := srv.preResolveSpecialQueriesInQuery(context.Background(), []string{"r81s2_empty", "r81s2_perc"}, &esast.Query{
		Percolate: &esast.PercolateQuery{
			Field: "query",
			ID:    "d1",
			Index: "",
		},
	})
	if err != nil || qPerc == nil {
		t.Fatalf("percolate by id failed: q=%+v err=%v", qPerc, err)
	}

	// evalMoreLikeThisOnDoc branches
	mltBoost := 2.5
	// 1. All tokens stopped/too short -> false
	if ok, _ := evalMoreLikeThisOnDoc(nil, map[string]any{"_id": "1", "title": "go"}, &esast.MoreLikeThisQuery{
		Fields:        []string{"title"},
		Like:          []any{map[string]any{"doc": map[string]any{"title": "the a x"}}},
		StopWords:     []string{"the"},
		MinWordLength: 3,
	}); ok {
		t.Fatal("expected false when all like tokens filtered")
	}
	// 2. Unlike cancels all like tokens -> false
	if ok, _ := evalMoreLikeThisOnDoc(nil, map[string]any{"_id": "1", "title": "alpha"}, &esast.MoreLikeThisQuery{
		Fields: []string{"title"},
		Like:   []any{"alpha"},
		Unlike: []any{"alpha"},
	}); ok {
		t.Fatal("expected false when unlike cancels all tokens")
	}
	// 3. Excluded by docMap["_id"] -> false
	if ok, _ := evalMoreLikeThisOnDoc(nil, map[string]any{"_id": "doc1", "title": "alpha beta"}, &esast.MoreLikeThisQuery{
		Fields: []string{"title"},
		Like:   []any{map[string]any{"_id": "doc1", "doc": map[string]any{"title": "alpha beta"}}},
	}); ok {
		t.Fatal("expected false when doc _id is excluded")
	}
	// 4. Positive match with integer minimum_should_match, "0%" clamping to 1, and boost
	if ok, sc := evalMoreLikeThisOnDoc(nil, map[string]any{"_id": "doc2", "title": "alpha beta"}, &esast.MoreLikeThisQuery{
		Fields:             []string{"title"},
		Like:               []any{map[string]any{"doc": map[string]any{"title": "alpha beta"}}},
		MinimumShouldMatch: "2",
		Boost:              &mltBoost,
	}); !ok || sc != 5.0 {
		t.Fatalf("expected true score 5.0, got ok=%v sc=%v", ok, sc)
	}
	if ok, _ := evalMoreLikeThisOnDoc(nil, map[string]any{"_id": "doc2", "title": "alpha"}, &esast.MoreLikeThisQuery{
		Fields:             []string{"title"},
		Like:               []any{"alpha beta"},
		MinimumShouldMatch: "0%",
	}); !ok {
		t.Fatal("expected 0% minimum_should_match to clamp to 1 and match")
	}

	// validateStoredScriptsInSearchRequest / Query / Aggs
	if got := srv.validateStoredScriptsInSearchRequest(nil); got != "" {
		t.Fatalf("expected empty for nil search req, got %q", got)
	}
	missingScript := map[string]any{"id": "missing_r81s2_script"}
	if got := srv.validateStoredScriptsInSearchRequest(&esast.SearchRequest{
		ScriptFields: map[string]any{"sf1": missingScript},
	}); got != "missing_r81s2_script" {
		t.Fatalf("expected missing_r81s2_script from ScriptFields, got %q", got)
	}
	if got := srv.validateStoredScriptsInSearchRequest(&esast.SearchRequest{
		Aggregations: map[string]esast.AggSpec{
			"bs": {BucketScript: &esast.BucketSelectorAggSpec{Script: missingScript}},
		},
	}); got != "missing_r81s2_script" {
		t.Fatalf("expected missing_r81s2_script from Aggregations, got %q", got)
	}
	// Query variants
	for name, q := range map[string]*esast.Query{
		"func_score_q": {FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{Script: &esast.ScriptQuery{Script: missingScript}}}},
		"func_score_f": {FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{Filter: &esast.Query{Script: &esast.ScriptQuery{Script: missingScript}}}}}},
		"boosting_pos": {Boosting: &esast.BoostingQuery{Positive: esast.Query{Script: &esast.ScriptQuery{Script: missingScript}}}},
		"boosting_neg": {Boosting: &esast.BoostingQuery{Negative: esast.Query{Script: &esast.ScriptQuery{Script: missingScript}}}},
		"wrapper":      {Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{Script: &esast.ScriptQuery{Script: missingScript}}}},
		"pinned":       {Pinned: &esast.PinnedQuery{Organic: &esast.Query{Script: &esast.ScriptQuery{Script: missingScript}}}},
		"has_child":    {HasChild: &esast.HasChildQuery{Query: esast.Query{Script: &esast.ScriptQuery{Script: missingScript}}}},
		"has_parent":   {HasParent: &esast.HasParentQuery{Query: esast.Query{Script: &esast.ScriptQuery{Script: missingScript}}}},
	} {
		if got := srv.validateStoredScriptsInQuery(q); got != "missing_r81s2_script" {
			t.Fatalf("%s: expected missing_r81s2_script, got %q", name, got)
		}
	}
	// Aggs variants
	for name, aggs := range map[string]map[string]esast.AggSpec{
		"anon_filters": {
			"f": {Filters: &esast.FiltersAggSpec{AnonymousFilters: []esast.Query{{Script: &esast.ScriptQuery{Script: missingScript}}}}},
		},
		"sub_aggs": {
			"t": {Aggs: map[string]esast.AggSpec{"bs": {BucketScript: &esast.BucketSelectorAggSpec{Script: missingScript}}}},
		},
		"sub_aggregations": {
			"t": {Aggregations: map[string]esast.AggSpec{"bs": {BucketScript: &esast.BucketSelectorAggSpec{Script: missingScript}}}},
		},
	} {
		if got := srv.validateStoredScriptsInAggs(aggs); got != "missing_r81s2_script" {
			t.Fatalf("%s: expected missing_r81s2_script, got %q", name, got)
		}
	}
}

func TestRound81S2_Round48_PainlessTemplatesRankMTermRecovery(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServerR81S2()
	h := srv.Handler()

	// 1. handlePainlessExecute branches
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{"context":"update","context_setup":{"document":{"x":1}},"script":{"source":"return ['a': 1];"}}`, http.StatusOK},
		{`{"context":"update","context_setup":{"document":{"x":1}},"script":{"source":"ctx._source.x = 2;"}}`, http.StatusOK},
		{`{"context":"boolean_field","context_setup":{"document":{"flag":true}},"script":{"source":"emit(true);"}}`, http.StatusOK},
		{`{"context":"custom_ctx","context_setup":{"document":{"x":1}},"script":{"source":"return [1, 2];"}}`, http.StatusOK},
	} {
		c, _, r := doReqR81S2(t, h, http.MethodPost, "/_scripts/painless/_execute", tc.body, nil)
		if c != tc.code {
			t.Fatalf("painless execute %s -> %d (want %d): %s", tc.body, c, tc.code, r)
		}
	}

	// 2. resolvePainlessScriptSpecFromRaw branches
	var spNil *painless.ScriptSpec
	(*Server)(nil).resolvePainlessScriptSpecFromRaw(&spNil, []byte(`{}`))
	srv.resolvePainlessScriptSpecFromRaw(nil, []byte(`{}`))
	srv.resolvePainlessScriptSpecFromRaw(&spNil, []byte("   "))
	srv.resolvePainlessScriptSpecFromRaw(&spNil, []byte(`{bad json`))
	srv.resolvePainlessScriptSpecFromRaw(&spNil, []byte(`{"script":{"source":"  "}}`))
	if spNil != nil {
		t.Fatalf("expected nil spec after invalid/empty inputs, got %+v", spNil)
	}

	// 3. validateMustacheTemplateSyntax error branches
	for _, badTpl := range []string{
		`{{{unclosed}`,
		`{{{ {{nested}} }}}`,
		`{{ a {{b}} }}`,
		`{{/never_opened}}`,
	} {
		if err := validateMustacheTemplateSyntax(badTpl); err == nil {
			t.Fatalf("expected mustache syntax error for %q", badTpl)
		}
	}

	// 4. Render / Search / MSearch template with rendered invalid JSON
	c, _, _ := doReqR81S2(t, h, http.MethodPost, "/_render/template", `{"source":"{\"query\": {{bad}","params":{}}`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid rendered template JSON, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_search/template", `{"source":"{\"query\": }","params":{}}`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 for search template invalid rendered JSON, got %d", c)
	}
	msearchBody := "{}\n{\"source\":\"{\\\"query\\\": }\",\"params\":{}}\n"
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_msearch/template", msearchBody, nil)
	if c != http.StatusOK && c != http.StatusBadRequest {
		t.Fatalf("unexpected msearch/template status %d", c)
	}

	// 5. handleRankEval branches
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_rank", `{"mappings":{"properties":{"title":{"type":"text"}}}}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_rank/_doc/1?refresh=true", `{"title":"search term"}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_rank/_doc/2?refresh=true", `{"title":"search term two"}`, nil)

	// Read body error
	c, _, _ = doDirectR81S2(t, srv.handleRankEval, http.MethodPost, "/r81s2_rank/_rank_eval", &errBodyReaderR81S2{}, map[string]string{"index": "r81s2_rank"}, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on rank_eval read error, got %d", c)
	}
	// k=1 truncation when 2 hits returned
	c, respRank, rRank := doReqR81S2(t, h, http.MethodPost, "/r81s2_rank/_rank_eval", `{
		"requests":[{"id":"r1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"r81s2_rank","_id":"1","rating":1}]}],
		"metric":{"precision":{"k":1}}
	}`, nil)
	if c != http.StatusOK || respRank["metric_score"] == nil {
		t.Fatalf("expected 200 on rank_eval k=1, got %d %s", c, rRank)
	}
	// expected_reciprocal_rank runtime metric error (rating > maximum_relevance)
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/r81s2_rank/_rank_eval", `{
		"requests":[{"id":"r1","request":{"query":{"match_all":{}}},"ratings":[{"_index":"r81s2_rank","_id":"1","rating":5},{"_index":"r81s2_rank","_id":"2","rating":5}]}],
		"metric":{"expected_reciprocal_rank":{"maximum_relevance":3}}
	}`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 when rating exceeds maximum_relevance, got %d", c)
	}

	// 6. computeSingleTermVectorResponseWithRequestRound61 & handleMTermVectors
	// Direct call with integer _id, non-string field, punctuation-only field, min_doc_freq=2, max_doc_freq=0
	tvReq := httptest.NewRequest(http.MethodPost, "/r81s2_rank/_termvectors", nil)
	tvOut, tvCode, _, _ := srv.computeSingleTermVectorResponseWithRequestRound61(
		context.Background(), tvReq, "r81s2_rank", "",
		map[string]any{
			"_id":    123,
			"doc":    map[string]any{"title": "hello world", "empty_arr": []any{}, "punct": "..."},
			"filter": map[string]any{"min_doc_freq": 2},
		},
		"", false, nil, nil, nil,
	)
	if tvCode != http.StatusOK || tvOut["_id"] != "123" {
		t.Fatalf("unexpected termvectors output: code=%d out=%+v", tvCode, tvOut)
	}
	_, tvCodeMaxDF, _, _ := srv.computeSingleTermVectorResponseWithRequestRound61(
		context.Background(), tvReq, "r81s2_rank", "1",
		map[string]any{
			"doc":    map[string]any{"title": "hello"},
			"filter": map[string]any{"max_doc_freq": 0},
		},
		"", false, nil, nil, nil,
	)
	if tvCodeMaxDF != http.StatusOK {
		t.Fatalf("unexpected max_doc_freq code: %d", tvCodeMaxDF)
	}
	// Invalid version_type
	_, tvBadVer, _, _ := srv.computeSingleTermVectorResponseWithRequestRound61(
		context.Background(), tvReq, "r81s2_rank", "1",
		map[string]any{"version": 1, "version_type": "bogus"},
		"", false, nil, nil, nil,
	)
	if tvBadVer != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid version_type, got %d", tvBadVer)
	}

	// handleMTermVectors error branches
	c, _, _ = doDirectR81S2(t, srv.handleMTermVectors, http.MethodPost, "/_mtermvectors", &errBodyReaderR81S2{}, nil, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on mtermvectors read error, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_mtermvectors", `{"_fields":["title"]}`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on mtermvectors deprecated top-level _fields, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_mtermvectors", `{"docs":[{"_index":"r81s2_rank","_id":"1","_fields":["title"]}]}`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on mtermvectors deprecated item _fields, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_mtermvectors?version=-1&version_type=external", `{"docs":[{"_index":"r81s2_rank","_id":"1"}]}`, nil)
	if c != http.StatusBadRequest && c != http.StatusOK {
		t.Fatalf("expected 400 or 200 item error on mtermvectors invalid version_type, got %d", c)
	}

	// 7. handleIndexRecovery branches
	c, _, _ = doDirectR81S2(t, srv.handleIndexRecovery, http.MethodPost, "/r81s2_rank/_recovery", nil, map[string]string{"index": "r81s2_rank"}, nil)
	if c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST _recovery, got %d", c)
	}
	// Closed index with EMPTY_STORE -> EXISTING_STORE
	_, _, _ = doReqR81S2(t, h, http.MethodPost, "/r81s2_rank/_close", `{}`, nil)
	c, recResp, recRaw := doDirectR81S2(t, srv.handleIndexRecovery, http.MethodGet, "/r81s2_rank/_recovery", nil, map[string]string{"index": "r81s2_rank"}, nil)
	if c != http.StatusOK || recResp["r81s2_rank"] == nil {
		t.Fatalf("expected 200 on closed index _recovery, got %d %s", c, recRaw)
	}
	// RBAC forbidden on _recovery & termvectors
	srvAuth, _ := newTestServerR81S2()
	srvAuth.SetAuth("admin", "secret", "")
	_, _, _ = doReqR81S2(t, srvAuth.Handler(), http.MethodPut, "/r81s2_sec_idx", `{"mappings":{"properties":{"title":{"type":"text"}}}}`, buildBasicAuthHdrR81S2("admin", "secret"))
	srvAuth.mu.Lock()
	if srvAuth.securityUsers == nil {
		srvAuth.securityUsers = make(map[string]map[string]any)
	}
	srvAuth.securityUsers["reader_none"] = map[string]any{"username": "reader_none", "roles": []string{"no_idx_role"}, "enabled": true}
	if srvAuth.securityRoles == nil {
		srvAuth.securityRoles = make(map[string]map[string]any)
	}
	srvAuth.securityRoles["no_idx_role"] = map[string]any{"cluster": []string{}, "indices": []any{}}
	srvAuth.mu.Unlock()
	reqDeny := syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/r81s2_sec_idx/_recovery", &securityPrincipalR67{username: "reader_none", roles: []string{"no_idx_role"}})
	reqDeny.SetPathValue("index", "r81s2_sec_idx")
	recDeny := httptest.NewRecorder()
	srvAuth.handleIndexRecovery(recDeny, reqDeny)
	if recDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _recovery, got %d", recDeny.Code)
	}
	_, tvForb, _, _ := srvAuth.computeSingleTermVectorResponseWithRequestRound61(
		context.Background(), reqDeny, "r81s2_sec_idx", "1", map[string]any{}, "", false, nil, nil, nil,
	)
	if tvForb != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized termvectors, got %d", tvForb)
	}
}

func TestRound81S2_Round63_OLE2AndWordAndWeekDate(t *testing.T) {
	t.Parallel()

	// 1. Word CLX piece table: Prc (0x01) + Pcdt (0x02) with ANSI + UTF-16 pieces + ccpText cutoff
	wd := make([]byte, 600)
	copy(wd[100:], "Hello")
	u16World := encodeUTF16LER81S2("World!")
	copy(wd[200:], u16World)

	// Build CLX: Prc(0x01, cb=2, payload=0xAA,0xBB) + Pcdt(0x02, lcb=28 (n=2 pieces: 4*3 + 8*2))
	clx := make([]byte, 0, 64)
	clx = append(clx, 0x01, 0x02, 0x00, 0xAA, 0xBB)
	clx = append(clx, 0x02)
	var lcbBuf [4]byte
	binary.LittleEndian.PutUint32(lcbBuf[:], 28)
	clx = append(clx, lcbBuf[:]...)
	// 3 CPs: 0, 5, 11
	for _, cp := range []uint32{0, 5, 11} {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], cp)
		clx = append(clx, b[:]...)
	}
	// Piece 0: ANSI at byteOff=100 => fc = 200 | 0x40000000
	var pcd0 [8]byte
	binary.LittleEndian.PutUint32(pcd0[2:6], uint32(200)|0x40000000)
	clx = append(clx, pcd0[:]...)
	// Piece 1: UTF-16 at fc=200
	var pcd1 [8]byte
	binary.LittleEndian.PutUint32(pcd1[2:6], uint32(200))
	clx = append(clx, pcd1[:]...)

	txt, ok := parseWordClxPieceTableRound63(wd, clx, 8)
	if !ok || !strings.HasPrefix(txt, "HelloWor") {
		t.Fatalf("unexpected Word CLX output: ok=%v txt=%q", ok, txt)
	}
	// Truncated Prc cb > len
	if _, ok := parseWordClxPieceTableRound63(wd, []byte{0x01, 0x20, 0x00, 0x01}, 0); ok {
		t.Fatal("expected false for truncated Prc")
	}

	// 2. SummaryInformation property set stream (VT_LPSTR + VT_LPWSTR + VT_FILETIME)
	sum := make([]byte, 180)
	binary.LittleEndian.PutUint32(sum[44:48], 48) // secOff = 48
	binary.LittleEndian.PutUint32(sum[52:56], 3)  // numProps = 3
	// Prop 0: propID=2 (title), relOff=32 (abs 80)
	binary.LittleEndian.PutUint32(sum[56:60], 2)
	binary.LittleEndian.PutUint32(sum[60:64], 32)
	// Prop 1: propID=4 (author), relOff=56 (abs 104)
	binary.LittleEndian.PutUint32(sum[64:68], 4)
	binary.LittleEndian.PutUint32(sum[68:72], 56)
	// Prop 2: propID=12 (created), relOff=84 (abs 132)
	binary.LittleEndian.PutUint32(sum[72:76], 12)
	binary.LittleEndian.PutUint32(sum[76:80], 84)
	// Val 0 (abs 80): VT_LPSTR
	binary.LittleEndian.PutUint16(sum[80:82], 0x001E)
	binary.LittleEndian.PutUint32(sum[84:88], 6)
	copy(sum[88:94], "Title\x00")
	// Val 1 (abs 104): VT_LPWSTR
	binary.LittleEndian.PutUint16(sum[104:106], 0x001F)
	binary.LittleEndian.PutUint32(sum[108:112], 5)
	copy(sum[112:122], encodeUTF16LER81S2("User\x00"))
	// Val 2 (abs 132): VT_FILETIME
	binary.LittleEndian.PutUint16(sum[132:134], 0x0040)
	binary.LittleEndian.PutUint64(sum[136:144], uint64(116444736000000000)+uint64(1700000000)*10000000)

	metaOut := make(map[string]any)
	parseOLE2SummaryInfoRound63(sum, metaOut, true)
	if metaOut["title"] != "Title" || metaOut["author"] != "User" {
		t.Fatalf("unexpected SummaryInfo parsed: %+v", metaOut)
	}
	// Truncated SummaryInfo cases
	parseOLE2SummaryInfoRound63(sum[:60], map[string]any{}, false)
	badSum := append([]byte(nil), sum...)
	binary.LittleEndian.PutUint32(badSum[84:88], 9999)
	binary.LittleEndian.PutUint32(badSum[108:112], 9999)
	parseOLE2SummaryInfoRound63(badSum[:138], map[string]any{}, false)

	// 3. Full OLE2 container parsing (regular stream + mini stream)
	ole2 := buildSyntheticOLE2R81S2(wd, sum)
	streams := parseOLE2StreamsRound63(ole2)
	if len(streams["WordDocument"]) == 0 || len(streams["\x05SummaryInformation"]) == 0 {
		t.Fatalf("expected WordDocument and SummaryInformation streams, got keys=%v", len(streams))
	}
	// Loop detection in FAT and MiniFAT
	loopOLE2 := append([]byte(nil), ole2...)
	binary.LittleEndian.PutUint32(loopOLE2[512+4:512+8], 1) // FAT[1] -> 1 (self-loop on Dir)
	_ = parseOLE2StreamsRound63(loopOLE2)
	loopMini := append([]byte(nil), ole2...)
	binary.LittleEndian.PutUint32(loopMini[3*512:3*512+4], 0) // MiniFAT[0] -> 0 (self-loop)
	_ = parseOLE2StreamsRound63(loopMini)

	// 4. parseSingleWeekDatePatternRound63 error bounds
	for _, tc := range []struct {
		in  string
		pat string
	}{
		{"2026-01", "YYYY-ww["},                 // regex compile error
		{"2026-01-9", "YYYY-ww-e"},              // e out of 1..7
		{"2026-01-25", "YYYY-ww-HH"},            // HH > 23
		{"2026-01-75", "YYYY-ww-mm"},            // mm > 59
		{"2026-01-75", "YYYY-ww-ss"},            // ss > 59
		{"999999999999999999999-01", "YYYY-ww"}, // Atoi overflow on year
	} {
		if _, ok := parseSingleWeekDatePatternRound63(tc.in, tc.pat, time.UTC); ok {
			t.Fatalf("expected false for %q with pat %q", tc.in, tc.pat)
		}
	}

	// 5. analyzerUsesTypeAsPayloadRound63
	if analyzerUsesTypeAsPayloadRound63(map[string]any{"analysis": map[string]any{}}, "a1") {
		t.Fatal("expected false when analyzers map nil")
	}
	if analyzerUsesTypeAsPayloadRound63(map[string]any{"analysis": map[string]any{"analyzer": map[string]any{}}}, "a1") {
		t.Fatal("expected false when spec nil")
	}
	if analyzerUsesTypeAsPayloadRound63(map[string]any{
		"analysis": map[string]any{
			"analyzer": map[string]any{"a1": map[string]any{"filter": []string{"lowercase"}}},
			"filter":   map[string]any{"lowercase": map[string]any{"type": "lowercase"}},
		},
	}, "a1") {
		t.Fatal("expected false when custom filter is not type_as_payload")
	}
	if !analyzerUsesTypeAsPayloadRound63(map[string]any{
		"analysis": map[string]any{
			"analyzer": map[string]any{"a1": map[string]any{"filter": []string{"type_as_payload"}}},
		},
	}, "a1") {
		t.Fatal("expected true for []string type_as_payload filter")
	}
}

func TestRound81S2_Round63_MLTPercolateRerouteEQLDownsampleTermsEnum(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServerR81S2()
	h := srv.Handler()

	// Setup MLT + Percolator indices
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_mlt", `{"mappings":{"properties":{"body":{"type":"text"}}}}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_mlt/_doc/1?refresh=true", `{"body":"quick brown fox"}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_mlt/_doc/2?refresh=true", `{"body":"quick lazy dog"}`, nil)

	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_p1", `{"mappings":{"properties":{"query":{"type":"percolator"},"tag":{"type":"keyword"}}}}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_p1/_doc/q1?refresh=true", `{"query":{"match":{"tag":"go"}}}`, nil)

	// 1. preResolveMoreLikeThisQueryRound63 branches
	// With HTTP req + alias filter + MinimumShouldMatch "0%"
	qMLT, err := srv.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"r81s2_mlt"}, &esast.MoreLikeThisQuery{
		Fields:             []string{"body"},
		Like:               []any{map[string]any{"_id": "1"}},
		MinimumShouldMatch: "0%",
	})
	if err != nil || qMLT == nil {
		t.Fatalf("MLT preResolve failed: q=%+v err=%v", qMLT, err)
	}
	// Auth configured with nil HTTP req -> MatchNone
	srvAuth, _ := newTestServerR81S2()
	srvAuth.SetAuth("admin", "secret", "")
	qAuthMLT, err := srvAuth.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"r81s2_mlt"}, &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like:   []any{"quick"},
	})
	if err != nil || qAuthMLT == nil || qAuthMLT.MatchNone == nil {
		t.Fatalf("expected MatchNone when auth configured without httpReq, got %+v err=%v", qAuthMLT, err)
	}
	// RBAC skip + DLS filter on MLT with principal
	srvAuth.mu.Lock()
	srvAuth.indices["r81s2_mlt_a"] = srv.indices["r81s2_mlt"]
	srvAuth.indices["r81s2_mlt_b"] = srv.indices["r81s2_mlt"]
	if srvAuth.securityRoles == nil {
		srvAuth.securityRoles = make(map[string]map[string]any)
	}
	srvAuth.securityRoles["mlt_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"r81s2_mlt_b"},
				"privileges": []any{"read"},
				"query":      `{"term":{"_id":"1"}}`,
			},
		},
	}
	srvAuth.mu.Unlock()
	mltReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/r81s2_mlt_*/_search", &securityPrincipalR67{username: "u_mlt", roles: []string{"mlt_role"}})
	mltCtx := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: mltReq})
	_, _ = srvAuth.preResolveMoreLikeThisQueryRound63(mltCtx, []string{"r81s2_mlt_a", "r81s2_mlt_b"}, &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like:   []any{"quick"},
	})

	// 2. preResolveMultiTargetPercolateRound63 branches
	if q, handled, err := (*Server)(nil).preResolveMultiTargetPercolateRound63(context.Background(), []string{"r81s2_p1"}, &esast.PercolateQuery{}); handled || q != nil || err != nil {
		t.Fatal("expected nil,false,nil for nil server")
	}
	if _, handled, _ := srvAuth.preResolveMultiTargetPercolateRound63(context.Background(), []string{"r81s2_p1"}, &esast.PercolateQuery{Document: map[string]any{"tag": "go"}}); handled {
		t.Fatal("expected false when auth configured without httpReq")
	}
	// Multi-target with non-percolator target + missing schema target
	qP, handledP, errP := srv.preResolveMultiTargetPercolateRound63(context.Background(), []string{"r81s2_missing", "r81s2_mlt", "r81s2_p1"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"tag": "go"},
	})
	if errP != nil || !handledP || qP == nil {
		t.Fatalf("expected multi-target percolate handled, got q=%+v handled=%v err=%v", qP, handledP, errP)
	}

	// 3. finalizeReroutedDestinationWithPrincipalR71 + collectPipelineHooksForWriteRound63
	srv.mu.Lock()
	if srv.pipelines == nil {
		srv.pipelines = make(map[string]map[string]any)
	}
	srv.pipelines["r81s2_sub_pipe"] = map[string]any{
		"processors": []any{
			nil,
			map[string]any{"attachment": map[string]any{"field": "data"}},
			map[string]any{"set": map[string]any{"field": "x", "value": "1"}},
		},
	}
	srv.pipelines["r81s2_parent_pipe"] = map[string]any{
		"processors": []any{
			map[string]any{"pipeline": map[string]any{"name": "r81s2_sub_pipe"}},
		},
	}
	srv.pipelines["r81s2_fin_pipe"] = map[string]any{
		"processors": []any{
			map[string]any{"reroute": map[string]any{"destination": "r81s2_rerouted_final"}},
		},
	}
	srv.indexFinalPipelines["r81s2_reroute_dest"] = "r81s2_fin_pipe"
	srv.mu.Unlock()

	_, _, _ = srv.collectPipelineHooksForWriteRound63("r81s2_mlt", "r81s2_parent_pipe", "", json.RawMessage(`{invalid`))
	attHooks, _, hookErr := srv.collectPipelineHooksForWriteRound63("r81s2_mlt", "r81s2_parent_pipe", "", json.RawMessage(`{"data":"aGVsbG8="}`))
	if hookErr != nil || len(attHooks) != 1 {
		t.Fatalf("expected 1 attachment hook, got %d err=%v", len(attHooks), hookErr)
	}

	writeRes := &IngestWriteResultRound61{
		TargetIndex: "r81s2_reroute_dest",
		DocID:       "1",
		Doc:         json.RawMessage(`{"a":"b"}`),
	}
	stCode, _, stReason := srv.finalizeReroutedDestinationWithPrincipalR71("r81s2_orig", writeRes, nil)
	if stCode != 0 || writeRes.TargetIndex != "r81s2_rerouted_final" {
		t.Fatalf("expected reroute to r81s2_rerouted_final, got code=%d reason=%s target=%s", stCode, stReason, writeRes.TargetIndex)
	}

	// 4. extractEQLJoinKeyTuplesRound63 & patchEQLHitFieldsRound63
	_ = extractEQLJoinKeyTuplesRound63(map[string]any{"a": "1"}, []eqlExpr{&failingEQLExprR81S2{}})
	if tuples := extractEQLJoinKeyTuplesRound63(map[string]any{"a": []any{}}, []eqlExpr{&eqlFieldExpr{name: "a"}}); tuples != nil {
		t.Fatalf("expected nil for empty []any, got %+v", tuples)
	}
	bigStrs := make([]string, maxEQLJoinTuplesPerDoc+10)
	for i := range bigStrs {
		bigStrs[i] = fmt.Sprintf("v%d", i)
	}
	tuples := extractEQLJoinKeyTuplesRound63(map[string]any{"a": bigStrs}, []eqlExpr{&eqlFieldExpr{name: "a"}})
	if len(tuples) != maxEQLJoinTuplesPerDoc {
		t.Fatalf("expected %d tuples for []string cap, got %d", maxEQLJoinTuplesPerDoc, len(tuples))
	}

	patchEQLHitFieldsRound63(map[string]any{}, map[string]any{}, "not_a_slice", nil)
	hm := map[string]any{
		"fields": map[string]any{"ts": []any{int64(123456), "789"}},
	}
	patchEQLHitFieldsRound63(
		hm,
		map[string]any{"rt_arr": []any{"x", "y"}, "rt_scalar": 42},
		[]any{
			map[string]any{"field": "ts", "format": "epoch_millis"},
			"rt_*",
		},
		map[string]map[string]any{"rt_arr": {}, "rt_scalar": {}},
	)
	fMap := hm["fields"].(map[string]any)
	if fMap["ts"].([]any)[0] != "123456" || fMap["rt_scalar"] == nil {
		t.Fatalf("unexpected patched EQL fields: %+v", fMap)
	}

	// 5. ValidateDownsampleAggsSpecMapR64
	dsSch := schema.CompileIndexSchema("es_r81s2", "r81s2_ds", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date", Meta: map[string]string{"fixed_interval": "1h"}},
			"val":        {Type: "integer"},
			"amd":        {Type: "aggregate_metric_double"},
		},
	})
	// Set downsample fixed_interval via raw mapping/settings helper check -> let's check how schemaHasDownsampleFixedIntervalR66 works:
	// Also test non-map agg spec, non-map body, top_metrics []any error, sub-agg error propagation:
	if err := ValidateDownsampleAggsSpecMapR64(map[string]any{
		"bad_spec": "not_a_map",
		"bad_body": map[string]any{"terms": "not_a_map"},
		"bad_txt":  map[string]any{"histogram": map[string]any{"field": "amd"}},
		"tm_err": map[string]any{
			"top_metrics": map[string]any{
				"metrics": []any{map[string]any{"field": "amd"}},
			},
		},
	}, dsSch); err == nil {
		t.Fatal("expected error for top_metrics on unsupported field or sub-agg")
	}
	if err := ValidateDownsampleAggsSpecMapR64(map[string]any{
		"outer": map[string]any{
			"terms": map[string]any{"field": "val"},
			"aggs": map[string]any{
				"inner": map[string]any{"top_metrics": map[string]any{"metrics": []any{map[string]any{"field": "amd"}}}},
			},
		},
	}, dsSch); err == nil {
		t.Fatal("expected sub-agg error propagation")
	}

	// 6. resolveAuthorizedTermsEnumTargetsAndFiltersR66, isTermsEnumDLSStaticMatchAllR64, roleSliceAllowsTermsEnumR64
	srvTE, _ := newTestServerR81S2()
	srvTE.SetAuth("admin", "secret", "")
	schCK := schema.CompileIndexSchema("es_r81s2", "te_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"env":  {Type: "constant_keyword", Value: "prod"},
			"name": {Type: "keyword"},
		},
	})
	srvTE.mu.Lock()
	srvTE.indices["te_idx"] = schCK
	srvTE.aliases["al1"] = []string{"te_idx"}
	srvTE.aliases["al2"] = []string{"te_idx"}
	srvTE.aliasMeta["al1"] = map[string]AliasMetadata{"te_idx": {Filter: &esast.Query{Term: map[string]esast.TermEntry{"name": {Value: "a"}}}}}
	srvTE.aliasMeta["al2"] = map[string]AliasMetadata{"te_idx": {Filter: &esast.Query{Term: map[string]esast.TermEntry{"name": {Value: "b"}}}}}
	srvTE.securityRoles["te_role"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"al1", "al2"}, "privileges": []any{"read"}},
		},
	}
	srvTE.mu.Unlock()
	teReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/al1,al2,-al3,,/_terms_enum", &securityPrincipalR67{username: "te_user", roles: []string{"te_role"}})
	allowedTE, fltTE := srvTE.resolveAuthorizedTermsEnumTargetsAndFiltersR66(teReq, "al1,al2,-al3,,", []string{"te_idx"}, nil, "name")
	if len(allowedTE) != 1 || fltTE["te_idx"] == nil || fltTE["te_idx"].Bool == nil {
		t.Fatalf("expected merged alias filter for te_idx, got allowed=%v flt=%+v", allowedTE, fltTE)
	}

	if !isTermsEnumDLSStaticMatchAllR64(map[string]any{"terms": map[string]any{"env": []string{"prod"}}}, schCK) {
		t.Fatal("expected true for terms matching constant_keyword []string")
	}
	if isTermsEnumDLSStaticMatchAllR64(map[string]any{"terms": map[string]any{"name": []string{"x"}}}, schCK) {
		t.Fatal("expected false for terms on non-constant_keyword")
	}
	if isTermsEnumDLSStaticMatchAllR64(map[string]any{"bool": map[string]any{"unknown_k": 1}}, schCK) {
		t.Fatal("expected false for unknown bool key")
	}
	if isTermsEnumDLSStaticMatchAllR64(map[string]any{"bool": map[string]any{"must": []any{map[string]any{"term": map[string]any{"name": "x"}}}}}, schCK) {
		t.Fatal("expected false for non-match-all must")
	}
	if isTermsEnumDLSStaticMatchAllR64(map[string]any{"bool": map[string]any{"filter": "bad"}}, schCK) {
		t.Fatal("expected false for invalid filter clause")
	}
	if isTermsEnumDLSStaticMatchAllR64(map[string]any{"bool": map[string]any{"should": "bad"}}, schCK) {
		t.Fatal("expected false for invalid should clause")
	}
	if isTermsEnumDLSStaticMatchAllR64(map[string]any{"exists": map[string]any{"field": "name"}}, schCK) {
		t.Fatal("expected false for exists query")
	}

	if roleSliceAllowsTermsEnumR64([]map[string]any{
		nil,
		{"indices": []any{"bad_entry", map[string]any{"privileges": []any{"read"}, "names": 123}}},
		{"indices": []any{map[string]any{"privileges": []any{"read"}, "names": []string{"te_idx"}, "field_security": "bad"}}},
		{"indices": []any{map[string]any{"privileges": []any{"read"}, "names": []string{"te_idx"}, "field_security": map[string]any{"except": 123}}}},
	}, map[string]*schema.IndexSchema{"te_idx": schCK}, []string{"te_idx"}, "name") {
		t.Fatal("expected false for malformed role entries")
	}
}

func TestRound81S2_Round56_LifecycleGeoIPMLAndSecurity(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServerR81S2()
	h := srv.Handler()

	// 1. parsePositiveESDurationMillis edge cases
	if _, ok := parsePositiveESDurationMillis("ms"); ok {
		t.Fatal("expected false for empty numeric part")
	}
	if ms, ok := parsePositiveESDurationMillis("100ns"); !ok || ms != 1 {
		t.Fatalf("expected (1, true) for 100ns, got (%d, %v)", ms, ok)
	}

	// 2. handleDataStreamLifecycle + handleExplainDataLifecycle
	srv.mu.Lock()
	srv.dataStreams["ds_r81s2"] = map[string]any{
		"name":      "ds_r81s2",
		"lifecycle": map[string]any{"data_retention": "7d"},
	}
	srv.mu.Unlock()
	c, _, _ := doDirectR81S2(t, func(w http.ResponseWriter, r *http.Request) {
		srv.handleDataStreamLifecycle(w, r, "ds_r81s2")
	}, http.MethodPut, "/_data_stream/ds_r81s2/_lifecycle", strings.NewReader("{bad"), nil, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad lifecycle JSON, got %d", c)
	}
	c, dsLCResp, _ := doDirectR81S2(t, func(w http.ResponseWriter, r *http.Request) {
		srv.handleDataStreamLifecycle(w, r, "ds_r81s2,-other,*")
	}, http.MethodGet, "/_data_stream/ds_r81s2,-other,*/_lifecycle?include_defaults=true", nil, nil, nil)
	if c != http.StatusOK || dsLCResp["global_retention"] == nil {
		t.Fatalf("expected 200 with include_defaults, got %d %+v", c, dsLCResp)
	}
	// RBAC forbidden branches on handleDataStreamLifecycle
	srvAuth, _ := newTestServerR81S2()
	srvAuth.SetAuth("admin", "secret", "")
	srvAuth.mu.Lock()
	srvAuth.dataStreams["ds_r81s2"] = map[string]any{"name": "ds_r81s2"}
	srvAuth.securityRoles["empty_r81s2"] = map[string]any{"cluster": []string{}, "indices": []any{}}
	srvAuth.mu.Unlock()
	noPrivReq := func(method, path, body string) int {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req := syntheticRequestWithPrincipalR72(context.Background(), method, path, &securityPrincipalR67{username: "u_no", roles: []string{"empty_r81s2"}})
		if rdr != nil {
			req.Body = io.NopCloser(rdr)
		}
		rec := httptest.NewRecorder()
		srvAuth.handleDataStreamLifecycle(rec, req, "ds_r81s2")
		return rec.Code
	}
	if code := noPrivReq(http.MethodPut, "/_data_stream/ds_r81s2/_lifecycle", `{}`); code != http.StatusForbidden {
		t.Fatalf("expected 403 PUT lifecycle, got %d", code)
	}
	if code := noPrivReq(http.MethodGet, "/_data_stream/ds_r81s2/_lifecycle", ""); code != http.StatusForbidden {
		t.Fatalf("expected 403 GET lifecycle, got %d", code)
	}
	if code := noPrivReq(http.MethodDelete, "/_data_stream/ds_r81s2/_lifecycle", ""); code != http.StatusForbidden {
		t.Fatalf("expected 403 DELETE lifecycle, got %d", code)
	}

	// handleExplainDataLifecycle
	c, _, _ = doDirectR81S2(t, func(w http.ResponseWriter, r *http.Request) {
		srv.handleExplainDataLifecycle(w, r, "ds_r81s2")
	}, http.MethodGet, "/ds_r81s2/_lifecycle/explain", nil, nil, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 explain data lifecycle, got %d", c)
	}
	c, _, _ = doDirectR81S2(t, func(w http.ResponseWriter, r *http.Request) {
		srv.handleExplainDataLifecycle(w, r, "missing_*")
	}, http.MethodHead, "/missing_*/_lifecycle/explain?allow_no_indices=false", nil, nil, nil)
	if c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD explain allow_no_indices=false, got %d", c)
	}
	c, _, _ = doDirectR81S2(t, func(w http.ResponseWriter, r *http.Request) {
		srv.handleExplainDataLifecycle(w, r, "missing_*")
	}, http.MethodGet, "/missing_*/_lifecycle/explain?allow_no_indices=false", nil, nil, nil)
	if c != http.StatusNotFound {
		t.Fatalf("expected 404 GET explain allow_no_indices=false, got %d", c)
	}

	// 3. handleIngestGeoIPDatabase
	c, _, _ = doReqR81S2(t, h, http.MethodPut, "/_ingest/geoip/database/db1", `{bad`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad geoip JSON, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPut, "/_ingest/geoip/database/db1", `{"database_file":"GeoLite2-City.mmdb"}`, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on geoip PUT, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodGet, "/_ingest/geoip/database/db*,-nope", ``, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on geoip GET wildcard, got %d", c)
	}
	c, _, _ = doDirectR81S2(t, func(w http.ResponseWriter, r *http.Request) {
		srv.handleIngestGeoIPDatabase(w, r, []string{"_ingest", "geoip", "database"})
	}, http.MethodDelete, "/_ingest/geoip/database/", nil, nil, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on geoip DELETE missing id, got %d", c)
	}

	// 4. handleMLDataFrame
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_df_src", `{"mappings":{"properties":{"f1":{"type":"double"},"lbl":{"type":"keyword"}}}}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_df_src/_doc/1?refresh=true", `{"f1":1.5}`, nil)
	// _preview with invalid JSON -> 400
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{bad`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on _preview bad JSON, got %d", c)
	}
	// _explain where doc lacks all included fields -> 400
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"r81s2_df_src"},"analysis":{"classification":{"dependent_variable":"lbl"}}}`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on _explain doc missing included fields, got %d", c)
	}
	// _update & _start bad JSON
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa1/_update", `{bad`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on _update bad JSON, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa1/_start", `{bad`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on _start bad JSON, got %d", c)
	}
	// PUT bad JSON & GET allow_no_match=true
	c, _, _ = doReqR81S2(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa1", `{bad`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on DFA PUT bad JSON, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodGet, "/_ml/data_frame/analytics/no_such_dfa*?allow_no_match=true", ``, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on DFA GET allow_no_match=true, got %d", c)
	}
	// _start with closed dest index & missing depVar
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_df_dest_closed", `{}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPost, "/r81s2_df_dest_closed/_close", `{}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_closed", `{
		"source":{"index":"r81s2_df_src"},
		"dest":{"index":"r81s2_df_dest_closed"},
		"analysis":{"classification":{"dependent_variable":"lbl"}}
	}`, nil)
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_closed/_start", `{}`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on _start with closed dest, got %d", c)
	}
	// _start supervised classification missing depVar in docs
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/_ml/data_frame/analytics/dfa_nodep", `{
		"source":{"index":"r81s2_df_src"},
		"dest":{"index":"r81s2_df_dest_ok"},
		"analysis":{"classification":{"dependent_variable":"lbl"}}
	}`, nil)
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_ml/data_frame/analytics/dfa_nodep/_start", `{}`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 when depVar absent in source docs, got %d", c)
	}

	// 5. handleMLTrainedModelSubRoute & handleMLTrainedModelInfer
	c, _, _ = doDirectR81S2(t, func(w http.ResponseWriter, r *http.Request) {
		srv.handleMLTrainedModelSubRoute(w, r, []string{"_ml", "trained_models", "m1"})
	}, http.MethodGet, "/_ml/trained_models/m1", nil, nil, nil)
	if c != http.StatusNotFound {
		t.Fatalf("expected 404 for short trained_models segs, got %d", c)
	}
	srv.mu.Lock()
	if srv.mlTrainedModels == nil {
		srv.mlTrainedModels = make(map[string]map[string]any)
	}
	srv.mlTrainedModels["tm_r81s2"] = map[string]any{
		"model_id":         "tm_r81s2",
		"inference_config": map[string]any{"regression": map[string]any{}},
	}
	srv.mu.Unlock()
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_ml/trained_models/tm_r81s2/deployment/_start", `{"cache_size":"256b"}`, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on deployment/_start, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_ml/trained_models/tm_r81s2/_infer", `{bad`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on _infer bad JSON, got %d", c)
	}
	// Cache eviction with maxCacheEntries=1 (256b / 256 = 1)
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_ml/trained_models/tm_r81s2/_infer", `{"docs":[{"f":1},{"f":2}]}`, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on _infer cache eviction, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPut, "/_ml/trained_models/tm_r81s2/model_aliases/alias_r81s2", `{}`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on numeric-suffixed model_alias PUT, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPut, "/_ml/trained_models/tm_r81s2/model_aliases/alias_r81s_v", `{}`, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on model_alias PUT, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_ml/trained_models/tm_r81s2/deployment/_stop", `{}`, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on deployment/_stop, got %d", c)
	}

	// 6. handleMLAnomalySubRoutes bad body branches
	for _, tc := range []struct {
		method string
		path   string
		body   io.Reader
	}{
		{http.MethodPost, "/_ml/anomaly_detectors/j1/_data", &errBodyReaderR81S2{}},
		{http.MethodPost, "/_ml/anomaly_detectors/j1/_forecast", strings.NewReader("{bad")},
		{http.MethodDelete, "/_ml/anomaly_detectors/j1/_delete_expired_data", strings.NewReader("{bad")},
		{http.MethodPost, "/_ml/anomaly_detectors/j1/results/buckets", strings.NewReader("{bad")},
	} {
		segs := strings.Split(strings.Trim(tc.path, "/"), "/")
		c, _, _ = doDirectR81S2(t, func(w http.ResponseWriter, r *http.Request) {
			srv.handleMLAnomalySubRoutes(w, r, segs)
		}, tc.method, tc.path, tc.body, nil, nil)
		if c != http.StatusBadRequest {
			t.Fatalf("%s %s -> expected 400, got %d", tc.method, tc.path, c)
		}
	}

	// 7. handleSecurityRound56, HasPrivilegesUserProfiles, SuggestUserProfiles
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_security/profile/_activate", `{"username":"u_r81s2"}`, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on profile _activate, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_security/profile/"+securityProfileUIDForUsernameR68("u_r81s2")+"/_has_privileges", ``, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on profile _has_privileges empty body, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_security/profile/_has_privileges", ``, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on _security/profile/_has_privileges empty body, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_security/profile/_suggest", `{bad`, nil)
	if c != http.StatusBadRequest {
		t.Fatalf("expected 400 on _security/profile/_suggest bad JSON, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_security/profile/_suggest", `{"hint":"u_r81s2"}`, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on _security/profile/_suggest string hint, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPut, "/_security/settings", `{"security":{"index.number_of_replicas":"1"}}`, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on _security/settings PUT, got %d", c)
	}
	c, _, _ = doReqR81S2(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1","access":{"search":[{"names":["*"]}]}}`, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on cross_cluster api_key create, got %d", c)
	}
	// Unauthorized cross_cluster api_key create & update
	srvAuth.mu.Lock()
	srvAuth.securityUsers["nonadmin"] = map[string]any{"username": "nonadmin", "roles": []string{"empty_r81s2"}, "enabled": true}
	srvAuth.mu.Unlock()
	c, _, _ = doDirectR81S2(t, func(w http.ResponseWriter, r *http.Request) {
		r2 := syntheticRequestWithPrincipalR72(r.Context(), r.Method, r.URL.Path, &securityPrincipalR67{username: "nonadmin", roles: []string{"empty_r81s2"}})
		r2.Body = io.NopCloser(strings.NewReader(`{"name":"cc2","access":{"search":[]}}`))
		srvAuth.handleSecurityRound56(w, r2, []string{"_security", "cross_cluster", "api_key"})
	}, http.MethodPost, "/_security/cross_cluster/api_key", nil, nil, nil)
	if c != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized cross_cluster api_key create, got %d", c)
	}
	c, _, _ = doDirectR81S2(t, func(w http.ResponseWriter, r *http.Request) {
		r2 := syntheticRequestWithPrincipalR72(r.Context(), r.Method, r.URL.Path, &securityPrincipalR67{username: "nonadmin", roles: []string{"empty_r81s2"}})
		r2.Body = io.NopCloser(strings.NewReader(`{"access":{"search":[]}}`))
		srvAuth.handleSecurityRound56(w, r2, []string{"_security", "cross_cluster", "api_key", "k1"})
	}, http.MethodPut, "/_security/cross_cluster/api_key/k1", nil, nil, nil)
	if c != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized cross_cluster api_key update, got %d", c)
	}

	// 8. ESQL func & aggregate helpers
	if evalESQLFunc("TO_INTEGER", nil) != nil || evalESQLFunc("TO_DOUBLE", nil) != nil || evalESQLFunc("TO_BOOLEAN", nil) != nil {
		t.Fatal("expected nil for empty ES|QL conversion args")
	}
	if v := evalESQLFunc("TO_DOUBLE", []any{int64(7)}); v != 7.0 {
		t.Fatalf("expected 7.0, got %v", v)
	}
	if v := evalESQLFunc("ABS", []any{int64(5)}); v != int64(5) {
		t.Fatalf("expected 5, got %v", v)
	}
	if v := evalESQLFunc("ABS", []any{"not_a_num"}); v != nil {
		t.Fatalf("expected nil for ABS non-number, got %v", v)
	}

	rows := []map[string]any{
		{"tags": []string{"a", "b"}, "nums": []any{1, 3}, "v": nil},
		{"tags": []string{"b", "c"}, "nums": nil, "v": 2},
	}
	if cd, _ := computeESQLAggregate("COUNT_DISTINCT", "tags", rows); cd != int64(3) {
		t.Fatalf("expected COUNT_DISTINCT=3, got %v", cd)
	}
	if vals, _ := computeESQLAggregate("VALUES", "v", rows); len(vals.([]any)) != 1 {
		t.Fatalf("expected VALUES len 1, got %v", vals)
	}
	if sd, _ := computeESQLAggregate("STD_DEV", "nums", rows); sd != 1.0 {
		t.Fatalf("expected STD_DEV=1.0, got %v", sd)
	}
	if v, tn := computeESQLAggregateWithSummaryR64("VALUES", "unknown_col", nil, map[string]string{}, esqlIndexFieldSummaryRound63{}); tn != "keyword" {
		t.Fatalf("expected type keyword, got (%v, %s)", v, tn)
	} else if vals, ok := v.([]any); !ok || len(vals) != 0 {
		t.Fatalf("expected empty slice for VALUES on unknown_col, got %T %v", v, v)
	}
}

func TestRound81S2_Round61_FieldCapsDiskUsageNodesStatsHealth(t *testing.T) {
	t.Parallel()

	// 1. getOrCreateRound61AdminState(nil)
	if stNil := getOrCreateRound61AdminState(nil); stNil == nil || stNil.searchGroups == nil {
		t.Fatal("expected initialized state for nil server")
	}

	srv, _ := newTestServerR81S2()
	h := srv.Handler()

	// 2. recordSearchStatsGroupsRound61, recordFieldUsageAccessRound61, recordTermVectorsFieldUsageRound61, recordHTTPClientRequestRound61
	recordSearchStatsGroupsRound61(nil, []string{"idx"}, []string{"g1"})
	recordSearchStatsGroupsRound61(srv, []string{}, []string{" , "})
	recordSearchStatsGroupsRound61(srv, []string{"", "idx_sg"}, []string{"g1"})
	manyGroups := make([]string, maxSearchGroupsPerIndexR62Admin+5)
	for i := range manyGroups {
		manyGroups[i] = fmt.Sprintf("grp_%d", i)
	}
	recordSearchStatsGroupsRound61(srv, nil, manyGroups) // hits targets=["_all"] and cap

	recordFieldUsageAccessRound61(nil, nil, nil)
	recordFieldUsageAccessRound61(srv, []string{"", "idx_fu"}, []string{"", "f1"})
	manyFields := make([]string, maxFieldAccessesPerIndexR62Admin+5)
	for i := range manyFields {
		manyFields[i] = fmt.Sprintf("fld_%d", i)
	}
	recordFieldUsageAccessRound61(srv, []string{"idx_fu"}, manyFields)

	recordTermVectorsFieldUsageRound61(nil, "", nil)
	recordTermVectorsFieldUsageRound61(srv, "idx_fu", []string{"", "tv_f1"})
	recordTermVectorsFieldUsageRound61(srv, "idx_fu", manyFields)

	recordSearchFieldUsageRound61(srv, []string{"idx_fu"}, []byte(`{
		"sort":{"_score":"desc","f_sort":"asc"},
		"query":{"knn":{"vec_f":{"vector":[0.1],"k":1,"filter":{"term":{"tag":"x"}}}}},
		"aggs":{"a1":{"terms":{"field":"f_agg"},"aggregations":{"sub":{"terms":{"field":"f_sub"}}}}}
	}`))
	recordSearchFieldUsageRound61(srv, []string{"idx_fu"}, []byte(`{"query":"not_a_map","aggs":"not_a_map"}`))
	recordSearchFieldUsageRound61(srv, []string{"idx_fu"}, []byte(`{"aggs":{"bad":"not_a_map"}}`))

	recordHTTPClientRequestRound61(nil, nil, -1)
	for i := 0; i < 35; i++ {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = fmt.Sprintf("10.0.0.%d:9000", i)
		r.Header.Set("X-Forwarded-For", "1.2.3.4")
		r.Header.Set("X-Opaque-Id", "op-1")
		recordHTTPClientRequestRound61(srv, r, -5)
	}

	// 3. handleClusterInfoRound61: fallback path trim & empty token
	c, infoResp, infoRaw := doDirectR81S2(t, srv.handleClusterInfoRound61, http.MethodGet, "/_info/http,,ingest", nil, nil, nil)
	if c != http.StatusOK || infoResp["http"] == nil || infoResp["ingest"] == nil {
		t.Fatalf("expected 200 on _info/http,,ingest, got %d %s", c, infoRaw)
	}

	// 4. applyFilterPathRound61 & filterExcludeNodeRound61
	if applyFilterPathRound61(nil, []string{"a"}) != nil {
		t.Fatal("expected nil on nil input")
	}
	if res := applyFilterPathRound61([]any{map[string]any{"a": 1}}, []string{"missing"}); len(res.([]any)) != 0 {
		t.Fatalf("expected empty slice, got %+v", res)
	}
	exclRes := applyFilterPathRound61(map[string]any{
		"obj": map[string]any{"drop": 1},
		"arr": []any{map[string]any{"drop": 2}, map[string]any{"keep": 3}},
	}, []string{"-obj.drop", "-arr.drop"})
	if _, hasObj := exclRes.(map[string]any)["obj"]; hasObj {
		t.Fatalf("expected empty obj pruned, got %+v", exclRes)
	}

	// 5. validateAndRewriteStandardRetrieverRound61
	if rw, st, _, _ := srv.validateAndRewriteStandardRetrieverRound61([]byte(`{}`)); st != 0 || string(rw) != `{}` {
		t.Fatal("expected passthrough for body without retriever")
	}
	if rw, st, _, _ := srv.validateAndRewriteStandardRetrieverRound61([]byte(`{"retriever":{"standard":{"filter":[{"term":{"a":"b"}}]}}}`)); st != 0 || !strings.Contains(string(rw), `"filter"`) {
		t.Fatalf("expected rewritten filter slice, got st=%d rw=%s", st, string(rw))
	}
	if rw, st, _, _ := srv.validateAndRewriteStandardRetrieverRound61([]byte(`{"retriever":{"standard":{}}}`)); st != 0 || !strings.Contains(string(rw), `"match_all"`) {
		t.Fatalf("expected match_all default, got st=%d rw=%s", st, string(rw))
	}

	// 6. computeIndexDiskUsageRound61 + handleFieldCapsRound61 + buildNodesStatsIndicesSectionRound61 + buildHealthReportResponseRound61
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_du", `{
		"mappings":{
			"properties":{
				"kw":{"type":"keyword","store":true},
				"txt":{"type":"text","fields":{"raw":{"type":"keyword"}}},
				"vec":{"type":"dense_vector","dims":2}
			}
		}
	}`, nil)
	duEmpty := srv.computeIndexDiskUsageWithRequestR84(context.Background(), nil, "r81s2_du", true)
	if duEmpty["store_size_in_bytes"] != int64(208) {
		t.Fatalf("expected 208 store_size for empty index, got %v", duEmpty["store_size_in_bytes"])
	}
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_du/_doc/1?refresh=true", `{"kw":"a","txt":"hello","vec":[0.1,0.2],"empty_arr":[],"dyn_vec":[1.0,2.0],"f_num":3.5,"f_int":42}`, nil)
	duPop := srv.computeIndexDiskUsageWithRequestR84(context.Background(), nil, "r81s2_du", false)
	if duPop["fields"] == nil {
		t.Fatal("expected fields map in disk usage")
	}

	// FieldCaps with include_empty_fields=false + dynamic float/int + empty array
	c, fcResp, fcRaw := doDirectR81S2(t, srv.handleFieldCapsRound61, http.MethodGet, "/r81s2_du/_field_caps?include_empty_fields=false", nil, map[string]string{"index": "r81s2_du"}, nil)
	if c != http.StatusOK || fcResp["fields"] == nil {
		t.Fatalf("expected 200 on _field_caps, got %d %s", c, fcRaw)
	}
	// Unmapped data stream backing index in handleFieldCapsRound61
	if c, _, rawTpl := doReqR81S2(t, h, http.MethodPut, "/_index_template/ds_unmapped_tpl", `{"index_patterns":["ds_unmapped*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, nil); c != http.StatusOK {
		t.Fatalf("create ds template: %d %s", c, rawTpl)
	}
	if c, _, rawDS := doReqR81S2(t, h, http.MethodPut, "/_data_stream/ds_unmapped", ``, nil); c != http.StatusOK {
		t.Fatalf("create ds_unmapped: %d %s", c, rawDS)
	}
	srv.mu.Lock()
	if dsMeta := srv.dataStreams["ds_unmapped"]; dsMeta != nil {
		if idxs, ok := dsMeta["indices"].([]map[string]any); ok && len(idxs) > 0 {
			if bn, _ := idxs[0]["index_name"].(string); bn != "" {
				delete(srv.indices, bn)
			}
		}
	}
	srv.mu.Unlock()
	c, _, rawUnmapped := doDirectR81S2(t, srv.handleFieldCapsRound61, http.MethodGet, "/ds_unmapped/_field_caps?include_empty_fields=true&include_unmapped=true", nil, map[string]string{"index": "ds_unmapped"}, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 for unmapped data stream backing index, got %d %s", c, rawUnmapped)
	}

	// buildNodesStatsIndicesSectionRound61: unrecognized level & uncommOps < 0 clamp
	reqBadLv := httptest.NewRequest(http.MethodGet, "/_nodes/stats/indices?level=bogus", nil)
	if _, _, _, st, _, _ := srv.buildNodesStatsIndicesSectionRound61(reqBadLv, map[string]bool{"indices": true}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for bogus level, got %d", st)
	}
	adminSt := getOrCreateRound61AdminState(srv)
	adminSt.mu.Lock()
	adminSt.flushedOps["r81s2_du"] = round61TranslogFlushMark{opsAtFlush: 999}
	adminSt.mu.Unlock()
	reqNode := httptest.NewRequest(http.MethodGet, "/_nodes/stats/indices?level=indices", nil)
	if nodeIdx, _, _, st, _, _ := srv.buildNodesStatsIndicesSectionRound61(reqNode, map[string]bool{"indices": true}); st != 0 || nodeIdx == nil {
		t.Fatalf("expected success on buildNodesStatsIndicesSectionRound61, got st=%d", st)
	}

	// buildHealthReportResponseRound61: closed index, >1 unassigned primaries/replicas, PathValue("feature")
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_closed", `{}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPost, "/r81s2_closed/_close", `{}`, nil)
	if c, _, rawRed := doReqR81S2(t, h, http.MethodPut, "/r81s2_red", `{"settings":{"number_of_shards":2,"number_of_replicas":0,"index.routing.allocation.enable":"none"}}`, nil); c != http.StatusOK {
		t.Fatalf("create r81s2_red failed: %d %s", c, rawRed)
	}
	reqHR := httptest.NewRequest(http.MethodGet, "/_health_report/shards_availability", nil)
	reqHR.SetPathValue("feature", "shards_availability")
	stHR, _, _, hrBody := srv.buildHealthReportResponseRound61(reqHR, []string{"_health_report"})
	if stHR != http.StatusOK || hrBody["status"] != "red" {
		t.Fatalf("expected red shards_availability report, got st=%d body=%+v", stHR, hrBody)
	}
	// Yellow (>1 unassigned replicas)
	if c, _, rawYel := doReqR81S2(t, h, http.MethodPut, "/r81s2_red/_settings", `{"index.number_of_replicas":2,"index.routing.allocation.enable":"primaries"}`, nil); c != http.StatusOK {
		t.Fatalf("update r81s2_red settings failed: %d %s", c, rawYel)
	}
	stHR2, _, _, hrBody2 := srv.buildHealthReportResponseRound61(reqHR, []string{"_health_report"})
	if stHR2 != http.StatusOK || hrBody2["status"] != "yellow" {
		t.Fatalf("expected yellow shards_availability report, got st=%d body=%+v", stHR2, hrBody2)
	}
}

func TestRound81S2_Round49_SnapshotsWatcherBlocksTransform(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServerR81S2()
	h := srv.Handler()

	// 1. handleCatDataStreams
	srv.mu.Lock()
	srv.dataStreams["ds_cat_r81s2"] = map[string]any{"name": "ds_cat_r81s2", "ilm_policy": "logs"}
	srv.mu.Unlock()
	if c, _, _ := doReqR81S2(t, h, http.MethodPost, "/_cat/data_streams", `{}`, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST /_cat/data_streams, got %d", c)
	}
	if c, _, _ := doReqR81S2(t, h, http.MethodGet, "/_cat/data_streams/ds_*,-none?format=json", ``, nil); c != http.StatusOK {
		t.Fatalf("expected 200 GET /_cat/data_streams wildcard, got %d", c)
	}

	// 2. resolveSymlinkBestEffortDepthR65 + persistFSSnapshotsDiskPayloadR65 + URL repo helpers
	tmpRaw := t.TempDir()
	tmpDir, err := filepath.EvalSymlinks(tmpRaw)
	if err != nil {
		t.Fatalf("EvalSymlinks failed: %v", err)
	}
	subDir := filepath.Join(tmpDir, "real_repo")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	linkDir := filepath.Join(tmpDir, "rel_link")
	if err := os.Symlink("real_repo", linkDir); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}
	if resolved, err := resolveSymlinkBestEffortDepthR65(filepath.Join(linkDir, "nonexistent", "child"), 0); err != nil || !strings.HasPrefix(resolved, subDir) {
		t.Fatalf("expected resolved under %s, got %s err=%v", subDir, resolved, err)
	}
	if _, err := resolveSymlinkBestEffortDepthR65("bad\x00path", 0); err == nil {
		t.Fatal("expected control char error")
	}
	if _, err := resolveSymlinkBestEffortDepthR65(tmpDir, 41); err == nil {
		t.Fatal("expected symlink depth error")
	}
	// Non-ENOTFOUND error: file used as directory parent
	regFile := filepath.Join(tmpDir, "plain.txt")
	_ = os.WriteFile(regFile, []byte("x"), 0o600)
	if _, err := resolveSymlinkBestEffortDepthR65(filepath.Join(regFile, "child"), 0); err == nil {
		t.Fatal("expected error for file-as-directory path")
	}

	// matchExplicitAllowedURLPatternR65
	if m, eh, _ := matchExplicitAllowedURLPatternR65("https://example.com/*", "http://example.com/a", "http", "example.com"); m || eh {
		t.Fatal("expected mismatch for wrong scheme")
	}
	if _, eh, _ := matchExplicitAllowedURLPatternR65("http://[::1*", "http://[::1]/a", "http", "::1"); eh {
		t.Fatal("expected explicitHost=false for unclosed IPv6")
	}
	if _, eh, _ := matchExplicitAllowedURLPatternR65("http://other.com/*", "http://other.com/a", "http", "example.com"); eh {
		t.Fatal("expected explicitHost=false for different host")
	}

	// parseAndValidateSnapshotRepoURLR65 error branches
	for _, rawU := range []string{
		"file://:8080" + subDir,
		"file://" + subDir, // disallowed when pattern doesn't match
		"file:///relative_fail_not_here",
		"http://[::1:8080/a",
	} {
		allowed := []string{"http://[::1*"}
		if rawU == "file://"+subDir {
			allowed = []string{"http://*"}
		}
		if _, err := parseAndValidateSnapshotRepoURLR65(rawU, []string{tmpDir}, allowed); err == nil {
			t.Fatalf("expected error for %q", rawU)
		}
	}

	// persistFSSnapshotsDiskPayloadR65: symlink dir rejected, symlink file rejected, valid write succeeds
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": linkDir}}, []byte(`{}`), []string{tmpDir})
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": subDir}}, []byte(`{"s1":{"snapshot":"s1"}}`), []string{tmpDir})
	if _, err := os.Stat(filepath.Join(subDir, proxySnapshotCatalogFileR64)); err != nil {
		t.Fatalf("expected catalog file written, got err=%v", err)
	}

	// fetchURLSnapshotCatalogBytesR64 via file:// URL and http:// httptest server
	fileCatalog, okFC := fetchURLSnapshotCatalogBytesR64("file://"+subDir, []string{tmpDir}, []string{"file://*"})
	if !okFC || !strings.Contains(string(fileCatalog), `"s1"`) {
		t.Fatalf("expected file:// catalog bytes, got ok=%v data=%q", okFC, string(fileCatalog))
	}
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"s_http":{"snapshot":"s_http","__schemas_raw":{"idx_restored":{}}}}`))
	}))
	defer httpSrv.Close()
	httpURL := httpSrv.URL
	srv.SetStaticPathRepo([]string{tmpDir})
	srv.SetStaticRepositoriesURLAllowedURLs([]string{"file://*", httpURL + "*"})
	srv.mu.Lock()
	srv.snapshotRepos["url_file"] = map[string]any{"type": "url", "settings": map[string]any{"url": "file://" + subDir}}
	srv.snapshotRepos["url_http"] = map[string]any{"type": "url", "settings": map[string]any{"url": httpURL}}
	srv.mu.Unlock()
	srv.syncURLRepoSnapshotsByExprR64("*")

	// 3. handleSnapshotRepo, handleSnapshotActionOrItem, handleSnapshotItemAction
	if c, _, _ := doDirectR81S2(t, srv.handleSnapshotRepo, http.MethodHead, "/_snapshot/missing_repo", nil, map[string]string{"repository": "missing_repo"}, nil); c != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD missing repo, got %d", c)
	}
	if c, _, _ := doDirectR81S2(t, srv.handleSnapshotRepo, http.MethodGet, "/_snapshot/url_file,", nil, map[string]string{"repository": "url_file,"}, nil); c != http.StatusOK {
		t.Fatalf("expected 200 GET repo with trailing comma, got %d", c)
	}
	if c, _, _ := doReqR81S2(t, h, http.MethodPut, "/_snapshot/fs_bad", `{"type":"fs","settings":{}}`, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 fs repo missing location, got %d", c)
	}
	if c, _, _ := doReqR81S2(t, h, http.MethodPut, "/_snapshot/fs_ok", fmt.Sprintf(`{"type":"fs","settings":{"location":%q}}`, subDir), nil); c != http.StatusOK {
		t.Fatalf("expected 200 fs repo create, got %d", c)
	}

	// Setup index + global state for snapshot capture & restore
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_snap_a", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/r81s2_snap_b", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/_ingest/pipeline/p_snap", `{"processors":[{"set":{"field":"a","value":"b"}}]}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/_component_template/ct_snap", `{"template":{"settings":{"number_of_shards":1}}}`, nil)
	_, _, _ = doReqR81S2(t, h, http.MethodPut, "/_scripts/sc_snap", `{"script":{"lang":"painless","source":"return 1;"}}`, nil)

	if c, _, _ := doDirectR81S2(t, srv.handleSnapshotActionOrItem, http.MethodPut, "/_snapshot/fs_ok/s1", &errBodyReaderR81S2{}, map[string]string{"repository": "fs_ok", "snapshot": "s1"}, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 on snapshot PUT body error, got %d", c)
	}
	c, _, rSnap := doReqR81S2(t, h, http.MethodPut, "/_snapshot/fs_ok/snap1?wait_for_completion=true", `{"indices":"r81s2_snap_*,-r81s2_snap_b","include_global_state":true}`, nil)
	if c != http.StatusOK {
		t.Fatalf("expected 200 on snapshot create, got %d %s", c, rSnap)
	}
	if c, _, _ := doDirectR81S2(t, srv.handleSnapshotActionOrItem, http.MethodGet, "/_snapshot/fs_ok,/_status", nil, map[string]string{"repository": "fs_ok,", "snapshot": "_status"}, nil); c != http.StatusOK {
		t.Fatalf("expected 200 on snapshot _status trailing comma, got %d", c)
	}
	if c, _, _ := doDirectR81S2(t, srv.handleSnapshotActionOrItem, http.MethodGet, "/_snapshot/fs_ok,/snap1", nil, map[string]string{"repository": "fs_ok,", "snapshot": "snap1"}, nil); c != http.StatusOK {
		t.Fatalf("expected 200 on snapshot GET trailing comma, got %d", c)
	}

	// handleSnapshotItemAction: _status 405 & 200, _mount shared_cache + ignore_index_settings, _restore include_global_state
	if c, _, _ := doDirectR81S2(t, srv.handleSnapshotItemAction, http.MethodPost, "/_snapshot/fs_ok/snap1/_status", nil, map[string]string{"repository": "fs_ok", "snapshot": "snap1", "action": "_status"}, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST snapshot item _status, got %d", c)
	}
	if c, _, _ := doReqR81S2(t, h, http.MethodGet, "/_snapshot/fs_ok/snap1/_status", ``, nil); c != http.StatusOK {
		t.Fatalf("expected 200 GET snapshot item _status, got %d", c)
	}
	if c, _, _ := doDirectR81S2(t, srv.handleSnapshotItemAction, http.MethodPost, "/_snapshot/fs_ok/snap1/_mount", &errBodyReaderR81S2{}, map[string]string{"repository": "fs_ok", "snapshot": "snap1", "action": "_mount"}, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 mount read error, got %d", c)
	}
	if c, _, _ := doReqR81S2(t, h, http.MethodPost, "/_snapshot/fs_ok/snap1/_mount?storage=shared_cache", `{"index":"r81s2_snap_a","renamed_index":"r81s2_mounted","ignore_index_settings":["index.number_of_replicas"]}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 mount shared_cache, got %d", c)
	}
	if c, _, _ := doDirectR81S2(t, srv.handleSnapshotItemAction, http.MethodPost, "/_snapshot/fs_ok/snap1/_restore", &errBodyReaderR81S2{}, map[string]string{"repository": "fs_ok", "snapshot": "snap1", "action": "_restore"}, nil); c != http.StatusBadRequest {
		t.Fatalf("expected 400 restore read error, got %d", c)
	}
	_, _, _ = doReqR81S2(t, h, http.MethodDelete, "/r81s2_snap_a", ``, nil)
	if c, _, rRes := doReqR81S2(t, h, http.MethodPost, "/_snapshot/fs_ok/snap1/_restore", `{"indices":"r81s2_snap_a","include_global_state":true}`, nil); c != http.StatusOK {
		t.Fatalf("expected 200 restore with global state, got %d %s", c, rRes)
	}
	if c, _, _ := doDirectR81S2(t, srv.handleSnapshotActionOrItem, http.MethodDelete, "/_snapshot/fs_ok/snap1,", nil, map[string]string{"repository": "fs_ok", "snapshot": "snap1,"}, nil); c != http.StatusOK {
		t.Fatalf("expected 200 snapshot DELETE trailing comma, got %d", c)
	}

	// 4. handleAddIndexBlock
	if c, _, _ := doDirectR81S2(t, srv.handleAddIndexBlock, http.MethodGet, "/r81s2_snap_b/_block/read", nil, map[string]string{"index": "r81s2_snap_b", "block": "read"}, nil); c != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _block, got %d", c)
	}
	srv.mu.Lock()
	srv.indexCustomSettings = nil
	srv.mu.Unlock()
	if c, _, _ := doReqR81S2(t, h, http.MethodPut, "/r81s2_snap_b/_block/read", ``, nil); c != http.StatusOK {
		t.Fatalf("expected 200 PUT _block/read, got %d", c)
	}

	// 5. handleWatcherWatchAction
	srv.mu.Lock()
	if srv.watches == nil {
		srv.watches = make(map[string]map[string]any)
	}
	srv.watches["w_r81s2"] = map[string]any{"trigger": map[string]any{}, "input": map[string]any{}}
	srv.mu.Unlock()
	if c, _, _ := doDirectR81S2(t, srv.handleWatcherWatchAction, http.MethodPost, "/_watcher/watch/w_r81s2/_ack/", nil, map[string]string{"id": "w_r81s2", "action": "_ack", "action_id": ","}, nil); c != http.StatusOK {
		t.Fatalf("expected 200 watch _ack empty status/action_id, got %d", c)
	}
	if c, _, _ := doReqR81S2(t, h, http.MethodPost, "/_watcher/watch/w_r81s2/_activate", ``, nil); c != http.StatusOK {
		t.Fatalf("expected 200 watch _activate nil status, got %d", c)
	}

	// 6. normalizeTransformConfigR65 & validateTransformConfigBodyR65
	if normalizeTransformConfigR65(nil) != nil {
		t.Fatal("expected nil for nil transform config")
	}
	normT := normalizeTransformConfigR65(map[string]any{
		"source": map[string]any{"index": []string{"idx1"}},
		"sync":   map[string]any{"time": map[string]any{"field": "@timestamp"}},
	})
	if normT["sync"].(map[string]any)["time"].(map[string]any)["delay"] != "60s" {
		t.Fatalf("expected default delay 60s, got %+v", normT)
	}
	// Duplicate group_by & object/field collision & meta agg key
	recT := httptest.NewRecorder()
	reqT := httptest.NewRequest(http.MethodPut, "/_transform/t1", nil)
	if _, ok := srv.validateTransformConfigBodyR65(recT, reqT, map[string]any{
		"source": map[string]any{"index": "r81s2_snap_b"},
		"dest":   map[string]any{"index": 123},
		"pivot": map[string]any{
			"group_by": map[string]any{"a.sub": map[string]any{"terms": map[string]any{"field": "k"}}},
			"aggregations": map[string]any{
				"a": map[string]any{"meta": map[string]any{"x": 1}, "value_count": map[string]any{"field": "k"}},
			},
		},
	}, true, false); ok {
		t.Fatal("expected validation failure for object/field collision")
	}
}
