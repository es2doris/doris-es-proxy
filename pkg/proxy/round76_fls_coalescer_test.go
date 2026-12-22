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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound76_Sec_FLSQueryStringOperatorsEscapesWildcardsAndExceptOnly(t *testing.T) {
	t.Parallel()

	// 1. Unit checks for queryStringHasDeniedFieldR75 & flsRuleAllowsFieldR74
	exceptOnlyRule := flsRuleR68{excepts: []string{"secret", "user.ssn", "pii_*"}}
	grantAndExceptRule := flsRuleR68{
		hasGrant: true,
		grants:   []string{"pub", "pub_*", "created"},
		excepts:  []string{"pub_secret"},
	}
	emptyGrantRule := flsRuleR68{hasGrant: true, grants: []string{}}

	qsCases := []struct {
		name string
		rule flsRuleR68
		q    string
		want bool
	}{
		// Operators |, ||, &, &&
		{"or_double_pipe", exceptOnlyRule, `pub:ok||secret:val`, true},
		{"or_single_pipe", exceptOnlyRule, `pub:ok|secret:val`, true},
		{"and_double_amp", exceptOnlyRule, `pub:ok&&secret:val`, true},
		{"and_single_amp", exceptOnlyRule, `pub:ok&secret:val`, true},
		{"or_parens_pipe", exceptOnlyRule, `(pub:ok)||(!secret:val)`, true},
		{"allowed_or_pipe", exceptOnlyRule, `pub:ok||title:good`, false},
		// Escaped field tokens
		{"escaped_field", exceptOnlyRule, `sec\ret:val`, true},
		{"escaped_multi", exceptOnlyRule, `s\ec\ret:val`, true},
		{"escaped_nested", exceptOnlyRule, `user\.ssn:123`, true},
		{"escaped_http_url", exceptOnlyRule, `http\://example.com`, false},
		{"iso_timestamp", grantAndExceptRule, `created:2026-01-01T12:00:00Z`, false},
		// _exists_ and _missing_ probes
		{"exists_denied", exceptOnlyRule, `_exists_:secret`, true},
		{"missing_denied", exceptOnlyRule, `_missing_:secret`, true},
		{"exists_quoted_double", exceptOnlyRule, `_exists_:"secret"`, true},
		{"missing_quoted_single", exceptOnlyRule, `_missing_:'secret'`, true},
		{"exists_paren_group", exceptOnlyRule, `_exists_:(pub OR secret)`, true},
		{"exists_escaped", exceptOnlyRule, `_exists_:sec\ret`, true},
		{"exists_escaped_prefix", exceptOnlyRule, `\_exists\_:secret`, true},
		{"exists_boost", exceptOnlyRule, `_exists_:secret^2.5`, true},
		{"exists_wildcard", exceptOnlyRule, `_exists_:sec*`, true},
		{"exists_allowed", grantAndExceptRule, `_exists_:pub`, false},
		{"missing_allowed", grantAndExceptRule, `_missing_:pub`, false},
		{"exists_metadata_id", exceptOnlyRule, `_exists_:_id`, false},
		// Wildcard field prefixes
		{"wc_prefix_except", exceptOnlyRule, `sec*:val`, true},
		{"wc_suffix_except", exceptOnlyRule, `*cret:val`, true},
		{"wc_qmark_except", exceptOnlyRule, `s?cret:val`, true},
		{"wc_ancestor_except", exceptOnlyRule, `user.*:val`, true},
		{"wc_star_except", exceptOnlyRule, `*:val`, true},
		{"wc_all_except", exceptOnlyRule, `_all:val`, true},
		{"wc_all_text_except", exceptOnlyRule, `_all_text:val`, true},
		{"wc_disjoint_except_only", exceptOnlyRule, `pub_*:val`, false},
		{"wc_grant_overlaps_except", grantAndExceptRule, `pub_*:val`, true},
		{"wc_grant_subset_allowed", grantAndExceptRule, `pub_ok*:val`, false},
		{"wc_empty_grant", emptyGrantRule, `pub:val`, true},
	}
	for _, tc := range qsCases {
		if got := queryStringHasDeniedFieldR75(tc.q, tc.rule); got != tc.want {
			t.Fatalf("%s: queryStringHasDeniedFieldR75(%q) = %v, want %v", tc.name, tc.q, got, tc.want)
		}
	}

	if flsRuleAllowsFieldR74("_*", grantAndExceptRule) {
		t.Fatal("expected wildcard _* not exempted when not in grants")
	}
	if flsRuleAllowsFieldR74("_*", exceptOnlyRule) {
		t.Fatal("expected wildcard _* denied under except-only rule")
	}
	if !flsRuleAllowsFieldR74("_id", grantAndExceptRule) {
		t.Fatal("expected exact _id metadata field allowed")
	}

	// 2. rewriteQueryForFLSR74 with grant-less except and empty grant
	mmEmpty := rewriteQueryForFLSR74(&esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "hi"}}, exceptOnlyRule, 0)
	if mmEmpty.MatchNone == nil {
		t.Fatalf("expected grant-less except MultiMatch without fields to fail closed, got %+v", mmEmpty)
	}
	cfEmpty := rewriteQueryForFLSR74(&esast.Query{CombinedFields: &esast.CombinedFieldsQuery{Query: "hi"}}, exceptOnlyRule, 0)
	if cfEmpty.MatchNone == nil {
		t.Fatalf("expected grant-less except CombinedFields without fields to fail closed, got %+v", cfEmpty)
	}
	sqsEmpty := rewriteQueryForFLSR74(&esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: "hi"}}, exceptOnlyRule, 0)
	if sqsEmpty.MatchNone == nil {
		t.Fatalf("expected grant-less except SimpleQueryString without fields to fail closed, got %+v", sqsEmpty)
	}
	mltEmpty := rewriteQueryForFLSR74(&esast.Query{MoreLikeThis: &esast.MoreLikeThisQuery{Like: "hi"}}, exceptOnlyRule, 0)
	if mltEmpty.MatchNone == nil {
		t.Fatalf("expected grant-less except MoreLikeThis without fields to fail closed, got %+v", mltEmpty)
	}
	for _, unfielded := range []string{"", "*", "*:*", "hi", "pub:ok OR world", `"hello"`} {
		qsOut := rewriteQueryForFLSR74(&esast.Query{QueryString: &esast.QueryStringQuery{Query: unfielded}}, exceptOnlyRule, 0)
		if qsOut.MatchNone == nil {
			t.Fatalf("expected unfielded QueryString %q under except-only to fail closed, got %+v", unfielded, qsOut)
		}
	}
	for _, fielded := range []string{"pub:ok", "pub:(a OR b)", `pub:"hello world"`, "_exists_:pub"} {
		qsOut := rewriteQueryForFLSR74(&esast.Query{QueryString: &esast.QueryStringQuery{Query: fielded}}, exceptOnlyRule, 0)
		if qsOut.MatchNone != nil || qsOut.QueryString == nil {
			t.Fatalf("expected explicitly fielded allowed QueryString %q preserved, got %+v", fielded, qsOut)
		}
	}
	dfBoost := rewriteQueryForFLSR74(&esast.Query{QueryString: &esast.QueryStringQuery{Query: "val", DefaultField: "secret^2"}}, exceptOnlyRule, 0)
	if dfBoost.MatchNone == nil {
		t.Fatalf("expected boosted denied DefaultField to fail closed, got %+v", dfBoost)
	}
	for _, wildDF := range []string{"*", "_all"} {
		dfWildGrant := rewriteQueryForFLSR74(&esast.Query{QueryString: &esast.QueryStringQuery{Query: "*", DefaultField: wildDF}}, grantAndExceptRule, 0)
		if dfWildGrant.MatchNone != nil || dfWildGrant.QueryString == nil || dfWildGrant.QueryString.DefaultField != "" || len(dfWildGrant.QueryString.Fields) != 2 {
			t.Fatalf("expected DefaultField %q with grants narrowed to [pub created], got %+v", wildDF, dfWildGrant)
		}
		dfWildExcept := rewriteQueryForFLSR74(&esast.Query{QueryString: &esast.QueryStringQuery{Query: "*", DefaultField: wildDF}}, exceptOnlyRule, 0)
		if dfWildExcept.MatchNone == nil {
			t.Fatalf("expected DefaultField %q under except-only to fail closed, got %+v", wildDF, dfWildExcept)
		}
	}
	mmMixed := rewriteQueryForFLSR74(&esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "hi"}}, grantAndExceptRule, 0)
	if mmMixed.MultiMatch == nil || len(mmMixed.MultiMatch.Fields) != 2 || mmMixed.MultiMatch.Fields[0] != "pub" || mmMixed.MultiMatch.Fields[1] != "created" {
		t.Fatalf("expected MultiMatch grants filtered against excepts to [pub created], got %+v", mmMixed.MultiMatch)
	}
	if out := rewriteQueryForFLSR74(&esast.Query{MultiMatch: &esast.MultiMatchQuery{Query: "hi"}}, emptyGrantRule, 0); out.MatchNone == nil {
		t.Fatalf("expected empty-grant MultiMatch to fail closed, got %+v", out)
	}

	// 3. End-to-end HTTP search tests with grant-less except role
	_, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	aliceHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:alice-password-123")),
	}
	code, _, _ := doWireTestReq(t, h, http.MethodPut, "/r73_tenant_a", `{
		"mappings": {"properties": {"public_msg": {"type": "text"}, "secret_tag": {"type": "keyword"}, "secret_note": {"type": "text"}}}
	}`, admHdr)
	if code != http.StatusOK {
		t.Fatalf("create r73_tenant_a failed: %d", code)
	}
	code, _, _ = doWireTestReq(t, h, http.MethodPut, "/r73_tenant_a/_doc/1?refresh=true",
		`{"public_msg":"visible","secret_tag":"alpha_secret","secret_note":"hidden_note"}`, admHdr)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("index doc failed: %d", code)
	}

	deniedSearches := []string{
		`{"query":{"query_string":{"query":"public_msg:visible||secret_tag:alpha_secret"}}}`,
		`{"query":{"query_string":{"query":"public_msg:visible&&secret_tag:alpha_secret"}}}`,
		`{"query":{"query_string":{"query":"secret\\_tag:alpha_secret"}}}`,
		`{"query":{"query_string":{"query":"_exists_:secret_tag"}}}`,
		`{"query":{"query_string":{"query":"_exists_:\"secret_tag\""}}}`,
		`{"query":{"query_string":{"query":"_missing_:secret_tag"}}}`,
		`{"query":{"query_string":{"query":"sec*:alpha_secret"}}}`,
		`{"query":{"query_string":{"query":"*tag:alpha_secret"}}}`,
		`{"query":{"query_string":{"query":"alpha_secret"}}}`,
		`{"query":{"simple_query_string":{"query":"alpha_secret"}}}`,
		`{"query":{"multi_match":{"query":"alpha_secret"}}}`,
	}
	for _, body := range deniedSearches {
		st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r73_tenant_a/_search", body, aliceHdr)
		if st != http.StatusOK {
			t.Fatalf("search %s failed (%d): %+v", body, st, resp)
		}
		cnt, _ := extractTotalAndHitIDs(resp)
		if cnt != 0 {
			t.Fatalf("FLS bypass leaked %d hit(s) for %s: %+v", cnt, body, resp)
		}
	}

	// Positive control: explicitly fielded query on allowed field succeeds with _source redacted
	st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r73_tenant_a/_search",
		`{"query":{"query_string":{"query":"public_msg:visible"}}}`, aliceHdr)
	if st != http.StatusOK {
		t.Fatalf("positive control failed (%d): %+v", st, resp)
	}
	cnt, _ := extractTotalAndHitIDs(resp)
	if cnt != 1 {
		t.Fatalf("expected 1 hit for allowed fielded query_string, got %d: %+v", cnt, resp)
	}
	respBytes, _ := json.Marshal(resp)
	respStr := string(respBytes)
	if strings.Contains(respStr, "alpha_secret") || strings.Contains(respStr, "hidden_note") {
		t.Fatalf("FLS response leaked secret values: %s", respStr)
	}
}

func TestRound76_Sec_FLSRuntimeMappingsAndScriptFields(t *testing.T) {
	t.Parallel()

	_, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/r76_rt_fls", `{
		"mappings": {"properties": {"pub": {"type": "keyword"}, "priv": {"type": "keyword"}}}
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("create index failed (%d): %+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/r76_rt_fls/_doc/1?refresh=true",
		`{"pub":"visible","priv":"hidden_secret"}`, admHdr); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index doc failed (%d): %+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/r76_rt_reader", `{
		"indices": [{"names": ["r76_rt_fls"], "privileges": ["read"], "field_security": {"grant": ["pub", "leak_src", "rt_pub"], "except": ["priv", "priv_rt"]}}]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("put role failed (%d): %+v", st, resp)
	}
	if st, resp, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/r76_rt_user", `{
		"password":"UserPass1!","roles":["r76_rt_reader"]
	}`, admHdr); st != http.StatusOK {
		t.Fatalf("put user failed (%d): %+v", st, resp)
	}
	usrHdr := r68BasicHdr("r76_rt_user", "UserPass1!")

	// 1. script_fields cannot read priv via params._source while returning 200 "SAFE"
	st, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r76_rt_fls/_search", `{
		"query": {"match_all": {}},
		"script_fields": {
			"leak_src": {"script": {"source": "params._source.containsKey('priv') ? params._source.priv : 'SAFE'"}}
		}
	}`, usrHdr)
	if st != http.StatusOK {
		t.Fatalf("script_fields search failed (%d): %+v", st, resp)
	}
	hitsArr := resp["hits"].(map[string]any)["hits"].([]any)
	sfVal := hitsArr[0].(map[string]any)["fields"].(map[string]any)["leak_src"].([]any)[0]
	if sfVal != "SAFE" {
		t.Fatalf("script_fields leaked priv: got %v (%+v)", sfVal, resp)
	}

	// 2. runtime_mappings cannot read FLS-denied field 'priv' into allowed runtime field 'rt_pub', aggs, or sort
	st, resp, _ = doWireTestReq(t, h, http.MethodPost, "/r76_rt_fls/_search", `{
		"runtime_mappings": {
			"rt_pub": {
				"type": "keyword",
				"script": {"source": "emit(doc['priv'].size() > 0 ? doc['priv'].value : (params._source.containsKey('priv') ? params._source.priv : 'SAFE'))"}
			},
			"priv_rt": {
				"type": "keyword",
				"script": {"source": "emit(doc['pub'].value)"}
			}
		},
		"fields": ["rt_pub", "priv_rt"],
		"sort": [{"rt_pub": "asc"}],
		"aggs": {"rt_terms": {"terms": {"field": "rt_pub"}}}
	}`, usrHdr)
	if st != http.StatusOK {
		t.Fatalf("runtime_mappings search failed (%d): %+v", st, resp)
	}
	rtBytes, _ := json.Marshal(resp)
	rtStr := string(rtBytes)
	if strings.Contains(rtStr, "hidden_secret") {
		t.Fatalf("runtime_mappings leaked FLS-denied priv field: %s", rtStr)
	}
	rtHit := resp["hits"].(map[string]any)["hits"].([]any)[0].(map[string]any)
	rtFields, _ := rtHit["fields"].(map[string]any)
	if rtFields == nil || rtFields["rt_pub"] == nil || rtFields["rt_pub"].([]any)[0] != "SAFE" {
		t.Fatalf("expected rt_pub=['SAFE'], got %v (%s)", rtFields, rtStr)
	}
	if sortVals, _ := rtHit["sort"].([]any); len(sortVals) != 1 || sortVals[0] != "SAFE" {
		t.Fatalf("expected sort=['SAFE'], got %v (%s)", sortVals, rtStr)
	}
	if _, leakedDeniedRT := rtFields["priv_rt"]; leakedDeniedRT {
		t.Fatalf("expected FLS-denied runtime field priv_rt stripped from fields: %s", rtStr)
	}
	buckets := resp["aggregations"].(map[string]any)["rt_terms"].(map[string]any)["buckets"].([]any)
	if len(buckets) != 1 || buckets[0].(map[string]any)["key"] != "SAFE" {
		t.Fatalf("expected agg bucket key='SAFE', got %v (%s)", buckets, rtStr)
	}

	// 3. runtime_mappings + query on FLS-denied field fails closed to 0 hits
	st, resp, _ = doWireTestReq(t, h, http.MethodPost, "/r76_rt_fls/_search", `{
		"runtime_mappings": {
			"rt_pub": {"type": "keyword", "script": {"source": "emit(doc['pub'].value)"}}
		},
		"query": {"term": {"priv": "hidden_secret"}}
	}`, usrHdr)
	if st != http.StatusOK {
		t.Fatalf("runtime_mappings denied query failed (%d): %+v", st, resp)
	}
	if cnt, _ := extractTotalAndHitIDs(resp); cnt != 0 {
		t.Fatalf("expected 0 hits when runtime_mappings query targets denied field, got %d (%+v)", cnt, resp)
	}
}

func TestRound76_Conc_CoalescerSemaphoreAcrossFlushTableAndFlushAll(t *testing.T) {
	t.Parallel()

	// 1. Zero-value StreamLoadCoalescer lazy-initializes sem safely without panic/race
	zeroCoal := &StreamLoadCoalescer{
		loadFn: func(_ context.Context, _ string, _ []byte, _ bool) error { return nil },
	}
	shZero := zeroCoal.getOrCreateShard("tbl_zero")
	shZero.mu.Lock()
	shZero.batch = &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte(`{"_id":"z1"}` + "\n")}},
		done:        make(chan struct{}),
	}
	shZero.mu.Unlock()
	if err := zeroCoal.FlushTable(context.Background(), "tbl_zero"); err != nil {
		t.Fatalf("zero-value FlushTable failed: %v", err)
	}
	if err := zeroCoal.Close(context.Background()); err != nil {
		t.Fatalf("zero-value Close failed: %v", err)
	}

	// 2. Concurrent FlushTable + FlushAll + FlushTable ctx.Done() runDetached never exceed maxConcurrentCoalescerFlushes
	var inFlight atomic.Int32
	var maxSeen atomic.Int32
	var flushed atomic.Int32
	gate := make(chan struct{})
	var gateOnce sync.Once
	allReached := make(chan struct{})

	c := newStreamLoadCoalescer(func(_ context.Context, table string, _ []byte, _ bool) error {
		cur := inFlight.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur == int32(maxConcurrentCoalescerFlushes) {
			gateOnce.Do(func() { close(allReached) })
		}
		<-gate
		flushed.Add(1)
		inFlight.Add(-1)
		return nil
	})
	c.Configure(time.Hour, 1<<20)

	totalTables := maxConcurrentCoalescerFlushes + 8
	for i := 0; i < totalTables; i++ {
		tbl := fmt.Sprintf("tbl_conc_%d", i)
		sh := c.getOrCreateShard(tbl)
		sh.mu.Lock()
		sh.batch = &coalesceBatch{
			submissions: []*coalesceSubmission{{data: []byte(`{"_id":"1"}` + "\n")}},
			done:        make(chan struct{}),
			timer:       time.NewTimer(time.Hour),
		}
		sh.mu.Unlock()
	}

	var wg sync.WaitGroup
	for i := 0; i < maxConcurrentCoalescerFlushes; i++ {
		tbl := fmt.Sprintf("tbl_conc_%d", i)
		wg.Add(1)
		go func(tableName string) {
			defer wg.Done()
			_ = c.FlushTable(context.Background(), tableName)
		}(tbl)
	}

	<-allReached

	// Trigger FlushTable with expired deadline while sem is saturated -> falls back to startBgTask(runDetached) acquiring sem
	for i := maxConcurrentCoalescerFlushes; i < totalTables-2; i++ {
		tbl := fmt.Sprintf("tbl_conc_%d", i)
		cCtx, cCancel := context.WithTimeout(context.Background(), time.Nanosecond)
		<-cCtx.Done()
		err := c.FlushTable(cCtx, tbl)
		cCancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded from saturated FlushTable(%s), got %v", tbl, err)
		}
	}

	// Trigger FlushAll on remaining tables with cancelled ctx as well
	allCtx, allCancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer allCancel()
	<-allCtx.Done()
	_ = c.FlushAll(allCtx)

	close(gate)
	wg.Wait()
	if err := c.Close(context.Background()); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if maxSeen.Load() > int32(maxConcurrentCoalescerFlushes) {
		t.Fatalf("concurrent flushes exceeded maxConcurrentCoalescerFlushes=%d: got %d", maxConcurrentCoalescerFlushes, maxSeen.Load())
	}
	if flushed.Load() != int32(totalTables) {
		t.Fatalf("expected all %d tables flushed, got %d", totalTables, flushed.Load())
	}
}

func TestRound76_Parity_OpenSearchSearchPipelineEdgeCases(t *testing.T) {
	t.Parallel()

	// 1. renameSearchRequestFieldR71 handles _source map includes/excludes and multi_match.fields + boost, respecting maxExprDepthR74
	reqMap := map[string]any{
		"_source": map[string]any{
			"includes": []any{"old_title", "keep"},
			"excludes": []any{"old_title"},
		},
		"query": map[string]any{
			"bool": map[string]any{
				"must": []any{
					map[string]any{
						"multi_match": map[string]any{
							"query":  "doris",
							"fields": []any{"old_title^2.5", "other"},
						},
					},
				},
			},
		},
	}
	renameSearchRequestFieldR71(reqMap, "old_title", "new_title")
	srcMap := reqMap["_source"].(map[string]any)
	if srcMap["includes"].([]any)[0] != "new_title" || srcMap["excludes"].([]any)[0] != "new_title" {
		t.Fatalf("expected _source map includes/excludes renamed, got %+v", srcMap)
	}
	mm := reqMap["query"].(map[string]any)["bool"].(map[string]any)["must"].([]any)[0].(map[string]any)["multi_match"].(map[string]any)
	if mm["fields"].([]any)[0] != "new_title^2.5" {
		t.Fatalf("expected multi_match fields renamed with boost preserved, got %+v", mm["fields"])
	}
	renameSearchRequestFieldR71(nil, "a", "b")

	// 2. truncateSearchHitsR75, rerankSearchHitScoresR75, normalizeSearchHitScoresR71 tolerate nil hitsWrapper & nil hits
	hits := []any{
		nil,
		map[string]any{"_id": "1", "_score": nil, "_source": map[string]any{"rank_val": 1.5, "body": "doris"}},
		map[string]any{"_id": "2", "_score": nil, "_source": map[string]any{"rank_val": 3.0, "body": "vector search"}},
	}
	rr := rerankSearchHitScoresR75(map[string]any{"by_field": map[string]any{"target_field": "rank_val"}}, nil, nil, hits)
	if len(rr) != 2 || rr[0].(map[string]any)["_id"] != "2" {
		t.Fatalf("expected nil hit skipped and id=2 ranked first, got %+v", rr)
	}
	tr := truncateSearchHitsR75(map[string]any{"target_size": int64(math.MaxInt64)}, nil, rr)
	if len(tr) != 2 {
		t.Fatalf("expected overflow target_size clamped cleanly to 2, got %d", len(tr))
	}
	trNeg := truncateSearchHitsR75(map[string]any{"target_size": -3}, map[string]any{"max_score": 1.0}, rr)
	if len(trNeg) != 0 {
		t.Fatalf("expected negative target_size truncated to 0, got %d", len(trNeg))
	}
	nilScoreWrapper := map[string]any{"max_score": 9.9}
	_ = truncateSearchHitsR75(map[string]any{"target_size": 2}, nilScoreWrapper, []any{map[string]any{"_id": "x", "_score": nil}})
	if nilScoreWrapper["max_score"] != nil {
		t.Fatalf("expected nil max_score when remaining hits have nil _score, got %v", nilScoreWrapper["max_score"])
	}
	normalizeSearchHitScoresR71(nil, rr)
}

func FuzzRound76QueryStringFLS(f *testing.F) {
	f.Add("pub:ok||secret:val", "secret", true)
	f.Add(`sec\ret:val`, "secret", true)
	f.Add(`_exists_:"secret"&&pub:ok`, "secret", true)
	f.Add(`_missing_:secret`, "secret", true)
	f.Add(`sec*:foo`, "secret", true)
	f.Add(`_exists_:secret`, "secret", true)
	f.Add(`_exists_:+secret`, "secret", true)
	f.Add(`_exists_: secret`, "secret", false)
	f.Add(`secret://alpha`, "secret", true)
	f.Add(`/foo"bar/ OR secret:val`, "secret", false)
	f.Add("0://alpha", "0", false)
	f.Add(`created:2026-01-01T12:00:00Z`, "secret", false)

	f.Fuzz(func(t *testing.T, qs string, denied string, grantLess bool) {
		if len(qs) > 512 || len(denied) > 64 {
			return
		}
		denied = strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
				return r
			}
			return '_'
		}, denied)
		if denied == "" || strings.HasPrefix(denied, "_") {
			denied = "secret"
		}
		rule := flsRuleR68{excepts: []string{denied}}
		if !grantLess {
			rule.hasGrant = true
			rule.grants = []string{"pub", "created"}
		}

		if flsRuleAllowsFieldR74(denied, rule) {
			t.Fatalf("flsRuleAllowsFieldR74 allowed denied field %q", denied)
		}
		if !queryStringHasDeniedFieldR75("_exists_:"+denied, rule) {
			t.Fatalf("expected _exists_:%s denied", denied)
		}
		if !queryStringHasDeniedFieldR75("_exists_:+"+denied, rule) {
			t.Fatalf("expected _exists_:+%s denied", denied)
		}
		if !queryStringHasDeniedFieldR75("_exists_: "+denied, rule) {
			t.Fatalf("expected _exists_: %s denied", denied)
		}
		if !queryStringHasDeniedFieldR75("_missing_:"+denied, rule) {
			t.Fatalf("expected _missing_:%s denied", denied)
		}
		if !queryStringHasDeniedFieldR75(denied+"://alpha", rule) {
			t.Fatalf("expected %s://alpha denied", denied)
		}
		if !queryStringHasDeniedFieldR75(`/foo"bar/ OR `+denied+":1", rule) {
			t.Fatalf("expected regex-quoted %s denied", denied)
		}
		if len(denied) >= 2 {
			esc := denied[:1] + `\` + denied[1:]
			if !queryStringHasDeniedFieldR75(esc+":val", rule) {
				t.Fatalf("expected escaped %q denied", esc)
			}
		}

		_ = queryStringHasDeniedFieldR75(qs, rule)
		_ = queryStringAllTermsExplicitlyFieldedR76(qs)
		_ = rewriteQueryForFLSR74(&esast.Query{
			Bool: &esast.BoolQuery{
				Must: esast.QuerySlice{
					{QueryString: &esast.QueryStringQuery{Query: qs}},
					{SimpleQueryString: &esast.QueryStringQuery{Query: qs}},
					{MultiMatch: &esast.MultiMatchQuery{Query: "test"}},
				},
			},
		}, rule, 0)
	})
}

func FuzzRound76RBACRouteClassify(f *testing.F) {
	f.Add(http.MethodPost, "/_application/search_application/sa1/_search", "read")
	f.Add(http.MethodPost, "/idx_a/_doc/_search", "read")
	f.Add(http.MethodPost, "/idx_a/_doc/_bulk", "write")
	f.Add(http.MethodPut, "/_security/user/fuzzer/_password", "read")
	f.Add(http.MethodPost, "/_terms_enum", "read")
	f.Add(http.MethodGet, "/_cat/shards/idx_*", "read")

	f.Fuzz(func(t *testing.T, method, rawPath, priv string) {
		if len(method) > 16 || len(rawPath) > 256 || len(priv) > 32 {
			return
		}
		switch method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead:
		default:
			method = http.MethodPost
		}
		if strings.ContainsAny(rawPath, "\r\n \t\\") {
			return
		}
		if !strings.HasPrefix(rawPath, "/") {
			rawPath = "/" + rawPath
		}
		if priv == "" {
			priv = "read"
		}

		s := NewServer("es_fuzz_r76", NewMemoryBackend(false), transpiler.TranspilerOptions{})
		defer func() { _ = s.Close(context.Background()) }()

		s.mu.Lock()
		s.securityRoles["r76_fuzz_role"] = map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{"idx_a"},
					"privileges": []any{priv},
				},
			},
		}
		s.searchApplications["sa1"] = map[string]any{
			"name":    "sa1",
			"indices": []any{"idx_a"},
		}
		s.mu.Unlock()

		req, err := http.NewRequest(method, "http://127.0.0.1"+rawPath, bytes.NewReader([]byte(`{}`)))
		if err != nil {
			return
		}
		p := &securityPrincipalR67{
			username: "fuzzer",
			roles:    []string{"r76_fuzz_role"},
			authType: "basic",
		}
		req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, p))
		rec := httptest.NewRecorder()
		allowed := s.checkDynamicRBACR67(rec, req, p)
		if !allowed && rec.Code != http.StatusForbidden {
			t.Fatalf("denied RBAC for %s %s (priv=%q) returned %d, want 403", method, rawPath, priv, rec.Code)
		}
		if allowed && priv == "read" && ((method == http.MethodDelete && rawPath == "/idx_a") || (method == http.MethodPut && rawPath == "/_cluster/settings")) {
			t.Fatalf("read-only privilege unexpectedly allowed %s %s", method, rawPath)
		}
	})
}
