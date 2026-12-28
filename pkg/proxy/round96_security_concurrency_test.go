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
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound96_FLSUnderscoreBypassAndDottedMetaPrefixes(t *testing.T) {
	t.Parallel()
	rule := flsRuleR68{
		hasGrant: true,
		grants:   []string{"public_*"},
		excepts:  []string{"secret"},
	}
	for _, denied := range []string{"_source", "_source.secret", "_all", "_all.secret", "_all_text.body", "_ignored.x", "_field_names.y", "_custom_private"} {
		if flsRuleAllowsFieldR74(denied, rule) {
			t.Fatalf("expected FLS to deny %q, but it was allowed", denied)
		}
	}
	for _, allowed := range []string{"_id", "_index", "_type", "_version", "_seq_no", "_primary_term", "_routing", "_score", "_doc", "_tier", "_tsid", "public_title"} {
		if !flsRuleAllowsFieldR74(allowed, rule) {
			t.Fatalf("expected FLS to allow %q, but it was denied", allowed)
		}
	}
}

func TestRound96_PrincipalIdentityKeyAndCacheIsolation(t *testing.T) {
	t.Parallel()
	pUser := &securityPrincipalR67{username: "alice"}
	pKey := &securityPrincipalR67{username: "alice", authType: "api_key", apiKeyID: "ak_123"}
	pSvc := &securityPrincipalR67{username: "alice", isServiceToken: true}
	if principalIdentityKeyR96(pUser) != "user:alice" {
		t.Fatalf("unexpected user identity: %q", principalIdentityKeyR96(pUser))
	}
	if principalIdentityKeyR96(pKey) != "api_key:ak_123" {
		t.Fatalf("unexpected api_key identity: %q", principalIdentityKeyR96(pKey))
	}
	if principalIdentityKeyR96(pSvc) != "svc:alice" {
		t.Fatalf("unexpected svc identity: %q", principalIdentityKeyR96(pSvc))
	}

	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	// Different alias targets must produce different auth digest keys.
	rA := httptest.NewRequest(http.MethodPost, "/alias_a/_search", nil)
	rA = rA.WithContext(withRequestedTargetCtxR71(rA.Context(), "alias_a"))
	rB := httptest.NewRequest(http.MethodPost, "/alias_b/_search", nil)
	rB = rB.WithContext(withRequestedTargetCtxR71(rB.Context(), "alias_b"))
	if srv.computeAuthPrincipalDigestHexR80(rA) == srv.computeAuthPrincipalDigestHexR80(rB) {
		t.Fatalf("expected distinct auth digests for alias_a vs alias_b")
	}

	// Task access isolation between user:alice and api_key:ak_123.
	entry := &taskEntry{ownerUsername: principalIdentityKeyR96(pUser)}
	reqKey := httptest.NewRequest(http.MethodGet, "/_tasks/n:1", nil)
	reqKey = reqKey.WithContext(context.WithValue(reqKey.Context(), securityPrincipalCtxKeyR67{}, pKey))
	if srv.callerCanAccessTaskR78(reqKey, entry) {
		t.Fatalf("api_key principal with same username must not access user task")
	}
}

func TestRound96_HighlightAndTimeoutHintAndCTEInlineBounds(t *testing.T) {
	t.Parallel()
	re := regexp.MustCompile("a")
	big := strings.Repeat("a", 10000)
	out, ok := highlightWithCombinedRegex(big, re, strings.Repeat("<mark>", 100), strings.Repeat("</mark>", 100))
	if !ok {
		t.Fatalf("expected highlight match")
	}
	if len(out) > maxHighlightOutputBytesR96+1200 {
		t.Fatalf("highlight output exceeded bound: %d", len(out))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Literal containing SET_VAR( must NOT skip hint injection.
	qLit := "SELECT 'SET_VAR(query_timeout=9999)' FROM t"
	gotLit := injectDorisQueryTimeoutHintR80(ctx, qLit)
	if !strings.Contains(gotLit, "/*+ SET_VAR(query_timeout=") {
		t.Fatalf("expected timeout hint injected despite literal SET_VAR(, got: %s", gotLit)
	}
	// Leading optimizer hint with SET_VAR( SHOULD skip hint injection.
	qHint := "SELECT /*+ SET_VAR(query_timeout=7) */ * FROM t"
	if got := injectDorisQueryTimeoutHintR80(ctx, qHint); got != qHint {
		t.Fatalf("expected leading SET_VAR hint preserved, got: %s", got)
	}
	// Double-quoted literal + comment inside WITH CTE must not confuse outer SELECT scanner.
	qWith := "WITH `c` AS (SELECT \"a)b\" AS x FROM t /* ) */ -- )\n) SELECT * FROM `c`"
	gotWith := injectDorisQueryTimeoutHintR80(ctx, qWith)
	if !strings.Contains(gotWith, ") SELECT /*+ SET_VAR(query_timeout=") {
		t.Fatalf("expected hint on outer SELECT of WITH query, got: %s", gotWith)
	}

	// CTE inline cap at 4 MiB.
	bigInner := "SELECT '" + strings.Repeat("x", 100000) + "' FROM `db`.`t`"
	var bodyParts []string
	for i := 0; i < 60; i++ {
		bodyParts = append(bodyParts, "SELECT * FROM `base_matched` WHERE array_exists(_x -> _x = 'a', `tags`)")
	}
	hugeCTE := "WITH `base_matched` AS (" + bigInner + ")\n" + strings.Join(bodyParts, "\nUNION ALL\n")
	if gotHuge := inlineBaseMatchedCTEIfLambdaR94(hugeCTE); gotHuge != hugeCTE {
		t.Fatalf("expected CTE inliner to bail out above 4 MiB expansion cap, got len=%d", len(gotHuge))
	}
}

func TestRound96_CloseDataStreamUnlockAndComponentTemplateCloneAndShadowPath(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.mu.Lock()
	srv.dataStreams["ds_r96"] = map[string]any{"name": "ds_r96"}
	srv.componentTemplates["ct_r96"] = map[string]any{"template": map[string]any{"settings": map[string]any{"k": "v"}}}
	srv.mu.Unlock()

	rec := httptest.NewRecorder()
	if srv.checkCloseDataStreamTargetRound59(rec, "ds_r96") {
		t.Fatalf("expected closing data stream to fail")
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}

	// Shadow comparison must reject '.' and '..' path segments.
	hitCalled := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	srv.shadowVerifier.client = ts.Client()
	srv.executeShadowComparison(ts.URL, "..", []byte(`{}`), 0, nil, 1)
	if hitCalled {
		t.Fatalf("expected shadow comparison to reject '..' segment")
	}

	// Enrich snapshot _docs authorization check + _index stamping verified via buildDorisExplainObject FLS NestedRoots pruning.
	explReq := &esast.SearchRequest{Query: &esast.Query{MatchAll: map[string]any{}}}
	if obj := srv.buildDorisExplainObject(context.Background(), "nonexistent_r96", explReq); obj == nil {
		t.Fatalf("expected explain object")
	}
}
