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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

// TestRound76_Challenger_RootPostPutRBACPanic verifies that authenticated non-admin
// POST / and PUT / requests (where parseRequestRouteSegsR75 returns nil/empty segs)
// do not panic on segs[0] in checkDynamicRBACR67.
func TestRound76_Challenger_RootPostPutRBACPanic(t *testing.T) {
	t.Parallel()

	s, h := newR76SecServer(t)
	s.mu.Lock()
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()
	adminHdr := r76BasicHdr("secadmin", "AdminPass1!")

	if st, _, raw := doR76SecHTTP(t, h, http.MethodPut, "/_security/role/root_ro", `{"cluster":["monitor"]}`, adminHdr); st >= 400 {
		t.Fatalf("create role failed (%d): %s", st, raw)
	}
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPut, "/_security/user/rootuser", `{"password":"RootUser1!","roles":["root_ro"]}`, adminHdr); st >= 400 {
		t.Fatalf("create user failed (%d): %s", st, raw)
	}
	userHdr := r76BasicHdr("rootuser", "RootUser1!")

	for _, method := range []string{http.MethodPost, http.MethodPut} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/", nil)
		p := &securityPrincipalR67{username: "rootuser", roles: []string{"root_ro"}, authType: "basic"}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s / panicked in checkDynamicRBACR67: %v", method, r)
				}
			}()
			if allowed := s.checkDynamicRBACR67(rec, req, p); !allowed {
				t.Fatalf("expected %s / allowed without panic, got allowed=false (body=%s)", method, rec.Body.String())
			}
		}()

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("HTTP %s / panicked through Handler(): %v", method, r)
				}
			}()
			st, _, raw := doR76SecHTTP(t, h, method, "/", `{}`, userHdr)
			if st != http.StatusOK {
				t.Fatalf("expected 200 on %s /, got %d: %s", method, st, raw)
			}
		}()
	}
}

// TestRound76_Challenger_FLSQueryStringBypasses probes subtle query_string, flsRuleAllowsFieldR74,
// and rewriteQueryForFLSR74 edge cases against pkg/transpiler/lucene.go behavior.
func TestRound76_Challenger_FLSQueryStringBypasses(t *testing.T) {
	t.Parallel()

	exceptOnlyRule := flsRuleR68{excepts: []string{"secret", "user.ssn", "pii_*"}}
	grantAndExceptRule := flsRuleR68{
		hasGrant: true,
		grants:   []string{"pub", "pub_*", "user", "user.name"},
		excepts:  []string{"pub_secret", "user.ssn"},
	}

	// 1. Unit checks for newly discovered bypass vectors + boundary cases.
	cases := []struct {
		name string
		rule flsRuleR68
		q    string
		want bool
	}{
		// Reproducible FLS bypasses against lucene.go:
		{"url_scheme_on_denied_field", exceptOnlyRule, `secret://alpha`, true},
		{"url_scheme_regex_on_denied_field", exceptOnlyRule, `secret://.*alpha.*/`, true},
		{"url_scheme_on_granted_rule", grantAndExceptRule, `user.ssn://123`, true},
		{"exists_plus_prefix", exceptOnlyRule, `_exists_:+secret`, true},
		{"exists_minus_prefix", exceptOnlyRule, `_exists_:-secret`, true},
		{"exists_bang_prefix", exceptOnlyRule, `_exists_:!secret`, true},
		{"missing_plus_prefix", exceptOnlyRule, `_missing_:+secret`, true},
		{"exists_space_after_colon", grantAndExceptRule, `_exists_: secret`, true},
		{"exists_space_after_colon_parens", grantAndExceptRule, `(_exists_: secret)`, true},
		{"exists_space_quoted", grantAndExceptRule, `_exists_: "user.ssn"`, true},
		{"exists_space_single_quoted", grantAndExceptRule, `_exists_: 'user.ssn'`, true},
		{"regex_with_unpaired_dquote", grantAndExceptRule, `/foo"bar/ OR user.ssn:123`, true},
		{"regex_escaped_slash_and_dquote", grantAndExceptRule, `/foo\/bar"baz/ OR user.ssn:123`, true},
		{"regex_with_unpaired_squote", grantAndExceptRule, `/foo'bar/ OR user.ssn:123`, true},
		{"regex_with_unpaired_bracket", grantAndExceptRule, `/foo[bar/ OR user.ssn:123`, true},
		{"http_url_allowed_except_only", exceptOnlyRule, `http://example.com`, false},
		{"https_url_allowed_grant_except", grantAndExceptRule, `https://example.com`, false},
		{"http_url_denied_when_excepted", flsRuleR68{excepts: []string{"http"}}, `http://example.com`, true},
		{"http_url_denied_empty_grant", flsRuleR68{hasGrant: true, grants: []string{}}, `http://example.com`, true},
		// Boundary cases expected to be caught already:
		{"nested_exists_parens", exceptOnlyRule, `(_exists_:(secret))`, true},
		{"unary_plus_space_denied", exceptOnlyRule, `+ secret:val`, true},
		{"unary_minus_space_denied", exceptOnlyRule, `- secret:val`, true},
		{"unary_bang_space_denied", exceptOnlyRule, `! secret:val`, true},
		{"range_denied", exceptOnlyRule, `secret:[a TO b]`, true},
		{"range_braces_denied", exceptOnlyRule, `secret:{a TO b}`, true},
		{"range_escaped_field", exceptOnlyRule, `sec\ret:[a TO b]`, true},
		{"nested_subfield_except", exceptOnlyRule, `user.ssn:123`, true},
		{"nested_subfield_child", exceptOnlyRule, `user.ssn.last4:6789`, true},
		{"nested_wildcard_user", exceptOnlyRule, `user.*:123`, true},
		{"nested_wildcard_suffix", exceptOnlyRule, `*.ssn:123`, true},
		{"allowed_nested_sibling", grantAndExceptRule, `user.name:alice`, false},
		{"allowed_http_escaped", exceptOnlyRule, `http\://example.com`, false},
	}
	for _, tc := range cases {
		if got := queryStringHasDeniedFieldR75(tc.q, tc.rule); got != tc.want {
			t.Errorf("%s: queryStringHasDeniedFieldR75(%q) = %v, want %v", tc.name, tc.q, got, tc.want)
		}
	}

	// 2. flsRuleAllowsFieldR74 boundary checks for nested subfields and _* / _source / _all / _all_text.
	if flsRuleAllowsFieldR74("user.ssn", exceptOnlyRule) {
		t.Error("expected user.ssn denied under except: [user.ssn]")
	}
	if flsRuleAllowsFieldR74("user.*", exceptOnlyRule) {
		t.Error("expected user.* denied under except: [user.ssn]")
	}
	if flsRuleAllowsFieldR74("*.ssn", exceptOnlyRule) {
		t.Error("expected *.ssn denied under except: [user.ssn]")
	}
	if flsRuleAllowsFieldR74("user.ssn.*", exceptOnlyRule) {
		t.Error("expected user.ssn.* denied under except: [user.ssn]")
	}
	if flsRuleAllowsFieldR74("_all", exceptOnlyRule) {
		t.Error("expected _all denied under except: [user.ssn]")
	}
	if flsRuleAllowsFieldR74("_all_text", exceptOnlyRule) {
		t.Error("expected _all_text denied under except: [user.ssn]")
	}
	if flsRuleAllowsFieldR74("_*", exceptOnlyRule) {
		t.Error("expected _* denied under except: [user.ssn]")
	}
	if flsRuleAllowsFieldR74("_source", exceptOnlyRule) {
		t.Error("expected _source denied under active FLS except: [user.ssn]")
	}
	if !flsRuleAllowsFieldR74("_id", exceptOnlyRule) {
		t.Error("expected exact _id allowed when not wildcarded")
	}

	// 3. DefaultField wildcard and query_string / simple_query_string / multi_match / combined_fields / more_like_this.
	for _, df := range []string{"sec*", "*cret", "user.*", "*.ssn", "sec*^2"} {
		out := rewriteQueryForFLSR74(&esast.Query{
			QueryString: &esast.QueryStringQuery{Query: "alpha", DefaultField: df},
		}, exceptOnlyRule, 0)
		if out.MatchNone == nil {
			t.Errorf("expected DefaultField %q to fail closed under exceptOnlyRule, got %+v", df, out)
		}
	}
	for _, q := range []*esast.Query{
		{SimpleQueryString: &esast.QueryStringQuery{Query: "alpha", Fields: []string{"sec*"}}},
		{MultiMatch: &esast.MultiMatchQuery{Query: "alpha", Fields: []string{"user.*"}}},
		{CombinedFields: &esast.CombinedFieldsQuery{Query: "alpha", Fields: []string{"*.ssn"}}},
		{MoreLikeThis: &esast.MoreLikeThisQuery{Like: "alpha", Fields: []string{"pii_*"}}},
	} {
		out := rewriteQueryForFLSR74(q, exceptOnlyRule, 0)
		if out.MatchNone == nil {
			t.Errorf("expected wildcard denied fields to fail closed, got %+v", out)
		}
	}

	// 4. End-to-end HTTP reproducers proving FLS bypasses leak hits on MemoryBackend.
	_, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	aliceHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:alice-password-123")),
	}
	if code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/r73_tenant_a", `{
		"mappings": {"properties": {"public_msg": {"type": "text"}, "secret_tag": {"type": "text"}}}
	}`, admHdr); code != http.StatusOK {
		t.Fatalf("create r73_tenant_a failed: %d %+v", code, doc)
	}
	if code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/r73_tenant_a/_doc/1?refresh=true",
		`{"public_msg":"visible","secret_tag":"//alpha_secret"}`, admHdr); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("index doc failed: %d %+v", code, doc)
	}
	// Role with grant + except on r73_tenant_a for space/regex bypasses.
	if code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_security/role/r76_grant_except", `{
		"indices": [{
			"names": ["r73_tenant_a"],
			"privileges": ["read"],
			"field_security": {"grant": ["public_msg"], "except": ["secret_tag"]}
		}]
	}`, admHdr); code != http.StatusOK {
		t.Fatalf("create grant_except role failed: %d %+v", code, doc)
	}
	if code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_security/user/bob_ge", `{
		"password": "BobPassword1!",
		"roles": ["r76_grant_except"]
	}`, admHdr); code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("create user bob_ge failed: %d %+v", code, doc)
	}
	bobHdr := r76BasicHdr("bob_ge", "BobPassword1!")

	for _, tc := range []struct {
		name string
		hdr  map[string]string
		body string
	}{
		{"except_only_url_scheme", aliceHdr, `{"query":{"query_string":{"query":"secret_tag://alpha_secret"}}}`},
		{"except_only_url_scheme_regex", aliceHdr, `{"query":{"query_string":{"query":"secret_tag://.*alpha_secret.*/"}}}`},
		{"except_only_exists_plus", aliceHdr, `{"query":{"query_string":{"query":"_exists_:+secret_tag"}}}`},
		{"grant_except_exists_space", bobHdr, `{"query":{"query_string":{"query":"_exists_: secret_tag"}}}`},
		{"grant_except_regex_quote_desync", bobHdr, `{"query":{"query_string":{"query":"/foo\"bar/ OR secret_tag:alpha_secret"}}}`},
	} {
		st, resp, raw := doWireTestReq(t, h, http.MethodPost, "/r73_tenant_a/_search", tc.body, tc.hdr)
		if st != http.StatusOK {
			t.Errorf("%s failed (%d): %s", tc.name, st, raw)
			continue
		}
		if cnt, _ := extractTotalAndHitIDs(resp); cnt != 0 {
			t.Errorf("%s bypassed FLS and leaked %d hit(s): %s", tc.name, cnt, raw)
		}
	}
}

// TestRound76_Challenger_SearchAppAndRouteBoundary probes SEC-01 (_render_query, alias targets,
// multi-index apps, params override) and SEC-04/05/06 URL-encoded/mismatched path boundaries.
func TestRound76_Challenger_SearchAppAndRouteBoundary(t *testing.T) {
	t.Parallel()
	s, h := newR76SecServer(t)

	s.mu.Lock()
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()
	adminHdr := r76BasicHdr("secadmin", "AdminPass1!")
	mustAdmin := func(method, path, body string) {
		t.Helper()
		st, _, raw := doR76SecHTTP(t, h, method, path, body, adminHdr)
		if st >= 400 {
			t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
		}
	}

	mustAdmin(http.MethodPut, "/r76_c_pub", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"public_msg":{"type":"keyword"},"secret_ssn":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPut, "/r76_c_sec", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"public_msg":{"type":"keyword"},"secret_ssn":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPost, "/r76_c_pub/_doc/1?refresh=true", `{"tenant":"acme","public_msg":"hello","secret_ssn":"111-11"}`)
	mustAdmin(http.MethodPost, "/r76_c_sec/_doc/2?refresh=true", `{"tenant":"acme","public_msg":"classified","secret_ssn":"999-99"}`)
	mustAdmin(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r76_c_pub","alias":"r76_c_pub_al"}},{"add":{"index":"r76_c_pub","alias":"r76_c_mix_al"}},{"add":{"index":"r76_c_sec","alias":"r76_c_mix_al"}}]}`)

	mustAdmin(http.MethodPut, "/_security/role/c_pub_reader", `{
		"indices":[{
			"names":["r76_c_pub"],
			"privileges":["read"],
			"query":{"term":{"tenant":"acme"}},
			"field_security":{"grant":["public_msg","tenant"],"except":["secret_ssn"]}
		}]
	}`)
	mustAdmin(http.MethodPut, "/_security/user/cpub", `{"password":"CPub1!","roles":["c_pub_reader"]}`)
	pubHdr := r76BasicHdr("cpub", "CPub1!")

	// Multi-index app ["r76_c_pub","r76_c_sec"], mixed alias app, and pub alias app with default template.
	mustAdmin(http.MethodPut, "/_application/search_application/sa_c_multi", `{"indices":["r76_c_pub","r76_c_sec"]}`)
	mustAdmin(http.MethodPut, "/_application/search_application/sa_c_mix_al", `{"indices":["r76_c_mix_al"]}`)
	mustAdmin(http.MethodPut, "/_application/search_application/sa_c_pub_al", `{"indices":["r76_c_pub_al"]}`)

	// 1. Multi-index and mixed-alias _search AND _render_query must return 403 for pub-only caller.
	for _, path := range []string{
		"/_application/search_application/sa_c_multi/_search",
		"/_application/search_application/sa_c_multi/_render_query",
		"/_application/search_application/sa_c_mix_al/_search",
		"/_application/search_application/sa_c_mix_al/_render_query",
	} {
		if st, _, raw := doR76SecHTTP(t, h, http.MethodPost, path, `{}`, pubHdr); st != http.StatusForbidden {
			t.Fatalf("expected 403 on %s for cpub, got %d: %s", path, st, raw)
		}
	}

	// 2. Allowed alias search app: _render_query succeeds; _search with user-supplied params trying to query
	// FLS-denied field must fail closed to 0 hits.
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/_application/search_application/sa_c_pub_al/_render_query",
		`{"params":{"query_string":"hello","default_field":"public_msg"}}`, pubHdr); st != http.StatusOK {
		t.Fatalf("expected 200 on allowed _render_query, got %d: %s", st, raw)
	}
	st, res, raw := doR76SecHTTP(t, h, http.MethodPost, "/_application/search_application/sa_c_pub_al/_search",
		`{"params":{"query_string":"secret_ssn:111-11","default_field":"*"}}`, pubHdr)
	if st != http.StatusOK {
		t.Fatalf("search app query failed (%d): %s", st, raw)
	}
	if cnt, _ := extractTotalAndHitIDs(res); cnt != 0 {
		t.Fatalf("search app params override leaked %d hit(s) on FLS-denied field: %s", cnt, raw)
	}
	// Allowed params must still return doc 1 without secret_ssn.
	st, res, raw = doR76SecHTTP(t, h, http.MethodPost, "/_application/search_application/sa_c_pub_al/_search",
		`{"params":{"query_string":"hello","default_field":"*"}}`, pubHdr)
	if st != http.StatusOK {
		t.Fatalf("allowed search app query failed (%d): %s", st, raw)
	}
	if cnt, _ := extractTotalAndHitIDs(res); cnt != 1 || strings.Contains(raw, "111-11") {
		t.Fatalf("unexpected search app result (cnt=%d): %s", cnt, raw)
	}

	// 3. SEC-04/05/06: URL-encoded %2F paths and custom _type vs _doc vs _bulk vs mismatched self-password.
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/r76_c_pub%2F_doc/_search", `{"query":{"match_all":{}}}`, pubHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on URL-encoded %%2F index route, got %d: %s", st, raw)
	}
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/r76_c_pub/custom%2Ftype/_count", `{"query":{"match_all":{}}}`, pubHdr); st != http.StatusOK {
		t.Fatalf("expected 200 on 3-segment custom %%2F _type _count for read user, got %d: %s", st, raw)
	}
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/r76_c_pub/customtype/_bulk", `{}`, pubHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on 3-segment custom _type _bulk for read user, got %d: %s", st, raw)
	}

	// Self-password change with URL-encoded %2F or mismatched username must return 403.
	mustAdmin(http.MethodPut, "/_security/user/cuser", `{"password":"CUser1!","roles":["c_pub_reader"]}`)
	cuserHdr := r76BasicHdr("cuser", "CUser1!")
	for _, path := range []string{
		"/_security/user/cuser%2Fother/_password",
		"/_security/user/cpub/_password",
		"/_xpack/security/user/cpub/_password",
		"/_security/user/%20cuser%20/_password",
	} {
		if st, _, raw := doR76SecHTTP(t, h, http.MethodPost, path, `{"password":"NewPass1!"}`, cuserHdr); st != http.StatusForbidden {
			t.Fatalf("expected 403 on %s for cuser, got %d: %s", path, st, raw)
		}
	}
	// Self-password with URL-encoded harmless char (%63user == cuser) succeeds.
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/_security/user/%63user/_password", `{"password":"CUser2!"}`, cuserHdr); st != http.StatusOK {
		t.Fatalf("expected 200 on URL-encoded self-password change, got %d: %s", st, raw)
	}
}

// TestRound76_Challenger_CoalescerBoundedConcurrency stresses FlushTable concurrent with
// FlushAll and Close() under maxConcurrentCoalescerFlushes.
func TestRound76_Challenger_CoalescerBoundedConcurrency(t *testing.T) {
	t.Parallel()

	var inFlight atomic.Int32
	var maxSeen atomic.Int32
	var flushed atomic.Int32

	c := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
		cur := inFlight.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		// Yield without time.Sleep to amplify scheduling interleavings under -race.
		for i := 0; i < 64; i++ {
			if inFlight.Load() > int32(maxConcurrentCoalescerFlushes) {
				break
			}
		}
		flushed.Add(1)
		inFlight.Add(-1)
		return nil
	})
	c.Configure(time.Hour, 1<<20)

	const numTables = 48
	for i := 0; i < numTables; i++ {
		tbl := fmt.Sprintf("r76_ch_tbl_%d", i)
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
	// Concurrent FlushTable calls (mix of normal and cancelled contexts) + FlushAll + Close().
	for i := 0; i < numTables; i++ {
		tbl := fmt.Sprintf("r76_ch_tbl_%d", i)
		cancelCtx := i%3 == 0
		wg.Add(1)
		go func(tableName string, cancelled bool) {
			defer wg.Done()
			if cancelled {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				err := c.FlushTable(ctx, tableName)
				if err != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("unexpected FlushTable(%s) error: %v", tableName, err)
				}
				return
			}
			if err := c.FlushTable(context.Background(), tableName); err != nil {
				t.Errorf("FlushTable(%s) failed: %v", tableName, err)
			}
		}(tbl, cancelCtx)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
		defer cancel()
		<-ctx.Done()
		_ = c.FlushAll(ctx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := c.Close(context.Background()); err != nil {
			t.Errorf("Close failed: %v", err)
		}
	}()

	wg.Wait()
	if maxSeen.Load() > int32(maxConcurrentCoalescerFlushes) {
		t.Fatalf("concurrent flushes exceeded bound %d: maxSeen=%d", maxConcurrentCoalescerFlushes, maxSeen.Load())
	}
	if flushed.Load() != numTables {
		t.Fatalf("expected %d tables flushed, got %d", numTables, flushed.Load())
	}
}

// TestRound76_Challenger_RuntimeMappingsNestedDeniedSubfield verifies that
// EvalRuntimeMappingsOnHitRowsLazyR62Search redacts nested FLS-denied subfields
// (e.g. user.ssn) before runtime scripts read doc['user.ssn'] or params._source.user.ssn.
func TestRound76_Challenger_RuntimeMappingsNestedDeniedSubfield(t *testing.T) {
	t.Parallel()

	s, h := newR76SecServer(t)
	s.mu.Lock()
	s.securityUsers["secadmin"] = map[string]any{
		"username":          "secadmin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.mu.Unlock()
	adminHdr := r76BasicHdr("secadmin", "AdminPass1!")

	if st, _, raw := doR76SecHTTP(t, h, http.MethodPut, "/r76_rt_nested", `{
		"mappings": {
			"properties": {
				"user": {
					"properties": {
						"name": {"type": "keyword"},
						"ssn": {"type": "keyword"}
					}
				}
			}
		}
	}`, adminHdr); st >= 400 {
		t.Fatalf("create index failed (%d): %s", st, raw)
	}
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPost, "/r76_rt_nested/_doc/1?refresh=true",
		`{"user":{"name":"alice","ssn":"123-45-6789"}}`, adminHdr); st >= 400 {
		t.Fatalf("index doc failed (%d): %s", st, raw)
	}
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPut, "/_security/role/rt_nested_reader", `{
		"indices": [{
			"names": ["r76_rt_nested"],
			"privileges": ["read"],
			"field_security": {"except": ["user.ssn"]}
		}]
	}`, adminHdr); st >= 400 {
		t.Fatalf("create role failed (%d): %s", st, raw)
	}
	if st, _, raw := doR76SecHTTP(t, h, http.MethodPut, "/_security/user/rtnested", `{
		"password": "RTNested1!",
		"roles": ["rt_nested_reader"]
	}`, adminHdr); st >= 400 {
		t.Fatalf("create user failed (%d): %s", st, raw)
	}
	usrHdr := r76BasicHdr("rtnested", "RTNested1!")

	// 1. Direct EvalRuntimeMappingsOnHitRowsLazyR62Search check on nested user.ssn.
	s.mu.RLock()
	idxSch := s.indices["r76_rt_nested"]
	s.mu.RUnlock()
	reqHTTP := httptest.NewRequest(http.MethodPost, "/r76_rt_nested/_search", nil)
	reqHTTP = reqHTTP.WithContext(reqWithSecurityPrincipalR72(reqHTTP.Context(), &securityPrincipalR67{
		username: "rtnested",
		roles:    []string{"rt_nested_reader"},
		authType: "basic",
	}))
	rtMappings := map[string]esast.FieldProperty{
		"rt_leak": {
			Type: "keyword",
			Script: map[string]any{
				"source": `if (doc['user.ssn'].size() > 0) { emit(doc['user.ssn'].value); } else if (params._source.user != null && params._source.user.containsKey('ssn')) { emit(params._source.user.ssn); } else { emit('SAFE:' + params._source.user.name); }`,
			},
		},
	}
	searchReq := &esast.SearchRequest{
		RuntimeMappings: rtMappings,
		Fields:          []esast.FieldRequestSpec{{Field: "rt_leak"}},
	}
	hits := []HitRow{
		{
			Index:  "r76_rt_nested",
			ID:     "1",
			Source: json.RawMessage(`{"user":{"name":"alice","ssn":"123-45-6789"}}`),
		},
	}
	if failedSrc, err := s.EvalRuntimeMappingsOnHitRowsLazyR62Search(reqHTTP, idxSch, rtMappings, searchReq, nil, hits); err != nil {
		t.Fatalf("EvalRuntimeMappingsOnHitRowsLazyR62Search failed (src=%q): %v", failedSrc, err)
	}
	if got := hits[0].RuntimeFields["rt_leak"]; got != "SAFE:alice" {
		t.Fatalf("expected rt_leak='SAFE:alice', got %#v (RawSource=%s)", got, string(hits[0].RawSource))
	}
	if strings.Contains(string(hits[0].RawSource), "123-45-6789") {
		t.Fatalf("RawSource retained denied user.ssn: %s", string(hits[0].RawSource))
	}

	// 2. End-to-end HTTP search with runtime_mappings reading doc['user.ssn'] and params._source.user.ssn.
	st, resp, raw := doR76SecHTTP(t, h, http.MethodPost, "/r76_rt_nested/_search", `{
		"runtime_mappings": {
			"rt_leak": {
				"type": "keyword",
				"script": {
					"source": "if (doc['user.ssn'].size() > 0) { emit(doc['user.ssn'].value); } else if (params._source.user != null && params._source.user.containsKey('ssn')) { emit(params._source.user.ssn); } else { emit('SAFE:' + params._source.user.name); }"
				}
			}
		},
		"fields": ["rt_leak"]
	}`, usrHdr)
	if st != http.StatusOK {
		t.Fatalf("HTTP runtime_mappings search failed (%d): %s", st, raw)
	}
	if strings.Contains(raw, "123-45-6789") {
		t.Fatalf("HTTP runtime_mappings leaked denied nested user.ssn: %s", raw)
	}
	hitsArr, _ := resp["hits"].(map[string]any)["hits"].([]any)
	if len(hitsArr) != 1 {
		t.Fatalf("expected 1 hit, got %d (%s)", len(hitsArr), raw)
	}
	fieldsMap, _ := hitsArr[0].(map[string]any)["fields"].(map[string]any)
	if fieldsMap["rt_leak"] == nil || fieldsMap["rt_leak"].([]any)[0] != "SAFE:alice" {
		t.Fatalf("expected rt_leak=['SAFE:alice'], got %+v (%s)", fieldsMap, raw)
	}
}
