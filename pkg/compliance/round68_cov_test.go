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

package compliance

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRound68_RunSpecFileWithVersionAndSkips(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/_capabilities" {
			if r.URL.Query().Get("path") == "/_unsupported_cap" {
				_, _ = w.Write([]byte(`{"supported":false}`))
				return
			}
			_, _ = w.Write([]byte(`{"supported":true}`))
			return
		}
		_, _ = w.Write([]byte(`{"acknowledged":true,"ok":true}`))
	}))
	defer ts.Close()

	// 1. Top-level file skip (awaits_fix) & top-level requires failure & setup skip.
	_ = RunSpecFileWithVersion(t, "r68_toplevel_skip.yml", `
---
skip:
  awaits_fix: "https://example.com/issue/0"
"Dummy section":
  - do:
      info: {}
`, ts.URL, "8.15.5")

	_ = RunSpecFileWithVersion(t, "r68_toplevel_requires.yml", `
---
requires:
  capabilities:
    - method: GET
      path: /_unsupported_cap
"Dummy section":
  - do:
      info: {}
`, ts.URL, "8.15.5")

	_ = RunSpecFileWithVersion(t, "r68_file_awaits_fix.yml", `
---
setup:
  - skip:
      awaits_fix: "https://example.com/issue/1"
"Dummy section":
  - do:
      info: {}
`, ts.URL, "8.15.5")

	// 2. File-level requires failure (unsupported capability).
	_ = RunSpecFileWithVersion(t, "r68_file_requires_cap.yml", `
---
"Requires cap":
  - requires:
      capabilities:
        - method: GET
          path: /_unsupported_cap
  - do:
      info: {}
`, ts.URL, "8.15.5")

	// 3. Passing section + teardown + runtime awaits_fix/known_issues/cluster_features skip sections.
	rep := RunSpecFileWithVersion(t, "r68_sections_and_teardown.yml", `
---
setup:
  - do:
      indices.create:
        index: r68_test_idx
teardown:
  - do:
      indices.delete:
        index: r68_test_idx
        ignore: 404
"Pass section":
  - do:
      info: {}
  - is_true: ok
"Section awaits_fix skip":
  - skip:
      awaits_fix: "https://example.com/issue/2"
      reason: "muted upstream"
  - do:
      info: {}
"Section known_issues active skip":
  - skip:
      known_issues:
        - cluster_features: gte_v8.0.0
          fixed_by: gte_v9.0.0
  - do:
      info: {}
"Section capabilities skip":
  - skip:
      capabilities:
        - method: GET
          path: /_supported_cap
  - do:
      info: {}
"Section version skip":
  - skip:
      version: "8.0.0 - 8.99.99"
  - do:
      info: {}
`, ts.URL, "8.15.5")
	if rep.SectionsRun != 5 {
		t.Fatalf("expected 5 sections run, got %d", rep.SectionsRun)
	}
}

func TestRound68_BuildActionRequestEdgeCases(t *testing.T) {
	t.Parallel()

	ctx := newRunnerContext(http.DefaultClient, "http://127.0.0.1:9200")

	cases := []struct {
		action     string
		params     map[string]any
		wantMethod string
		wantPath   string
	}{
		{"security.update_api_key", map[string]any{"id": "k1"}, http.MethodPut, "/_security/api_key/k1"},
		{"security.bulk_put_role", nil, http.MethodPost, "/_security/role"},
		{"security.bulk_delete_role", nil, http.MethodDelete, "/_security/role"},
		{"connector.put", map[string]any{}, http.MethodPost, "/_connector"},
		{"connector.put", map[string]any{"connector_id": "c1"}, http.MethodPut, "/_connector/c1"},
		{"connector.secret_post", nil, http.MethodPost, "/_connector/_secret"},
		{"connector.secret_get", map[string]any{"secret_id": "s1"}, http.MethodGet, "/_connector/_secret/s1"},
		{"connector.secret_delete", map[string]any{"id": "s2"}, http.MethodDelete, "/_connector/_secret/s2"},
		{"connector.update_features", map[string]any{"connector_id": "c1"}, http.MethodPut, "/_connector/c1/_features"},
		{"connector.update_filtering_validation", map[string]any{"connector_id": "c1"}, http.MethodPut, "/_connector/c1/_filtering/_validation"},
		{"xpack-monitoring.bulk", map[string]any{"type": "shards"}, http.MethodPost, "/_xpack/monitoring/shards/_bulk"},
		{"xpack-monitoring.bulk", nil, http.MethodPost, "/_xpack/monitoring/_bulk"},
	}
	for _, tc := range cases {
		req, err := ctx.buildActionRequest(tc.action, tc.params)
		if err != nil {
			t.Fatalf("buildActionRequest(%s, %v) unexpected err: %v", tc.action, tc.params, err)
		}
		if req.method != tc.wantMethod || req.path != tc.wantPath {
			t.Fatalf("buildActionRequest(%s) = %s %s, want %s %s", tc.action, req.method, req.path, tc.wantMethod, tc.wantPath)
		}
	}

	errActions := []struct {
		action string
		params map[string]any
	}{
		{"security.update_api_key", nil},
		{"inference.delete", nil},
		{"inference.inference", nil},
		{"connector.secret_get", nil},
		{"connector.secret_delete", nil},
		{"connector.update_features", nil},
		{"connector.update_filtering_validation", nil},
	}
	for _, tc := range errActions {
		if _, err := ctx.buildActionRequest(tc.action, tc.params); err == nil {
			t.Fatalf("buildActionRequest(%s) expected missing param error", tc.action)
		}
	}
}

func TestRound68_SkipEvalTransformRegexLookupAndYAML(t *testing.T) {
	t.Parallel()

	// 1. lookupStashVar remote_cluster with/without port and empty key.
	ctxNoPort := newRunnerContext(http.DefaultClient, "https://es-node.internal")
	if v, ok := ctxNoPort.lookupStashVar("remote_cluster"); !ok || v != "https://es-node.internal:9200" {
		t.Fatalf("expected default :9200 remote_cluster, got %v %v", v, ok)
	}
	ctxBadURL := newRunnerContext(http.DefaultClient, "://bad")
	if v, ok := ctxBadURL.lookupStashVar("remote_cluster"); !ok || v != "http://conformance.local:9200" {
		t.Fatalf("expected fallback conformance.local:9200, got %v %v", v, ok)
	}
	if _, ok := ctxNoPort.lookupStashVar(""); ok {
		t.Fatalf("expected empty stash key to return false")
	}

	// 2. splitTransformArgs & evalTransformExpr error/edge branches.
	args := splitTransformArgs(`"a\"b", concat('x', 'y')`)
	if len(args) != 2 {
		t.Fatalf("expected 2 args, got %v", args)
	}
	if _, err := ctxNoPort.evalTransformExpr("bad_expr"); err == nil {
		t.Fatalf("expected error on invalid transform expr")
	}
	if _, err := ctxNoPort.evalTransformExpr("base64EncodeCredentials(only_one)"); err == nil {
		t.Fatalf("expected error on base64EncodeCredentials with 1 arg")
	}
	if _, err := ctxNoPort.evalTransformExpr("base64EncodeCredentials(missing_a, missing_b)"); err == nil {
		t.Fatalf("expected error on missing first arg")
	}
	ctxNoPort.lastResponse = map[string]any{"id": "u1"}
	if _, err := ctxNoPort.evalTransformExpr("base64EncodeCredentials(id, missing_b)"); err == nil {
		t.Fatalf("expected error on missing second arg")
	}
	if got, err := ctxNoPort.evalTransformExpr("base64EncodeCredentials(id, 'secret')"); err != nil || got == "" {
		t.Fatalf("expected valid base64EncodeCredentials, got %v err=%v", got, err)
	}
	if _, err := ctxNoPort.evalTransformExpr("concat(   )"); err == nil {
		t.Fatalf("expected error on empty concat")
	}

	// 3. extractInlineCommentsFlag & rewriteJavaEndAnchorForRE2 branches (runner.go:8270-8369).
	cleaned, enabledX := extractInlineCommentsFlag(`(?x)abc(?-x:def)(?ix-i)`)
	if !enabledX || strings.Contains(cleaned, "(?x)") {
		t.Fatalf("expected enabledX=true and x stripped, got %q %v", cleaned, enabledX)
	}
	rewritten := rewriteJavaEndAnchorForRE2(`[\]][[:alpha:]][=a=][.ch.]foo$\`, false)
	if !strings.Contains(rewritten, `[[:alpha:]]`) || !strings.HasSuffix(rewritten, `\`) {
		t.Fatalf("unexpected rewriteJavaEndAnchorForRE2 output: %q", rewritten)
	}

	// 4. lookupAllSegments slice & dotted fallback branches (runner.go:9750-9770).
	data := map[string]any{
		"a":   map[string]any{"b": "val"},
		"arr": []any{"x", "y"},
		"num": 42,
	}
	if got := lookupAllSegments(data, []string{"arr", "-1"}); len(got) != 1 || got[0] != "y" {
		t.Fatalf("expected negative index lookup 'y', got %v", got)
	}
	if got := lookupAllSegments(data, []string{"arr", "99"}); len(got) != 0 {
		t.Fatalf("expected nil for out-of-bounds slice index, got %v", got)
	}
	if got := lookupAllSegments(data, []string{"a.missing", "x"}); len(got) != 0 {
		t.Fatalf("expected nil for missing dotted fallback, got %v", got)
	}
	if got := lookupAllSegments(data, []string{"num", "child"}); len(got) != 0 {
		t.Fatalf("expected nil for non-container lookup, got %v", got)
	}

	// 5. evalSkipSpec awaits_fix / requires / known_issues / cluster_features branches.
	ctxSkip := newRunnerContext(http.DefaultClient, "http://127.0.0.1:9200")
	ctxSkip.targetVersion = "8.15.5"
	if r, skip := ctxSkip.evalSkipSpec(&SkipSpec{AwaitsFix: "gh-123"}, false); !skip || !strings.Contains(r, "awaits_fix") {
		t.Fatalf("expected awaits_fix skip when isRequires=false, got skip=%v r=%q", skip, r)
	}
	if _, skip := ctxSkip.evalSkipSpec(&SkipSpec{AwaitsFix: "gh-123"}, true); skip {
		t.Fatalf("expected awaits_fix ignored when isRequires=true")
	}
	if _, skip := ctxSkip.evalSkipSpec(&SkipSpec{
		KnownIssues: []KnownIssue{{ClusterFeatures: []string{"gte_v8.0.0"}, FixedBy: "gte_v8.10.0"}},
	}, false); skip {
		t.Fatalf("expected fixed known_issue not to skip")
	}
	if _, skip := ctxSkip.evalSkipSpec(&SkipSpec{
		ClusterFeatures: []string{"gte_v8.0.0", "nonexistent_feature_xyz"},
	}, false); skip {
		t.Fatalf("expected partial cluster_features not to skip when one is false")
	}

	// 6. YAML parser inline '---', inline anchor, escaped single/double quotes (yaml.go).
	docs, err := ParseYAMLDocuments("--- inline_doc: true\n--- a: 1\n")
	if err != nil || len(docs) != 2 {
		t.Fatalf("ParseYAMLDocuments failed: docs=%d err=%v", len(docs), err)
	}
	yamlInput := `---
setup:
  - do:
      info: {}
"Section one":
  - do:
      search:
        body:
          anchor_scalar: &anc "hello \
            world"
          single_esc: 'it''s'
          alias_val: *anc
`
	doc, err := ParseSpecFile(yamlInput)
	if err != nil {
		t.Fatalf("ParseSpecFile failed: %v", err)
	}
	if len(doc.Sections) == 0 {
		t.Fatalf("expected parsed sections from YAML")
	}
}
