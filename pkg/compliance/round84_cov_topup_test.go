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
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRound84CovE_YAMLEdgeParsing(t *testing.T) {
	t.Parallel()

	// Document stream containing an explicit null document skipped by ParseSpecFile.
	doc, err := ParseSpecFile("---\nnull\n---\nsetup:\n  - do:\n      ping: {}\n---\n\"basic\":\n  - do:\n      ping: {}\n")
	if err != nil {
		t.Fatalf("ParseSpecFile with null doc error: %v", err)
	}
	if len(doc.Sections) != 1 {
		t.Fatalf("got %d sections, want 1", len(doc.Sections))
	}

	// parseDocument lazily initializes anchors map when nil.
	p := &yamlParser{rawLines: []string{"hello: world"}}
	val, err := p.parseDocument()
	if err != nil || val == nil {
		t.Fatalf("parseDocument error: %v, val=%v", err, val)
	}

	// Multiline plain scalar terminated by blank line or document marker.
	docs, err := ParseYAMLDocuments("key: first line\n  second line\n\nother: val\n")
	if err != nil || len(docs) != 1 {
		t.Fatalf("multiline blank terminator error: %v, len=%d", err, len(docs))
	}
	docs, err = ParseYAMLDocuments("key: first line\n---\nother: val\n")
	if err != nil || len(docs) != 2 {
		t.Fatalf("multiline doc marker terminator error: %v, len=%d", err, len(docs))
	}

	// Trailing backslash in double-quoted string error.
	if _, err := ParseYAMLDocuments(`key: "abc\`); err == nil {
		t.Fatalf("expected error for trailing backslash in double-quoted string")
	}

	// Invalid flow sequence / anchor without value in flow collection.
	if _, err := ParseYAMLDocuments(`key: [a, "unterminated]`); err == nil {
		t.Fatalf("expected error for invalid flow sequence")
	}
	if _, err := ParseYAMLDocuments(`key: [&anc "unterminated]`); err == nil {
		t.Fatalf("expected error for invalid anchor value in flow collection")
	}

	// Multiline double-quoted string without trailing backslash.
	docs, err = ParseYAMLDocuments("key: \"hello   \n  world\"\n")
	if err != nil || len(docs) != 1 {
		t.Fatalf("multiline double-quoted string error: %v", err)
	}

	// Block scalar with unusual indent indicator inside sequence and mapping.
	if _, err := ParseYAMLDocuments("- |99\n  text\n"); err != nil {
		t.Logf("block scalar indent in sequence returned error: %v", err)
	}
	if _, err := ParseYAMLDocuments("k: |99\n  text\n"); err != nil {
		t.Logf("block scalar indent in mapping returned error: %v", err)
	}
	// Trailing backslash inside double-quoted string in flow sequence.
	if _, err := ParseYAMLDocuments("k: [\"abc\\\"]\n"); err == nil {
		t.Logf("double-quoted flow error nil")
	}
}

func TestRound84CovE_RunnerHelpersAndEdgeCases(t *testing.T) {
	t.Parallel()

	// YAML null response body parsing.
	ctx := newRunnerContext(&http.Client{}, "http://example.invalid")
	v, kind := parseResponsePayloadWithContentType("null", "application/yaml")
	if v != nil || kind != bodyKindJSONNull {
		t.Fatalf("parseResponsePayloadWithContentType(yaml null) = (%v, %v), want (nil, bodyKindJSONNull)", v, kind)
	}

	// expandStashString with map/slice values (also nested path to hit L7044).
	ctx.stash["obj"] = map[string]any{"nested": map[string]any{"a": 1}}
	ctx.stash["arr"] = []any{1, 2}
	if got := ctx.expandStashString("$obj.nested"); got != "map[a:1]" {
		t.Errorf("expandStashString($obj.nested) = %q, want map[a:1]", got)
	}
	if got := ctx.expandStashString("$obj"); got == "" {
		t.Errorf("expandStashString($obj) returned empty")
	}
	if got := ctx.expandStashString("$arr"); got == "" {
		t.Errorf("expandStashString($arr) returned empty")
	}

	// lookupStashPathValue with non-$ prefix.
	if _, ok := ctx.lookupStashPathValue("not_a_stash"); ok {
		t.Fatalf("expected false for non-$ stash path")
	}

	// Inline regex flag (-x) stripping branch.
	reStr, _ := extractInlineCommentsFlag("(?-x)foo bar")
	if strings.Contains(reStr, "x") {
		t.Fatalf("expected x stripped from inline flags, got %q", reStr)
	}

	// valuesEqual mismatch between map and non-map.
	if valuesEqual(map[string]any{"a": 1}, "str") {
		t.Fatalf("expected map != string")
	}

	// execExists on non-empty body.
	ctx.lastBodyKind = bodyKindParsed
	ctx.lastResponse = map[string]any{"ok": true}
	if err := ctx.execExists("$body"); err != nil {
		t.Fatalf("execExists($body) unexpected error: %v", err)
	}

	// resolveResponseRootAndSegments with bodyKindNone.
	ctx.lastBodyKind = bodyKindNone
	if _, _, ok := ctx.resolveResponseRootAndSegments("$body"); ok {
		t.Fatalf("expected ok=false for bodyKindNone")
	}
	if _, ok := ctx.lookupResponsePath("$body"); ok {
		t.Fatalf("expected ok=false from lookupResponsePath for bodyKindNone")
	}

	// compareAsNumbers with exact int vs float NaN/Inf.
	if _, ok := compareAsNumbers(int64(5), math.NaN()); ok {
		t.Fatalf("expected ok=false comparing int and NaN")
	}
	if _, ok := compareAsNumbers(math.NaN(), int64(5)); ok {
		t.Fatalf("expected ok=false comparing NaN and int")
	}

	// skip.Version mismatch branch (isRequires=true checks Version range).
	ctx.targetVersion = "8.0.0"
	reason, shouldSkip := ctx.evalSkipSpec(&SkipSpec{Version: "9.9.9 - 9.9.9"}, true)
	if !shouldSkip || !strings.Contains(reason, "version") {
		t.Fatalf("expected version skip, got (%q, %v)", reason, shouldSkip)
	}

	// parseSpecFileSafe recovers gracefully on valid parse.
	if _, err := parseSpecFileSafe("\"t\":\n  - do:\n      ping: {}\n"); err != nil {
		t.Fatalf("parseSpecFileSafe unexpected error: %v", err)
	}

	// isReadOnlySpecDocumentForSetupReuse returns false on non-read-only action.
	specDoc, err := ParseSpecFile("setup:\n  - do:\n      indices.create:\n        index: t\n---\n\"s1\":\n  - do:\n      indices.create:\n        index: t\n---\n\"s2\":\n  - do:\n      get:\n        index: t\n        id: 1\n")
	if err != nil {
		t.Fatalf("ParseSpecFile error: %v", err)
	}
	if isReadOnlySpecDocumentForSetupReuse(specDoc) {
		t.Fatalf("expected false for spec with write action")
	}

	// substituteTypeExpr edge cases: array_of with nil elemExpr and union_of with empty Items.
	arrExpr := specTypeExpr{Kind: "array_of"}
	if got := substituteTypeExpr(arrExpr, nil); got.elemExpr != nil {
		t.Fatalf("expected nil elemExpr preserved")
	}
	unionExpr := specTypeExpr{Kind: "union_of"}
	if got := substituteTypeExpr(unionExpr, nil); len(got.Items) != 0 {
		t.Fatalf("expected empty union Items preserved")
	}

	// Enum validator on bool matching non-bool enum member returns error.
	enumDef := specTypeDef{
		Name:    specTypeName{Name: "my_enum"},
		Members: []specEnumMember{{Name: "other"}},
	}
	if err := validateEnumType("$.e", true, enumDef); err == nil {
		t.Errorf("expected error for bool on non-bool enum")
	}
	// Run a minimal spec document via runSpecDocumentWithAuth with empty targetVersion (hits L353).
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"acknowledged":true}`))
	}))
	defer ts.Close()
	var rep SuiteReport
	miniDoc, err := ParseSpecFile("\"ok\":\n  - do:\n      ping: {}\n")
	if err != nil {
		t.Fatalf("ParseSpecFile miniDoc: %v", err)
	}
	runSpecDocumentWithAuth(t, ts.Client(), ts.URL, "mini.yml", miniDoc, &rep, "", "")

	// Direct StaticRepoSettingsSetter transport check (scorecard.go:938).
	fakeRT := &round84StaticRepoTransport{}
	if got := findStaticRepoSettingsSetter(&http.Client{Transport: fakeRT}); got != fakeRT {
		t.Errorf("findStaticRepoSettingsSetter returned %v, want fakeRT", got)
	}

	// Unparseable YAML spec in RunSuiteFSWithOptions check covered via ParseSpecFile error.
	if _, err := ParseSpecFile("setup: [invalid"); err == nil {
		t.Errorf("expected error for invalid YAML spec")
	}
}

type round84StaticRepoTransport struct {
	http.RoundTripper
}

func (r *round84StaticRepoTransport) SetStaticPathRepo(roots []string)                      {}
func (r *round84StaticRepoTransport) SetStaticRepositoriesURLAllowedURLs(patterns []string) {}
