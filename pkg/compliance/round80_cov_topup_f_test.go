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
	"io/fs"
	"net/http"
	"net/url"
	"testing"
	"testing/fstest"
)

type round80NilUnwrapHandler struct{}

func (round80NilUnwrapHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {}
func (round80NilUnwrapHandler) Unwrap() http.Handler                             { return nil }

type round80StaticRepoSetter struct{ round80NilUnwrapHandler }

func (round80StaticRepoSetter) SetStaticRepoSettings(settings map[string]any) {}

type round80WrapHandler struct{ next http.Handler }

func (h round80WrapHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.next.ServeHTTP(w, r)
}
func (h round80WrapHandler) Unwrap() http.Handler { return h.next }

func TestRound80TopF_YAMLAndScorecardHelpers(t *testing.T) {
	t.Parallel()

	// yaml.go: empty doc before real doc, '...' doc end, empty literal block scalar, multiline double-quoted trimming, map indent drop
	specYAML := "---\n---\nsetup:\n  - do:\n      indices.create:\n        index: idx1\n\"section1\":\n  - do:\n      search:\n        body: |\n  - match:\n      a: \"hello   \n        world\"\n  - set:\n      b:\n        nested: 1\n      c: 2\n...\n"
	doc, err := ParseSpecFile(specYAML)
	if err != nil || doc == nil {
		t.Fatalf("ParseSpecFile failed: %v", err)
	}
	// trailing backslash in double-quoted string
	if _, err := ParseYAMLDocuments("a: \"abc\\"); err == nil {
		t.Fatalf("expected error on trailing backslash in double-quoted string")
	}

	// scorecard.go: configureHandlerRemoteReindex nil Unwrap, findStaticRepoSettingsSetter
	configureHandlerRemoteReindex(round80NilUnwrapHandler{}, inProcessHandlerTransport{handler: round80NilUnwrapHandler{}})
	_ = findStaticRepoSettingsSetter(&http.Client{Transport: inProcessHandlerTransport{handler: round80StaticRepoSetter{}}})
	_ = findStaticRepoSettingsSetter(&http.Client{Transport: &inProcessHandlerTransport{handler: round80WrapHandler{next: round80StaticRepoSetter{}}}})
	_ = findStaticRepoSettingsSetter(&http.Client{Transport: &inProcessHandlerTransport{handler: round80StaticRepoSetter{}}})

	// extractDoStepActionName & isReadOnlySpecDocumentForSetupReuse & isApproximateAucRocNumericSection
	if got := extractDoStepActionName("not-an-ordered-map"); got != "" {
		t.Fatalf("expected empty action name, got %q", got)
	}
	if isReadOnlySpecDocumentForSetupReuse(doc) {
		t.Fatalf("expected false for setup with indices.create")
	}
	aucSec := SpecSection{
		Name: "auc",
		Steps: []SpecStep{
			{Op: "do", Value: &OrderedMap{Fields: []YAMLField{{Key: "ml.evaluate_data_frame", Value: &OrderedMap{}}}}},
			{Op: "match", Value: "bad"},
			{Op: "match", Value: &OrderedMap{Fields: []YAMLField{{Key: "outlier_detection.auc_roc.value", Value: 0.9}}}},
		},
	}
	if !isApproximateAucRocNumericSection(aucSec) {
		t.Fatalf("expected isApproximateAucRocNumericSection true")
	}

	// ScoreSuiteFS with FileFilter skipping everything
	memFS := fstest.MapFS{
		"cat/10_test.yml": &fstest.MapFile{Data: []byte("sec:\n  - do:\n      cluster.health: {}\n")},
	}
	sc, err := ScoreSuiteFS(SuiteOptions{
		NewHandler: func() http.Handler { return round80NilUnwrapHandler{} },
		FileFilter: func(path string) bool { return false },
	}, memFS)
	if err != nil {
		t.Fatalf("ScoreSuiteFS failed: %v", err)
	}
	if sc.TotalFiles != 0 {
		t.Fatalf("expected 0 files with false FileFilter, got %d", sc.TotalFiles)
	}
	_ = fs.FileMode(0)
}

func TestRound80TopF_RunnerHelpersAndSchemaValidator(t *testing.T) {
	t.Parallel()

	// runner.go helpers
	if got := stripOptionalRegexSlashes("/hello/"); got != "hello" {
		t.Fatalf("expected hello, got %q", got)
	}
	if got := stripESCommentsMode("abc\\"); got != "abc\\" {
		t.Fatalf("expected trailing backslash preserved, got %q", got)
	}
	if _, ok := extractInlineCommentsFlag("(?-)abc"); ok {
		t.Fatalf("expected false for empty inline flag")
	}
	_ = int64ToExactInt(42)

	ctx := newRunnerContext(nil, "http://localhost:9200")
	ctx.targetVersion = "8.11.0"
	if _, ok := ctx.evalSkipSpec(&SkipSpec{Version: "8.0.0 - 8.5.0"}, false); ok {
		t.Fatalf("expected false for out-of-range version")
	}
	ctx.stash["k1"] = "v1"
	if v, ok := ctx.resolveTransformValue("$k1"); !ok || v != "v1" {
		t.Fatalf("expected stashed v1, got %v ok=%v", v, ok)
	}
	if _, ok := ctx.lookupStashPathValue("plain"); ok {
		t.Fatalf("expected false for non-$ stash lookup")
	}
	if _, err := ctx.evalTransformExpr("response.missing_field"); err == nil {
		t.Fatalf("expected error on missing transform_and_set path")
	}
	ctx.lastBodyKind = bodyKindNone
	_, _, _ = ctx.resolveResponseRootAndSegments("a.b")
	if _, ok := ctx.lookupResponsePath("a.b"); ok {
		t.Fatalf("expected false for missing response path")
	}
	_, _ = lookupSegments(map[string]any{"a": 1}, nil)
	if res := lookupAllSegments(nil, []string{"a"}); res != nil {
		t.Fatalf("expected nil for nil cur")
	}
	_ = ctx.execExists(nil)
	if _, ok := compareAsNumbers(1, nil); ok {
		t.Fatalf("expected false for nil b compareAsNumbers")
	}
	if _, ok := compareAsNumbers(nil, 1); ok {
		t.Fatalf("expected false for nil a compareAsNumbers")
	}
	if _, ok := parseComplianceTimestampR69(nil); ok {
		t.Fatalf("expected false for nil parseComplianceTimestampR69")
	}
	if iv, ok := toInt(uint64(42)); !ok || iv != 42 {
		t.Fatalf("expected uint64(42) -> 42, got %v ok=%v", iv, ok)
	}
	if !valuesEqual(struct{ A int }{1}, struct{ A int }{1}) {
		t.Fatalf("expected equal structs")
	}
	if _, kind := parseResponsePayloadWithContentType("null", "application/json"); kind != bodyKindJSONNull {
		t.Fatalf("expected bodyKindJSONNull, got %v", kind)
	}

	// Additional runner.go helpers
	ctx.stash["m"] = map[string]any{"x": "y"}
	_ = ctx.expandStashString("$m")
	_ = singleVersionInRange("8.11.0", "8.0.0")
	_, _ = ctx.resolveTransformValue("$m.x")
	_, _ = ctx.evalTransformExpr("response.a")
	_, _ = ctx.lookupResponsePath("a.b")
	_, _ = lookupSegments(map[string]any{}, []string{})
	ctxSrv := newRunnerContext(&http.Client{Transport: inProcessHandlerTransport{handler: round80NilUnwrapHandler{}}}, "http://conformance.local")
	_, _, _ = ctxSrv.rawHTTPWithContentType("GET", "/_search", url.Values{"wait_for_completion": {"false"}}, nil, nil, false)
	_ = DefaultSupportedClusterFeaturesForVersion("")
}

func TestRound80TopF_SchemaValidatorAndYAML(t *testing.T) {
	t.Parallel()

	// schemavalidator.go: L170 bad literal_value decode
	var expr specTypeExpr
	_ = expr.UnmarshalJSON([]byte(`{"kind":"literal_value","value":`))

	// schemavalidator.go: L388, L641, L660, L762, L791, L934, L1044, L1210
	rawSchema := `{
		"endpoints": [{
			"name": "ep1",
			"urls": [{"methods": ["GET"], "path": "/_x"}],
			"response": {
				"kind": "single_body",
				"body": {"kind": "instance_of", "type": {"namespace": "x", "name": "Child"}}
			}
		}],
		"types": [
			{
				"kind": "interface",
				"name": {"namespace": "x", "name": "Parent"},
				"properties": [{"name": "p", "type": {"kind": "instance_of", "type": {"namespace": "_builtins", "name": "string"}}, "required": false}],
				"additionalProperties": {
					"key": {"kind": "instance_of", "type": {"namespace": "x", "name": "KeyEnum"}},
					"value": {"kind": "instance_of", "type": {"namespace": "_builtins", "name": "integer"}}
				}
			},
			{
				"kind": "interface",
				"name": {"namespace": "x", "name": "Child"},
				"inherits": {"type": {"namespace": "x", "name": "Parent"}},
				"generics": [{"namespace": "x", "name": "T"}],
				"properties": [
					{"name": "d", "type": {"kind": "dictionary_of", "key": {"kind": "instance_of", "type": {"namespace": "_builtins", "name": "string"}}, "value": {"kind": "instance_of", "type": {"namespace": "_builtins", "name": "integer"}}}, "required": false},
					{"name": "e", "type": {"kind": "instance_of", "type": {"namespace": "x", "name": "MyEnum"}}, "required": false},
					{"name": "u", "type": {"kind": "union_of", "items": [{"kind": "instance_of", "type": {"namespace": "x", "name": "T"}}]}, "required": false}
				]
			},
			{
				"kind": "enum",
				"name": {"namespace": "x", "name": "MyEnum"},
				"is_open": false,
				"members": [{"name": "alpha"}, {"name": "true"}]
			},
			{
				"kind": "enum",
				"name": {"namespace": "x", "name": "KeyEnum"},
				"is_open": false,
				"members": [{"name": "k1"}]
			}
		]
	}`
	v, err := ParseSpecSchemaValidator([]byte(rawSchema))
	if err != nil {
		t.Fatalf("ParseSpecSchemaValidator failed: %v", err)
	}
	// L388: unknown candidate endpoint
	_ = v.MatchEndpoint("GET", "/_x", "no_such_ep")
	// L641 & L660: substituteTypeExpr empty array_of / union_of
	_ = substituteTypeExpr(specTypeExpr{Kind: "array_of"}, nil)
	_ = substituteTypeExpr(specTypeExpr{Kind: "union_of"}, nil)
	// L762: dictionary_of bad value
	_ = v.ValidateEndpointResponse("ep1", []byte(`{"d": {"k1": "not_int"}}`))
	// L1044: additionalProperties bad key + L934 inherited additionalProperties
	_ = v.ValidateEndpointResponse("ep1", []byte(`{"bad_key": 1}`))
	// L1210: bool value against enum with non-bool member "alpha" before "true"
	_ = v.ValidateEndpointResponse("ep1", []byte(`{"e": true}`))
	// L791: generic binding substitution in validateTypeExpr
	_ = v.validateTypeExpr("u", "hi", specTypeExpr{Kind: "instance_of", Type: &specTypeName{Namespace: "x", Name: "T"}}, map[specTypeKey]specTypeExpr{{Namespace: "x", Name: "T"}: {Kind: "instance_of", Type: &specTypeName{Namespace: "_builtins", Name: "string"}}}, 0)

	// yaml.go: multiline scalar terminated by blank/comment/--- and indented map empty key + block scalar err
	_, _ = ParseYAMLDocuments("key: line1\n\n  line2\n  # comment stops\nother: val\n")
	_, _ = ParseYAMLDocuments("key: line1\n  line2\n---\n")
	_, _ = ParseYAMLDocuments("parent:\n  empty_sub:\nnext_root: 1\n")
	_, _ = ParseYAMLDocuments("bad_block: |\n  \x00\n")
	_, _ = ParseSpecFile("---\n\"bad\":\n  - do:\n      search:\n        body:\n          query: {\n")

	// scorecard.go:607 parseSpecFileSafe
	_, _ = parseSpecFileSafe("---\n\"s\":\n  - do:\n      ping: {}\n")
	// scorecard.go:1122-1182 panic recovery in setup/section/cleanup inside executeReadOnlyFileWithSharedSetupAndAuth
	scDoc := &SpecDocument{
		Setup: []SpecStep{
			{Op: "do", Value: map[string]any{"search": map[string]any{}}},
		},
		Sections: []SpecSection{
			{
				Name:  "sec_panic",
				Steps: []SpecStep{{Op: "do", Value: map[string]any{"search": map[string]any{}}}},
			},
		},
	}
	sc := &SuiteScorecard{}
	cs := &CategoryScore{}
	executeReadOnlyFileWithSharedSetupAndAuth(
		nil,
		func() (http.Handler, func()) {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					panic("boom")
				}), func() {
					panic("cleanup_boom")
				}
		},
		nil, "8.11.0", "", nil, nil, "cat/p.yml", "cat", scDoc, sc, cs, func(_, _, _, _ string) {},
	)
	scDocSec := &SpecDocument{
		Sections: []SpecSection{
			{
				Name:  "sec_panic",
				Steps: []SpecStep{{Op: "do", Value: map[string]any{"search": map[string]any{}}}},
			},
		},
	}
	executeReadOnlyFileWithSharedSetupAndAuth(
		func() http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				panic("sec_boom")
			})
		},
		nil, nil, "8.11.0", "", nil, nil, "cat/p2.yml", "cat", scDocSec, sc, cs, func(_, _, _, _ string) {},
	)
}
