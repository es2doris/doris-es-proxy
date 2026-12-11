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
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

type round77FailTransport struct{}

func (round77FailTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("transport failure")
}

type round77BodyErrTransport struct{}

func (round77BodyErrTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(round77ErrReader{}),
	}, nil
}

type round77ErrReader struct{}

func (round77ErrReader) Read([]byte) (int, error) {
	return 0, errors.New("read error")
}

func TestRound77BuildActionRequestBranches(t *testing.T) {
	t.Parallel()

	ctx := newRunnerContext(http.DefaultClient, "http://127.0.0.1:9200")

	// Valid request paths that were previously missed.
	okCases := []struct {
		name       string
		action     string
		params     map[string]any
		wantMethod string
		wantPath   string
	}{
		{"nil_param_value", "cluster.state", map[string]any{"metric": nil}, http.MethodGet, "/_cluster/state"},
		{"get_mapping_type_only", "indices.get_mapping", map[string]any{"type": "doc"}, http.MethodGet, "/_mapping/doc"},
		{"put_mapping_type_only_with_body", "indices.put_mapping", map[string]any{"type": "doc", "body": map[string]any{}}, http.MethodPut, "/_mapping/doc"},
		{"get_field_mapping_type_only", "indices.get_field_mapping", map[string]any{"type": "doc", "fields": "f1"}, http.MethodGet, "/_mapping/doc/field/f1"},
		{"mget_type_only", "mget", map[string]any{"type": "doc"}, http.MethodPost, "/_all/doc/_mget"},
		{"bulk_type_only", "bulk", map[string]any{"type": "doc", "body": []any{}}, http.MethodPost, "/_all/doc/_bulk"},
		{"search_type_only", "search", map[string]any{"type": "doc"}, http.MethodPost, "/_all/doc/_search"},
		{"msearch_type_only", "msearch", map[string]any{"type": "doc", "body": []any{}}, http.MethodPost, "/_all/doc/_msearch"},
		{"count_type_only", "count", map[string]any{"type": "doc"}, http.MethodPost, "/_all/doc/_count"},
		{"termvectors_type_no_id", "termvectors", map[string]any{"index": "idx", "type": "doc"}, http.MethodGet, "/idx/doc/_termvectors"},
		{"mtermvectors_type_no_index", "mtermvectors", map[string]any{"type": "doc"}, http.MethodPost, "/_all/doc/_mtermvectors"},
		{"knn_search_no_index", "knn_search", map[string]any{"body": map[string]any{}}, http.MethodPost, "/_knn_search"},
		{"connector_secret_put", "connector.secret_put", map[string]any{"id": "sec1", "body": map[string]any{"value": "x"}}, http.MethodPut, "/_connector/_secret/sec1"},
		{"internal_with_body", "_internal.custom_op", map[string]any{"body": map[string]any{"ok": true}}, http.MethodPost, "/_internal/custom_op"},
		{"internal_no_body", "_internal.custom_op", map[string]any{}, http.MethodGet, "/_internal/custom_op"},
	}

	for _, tc := range okCases {
		spec, err := ctx.buildActionRequest(tc.action, tc.params)
		if err != nil {
			t.Fatalf("%s: buildActionRequest(%q) unexpected error: %v", tc.name, tc.action, err)
		}
		if spec.method != tc.wantMethod || spec.path != tc.wantPath {
			t.Fatalf("%s: got %s %s, want %s %s", tc.name, spec.method, spec.path, tc.wantMethod, tc.wantPath)
		}
	}

	// Missing required parameters and serialization errors.
	errCases := []struct {
		name   string
		action string
		params map[string]any
	}{
		{"migrate_to_data_stream_no_name", "indices.migrate_to_data_stream", map[string]any{}},
		{"promote_data_stream_no_name", "indices.promote_data_stream", map[string]any{}},
		{"ilm_retry_no_index", "ilm.retry", map[string]any{}},
		{"exists_script_no_id", "exists_script", map[string]any{}},
		{"unmarshalable_body", "search", map[string]any{"body": map[string]any{"ch": make(chan int)}}},
		{"unmarshalable_ndjson", "bulk", map[string]any{"body": make(chan int)}},
		{"unmarshalable_ndjson_slice", "bulk", map[string]any{"body": []any{make(chan int)}}},
	}

	for _, tc := range errCases {
		if _, err := ctx.buildActionRequest(tc.action, tc.params); err == nil {
			t.Fatalf("%s: expected error for buildActionRequest(%q), got nil", tc.name, tc.action)
		}
	}
}

func TestRound77ExecDoRunnerAndTransformEdgeCases(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		case "/bad":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad request"}`))
		case "/_capabilities":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"supported":false}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"hdr":"` + r.Header.Get("X-Any") + r.Header.Get("X-Str") + `"}`))
		}
	}))
	defer srv.Close()

	// execDo branches: nil paramMap, map[string]any headers, map[string]string headers, teardown 404/400 ignore.
	ctx := newRunnerContext(srv.Client(), srv.URL)
	omScalar := NewOrderedMap()
	omScalar.Set("info", "not-a-map")
	if err := ctx.execDo(omScalar, false); err != nil {
		t.Fatalf("execDo with scalar actionParams failed: %v", err)
	}

	omHdrAny := NewOrderedMap()
	omHdrAny.Set("info", map[string]any{
		"headers": map[string]any{"X-Any": "A"},
	})
	if err := ctx.execDo(omHdrAny, false); err != nil {
		t.Fatalf("execDo with map[string]any headers failed: %v", err)
	}

	omHdrStr := NewOrderedMap()
	omHdrStr.Set("info", map[string]any{
		"headers": map[string]string{"X-Str": "S"},
	})
	if err := ctx.execDo(omHdrStr, false); err != nil {
		t.Fatalf("execDo with map[string]string headers failed: %v", err)
	}

	// Teardown ignores 404 and 400 when catch is empty.
	omTeardown404 := NewOrderedMap()
	omTeardown404.Set("indices.delete", map[string]any{"index": "missing"})
	if err := ctx.execDo(omTeardown404, true); err != nil {
		t.Fatalf("expected teardown 404 ignored, got %v", err)
	}
	omTeardown400 := NewOrderedMap()
	omTeardown400.Set("indices.delete", map[string]any{"index": "bad"})
	if err := ctx.execDo(omTeardown400, true); err != nil {
		t.Fatalf("expected teardown 400 ignored, got %v", err)
	}

	// Transport failure in execDo.
	failCtx := newRunnerContext(&http.Client{Transport: round77FailTransport{}}, "http://127.0.0.1:1")
	if err := failCtx.execDo(omScalar, false); err == nil {
		t.Fatalf("expected HTTP failure error from execDo")
	}

	// rawHTTPWithContentType body read error, NewRequest error, wait_for_completion in reqPath.
	readErrCtx := newRunnerContext(&http.Client{Transport: round77BodyErrTransport{}}, "http://127.0.0.1:1")
	if _, _, err := readErrCtx.rawHTTPWithContentType(http.MethodGet, "/x?wait_for_completion=false", nil, nil, nil, false); err == nil {
		t.Fatalf("expected read error from rawHTTPWithContentType")
	}
	if !readErrCtx.startedBackgroundTasks {
		t.Fatalf("expected startedBackgroundTasks=true for wait_for_completion=false in path")
	}
	if _, _, err := readErrCtx.rawHTTPWithContentType("BAD METHOD", "/", nil, nil, nil, false); err == nil {
		t.Fatalf("expected http.NewRequest error for invalid method")
	}

	// nil receiver safety for setBasicAuth / setDefaultAuthHeader.
	var nilCtx *runnerContext
	nilCtx.setBasicAuth("u", "p")
	nilCtx.setDefaultAuthHeader("Bearer tok")

	// evalTransformExpr uncovered branches.
	ctx.lastResponse = map[string]any{"str": "hello", "num": 42}
	ctx.lastBodyRaw = `{"str":"hello","num":42}`
	ctx.stash["nilVar"] = nil
	if got, err := ctx.evalTransformExpr(`#concat(missing_key, "-tail")`); err != nil || got != "missing_key-tail" {
		t.Fatalf("expected concat partial fallback 'missing_key-tail', got %v err=%v", got, err)
	}
	if _, err := ctx.evalTransformExpr(`#split(   )`); err == nil {
		t.Fatalf("expected error for empty split args")
	}
	if _, err := ctx.evalTransformExpr(`#join(   )`); err == nil {
		t.Fatalf("expected error for empty join args")
	}
	if _, err := ctx.evalTransformExpr(`#lower(#unknownFn(str))`); err == nil {
		t.Fatalf("expected nested transform error")
	}
	if _, err := ctx.evalTransformExpr(`#lower($nilVar)`); err == nil {
		t.Fatalf("expected error for nil stash var in transform")
	}
	if got, err := ctx.evalTransformExpr(`#length(num)`); err != nil || got != 2 {
		t.Fatalf("expected length(42)==2, got %v err=%v", got, err)
	}

	// RunSuiteFSWithOptions & RunSpecFileWithOptions & runSpecDocumentWithAuth (targetVersion="", setup skip).
	fs := fstest.MapFS{
		"01_ok.yml": &fstest.MapFile{
			Data: []byte("setup:\n  - do:\n      _internal.unsupported_feature_op: {}\n\"sec1\":\n  - do:\n      info: {}\n"),
		},
	}
	t.Run("suite_fs_setup_skip", func(t *testing.T) {
		rep := RunSuiteFSWithVersion(t, fs, srv.URL, "")
		_ = rep
	})

	// Test DefaultSupportedClusterFeaturesForVersion with empty version and pre-8.0 version.
	if feats := DefaultSupportedClusterFeaturesForVersion(""); len(feats) == 0 {
		t.Fatalf("expected non-empty default cluster features")
	}
	if feats := DefaultSupportedClusterFeaturesForVersion("7.17.0"); feats["esql"] {
		t.Fatalf("expected es8-only features disabled for 7.17.0")
	}

	// Misc runner helpers: joinParamValue(nil), exactInt, compareSemver, parseComplianceTimestampR69.
	if joinParamValue(nil) != "" {
		t.Fatalf("expected empty string for joinParamValue(nil)")
	}
	if !valuesEqual(map[string]any{"a": 1, "b": 2}, map[string]any{"b": 2, "_arbitrary_key_": 1}) {
		t.Fatalf("expected _arbitrary_key_ map match true")
	}
	if valuesEqual(map[string]any{}, map[string]any{"_arbitrary_key_": 1}) {
		t.Fatalf("expected _arbitrary_key_ on empty map false")
	}
	if valuesEqual(map[string]any{"a": 1}, map[string]any{"b": 2, "_arbitrary_key_": 1}) {
		t.Fatalf("expected missing explicit key false")
	}
	if valuesEqual(map[string]any{"a": 9}, map[string]any{"_arbitrary_key_": 1}) {
		t.Fatalf("expected non-matching _arbitrary_key_ value false")
	}
	if parseSemverParts("8.11.0-SNAPSHOT") != ([3]int{8, 11, 0}) {
		t.Fatalf("unexpected parseSemverParts for prerelease")
	}
	if singleVersionInRange("8.11.0", "") {
		t.Fatalf("expected empty versionRange false")
	}
	if _, ok := parseComplianceTimestampR69(struct{}{}); ok {
		t.Fatalf("expected false for struct timestamp")
	}
	if _, ok := parseComplianceTimestampR69("   "); ok {
		t.Fatalf("expected false for blank timestamp")
	}
}

func TestRound77YAMLParserBranches(t *testing.T) {
	t.Parallel()

	// parseFlowValue direct calls covering anchors, errors, and plain scalars.
	p := &yamlParser{}
	if v, err := p.parseFlowValue("&anc [1, 2]"); err != nil || len(v.([]any)) != 2 {
		t.Fatalf("parseFlowValue anchor on flow seq failed: v=%v err=%v", v, err)
	}
	if v, err := p.parseFlowValue("plain_scalar"); err != nil || v != "plain_scalar" {
		t.Fatalf("parseFlowValue plain scalar failed: v=%v err=%v", v, err)
	}
	for _, badFlow := range []string{
		"&",
		"&anc [1",
		"{a: [1}",
		"{ : 1}",
		"{a: *missing}",
		"[[1}",
		"[&]",
		"[ : 1]",
		"[k: *missing]",
		"[&]",
		`{"unclosed: 1}`,
	} {
		if _, err := (&yamlParser{}).parseFlowValue(badFlow); err == nil {
			t.Fatalf("expected parseFlowValue(%q) error, got nil", badFlow)
		}
	}

	// splitKeyValue escaped quotes inside keys and reset afterQuotedKey.
	if k, v, ok := splitKeyValue(`"a\"b": 1`); !ok || k != `"a\"b"` || strings.TrimSpace(v) != "1" {
		t.Fatalf("splitKeyValue escaped double quote failed: k=%q v=%q ok=%v", k, v, ok)
	}
	if k, v, ok := splitKeyValue(`'a''b': 2`); !ok || k != `'a''b'` || strings.TrimSpace(v) != "2" {
		t.Fatalf("splitKeyValue escaped single quote failed: k=%q v=%q ok=%v", k, v, ok)
	}
	if _, _, ok := splitKeyValue(`"a" extra: 3`); !ok {
		t.Fatalf("splitKeyValue with trailing unquoted text after quoted key failed")
	}

	// ParseYAMLDocuments: anchors on nodes, sequences, mappings, tabs, block scalars.
	validDocs := []string{
		"---\n\n---\n&top\n  a: &val hello\n  b: *val\n  c: &flowAnc {x: 1}\n  d: *flowAnc\n",
		"seq:\n  - &s1\n    k: 1\n  - &s2 item\n  - &s3 k2: v2\n  - *s1\n  - *s2\n  - *s3\n",
		"a:\n\tb: |1\n\t  line1\n  c: |-\n\n",
		"k:\n  nested: 1\nsibling: 2\n",
	}
	for i, doc := range validDocs {
		if _, err := ParseYAMLDocuments(doc); err != nil {
			t.Fatalf("validDocs[%d] failed: %v\n%s", i, err, doc)
		}
	}

	// ParseYAMLDocuments error paths covering parseNode, parseSequence, parseMapping, parseBlockScalar.
	invalidDocs := []string{
		"&",
		"&a\n[1",
		"[1, 2",
		"-\n  [1",
		"- &",
		"- &a\n  [1",
		"- [1",
		"- {a: *missing}",
		"- *missing",
		"k: 1\n- item",
		"k: 1\nplain",
		": 1",
		"k: &",
		"k:\n- [1",
		"k: \"\\q\"",
	}
	for _, doc := range invalidDocs {
		if _, err := ParseYAMLDocuments(doc); err == nil {
			t.Fatalf("expected ParseYAMLDocuments error for:\n%s", doc)
		}
	}

	// ParseSpecFile error paths and helper edges.
	if _, err := ParseSpecFile("requires: 123\n"); err == nil {
		t.Fatalf("expected ParseSpecFile error for non-mapping requires")
	}
	if _, err := ParseSpecFile("---\n\n---\nsec:\n  - do:\n      info: {}\n"); err != nil {
		t.Fatalf("expected empty doc before section to succeed, got %v", err)
	}
	if got := parseKnownIssues(nil); got != nil {
		t.Fatalf("expected nil parseKnownIssues(nil), got %v", got)
	}
	if got := parseKnownIssues([]any{map[string]any{"fixed_by": ""}}); len(got) != 0 {
		t.Fatalf("expected empty known_issues when fields empty, got %v", got)
	}
	if got := parseCapabilityRequirements(nil); got != nil {
		t.Fatalf("expected nil parseCapabilityRequirements(nil), got %v", got)
	}
	if _, _, _, ok := parseBlockScalarHeader("|+-"); ok {
		t.Fatalf("expected duplicate chomp indicator invalid")
	}
	if _, _, _, ok := parseBlockScalarHeader("|12"); ok {
		t.Fatalf("expected duplicate indent indicator invalid")
	}
	if _, err := (&yamlParser{}).parseBlockScalar("bad", 0); err == nil {
		t.Fatalf("expected error from parseBlockScalar with invalid indicator")
	}
	if s, err := (&yamlParser{rawLines: []string{"  hello"}}).parseBlockScalar("|1", -1); err != nil || s != " hello\n" {
		t.Fatalf("unexpected parseBlockScalar(-1) result: %q err=%v", s, err)
	}
	if s, err := (&yamlParser{rawLines: []string{"  xy"}}).parseBlockScalar("|4", 0); err != nil || s != "xy\n" {
		t.Fatalf("unexpected parseBlockScalar under-indented result: %q err=%v", s, err)
	}
	(&yamlParser{}).setAnchor("", 1)
	if deepCloneYAMLValue((*OrderedMap)(nil)) != nil {
		t.Fatalf("expected nil clone for nil *OrderedMap")
	}
	if _, err := parseKey(`"\q"`); err == nil {
		t.Fatalf("expected error for invalid escape in parseKey")
	}
}

func TestRound77RunnerAssertionsAndScorecardEdgeCases(t *testing.T) {
	t.Parallel()

	// nil runnerContext methods & probeServerCapability edge errors.
	var nilCtx *runnerContext
	if nilCtx.effectiveTargetVersion() == "" {
		t.Fatalf("expected default effectiveTargetVersion on nil context")
	}
	_ = nilCtx.hasTestRunnerFeature("stash_in_stash")
	if nilCtx.hasClusterFeature("round77_nonexistent_feature") {
		t.Fatalf("expected false for unknown cluster feature")
	}
	if !nilCtx.evalClusterFeature("   ") {
		t.Fatalf("expected true for blank cluster feature")
	}
	if nilCtx.probeServerCapability(CapabilityRequirement{Method: "GET"}) {
		t.Fatalf("expected false for nil probeServerCapability")
	}

	capSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("path") {
		case "/status500":
			w.WriteHeader(http.StatusInternalServerError)
		case "/badjson":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{invalid`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"supported":false}`))
		}
	}))
	defer capSrv.Close()

	badURLCtx := newRunnerContext(capSrv.Client(), "http://[::1")
	if badURLCtx.probeServerCapability(CapabilityRequirement{Method: "GET"}) {
		t.Fatalf("expected false for invalid baseURL in probeServerCapability")
	}
	failProbeCtx := newRunnerContext(&http.Client{Transport: round77FailTransport{}}, "http://127.0.0.1:1")
	if failProbeCtx.probeServerCapability(CapabilityRequirement{}) {
		t.Fatalf("expected false on transport error in probeServerCapability")
	}
	bodyErrProbeCtx := newRunnerContext(&http.Client{Transport: round77BodyErrTransport{}}, "http://127.0.0.1:1")
	if bodyErrProbeCtx.probeServerCapability(CapabilityRequirement{}) {
		t.Fatalf("expected false on body read error in probeServerCapability")
	}
	srvCtx := newRunnerContext(capSrv.Client(), capSrv.URL)
	srvCtx.setDefaultAuthHeader("Bearer abc")
	for _, p := range []string{"/status500", "/badjson", "/unsupported"} {
		if srvCtx.probeServerCapability(CapabilityRequirement{Method: "GET", Path: p}) {
			t.Fatalf("expected false from probeServerCapability(%q)", p)
		}
	}
	if srvCtx.hasActiveKnownIssue(KnownIssue{}) {
		t.Fatalf("expected false for empty KnownIssue")
	}
	if _, skipped := srvCtx.evalSkipSpec(&SkipSpec{Capabilities: []CapabilityRequirement{{Method: "GET", Path: "/unsupported"}}}, false); skipped {
		t.Fatalf("expected false skip when capability unsupported")
	}
	if err := srvCtx.execSkip("not-a-map"); err == nil {
		t.Fatalf("expected error from execSkip non-map")
	}
	if err := srvCtx.execRequires("not-a-map"); err == nil {
		t.Fatalf("expected error from execRequires non-map")
	}

	// Regex helper edge cases: trailing backslash in comment mode, negative inline -x / -m flags.
	if stripped, hasX := extractInlineCommentsFlag("(?-x)abc"); !strings.Contains(stripped, "(?)") && hasX {
		t.Fatalf("expected (?-x) not to enable comments mode")
	}
	if applyInlineMultilineFlags(true, "m-m") {
		t.Fatalf("expected m-m to leave multiline disabled")
	}
	if !applyInlineMultilineFlags(false, "m-m") && applyInlineMultilineFlags(true, "m") != true {
		t.Fatalf("expected m to enable multiline flag")
	}
	if applyInlineMultilineFlags(true, "-m") {
		t.Fatalf("expected -m to clear multiline flag")
	}
	_, _, _ = compileMatchRegex("/(?x)abc\\/")

	// execIsTrue & execIsFalse uncovered failure modes.
	ctx := newRunnerContext(capSrv.Client(), capSrv.URL)
	ctx.stash["falseVar"] = false
	ctx.stash["trueVar"] = true
	ctx.stash["arrVar"] = []any{1, 2}
	ctx.lastBodyKind = bodyKindParsed
	ctx.lastMethod = http.MethodHead
	ctx.lastStatus = http.StatusNotFound
	ctx.lastResponse = map[string]any{"m": map[string]any{"k": true}, "emptyMap": map[string]any{}, "s": "abc", "n": 5}
	ctx.lastBodyRaw = `{"m":{"k":true},"emptyMap":{},"s":"abc","n":5}`

	if err := ctx.execIsTrue("$falseVar"); err == nil {
		t.Fatalf("expected execIsTrue($falseVar) error")
	}
	if err := ctx.execIsTrue("$body"); err == nil {
		t.Fatalf("expected execIsTrue($body) HEAD 404 error")
	}
	if err := ctx.execIsTrue("missing._arbitrary_key_"); err == nil {
		t.Fatalf("expected execIsTrue(_arbitrary_key_) error")
	}
	if err := ctx.execIsFalse("$trueVar"); err == nil {
		t.Fatalf("expected execIsFalse($trueVar) error")
	}
	ctx.lastStatus = http.StatusOK
	if err := ctx.execIsFalse("$body"); err == nil {
		t.Fatalf("expected execIsFalse($body) HEAD 200 error")
	}
	ctx.lastMethod = http.MethodGet
	if err := ctx.execIsFalse("$body"); err == nil {
		t.Fatalf("expected execIsFalse($body) GET truthy body error")
	}
	if err := ctx.execIsFalse("m._arbitrary_key_"); err == nil {
		t.Fatalf("expected execIsFalse(_arbitrary_key_) truthy error")
	}

	// execContains, execCloseTo, execIsEmpty, execLength, execCompare, checkSingleIsAfterR69 errors.
	if err := ctx.execContains("not-a-map"); err == nil {
		t.Fatalf("expected execContains non-map error")
	}
	if err := ctx.execContains(map[string]any{"missing._arbitrary_key_": "x"}); err == nil {
		t.Fatalf("expected execContains _arbitrary_key_ missing error")
	}
	if err := ctx.execContains(map[string]any{"s._arbitrary_key_": "x"}); err == nil {
		t.Fatalf("expected execContains _arbitrary_key_ non-container error")
	}
	if err := ctx.execContains(map[string]any{"m._arbitrary_key_": "x"}); err == nil {
		t.Fatalf("expected execContains _arbitrary_key_ mismatch error")
	}
	if err := ctx.execCloseTo("not-a-map"); err == nil {
		t.Fatalf("expected execCloseTo non-map error")
	}
	if err := ctx.execCloseTo(map[string]any{"n": "not-a-map"}); err == nil {
		t.Fatalf("expected execCloseTo nested non-map error")
	}
	if err := ctx.execCloseTo(map[string]any{"n": map[string]any{"value": 5}}); err == nil {
		t.Fatalf("expected execCloseTo missing tolerance error")
	}
	if err := ctx.execIsEmpty(map[string]any{"m._arbitrary_key_": ""}); err == nil {
		t.Fatalf("expected execIsEmpty _arbitrary_key_ non-empty error")
	}
	if err := ctx.execIsEmpty((*OrderedMap)(nil)); err == nil {
		t.Fatalf("expected execIsEmpty nil OrderedMap error")
	}
	if err := ctx.execLength(map[string]any{"$arrVar": 2}); err != nil {
		t.Fatalf("expected execLength($arrVar)=2 to pass, got %v", err)
	}
	if err := ctx.execLength(map[string]any{"no.such.path": 1}); err == nil {
		t.Fatalf("expected execLength missing path error")
	}
	if err := ctx.execCompare("gt", "not-a-map"); err == nil {
		t.Fatalf("expected execCompare non-map error")
	}
	if err := ctx.execCompare("gt", map[string]any{"missing._arbitrary_key_": 1}); err == nil {
		t.Fatalf("expected execCompare _arbitrary_key_ missing error")
	}
	if err := ctx.execCompare("gt", map[string]any{"n": 999}); err == nil {
		t.Fatalf("expected execCompare mismatch error")
	}
	if err := ctx.execCompare("gt", map[string]any{"no.such.field": 1}); err == nil {
		t.Fatalf("expected execCompare missing field error")
	}
	if err := checkSingleIsAfterR69("ts", "2025-01-02T00:00:00Z", "not-a-ts", "not-a-ts"); err == nil {
		t.Fatalf("expected invalid threshold error from checkSingleIsAfterR69")
	}

	// compareAsNumbers & toInt & toFloat64 & parseExactIntString & extractFieldPairs & lookupSegments edges.
	if cmp, ok := compareAsNumbers(1, math.Inf(1)); !ok || cmp != -1 {
		t.Fatalf("expected 1 < +Inf, got cmp=%d ok=%v", cmp, ok)
	}
	if cmp, ok := compareAsNumbers(1, math.Inf(-1)); !ok || cmp != 1 {
		t.Fatalf("expected 1 > -Inf, got cmp=%d ok=%v", cmp, ok)
	}
	if cmp, ok := compareAsNumbers(math.Inf(1), 1); !ok || cmp != 1 {
		t.Fatalf("expected +Inf > 1, got cmp=%d ok=%v", cmp, ok)
	}
	if cmp, ok := compareAsNumbers(math.Inf(-1), 1); !ok || cmp != -1 {
		t.Fatalf("expected -Inf < 1, got cmp=%d ok=%v", cmp, ok)
	}
	if _, ok := parseExactIntString("18446744073709551615"); !ok {
		t.Fatalf("expected max uint64 parseExactIntString ok")
	}
	if _, ok := toExactInt("12", false); ok {
		t.Fatalf("expected toExactInt(string, false) = false")
	}
	if _, ok := toInt(uint(math.MaxUint)); ok {
		t.Fatalf("expected uint overflow in toInt")
	}
	if _, ok := toInt(uint64(math.MaxUint64)); ok {
		t.Fatalf("expected uint64 overflow in toInt")
	}
	if _, ok := toInt(math.Inf(1)); ok {
		t.Fatalf("expected +Inf float64 false in toInt")
	}
	if _, ok := toInt(json.Number("999999999999999999999999999999")); ok {
		t.Fatalf("expected huge json.Number false in toInt")
	}
	if f, ok := toFloat64(float32(1.5)); !ok || f != 1.5 {
		t.Fatalf("expected float32(1.5) in toFloat64, got %v ok=%v", f, ok)
	}
	if _, err := extractFieldPairs("op", OrderedMap{Fields: []YAMLField{{Key: "k", Value: 1}}}); err != nil {
		t.Fatalf("expected OrderedMap by value to work in extractFieldPairs, got %v", err)
	}
	if _, ok := lookupSegments(map[string]any{}, []string{"_arbitrary_key_"}); ok {
		t.Fatalf("expected false for _arbitrary_key_ on empty map")
	}
	if _, ok := lookupSegments(map[string]any{"a": map[string]any{"b": 1}}, []string{"_arbitrary_key_", "missing"}); ok {
		t.Fatalf("expected false for _arbitrary_key_ missing nested key")
	}
	if _, ok := lookupSegments([]any{1, 2}, []string{"-1"}); !ok {
		t.Fatalf("expected negative index -1 on slice to succeed")
	}
	if vals := lookupAllSegments(map[string]any{}, []string{"_arbitrary_key_"}); vals != nil {
		t.Fatalf("expected nil lookupAllSegments on empty map")
	}

	// scorecard.go edge helpers.
	if got := deriveSpecCategory("/repo/x-pack/plugin/ml", "file.yml"); got != "ml" {
		t.Fatalf("expected category ml, got %q", got)
	}
	if got := deriveSpecCategory("/repo/plugins/sql", "file.yml"); got != "sql" {
		t.Fatalf("expected category sql, got %q", got)
	}
	if err := (*SuiteScorecard)(nil).WriteJSON(t.TempDir() + "/x.json"); err == nil {
		t.Fatalf("expected error from nil SuiteScorecard.WriteJSON")
	}
	if err := (&SuiteScorecard{}).WriteJSON("/dev/null/impossible/x.json"); err == nil {
		t.Fatalf("expected error from WriteJSON invalid parent path")
	}
	if err := (&SuiteScorecard{}).WriteJSON(t.TempDir()); err == nil {
		t.Fatalf("expected error from WriteJSON target directory")
	}

	// YAML parseNode inline-anchor & foldPlainContinuation & skip-in-section coverage.
	for _, doc := range []string{
		"&top k: v\n",
		"hello\n...\n",
		"hello\nworld # inline comment\n",
	} {
		if _, err := ParseYAMLDocuments(doc); err != nil {
			t.Fatalf("expected valid YAML doc %q, got %v", doc, err)
		}
	}
	if got := (&yamlParser{rawLines: []string{"hello", "- item"}, pos: 1}).foldPlainContinuation("hello", "hello", 0); got != "hello" {
		t.Fatalf("expected foldPlainContinuation to break on '- item', got %q", got)
	}
	if _, err := ParseYAMLDocuments("&bad : v\n"); err == nil {
		t.Fatalf("expected error from invalid inline-anchor mapping")
	}
	skipYML := "sec_skip:\n  - skip:\n      version: all\n      reason: intentional\n  - do:\n      info: {}\n"
	skipFS := fstest.MapFS{
		"01_skip.yml": &fstest.MapFile{Data: []byte(skipYML)},
	}
	t.Run("run_suite_and_spec_skip_paths", func(t *testing.T) {
		_ = RunSuiteFS(t, skipFS, capSrv.URL)
		_ = RunSpecFile(t, "s1.yml", skipYML, capSrv.URL)
		_ = RunSpecFileWithVersion(t, "s2.yml", skipYML, capSrv.URL, "")
	})

	// Additional yaml.go & runner.go edge cases.
	// net/url needed? Keep stdlib imports minimal or check url.Values.
	for _, badYAML := range []string{
		"\"abc\\",
		"\"\\uGGGG\"",
		"\"\\UGGGGGGGG\"",
		"[a, [b",
		"[& ]",
	} {
		if _, err := ParseYAMLDocuments(badYAML); err == nil {
			t.Fatalf("expected ParseYAMLDocuments error for %q", badYAML)
		}
	}
	if _, err := ParseYAMLDocuments("k:\n- a\nother: 1\n"); err != nil {
		t.Fatalf("expected mapping continuing after seq at same indent to parse, got %v", err)
	}
	if _, err := ParseYAMLDocuments("k:\n- &anc\nother: 1\n"); err != nil {
		t.Fatalf("expected seq empty anchor followed by mapping to parse, got %v", err)
	}
	_, _, _ = splitFlowKeyValue(`"a"x: 2`)
	_, _, _ = splitFlowKeyValue(`{a: 1}: 2`)

	if got := extractStringSlice([]string{"a", "b"}); len(got) != 2 {
		t.Fatalf("expected []string passthrough")
	}
	if got := extractStringSlice(123); len(got) != 1 || got[0] != "123" {
		t.Fatalf("expected scalar extractStringSlice fallback, got %v", got)
	}
	for _, catchSpec := range []string{"unavailable", "method_not_allowed", "not_acceptable", "/[invalid/", "unknown_catch"} {
		if err := ctx.verifyCatch(catchSpec, "op", 200, `{"error":{"type":"t"}}`, map[string]any{"error": map[string]any{"type": "t"}}); err == nil {
			t.Fatalf("expected verifyCatch(%q) to fail for status 200", catchSpec)
		}
	}
	if err := ctx.verifyCatch("/nomatch/", "op", 400, `{"error":{"reason":"only_reason"}}`, map[string]any{"error": map[string]any{"reason": "only_reason"}}); err == nil {
		t.Fatalf("expected verifyCatch regex mismatch error")
	}
	ctx.stash["nested"] = map[string]any{"k": "v"}
	if _, ok := ctx.resolveTransformValue("#badFn(x)"); ok {
		t.Fatalf("expected false from invalid transform in resolveTransformValue")
	}
	if v, ok := ctx.resolveTransformValue("$nested.k"); !ok || v != "v" {
		t.Fatalf("expected resolveTransformValue($nested.k)='v', got %v ok=%v", v, ok)
	}
	if _, err := ctx.evalTransformExpr("#base64EncodeCredentials(onlyone)"); err == nil {
		t.Fatalf("expected error for 1-arg base64EncodeCredentials")
	}
	if _, err := ctx.evalTransformExpr("#base64Encode(no_such_field)"); err == nil {
		t.Fatalf("expected missing path error for base64Encode")
	}
	if err := ctx.execTransformAndSet("not-a-map"); err == nil {
		t.Fatalf("expected non-map error in execTransformAndSet")
	}
	if err := ctx.execSet("not-a-map"); err == nil {
		t.Fatalf("expected non-map error in execSet")
	}
	if err := ctx.execSet(map[string]any{"missing._arbitrary_key_": "v"}); err == nil {
		t.Fatalf("expected missing _arbitrary_key_ error in execSet")
	}
	if err := ctx.execSet(map[string]any{"no.such.path": "v"}); err == nil {
		t.Fatalf("expected missing path error in execSet")
	}
	if err := ctx.execNotContains("not-a-map"); err == nil {
		t.Fatalf("expected non-map error in execNotContains")
	}
	if err := ctx.execNotContains(map[string]any{"missing._arbitrary_key_": "x"}); err == nil {
		t.Fatalf("expected missing _arbitrary_key_ error in execNotContains")
	}
	if err := ctx.execNotContains(map[string]any{"no.such.path": "x"}); err == nil {
		t.Fatalf("expected missing path error in execNotContains")
	}
	if err := ctx.execMatch("not-a-map"); err == nil {
		t.Fatalf("expected non-map error in execMatch")
	}

	// schemavalidator.go helpers.
	if !schemaLiteralEquals(5, 5) {
		t.Fatalf("expected schemaLiteralEquals(5, 5) true")
	}
	if err := validateEnumType("p", true, specTypeDef{Members: []specEnumMember{{Name: "other"}}}); err == nil {
		t.Fatalf("expected enum error for bool value not matching member")
	}

	// scorecard.go fixture & findStaticRepoSettingsSetter + runner payload/tracking helpers.
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	cleanup := setupCategoryFixtureIfNeededWithAuth("repository_url", &http.Client{Transport: inProcessHandlerTransport{handler: mux}}, "Bearer tok")
	if cleanup != nil {
		cleanup()
	}
	if _, kind := parseResponsePayloadWithContentType("---\nnull\n", "application/yaml"); kind != bodyKindJSONNull {
		t.Fatalf("expected bodyKindJSONNull for YAML null doc, got %v", kind)
	}
	flatDst := map[string]bool{}
	collectFlatSettingKeys("", map[string]any{"": 1, "a": map[string]any{"b": 2}}, flatDst)
	if !flatDst["a.b"] {
		t.Fatalf("expected flattened key a.b")
	}
	ctx.trackCreatedResources("indices.update_aliases", map[string]any{
		"body": map[string]any{"actions": []any{"non-map"}},
	}, nil)

	// runner.go & scorecard.go extra branches: regex leading space, valuesEqual non-map, lookupDottedFallback slice OOB,
	// toInt json.Number uint64/float, and ScoreDirectories colliding fallback prefix + .git skip.
	if _, isRe, err := compileRegexWithMode(" /abc/", false); isRe || err != nil {
		t.Fatalf("expected false,nil for whitespace-prefixed regex without newline")
	}
	if valuesEqual(map[string]any{"a": 1}, "not-a-map") {
		t.Fatalf("expected valuesEqual(map, string) false")
	}
	if _, ok := lookupDottedFallback(map[string]any{"a": []any{1, 2}}, "a.99"); ok {
		t.Fatalf("expected false for OOB slice index in lookupDottedFallback")
	}
	if _, ok := toInt(json.Number("18446744073709551615")); ok {
		t.Fatalf("expected false for uint64 overflow in json.Number toInt")
	}
	if _, ok := toInt(json.Number("1e30")); ok {
		t.Fatalf("expected false for float overflow in json.Number toInt")
	}
	if _, ok := toInt("1e30"); ok {
		t.Fatalf("expected false for float overflow string in toInt")
	}
	rootTmp := t.TempDir()
	d1 := filepath.Join(rootTmp, "a", "test")
	d2 := filepath.Join(rootTmp, "b", "test")
	_ = os.MkdirAll(filepath.Join(d1, ".git"), 0o750)
	_ = os.MkdirAll(d2, 0o750)
	_ = os.WriteFile(filepath.Join(d1, "01.yml"), []byte("sec:\n  - do:\n      info: {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(d2, "01.yml"), []byte("sec:\n  - do:\n      info: {}\n"), 0o600)
	sc, err := ScoreDirectories(SuiteOptions{
		NewHandler:        func() http.Handler { return mux },
		DefaultAuthHeader: "Bearer tok",
		FileFilter:        func(string) bool { return true },
	}, d1, d2)
	if err != nil || sc.TotalFiles != 2 {
		t.Fatalf("expected 2 colliding scored files, got TotalFiles=%d err=%v", sc.TotalFiles, err)
	}
	if sc2, err := ScoreMatchingFiles(SuiteOptions{DefaultAuthHeader: "Bearer tok"}, func(string) bool { return false }, func() (http.Handler, func()) { return mux, func() {} }, d1); err != nil || sc2.TotalFiles != 0 {
		t.Fatalf("expected 0 filtered files from ScoreMatchingFiles, got %v err=%v", sc2, err)
	}
	ctx.createdSnapshots[""] = map[string]bool{"s": true}
	ctx.cleanupAll()
	if err := ctx.execStep(SpecStep{Op: "is_after", Value: "not-a-map"}, false); err == nil {
		t.Fatalf("expected error from execStep(is_after) with non-map value")
	}
	ctx.trackCreatedResources("snapshot.clone", map[string]any{"repository": "r2", "target_snapshot": "s2"}, nil)

	// Extra runner.go lookups, structured error collection, and stash expansion edges.
	collectStructuredErrorStrings(nil, nil)
	ctx.stash["sub"] = map[string]any{"inner": map[string]any{"a": 1}}
	_ = ctx.expandStashString("$sub.inner")
	if err := ctx.execLength(map[string]any{"$nested.k": 1}); err != nil {
		t.Fatalf("expected execLength($nested.k)=1, got %v", err)
	}
	if vals := ctx.lookupAllResponsePaths("a.._arbitrary_key_"); vals != nil {
		t.Fatalf("expected nil lookupAllResponsePaths for missing path, got %v", vals)
	}
	ctx.lastBodyKind = bodyKindJSONNull
	ctx.lastResponse = nil
	if vals := ctx.lookupAllResponsePaths(""); vals != nil {
		t.Fatalf("expected nil lookupAllResponsePaths on null response, got %v", vals)
	}
	ctx.lastBodyKind = bodyKindNone
	if _, ok := ctx.lookupResponsePath("a"); ok {
		t.Fatalf("expected false lookupResponsePath on bodyKindNone")
	}
}
