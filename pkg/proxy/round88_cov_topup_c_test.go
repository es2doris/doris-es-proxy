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
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r88CovCReq(t *testing.T, h http.Handler, method, path, body, user, pass string) (int, string) {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if user != "" {
		r.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code, rec.Body.String()
}

func r88CovCSeedUsers(srv *Server) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	srv.securityUsers["r88cc_admin"] = map[string]any{
		"username":          "r88cc_admin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("R88ccAdmin1!"),
	}
	srv.securityUsers["r88cc_reader"] = map[string]any{
		"username":          "r88cc_reader",
		"roles":             []string{"r88cc_read_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("R88ccReader1!"),
	}
	srv.securityRoles["r88cc_read_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"r88cc_pub", "r88cc_lookup_src", "r88cc_lookup_tgt"},
				"privileges": []any{"read"},
				"field_security": map[string]any{
					"grant":  []any{"*"},
					"except": []any{"secret_note"},
				},
			},
		},
	}
	srv.securityUsers["r88cc_no_priv"] = map[string]any{
		"username":          "r88cc_no_priv",
		"roles":             []string{"r88cc_none_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("R88ccNone1!"),
	}
	srv.securityRoles["r88cc_none_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"r88cc_other_only"},
				"privileges": []any{"read"},
			},
		},
	}
}

func r88CovCBuildOLE2(miniBadCycle bool) []byte {
	const secSize = 512
	raw := make([]byte, secSize*6)
	// Header signature (OLE2 CFBF)
	copy(raw[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(raw[30:32], 9)   // sector shift -> 512 bytes
	binary.LittleEndian.PutUint16(raw[32:34], 6)   // mini sector shift -> 64 bytes
	binary.LittleEndian.PutUint32(raw[48:52], 1)   // firstDirSec = 1
	binary.LittleEndian.PutUint32(raw[56:60], 256) // miniCutoff = 256 (0Table < 256 mini, WordDocument >= 256 regular)
	binary.LittleEndian.PutUint32(raw[60:64], 2)   // firstMiniFATSec = 2
	// DIFAT[0] = sector 0, rest unused
	binary.LittleEndian.PutUint32(raw[76:80], 0)
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(raw[76+i*4:80+i*4], 0xFFFFFFFF)
	}

	// Sector 0: FAT
	fatOff := secSize * 1
	binary.LittleEndian.PutUint32(raw[fatOff+0*4:], 0xFFFFFFFD) // FAT sector
	binary.LittleEndian.PutUint32(raw[fatOff+1*4:], 0xFFFFFFFE) // dir sector end
	binary.LittleEndian.PutUint32(raw[fatOff+2*4:], 0xFFFFFFFE) // miniFAT end
	binary.LittleEndian.PutUint32(raw[fatOff+3*4:], 0xFFFFFFFE) // miniStream end
	if miniBadCycle {
		binary.LittleEndian.PutUint32(raw[fatOff+4*4:], 4) // self-cycle
	} else {
		binary.LittleEndian.PutUint32(raw[fatOff+4*4:], 0xFFFFFFFE) // WordDocument end
	}

	writeDirEntry := func(idx int, name string, objType byte, startSec uint32, sz uint32) {
		off := secSize*2 + idx*128
		enc := utf16.Encode([]rune(name + "\x00"))
		for i, u := range enc {
			binary.LittleEndian.PutUint16(raw[off+i*2:], u)
		}
		binary.LittleEndian.PutUint16(raw[off+64:off+66], uint16(len(enc)*2))
		raw[off+66] = objType
		binary.LittleEndian.PutUint32(raw[off+116:off+120], startSec)
		binary.LittleEndian.PutUint32(raw[off+120:off+124], sz)
	}
	// Sector 1: Directory
	writeDirEntry(0, "Root Entry", 5, 3, 192)
	writeDirEntry(1, "0Table", 2, 0, 80)        // mini-stream (2 mini sectors, truncated tail)
	writeDirEntry(2, "WordDocument", 2, 4, 512) // regular stream
	writeDirEntry(3, "Ignored", 2, 4, 32)       // ignored stream name

	// Sector 2: MiniFAT
	mfOff := secSize * 3
	if miniBadCycle {
		binary.LittleEndian.PutUint32(raw[mfOff+0*4:], 0) // self-cycle
	} else {
		binary.LittleEndian.PutUint32(raw[mfOff+0*4:], 1)
		binary.LittleEndian.PutUint32(raw[mfOff+1*4:], 0xFFFFFFFE)
	}

	// Sector 3: MiniStream
	msOff := secSize * 4
	copy(raw[msOff:msOff+80], []byte(strings.Repeat("mini-data-", 8)))

	// Sector 4: WordDocument stream
	wdOff := secSize * 5
	copy(raw[wdOff:wdOff+32], []byte("word-doc-stream-payload-r88cc---"))
	return raw
}

func TestRound88CovC_Round58HelpersAndTransforms(t *testing.T) {
	t.Parallel()

	// marshalTemplatePreservingEmptyMaps
	if raw, err := marshalTemplatePreservingEmptyMaps(esast.IndexTemplateRequest{
		IndexPatterns: []string{"r88cc_tpl-*"},
		DataStream:    map[string]any{},
		Meta:          map[string]any{"owner": "r88cc"},
	}); err != nil || !strings.Contains(string(raw), `"data_stream":{}`) || !strings.Contains(string(raw), `"_meta"`) {
		t.Fatalf("marshalTemplatePreservingEmptyMaps unexpected: %s err=%v", raw, err)
	}

	// validateDissectPatternGrammar edges
	for _, pat := range []string{
		"",
		"no-tokens",
		"%{a",
		"%{%{nested}}",
		"%{a->} %{b} trailing",
		"%{a} %{b}",
	} {
		_ = validateDissectPatternGrammar(pat)
	}

	// compareAnyDocValues numeric & string branches
	if compareAnyDocValues(1, 2) >= 0 || compareAnyDocValues(5, 2) <= 0 || compareAnyDocValues(3, 3.0) != 0 {
		t.Fatalf("compareAnyDocValues numeric mismatch")
	}
	if compareAnyDocValues("alpha", "beta") >= 0 || compareAnyDocValues("beta", "alpha") <= 0 || compareAnyDocValues("same", "same") != 0 {
		t.Fatalf("compareAnyDocValues string mismatch")
	}

	// bucketDateMillis with invalid/zero interval fallback
	if got := bucketDateMillis(1_700_000_000_000, map[string]any{"calendar_interval": "bogus"}); got == "" {
		t.Fatalf("bucketDateMillis returned empty")
	}
	if got := bucketDateMillis(1_700_000_000_000, map[string]any{"calendar_interval": "month", "offset": "+1h"}); got == "" {
		t.Fatalf("bucketDateMillis month returned empty")
	}

	// executeTransformStartRound58 with pipeline drop + reroute + deduce_mappings:false + _cat JSON HEAD pretty
	srv := NewServer("es_r88cc_r58", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	_, _ = r88CovCReq(t, h, http.MethodPut, "/r88cc_t_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"integer"},"dropme":{"type":"boolean"}}}}`, "", "")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_t_src/_doc/1?refresh=true", `{"k":"a","v":10,"dropme":false}`, "", "")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_t_src/_doc/2?refresh=true", `{"k":"b","v":20,"dropme":true}`, "", "")
	_, _ = r88CovCReq(t, h, http.MethodPut, "/_ingest/pipeline/r88cc_t_pipe", `{
		"processors": [
			{"drop": {"if": "ctx.dropme == true"}},
			{"set": {"field": "_index", "value": "r88cc_t_rerouted", "if": "ctx.k == 'a'"}}
		]
	}`, "", "")

	srv.mu.Lock()
	srv.transforms["r88cc_tf_1"] = map[string]any{
		"id":     "r88cc_tf_1",
		"source": map[string]any{"index": "r88cc_t_src"},
		"dest":   map[string]any{"index": "r88cc_t_dest", "pipeline": "r88cc_t_pipe"},
		"latest": map[string]any{"unique_key": []any{"k"}, "sort": "v"},
		"settings": map[string]any{
			"deduce_mappings": false,
		},
	}
	srv.mu.Unlock()
	if err := srv.executeTransformStartRound58(context.Background(), "r88cc_tf_1"); err != nil {
		t.Fatalf("executeTransformStartRound58 failed: %v", err)
	}
	// Run a second time against already-existing destination index (hits exists2 branch)
	srv.mu.Lock()
	srv.transforms["r88cc_tf_2"] = map[string]any{
		"id":     "r88cc_tf_2",
		"source": map[string]any{"index": "r88cc_t_src"},
		"dest":   map[string]any{"index": "r88cc_t_dest"},
		"pivot": map[string]any{
			"group_by":     map[string]any{"k": map[string]any{"terms": map[string]any{"field": "k"}}},
			"aggregations": map[string]any{"max_v": map[string]any{"max": map[string]any{"field": "v"}}},
		},
	}
	srv.mu.Unlock()
	_ = srv.executeTransformStartRound58(context.Background(), "r88cc_tf_2")

	// collectSourceDocsWithRuntimeForJob with runtime mappings
	_, _, _ = srv.collectSourceDocsWithRuntimeForJob(context.Background(), []string{"r88cc_t_src"}, map[string]any{"match_all": map[string]any{}}, map[string]esast.FieldProperty{
		"rt_label": {Type: "keyword", Script: map[string]any{"source": "emit('lbl')"}},
	})

	// HEAD /_cat/indices?format=json&pretty=true&filter_path=index
	c, _ := r88CovCReq(t, h, http.MethodHead, "/_cat/indices?format=json&pretty=true&filter_path=index", "", "", "")
	if c != http.StatusOK {
		t.Fatalf("HEAD _cat/indices json pretty expected 200, got %d", c)
	}

	// Data stream creation hitting template lifecycle extraction
	_, _ = r88CovCReq(t, h, http.MethodPut, "/_index_template/r88cc_ds_tpl", `{
		"index_patterns": ["r88cc_ds_*"],
		"data_stream": {},
		"template": {"lifecycle": {"data_retention": "7d"}}
	}`, "", "")
	if c, b := r88CovCReq(t, h, http.MethodPut, "/_data_stream/r88cc_ds_one", "", "", ""); c != http.StatusOK {
		t.Fatalf("create data stream failed: %d %s", c, b)
	}
}

func TestRound88CovC_Round63SearchAggsRuntime(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_r88cc_r63rt", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// Create template with lifecycle + two data streams
	_, _ = r88CovCReq(t, h, http.MethodPut, "/_index_template/r88cc_lc_tpl", `{
		"index_patterns": ["r88cc_lc_*"],
		"data_stream": {},
		"template": {"lifecycle": {"data_retention": "14d"}}
	}`, "", "")
	_, _ = r88CovCReq(t, h, http.MethodPut, "/_data_stream/r88cc_lc_a", "", "", "")
	_, _ = r88CovCReq(t, h, http.MethodPut, "/_data_stream/r88cc_lc_b", "", "", "")

	// handleDataStreamLifecycleR63 GET wildcard
	recLC := httptest.NewRecorder()
	reqLC := httptest.NewRequest(http.MethodGet, "/_data_stream/r88cc_lc_*/_lifecycle", nil)
	srv.handleDataStreamLifecycleR63(recLC, reqLC, "r88cc_lc_*")
	if recLC.Code != http.StatusOK {
		t.Fatalf("handleDataStreamLifecycleR63 GET wildcard got %d: %s", recLC.Code, recLC.Body.String())
	}

	// handleExplainDataLifecycleR63 on backing index
	recEx := httptest.NewRecorder()
	reqEx := httptest.NewRequest(http.MethodGet, "/.ds-r88cc_lc_a-000001/_lifecycle/explain", nil)
	srv.handleExplainDataLifecycleR63(recEx, reqEx, ".ds-r88cc_lc_a-000001")
	if recEx.Code != http.StatusOK && recEx.Code != http.StatusNotFound {
		t.Fatalf("handleExplainDataLifecycleR63 unexpected %d: %s", recEx.Code, recEx.Body.String())
	}

	// handleReindexR63 into data stream without op_type=create (400) and with op_type=create
	_, _ = r88CovCReq(t, h, http.MethodPut, "/r88cc_reidx_src", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}}`, "", "")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_reidx_src/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`, "", "")

	recBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{"source":{"index":"r88cc_reidx_src"},"dest":{"index":"r88cc_lc_a"}}`))
	reqBad.Header.Set("Content-Type", "application/json")
	srv.handleReindexR63(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("handleReindexR63 expected 400 for non-create on data stream, got %d: %s", recBad.Code, recBad.Body.String())
	}

	recGood := httptest.NewRecorder()
	reqGood := httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{"source":{"index":"r88cc_reidx_src"},"dest":{"index":"r88cc_lc_a","op_type":"create"}}`))
	reqGood.Header.Set("Content-Type", "application/json")
	srv.handleReindexR63(recGood, reqGood)

	// handleIndexOpenR63 on closed data stream with closed backing index
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_lc_b/_close", "", "", "")
	recOpen := httptest.NewRecorder()
	reqOpen := httptest.NewRequest(http.MethodPost, "/r88cc_lc_b/_open", nil)
	reqOpen.SetPathValue("index", "r88cc_lc_b")
	srv.handleIndexOpenR63(recOpen, reqOpen)

	// backfillIndexSchemaPreserveVersionR63 with cancelled ctx and valid schema
	srv.mu.RLock()
	sc := srv.indices["r88cc_reidx_src"]
	srv.mu.RUnlock()
	if sc != nil {
		if err := srv.backfillIndexSchemaPreserveVersionR63(context.Background(), "r88cc_reidx_src", sc); err != nil {
			t.Fatalf("backfillIndexSchemaPreserveVersionR63 failed: %v", err)
		}
		cancelCtx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = srv.backfillIndexSchemaPreserveVersionR63(cancelCtx, "r88cc_reidx_src", sc)
	}

	// buildHighlightedSnippetsModeAwareWithFieldTypeR63 trailing punctuation & trimming
	re := regexp.MustCompile(`(?i)life`)
	frags := buildHighlightedSnippetsModeAwareWithFieldTypeR63(
		[]string{"  a good life.  "}, re, "<em>", "</em>", true, 100, 1, 0, -1, "unified", false,
	)
	if len(frags) == 0 || !strings.Contains(frags[0], "<em>life</em>.") {
		t.Fatalf("expected punctuation moved outside tag, got %#v", frags)
	}

	// emitRawBodyDeprecationWarningsR63 on ES7 server
	srv7 := NewServer("es_r88cc_es7", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: false})
	t.Cleanup(func() { _ = srv7.Close(context.Background()) })
	recW := httptest.NewRecorder()
	reqW := httptest.NewRequest(http.MethodPost, "/_search", nil)
	emitRawBodyDeprecationWarningsR63(recW, srv7, reqW, []byte(`{"query":{"bool":{"should":[{"common":{"body":{"query":"abc"}}},{"match":{"title":{"query":"x","cutoff_frequency":0.1}}}]}}}`))
	emitRawBodyDeprecationWarningsR63(recW, srv7, reqW, []byte(`{invalid-json`))
}

func TestRound88CovC_Round63ModulesIngest(t *testing.T) {
	t.Parallel()

	// 1. parseOLE2StreamsRound63 (valid regular + mini stream, and cycle safety)
	streams := parseOLE2StreamsRound63(r88CovCBuildOLE2(false))
	if len(streams["0Table"]) != 80 {
		t.Fatalf("expected 80-byte 0Table mini-stream, got %d", len(streams["0Table"]))
	}
	if len(streams["WordDocument"]) != 512 {
		t.Fatalf("expected 512-byte WordDocument stream, got %d", len(streams["WordDocument"]))
	}
	_ = parseOLE2StreamsRound63(r88CovCBuildOLE2(true))

	// 2. resolveAuthorizedTermsEnumTargetsAndFiltersR66 (basic, apikey, bearer, test fixture, role + alias patterns)
	srv := NewServer("es_r88cc_mod", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	r88CovCSeedUsers(srv)
	srv.SetAllowTestFixtureAuth(true)

	srv.authMu.Lock()
	srv.basicAuthUser = "r88cc_proxy_user"
	srv.basicAuthPass = "proxy-pass-val"
	srv.apiKey = "proxy-key-val"
	srv.authMu.Unlock()

	srv.mu.Lock()
	srv.aliases["r88cc_al_pub"] = []string{"r88cc_pub"}
	srv.mu.Unlock()

	targets := []string{"r88cc_pub"}
	// Basic auth match
	rBasic := httptest.NewRequest(http.MethodGet, "/_terms_enum", nil)
	rBasic.SetBasicAuth("r88cc_proxy_user", "proxy-pass-val")
	if got, _ := srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(rBasic, "r88cc_pub", targets, nil, "f"); len(got) != 1 {
		t.Fatalf("basic auth match failed: %#v", got)
	}
	// ApiKey match
	rKey := httptest.NewRequest(http.MethodGet, "/_terms_enum", nil)
	rKey.Header.Set("Authorization", "ApiKey proxy-key-val")
	if got, _ := srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(rKey, "r88cc_pub", targets, nil, "f"); len(got) != 1 {
		t.Fatalf("ApiKey match failed: %#v", got)
	}
	// Bearer match
	rBearer := httptest.NewRequest(http.MethodGet, "/_terms_enum", nil)
	rBearer.Header.Set("Authorization", "Bearer proxy-key-val")
	if got, _ := srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(rBearer, "r88cc_pub", targets, nil, "f"); len(got) != 1 {
		t.Fatalf("Bearer match failed: %#v", got)
	}
	// Test fixture auth when proxy auth disabled
	srv.authMu.Lock()
	srv.basicAuthUser = ""
	srv.basicAuthPass = ""
	srv.apiKey = ""
	srv.authMu.Unlock()
	rFix := httptest.NewRequest(http.MethodGet, "/_terms_enum", nil)
	rFix.SetBasicAuth("test_admin", "x-pack-test-password")
	if got, _ := srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(rFix, "r88cc_pub", targets, nil, "f"); len(got) != 1 {
		t.Fatalf("test fixture auth failed: %#v", got)
	}
	// Non-super principal with alias include/exclude patterns
	pReader := &securityPrincipalR67{username: "r88cc_reader", roles: []string{"r88cc_read_role"}}
	rRole := httptest.NewRequest(http.MethodGet, "/_terms_enum", nil).WithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, pReader))
	_, _ = srv.resolveAuthorizedTermsEnumTargetsAndFiltersR66(rRole, "r88cc_al_*,-r88cc_skip", targets, map[string]*esast.Query{"r88cc_pub": {MatchAll: map[string]any{}}}, "f")

	// 3. preResolveMoreLikeThisQueryRound63 with doc ref + FLS/auth
	_, _ = r88CovCReq(t, h, http.MethodPut, "/r88cc_pub", `{"mappings":{"properties":{"body":{"type":"text"},"secret_note":{"type":"text"}}}}`, "r88cc_admin", "R88ccAdmin1!")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_pub/_doc/1?refresh=true", `{"body":"alpha beta gamma","secret_note":"hidden text"}`, "r88cc_admin", "R88ccAdmin1!")
	mltReq := httptest.NewRequest(http.MethodPost, "/r88cc_pub/_search", nil).WithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, pReader))
	mltCtx := withSearchExecMetaR61Search(mltReq.Context(), &searchExecMetaR61Search{httpReq: mltReq, isES8: true})
	_, _ = srv.preResolveMoreLikeThisQueryRound63(mltCtx, []string{"r88cc_pub"}, &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like:   []any{map[string]any{"_index": "r88cc_pub", "_id": "1"}, map[string]any{"_index": "r88cc_missing", "_id": "999"}},
	})
	// Missing auth context returns nil/no leak
	_, _ = srv.preResolveMoreLikeThisQueryRound63(context.Background(), []string{"r88cc_pub"}, &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like:   []any{map[string]any{"_index": "r88cc_pub", "_id": "1"}},
	})

	// 4. finalizeReroutedDestinationWithPrincipalR71 with pipeline reroute & dynamic template mutation
	_, _ = r88CovCReq(t, h, http.MethodPut, "/_ingest/pipeline/r88cc_fin_pipe", `{
		"processors": [
			{"set": {"field": "tag", "value": "routed"}}
		]
	}`, "r88cc_admin", "R88ccAdmin1!")
	_, _ = r88CovCReq(t, h, http.MethodPut, "/_index_template/r88cc_rr_tpl", `{
		"index_patterns": ["r88cc_rr_dst*"],
		"template": {"settings": {"index.default_pipeline": "r88cc_fin_pipe"}}
	}`, "r88cc_admin", "R88ccAdmin1!")
	res := &IngestWriteResultRound61{
		Doc:         json.RawMessage(`{"msg":"hello"}`),
		TargetIndex: "r88cc_rr_dst1",
		DocID:       "doc1",
	}
	st, _, _ := srv.finalizeReroutedDestinationWithPrincipalR71("r88cc_rr_src", res, &securityPrincipalR67{username: "r88cc_admin", roles: []string{"superuser"}})
	if st != 0 {
		t.Fatalf("finalizeReroutedDestinationWithPrincipalR71 unexpected status %d", st)
	}
}

func TestRound88CovC_Round62SearchAggsEval(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_r88cc_r62", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	r88CovCSeedUsers(srv)

	_, _ = r88CovCReq(t, h, http.MethodPut, "/r88cc_lookup_src", `{"mappings":{"properties":{"uid":{"type":"keyword"},"cat":{"type":"keyword"}}}}`, "r88cc_admin", "R88ccAdmin1!")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_lookup_src/_doc/1?refresh=true", `{"uid":"u1","cat":"books"}`, "r88cc_admin", "R88ccAdmin1!")
	_, _ = r88CovCReq(t, h, http.MethodPut, "/r88cc_lookup_tgt", `{"mappings":{"properties":{"uid":{"type":"keyword"},"label":{"type":"keyword"},"secret_note":{"type":"keyword"}}}}`, "r88cc_admin", "R88ccAdmin1!")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_lookup_tgt/_doc/u1?refresh=true", `{"uid":"u1","label":"Alice","secret_note":"private"}`, "r88cc_admin", "R88ccAdmin1!")

	srv.mu.RLock()
	srcSchema := srv.indices["r88cc_lookup_src"]
	srv.mu.RUnlock()

	// Invalid spec -> 400
	if _, st, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(context.Background(), map[string]any{"uid": "u1"}, nil, srcSchema, "lk_bad", esast.FieldProperty{Type: "lookup"}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid lookup spec, got %d", st)
	}

	pReader := &securityPrincipalR67{username: "r88cc_reader", roles: []string{"r88cc_read_role"}}
	reqAuth := httptest.NewRequest(http.MethodPost, "/r88cc_lookup_src/_search", nil).WithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, pReader))
	ctxAuth := withSearchExecMetaR61Search(withHTTPRequestCtxR69(reqAuth.Context(), reqAuth), &searchExecMetaR61Search{httpReq: reqAuth, isES8: true})

	// Lookup on _id with FLS filtering (secret_note excluded, label kept)
	valsID, stID, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(
		ctxAuth,
		map[string]any{"uid": "u1"},
		nil,
		srcSchema,
		"lk_id",
		esast.FieldProperty{
			Type:        "lookup",
			TargetIndex: "r88cc_lookup_tgt",
			InputField:  "uid",
			TargetField: "_id",
			FetchFields: []map[string]any{{"field": "label"}, {"field": "secret_note"}},
		},
	)
	if stID != 0 || len(valsID) == 0 {
		t.Fatalf("lookup on _id failed: st=%d vals=%#v", stID, valsID)
	}

	// Lookup on non-_id keyword field
	valsKW, stKW, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(
		ctxAuth,
		map[string]any{"uid": "u1"},
		nil,
		srcSchema,
		"lk_kw",
		esast.FieldProperty{
			Type:        "lookup",
			TargetIndex: "r88cc_lookup_tgt",
			InputField:  "uid",
			TargetField: "uid",
			FetchFields: []map[string]any{{"field": "label"}},
		},
	)
	if stKW != 0 || len(valsKW) == 0 {
		t.Fatalf("lookup on keyword field failed: st=%d vals=%#v", stKW, valsKW)
	}

	// Lookup disallowed when fetch_fields only contains FLS-excluded field
	valsNone, _, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(
		ctxAuth,
		map[string]any{"uid": "u1"},
		nil,
		srcSchema,
		"lk_denied",
		esast.FieldProperty{
			Type:        "lookup",
			TargetIndex: "r88cc_lookup_tgt",
			InputField:  "uid",
			TargetField: "uid",
			FetchFields: []map[string]any{{"field": "secret_note"}},
		},
	)
	if len(valsNone) != 0 {
		t.Fatalf("expected empty lookup when fetch field denied by FLS, got %#v", valsNone)
	}

	// Profile search with rewrite_to_filter_by_filter setting + nested terms agg on .keyword
	srv.mu.Lock()
	if srv.clusterTransientSettings == nil {
		srv.clusterTransientSettings = make(map[string]any)
	}
	srv.clusterTransientSettings["search.aggs.rewrite_to_filter_by_filter"] = true
	srv.mu.Unlock()
	cProf, bProf := r88CovCReq(t, h, http.MethodPost, "/r88cc_lookup_src/_search", `{
		"size": 0,
		"profile": true,
		"aggs": {
			"by_cat": {
				"terms": {"field": "cat"},
				"aggs": {
					"by_uid": {"terms": {"field": "uid.keyword"}}
				}
			}
		}
	}`, "r88cc_admin", "R88ccAdmin1!")
	if cProf != http.StatusOK {
		t.Fatalf("profile search failed: %d %s", cProf, bProf)
	}
}

func TestRound88CovC_Round49FeaturesLicenseML(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_r88cc_r49", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	r88CovCSeedUsers(srv)

	_, _ = r88CovCReq(t, h, http.MethodPut, "/r88cc_pub", `{"settings":{"routing.allocation.enable":"none"},"mappings":{"properties":{"k":{"type":"keyword"},"tag":{"type":"keyword"}}}}`, "r88cc_admin", "R88ccAdmin1!")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_pub/_doc/1?refresh=true", `{"k":"a","tag":"t1"}`, "r88cc_admin", "R88ccAdmin1!")

	// Health report with index-level routing.allocation.enable=none
	if c, b := r88CovCReq(t, h, http.MethodGet, "/_health_report?verbose=false", "", "r88cc_admin", "R88ccAdmin1!"); c != http.StatusOK {
		t.Fatalf("GET _health_report failed: %d %s", c, b)
	}

	// _sql/close error paths (405, 400 invalid JSON, 400 missing cursor)
	if c, _ := r88CovCReq(t, h, http.MethodGet, "/_sql/close", "", "r88cc_admin", "R88ccAdmin1!"); c != http.StatusMethodNotAllowed {
		t.Fatalf("GET _sql/close expected 405, got %d", c)
	}
	if c, _ := r88CovCReq(t, h, http.MethodPost, "/_sql/close", `{bad`, "r88cc_admin", "R88ccAdmin1!"); c != http.StatusBadRequest {
		t.Fatalf("POST _sql/close invalid json expected 400, got %d", c)
	}
	if c, _ := r88CovCReq(t, h, http.MethodPost, "/_sql/close", `{}`, "r88cc_admin", "R88ccAdmin1!"); c != http.StatusBadRequest {
		t.Fatalf("POST _sql/close missing cursor expected 400, got %d", c)
	}

	// _graph/explore unauthorized (403) and authorized with controls.sample_size
	if c, _ := r88CovCReq(t, h, http.MethodPost, "/r88cc_pub/_graph/explore", `{"vertices":[{"field":"k"}]}`, "r88cc_no_priv", "R88ccNone1!"); c != http.StatusForbidden {
		t.Fatalf("graph explore unauthorized expected 403, got %d", c)
	}
	if c, b := r88CovCReq(t, h, http.MethodPost, "/r88cc_pub/_graph/explore", `{"controls":{"sample_size":10},"vertices":[{"field":"k"},{"field":"tag"}]}`, "r88cc_admin", "R88ccAdmin1!"); c != http.StatusOK {
		t.Fatalf("graph explore authorized failed: %d %s", c, b)
	}

	// global_checkpoints GET and HEAD
	if c, b := r88CovCReq(t, h, http.MethodGet, "/r88cc_pub/_fleet/global_checkpoints", "", "r88cc_admin", "R88ccAdmin1!"); c != http.StatusOK && c != http.StatusNotFound {
		t.Fatalf("global_checkpoints GET unexpected: %d %s", c, b)
	}
	if c, _ := r88CovCReq(t, h, http.MethodHead, "/r88cc_pub/_fleet/global_checkpoints", "", "r88cc_admin", "R88ccAdmin1!"); c != http.StatusOK && c != http.StatusNotFound {
		t.Fatalf("global_checkpoints HEAD unexpected: %d", c)
	}
}

func TestRound88CovC_Round63EsqlMvtModules(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_r88cc_mvt", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	r88CovCSeedUsers(srv)

	_, _ = r88CovCReq(t, h, http.MethodPut, "/r88cc_pub", `{"mappings":{"properties":{"loc":{"type":"geo_point"}}}}`, "r88cc_admin", "R88ccAdmin1!")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_pub/_doc/1?refresh=true", `{"loc":{"lat":37.7,"lon":-122.4}}`, "r88cc_admin", "R88ccAdmin1!")

	// serveMVTRound63: unauthorized (403) and authorized with grid_precision
	pNone := &securityPrincipalR67{username: "r88cc_no_priv", roles: []string{"r88cc_none_role"}}
	pAdmin := &securityPrincipalR67{username: "r88cc_admin", roles: []string{"superuser"}}

	recMVT403 := httptest.NewRecorder()
	reqMVT403 := httptest.NewRequest(http.MethodPost, "/r88cc_pub/_mvt/loc/0/0/0", strings.NewReader(`{"grid_precision":4}`)).WithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, pNone))
	reqMVT403.SetPathValue("index", "r88cc_pub")
	reqMVT403.SetPathValue("field", "loc")
	reqMVT403.SetPathValue("zoom", "0")
	reqMVT403.SetPathValue("x", "0")
	reqMVT403.SetPathValue("y", "0")
	srv.serveMVTRound63(recMVT403, reqMVT403)
	if recMVT403.Code != http.StatusForbidden {
		t.Fatalf("serveMVTRound63 expected 403, got %d: %s", recMVT403.Code, recMVT403.Body.String())
	}

	recMVTOK := httptest.NewRecorder()
	reqMVTOK := httptest.NewRequest(http.MethodPost, "/r88cc_pub/_mvt/loc/0/0/0", strings.NewReader(`{"grid_precision":4}`)).WithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, pAdmin))
	reqMVTOK.SetPathValue("index", "r88cc_pub")
	reqMVTOK.SetPathValue("field", "loc")
	reqMVTOK.SetPathValue("zoom", "0")
	reqMVTOK.SetPathValue("x", "0")
	reqMVTOK.SetPathValue("y", "0")
	srv.serveMVTRound63(recMVTOK, reqMVTOK)
	if recMVTOK.Code != http.StatusOK {
		t.Fatalf("serveMVTRound63 expected 200, got %d: %s", recMVTOK.Code, recMVTOK.Body.String())
	}

	// serveILMMoveToStepRound63 / serveILMRemovePolicyRound63 / serveILMRetryRound63 unauthorized 403
	for _, tc := range []struct {
		name string
		fn   func(http.ResponseWriter, *http.Request)
		path string
		body string
	}{
		{"move", srv.serveILMMoveToStepRound63, "/_ilm/move/r88cc_missing", `{"next_step":{"phase":"warm"}}`},
		{"remove", srv.serveILMRemovePolicyRound63, "/r88cc_missing/_ilm/remove", ``},
		{"retry", srv.serveILMRetryRound63, "/r88cc_missing/_ilm/retry", ``},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)).WithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, pNone))
		req.SetPathValue("index", "r88cc_missing")
		tc.fn(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("ILM %s expected 403, got %d: %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// serveDownsampleIndexRound63 with empty/single slice, empty map, missing @timestamp, tie timestamps
	_, _ = r88CovCReq(t, h, http.MethodPut, "/r88cc_ds_src", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host", "tags"]},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"tags": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`, "r88cc_admin", "R88ccAdmin1!")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_ds_src/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","tags":[],"cpu":1.5}`, "r88cc_admin", "R88ccAdmin1!")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_ds_src/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","tags":["x"],"cpu":2.5}`, "r88cc_admin", "R88ccAdmin1!")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_ds_src/_doc/3?refresh=true", `{"@timestamp":"2026-01-01T00:00:10Z","host":"h1","tags":["x"],"cpu":3.5}`, "r88cc_admin", "R88ccAdmin1!")
	recDS := httptest.NewRecorder()
	reqDS := httptest.NewRequest(http.MethodPost, "/r88cc_ds_src/_downsample/r88cc_ds_out", strings.NewReader(`{"fixed_interval":"1m"}`)).WithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, pAdmin))
	srv.serveDownsampleIndexRound63(recDS, reqDS, "r88cc_ds_src", "r88cc_ds_out")

	// executeESQLLookupJoinStageWithBodyRound63 with FLS-excluded column
	_, _ = r88CovCReq(t, h, http.MethodPut, "/r88cc_lookup_tgt", `{"mappings":{"properties":{"uid":{"type":"keyword"},"label":{"type":"keyword"},"secret_note":{"type":"keyword"}}}}`, "r88cc_admin", "R88ccAdmin1!")
	_, _ = r88CovCReq(t, h, http.MethodPost, "/r88cc_lookup_tgt/_doc/1?refresh=true", `{"uid":"u1","label":"L1","secret_note":"nope"}`, "r88cc_admin", "R88ccAdmin1!")
	pReader := &securityPrincipalR67{username: "r88cc_reader", roles: []string{"r88cc_read_role"}}
	recLJ := httptest.NewRecorder()
	reqLJ := httptest.NewRequest(http.MethodPost, "/_query", nil).WithContext(context.WithValue(context.Background(), securityPrincipalCtxKeyR67{}, pReader))
	rows, cols, _, ok := executeESQLLookupJoinStageWithBodyRound63(
		srv, recLJ, reqLJ, map[string]any{},
		"LOOKUP JOIN r88cc_lookup_tgt ON uid",
		[]map[string]any{{"uid": "u1"}},
		[]string{"uid"},
		map[string]string{"uid": "keyword"},
	)
	if !ok || len(rows) == 0 {
		t.Fatalf("executeESQLLookupJoinStageWithBodyRound63 failed: ok=%v code=%d body=%s", ok, recLJ.Code, recLJ.Body.String())
	}
	for _, c := range cols {
		if c == "secret_note" {
			t.Fatalf("expected secret_note excluded by FLS in lookup join, got cols=%#v", cols)
		}
	}
}
