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
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newRound84CovBServer(es8 bool) *Server {
	return NewServer("es_cov_b", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: es8})
}

func doRound84CovBReq(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequestWithContext(context.Background(), method, target, nil)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// -----------------------------------------------------------------------------
// round49_features.go: extractSettingStringsLockedR65, resolveSymlinkBestEffortDepthR65,
// persistFSSnapshotsDiskPayloadR65, handleSnapshotActionOrItem
// -----------------------------------------------------------------------------

func TestRound84CovB_Round49ExtractSettingsAndSymlink(t *testing.T) {
	t.Parallel()

	if got := extractSettingStringsLockedR65(nil, "path.repo"); got != nil {
		t.Fatalf("expected nil for empty settings, got %v", got)
	}
	if got := extractSettingStringsLockedR65(map[string]any{"other": "x"}, "path.repo"); got != nil {
		t.Fatalf("expected nil for missing key, got %v", got)
	}
	if got := extractSettingStringsLockedR65(map[string]any{
		"path": map[string]any{"repo": " /tmp/a , /tmp/b , "},
	}, "path.repo"); len(got) != 2 || got[0] != "/tmp/a" || got[1] != "/tmp/b" {
		t.Fatalf("unexpected nested string result: %v", got)
	}
	if got := extractSettingStringsLockedR65(map[string]any{
		"path.repo": []string{"/tmp/c, /tmp/d", ""},
	}, "path.repo"); len(got) != 2 || got[0] != "/tmp/c" || got[1] != "/tmp/d" {
		t.Fatalf("unexpected []string result: %v", got)
	}
	if got := extractSettingStringsLockedR65(map[string]any{
		"path.repo": []any{nil, "/tmp/e", " /tmp/f , /tmp/g "},
	}, "path.repo"); len(got) != 3 || got[0] != "/tmp/e" {
		t.Fatalf("unexpected []any result: %v", got)
	}
	if got := extractSettingStringsLockedR65(map[string]any{
		"path.repo": 123,
	}, "path.repo"); len(got) != 0 {
		t.Fatalf("unexpected int result: %v", got)
	}
	if got := extractSettingStringsLockedR65(map[string]any{
		"path": map[string]any{"repo": nil},
	}, "path.repo"); got != nil {
		t.Fatalf("expected nil for nested nil, got %v", got)
	}

	// resolveSymlinkBestEffortDepthR65 edge cases
	if _, err := resolveSymlinkBestEffortDepthR65("/tmp/x", 41); err == nil {
		t.Fatalf("expected depth limit error")
	}
	if _, err := resolveSymlinkBestEffortDepthR65("   ", 0); err == nil {
		t.Fatalf("expected empty path error")
	}
	if _, err := resolveSymlinkBestEffortDepthR65(strings.Repeat("a", 4097), 0); err == nil {
		t.Fatalf("expected length limit error")
	}
	if _, err := resolveSymlinkBestEffortDepthR65("/tmp/bad\x00path", 0); err == nil {
		t.Fatalf("expected control char error")
	}
	tmp := t.TempDir()
	// Dangling symlink (relative)
	dangling := filepath.Join(tmp, "dangling")
	if err := os.Symlink("nonexistent_dir/sub", dangling); err == nil {
		got, rErr := resolveSymlinkBestEffortR65(filepath.Join(dangling, "leaf"))
		if rErr != nil || !strings.HasSuffix(got, filepath.Join("nonexistent_dir", "sub", "leaf")) {
			t.Fatalf("unexpected dangling symlink resolution: %q err=%v", got, rErr)
		}
	}
	// Symlink cycle triggers depth error
	a := filepath.Join(tmp, "cyc_a")
	b := filepath.Join(tmp, "cyc_b")
	if err := os.Symlink(b, a); err == nil {
		if err := os.Symlink(a, b); err == nil {
			if _, rErr := resolveSymlinkBestEffortR65(a); rErr == nil {
				t.Fatalf("expected symlink loop error")
			}
		}
	}
	// Symlink pointing to invalid control-char path isn't possible on unix, check regular missing file under tmp
	if got, rErr := resolveSymlinkBestEffortR65(filepath.Join(tmp, "missing_a", "missing_b")); rErr != nil || got == "" {
		t.Fatalf("expected best-effort path, got %q err=%v", got, rErr)
	}
	// Existing regular file
	regFile := filepath.Join(tmp, "reg.txt")
	if err := os.WriteFile(regFile, []byte("ok"), 0o600); err == nil {
		if got, rErr := resolveSymlinkBestEffortR65(regFile); rErr != nil || got == "" {
			t.Fatalf("expected resolved file, got %q err=%v", got, rErr)
		}
	}
}

func TestRound84CovB_Round49PersistFSSnapshotAndActions(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	// Non-fs repo type
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "s3"}, []byte("{}"), []string{tmp})
	// Missing location directory
	missingDir := filepath.Join(tmp, "does_not_exist")
	persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": missingDir}}, []byte("{}"), []string{tmp})
	// Location is a regular file (not a directory)
	regFile := filepath.Join(tmp, "not_a_dir")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err == nil {
		persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": regFile}}, []byte("{}"), []string{tmp})
	}
	// Existing symlink named _proxy_snapshots.json inside repo dir
	symRepo := filepath.Join(tmp, "sym_repo")
	if err := os.MkdirAll(symRepo, 0o700); err == nil {
		_ = os.Symlink(filepath.Join(tmp, "target.json"), filepath.Join(symRepo, proxySnapshotCatalogFileR64))
		persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": symRepo}}, []byte("{}"), []string{tmp})
	}
	// Valid fs repo write
	goodRepo := filepath.Join(tmp, "good_repo")
	if err := os.MkdirAll(goodRepo, 0o700); err == nil {
		persistFSSnapshotsDiskPayloadR65(map[string]any{"type": "fs", "settings": map[string]any{"location": goodRepo}}, []byte(`{"ok":true}`), []string{tmp})
	}

	// Snapshot create with negative index exclusion, nil indices, and duplicate race path
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodPut, "/_snapshot/r1", `{"type":"source"}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/logs-a", `{}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/logs-b", `{}`)
	rec := doRound84CovBReq(h, http.MethodPut, "/_snapshot/r1/s1", `{"indices":"logs-*,-logs-b"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot s1 status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Snapshot duplicate returns 400
	dupRec := doRound84CovBReq(h, http.MethodPut, "/_snapshot/r1/s1", `{}`)
	if dupRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on dup snapshot, got %d", dupRec.Code)
	}
	// Non-wildcard snapshot with explicit missing index
	rec2 := doRound84CovBReq(h, http.MethodPut, "/_snapshot/r1/s2", `{"indices":""}`)
	if rec2.Code != http.StatusOK {
		t.Fatalf("snapshot s2 status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	// Snapshot with zero shard count fallback
	s.mu.Lock()
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	s.indexCustomSettings["logs-a"] = map[string]any{"index.number_of_shards": 0, "index.mapping.source.mode": "disabled"}
	s.mu.Unlock()
	rec3 := doRound84CovBReq(h, http.MethodPut, "/_snapshot/r1/s3", `{"indices":"logs-a"}`)
	if rec3.Code != http.StatusOK {
		t.Fatalf("snapshot s3 status=%d body=%s", rec3.Code, rec3.Body.String())
	}
}

// -----------------------------------------------------------------------------
// round57_features.go: restoreSnapshotIndexArtifacts
// -----------------------------------------------------------------------------

func TestRound84CovB_Round57RestoreSnapshotArtifacts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newRound84CovBServer(true)

	// Nil rawSnap early return
	s.restoreSnapshotIndexArtifacts(ctx, nil, "src", "dst", nil, map[string]any{}, false)

	// Reset maps to nil to exercise nil-map initialization paths + time_series upgrade + default/final pipeline overrides
	s.mu.Lock()
	s.indexDefaultPipelines = nil
	s.indexFinalPipelines = nil
	s.aliases = nil
	s.aliasMeta = nil
	s.docVersions = nil
	s.docRouting = nil
	s.mu.Unlock()

	dimTrue := true
	tsSchema := schema.CompileIndexSchema(s.dorisDB, "ts_tgt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: &dimTrue},
			"cpu":        {Type: "double", TimeSeriesMetric: "gauge"},
		},
	})
	s.mu.Lock()
	s.indices["ts_tgt"] = tsSchema
	s.indexCustomSettings["ts_tgt"] = map[string]any{
		"index.mode":                   "time_series",
		"index.routing_path":           []any{"host"},
		"default_pipeline":             "dp_over",
		"final_pipeline":               "fp_over",
		"index.time_series.start_time": "2020-01-01T00:00:00Z",
		"index.time_series.end_time":   "2030-01-01T00:00:00Z",
	}
	s.mu.Unlock()

	rawSnapTS := map[string]any{
		"__default_pipelines": map[string]any{"ts_src": "dp_saved"},
		"__final_pipelines":   map[string]any{"ts_src": "fp_saved"},
		"__aliases": map[string]any{
			"ts_src": map[string]any{
				"ts_alias": map[string]any{"is_write_index": true},
			},
		},
		"__docs": map[string]any{
			"ts_src": []any{
				map[string]any{"_id": "1", "_source": map[string]any{"@timestamp": "2025-01-01T00:00:00Z", "host": "h1", "cpu": 0.5}},
			},
		},
	}
	s.restoreSnapshotIndexArtifacts(ctx, rawSnapTS, "ts_src", "ts_tgt", tsSchema, map[string]any{"include_aliases": true}, false)

	// Repeat to hit alreadyLinked alias branch
	s.restoreSnapshotIndexArtifacts(ctx, rawSnapTS, "ts_src", "ts_tgt", tsSchema, map[string]any{"include_aliases": true}, false)

	// logsdb upgrade branch + restoredSchema nil branch
	logsSchema := schema.CompileIndexSchema(s.dorisDB, "logs_tgt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"msg":        {Type: "text"},
		},
	})
	s.mu.Lock()
	s.indices["logs_tgt"] = logsSchema
	s.indexCustomSettings["logs_tgt"] = map[string]any{"index.mode": "logsdb"}
	s.mu.Unlock()
	s.restoreSnapshotIndexArtifacts(ctx, map[string]any{
		"__docs": map[string]any{
			"logs_src": []any{
				map[string]any{"_id": "d1", "_routing": "r1", "_source": map[string]any{"@timestamp": "2025-01-01T00:00:00Z", "msg": "hello"}},
			},
		},
	}, "logs_src", "logs_tgt", nil, map[string]any{}, false)

	// Truly nil restoredSchema returns cleanly
	s.restoreSnapshotIndexArtifacts(ctx, map[string]any{}, "missing_src", "missing_tgt", nil, map[string]any{}, false)
}

// -----------------------------------------------------------------------------
// round57_esql_eql.go: evalESQLFuncRound57, parseComparison
// -----------------------------------------------------------------------------

func TestRound84CovB_Round57ESQLFuncAndEQLParser(t *testing.T) {
	t.Parallel()

	// DATE_TRUNC across multipliers & units
	ts := "2025-05-14T13:45:29.123Z"
	for _, tc := range []struct {
		unit string
		ok   bool
	}{
		{"0years", true},
		{"", true},
		{"2years", true},
		{"2M", true},
		{"3months", true},
		{"2weeks", true},
		{"3days", true},
		{"4hours", true},
		{"5minutes", true},
		{"10seconds", true},
		{"500ms", true},
		{"not_a_unit", true},
		{"quarter", true},
		{"1M", true},
		{"1w", true},
		{"1d", true},
		{"1h", true},
		{"1m", true},
		{"1s", true},
	} {
		_, ok := evalESQLFuncRound57("DATE_TRUNC", []any{tc.unit, ts})
		if ok != tc.ok {
			t.Fatalf("DATE_TRUNC(%q) ok=%v want=%v", tc.unit, ok, tc.ok)
		}
	}
	// DATE_TRUNC with negative-year edge / floorDiv
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"2M", "1969-11-15T00:00:00.000Z"})
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"2weeks", "1969-12-10T00:00:00.000Z"})

	// CIDR_MATCH with nil elements in cidr list and ip list
	_, _ = evalESQLFuncRound57("CIDR_MATCH", []any{[]any{nil, "bad-ip", "10.0.0.5"}, []any{nil, "not-cidr", "10.0.0.0/8"}})
	_, _ = evalESQLFuncRound57("CIDR_MATCH", []any{"10.0.0.5", []any{nil, "not-cidr"}})

	// REPLACE regex fallback path (valid Java regex)
	if got, ok := evalESQLFuncRound57("REPLACE", []any{"abc123", `\d+`, "$0!"}); !ok || got == nil {
		t.Fatalf("REPLACE unexpected: %v %v", got, ok)
	}
	// SUBSTRING / DATE_PARSE nil args
	_, _ = evalESQLFuncRound57("SUBSTRING", []any{"hello", nil})
	_, _ = evalESQLFuncRound57("DATE_PARSE", []any{nil, "2025-01-01"})

	// EQL parseComparison branches: not followed by non-op, in error, like~/like/regex~/regex errors and negations
	for _, q := range []string{
		`process where not x == 1`,
		`process where a in (`,
		`process where a in ()`,
		`process where a in (1, )`,
		`process where a not in ("x", "y")`,
		`process where a not like~ "foo*"`,
		`process where a not like "foo*"`,
		`process where a not regex~ "foo.*"`,
		`process where a not regex "foo.*"`,
		`process where a like~ )`,
		`process where a like )`,
		`process where a regex~ )`,
		`process where a regex )`,
		`process where a in "bad"`,
	} {
		toks, err := tokenizeEQL(q)
		if err != nil {
			continue
		}
		_, _ = (&eqlParser{toks: toks}).parseQuery()
	}
}

// -----------------------------------------------------------------------------
// round63_modules_ingest.go: parseOLE2StreamsRound63, finalizeReroutedDestinationWithPrincipalR71
// -----------------------------------------------------------------------------

func TestRound84CovB_Round63OLE2AndReroute(t *testing.T) {
	t.Parallel()

	// Too short
	_ = parseOLE2StreamsRound63([]byte("short"))
	// Invalid sector shift
	badShift := make([]byte, 512)
	binary.LittleEndian.PutUint16(badShift[30:32], 3)
	_ = parseOLE2StreamsRound63(badShift)

	// Build a minimal valid OLE2 compound binary with FAT, Dir (Root + Stream), and MiniFAT
	const secSize = 512
	buf := make([]byte, secSize*6)
	binary.LittleEndian.PutUint16(buf[30:32], 9)    // secShift = 9 (512 bytes)
	binary.LittleEndian.PutUint16(buf[32:34], 6)    // miniShift = 6 (64 bytes)
	binary.LittleEndian.PutUint32(buf[48:52], 1)    // firstDirSec = 1
	binary.LittleEndian.PutUint32(buf[56:60], 4096) // miniCutoff = 4096
	binary.LittleEndian.PutUint32(buf[60:64], 2)    // firstMiniFATSec = 2
	binary.LittleEndian.PutUint32(buf[76:80], 0)    // DIFAT[0] = sector 0 (FAT)
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(buf[76+i*4:80+i*4], 0xFFFFFFFF)
	}
	// Sector 0 (FAT) at offset 512:
	fatOff := secSize * 1
	binary.LittleEndian.PutUint32(buf[fatOff+0:fatOff+4], 0xFFFFFFFD)   // FAT sector
	binary.LittleEndian.PutUint32(buf[fatOff+4:fatOff+8], 0xFFFFFFFE)   // dir EOC
	binary.LittleEndian.PutUint32(buf[fatOff+8:fatOff+12], 0xFFFFFFFE)  // miniFAT EOC
	binary.LittleEndian.PutUint32(buf[fatOff+12:fatOff+16], 0xFFFFFFFE) // miniStream EOC
	binary.LittleEndian.PutUint32(buf[fatOff+16:fatOff+20], 4)          // bigStream -> loop test
	binary.LittleEndian.PutUint32(buf[fatOff+20:fatOff+24], 4)

	// Sector 1 (Dir) at offset 1024:
	dirOff := secSize * 2
	// Entry 0: Root Entry
	buf[dirOff+66] = 5                                             // Root Storage
	binary.LittleEndian.PutUint32(buf[dirOff+116:dirOff+120], 3)   // start sector = 3 (mini stream)
	binary.LittleEndian.PutUint32(buf[dirOff+120:dirOff+124], 128) // size = 128
	// Entry 1: Mini stream "0Table"
	e1 := dirOff + 128
	copy(buf[e1:e1+12], []byte{'0', 0, 'T', 0, 'a', 0, 'b', 0, 'l', 0, 'e', 0})
	binary.LittleEndian.PutUint16(buf[e1+64:e1+66], 14)
	buf[e1+66] = 2 // Stream
	binary.LittleEndian.PutUint32(buf[e1+116:e1+120], 0)
	binary.LittleEndian.PutUint32(buf[e1+120:e1+124], 20)
	// Entry 2: Normal stream "WordDocument"
	e2 := dirOff + 256
	for i, ch := range "WordDocument" {
		binary.LittleEndian.PutUint16(buf[e2+i*2:e2+i*2+2], uint16(ch))
	}
	binary.LittleEndian.PutUint16(buf[e2+64:e2+66], uint16((len("WordDocument")+1)*2))
	buf[e2+66] = 2
	binary.LittleEndian.PutUint32(buf[e2+116:e2+120], 4)
	binary.LittleEndian.PutUint32(buf[e2+120:e2+124], 5000)
	// Sector 2 (MiniFAT) at offset 1536:
	mfOff := secSize * 3
	binary.LittleEndian.PutUint32(buf[mfOff+0:mfOff+4], 0xFFFFFFFE)
	// Sector 3 (MiniStream) at offset 2048:
	msOff := secSize * 4
	copy(buf[msOff:msOff+20], []byte("hello ole2 mini data"))
	// Sector 4 (BigStream) at offset 2560:
	bsOff := secSize * 5
	copy(buf[bsOff:bsOff+20], []byte("hello ole2 big data!"))

	streams := parseOLE2StreamsRound63(buf)
	if len(streams) == 0 {
		t.Fatalf("expected parsed OLE2 streams")
	}
	// Empty dir stream (<128 bytes)
	noDir := make([]byte, secSize*2)
	binary.LittleEndian.PutUint16(noDir[30:32], 9)
	binary.LittleEndian.PutUint32(noDir[48:52], 99) // out of bounds
	binary.LittleEndian.PutUint32(noDir[76:80], 0)
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(noDir[76+i*4:80+i*4], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(noDir[secSize:secSize+4], 0xFFFFFFFE)
	_ = parseOLE2StreamsRound63(noDir)

	// finalizeReroutedDestinationWithPrincipalR71
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodPut, "/_ingest/pipeline/pipe_fin", `{"processors":[{"set":{"field":"extra","value":"val"}}]}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/_index_template/tpl_fin", `{"index_patterns":["rerouted-*"],"template":{"settings":{"index.final_pipeline":"pipe_fin"}}}`)
	res := &IngestWriteResultRound61{
		TargetIndex: "rerouted-logs",
		DocID:       "1",
		Doc:         json.RawMessage(`{"a":"b"}`),
	}
	st, _, _ := s.finalizeReroutedDestinationWithPrincipalR71("orig-idx", res, nil)
	if st != 0 {
		t.Fatalf("unexpected status=%d", st)
	}
	// Stack template branch (logs-generic-default or metrics-*)
	res2 := &IngestWriteResultRound61{
		TargetIndex: "logs-generic-default",
		DocID:       "2",
		Doc:         json.RawMessage(`{"message":"hi"}`),
	}
	_, _, _ = s.finalizeReroutedDestinationWithPrincipalR71("orig-idx2", res2, nil)
}

// -----------------------------------------------------------------------------
// round63_esql_mvt_modules.go: executeESQLLookupJoinStageWithBodyRound63, serveILMRetryRound63
// -----------------------------------------------------------------------------

func TestRound84CovB_Round63ESQLLookupJoinAndILMRetry(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodPut, "/lj_right", `{"mappings":{"properties":{"k":{"type":"keyword"},"label":{"type":"keyword"}}}}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/lj_right/_doc/1", `{"k":"a","label":"alpha"}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/lj_right/_doc/2", `{"k":[],"label":"empty"}`)

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_query", nil)
	rec := httptest.NewRecorder()
	rows := []map[string]any{
		{"k": "a"},
		{"k": []any{}},
	}
	colTypes := map[string]string{"k": "keyword"}
	outRows, outCols, _, ok := executeESQLLookupJoinStageWithBodyRound63(
		s, rec, req, map[string]any{}, "LOOKUP JOIN lj_right ON k, k", rows, []string{"k"}, colTypes,
	)
	if !ok || len(outRows) == 0 || len(outCols) == 0 {
		t.Fatalf("expected successful lookup join, ok=%v code=%d body=%s", ok, rec.Code, rec.Body.String())
	}
	// Multi-value join key in left row returns 500
	recMV := httptest.NewRecorder()
	_, _, _, okMV := executeESQLLookupJoinStageWithBodyRound63(
		s, recMV, req, map[string]any{}, "LOOKUP JOIN lj_right ON k", []map[string]any{{"k": []any{"x", "y"}}}, []string{"k"}, map[string]string{"k": "keyword"},
	)
	if okMV || recMV.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on multivalued left key, ok=%v code=%d", okMV, recMV.Code)
	}
	// Missing join col after ON
	recNoCol := httptest.NewRecorder()
	_, _, _, okNC := executeESQLLookupJoinStageWithBodyRound63(
		s, recNoCol, req, map[string]any{}, "LOOKUP JOIN lj_right ON ,", rows, []string{"k"}, map[string]string{"k": "keyword"},
	)
	if okNC || recNoCol.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing join key, ok=%v code=%d", okNC, recNoCol.Code)
	}
	// Duplicate join key in right index returns 500
	_ = doRound84CovBReq(h, http.MethodPut, "/lj_dup", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/lj_dup/_doc/1", `{"k":"dup"}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/lj_dup/_doc/2", `{"k":"dup"}`)
	recDup := httptest.NewRecorder()
	_, _, _, okDup := executeESQLLookupJoinStageWithBodyRound63(
		s, recDup, req, map[string]any{}, "LOOKUP JOIN lj_dup ON k", rows, []string{"k"}, map[string]string{"k": "keyword"},
	)
	if okDup || recDup.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on duplicate right key, ok=%v code=%d", okDup, recDup.Code)
	}
	// Multi-value join key in right index returns 500
	_ = doRound84CovBReq(h, http.MethodPut, "/lj_mv", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/lj_mv/_doc/1", `{"k":["a","b"]}`)
	recRMV := httptest.NewRecorder()
	_, _, _, okRMV := executeESQLLookupJoinStageWithBodyRound63(
		s, recRMV, req, map[string]any{}, "LOOKUP JOIN lj_mv ON k", rows, []string{"k"}, map[string]string{"k": "keyword"},
	)
	if okRMV || recRMV.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on multivalued right key, ok=%v code=%d", okRMV, recRMV.Code)
	}

	// serveILMRetryRound63: missing index in default mode (404) and explicit ES version mode (400)
	ilmRec1 := doRound84CovBReq(h, http.MethodPost, "/nonexistent-ilm-idx/_ilm/retry", `{}`)
	if ilmRec1.Code != http.StatusNotFound && ilmRec1.Code != http.StatusBadRequest {
		t.Fatalf("unexpected ILM retry code=%d body=%s", ilmRec1.Code, ilmRec1.Body.String())
	}
	sES := newRound84CovBServer(true)
	sES.SetTargetESVersion("8.15.0")
	ilmRec2 := doRound84CovBReq(sES.Handler(), http.MethodPost, "/nonexistent-ilm-idx/_ilm/retry", `{}`)
	if ilmRec2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 with explicit ES version, got %d body=%s", ilmRec2.Code, ilmRec2.Body.String())
	}
}

// -----------------------------------------------------------------------------
// round48_features.go: handlePainlessExecute
// -----------------------------------------------------------------------------

func TestRound84CovB_Round48PainlessExecute(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodPut, "/pidx", `{"mappings":{"properties":{"n":{"type":"integer"},"s":{"type":"keyword"}}}}`)

	cases := []string{
		// score context with query
		`{"script":{"source":"params._score + doc['n'].value","context":"score"},"context_setup":{"index":"pidx","document":{"n":5},"query":{"match_all":{}}}}`,
		// score context with bad query
		`{"script":{"source":"1","context":"score"},"context_setup":{"document":{"n":5},"query":{"unknown_query_xyz":{}}}}`,
		// update context with explicit return map
		`{"script":{"source":"return ['a': 1, 'b': 'two'];","context":"update"},"context_setup":{"document":{"n":1}}}`,
		// update context with explicit return scalar
		`{"script":{"source":"return 42;","context":"update"},"context_setup":{"document":{"n":1}}}`,
		// ingest context mutating ctx
		`{"script":{"source":"ctx.added = 'yes';","context":"ingest"},"context_setup":{"document":{"n":1}}}`,
		// default context returning map (JSON stringified)
		`{"script":{"source":"return ['k': 'v'];"},"context_setup":{"document":{"n":1}}}`,
		// custom non-painless_test context returning map and scalar
		`{"script":{"source":"return ['k': 'v'];","context":"custom_ctx"},"context_setup":{"document":{"n":1}}}`,
		`{"script":{"source":"return 'hello';","context":"custom_ctx"},"context_setup":{"document":{"n":1}}}`,
		// emit field context returning empty
		`{"script":{"source":"emit(doc['n'].value);","context":"keyword_field"},"context_setup":{"index":"pidx","document":{"n":3}}}`,
		// painless_test returning null
		`{"script":{"source":"return null;"},"context_setup":{"document":{}}}`,
	}
	for i, body := range cases {
		rec := doRound84CovBReq(h, http.MethodPost, "/_scripts/painless/_execute", body)
		if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
			t.Fatalf("case %d unexpected code=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
}

// -----------------------------------------------------------------------------
// round49_features_license_ml.go: handleHealthReport
// -----------------------------------------------------------------------------

func TestRound84CovB_Round49HealthReport(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodPut, "/hr_blocked", `{"settings":{"index.routing.allocation.enable":"none"}}`)
	// PUT/POST disallowed
	if rec := doRound84CovBReq(h, http.MethodPost, "/_health_report", `{}`); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
	// HEAD missing indicator -> 404
	if rec := doRound84CovBReq(h, http.MethodHead, "/_health_report/no_such_indicator", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
	// HEAD valid
	if rec := doRound84CovBReq(h, http.MethodHead, "/_health_report", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	// GET valid
	if rec := doRound84CovBReq(h, http.MethodGet, "/_health_report", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rec.Code, rec.Body.String())
	}
}

// -----------------------------------------------------------------------------
// server.go: handleCreateIndex TSDB / synthetic source / runtime shadowing errors
// -----------------------------------------------------------------------------

func TestRound84CovB_ServerCreateIndexValidation(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	h := s.Handler()

	// Invalid synthetic source mapping
	r1 := doRound84CovBReq(h, http.MethodPut, "/bad_synth", `{"mappings":{"_source":{"mode":"bogus_mode"}}}`)
	if r1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad synthetic source, got %d body=%s", r1.Code, r1.Body.String())
	}
	// Runtime shadowing on time_series
	r2 := doRound84CovBReq(h, http.MethodPut, "/bad_ts_shadow", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{
			"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}},
			"runtime":{"host":{"type":"keyword"}}
		}
	}`)
	if r2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on TSDB runtime shadowing, got %d body=%s", r2.Code, r2.Body.String())
	}
	// Legacy ES7 create index with explicit type
	s7 := newRound84CovBServer(false)
	h7 := s7.Handler()
	_ = doRound84CovBReq(h7, http.MethodPut, "/_template/t7?include_type_name=true", `{"index_patterns":["leg-*"],"mappings":{"type_a":{"properties":{"x":{"type":"keyword"}}}}}`)
	r3 := doRound84CovBReq(h7, http.MethodPut, "/leg-1?include_type_name=true", `{"mappings":{"type_b":{"properties":{"y":{"type":"keyword"}}}}}`)
	if r3.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on multi-type conflict, got %d body=%s", r3.Code, r3.Body.String())
	}
}

// -----------------------------------------------------------------------------
// round72_ecosystem_parity.go: executeRuleRetrieverSearchR74 (search_after + pinned)
// -----------------------------------------------------------------------------

func TestRound84CovB_Round72RuleRetrieverSearchAfter(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodPut, "/rr_idx", `{"mappings":{"properties":{"title":{"type":"text"},"rank":{"type":"integer"}}}}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/rr_idx/_doc/d1", `{"title":"apple pie","rank":1}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/rr_idx/_doc/d2", `{"title":"banana bread","rank":2}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/rr_idx/_doc/d3", `{"title":"cherry tart","rank":3}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/_query_rules/rr_set", `{
		"rules":[
			{"id":"r1","type":"pinned","criteria":[{"type":"contains","metadata":"kw","values":["apple"]}],"actions":{"ids":["d3","d_missing"]}},
			{"id":"r2","type":"exclude","criteria":[{"type":"contains","metadata":"kw","values":["apple"]}],"actions":{"ids":["d1"]}}
		]
	}`)
	size2 := 2
	reqObj := &esast.SearchRequest{
		Size:        &size2,
		Sort:        esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "rank", Order: "asc"}}},
		SearchAfter: []any{1},
		Retriever: &esast.RetrieverSpec{
			Rule: &esast.RuleRetrieverSpec{
				RulesetIDs:    []string{"rr_set"},
				MatchCriteria: map[string]any{"kw": "apple"},
				Retriever:     &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
			},
		},
	}
	httpReq := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/rr_idx/_search", nil)
	out, st, _, _ := s.executeRuleRetrieverSearchR74(context.Background(), httpReq, "rr_idx", []string{"rr_idx"}, reqObj, time.Now())
	if st != http.StatusOK || out == nil {
		t.Fatalf("rule retriever status=%d out=%v", st, out)
	}
	// Missing inner retriever -> 400
	_, badSt, _, _ := s.executeRuleRetrieverSearchR74(context.Background(), httpReq, "rr_idx", []string{"rr_idx"}, &esast.SearchRequest{
		Retriever: &esast.RetrieverSpec{Rule: &esast.RuleRetrieverSpec{}},
	}, time.Now())
	if badSt != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", badSt)
	}
}

// -----------------------------------------------------------------------------
// Batch 2: round61_search_fetch, round61_search_aggs_intervals, round61_server_search,
// ingest_pipeline, round61_tasks_ingest, round57_esql_eql, round72_ecosystem_parity
// -----------------------------------------------------------------------------

func TestRound84CovB_Round61SearchFetchFormatting(t *testing.T) {
	t.Parallel()
	igAbove := 3
	igMal := true
	sf := 100.0
	sch := schema.CompileIndexSchema("es_cov_b", "fmt_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"kw":  {Type: "keyword", IgnoreAbove: igAbove},
			"fl":  {Type: "float", IgnoreMalformed: &igMal},
			"hf":  {Type: "half_float", IgnoreMalformed: &igMal},
			"sf":  {Type: "scaled_float", ScalingFactor: sf, IgnoreMalformed: &igMal},
			"dbl": {Type: "double", IgnoreMalformed: &igMal},
			"dn":  {Type: "date_nanos", IgnoreMalformed: &igMal},
			"ck":  {Type: "constant_keyword", Value: "const_v"},
			"tc":  {Type: "token_count", Analyzer: "standard"},
			"nest": {Type: "nested", Properties: map[string]esast.FieldProperty{
				"sub": {Type: "nested", Properties: map[string]esast.FieldProperty{
					"v": {Type: "keyword"},
				}},
				"ck": {Type: "constant_keyword", Value: "nc"},
				"tc": {Type: "token_count", Analyzer: "standard"},
			}},
		},
		Runtime: map[string]esast.FieldProperty{
			"rt_only": {Type: "keyword"},
		},
	})
	// formatUnifiedFieldSliceR61Search edge cases
	_, _, _, _ = formatUnifiedFieldSliceR61Search("kw", "kw", []any{"toolong", "ok", nil}, "", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("fl", "fl", []any{"notnum", 1e300, 1.5}, "", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("fl", "fl", []any{1.5}, "0.00", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("hf", "hf", []any{"notnum", 1e10, 1.25}, "", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("hf", "hf", []any{1.25}, "0.00", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("sf", "sf", []any{"notnum", 1.2345}, "", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("sf", "sf", []any{1.2345}, "0.00", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("dbl", "dbl", []any{"notnum", 2.5}, "", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("dbl", "dbl", []any{2.5}, "0.00", false, sch)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("dn", "dn", []any{"bad-date", "2025-01-01T00:00:00.123456789Z"}, "", false, sch)

	// mergeNestedFieldWithFullPrefixR63Search: nil child, sub-nested recursion, constant_keyword, token_count, invalid format
	doc := map[string]any{
		"nest": []any{
			nil,
			map[string]any{
				"sub": []any{map[string]any{"v": "hello"}},
				"tc":  "one two three",
			},
		},
	}
	out := make(map[string][]any)
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(doc, "nest", "nest", "sub.v", "nest.sub.v", "nest.sub.v", "", sch, out)
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(doc, "nest", "nest", "sub.v", "nest.sub.v", "nest.sub.v", "", sch, out)
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(doc, "nest", "nest", "ck", "nest.ck", "nest.ck", "", sch, out)
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(doc, "nest", "nest", "tc", "nest.tc", "nest.tc", "0.0", sch, out)
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(doc, "nest", "nest", "tc", "nest.tc", "nest.tc", "", sch, out)
	_, _, _ = mergeNestedFieldWithFullPrefixR63Search(map[string]any{}, "nest", "nest", "ck", "nest.ck", "nest.ck", "", sch, make(map[string][]any))

	// emitSingleMatchedFieldIntoOutR61Search with runtime-only field and nil schema
	rtOut := make(map[string][]any)
	rtDefs := map[string]esast.FieldProperty{"rt_only": {Type: "keyword"}}
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(HitRow{ID: "1"}, "fmt_idx", map[string]any{"rt_only": "val"}, map[string]any{"rt_only": []any{"val"}}, rtDefs, "rt_only", "rt_only", "", false, sch, rtOut)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(HitRow{ID: "2"}, "fmt_idx", map[string]any{"rt_only": "val"}, map[string]any{"rt_only": []any{"val"}}, rtDefs, "rt_only", "rt_only", "", false, nil, rtOut)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(HitRow{ID: "3"}, "fmt_idx", map[string]any{"gp": "37.7,-122.4"}, nil, map[string]esast.FieldProperty{"gp": {Type: "geo_point"}}, "gp", "gp", "bad_fmt", false, sch, rtOut)
}

func TestRound84CovB_Round61MovingFunctionsAndContexts(t *testing.T) {
	t.Parallel()
	// evalSingleMovingFunctionsBuiltinR61Search edge/error branches
	if v, err := evalSingleMovingFunctionsBuiltinR61Search("min", nil, nil, nil); err != nil || v == v {
		t.Fatalf("min empty expected NaN, got %v err=%v", v, err)
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("min", nil, []float64{5, 2, 8}, nil); err != nil {
		t.Fatalf("min err: %v", err)
	}
	if v, err := evalSingleMovingFunctionsBuiltinR61Search("max", nil, nil, nil); err != nil || v == v {
		t.Fatalf("max empty expected NaN, got %v err=%v", v, err)
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"v"}, []float64{1, 2}, nil); err == nil {
		t.Fatalf("expected stdDev arity err")
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"v", "bad"}, []float64{1, 2}, nil); err == nil {
		t.Fatalf("expected stdDev parse err")
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("stdDev", []string{"v", "0"}, nil, nil); err != nil {
		t.Fatalf("stdDev empty err: %v", err)
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("ewma", []string{"v", "bad"}, []float64{1, 2}, nil); err == nil {
		t.Fatalf("expected ewma parse err")
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("ewma", []string{"v", "2.0"}, []float64{1, 2}, nil); err == nil {
		t.Fatalf("expected ewma range err")
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("ewma", []string{"v", "0.5"}, nil, nil); err != nil {
		t.Fatalf("ewma empty err: %v", err)
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"v", "bad", "0.5"}, []float64{1, 2}, nil); err == nil {
		t.Fatalf("expected holt alpha err")
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"v", "0.5", "bad"}, []float64{1, 2}, nil); err == nil {
		t.Fatalf("expected holt beta err")
	}
	if _, err := evalSingleMovingFunctionsBuiltinR61Search("holt", []string{"v", "0.5", "0.5"}, nil, nil); err != nil {
		t.Fatalf("holt empty err: %v", err)
	}
	for _, args := range [][]string{
		{"v", "bad", "0.2", "0.2", "2", "true"},
		{"v", "0.2", "bad", "0.2", "2", "true"},
		{"v", "0.2", "0.2", "bad", "2", "true"},
		{"v", "0.2", "0.2", "0.2", "bad", "true"},
		{"v", "0.2", "0.2", "0.2", "2", "notbool"},
		{"v", "0.2", "0.2", "0.2", "0", "true"},
	} {
		if _, err := evalSingleMovingFunctionsBuiltinR61Search("holtWinters", args, []float64{1, 2, 3, 4}, nil); err == nil {
			t.Fatalf("expected holtWinters error for %v", args)
		}
	}

	// evaluateCompletionContextsBoostR61Search: empty defs, geo precision array, invalid geo, matching prefix
	if ok, _, _, _, _, _ := evaluateCompletionContextsBoostR61Search(nil, nil, nil); !ok {
		t.Fatalf("expected ok with empty defs and empty queries")
	}
	geoDefs := []esast.CompletionContextDef{{Name: "loc", Type: "geo", Precision: []any{"5"}}}
	// Invalid geo context
	_, _, _, stBad, _, _ := evaluateCompletionContextsBoostR61Search(
		map[string][]string{"loc": {"9q8yy"}}, geoDefs,
		map[string][]esast.CompletionQueryContext{"loc": {{Context: "not-a-geo"}}},
	)
	if stBad != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad geo context, got %d", stBad)
	}
	// Matching geohash prefix & exact
	okGeo, _, _, stGeo, _, _ := evaluateCompletionContextsBoostR61Search(
		map[string][]string{"loc": {"9q8yyz", "9q8yy"}}, geoDefs,
		map[string][]esast.CompletionQueryContext{"loc": {{Context: map[string]any{"lat": 37.77, "lon": -122.42}, Neighbours: []any{"4"}}}},
	)
	if stGeo != 0 {
		t.Fatalf("unexpected geo status=%d ok=%v", stGeo, okGeo)
	}
}

func TestRound84CovB_IngestPipelineAndReindexPreflight(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	h := s.Handler()

	// Pipeline HEAD when empty -> 404
	if rec := doRound84CovBReq(h, http.MethodHead, "/_ingest/pipeline", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on empty HEAD pipelines, got %d", rec.Code)
	}
	// Pipeline cycle PUT is accepted (ES detects cycles at execution time)
	_ = doRound84CovBReq(h, http.MethodPut, "/_ingest/pipeline/p_a", `{"processors":[{"pipeline":{"name":"p_b"}}]}`)
	cyc := doRound84CovBReq(h, http.MethodPut, "/_ingest/pipeline/p_b", `{"processors":[{"pipeline":{"name":"p_a"}}]}`)
	if cyc.Code != http.StatusOK {
		t.Fatalf("expected 200 on pipeline PUT, got %d body=%s", cyc.Code, cyc.Body.String())
	}
	// GET with comma list + empty segment + * + summary=true
	if rec := doRound84CovBReq(h, http.MethodGet, "/_ingest/pipeline/p_a,,*?summary=true", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET pipelines, got %d body=%s", rec.Code, rec.Body.String())
	}
	// DELETE with empty comma segment
	if rec := doRound84CovBReq(h, http.MethodDelete, "/_ingest/pipeline/p_a,", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on DELETE pipeline, got %d body=%s", rec.Code, rec.Body.String())
	}

	// validateReindexPreflightRound61: bad remote unknown key & bad source size
	for _, body := range []string{
		`{"source":{"index":"a","size":"bad_int"},"dest":{"index":"b"}}`,
		`{"source":{"index":"a","size":[]},"dest":{"index":"b"}}`,
		`{"source":{"index":"a","size":0},"dest":{"index":"b"}}`,
		`{"source":{"index":"a","remote":{"host":"https://example.com:9200","bogus_key":true}},"dest":{"index":"b"}}`,
		`{"source":{"index":"a"},"dest":{"index":"b","bogus_dst":1}}`,
	} {
		rec := doRound84CovBReq(h, http.MethodPost, "/_reindex", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d body=%s", body, rec.Code, rec.Body.String())
		}
	}
}

func TestRound84CovB_Round61IntervalsAndESQLSearch(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodPut, "/_scripts/int_true", `{"script":{"lang":"painless","source":"return true;"}}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/iv_idx", `{"mappings":{"properties":{"body":{"type":"text"},"alias_body":{"type":"alias","path":"body"},"kw":{"type":"keyword"}}}}`)
	sch := s.getOrCompileReadOnlySchema(context.Background(), "iv_idx")
	q := &esast.Query{
		Intervals: map[string]esast.IntervalsRule{
			"alias_body": {
				Match: &esast.IntervalsMatch{
					Query: "hello world",
					Filter: &esast.IntervalsFilter{
						Script: &esast.ScriptSpec{ID: "int_true"},
					},
				},
			},
			"kw": {
				Match: &esast.IntervalsMatch{Query: "alpha"},
			},
		},
	}
	_, _, _ = evalIntervalsCompoundQueryWithServerR77(s, sch, map[string]any{"body": "hello world", "kw": "alpha"}, q, true, true)
	_, _, _ = evalIntervalsCompoundQueryWithServerR77(s, sch, map[string]any{"body": "hello world"}, nil, true, false)

	// EQL search with ignore_unavailable & allow_no_indices query params
	_ = doRound84CovBReq(h, http.MethodPut, "/eql_idx", `{"mappings":{"properties":{"event":{"properties":{"category":{"type":"keyword"}}},"name":{"type":"keyword"}}}}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/eql_idx/_doc/1", `{"event":{"category":"process"},"name":"ssh"}`)
	eqlRec := doRound84CovBReq(h, http.MethodPost, "/eql_idx/_eql/search?ignore_unavailable=true&allow_no_indices=true", `{"query":"process where name == \"ssh\""}`)
	if eqlRec.Code != http.StatusOK {
		t.Fatalf("EQL search status=%d body=%s", eqlRec.Code, eqlRec.Body.String())
	}
}

// -----------------------------------------------------------------------------
// Batch 3: round60_features, server handleHeadIndex, round49_features_license_ml,
// round49_features_security_inference, round72_search_runtime_scripts_aggs,
// round63_esql_mvt_modules
// -----------------------------------------------------------------------------

func TestRound84CovB_Round60NodesStatsClusterStateAndHeadIndex(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodPut, "/cs_open", `{}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/cs_closed", `{}`)
	_ = doRound84CovBReq(h, http.MethodPost, "/cs_closed/_close", `{}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/.cs_hidden", `{}`)

	// Nodes stats with _all and empty segment
	if rec := doRound84CovBReq(h, http.MethodGet, "/_nodes/stats/_all,", ""); rec.Code != http.StatusOK {
		t.Fatalf("nodes stats _all status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doRound84CovBReq(h, http.MethodHead, "/_nodes/stats/jvm", ""); rec.Code != http.StatusOK {
		t.Fatalf("nodes stats HEAD status=%d", rec.Code)
	}
	if rec := doRound84CovBReq(h, http.MethodGet, "/_nodes/stats/bad_metric", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("nodes stats bad metric status=%d", rec.Code)
	}

	// Cluster state with _all, empty segment, expand_wildcards=none & allow_no_indices=false -> 404
	if rec := doRound84CovBReq(h, http.MethodGet, "/_cluster/state/_all,", ""); rec.Code != http.StatusOK {
		t.Fatalf("cluster state _all status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doRound84CovBReq(h, http.MethodGet, "/_cluster/state/metadata/*?expand_wildcards=none&allow_no_indices=false", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("cluster state none+no_indices status=%d", rec.Code)
	}
	if rec := doRound84CovBReq(h, http.MethodGet, "/_cluster/state/metadata/*?expand_wildcards=open", ""); rec.Code != http.StatusOK {
		t.Fatalf("cluster state open status=%d", rec.Code)
	}
	if rec := doRound84CovBReq(h, http.MethodGet, "/_cluster/state/metadata/*?expand_wildcards=closed", ""); rec.Code != http.StatusOK {
		t.Fatalf("cluster state closed status=%d", rec.Code)
	}
	if rec := doRound84CovBReq(h, http.MethodGet, "/_cluster/state/metadata/*?expand_wildcards=open,closed", ""); rec.Code != http.StatusOK {
		t.Fatalf("cluster state open,closed status=%d", rec.Code)
	}

	// handleHeadIndex across alias, closed, hidden, missing
	_ = doRound84CovBReq(h, http.MethodPut, "/_aliases", `{"actions":[{"add":{"index":"cs_open","alias":"cs_alias"}}]}`)
	_ = doRound84CovBReq(h, http.MethodHead, "/cs_alias,cs_missing?ignore_unavailable=true&expand_wildcards=open", "")
	_ = doRound84CovBReq(h, http.MethodHead, "/cs_*?expand_wildcards=open", "")
	_ = doRound84CovBReq(h, http.MethodHead, "/.cs_hidden,cs_open?expand_wildcards=open", "")
}

func TestRound84CovB_Round49FleetProfilingAndCatML(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodPut, "/fl_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/fl_idx/_doc/1", `{"a":"v1"}`)

	// Fleet global_checkpoints & _fleet_search with wait_for_checkpoints variants
	for _, path := range []string{
		"/fl_idx/_fleet/global_checkpoints",
		"/fl_idx/_fleet/global_checkpoints",
		"/fl_idx/_fleet_search?wait_for_checkpoints=bad",
		"/missing_fl/_fleet_search?wait_for_checkpoints=1",
		"/fl_idx/_fleet_search?wait_for_checkpoints=,",
		"/fl_idx/_fleet_search?wait_for_checkpoints=0",
	} {
		rec := doRound84CovBReq(h, http.MethodGet, path, "")
		if rec.Code >= 500 {
			t.Fatalf("fleet %s 5xx: %d body=%s", path, rec.Code, rec.Body.String())
		}
	}
	_ = doRound84CovBReq(h, http.MethodHead, "/fl_idx/_fleet/global_checkpoints", "")
	_ = doRound84CovBReq(h, http.MethodPost, "/fl_idx/_fleet/global_checkpoints", `{}`)

	// Profiling stacktraces API
	_ = doRound84CovBReq(h, http.MethodPut, "/prof_idx", `{"mappings":{"properties":{"Stacktrace":{"properties":{"id":{"type":"keyword"},"count":{"type":"long"}}}}}}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/prof_idx/_doc/1", `{"Stacktrace":{"id":"s1","count":3}}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/prof_idx/_doc/2", `{"Stacktrace":{"id":"s1","count":2}}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/prof_idx/_doc/3", `{"Stacktrace":{"id":"","count":1}}`)
	profRec := doRound84CovBReq(h, http.MethodPost, "/_profiling/stacktraces", `{"index":"prof_idx","ids_field":"Stacktrace.id"}`)
	if profRec.Code != http.StatusOK {
		t.Fatalf("profiling stacktraces status=%d body=%s", profRec.Code, profRec.Body.String())
	}
	_ = doRound84CovBReq(h, http.MethodDelete, "/_profiling/stacktraces", "")

	// Text structure API (find_structure)
	_ = doRound84CovBReq(h, http.MethodPost, "/_text_structure/find_structure", `2025-01-01 INFO hello\n2025-01-02 WARN world`)
	_ = doRound84CovBReq(h, http.MethodGet, "/_text_structure/find_structure", "")

	// Cat ML endpoints
	for _, path := range []string{
		"/_cat/ml/anomaly_detectors?format=json",
		"/_cat/ml/data_frame/analytics?format=json",
		"/_cat/ml/datafeeds?format=json",
		"/_cat/ml/trained_models?format=json",
	} {
		_ = doRound84CovBReq(h, http.MethodGet, path, "")
	}
	// Graph explore error paths
	_ = doRound84CovBReq(h, http.MethodGet, "/fl_idx/_graph/explore", "")
	_ = doRound84CovBReq(h, http.MethodPost, "/fl_idx/_graph/explore", `{"query":{"match_all":{}}}`)
}

func TestRound84CovB_Round72MultiTermsSortAndRound63InspectESQL(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodPut, "/esql_dyn", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{
			"dynamic":"false",
			"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword","time_series_dimension":true},
				"cpu":{"type":"double","time_series_metric":"gauge"},
				"host_alias":{"type":"alias","path":"host"}
			}
		}
	}`)
	sum := inspectESQLFromTargetSchemasForReqR73(s, context.Background(), nil, "esql_dyn")
	if !sum.hasMappings || !sum.dynamicFalse {
		t.Fatalf("expected hasMappings & dynamicFalse, got %+v", sum)
	}
	// Also test missing concrete index target
	_ = inspectESQLFromTargetSchemasForReqR73(s, context.Background(), nil, "no_such_esql_idx")

	// sortMultiTermsBucketsWithSchemaR65 across []map[string]any, _count, missing metric paths
	buckets := []map[string]any{
		{"key": []any{"b"}, "doc_count": float64(2)},
		{"key": []any{"a"}, "doc_count": float64(5)},
		{"key": []any{"c"}, "doc_count": "bad"},
	}
	_ = sortMultiTermsBucketsWithSchemaR65(buckets, []map[string]any{{"_count": "asc"}}, nil, nil, nil)
	_ = sortMultiTermsBucketsWithSchemaR65(buckets, []map[string]any{{"missing_metric": "desc"}}, nil, nil, nil)
	_ = sortMultiTermsBucketsWithSchemaR65(buckets[:1], []map[string]any{{"_count": "asc"}}, nil, nil, nil)

	// applyTrueCumulativeCardinalityWithHitsR65 with hits lacking source / version
	aggs := map[string]esast.AggSpec{
		"dh": {
			DateHistogram: &esast.DateHistogramAggSpec{Field: "@timestamp", CalendarInterval: "day"},
			Aggs: map[string]esast.AggSpec{
				"u":  {Cardinality: &esast.MetricAggSpec{Field: "uid"}},
				"cu": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "u"}},
			},
		},
	}
	aggsOut := map[string]any{
		"dh": map[string]any{
			"buckets": []any{
				map[string]any{"key": float64(1735689600000), "doc_count": int64(1), "u": map[string]any{"value": int64(1)}},
			},
		},
	}
	applyTrueCumulativeCardinalityWithHitsR65(aggs, aggsOut, []HitRow{
		{ID: "1", Index: "idx1", Version: 0, Source: nil},
		{ID: "2", Index: "", Version: 2, Source: json.RawMessage(`{"@timestamp":"2025-01-01T00:00:00Z","uid":"u1"}`)},
	}, schema.CompileIndexSchema("es_cov_b", "idx1", &esast.MappingSpec{}))
}

// -----------------------------------------------------------------------------
// Batch 4: high-yield pure helpers across round60, round49, round48, round57,
// round72, round61, sqlbackend, server, round63
// -----------------------------------------------------------------------------

func TestRound84CovB_Round60CompatAndWireHeaders(t *testing.T) {
	t.Parallel()
	var nilSrv *Server
	if nilSrv.hasExplicitTargetESVersion() {
		t.Fatalf("nil server should not have explicit version")
	}
	if v := nilSrv.getTargetESVersion(); v != "7.10.2" {
		t.Fatalf("nil server version=%q", v)
	}
	s := newRound84CovBServer(true)
	_, _ = s.physicalDeleteDocs(context.Background(), nil, nil)
	s.SetTargetESVersion("")
	if s.getTargetESVersion() != "7.10.2" {
		t.Fatalf("expected default 7.10.2")
	}
	req9Meta := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req9Meta.Header.Set("X-Elastic-Client-Meta", "es=9.0.0")
	req9UA := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req9UA.Header.Set("User-Agent", "elasticsearch-js/9.1.0")
	sNoExp := NewServer("es_noexp", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	if !sNoExp.isES9Mode(req9Meta) || !sNoExp.isES9Mode(req9UA) {
		t.Fatalf("expected ES9 mode for meta/UA")
	}
	if sNoExp.effectiveClusterESVersionNumber(nil) != "7.10.2" {
		t.Fatalf("expected 7.10.2 default")
	}
	sOS := NewServer("es_os", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	sOS.SetESDistribution("opensearch")
	sOS.mu.Lock()
	sOS.targetESVersion = "2.11.0"
	sOS.mu.Unlock()
	if sOS.isES9Mode(req9Meta) {
		t.Fatalf("opensearch should not be ES9")
	}
	if got := sOS.effectiveClusterESVersionNumber(nil); got != "2.11.0" {
		t.Fatalf("expected 2.11.0, got %q", got)
	}

	if v, ok := extractCompatibleWithParam("application/json; compatible-with"); !ok || v != "" {
		t.Fatalf("unexpected param result: %q %v", v, ok)
	}
	if _, ok := extractCompatibleWithParam("application/json; compatible-with-extra=8"); ok {
		t.Fatalf("expected false for compatible-with-extra")
	}

	if !s.validateWireAcceptAndCompatHeadersRound60(httptest.NewRecorder(), nil) {
		t.Fatalf("nil req should pass")
	}
	for _, tc := range []struct {
		ct  string
		acc string
		ok  bool
	}{
		{"", "", true},
		{"   ", " , ", false},
		{"application/vnd.elasticsearch+json", "", false},
		{"application/vnd.elasticsearch+json; compatible-with=6", "", false},
		{"application/vnd.elasticsearch+json; compatible-with=8", "application/vnd.elasticsearch+json; compatible-with=7", false},
		{"", "application/vnd.elasticsearch+json; compatible-with=6", false},
		{"", "application/vnd.opensearch+json; compatible-with=9", false},
		{"", "application/json; compatible-with=6", false},
		{"", "application/xml", false},
		{"", "application/vnd.opensearch+json; compatible-with=2", true},
		{"", "application/vnd.elasticsearch+json; compatible-with=9", true},
	} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		if tc.ct != "" {
			req.Header.Add("Content-Type", tc.ct)
		}
		if tc.acc != "" {
			req.Header.Add("Accept", tc.acc)
		}
		if got := s.validateWireAcceptAndCompatHeadersRound60(httptest.NewRecorder(), req); got != tc.ok {
			t.Fatalf("ct=%q acc=%q got=%v want=%v", tc.ct, tc.acc, got, tc.ok)
		}
	}
	if withLegacyDocType(nil, "doc") != nil {
		t.Fatalf("expected nil")
	}
	reqPlain := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	if withLegacyDocType(reqPlain, "") != reqPlain {
		t.Fatalf("expected same req")
	}
	if explicitLegacyDocTypeFromRequest(nil) != "" || legacyDocTypeFromRequest(nil) != "_doc" {
		t.Fatalf("unexpected legacy doc type for nil req")
	}
}

func TestRound84CovB_Round49URLPatternsAndIPChecks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"", false},
		{"10.0.0.1", false},
		{"0x7f000001", true},
		{"2130706433", true},
		{"0177.0.0.1", true},
		{"127.1", true},
		{"example.com", false},
	} {
		if got := isAmbiguousOrNonStandardIPLiteralR65(tc.host); got != tc.want {
			t.Fatalf("isAmbiguousOrNonStandardIPLiteralR65(%q)=%v want=%v", tc.host, got, tc.want)
		}
	}
	imds4 := netip.MustParseAddr("169.254.169.254")
	unspec := netip.MustParseAddr("0.0.0.0")
	imds6 := netip.MustParseAddr("fd00:ec2::254")
	pub := netip.MustParseAddr("8.8.8.8")
	loop := netip.MustParseAddr("127.0.0.1")
	if !isUnconditionallyBlockedSnapshotHostOrIPR65("metadata.google.internal", nil) ||
		!isUnconditionallyBlockedSnapshotHostOrIPR65("", &imds4) ||
		!isUnconditionallyBlockedSnapshotHostOrIPR65("", &unspec) ||
		!isUnconditionallyBlockedSnapshotHostOrIPR65("", &imds6) ||
		isUnconditionallyBlockedSnapshotHostOrIPR65("example.com", &pub) {
		t.Fatalf("unexpected blocked snapshot host/IP result")
	}
	if !isPrivateOrLoopbackSnapshotHostOrIPR65("localhost", nil) ||
		!isPrivateOrLoopbackSnapshotHostOrIPR65("svc.internal", nil) ||
		!isPrivateOrLoopbackSnapshotHostOrIPR65("", &loop) ||
		isPrivateOrLoopbackSnapshotHostOrIPR65("example.com", &pub) {
		t.Fatalf("unexpected private/loopback snapshot host/IP result")
	}
	_, _, _ = matchExplicitAllowedURLPatternR65("no-scheme*", "no-scheme-url", "https", "example.com")
	_, _, _ = matchExplicitAllowedURLPatternR65("ht*://example.com/*", "https://example.com/a", "https", "example.com")
	_, _, _ = matchExplicitAllowedURLPatternR65("http://example.com/*", "https://example.com/a", "https", "example.com")
	_, _, _ = matchExplicitAllowedURLPatternR65("https://user@example.com/*", "https://user@example.com/a", "https", "example.com")
	_, _, _ = matchExplicitAllowedURLPatternR65("https://[::1]:8080/*", "https://[::1]:8080/a", "https", "::1")
	_, _, _ = matchExplicitAllowedURLPatternR65("https://[::1*", "https://[::1/a", "https", "::1")
	_, _, _ = matchExplicitAllowedURLPatternR65("https://snap*", "https://snap.test/a", "https", "snap.test")
	_, _, _ = matchExplicitAllowedURLPatternR65("https://other.test/*", "https://snap.test/a", "https", "snap.test")
	_, _, _ = matchExplicitAllowedURLPatternR65("https://93.184.216.34/*", "https://93.184.216.34/a", "https", "93.184.216.34")
	_, _, _ = matchExplicitAllowedURLPatternR65("https://other.test/*", "https://snap.test/a", "https", "other.test")
	if a, _, _ := evaluateAllowedURLPatternsR65(nil, "https://a.test/", "https", "a.test"); a {
		t.Fatalf("expected false for empty patterns")
	}
	if a, _, _ := evaluateAllowedURLPatternsR65([]string{"", "-https://a.test/*", "https://*"}, "https://a.test/x", "https", "a.test"); a {
		t.Fatalf("expected false for excluded URL")
	}
	if a, _, _ := evaluateAllowedURLPatternsR65([]string{"-https://b.test/*", "https://a.test/*"}, "https://a.test/x", "https", "a.test"); !a {
		t.Fatalf("expected true for allowed URL")
	}
}

func TestRound84CovB_Round49LicenseAndML(t *testing.T) {
	t.Parallel()
	if isLicenseTrialActivatedR65(nil) {
		t.Fatalf("expected false for nil server")
	}
	setLicenseTrialActivatedR65(nil, true)

	s := newRound84CovBServer(true)
	h := s.Handler()
	s.telemetryMu.Lock()
	s.analyticsUsage = nil
	s.healthUsage = nil
	s.telemetryMu.Unlock()

	_ = doRound84CovBReq(h, http.MethodGet, "/_xpack/license", "")
	_ = doRound84CovBReq(h, http.MethodHead, "/_xpack/license", "")
	_ = doRound84CovBReq(h, http.MethodGet, "/_license?accept_enterprise=false", "")
	_ = doRound84CovBReq(h, http.MethodPut, "/_license", `{}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/_license", `{"uid":"u-123"}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/_license", `{"type":"basic"}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/_license", `{"licenses":[{"type":"trial","expiry_date_in_millis":4102444800000}]}`)
	_ = doRound84CovBReq(h, http.MethodPost, "/_license/start_trial?acknowledge=true", `{}`)

	// ML anomaly detectors lifecycle
	_ = doRound84CovBReq(h, http.MethodGet, "/_ml/anomaly_detectors", "")
	_ = doRound84CovBReq(h, http.MethodGet, "/_ml/anomaly_detectors/missing_job", "")
	_ = doRound84CovBReq(h, http.MethodPut, "/_ml/anomaly_detectors/j1", `{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count"}]},"data_description":{"time_field":"@timestamp"}}`)
	_ = doRound84CovBReq(h, http.MethodGet, "/_ml/anomaly_detectors/j1/_stats", "")
	_ = doRound84CovBReq(h, http.MethodDelete, "/_ml/anomaly_detectors/j1", "")
	_ = doRound84CovBReq(h, http.MethodGet, "/_xpack/usage", "")
}

func TestRound84CovB_Round48HelpersAndErrors(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	if _, ok := s.lookupStoredScript(""); ok {
		t.Fatalf("empty id should not resolve")
	}
	if _, ok := s.lookupStoredScript("missing"); ok {
		t.Fatalf("missing id should not resolve")
	}
	if !isValidESScriptContext("score") || isValidESScriptContext("nope") {
		t.Fatalf("unexpected script context check")
	}
	if !isEmitFieldExecuteContextRound60("keyword_field") || isEmitFieldExecuteContextRound60("score") {
		t.Fatalf("unexpected emit context check")
	}
	if m := extractSchemaFieldTypesMapRound60(nil); m != nil {
		t.Fatalf("expected nil for nil schema")
	}
	sch := schema.CompileIndexSchema("es_cov_b", "sc_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"title": {Type: "text", Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}}}},
	})
	if m := extractSchemaFieldTypesMapRound60(sch); m["title"] == "" {
		t.Fatalf("expected title type")
	}
	_ = normalizeJSONNumbersPreservingFloatDotRound60(map[string]any{
		"f": json.Number("1.5"),
		"i": json.Number("42"),
		"b": json.Number("999999999999999999999999999"),
		"x": json.Number("not-a-num"),
		"a": []any{json.Number("2.25"), "s"},
	})
	if tp, _ := classifyInnerScriptExceptionRound60("arithmetic_exception: / by zero"); tp != "arithmetic_exception" {
		t.Fatalf("unexpected type: %q", tp)
	}
	if tp, _ := classifyInnerScriptExceptionRound60("generic failure"); tp != "illegal_argument_exception" {
		t.Fatalf("unexpected type: %q", tp)
	}
	writePainlessScriptErrorRound60(httptest.NewRecorder(), http.StatusBadRequest, nil)
	if s.resolveStoredScriptSpec(nil) != nil {
		t.Fatalf("expected nil")
	}
	var nilSrv *Server
	if nilSrv.resolveStoredScriptSpec("x") != "x" {
		t.Fatalf("expected passthrough")
	}
	_ = s.resolveStoredScriptSpec(map[string]any{"id": "missing_script"})
	_ = doRound84CovBReq(s.Handler(), http.MethodHead, "/_scripts/", "")
}

func TestRound84CovB_Round57SLMAndSnapshotAnalyze(t *testing.T) {
	t.Parallel()
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodPut, "/_snapshot/r_slm", `{"type":"source"}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/_snapshot/r_slm/sn1", `{"metadata":{"policy":"p_ok"}}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/_snapshot/r_slm/sn2", `{"metadata":{"policy":"p_ok"}}`)
	s.mu.Lock()
	s.slmStats = nil
	s.slmPolicyStats = nil
	s.slmPolicies = map[string]map[string]any{
		"p_nil":   nil,
		"p_nopol": {},
		"p_noret": {"policy": map[string]any{}},
		"p_norep": {"policy": map[string]any{"retention": map[string]any{"max_count": 1}}},
		"p_ok": {"policy": map[string]any{
			"repository": "r_slm",
			"retention":  map[string]any{"max_count": 1, "min_count": 0, "expire_after": "0s"},
		}},
	}
	s.mu.Unlock()
	_ = doRound84CovBReq(h, http.MethodPost, "/_slm/_execute_retention", `{}`)
	_ = doRound84CovBReq(h, http.MethodGet, "/_slm/stats", "")

	// Snapshot _analyze edge cases (bad byte sizes, missing repo, readonly repo, timeout)
	_ = doRound84CovBReq(h, http.MethodPost, "/_snapshot/missing_repo/_analyze", `{}`)
	_ = doRound84CovBReq(h, http.MethodPost, "/_snapshot/r_slm/_analyze?max_blob_size=bad&max_total_data_size=bad&human=false&detailed=true", `{}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/_snapshot/r_ro", `{"type":"source","settings":{"readonly":true}}`)
	_ = doRound84CovBReq(h, http.MethodPost, "/_snapshot/r_ro/_analyze", `{}`)
	_ = doRound84CovBReq(h, http.MethodPut, "/_snapshot/r_slow", `{"type":"source","settings":{"max_snapshot_bytes_per_sec":"1b"}}`)
	_ = doRound84CovBReq(h, http.MethodPost, "/_snapshot/r_slow/_analyze?max_blob_size=10kb&timeout=1ms", `{}`)
}

func TestRound84CovB_Round72HybridScoresAndRescore(t *testing.T) {
	t.Parallel()
	_ = normalizeSubScoresR72(nil, "min_max")
	_ = normalizeSubScoresR72([]float64{1, 2, 3}, "none")
	_ = normalizeSubScoresR72([]float64{0, 0}, "l2")
	_ = normalizeSubScoresR72([]float64{3, 4}, "l2")
	_ = normalizeSubScoresR72([]float64{5, 1, 3}, "min_max")
	_ = normalizeSubScoresR72([]float64{0, 0}, "min_max")
	_ = normalizeSubScoresR72([]float64{2, 2}, "min_max")

	_ = combineHybridDocScoresR72(nil, nil, "rrf")
	_ = combineHybridDocScoresWithPresenceR73([]float64{1, 2}, []bool{true, true}, []float64{0, 0}, "rrf", 0, nil)
	_ = combineHybridDocScoresWithPresenceR73([]float64{1, 2}, []bool{true, false}, []float64{1, 1}, "rrf", 0, []int{2, 1})
	_ = combineHybridDocScoresWithPresenceR73([]float64{0, 2}, []bool{true, true}, []float64{1, 1}, "harmonic_mean", 60, nil)
	_ = combineHybridDocScoresWithPresenceR73([]float64{0, 2}, []bool{false, false}, []float64{1, 1}, "harmonic_mean", 60, nil)
	_ = combineHybridDocScoresWithPresenceR73([]float64{0, 2}, []bool{true, true}, []float64{1, 1}, "geometric_mean", 60, nil)
	_ = combineHybridDocScoresWithPresenceR73([]float64{0, 2}, []bool{false, false}, []float64{1, 1}, "geometric_mean", 60, nil)
	_ = combineHybridDocScoresR72([]float64{1, 3}, []float64{1, 1}, "arithmetic_mean")

	if c := compareRuleSortAfterR84([]any{2}, []any{1}, esast.SortSlice{{Entry: esast.SortFieldSpec{Order: "desc"}}}); c >= 0 {
		t.Fatalf("expected <0 for desc 2 vs 1, got %d", c)
	}
	if c := compareRuleSortAfterR84([]any{1}, []any{1}, nil); c != 0 {
		t.Fatalf("expected 0 for equal, got %d", c)
	}

	s := newRound84CovBServer(true)
	if w := maxRescoreWindow(nil, 5); w != 0 {
		t.Fatalf("expected 0, got %d", w)
	}
	win50 := 50
	if w := maxRescoreWindow(&esast.SearchRequest{
		Rescore: []esast.RescoreSpec{
			{},
			{WindowSize: &win50, Query: &esast.RescoreQuerySpec{RescoreQuery: &esast.Query{MatchAll: map[string]any{}}}},
		},
	}, 5); w != 50 {
		t.Fatalf("expected 50, got %d", w)
	}
	_ = s.applyRescoreToHits(nil, nil, nil, nil, 5)
	_ = s.applyRescoreToHits(&esast.SearchRequest{Rescore: []esast.RescoreSpec{{}}}, []HitRow{{ID: "1", Score: 1.0}}, nil, nil, 5)
}

func TestRound84CovB_Round61ScoreDocSQLTypesAndRoutes(t *testing.T) {
	t.Parallel()
	doc := map[string]any{"title": "hello world", "tag": "alpha", "num": 10}
	_, _ = evalTransientDocQueryScoreRound61(doc, nil)
	_, _ = scoreDocAgainstESQueryRound61(doc, nil)
	for _, rawQ := range []map[string]any{
		{"match_all": map[string]any{"boost": 2.0}},
		{"match_none": map[string]any{}},
		{"term": map[string]any{"missing": "x"}},
		{"term": map[string]any{"tag": map[string]any{"value": "alpha", "boost": 2.0}}},
		{"term": map[string]any{"tag": "beta"}},
		{"match": map[string]any{"missing": "hello"}},
		{"match": map[string]any{"title": ""}},
		{"match": map[string]any{"title": map[string]any{"query": "hello absent", "operator": "and"}}},
		{"match": map[string]any{"title": map[string]any{"query": "hello", "boost": 1.5}}},
		{"range": map[string]any{"missing": map[string]any{"gte": 1}}},
		{"range": map[string]any{"num": map[string]any{"gte": 5, "lte": 15}}},
		{"range": map[string]any{"num": map[string]any{"gte": 20}}},
		{"exists": map[string]any{"field": "missing"}},
		{"exists": map[string]any{"field": "tag"}},
		{"bool": map[string]any{"must": []any{map[string]any{"term": map[string]any{"tag": "alpha"}}}, "filter": []any{map[string]any{"exists": map[string]any{"field": "num"}}}, "must_not": []any{map[string]any{"term": map[string]any{"tag": "beta"}}}, "boost": 2.0}},
		{"bool": map[string]any{"should": []any{map[string]any{"term": map[string]any{"tag": "beta"}}}}},
		{"constant_score": map[string]any{"filter": map[string]any{"term": map[string]any{"tag": "beta"}}}},
	} {
		_, _ = evalTransientDocQueryScoreRound61(doc, rawQ)
	}

	for _, sqlType := range []string{
		"FLOAT", "DOUBLE", "BOOLEAN", "BOOL", "DATETIMEV2(3)", "DATETIMEV2(6)",
		"DATETIMEV2", "DATETIME", "DATE", "LARGEINT", "BIGINT", "INT", "INTEGER",
		"SMALLINT", "TINYINT", "UNKNOWN_XYZ",
	} {
		_, _ = mapSQLScalarTypeToDorisArrayR64(sqlType)
	}

	// globalIngestRegexCacheRound61 eviction/duplicate check
	_, _ = getOrCompileCachedIngestRegexRound61("round84_cov_b_pat_1", func(p string) (*regexp.Regexp, error) { return regexp.Compile(p) })
	_, _ = getOrCompileCachedIngestRegexRound61("round84_cov_b_pat_1", func(p string) (*regexp.Regexp, error) { return regexp.Compile(p) })

	// server.go 2-segment routes + round63 helper
	s := newRound84CovBServer(true)
	h := s.Handler()
	_ = doRound84CovBReq(h, http.MethodGet, "/_resolve/index", "")
	_ = doRound84CovBReq(h, http.MethodPost, "/_flush/synced", "")
	_ = doRound84CovBReq(h, http.MethodGet, "/_security/_authenticate", "")
	_ = doRound84CovBReq(h, http.MethodGet, "/_scripts/painless/_context", "")

	var nilSrv *Server
	_ = resolveConcreteTermVectorIndexRound63(nilSrv, "idx")
	_ = resolveConcreteTermVectorIndexRound63(s, "missing")
}
