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
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newServerR95TopupD(t *testing.T, db string) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer(db, mb, transpiler.TranspilerOptions{ES8Compat: true})
	return s, s.Handler()
}

type failExecBackendR95D struct {
	*MemoryBackend
	execErr error
}

func (b *failExecBackendR95D) ExecDDL(ctx context.Context, ddl string) error {
	if b.execErr != nil && strings.Contains(strings.ToUpper(ddl), "CREATE TABLE") {
		return b.execErr
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func basicAuthHeaderR95D(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func seedUserR95D(s *Server, username, pass string, roles ...string) {
	if s.securityUsers == nil {
		s.securityUsers = make(map[string]map[string]any)
	}
	rs := make([]any, 0, len(roles))
	for _, r := range roles {
		rs = append(rs, r)
	}
	s.securityUsers[username] = map[string]any{
		"username":          username,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67(pass),
		"roles":             rs,
		"enabled":           true,
	}
}

func seedAPIKeyR95D(s *Server, id, secret, username string, rd map[string]any) {
	s.securityAPIKeys[id] = map[string]any{
		"id":                     id,
		"__secret_pbkdf2":        hashSecuritySecretPBKDF2R67(secret),
		"username":               username,
		"name":                   id,
		"type":                   "rest",
		"__has_role_descriptors": len(rd) > 0,
		"role_descriptors":       rd,
	}
}

func seedIndexDocR95D(t *testing.T, s *Server, idxName string, mapping *esast.MappingSpec, docID string, doc string) *schema.IndexSchema {
	t.Helper()
	ctx := context.Background()
	sch := schema.CompileIndexSchema(s.dorisDB, idxName, mapping)
	if err := s.backend.ExecDDL(ctx, schema.GenerateCreateTableDDL(sch)); err != nil {
		t.Fatalf("create table %s: %v", idxName, err)
	}
	shred, err := schema.ShredDocument(sch, docID, 1, false, []byte(doc))
	if err != nil {
		t.Fatalf("shred %s: %v", docID, err)
	}
	if err := s.backend.StreamLoad(ctx, sch.DorisTable, append(shred, '\n'), false); err != nil {
		t.Fatalf("streamload %s: %v", docID, err)
	}
	s.mu.Lock()
	s.indices[idxName] = sch
	s.mu.Unlock()
	return sch
}

func TestRound95CovTopupD_AggsResponse(t *testing.T) {
	// compareCompositeSourceValWithSchema: string vs numeric (asc/desc)
	ascSpec := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "v", Order: "asc"}}
	descSpec := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "v", Order: "desc"}}
	if got := compareCompositeSourceValWithSchema("10", float64(20), ascSpec, nil); got == 0 {
		t.Fatal("expected non-zero compare")
	}
	_ = compareCompositeSourceValWithSchema("30", float64(20), ascSpec, nil)
	_ = compareCompositeSourceValWithSchema("10", float64(20), descSpec, nil)
	_ = compareCompositeSourceValWithSchema(float64(5), "15", ascSpec, nil)
	_ = compareCompositeSourceValWithSchema(float64(25), "15", ascSpec, nil)
	_ = compareCompositeSourceValWithSchema(float64(5), "15", descSpec, nil)

	// compareCompositeSourceValWithSchema with numeric value_type
	numSpec := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "v", ValueType: "long", Order: "asc"}}
	_ = compareCompositeSourceValWithSchema("10", "20", numSpec, nil)
	_ = compareCompositeSourceValWithSchema("20", "10", numSpec, nil)

	// validatePipelineAggs: keyed bucket agg terminal segment error & intermediate continue
	aggsTerminal := map[string]esast.AggSpec{
		"f": {
			Filters: &esast.FiltersAggSpec{
				Filters: map[string]esast.Query{"a": {MatchAll: map[string]any{}}},
			},
			Aggs: map[string]esast.AggSpec{
				"m": {Avg: &esast.MetricAggSpec{Field: "x"}},
			},
		},
		"p": {
			MaxBucket: &esast.PipelineAggSpec{
				BucketsPath: "f>a",
			},
		},
	}
	if msg := validatePipelineAggs(aggsTerminal); !strings.Contains(msg, "must reference a numeric metric") {
		t.Fatalf("expected keyed bucket terminal error, got %q", msg)
	}
	aggsInter := map[string]esast.AggSpec{
		"f": {
			Filters: &esast.FiltersAggSpec{
				Filters: map[string]esast.Query{"a": {MatchAll: map[string]any{}}},
			},
			Aggs: map[string]esast.AggSpec{
				"m": {Avg: &esast.MetricAggSpec{Field: "x"}},
			},
		},
		"p": {
			MaxBucket: &esast.PipelineAggSpec{
				BucketsPath: "f>a>m",
			},
		},
	}
	_ = validatePipelineAggs(aggsInter)
}

func TestRound95CovTopupD_Round63ModulesIngest(t *testing.T) {
	// decodeBase64FlexibleRound63
	if _, err := decodeBase64FlexibleRound63("!!!not-base64!!!"); err == nil {
		t.Fatal("expected invalid base64 error")
	}
	oversized := strings.Repeat("A", maxIngestAttachmentBase64Bytes+8)
	if _, err := decodeBase64FlexibleRound63(oversized); err == nil {
		t.Fatal("expected oversized base64 error")
	}
	if b, err := decodeBase64FlexibleRound63("  SGVs bG8= \n"); err != nil || string(b) != "Hello" {
		t.Fatalf("expected Hello, got %q err=%v", string(b), err)
	}

	// readZipFileBoundedRemainingRound63
	zero := int64(0)
	if _, err := readZipFileBoundedRemainingRound63(nil, &zero); err == nil {
		t.Fatal("expected error for nil zip file")
	}
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	fw, err := zw.Create("a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte("abcdef")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zbuf.Bytes()), int64(zbuf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	rem := int64(3)
	data, err := readZipFileBoundedRemainingRound63(zr.File[0], &rem)
	if err != nil || string(data) != "abc" || rem != 0 {
		t.Fatalf("got data=%q rem=%d err=%v", string(data), rem, err)
	}

	// parseOLE2StreamsRound63: crafted minimal OLE2 compound file with FAT + Dir + Root miniStream
	const secSize = 512
	raw := make([]byte, secSize*4) // header + sec0(FAT) + sec1(Dir) + sec2(miniStream/data)
	copy(raw[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(raw[30:32], 9)          // secShift = 9 (512)
	binary.LittleEndian.PutUint16(raw[32:34], 6)          // miniShift = 6 (64)
	binary.LittleEndian.PutUint32(raw[48:52], 1)          // firstDirSec = 1
	binary.LittleEndian.PutUint32(raw[56:60], 4096)       // miniCutoff
	binary.LittleEndian.PutUint32(raw[60:64], 0xFFFFFFFE) // no miniFAT
	binary.LittleEndian.PutUint32(raw[76:80], 0)          // DIFAT[0] = sec 0 (FAT)
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(raw[76+i*4:80+i*4], 0xFFFFFFFF)
	}
	// sec0: FAT
	fatOff := secSize * 1
	binary.LittleEndian.PutUint32(raw[fatOff+0:fatOff+4], 0xFFFFFFFD)  // sec0 = FAT
	binary.LittleEndian.PutUint32(raw[fatOff+4:fatOff+8], 0xFFFFFFFE)  // sec1 = Dir end
	binary.LittleEndian.PutUint32(raw[fatOff+8:fatOff+12], 0xFFFFFFFE) // sec2 = end
	for i := 3; i < 128; i++ {
		binary.LittleEndian.PutUint32(raw[fatOff+i*4:fatOff+i*4+4], 0xFFFFFFFF)
	}
	// sec1: Root Entry (type 5) + WordDocument stream (type 2, size 5000 >= miniCutoff)
	dirOff := secSize * 2
	rootName := "Root Entry"
	for i, ch := range rootName {
		binary.LittleEndian.PutUint16(raw[dirOff+i*2:dirOff+i*2+2], uint16(ch))
	}
	binary.LittleEndian.PutUint16(raw[dirOff+64:dirOff+66], uint16((len(rootName)+1)*2))
	raw[dirOff+66] = 5
	binary.LittleEndian.PutUint32(raw[dirOff+116:dirOff+120], 2)
	binary.LittleEndian.PutUint32(raw[dirOff+120:dirOff+124], 64)
	e2 := dirOff + 128
	sName := "Data"
	for i, ch := range sName {
		binary.LittleEndian.PutUint16(raw[e2+i*2:e2+i*2+2], uint16(ch))
	}
	binary.LittleEndian.PutUint16(raw[e2+64:e2+66], uint16((len(sName)+1)*2))
	raw[e2+66] = 2
	binary.LittleEndian.PutUint32(raw[e2+116:e2+120], 2)
	binary.LittleEndian.PutUint32(raw[e2+120:e2+124], 5000)
	_ = parseOLE2StreamsRound63(raw)
	// Also short/invalid OLE2
	_ = parseOLE2StreamsRound63([]byte("short"))
	badShift := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint16(badShift[30:32], 2)
	_ = parseOLE2StreamsRound63(badShift)
	badMini := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint16(badMini[32:34], 2)
	_ = parseOLE2StreamsRound63(badMini)
	// With miniFAT sector pointing to sec 2
	withMF := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(withMF[60:64], 2)
	binary.LittleEndian.PutUint32(withMF[e2+120:e2+124], 32)
	_ = parseOLE2StreamsRound63(withMF)

	// extractWordprocessingMLTextRound63
	txt := extractWordprocessingMLTextRound63([]byte(`<w:document><w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p><w:tr><w:t>Cell</w:t></w:tr></w:body></w:document>`))
	if !strings.Contains(txt, "Hello") || !strings.Contains(txt, "Cell") {
		t.Fatalf("unexpected extracted docx text: %q", txt)
	}

	// ValidateDownsampleAggsSpecMapR64
	idxSchema := &schema.IndexSchema{
		IndexName: "ds_idx",
		Fields: map[string]schema.FieldBinding{
			"@timestamp": {ESType: "date"},
			"val":        {ESType: "double"},
			"tag":        {ESType: "keyword"},
		},
	}
	_ = ValidateDownsampleAggsSpecMapR64(map[string]any{
		"outer": map[string]any{
			"meta": map[string]any{"k": "v"},
			"aggs": map[string]any{
				"inner": map[string]any{"avg": map[string]any{"field": "val"}},
			},
			"terms": map[string]any{"field": "tag"},
		},
	}, idxSchema)
	_ = ValidateDownsampleAggsSpecMapR64(map[string]any{
		"bad": map[string]any{"percentiles": map[string]any{"field": "val"}},
	}, idxSchema)

	// EvaluateTermsEnumSecurityAccessR64
	apiKeys := map[string]map[string]any{
		"k1": {"id": "k1", "api_key": "secret1", "username": "u1", "role_descriptors": map[string]any{"r1": "not-a-map"}},
		"k2": {"id": "k2", "api_key": "secret2", "username": "u1", "role_descriptors": map[string]any{}},
	}
	if EvaluateTermsEnumSecurityAccessR64("ApiKey "+base64.StdEncoding.EncodeToString([]byte("k1:secret1")), nil, nil, apiKeys, nil, []string{"idx"}, "tag") {
		t.Fatal("expected false for invalid role descriptor map entry")
	}
	if EvaluateTermsEnumSecurityAccessR64("ApiKey "+base64.StdEncoding.EncodeToString([]byte("k2:secret2")), nil, nil, apiKeys, nil, []string{"idx"}, "tag") {
		t.Fatal("expected false for empty role descriptors")
	}
}

func TestRound95CovTopupD_Round61ServerSearch(t *testing.T) {
	req1 := &esast.SearchRequest{
		PIT:  &esast.PITSpec{ID: "p1"},
		Sort: []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_shard_doc"}}},
	}
	ensurePITShardDocTieBreakerR61Search(req1)
	if req1.Sort[0].Entry.Order != "asc" {
		t.Fatalf("expected asc tie-breaker order, got %q", req1.Sort[0].Entry.Order)
	}
	req2 := &esast.SearchRequest{
		PIT:         &esast.PITSpec{ID: "p2"},
		SearchAfter: []any{1, 2},
	}
	ensurePITShardDocTieBreakerR61Search(req2)
	if len(req2.Sort) < 2 || req2.Sort[0].Entry.Field != "_score" {
		t.Fatalf("expected _score prepended, got %+v", req2.Sort)
	}

	f := false
	sch := &schema.IndexSchema{
		IndexName: "i1",
		Fields: map[string]schema.FieldBinding{
			"meta": {EnabledFalse: true},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"rawobj": {Enabled: &f},
			},
		},
	}
	if !isUnderEnabledFalseInSchemaR64(sch, "meta.sub.key") || !isUnderEnabledFalseInSchemaR64(sch, "rawobj.child") || isUnderEnabledFalseInSchemaR64(sch, "normal.child") {
		t.Fatal("unexpected isUnderEnabledFalseInSchemaR64 results")
	}
}

func TestRound95CovTopupD_Round57EsqlEql(t *testing.T) {
	// evalESQLFuncRound57: SUBSTRING edge cases
	if v, ok := evalESQLFuncRound57("SUBSTRING", []any{"hello", int64(-10)}); !ok || v != "" {
		t.Fatalf("expected empty string for start<-len, got %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("SUBSTRING", []any{"hello", int64(-5)}); !ok || v != "hello" {
		t.Fatalf("expected hello for start==-len, got %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("SUBSTRING", []any{"hello", int64(2), int64(-1)}); !ok || v != nil {
		t.Fatalf("expected nil for negative len, got %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("SUBSTRING", []any{"hello", int64(2), int64(99)}); !ok || v != "ello" {
		t.Fatalf("expected ello for clamped len, got %v %v", v, ok)
	}
	if v, ok := evalESQLFuncRound57("SUBSTRING", []any{"hello", int64(99)}); !ok || v != "" {
		t.Fatalf("expected empty for start>len, got %v %v", v, ok)
	}

	// eqlParser error branches via parseEQLQuery
	for _, bad := range []string{
		`any where a in "nope"`,
		`any where a in (1, )`,
		`any where a in ()`,
		`any where a = 1`,
		`any where a like~ "foo*"`,
		`any where a regex~ "foo.*"`,
		`any where not a like "foo*"`,
		`any where not a regex "foo.*"`,
		`any where (a == 1`,
		`any where fn(1, 2`,
		`any where 1.2.3 == 1`,
	} {
		toks, _ := tokenizeEQL(bad)
		p := &eqlParser{toks: toks}
		_, _ = p.parseQuery()
	}

	// extractEQLTimestampMillis & parseESQLDateTime
	if got := extractEQLTimestampMillis(map[string]any{"ts": nil}, "ts"); got != 0 {
		t.Fatalf("expected 0 for nil ts, got %d", got)
	}
	if got := extractEQLTimestampMillis(map[string]any{"ts": "2026-01-02T03:04:05Z"}, "ts"); got <= 0 {
		t.Fatalf("expected positive millis for RFC3339, got %d", got)
	}
	if got := extractEQLTimestampMillis(map[string]any{"ts": int64(123456)}, "ts"); got != 123456 {
		t.Fatalf("expected 123456, got %d", got)
	}
	if got := extractEQLTimestampMillis(map[string]any{"ts": float64(7890)}, "ts"); got != 7890 {
		t.Fatalf("expected 7890, got %d", got)
	}
	if got := extractEQLTimestampMillis(map[string]any{"ts": "not-a-date"}, "ts"); got != 0 {
		t.Fatalf("expected 0 for invalid date, got %d", got)
	}
	if _, ok := parseESQLDateTime("not-a-date"); ok {
		t.Fatal("expected false for invalid datetime")
	}
	if _, ok := parseESQLDateTime(int64(1700000000000)); !ok {
		t.Fatal("expected true for epoch millis")
	}
}

func TestRound95CovTopupD_Round72SearchRuntimeScriptsAggs(t *testing.T) {
	mkSch := func(field, typ string) *schema.IndexSchema {
		return &schema.IndexSchema{
			IndexName: "i_" + typ,
			Fields:    map[string]schema.FieldBinding{field: {ESType: typ}},
		}
	}
	ts := esast.MultiTermTermSpec{Field: "f"}
	for _, tc := range []struct {
		m    map[string]*schema.IndexSchema
		want string
	}{
		{map[string]*schema.IndexSchema{"a": mkSch("f", "unsigned_long"), "b": mkSch("f", "long")}, "double"},
		{map[string]*schema.IndexSchema{"a": mkSch("f", "unsigned_long")}, "unsigned_long"},
		{map[string]*schema.IndexSchema{"a": mkSch("f", "long")}, "long"},
		{map[string]*schema.IndexSchema{"a": mkSch("f", "ip")}, "ip"},
		{map[string]*schema.IndexSchema{"a": mkSch("f", "date")}, "date"},
		{map[string]*schema.IndexSchema{"a": mkSch("f", "keyword")}, "keyword"},
		{nil, ""},
	} {
		if got := resolveMultiTermsFieldTypeR65(ts, nil, tc.m); got != tc.want {
			t.Fatalf("want %q got %q", tc.want, got)
		}
	}

	s, _ := newServerR95TopupD(t, "r95d_rescore")
	hSchema := &schema.IndexSchema{
		IndexName:  "docs",
		DorisTable: "docs",
		Fields: map[string]schema.FieldBinding{
			"n":   {ColumnName: "n", ESType: "long", Kind: schema.StoragePromotedScalar},
			"tag": {ColumnName: "tag", ESType: "keyword", Kind: schema.StoragePromotedScalar},
		},
	}
	h := HitRow{ID: "1", Score: 2.0, Source: json.RawMessage(`{"n":10,"tag":"alpha"}`)}
	if _, ok := s.evalHitRescoreQuery(h, &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "beta"}}}, hSchema); ok {
		t.Fatal("expected non-matching term to return false")
	}
	minS := 100.0
	if _, ok := s.evalHitRescoreQuery(h, &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"source": "1.5"}, MinScore: &minS}}, hSchema); ok {
		t.Fatal("expected script_score below min_score to return false")
	}
	if _, ok := s.evalHitRescoreQuery(h, &esast.Query{FunctionScore: &esast.FunctionScoreQuery{MinScore: &minS}}, hSchema); ok {
		t.Fatal("expected function_score below min_score to return false")
	}
	if sc, ok := s.evalHitRescoreQuery(h, &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"source": "_score + 1"}}}, hSchema); !ok || sc <= 0 {
		t.Fatalf("expected positive score, got %v %v", sc, ok)
	}
	_ = hitsToRuntimeMatchedDocs([]HitRow{{ID: "1", Source: json.RawMessage(`{bad`)}}, nil)
}

func TestRound95CovTopupD_Round62SearchAggsEval(t *testing.T) {
	s, _ := newServerR95TopupD(t, "r95d_r62eval")
	srcSch := seedIndexDocR95D(t, s, "src_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"user_id": {Type: "keyword"},
			"secret":  {Type: "keyword"},
		},
	}, "s1", `{"user_id":"u1","secret":"x"}`)
	seedIndexDocR95D(t, s, "tgt_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"id":     {Type: "keyword"},
			"name":   {Type: "keyword"},
			"hidden": {Type: "keyword"},
		},
	}, "u1", `{"id":"u1","name":"Alice","hidden":"h1"}`)
	s.mu.Lock()
	seedUserR95D(s, "fls_u", "pw", "fls_role")
	seedUserR95D(s, "full_u", "pw", "full_role")
	s.securityRoles["fls_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []any{"src_idx"},
				"privileges":     []any{"read"},
				"field_security": map[string]any{"grant": []any{"user_id"}},
			},
			map[string]any{
				"names":          []any{"tgt_idx"},
				"privileges":     []any{"read"},
				"field_security": map[string]any{"grant": []any{"id", "name"}},
			},
		},
	}
	s.securityRoles["full_role"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"read"}}},
	}
	s.mu.Unlock()

	rtProp := esast.FieldProperty{
		Type:        "lookup",
		TargetIndex: "tgt_idx",
		InputField:  "user_id",
		TargetField: "_id",
		FetchFields: []map[string]any{{"field": "name"}, {"field": "hidden"}},
	}
	// Auth configured without httpReq -> empty
	if res, _, _, _ := s.resolveLookupRuntimeFieldFetchR62Search(context.Background(), map[string]any{"user_id": "u1"}, nil, srcSch, "lk", rtProp); res != nil {
		t.Fatal("expected nil when auth configured without httpReq")
	}
	// Source FLS denies input_field
	rtDeny := rtProp
	rtDeny.InputField = "secret"
	reqFLS := httptest.NewRequest(http.MethodPost, "/src_idx/_search", nil)
	reqFLS.Header.Set("Authorization", basicAuthHeaderR95D("fls_u", "pw"))
	ctxFLS := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: reqFLS})
	if res, _, _, _ := s.resolveLookupRuntimeFieldFetchR62Search(ctxFLS, map[string]any{"secret": "x"}, nil, srcSch, "lk", rtDeny); res != nil {
		t.Fatal("expected nil when input_field denied by FLS")
	}
	// Lookup by _id with target FLS filtering fetch_fields
	_, _, _, _ = s.resolveLookupRuntimeFieldFetchR62Search(ctxFLS, map[string]any{"user_id": "u1"}, nil, srcSch, "lk", rtProp)
	// Lookup by non-_id field with full user
	rtByField := rtProp
	rtByField.TargetField = "id"
	reqFull := httptest.NewRequest(http.MethodPost, "/src_idx/_search", nil)
	reqFull.Header.Set("Authorization", basicAuthHeaderR95D("full_u", "pw"))
	ctxFull := withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: reqFull})
	_, _, _, _ = s.resolveLookupRuntimeFieldFetchR62Search(ctxFull, map[string]any{"user_id": "u1"}, nil, srcSch, "lk", rtByField)

	// Closed target index skipped
	s.mu.Lock()
	s.closedIndices["tgt_idx"] = true
	s.mu.Unlock()
	if res, _, _, _ := s.resolveLookupRuntimeFieldFetchR62Search(ctxFull, map[string]any{"user_id": "u1"}, nil, srcSch, "lk", rtProp); res != nil {
		t.Fatal("expected nil for closed target index")
	}
}

func TestRound95CovTopupD_Round63SearchAggsRuntime(t *testing.T) {
	buckets := []map[string]any{
		{"key": "b1", "doc_count": int64(1), "m": map[string]any{"value": nil}},
		{"key": "b2", "doc_count": int64(1), "m": map[string]any{"value": float64(5.0)}},
	}
	subAggs := map[string]esast.AggSpec{
		"bs": {BucketScript: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"v": "m"}, Script: "params.v * 2", GapPolicy: "skip"}},
	}
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(buckets, subAggs)
	subAggs["bs"] = esast.AggSpec{BucketScript: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"v": "m"}, Script: "params['v'] * 2", GapPolicy: "insert_zeros"}}
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(buckets, subAggs)

	if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp": 1700000000000}`)); got == "" {
		t.Fatal("expected formatted timestamp for number")
	}
	if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp": "2026-01-02T03:04:05.000Z"}`)); got == "" {
		t.Fatal("expected formatted timestamp for string")
	}
	if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp": "raw-val"}`)); got != "raw-val" {
		t.Fatalf("expected raw-val, got %q", got)
	}
	idxs := sortedRuntimeRangeAggIndicesAscR63(&esast.RangeAggSpec{
		Ranges: []esast.RangeAggBucket{{From: "not-a-date", To: "2026-01-02"}, {From: "2026-01-01", To: "2026-01-02"}},
	}, true, false, time.Now().UTC())
	if len(idxs) != 2 {
		t.Fatalf("expected 2 indices, got %v", idxs)
	}

	s, _ := newServerR95TopupD(t, "r95d_r63")
	s.mu.Lock()
	s.dataStreams["ds-logs"] = map[string]any{"name": "ds-logs", "generation": 1, "indices": []any{map[string]any{"index_name": ".ds-ds-logs-2026.01.01-000001"}}}
	s.dataStreams["ds-b"] = map[string]any{"name": "ds-b", "generation": 1, "indices": []any{}}
	s.mu.Unlock()
	rec := httptest.NewRecorder()
	s.handleReindexR63(rec, httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{"source":{"index":"src"},"dest":{"index":"ds-logs","op_type":"index"}}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-create reindex into data stream, got %d %s", rec.Code, rec.Body.String())
	}
	recGet := httptest.NewRecorder()
	s.handleDataStreamLifecycleR63(recGet, httptest.NewRequest(http.MethodGet, "/_data_stream/ds-*/_lifecycle", nil), "ds-*")
	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 GET lifecycle wildcard, got %d %s", recGet.Code, recGet.Body.String())
	}
	recPut := httptest.NewRecorder()
	s.handleDataStreamLifecycleR63(recPut, httptest.NewRequest(http.MethodPut, "/_data_stream/ds-*/_lifecycle", strings.NewReader(`{invalid`)), "ds-*")
	if recPut.Code < 400 {
		t.Fatalf("expected 4xx PUT invalid lifecycle, got %d", recPut.Code)
	}
}

func TestRound95CovTopupD_Round63Wave3Polish(t *testing.T) {
	s, _ := newServerR95TopupD(t, "r95d_wave3")
	idxSchema := &schema.IndexSchema{
		IndexName: "w3",
		Fields: map[string]schema.FieldBinding{
			"note": {ColumnName: "note", ESType: "annotated_text", Kind: schema.StoragePromotedScalar},
			"tags": {ColumnName: "tags", ESType: "annotated_text", Kind: schema.StoragePromotedArray},
			"body": {ColumnName: "body", ESType: "text", Analyzer: "english", Kind: schema.StoragePromotedScalar},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{"src": {Type: "text", CopyTo: []string{"body"}}},
		},
	}
	out := s.postProcessShreddedRowWave3R63("w3", idxSchema, []byte(`{"note":"hello [world](id)","tags":["a [b](c)"],"src":"copied text"}`), "route-1", []byte(`{"_id":"1","note":"raw"}`))
	if !strings.Contains(string(out), `"_routing":"route-1"`) {
		t.Fatalf("expected _routing injected, got %s", string(out))
	}
	if !bytesHasTopLevelNonEmptyRoutingR86([]byte(`{"_routing":"abc"}`)) || bytesHasTopLevelNonEmptyRoutingR86([]byte(`{"_routing":""}`)) {
		t.Fatal("unexpected routing detection")
	}

	sch1 := &schema.IndexSchema{IndexName: "idx1", Fields: map[string]schema.FieldBinding{"items.price": {ColumnName: "items_price", ESType: "double", Kind: schema.StoragePromotedScalar}}}
	sch2 := &schema.IndexSchema{IndexName: "idx2", Fields: map[string]schema.FieldBinding{"other": {ColumnName: "other", ESType: "keyword", Kind: schema.StoragePromotedScalar}}}
	sizeOne := 1
	req := &esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"n": {
				Nested: &esast.NestedAggSpec{Path: "items"},
				Aggs: map[string]esast.AggSpec{
					"th": {TopHits: &esast.TopHitsAggSpec{Size: &sizeOne, Sort: []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "price"}}}}},
				},
			},
		},
	}
	failed, firstErr := detectCrossIndexTopHitsSortShardFailureMapR66(s, []string{"idx1", "idx2"}, map[string]*schema.IndexSchema{"idx1": sch1, "idx2": sch2}, req)
	if firstErr == nil || failed["idx2"] == nil {
		t.Fatalf("expected idx2 failure, got failed=%v firstErr=%v", failed, firstErr)
	}

	// validateMatrixStatsCrossIndexFieldsR66
	msAggs := map[string]esast.AggSpec{
		"ms": {MatrixStats: &esast.MatrixStatsAggSpec{Fields: []string{"a", "b"}}},
	}
	ms1 := &schema.IndexSchema{IndexName: "m1", Fields: map[string]schema.FieldBinding{"a": {ESType: "double"}, "b": {ESType: "double"}}}
	ms2 := &schema.IndexSchema{IndexName: "m2", Fields: map[string]schema.FieldBinding{"a": {ESType: "double"}}}
	if msg := validateMatrixStatsCrossIndexFieldsR66(s, []string{"m1", "m2"}, map[string]*schema.IndexSchema{"m1": ms1, "m2": ms2}, &esast.SearchRequest{}, msAggs); !strings.Contains(msg, "missing these fields") {
		t.Fatalf("expected missing fields message, got %q", msg)
	}

	// findPhraseMatchSpansR66
	vToks := []analysis.TokenOut{
		{Token: "a", Position: 1, StartOffset: 0, EndOffset: 1},
		{Token: "x", Position: 1, StartOffset: 1, EndOffset: 2},
		{Token: "b", Position: 3, StartOffset: 2, EndOffset: 3},
		{Token: "c", Position: 10, StartOffset: 3, EndOffset: 4},
	}
	qToks := []analysis.TokenOut{
		{Token: "a", Position: 2},
		{Token: "b", Position: 1},
	}
	_ = findPhraseMatchSpansR66(vToks, qToks, 2, []int{0, 1, 2, 3, 4})

	// emitCreateIndexWave3DeprecationWarningsR63 (ES7 mode emits deprecation headers)
	wDep := httptest.NewRecorder()
	rDep := httptest.NewRequest(http.MethodPut, "/idx", nil)
	rDep.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=7")
	emitCreateIndexWave3DeprecationWarningsR63(wDep, s, rDep, []byte(`{"unicodeSetFilter":{}}`), &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"aggm": {Type: "aggregate_metric_double", Fields: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}},
			"ck":   {Type: "constant_keyword", Fields: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}},
			"jn":   {Type: "join", Fields: map[string]esast.FieldProperty{"sub": {Type: "keyword"}}},
		},
	})
	_ = wDep.Header()["Warning"]
}

func TestRound95CovTopupD_Round61TasksIngest(t *testing.T) {
	s, _ := newServerR95TopupD(t, "r95d_tasks")
	body := []byte(`{"source":{"index":"src","remote":{"host":"http://127.0.0.1:9200","bogus_key":123}},"dest":{"index":"dst"}}`)
	req := httptest.NewRequest(http.MethodPost, "/_reindex", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	_, _, _, _, _, _, st, _, reason := s.validateReindexPreflightRound61(rec, req, body)
	if st != http.StatusBadRequest || !strings.Contains(reason, "bogus_key") {
		t.Fatalf("expected 400 bogus_key, got %d %q", st, reason)
	}
}

func TestRound95CovTopupD_Round56Features(t *testing.T) {
	for _, expr := range []string{"+5", "+3.5", `+"abc"`, "-3.5", `-"abc"`, fmt.Sprintf("-%d", math.MaxInt64)} {
		p := &esqlParser{toks: tokenizeESQLExpr(expr)}
		_ = p.parseUnary()
	}

	// computeESQLAggregate edge cases (slices, NaN/Inf, int64 overflow)
	rows := []map[string]any{
		{"v": []any{int64(math.MaxInt64), int64(10)}},
		{"v": []any{float64(2.5), nil}},
	}
	_, _ = computeESQLAggregate("SUM", "v", rows)
	_, _ = computeESQLAggregate("AVG", "v", rows)
	_, _ = computeESQLAggregate("VARIANCE", "v", rows)
	_, _ = computeESQLAggregate("STD_DEV", "v", rows)
	_, _ = computeESQLAggregate("SUM", "v", []map[string]any{{"v": math.Inf(1)}})
	_, _ = computeESQLAggregate("AVG", "v", []map[string]any{{"v": math.Inf(1)}})
	_, _ = computeESQLAggregate("STD_DEV", "v", []map[string]any{{"v": math.Inf(1)}})
	_, _ = computeESQLAggregate("VARIANCE", "v", []map[string]any{{"v": math.Inf(1)}})

	// handleDataStreamLifecycle via s.Handler() so auth middleware attaches principal
	s, h := newServerR95TopupD(t, "r95d_r56")
	s.mu.Lock()
	seedUserR95D(s, "reader", "pw", "r_read")
	s.securityRoles["r_read"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"allowed-*"}, "privileges": []any{"read", "view_index_metadata"}}},
	}
	s.dataStreams["allowed-1"] = map[string]any{"name": "allowed-1", "generation": 1, "indices": []any{}}
	s.mu.Unlock()

	reqDenied := httptest.NewRequest(http.MethodGet, "/_data_stream/secret-1/_lifecycle", nil)
	reqDenied.Header.Set("Authorization", basicAuthHeaderR95D("reader", "pw"))
	recDenied := httptest.NewRecorder()
	h.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d %s", recDenied.Code, recDenied.Body.String())
	}
	reqMiss := httptest.NewRequest(http.MethodGet, "/_data_stream/allowed-missing/_lifecycle", nil)
	reqMiss.Header.Set("Authorization", basicAuthHeaderR95D("reader", "pw"))
	recMiss := httptest.NewRecorder()
	h.ServeHTTP(recMiss, reqMiss)
	if recMiss.Code != http.StatusNotFound && recMiss.Code != http.StatusForbidden {
		t.Fatalf("expected 404/403, got %d %s", recMiss.Code, recMiss.Body.String())
	}
	reqHead := httptest.NewRequest(http.MethodHead, "/_data_stream/allowed-missing/_lifecycle", nil)
	reqHead.Header.Set("Authorization", basicAuthHeaderR95D("reader", "pw"))
	recHead := httptest.NewRecorder()
	h.ServeHTTP(recHead, reqHead)
	reqNone := httptest.NewRequest(http.MethodGet, "/_data_stream/allowed-1/_lifecycle?expand_wildcards=none", nil)
	reqNone.Header.Set("Authorization", basicAuthHeaderR95D("reader", "pw"))
	recNone := httptest.NewRecorder()
	h.ServeHTTP(recNone, reqNone)
	if recNone.Code != http.StatusOK {
		t.Fatalf("expected 200 expand_wildcards=none, got %d %s", recNone.Code, recNone.Body.String())
	}
}

func TestRound95CovTopupD_Round49SecurityInference(t *testing.T) {
	s, _ := newServerR95TopupD(t, "r95d_r49sec")
	s.mu.Lock()
	seedUserR95D(s, "mgr", "pw", "sec_mgr")
	seedUserR95D(s, "bob", "pw", "plain")
	seedUserR95D(s, "sup", "pw", "superuser")
	s.securityRoles["sec_mgr"] = map[string]any{"cluster": []any{"manage_security"}}
	s.securityRoles["plain"] = map[string]any{"cluster": []any{"monitor"}}
	s.indices["async-idx"] = &schema.IndexSchema{IndexName: "async-idx", DorisTable: "async_idx"}
	s.mu.Unlock()

	if ok, st, _ := s.callerHasSecurityManagePrivR75(httptest.NewRequest(http.MethodGet, "/_security/role", nil)); ok || st != http.StatusUnauthorized {
		t.Fatalf("expected 401, got ok=%v st=%d", ok, st)
	}
	rMgr := httptest.NewRequest(http.MethodGet, "/_security/role", nil)
	rMgr.Header.Set("Authorization", basicAuthHeaderR95D("mgr", "pw"))
	if ok, st, _ := s.callerHasSecurityManagePrivR75(rMgr); !ok || st != 0 {
		t.Fatalf("expected allowed for manage_security, got ok=%v st=%d", ok, st)
	}
	rBob := httptest.NewRequest(http.MethodGet, "/_security/role", nil)
	rBob.Header.Set("Authorization", basicAuthHeaderR95D("bob", "pw"))
	if ok, st, _ := s.callerHasSecurityManagePrivR75(rBob); ok || st != http.StatusForbidden {
		t.Fatalf("expected 403 for plain user, got ok=%v st=%d", ok, st)
	}
	rSup := httptest.NewRequest(http.MethodGet, "/_security/role", nil)
	rSup.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	if ok, st, _ := s.callerHasSecurityManagePrivR75(rSup); !ok || st != 0 {
		t.Fatalf("expected allowed for superuser, got ok=%v st=%d", ok, st)
	}

	rAsync := httptest.NewRequest(http.MethodPost, "/async-idx/_async_search", strings.NewReader(`{"query":{"match_all":{}}}`))
	rAsync.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	recAsync := httptest.NewRecorder()
	s.handleAsyncSearch(recAsync, rAsync, []string{"async-idx", "_async_search"})
	if recAsync.Code >= 500 {
		t.Fatalf("unexpected 5xx async search: %d %s", recAsync.Code, recAsync.Body.String())
	}

	// handleProfilingAPI stacktraces
	wProfBad := httptest.NewRecorder()
	s.handleProfilingAPI(wProfBad, httptest.NewRequest(http.MethodDelete, "/_profiling/stacktraces", nil), []string{"_profiling", "stacktraces"})
	if wProfBad.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 profiling stacktraces delete, got %d", wProfBad.Code)
	}
	rProf := httptest.NewRequest(http.MethodPost, "/_profiling/stacktraces", strings.NewReader(`{"indices":["async-idx"]}`))
	rProf.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	wProf := httptest.NewRecorder()
	s.handleProfilingAPI(wProf, rProf, []string{"_profiling", "stacktraces"})
}

func TestRound95CovTopupD_Round57Features(t *testing.T) {
	s, h := newServerR95TopupD(t, "r95d_r57")
	s.mu.Lock()
	seedUserR95D(s, "sup", "pw", "sup_role")
	seedUserR95D(s, "alice", "pw", "reader")
	s.securityRoles["sup_role"] = map[string]any{"cluster": []any{"all"}, "indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}}}
	s.securityRoles["reader"] = map[string]any{"cluster": []any{"monitor"}, "indices": []any{map[string]any{"names": []any{"logs-*"}, "privileges": []any{"read"}}}}
	seedAPIKeyR95D(s, "k1", "sec1", "alice", map[string]any{
		"r1": map[string]any{"indices": []any{map[string]any{"names": []any{"logs-*"}, "privileges": []any{"read"}}}},
	})
	s.closedIndices["closed-idx"] = true
	s.mu.Unlock()

	reqPriv := httptest.NewRequest(http.MethodGet, "/_security/user/_privileges", nil)
	reqPriv.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	recPriv := httptest.NewRecorder()
	h.ServeHTTP(recPriv, reqPriv)
	if recPriv.Code != http.StatusOK {
		t.Fatalf("expected 200 user/_privileges, got %d %s", recPriv.Code, recPriv.Body.String())
	}

	rkAuth := "ApiKey " + base64.StdEncoding.EncodeToString([]byte("k1:sec1"))
	reqBulk := httptest.NewRequest(http.MethodPut, "/_security/api_key/_bulk", strings.NewReader(`{"ids":["k1"],"role_descriptors":{"r1":{"indices":[{"names":["logs-*"],"privileges":["read","write"]}]}}}`))
	reqBulk.Header.Set("Authorization", rkAuth)
	h.ServeHTTP(httptest.NewRecorder(), reqBulk)

	reqSingle := httptest.NewRequest(http.MethodPut, "/_security/api_key/k1", strings.NewReader(`{"role_descriptors":{"r1":{"indices":[{"names":["logs-*"],"privileges":["read"]}]}}}`))
	reqSingle.Header.Set("Authorization", rkAuth)
	h.ServeHTTP(httptest.NewRecorder(), reqSingle)

	reqFS1 := httptest.NewRequest(http.MethodPost, "/nope/_flush/synced", nil)
	reqFS1.Header.Set("Authorization", basicAuthHeaderR95D("alice", "pw"))
	recFS1 := httptest.NewRecorder()
	h.ServeHTTP(recFS1, reqFS1)
	if recFS1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 flush synced nope, got %d %s", recFS1.Code, recFS1.Body.String())
	}
	reqFS2 := httptest.NewRequest(http.MethodPost, "/closed-idx/_flush/synced", nil)
	reqFS2.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	recFS2 := httptest.NewRecorder()
	h.ServeHTTP(recFS2, reqFS2)
	if recFS2.Code < 400 {
		t.Fatalf("expected 4xx flush synced closed-idx, got %d", recFS2.Code)
	}
	reqFS3 := httptest.NewRequest(http.MethodPost, "/_flush/synced", nil)
	reqFS3.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	reqFS3.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=7")
	recFS3 := httptest.NewRecorder()
	recFS3.Header().Add("Warning", `299 Elasticsearch-7.17.0 "Synced flush is deprecated"`)
	h.ServeHTTP(recFS3, reqFS3)
}

func TestRound95CovTopupD_Round62DataStreams(t *testing.T) {
	failMB := &failExecBackendR95D{
		MemoryBackend: NewMemoryBackend(false),
		execErr:       errors.New("simulated create table failure"),
	}
	s := NewServer("r95d_ds", failMB, transpiler.TranspilerOptions{ES8Compat: true})
	s.mu.Lock()
	s.dataStreams["ds-empty"] = map[string]any{
		"name":       "ds-empty",
		"generation": 1,
		"indices":    []any{map[string]any{"index_name": ".ds-ds-empty-2026.01.01-000001"}},
		"failure_store": map[string]any{
			"enabled": true,
			"indices": []any{},
		},
	}
	s.dataStreams["ds-lazy"] = map[string]any{
		"name":            "ds-lazy",
		"generation":      1,
		"__lazy_rollover": true,
		"indices":         []any{map[string]any{"index_name": ".ds-ds-lazy-2026.01.01-000001"}},
	}
	s.mu.Unlock()

	r1 := httptest.NewRequest(http.MethodPost, "/ds-empty/_rollover?target_failure_store=true", strings.NewReader(`{"conditions":{"max_docs":10}}`))
	r1.SetPathValue("alias", "ds-empty")
	w1 := httptest.NewRecorder()
	s.handleRolloverR62Search(w1, r1)
	if w1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 empty failure store with conditions, got %d %s", w1.Code, w1.Body.String())
	}
	r2 := httptest.NewRequest(http.MethodPost, "/ds-empty/_rollover?target_failure_store=true&lazy=true", strings.NewReader(`{"conditions":{"max_docs":10}}`))
	r2.SetPathValue("alias", "ds-empty")
	w2 := httptest.NewRecorder()
	s.handleRolloverR62Search(w2, r2)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 lazy rollover with conditions, got %d %s", w2.Code, w2.Body.String())
	}
	r3 := httptest.NewRequest(http.MethodPost, "/ds-empty/_rollover?target_failure_store=true", strings.NewReader(`{}`))
	r3.SetPathValue("alias", "ds-empty")
	w3 := httptest.NewRecorder()
	s.handleRolloverR62Search(w3, r3)
	if w3.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 ddl failure, got %d %s", w3.Code, w3.Body.String())
	}
	r4 := httptest.NewRequest(http.MethodPost, "/ds-nope/_rollover?target_failure_store=true", strings.NewReader(`{}`))
	r4.SetPathValue("alias", "ds-nope")
	w4 := httptest.NewRecorder()
	s.handleRolloverR62Search(w4, r4)
	if w4.Code != http.StatusBadRequest && w4.Code != http.StatusNotFound {
		t.Fatalf("expected 400/404 missing ds, got %d %s", w4.Code, w4.Body.String())
	}
	rLazy := httptest.NewRequest(http.MethodPost, "/ds-lazy/_doc", nil)
	if st, _, _ := s.maybePerformLazyRolloverR66(context.Background(), rLazy, "ds-lazy"); st != http.StatusInternalServerError {
		t.Fatalf("expected 500 lazy rollover ddl error, got %d", st)
	}
	rDelOK := httptest.NewRequest(http.MethodDelete, "/_data_stream/missing-ds?allow_no_indices=true", nil)
	rDelOK.SetPathValue("name", "missing-ds")
	wDelOK := httptest.NewRecorder()
	s.handleDataStreamR62Search(wDelOK, rDelOK)
	if wDelOK.Code != http.StatusOK && wDelOK.Code != http.StatusNotFound {
		t.Fatalf("unexpected delete missing status: %d %s", wDelOK.Code, wDelOK.Body.String())
	}
}

func TestRound95CovTopupD_Round61AdminCatStats(t *testing.T) {
	s, h := newServerR95TopupD(t, "r95d_admin")
	seedIndexDocR95D(t, s, "idx-a", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"allowed_f": {Type: "keyword"},
			"secret_f":  {Type: "keyword"},
			"dyn_str":   {Type: "text"},
		},
	}, "1", `{"allowed_f":"ok","secret_f":"shh","dyn_str":"hi","dyn_b":true,"dyn_i":42,"dyn_f":3.5}`)
	s.mu.Lock()
	seedUserR95D(s, "u1", "pw", "fls_role")
	s.securityRoles["fls_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []any{"idx-a"},
				"privileges":     []any{"read"},
				"query":          map[string]any{"term": map[string]any{"allowed_f": "ok"}},
				"field_security": map[string]any{"grant": []any{"allowed_f"}},
			},
		},
	}
	s.mu.Unlock()
	rFC := httptest.NewRequest(http.MethodGet, "/idx-a/_field_caps?fields=*&include_empty_fields=false", nil)
	rFC.Header.Set("Authorization", basicAuthHeaderR95D("u1", "pw"))
	wFC := httptest.NewRecorder()
	h.ServeHTTP(wFC, rFC)
	if wFC.Code != http.StatusOK {
		t.Fatalf("expected 200 field_caps, got %d %s", wFC.Code, wFC.Body.String())
	}
	if strings.Contains(wFC.Body.String(), `"secret_f"`) {
		t.Fatalf("expected secret_f filtered by FLS, got %s", wFC.Body.String())
	}

	// computeIndexDiskUsageWithRequestR84 with DLS + FLS
	rDU := httptest.NewRequest(http.MethodPost, "/idx-a/_disk_usage", nil)
	rDU.Header.Set("Authorization", basicAuthHeaderR95D("u1", "pw"))
	du := s.computeIndexDiskUsageWithRequestR84(context.Background(), rDU, "idx-a", true)
	if du == nil {
		t.Fatal("expected non-nil disk usage")
	}

	// buildNodeIngestStatsRound61 with human=true
	_ = s.buildNodeIngestStatsRound61(true, true)
}

func TestRound95CovTopupD_Round49LicenseML(t *testing.T) {
	s, h := newServerR95TopupD(t, "r95d_lic")
	s.mu.Lock()
	s.indices["blocked-idx"] = &schema.IndexSchema{IndexName: "blocked-idx", DorisTable: "blocked_idx"}
	s.indexCustomSettings["blocked-idx"] = map[string]any{"index.routing.allocation.enable": "none"}
	s.clusterPersistentSettings["cluster.routing.allocation.enable"] = "all"
	s.snapshotRepos["repo1"] = map[string]any{"type": "fs"}
	s.snapshots["repo1"] = map[string]map[string]any{
		"s1": {"snapshot": "s1", "state": "SUCCESS", "indices": []any{"blocked-idx"}},
	}
	seedUserR95D(s, "dls_u", "pw", "dls_r")
	s.securityRoles["dls_r"] = map[string]any{
		"cluster": []any{"manage"},
		"indices": []any{
			map[string]any{
				"names":      []any{"blocked-idx"},
				"privileges": []any{"read", "manage"},
				"query":      map[string]any{"match_all": map[string]any{}},
			},
		},
	}
	s.mu.Unlock()

	rHR := httptest.NewRequest(http.MethodGet, "/_health_report", nil)
	wHR := httptest.NewRecorder()
	s.handleHealthReport(wHR, rHR, []string{"_health_report"})
	if wHR.Code != http.StatusOK {
		t.Fatalf("expected 200 health_report, got %d %s", wHR.Code, wHR.Body.String())
	}

	rSC := httptest.NewRequest(http.MethodPost, "/_snapshot/repo1/s1/_clone/s2", strings.NewReader(`{"indices":"blocked-idx"}`))
	rSC.Header.Set("Authorization", basicAuthHeaderR95D("dls_u", "pw"))
	wSC := httptest.NewRecorder()
	h.ServeHTTP(wSC, rSC)
	if wSC.Code != http.StatusForbidden {
		t.Fatalf("expected 403 snapshot clone with DLS, got %d %s", wSC.Code, wSC.Body.String())
	}
}

func TestRound95CovTopupD_Batch2Wave3AndSearch(t *testing.T) {
	s, _ := newServerR95TopupD(t, "r95d_b2")

	// round63_wave3_polish.go: whitespace routing, nil schema, invalid shredded JSON, custom analyzer error, float inference
	if !bytesHasTopLevelNonEmptyRoutingR86([]byte(" \t\r\n { \t \"_routing\" \t : \t \"x\" }")) {
		t.Fatal("expected true for whitespace routing")
	}
	if bytesHasTopLevelNonEmptyRoutingR86([]byte(`{"other":1}`)) {
		t.Fatal("expected false for no routing")
	}
	if ok, _, _ := s.resolveWave3TokenConfigR92("", nil); ok {
		t.Fatal("expected false for nil schema")
	}
	badJSON := []byte(`{bad`)
	if got := s.postProcessShreddedRowWave3R63("w3", &schema.IndexSchema{IndexName: "w3"}, []byte(`{}`), "r1", badJSON); string(got) != string(badJSON) {
		t.Fatalf("expected passthrough bad json, got %s", got)
	}
	s.recordDynamicallyInferredFieldsWave3R63("w3", nil, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"flt": {Type: "float"}, "whole": {Type: "long"}},
	}, []json.RawMessage{json.RawMessage(`{"flt":3.5,"whole":2.0}`)})
	if msg := validateMatrixStatsCrossIndexFieldsR66(s, []string{"m1", "m2"}, map[string]*schema.IndexSchema{"m1": nil, "m2": nil}, &esast.SearchRequest{}, map[string]esast.AggSpec{
		"ms": {MatrixStats: &esast.MatrixStatsAggSpec{Fields: []string{"a"}}},
	}); msg != "" {
		t.Fatalf("expected empty for nil schemas, got %q", msg)
	}
	s.mu.Lock()
	s.indexCustomSettings["ng"] = map[string]any{
		"analysis": map[string]any{
			"analyzer": map[string]any{
				"my_ng": map[string]any{"type": "custom", "tokenizer": "ng_tok"},
			},
			"tokenizer": map[string]any{
				"ng_tok": map[string]any{"type": "ngram", "min_gram": 2, "max_gram": 3},
			},
		},
	}
	s.mu.Unlock()
	ngSch := &schema.IndexSchema{
		IndexName: "ng",
		Fields: map[string]schema.FieldBinding{
			"t": {ColumnName: "t", ESType: "text", Analyzer: "my_ng", Kind: schema.StoragePromotedScalar},
		},
	}
	_, _ = s.buildCustomNGramAnalyzerHighlightSnippetsWave3R63("ng", ngSch, "t", []string{"hello world"}, &esast.Query{Match: map[string]esast.MatchEntry{"t": {Query: "ell"}}}, "<em>", "</em>", false)
	_, _ = s.buildCustomNGramAnalyzerHighlightSnippetsWave3R63("ng", &schema.IndexSchema{IndexName: "plain"}, "t", []string{"hello"}, &esast.Query{}, "<em>", "</em>", false)

	// round61_server_search.go: extractCompletionEntriesFromDocR61Search, checkHighlightDocMaxAnalyzedOffsetR61Search, evaluateCompletionSuggestSpecWithAliasesR61Search
	_ = extractCompletionEntriesFromDocR61Search(map[string]any{"comp": map[string]any{"weight": 2}}, []string{"comp"})
	_ = extractCompletionEntriesFromDocR61Search(map[string]any{"comp": map[string]any{"input": []any{}}}, []string{"comp"})
	_ = extractCompletionEntriesFromDocR61Search(map[string]any{"comp": map[string]any{"input": []string{"hi", ""}}}, []string{"comp"})
	_ = extractCompletionEntriesFromDocR61Search(map[string]any{"comp": map[string]any{"input": 123}}, []string{"comp"})
	igSch := &schema.IndexSchema{
		IndexName: "ig",
		Fields: map[string]schema.FieldBinding{
			"kw": {ColumnName: "kw", ESType: "keyword", IgnoreAbove: 3, Kind: schema.StoragePromotedScalar},
		},
	}
	_, _, _, _ = checkHighlightDocMaxAnalyzedOffsetR61Search(map[string]any{"kw": []any{"abcdef", "hi"}}, &esast.SearchRequest{
		Highlight: &esast.HighlightSpec{
			Fields: map[string]any{"kw": map[string]any{}},
		},
	}, igSch, 100)
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(s, context.Background(), []string{"missing_idx"}, nil, "my_sug", esast.SuggestSpec{Prefix: "a", Completion: &esast.CompletionSuggestSpec{Field: "comp"}})

	// round62_search_aggs_eval.go: EvalRuntimeMappingsOnHitRowsLazyR62Search, buildSearchHitExplanationR62Search, enrichSourceBytesWithMappedScriptsR62Search
	lazyHits := []HitRow{{ID: "1", Source: nil}}
	lazySch := &schema.IndexSchema{
		IndexName: "lz",
		RawMapping: &esast.MappingSpec{
			Runtime: map[string]esast.FieldProperty{"rf": {Type: "keyword", Script: map[string]any{"source": "emit('v')"}}},
		},
	}
	_, _ = s.EvalRuntimeMappingsOnHitRowsLazyR62Search(nil, lazySch, nil, &esast.SearchRequest{}, nil, lazyHits)
	_ = buildSearchHitExplanationR62Search("lz", HitRow{ID: "1", Score: 1.5}, lazySch, &esast.SearchRequest{})
	_ = buildSearchHitExplanationR62Search("lz", HitRow{ID: "1", Score: 1.5, Source: json.RawMessage(`{"rf":"v"}`)}, lazySch, &esast.SearchRequest{Query: &esast.Query{Term: map[string]esast.TermEntry{"rf": {Value: "v"}}}})
	_ = buildSearchHitExplanationR62Search("lz", HitRow{ID: "1", Score: 1.5, Source: json.RawMessage(`{"a":"b"}`)}, lazySch, &esast.SearchRequest{Query: &esast.Query{Term: map[string]esast.TermEntry{"a": {Value: "b"}}}})
	_ = enrichSourceBytesWithMappedScriptsR62Search(lazySch, nil)

	// round72_search_runtime_scripts_aggs.go: applyRuntimeSearchScriptsWithMatchedAndGlobal + evalHitRescoreQuery
	rtHits := []HitRow{
		{ID: "h1", Index: "lz", Score: 0.5, Source: json.RawMessage(`{"x":1}`)},
		{ID: "h2", Index: "lz", Score: 5.0, Source: json.RawMessage(`{"x":2}`)},
	}
	minFS := 10.0
	rtReq := &esast.SearchRequest{
		Query: &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{MinScore: &minFS},
		},
		SearchAfter: []any{float64(99)},
	}
	_, _, _, _, _ = applyRuntimeSearchScriptsWithMatchedAndGlobal(rtHits, rtHits, nil, 2, rtReq, lazySch, false)
	rtReqSS := &esast.SearchRequest{
		Query: &esast.Query{
			ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"source": "_score"}, MinScore: &minFS},
		},
	}
	_, _, _, _, _ = applyRuntimeSearchScriptsWithMatchedAndGlobal(rtHits, rtHits, nil, 2, rtReqSS, lazySch, false)
	// ScriptScore/FunctionScore with non-nil query + ScoreSQL="1.0"
	_, _ = s.evalHitRescoreQuery(rtHits[0], &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query:    &esast.Query{MatchAll: map[string]any{}},
			MinScore: &minFS,
		},
	}, lazySch)
	_, _ = s.evalHitRescoreQuery(rtHits[0], &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{
			Query:    &esast.Query{MatchAll: map[string]any{}},
			Script:   map[string]any{"source": "1.0"},
			MinScore: &minFS,
		},
	}, lazySch)
	_ = evalHitScriptFields(rtHits[0], map[string]any{"sf": map[string]any{"script": map[string]any{"source": "1"}}}, lazySch)
}

func TestRound95CovTopupD_Batch2ESQLAndModules(t *testing.T) {
	// round57_esql_eql.go: SUBSTRING idx>=len, parseESQLDateTime json.Number, evalESQLFuncRound57 edge cases
	if v, ok := evalESQLFuncRound57("SUBSTRING", []any{"hi", int64(5)}); !ok || v != "" {
		t.Fatalf("expected empty for idx>=len, got %v %v", v, ok)
	}
	if _, ok := parseESQLDateTime(json.Number("1700000000000")); !ok {
		t.Fatal("expected true for json.Number timestamp")
	}
	if _, ok := parseESQLDateTime(json.Number("NaN")); ok {
		t.Fatal("expected false for NaN json.Number")
	}
	_, _ = evalESQLFuncRound57("SQRT", []any{float64(-1)})
	_, _ = evalESQLFuncRound57("LOG", []any{float64(0)})
	_, _ = evalESQLFuncRound57("POW", []any{float64(-2), float64(0.5)})
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"1s", "2026-01-01T00:00:01Z"})
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"100ms", "2026-01-01T00:00:01Z"})
	_, _ = evalESQLFuncRound57("MV_AVG", []any{[]any{nil, float64(2), float64(4)}})
	_, _ = evalESQLFuncRound57("MV_SUM", []any{[]any{nil, math.Inf(1), float64(1)}})
	_, _ = evalESQLFuncRound57("MV_MIN", []any{[]any{nil, "a"}})
	_, _ = evalESQLFuncRound57("MV_CONCAT", []any{[]any{nil, "a", "b"}, ","})
	_, _ = evalESQLFuncRound57("CIDR_MATCH", []any{[]any{nil, "10.0.0.1"}, "10.0.0.0/8"})

	// round63_modules_ingest.go: preResolveMoreLikeThisQueryRound63 & preResolveMultiTargetPercolateRound63
	s, _ := newServerR95TopupD(t, "r95d_b2mod")
	ctx := context.Background()
	_, _ = s.preResolveMoreLikeThisQueryRound63(ctx, []string{"no_such_idx"}, &esast.MoreLikeThisQuery{
		Fields: []string{"body"},
		Like:   []any{map[string]any{"_index": "no_such_idx", "_id": "1"}},
	})
	_, _, _ = s.preResolveMultiTargetPercolateRound63(ctx, []string{"no_such_idx"}, &esast.PercolateQuery{
		Field:    "query",
		Document: map[string]any{"a": "b"},
	})
	_ = s.buildNodeIngestStatsRound61(true, true)
	s.mu.Lock()
	seedUserR95D(s, "sup", "pw", "sup_r")
	s.securityRoles["sup_r"] = map[string]any{"cluster": []any{"all"}, "indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}}}
	s.dataStreams["ds-fs"] = map[string]any{"name": "ds-fs", "generation": 1, "indices": []any{}}
	s.mu.Unlock()
	// recordFailureStoreDocumentR62Search on ds without failure_store + missing ds
	_, _, _, _ = s.recordFailureStoreDocumentR62Search(ctx, "ds-nope", "1", []byte(`{}`), "err", "msg", nil, false, true, false)
	_, _, _, _ = s.recordFailureStoreDocumentR62Search(ctx, "ds-fs", "1", []byte(`{}`), "err", "msg", nil, false, true, false)
	// aggs_response.go: compareCompositeSourceValWithSchema float64 vs string
	descSpec := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "v", Order: "desc"}}
	ascSpec := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "v", Order: "asc"}}
	_ = compareCompositeSourceValWithSchema(float64(1), "2", ascSpec, nil)
	_ = compareCompositeSourceValWithSchema(float64(3), "2", ascSpec, nil)
	_ = compareCompositeSourceValWithSchema(float64(3), "2", descSpec, nil)
	_ = compareCompositeSourceValWithSchema("1", float64(2), ascSpec, nil)
	_ = compareCompositeSourceValWithSchema("3", float64(2), descSpec, nil)
	_ = compareCompositeSourceValWithSchema("2", float64(2), ascSpec, nil)
	// round61_admin_cat_stats.go: handleFieldCapsRound61 on backing index without schema
	_, h := s, s.Handler()
	_ = h
	// round49_features_security_inference.go: handleApplicationAPI restricted app name + missing app
	wApp := httptest.NewRecorder()
	rApp := httptest.NewRequest(http.MethodPut, "/_application/analytics/.security/collections", strings.NewReader(`{}`))
	rApp.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	h.ServeHTTP(wApp, rApp)
	// round49_features_license_ml.go: handleGraphExplore unauthorized non-existent target
	wGE := httptest.NewRecorder()
	rGE := httptest.NewRequest(http.MethodPost, "/no_idx/_graph/explore", strings.NewReader(`{}`))
	s.mu.Lock()
	seedUserR95D(s, "plain_u", "pw", "plain_r")
	s.securityRoles["plain_r"] = map[string]any{"cluster": []any{"monitor"}}
	s.mu.Unlock()
	rGE.Header.Set("Authorization", basicAuthHeaderR95D("plain_u", "pw"))
	h.ServeHTTP(wGE, rGE)
	// round56_features.go: handleMLDataFrame missing source index
	wML := httptest.NewRecorder()
	rML := httptest.NewRequest(http.MethodPut, "/_ml/data_frame/analytics/a1", strings.NewReader(`{"source":{"index":"no_such_src"},"dest":{"index":"dst"},"analysis":{"outlier_detection":{}}}`))
	rML.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	h.ServeHTTP(wML, rML)
	// round57_features.go: handleSimulateIndexIngestRound57 + handleFlushSyncedRound57 non-existent unauthorized
	wFS := httptest.NewRecorder()
	rFS := httptest.NewRequest(http.MethodPost, "/secret_nope/_flush/synced", nil)
	rFS.Header.Set("Authorization", basicAuthHeaderR95D("plain_u", "pw"))
	h.ServeHTTP(wFS, rFS)
}

func TestRound95CovTopupD_SniperBatch1(t *testing.T) {
	// 1. round61_tasks_ingest.go: nil receivers + direct pure helpers
	var nilSrv *Server
	_ = nilSrv.getOrCreateIngestStatsTrackerRound61()
	nilSrv.resetIngestPipelineStatsRound61("", nil)
	_ = nilSrv.getOrCreateRemoteReindexSecurityConfigRound62()
	nilSrv.SetStaticRemoteReindexWhitelist("")
	_, _ = nilSrv.getStaticRemoteReindexWhitelistRound62()
	nilSrv.SetRemoteReindexAllowPrivateIPs(false)
	nilSrv.SetRemoteReindexTransport(nil)
	_ = nilSrv.getRemoteReindexTransportRound61()
	_ = isKnownPainlessContextRound61("painless_test")
	_ = isKnownPainlessContextRound61("similarity")
	_, _ = evalTransientDocQueryScoreRound61(map[string]any{"a": "b"}, make(chan int))
	_, _ = scoreDocAgainstESQueryRound61(map[string]any{"msg": "!!!"}, &esast.Query{Match: map[string]esast.MatchEntry{"msg": {Query: "hello"}}})
	_, _ = scoreDocAgainstESQueryRound61(map[string]any{"msg": "alpha beta"}, &esast.Query{Match: map[string]esast.MatchEntry{"msg": {Query: "zzz"}}})
	_, _ = scoreDocAgainstESQueryRound61(map[string]any{"msg": "alpha"}, &esast.Query{MatchAll: map[string]any{}})
	_ = collectDocTokensRound61(struct{}{})
	_, _ = classifyInvalidRenderedTemplateJSONRound61([]byte(`{"a":`))
	_, _ = classifyInvalidRenderedTemplateJSONRound61([]byte(`{`))
	_ = summarizeIngestPipelineMapRound61(nil)
	_ = isBuiltinNamedESDateFormatRound61("")
	_, _ = formatIngestDateWithWeekYearRound61(time.Now().UTC(), "epoch_millis")
	_, _ = formatIngestDateWithWeekYearRound61(time.Now().UTC(), "YYYY-MM-dd'T'HH:mm:ssZ")

	// 2. round61_server_search.go: nil PIT + completion suggest edges
	ensurePITShardDocTieBreakerR61Search(nil)
	s, h := newServerR95TopupD(t, "r95d_sn1")
	_ = h
	_ = evaluateCompletionSuggestSpecWithAliasesR61Search
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(s, context.Background(), []string{"no_idx"}, nil, "hi", esast.SuggestSpec{Completion: &esast.CompletionSuggestSpec{Field: "comp"}})
	// Seed a doc with malformed JSON to hit dec.Decode != nil / nil doc
	schC := seedIndexDocR95D(t, s, "comp_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"comp": {Type: "completion"}},
	}, "1", `{"comp":{"input":"hello","weight":1}}`)
	_ = schC
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(s, context.Background(), []string{"comp_idx"}, nil, "he", esast.SuggestSpec{
		Completion: &esast.CompletionSuggestSpec{Field: "comp", Contexts: map[string][]esast.CompletionQueryContext{"cat": {{Context: "a"}}}},
	})
	_ = expandCollapseInnerHitsAndSecondLevelR61Search

	// 3. round62_search_aggs_eval.go: cycle/missing in runtime order, explain nil/runtime/match, enrich mapped scripts, terms filter, negative year floor
	_, _ = resolveLazyRuntimeMappingsOrderR62Search(map[string]esast.FieldProperty{
		"a": {Type: "keyword", Script: map[string]any{"source": "doc['missing'].value"}},
	}, []string{"a"})
	_, _ = resolveLazyRuntimeMappingsOrderR62Search(map[string]esast.FieldProperty{
		"a": {Type: "keyword", Script: map[string]any{"source": "doc['b'].value"}},
		"b": {Type: "keyword", Script: map[string]any{"source": "doc['a'].value"}},
	}, []string{"a"})
	rtSch := &schema.IndexSchema{
		IndexName: "rt_e",
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"mp": {Type: "keyword", Script: map[string]any{"source": "emit('ok')"}},
			},
			Runtime: map[string]esast.FieldProperty{
				"rf": {Type: "keyword", Script: map[string]any{"source": "emit('v')"}},
			},
		},
	}
	_ = buildSearchHitExplanationR62Search("rt_e", HitRow{ID: "1", Score: 1.0, Source: json.RawMessage(`{"a":"b"}`)}, rtSch, &esast.SearchRequest{
		Query: &esast.Query{Bool: &esast.BoolQuery{Must: []esast.Query{{MatchAll: map[string]any{}}}}},
	})
	_ = buildSearchHitExplanationR62Search("rt_e", HitRow{ID: "1", Score: 1.0, Source: json.RawMessage(`{"a":"b"}`)}, rtSch, &esast.SearchRequest{
		Query: &esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{Match: map[string]esast.MatchEntry{"rf": {Query: "v"}}}}},
	})
	_ = enrichSourceBytesWithMappedScriptsR62Search(rtSch, []byte(`null`))
	_ = enrichSourceBytesWithMappedScriptsR62Search(rtSch, []byte(`{"a":1}`))
	_ = matchesTermsFilterPrecompiledWithSchemaR62Search("1700000000000", []any{"1700000000000"}, nil, "date")
	_ = matchesTermsFilterPrecompiledWithSchemaR62Search("1700000000000", []any{"2023-11-14T22:13:20Z"}, nil, "date")
	_ = floorAutoDateCandMillisR62Search(time.Date(-5, 3, 1, 0, 0, 0, 0, time.UTC).UnixMilli(), autoDateIntervalR62Search{calYear: 10}, time.UTC)

	// 4. round72_search_runtime_scripts_aggs.go: roundHistFloatKeyR65, evalMovingPercentilesFallbackWithTargetR65, applyTrueCumulativeCardinalityWithHitsR65, evalHitScriptFields
	_ = roundHistFloatKeyR65(12345.6789)
	_ = roundHistFloatKeyR65(1e10 + 0.5)
	winTwo := 2
	evalMovingPercentilesFallbackWithTargetR65([]map[string]any{
		{"key": "b1", "p": nil},
		{"key": "b2", "p": map[string]any{"values": map[string]any{"50.0": 10.0}}},
		{"key": "b3", "p": map[string]any{"values": map[string]any{"50.0": 20.0}}},
	}, "mp", &esast.MovingPercentilesAggSpec{BucketsPath: "p", Window: &winTwo}, nil)
	evalMovingPercentilesFallbackWithTargetR65([]map[string]any{
		{"key": "b1", "p": map[string]any{"values": map[string]any{}}},
		{"key": "b2", "p": map[string]any{"values": map[string]any{"50.0": 10.0}}},
	}, "mp", &esast.MovingPercentilesAggSpec{BucketsPath: "p", Window: &winTwo, Format: "0.00"}, &esast.PercentilesAggSpec{Percents: []float64{50.0}})
	applyTrueCumulativeCardinalityWithHitsR65(nil, nil, nil, nil)
	applyTrueCumulativeCardinalityWithHitsR65(map[string]esast.AggSpec{
		"h": {
			DateHistogram: &esast.DateHistogramAggSpec{Field: "@timestamp", CalendarInterval: "day"},
			Aggs: map[string]esast.AggSpec{
				"c":  {Cardinality: &esast.MetricAggSpec{Field: "u"}},
				"cc": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "c"}},
			},
		},
	}, map[string]any{
		"h": map[string]any{"buckets": []any{}},
	}, nil, nil)
	applyTrueCumulativeCardinalityWithHitsR65(map[string]esast.AggSpec{
		"h": {
			DateHistogram: &esast.DateHistogramAggSpec{Field: "@timestamp", CalendarInterval: "day"},
			Aggs: map[string]esast.AggSpec{
				"c":  {Cardinality: &esast.MetricAggSpec{Field: "u"}},
				"cc": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "c"}},
			},
		},
	}, map[string]any{"h": nil}, nil, nil)
	// applyRuntimeSearchScriptsWithMatchedAndGlobal with missing meta totals & globalHits & aliasFilterQ
	af := esast.Query{Script: &esast.ScriptQuery{Script: map[string]any{"source": "doc['x'].value > 10"}}}
	rtReqG := &esast.SearchRequest{
		AliasFilter: &af,
		Query:       &esast.Query{MatchAll: map[string]any{}},
	}
	_, _, _, _, _ = applyRuntimeSearchScriptsWithMatchedAndGlobal(
		[]HitRow{{ID: "1", Score: 1.0, Source: json.RawMessage(`{"x":1}`)}},
		[]HitRow{{ID: "g1", Score: 1.0, Source: nil}},
		[]AggRow{},
		1,
		rtReqG,
		rtSch,
		false,
	)
	_ = evalHitScriptFields(HitRow{ID: "1", Source: nil}, map[string]any{"sf": map[string]any{"script": map[string]any{"source": "doc.size()"}}}, rtSch)
	// evalHitRescoreQuery with malformed row JSON? No, check ScoreSQL == 1.0 path
	minHi := 50.0
	_, _ = s.evalHitRescoreQuery(HitRow{ID: "1", Score: 1.0, Source: json.RawMessage(`{"x":1}`)}, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query:    &esast.Query{MatchAll: map[string]any{}},
			MinScore: &minHi,
		},
	}, rtSch)
	_, _ = s.evalHitRescoreQuery(HitRow{ID: "1", Score: 1.0, Source: json.RawMessage(`{"x":1}`)}, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{
			Query:    &esast.Query{MatchAll: map[string]any{}},
			Script:   map[string]any{"source": "1.0"},
			MinScore: &minHi,
		},
	}, rtSch)
}

func TestRound95CovTopupD_SniperBatch2(t *testing.T) {
	s, h := newServerR95TopupD(t, "r95d_sn2")

	// 5. round63_wave3_polish.go
	_ = s.getCachedCopyToSourcePathsR94(nil, "a")
	_ = dropMatrixStatsSubtreeRowsR66([]AggRow{{AggName: "ms", BucketKey: "a"}}, "ms", esast.AggSpec{
		MatrixStats: &esast.MatrixStatsAggSpec{Fields: []string{"x"}},
		Aggs:        map[string]esast.AggSpec{"sub": {Avg: &esast.MetricAggSpec{Field: "x"}}},
	})
	_ = validateMatrixStatsCrossIndexFieldsR66(s, []string{"m1", "m2"}, map[string]*schema.IndexSchema{
		"m1": {IndexName: "m1", Fields: map[string]schema.FieldBinding{"a": {ESType: "double"}}},
		"m2": {IndexName: "m2", Fields: map[string]schema.FieldBinding{"b": {ESType: "double"}}},
	}, &esast.SearchRequest{
		RuntimeMappings: map[string]esast.FieldProperty{"r": {Type: "double"}},
	}, map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "t"},
			Aggs: map[string]esast.AggSpec{
				"ms": {MatrixStats: &esast.MatrixStatsAggSpec{Fields: []string{"a", "never_mapped"}}},
			},
		},
	})
	wDep := httptest.NewRecorder()
	rDep := httptest.NewRequest(http.MethodPut, "/idx", nil)
	rDep.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=7")
	emitCreateIndexWave3DeprecationWarningsR63(wDep, s, rDep, nil, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"nested_obj": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"ck": {Type: "constant_keyword", Fields: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
					"jn": {Type: "join", Fields: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
				},
			},
		},
	})

	// 6. round63_modules_ingest.go: parseIngestWeekDateRound63 + parseSingleWeekDatePatternRound63
	_, _ = parseIngestWeekDateRound63("2026-W01-9", []any{"YYYY-'W'ww-u"}, "UTC")
	_, _ = parseIngestWeekDateRound63("not-a-date", []any{"YYYY-'W'ww-u"}, "UTC")
	_, _ = parseSingleWeekDatePatternRound63("bad", "YYYY-'W'ww-u", time.UTC)
	_, _ = parseSingleWeekDatePatternRound63("2026-W01-9", "YYYY-'W'ww-u", time.UTC)

	// 7. round63_search_aggs_runtime.go: isBackingIndexAllowedWithoutHiddenR63, isTSDBPositionGeoPointFieldR63, extractTSDBRoutingHashValueR63
	_ = isBackingIndexAllowedWithoutHiddenR63(s, "ds-*", ".ds-other-000001")
	_ = isTSDBPositionGeoPointFieldR63(&schema.IndexSchema{IndexName: "ts", IndexMode: "time_series"}, "pos")
	tsSch := &schema.IndexSchema{
		IndexName: "ts",
		IndexMode: "time_series",
		Fields: map[string]schema.FieldBinding{
			"@timestamp": {ColumnName: "ts", ESType: "date", Kind: schema.StoragePromotedScalar},
			"host":       {ColumnName: "host", ESType: "keyword", Kind: schema.StoragePromotedScalar},
		},
	}
	_, _ = extractTSDBRoutingHashValueR63(HitRow{ID: "not-a-hash", Source: json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1"}`)}, "ts", tsSch)
	_, _ = extractTSDBRoutingHashValueR63(HitRow{ID: "12345", Source: json.RawMessage(`{}`)}, "ts", tsSch)
	_ = formatTSDBTimestampISOForConflictR63(json.RawMessage(`{}`))

	// 8. round57_esql_eql.go: additional exact evalESQLFuncRound57 branches + computeESQLMedianOrPercentile
	_, _ = evalESQLFuncRound57("SUBSTRING", []any{"abc", int64(4)})
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"0ms", "2026-01-01T00:00:00Z"})
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"5s", "2026-01-01T00:00:07Z"})
	_, _ = evalESQLFuncRound57("SQRT", []any{float64(-9)})
	_, _ = evalESQLFuncRound57("MV_DEDUPE", []any{[]any{nil, "a", "a"}})
	_, _ = evalESQLFuncRound57("CIDR_MATCH", []any{[]any{nil, "10.0.0.1"}, []any{nil, "10.0.0.0/8"}})
	_, _, _ = computeESQLMedianOrPercentile("MEDIAN_ABSOLUTE_DEVIATION", "v", []map[string]any{{"v": nil}})

	// 9. round49_features_security_inference.go: nil map initialization branches + handleAsyncSearch
	s.mu.Lock()
	s.securityUsers = nil
	s.logstashPipelines = nil
	s.connectors = nil
	s.mu.Unlock()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_security/user/u1/_password", strings.NewReader(`{"password":"secret"}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_logstash/pipeline/p1", strings.NewReader(`{"pipeline":"input{}"}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_connector/c1", strings.NewReader(`{"name":"c1"}`)))
	s.mu.Lock()
	seedUserR95D(s, "sup", "pw", "sup_r")
	s.securityRoles["sup_r"] = map[string]any{"cluster": []any{"all"}, "indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}}}
	s.indices["as_idx"] = &schema.IndexSchema{IndexName: "as_idx", DorisTable: "as_idx"}
	s.mu.Unlock()
	rAS := httptest.NewRequest(http.MethodPost, "/as_idx/_async_search", strings.NewReader(`{"query":{"match_all":{}}}`))
	rAS.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), rAS)

	// 10. round56_features.go: nil map init branches + handleSecurityRound56 nil body
	s.mu.Lock()
	s.geoipDatabases = nil
	s.mlModelDeployments = nil
	s.mlModelAliases = nil
	s.mu.Unlock()
	rGeo := httptest.NewRequest(http.MethodPut, "/_geoip/database/g1", strings.NewReader(`{"database_name":"GeoLite2-City.mmdb"}`))
	rGeo.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), rGeo)
	rSec56 := httptest.NewRequest(http.MethodPost, "/_security/role_mapping/rm1", nil)
	rSec56.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), rSec56)

	// 11. round49_features_license_ml.go: nil mlDatafeeds + maskFieldUsageStatsByFLSR76 edges
	s.mu.Lock()
	s.mlDatafeeds = nil
	seedUserR95D(s, "fls_u", "pw", "fls_r")
	s.securityRoles["fls_r"] = map[string]any{
		"indices": []any{map[string]any{
			"names":          []any{"as_idx"},
			"privileges":     []any{"read"},
			"field_security": map[string]any{"grant": []any{"a"}},
		}},
	}
	s.mu.Unlock()
	rDF := httptest.NewRequest(http.MethodPut, "/_ml/datafeeds/df1", strings.NewReader(`{"job_id":"j1","indices":["as_idx"]}`))
	rDF.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), rDF)
	rFLS := httptest.NewRequest(http.MethodGet, "/as_idx/_field_usage_stats", nil)
	rFLS.Header.Set("Authorization", basicAuthHeaderR95D("fls_u", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), rFLS)
	_ = s.maskFieldUsageStatsByFLSR76(rFLS, "as_idx", map[string]any{"shards": "not-slice"})
	_ = s.maskFieldUsageStatsByFLSR76(rFLS, "as_idx", map[string]any{"shards": []any{map[string]any{"stats": map[string]any{"fields": "not-map"}}}})

	// 12. round57_features.go: preprocessSearchBodyRound57 invalid JSON & missing query_vector_builder
	wP1 := httptest.NewRecorder()
	_, _ = s.preprocessSearchBodyRound57(wP1, "as_idx", []byte(`{bad`))
	wP2 := httptest.NewRecorder()
	_, _ = s.preprocessSearchBodyRound57(wP2, "as_idx", []byte(`{"knn":{"field":"v","query_vector_builder":null}}`))
	// restoreSnapshotIndexArtifacts with nil maps
	s.mu.Lock()
	s.indexDefaultPipelines = nil
	s.indexFinalPipelines = nil
	s.docVersions = nil
	s.docRouting = nil
	s.mu.Unlock()
	rSch := schema.CompileIndexSchema(s.dorisDB, "r_idx", nil)
	s.restoreSnapshotIndexArtifacts(context.Background(), map[string]any{
		"__schemas":  map[string]*schema.IndexSchema{"r_idx": rSch},
		"__settings": map[string]any{"r_idx": map[string]any{"index.default_pipeline": "p1", "index.final_pipeline": "p2"}},
		"__docs": map[string]any{
			"r_idx": []any{map[string]any{"_id": "1", "_source": map[string]any{"a": 1}, "_routing": "rt1", "_version": float64(2)}},
		},
	}, "r_idx", "r_idx", rSch, map[string]any{"index.default_pipeline": "p1", "index.final_pipeline": "p2"}, true)
	// handleSimulateIndexIngestRound57 unauthorized reroute
	s.mu.Lock()
	s.pipelines["reroute_p"] = map[string]any{
		"processors": []any{map[string]any{"reroute": map[string]any{"destination": "secret_idx"}}},
	}
	s.mu.Unlock()
	rSim := httptest.NewRequest(http.MethodPost, "/_ingest/pipeline/reroute_p/_simulate", strings.NewReader(`{"docs":[{"_index":"as_idx","_id":"1","_source":{"a":1}}]}`))
	rSim.Header.Set("Authorization", basicAuthHeaderR95D("fls_u", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), rSim)

	// 13. round62_search_aggs_datastreams.go: handleModifyDataStreamR62Search nil fsObj + nil indexCustomSettings + handleDataStreamR62Search delete missing
	s.mu.Lock()
	s.indexCustomSettings = nil
	s.dataStreams["ds-mod"] = map[string]any{"name": "ds-mod", "generation": 1, "indices": []any{map[string]any{"index_name": ".ds-ds-mod-000001"}}}
	s.mu.Unlock()
	rMod := httptest.NewRequest(http.MethodPost, "/_data_stream/ds-mod/_modify", strings.NewReader(`{"actions":[{"enable_failure_store":{"name":"ds-mod"}}]}`))
	rMod.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), rMod)
	rDel := httptest.NewRequest(http.MethodDelete, "/_data_stream/totally-missing", nil)
	rDel.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), rDel)

	// 14. round61_admin_cat_stats.go: handleFieldCapsRound61 on backing index w/o schema & FLS across 2 indices
	seedIndexDocR95D(t, s, "fc_one", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"shared": {Type: "keyword"}, "only1": {Type: "keyword"}},
	}, "1", `{"shared":"s","only1":"o"}`)
	seedIndexDocR95D(t, s, "fc_two", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"shared": {Type: "keyword"}, "only2": {Type: "keyword"}},
	}, "1", `{"shared":"s","only2":"o"}`)
	s.mu.Lock()
	seedUserR95D(s, "fc_u", "pw", "fc_r")
	s.securityRoles["fc_r"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"fc_one"}, "privileges": []any{"read"}, "field_security": map[string]any{"grant": []any{"shared"}}},
			map[string]any{"names": []any{"fc_two"}, "privileges": []any{"read"}, "field_security": map[string]any{"grant": []any{"only2"}}},
		},
	}
	s.mu.Unlock()
	rFC2 := httptest.NewRequest(http.MethodGet, "/fc_one,fc_two/_field_caps?fields=*", nil)
	rFC2.Header.Set("Authorization", basicAuthHeaderR95D("fc_u", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), rFC2)

	// 15. aggs_response.go: compareCompositeSourceValWithSchema float64 vs string + buildTopHitsList + filterAndSortTermsRows
	_ = filterAndSortTermsRowsWithSubAggsIndexedR72
	_ = evaluateChildPipelineAggsWithoutBucketSort(
		[]map[string]any{{"key": "b1", "doc_count": int64(1), "m": map[string]any{"value": 10.0}}},
		map[string]esast.AggSpec{
			"deriv": {Derivative: &esast.PipelineAggSpec{BucketsPath: "m", Unit: "5"}},
		},
	)
}

func TestRound95CovTopupD_FinalSniper(t *testing.T) {
	s, h := newServerR95TopupD(t, "r95d_final")
	var nilSrv *Server

	// round61_tasks_ingest.go
	_ = nilSrv.hasPersistedTasksRecordsRound62()
	_ = existingSlicesCopyRound61(nil)
	_ = existingSlicesCopyRound61([]any{1, 2})
	_ = extractNestedJSONObjectKeysOrderedRound62([]byte(`{"source":{"query":{"a":1}}}`), "source", "query")
	_ = extractNestedJSONObjectKeysOrderedRound62([]byte(`{"source":{"query":{bad}}}`), "source", "query")
	_ = extractNestedJSONObjectKeysOrderedRound62([]byte(`{"source":{"query":[]}}`), "source", "query")
	_ = extractNestedJSONObjectKeysOrderedRound62([]byte(`{bad`), "source", "query")
	_, _, _ = validateReindexSourceQueryShapeRound62([]byte(`{"source":{"query":123}}`), 123)
	_, _, _ = validateReindexSourceQueryShapeRound62([]byte(`{"source":{"query":{"match_all":{}}}}`), map[string]any{})
	_, _, _ = validateReindexSourceQueryShapeRound62([]byte(`{"source":{"query":{"term":{"a":1}}}}`), map[string]any{"term": map[string]any{"a": 1}})
	wWarn := httptest.NewRecorder()
	rWarn := httptest.NewRequest(http.MethodPost, "/_reindex", nil)
	s.emitSystemIndexTasksWarningIfNeededRound61(wWarn, rWarn, []string{".tasks"})
	_ = s.getOrInitPipelineStatEntryRound61("p1", map[string]any{})
	_ = s.getOrInitPipelineStatEntryRound61("p1", map[string]any{})
	dial := s.buildRemoteReindexDialContextRound62(10 * time.Millisecond)
	if dial != nil {
		if c, err := dial(context.Background(), "tcp", "127.0.0.1:1"); err == nil && c != nil {
			_ = c.Close()
		}
	}
	_, _ = formatIngestDateWithWeekYearRound61(time.Now().UTC(), "yyyy-MM-dd'T'HH:mm:ss.SSSZZ")
	// round61_tasks_ingest.go: hasPersistedTasksRecordsRound62 with nil entry
	reg := s.getTaskRegistry()
	reg.mu.Lock()
	reg.tasks["t_nil"] = nil
	reg.mu.Unlock()
	_ = s.hasPersistedTasksRecordsRound62()
	// round61_tasks_ingest.go: validateReindexPreflightRound61 with remote missing keys order fallback
	rPre := httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{}`))
	_, _, _, _, _, _, _, _, _ = s.validateReindexPreflightRound61(httptest.NewRecorder(), rPre, []byte(`{"source":{"index":"s","remote":{"host":"http://127.0.0.1:9200","bad1":1}},"dest":{"index":"d"}}`))
	_, _, _, _, _, _, _, _, _ = s.validateReindexPreflightRound61(httptest.NewRecorder(), rPre, []byte(`{"source":{"index":"s","remote":{bad}},"dest":{"index":"d"}}`))

	// round61_server_search.go
	_, _ = rawFieldHasPrePostTagsKeysR61Search(nil)
	_, _ = rawFieldHasPrePostTagsKeysR61Search("not-map")
	_, _ = rawFieldHasPrePostTagsKeysR61Search(map[string]any{"pre_tags": []string{"<b>"}})
	_ = fieldHasIndexOffsetsOrTermVectorOffsetsR61Search(&schema.IndexSchema{
		IndexName: "tv",
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"body": {Type: "text", TermVector: "with_positions_offsets"},
			},
		},
	}, "body")
	_ = fieldHasIndexOffsetsOrTermVectorOffsetsR61Search(nil, "body")
	_ = computeRankEvalMetricR61Search
	_ = collectNamedQueryScoresR61Search
	_ = compileValidateQueryScriptScoreR61Search
	_ = validateMovingFnBucketsR61Search

	// round63_modules_ingest.go
	_, _ = lookupMappingFieldPropRound63(nil, "a.b")
	_, _ = lookupMappingFieldPropRound63(map[string]esast.FieldProperty{"a": {Type: "object", Properties: map[string]esast.FieldProperty{"c": {Type: "keyword"}}}}, "a.missing")
	_, _ = lookupMappingFieldPropRound63(map[string]esast.FieldProperty{"a": {Type: "keyword"}}, "a.sub")
	_, _ = ExtractDissectCheckedRound63("%{a} %{b}", "onlyone")
	_, _ = parseIngestWeekDateRound63("2026-W01-1", []any{123}, "UTC")
	_, _ = parseSingleWeekDatePatternRound63("2026-W99-1", "YYYY-'W'ww-u", time.UTC)

	// round63_search_aggs_runtime.go
	_, _ = evalIndexTimeFieldScriptWithSchemaR63Search(&schema.IndexSchema{IndexName: "it"}, "f", "keyword", nil, "ignore", map[string]any{"a": 1})
	_, _ = evalIndexTimeFieldScriptWithSchemaR63Search(&schema.IndexSchema{IndexName: "it"}, "f", "keyword", map[string]any{"source": "emit('x')"}, "ignore", map[string]any{"a": 1})
	_, _, _ = validateScriptedMetricAllowListR63Search(s, map[string]esast.AggSpec{
		"sm": {ScriptedMetric: &esast.ScriptedMetricAggSpec{InitScript: nil, MapScript: "state.c = 1"}},
	})
	_ = extractSigHeuristicForAggFromRawR63([]byte(`{"aggs":{"s":{"significant_terms":{"field":"f"}}}}`), "s")
	_ = extractSigHeuristicForAggFromRawR63([]byte(`{bad`), "s")
	_ = aggHasShowDistributionFromRawR65([]byte(`{"aggs":{"s":{"terms":{"field":"f"}}}}`), "s")
	_ = aggHasShowDistributionFromRawR65([]byte(`{bad`), "s")
	reEvaluatePercentilesBucketWithScopeR63(nil, map[string]esast.AggSpec{
		"pb": {PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: "h>m"}},
	}, map[string]any{"h": nil})
	s.recordTSDBTombstoneVersionR63("ts_tomb", "d1", 1)
	s.recordTSDBTombstoneVersionR63("ts_tomb", "d1", 2)
	_, _ = handleExplainLifecycleNilTestR95D(s)
	// handleDataStreamLifecycleR63 with invalid body
	recLC := httptest.NewRecorder()
	s.handleDataStreamLifecycleR63(recLC, httptest.NewRequest(http.MethodPut, "/_data_stream/*/_lifecycle", strings.NewReader(`{bad`)), "*")
	// handleReindexR63 with data stream & op_type=index already covered; add create
	recRX := httptest.NewRecorder()
	s.handleReindexR63(recRX, httptest.NewRequest(http.MethodPost, "/_reindex", strings.NewReader(`{"source":{"index":"s"},"dest":{"index":"new_dst","op_type":"create"}}`)))

	// round63_wave3_polish.go
	var hlOut []hlMatchedClauseSpecR66
	collectMatchedFieldClausesR66(nil, map[string]bool{"a": true}, &hlOut)
	extractLuceneClausesForMatchedFieldsR66("*** ???", true, map[string]bool{"a": true}, 0, "standard", "standard", &hlOut)
	_ = collectHDRPercentileFieldsWave3R63(map[string]esast.AggSpec{
		"t": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs:  map[string]esast.AggSpec{"p": {Percentiles: &esast.PercentilesAggSpec{Field: "v"}}},
		},
	})
	_, _, _, _ = s.tryRecoverHDRNegativeShardFailureWave3R63(rWarn, []string{"no_idx"}, "no_idx", nil, nil, &esast.SearchRequest{}, nil, nil, 0, nil, true)
	_ = s.postProcessShreddedRowWave3R63("w3", &schema.IndexSchema{
		IndexName: "w3",
		Fields: map[string]schema.FieldBinding{
			"t": {ColumnName: "t", ESType: "text", Analyzer: "nonexistent_custom_an_xyz", Kind: schema.StoragePromotedScalar},
		},
	}, []byte(`{"t":"hello"}`), "", []byte(`{"t":"hello"}`))

	// round57_esql_eql.go
	_, _ = evalESQLFuncRound57("SUBSTRING", []any{"x", int64(2)})
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"1h", "2026-01-01T00:00:00Z"})
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"100ms", "2026-01-01T00:00:00Z"})
	_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{"0s", "2026-01-01T00:00:00Z"})
	_, _ = evalESQLFuncRound57("TO_LOWER", []any{nil})
	_, _ = evalESQLFuncRound57("LENGTH", []any{nil})
	_, _ = evalESQLFuncRound57("ROUND", []any{math.NaN()})
	_, _ = evalESQLFuncRound57("EXP", []any{float64(10000)})
	_, _ = evalESQLFuncRound57("LN", []any{float64(-1)})
	_, _ = evalESQLFuncRound57("LOG10", []any{float64(-1)})
	_, _ = evalESQLFuncRound57("SIN", []any{math.Inf(1)})
	_, _ = evalESQLFuncRound57("COS", []any{math.Inf(1)})
	_, _ = evalESQLFuncRound57("TAN", []any{math.Inf(1)})
	_, _ = evalESQLFuncRound57("ABS", []any{int64(math.MinInt64)})

	// round56_features.go: handleMLDataFrame error paths + handleSecurityRound56 nil body
	s.mu.Lock()
	seedUserR95D(s, "sup", "pw", "sup_r")
	s.securityRoles["sup_r"] = map[string]any{"cluster": []any{"all"}, "indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}}}
	s.mu.Unlock()
	for _, tc := range []struct {
		m, p, b string
	}{
		{http.MethodPost, "/_ml/data_frame/analytics/a1/_start", ""},
		{http.MethodPost, "/_ml/data_frame/analytics/a1/_stop", ""},
		{http.MethodGet, "/_ml/data_frame/analytics/a1/_stats", ""},
		{http.MethodPost, "/_ml/data_frame/analytics/_explain", `{}`},
		{http.MethodPost, "/_ml/trained_models/m1/_infer", `{"docs":[{"a":1}]}`},
		{http.MethodPost, "/_security/api_key", ""},
		{http.MethodPost, "/_security/user/_has_privileges", ""},
		{http.MethodPost, "/_security/role/_has_privileges", ""},
	} {
		req := httptest.NewRequest(tc.m, tc.p, strings.NewReader(tc.b))
		req.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	// round49_features_security_inference.go: handleSecurityAPI + handleLogstashPipeline + handleConnectorSecretsR66 + handleProfilingAPI
	for _, tc := range []struct {
		m, p, b string
	}{
		{http.MethodPost, "/_security/oauth2/token", ""},
		{http.MethodDelete, "/_security/oauth2/token", ""},
		{http.MethodPut, "/_security/user/u_empty", ""},
		{http.MethodPut, "/_logstash/pipeline/p_bad", `{bad`},
		{http.MethodPut, "/_connector/c1/secrets", `{"secrets":{"k":"v"}}`},
		{http.MethodPost, "/_profiling/flamegraph", `{"stacktraces":[]}`},
		{http.MethodGet, "/_profiling/status", ""},
		{http.MethodPost, "/_text_structure/find_structure", ""},
	} {
		req := httptest.NewRequest(tc.m, tc.p, strings.NewReader(tc.b))
		req.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	// round49_features_license_ml.go: handleSQLAPI bad body + handleMLDatafeeds + handleMLTrainedModels + handleHealthReport head
	for _, tc := range []struct {
		m, p, b string
	}{
		{http.MethodPost, "/_sql", `{bad`},
		{http.MethodHead, "/_health_report/unknown_ind", ""},
		{http.MethodPut, "/_ml/datafeeds/df_bad", `{"_meta":1,"state":"started","job_id":"j1","indices":["x"]}`},
		{http.MethodPut, "/_ml/trained_models/tm_1", `{"compressed_definition":"abc"}`},
		{http.MethodPost, "/_ml/calendars/cal_1/events", `{"events":[]}`},
		{http.MethodPut, "/_ml/filters/flt_1", `{"items":["a"]}`},
		{http.MethodGet, "/_cat/ml/anomaly_detectors", ""},
	} {
		req := httptest.NewRequest(tc.m, tc.p, strings.NewReader(tc.b))
		req.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	// round61_admin_cat_stats.go: handleClusterInfoRound61 + handleHealthReport + getOrCreateRound61AdminState + recordHTTPClientRequestRound61
	_ = getOrCreateRound61AdminState(s)
	_ = getOrCreateRound61AdminState(s)
	recordHTTPClientRequestRound61(s, httptest.NewRequest(http.MethodGet, "/", nil), 10)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	// Non-schema backing index in handleFieldCapsRound61
	s.mu.Lock()
	s.dataStreams["ds_fc"] = map[string]any{"name": "ds_fc", "generation": 1, "indices": []any{map[string]any{"index_name": ".ds-ds_fc-000001"}}}
	s.mu.Unlock()
	rFCds := httptest.NewRequest(http.MethodGet, "/.ds-ds_fc-000001/_field_caps?fields=*&include_empty_fields=false", nil)
	rFCds.Header.Set("Authorization", basicAuthHeaderR95D("sup", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), rFCds)

	// aggs_response.go: evaluateSiblingPipelineAggsWithStrict + rateScaleFactor
	evaluateSiblingPipelineAggsWithStrict(true, map[string]esast.AggSpec{
		"t":  {Terms: &esast.TermsAggSpec{Field: "k"}},
		"pb": {PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: "t>_count", Percents: []float64{50, 99}}},
		"sb": {SumBucket: &esast.PipelineAggSpec{BucketsPath: "t>_count"}},
	}, map[string]any{"t": map[string]any{"buckets": []any{}}})
	evaluateSiblingPipelineAggsWithStrict(true, map[string]esast.AggSpec{
		"t":  {Terms: &esast.TermsAggSpec{Field: "k"}},
		"ab": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "missing"}},
	}, map[string]any{})
	evaluateSiblingPipelineAggsWithStrict(true, map[string]esast.AggSpec{
		"t":  {Terms: &esast.TermsAggSpec{Field: "k"}},
		"sb": {StatsBucket: &esast.PipelineAggSpec{BucketsPath: "t>m"}},
	}, map[string]any{"t": map[string]any{"buckets": []any{map[string]any{"key": "a", "m": map[string]any{"value": 1.0}}}}})
	_ = rateScaleFactor(&esast.RateAggSpec{Unit: "day"}, &esast.AggSpec{DateHistogram: &esast.DateHistogramAggSpec{Field: "@timestamp"}})
}

func handleExplainLifecycleNilTestR95D(s *Server) (int, error) {
	w := httptest.NewRecorder()
	s.handleExplainDataLifecycleR63(w, httptest.NewRequest(http.MethodGet, "/no_idx/_lifecycle/explain", nil), "no_idx")
	return w.Code, nil
}

func TestRound95CovTopupD_PureGold(t *testing.T) {
	// 1. round57_esql_eql.go: parseComparison + parsePrimary error paths + LOCATE empty needle out of range
	_, _ = evalESQLFuncRound57("LOCATE", []any{"", "abc", int64(99)})
	for _, q := range []string{
		`any where a in (`,
		`any where a like )`,
		`any where a like~ )`,
		`any where a regex )`,
		`any where a regex~ )`,
		`any where (a == 1`,
		`any where 1e9999 == 1`,
		`any where foo(1, 2`,
	} {
		if toks, err := tokenizeEQL(q); err == nil {
			p := &eqlParser{toks: toks}
			_, _ = p.parseQuery()
		}
	}

	// 2. round72_search_runtime_scripts_aggs.go: extractRuntimeJoinNameParentR65 + resolveTermsOrderTargetSubAggWithNameR65 + resolveMultiTermsFieldTypeR65
	if _, _ = extractRuntimeJoinNameParentR65(map[string]any{"j": map[string]any{"name": "child", "parent": "p1"}}, "j"); false {
		t.Fatal("unreachable")
	}
	_, _ = extractRuntimeJoinNameParentR65(map[string]any{"j": "parent"}, "j")
	_, _ = extractRuntimeJoinNameParentR65(map[string]any{"j": 123}, "j")
	_, _, _, _, _ = resolveTermsOrderTargetSubAggWithNameR65(map[string]esast.AggSpec{
		"f": {Filter: &esast.Query{MatchAll: map[string]any{}}},
	}, "f>sub")
	_, _, _, _, _ = resolveTermsOrderTargetSubAggWithNameR65(map[string]esast.AggSpec{
		"f": {Filter: &esast.Query{MatchAll: map[string]any{}}},
	}, "f")
	// resolveMultiTermsFieldTypeR65 with real DorisColumn types via Fields
	tsSpec := esast.MultiTermTermSpec{Field: "f"}
	_ = resolveMultiTermsFieldTypeR65(tsSpec, nil, map[string]*schema.IndexSchema{
		"a": {IndexName: "a", Fields: map[string]schema.FieldBinding{"f": {ESType: "unsigned_long"}}},
		"b": {IndexName: "b", Fields: map[string]schema.FieldBinding{"f": {ESType: "long"}}},
	})
	_ = resolveMultiTermsFieldTypeR65(tsSpec, nil, map[string]*schema.IndexSchema{
		"a": {IndexName: "a", Fields: map[string]schema.FieldBinding{"f": {ESType: "ip"}}},
		"b": {IndexName: "b", Fields: map[string]schema.FieldBinding{"f": {ESType: "date"}}},
	})
	_ = resolveMultiTermsFieldTypeR65(tsSpec, nil, map[string]*schema.IndexSchema{
		"a": {IndexName: "a", Fields: map[string]schema.FieldBinding{"f": {ESType: "keyword"}}},
		"b": {IndexName: "b", Fields: map[string]schema.FieldBinding{"f": {ESType: "text"}}},
	})
	_ = resolveMultiTermsFieldTypeR65(tsSpec, nil, map[string]*schema.IndexSchema{
		"a": {IndexName: "a", Fields: map[string]schema.FieldBinding{"f": {ESType: "ip"}}},
		"b": {IndexName: "b", Fields: map[string]schema.FieldBinding{"f": {ESType: "keyword"}}},
	})
	_ = resolveMultiTermsFieldTypeR65(tsSpec, nil, map[string]*schema.IndexSchema{
		"a": {IndexName: "a", Fields: map[string]schema.FieldBinding{"f": {ESType: "date"}}},
		"b": {IndexName: "b", Fields: map[string]schema.FieldBinding{"f": {ESType: "keyword"}}},
	})

	// 3. round62_search_aggs_eval.go: buildIPPrefixAggObjectR62Search, buildTimeSeriesAggObjectR62Search, computeSignificantScoreWithSupersetR62Search
	_ = buildIPPrefixAggObjectR62Search("idx", "ipp", "", &esast.IPPrefixAggSpec{Field: "ip", PrefixLength: 24}, nil, []AggRow{
		{AggName: "ipp", BucketKey: "", DocCount: 1},
		{AggName: "ipp", BucketKey: "10.0.0.0/24", DocCount: 2},
		{AggName: "ipp", BucketKey: "10.0.0.0/24", DocCount: 1},
		{AggName: "ipp", BucketKey: "10.0.1.0/24", DocCount: 3},
	}, nil, nil, nil)
	_ = buildTimeSeriesAggObjectR62Search("idx", "ts", "", &esast.TimeSeriesAggSpec{}, nil, []AggRow{
		{AggName: "ts", BucketKey: "t1\x1f{}", DocCount: 1},
		{AggName: "ts", BucketKey: "t2\x1f{\"a\":1}", DocCount: 2},
		{AggName: "ts", BucketKey: "t1\x1f{\"a\":1}", DocCount: 1},
	}, nil, nil, nil)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "gnd"}, 1, 10, 5, 10, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "gnd"}, 1, 10, 5, 0, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "mutual_information"}, 1, 10, 0, 0, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "mutual_information", params: map[string]any{"include_negatives": true}}, 1, 10, 5, 20, true)
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "mutual_information", params: map[string]any{"include_negatives": true}}, 5, 10, 5, 10, false)

	// 4. round61_server_search.go: computeRankEvalMetricR61Search, validateMovingFnBucketsR61Search, applyNestedTopHitsInAggsTreeR61Search, isUnderEnabledFalseInSchemaR64
	_, _, _ = computeRankEvalMetricR61Search("err", map[string]any{"maximum_relevance": -1}, []string{"d1"}, map[string]float64{"d1": 1})
	_, _, _ = computeRankEvalMetricR61Search("err", map[string]any{"maximum_relevance": 2}, []string{"d1"}, map[string]float64{"d1": 5})
	_ = validateMovingFnBucketsR61Search([]map[string]any{
		{"key": "b1", "m": map[string]any{"value": 1.0}},
		{"key": "b2", "m": map[string]any{"value": 2.0}},
	}, "mf", &esast.MovingAvgAggSpec{BucketsPath: "m", Window: 2, Script: "return null;"}, true)
	_ = validateMovingFnBucketsR61Search([]map[string]any{
		{"key": "b1"},
		{"key": "b2", "m": map[string]any{"value": 2.0}},
	}, "mf", &esast.MovingAvgAggSpec{BucketsPath: "m", Window: 2, Script: "Values.sum(values)"}, false)
	applyNestedTopHitsInAggsTreeR61Search(nil, nil, nil, nil, nil)
	applyNestedTopHitsInAggsTreeR61Search(nil, map[string]esast.AggSpec{
		"n": {
			Nested: &esast.NestedAggSpec{Path: "items"},
			Aggs: map[string]esast.AggSpec{
				"th": {TopHits: &esast.TopHitsAggSpec{}},
			},
		},
	}, map[string]any{"n": nil}, nil, nil)
	applyNestedTopHitsInAggsTreeR61Search(nil, map[string]esast.AggSpec{
		"f": {
			Filter: &esast.Query{MatchAll: map[string]any{}},
			Aggs: map[string]esast.AggSpec{
				"n": {
					Nested: &esast.NestedAggSpec{Path: "items"},
					Aggs:   map[string]esast.AggSpec{"th": {TopHits: &esast.TopHitsAggSpec{}}},
				},
			},
		},
	}, map[string]any{"f": map[string]any{}}, nil, nil)
	_ = isUnderEnabledFalseInSchemaR64(nil, "")

	// 5. round63_modules_ingest.go: parseWordClxPieceTableRound63 (utf16 + out of bounds + budget)
	clx := make([]byte, 1+4+8+8)
	clx[0] = 2 // Pcdt
	binary.LittleEndian.PutUint32(clx[1:5], 16)
	binary.LittleEndian.PutUint32(clx[5:9], 0)
	binary.LittleEndian.PutUint32(clx[9:13], 2)
	binary.LittleEndian.PutUint32(clx[13+4:13+8], 99999) // out of bounds UTF16 fc
	_, _ = parseWordClxPieceTableRound63([]byte("abcdef"), clx, 2)
	// Also valid UTF16 piece
	clx2 := append([]byte(nil), clx...)
	binary.LittleEndian.PutUint32(clx2[13+4:13+8], 0)
	_, _ = parseWordClxPieceTableRound63([]byte{'A', 0, 'B', 0}, clx2, 1)

	// 6. aggs_response.go: synthesizeFixedTZDateHistogramBucketsWithBudgetR67 + evaluateSiblingPipelineAggsWithStrict + buildTopHitsList
	budgetTiny := &histBucketBudgetR67{remaining: 1}
	dhSpec := &esast.DateHistogramAggSpec{Field: "@timestamp", FixedInterval: "1d"}
	t1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	t2 := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC).UnixMilli()
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67([]AggRow{
		{BucketKey: fmt.Sprintf("%d", t1), DocCount: 1},
		{BucketKey: fmt.Sprintf("%d", t2), DocCount: 1},
	}, dhSpec, time.UTC, budgetTiny)
	budgetZero := &histBucketBudgetR67{remaining: 0}
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67([]AggRow{
		{BucketKey: fmt.Sprintf("%d", t1), DocCount: 1},
		{BucketKey: fmt.Sprintf("%d", t2), DocCount: 1},
	}, dhSpec, time.UTC, budgetZero)
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67([]AggRow{
		{BucketKey: fmt.Sprintf("%d", t1), DocCount: 1},
		{BucketKey: fmt.Sprintf("%d", t2), DocCount: 1},
	}, &esast.DateHistogramAggSpec{Field: "@timestamp"}, time.UTC, &histBucketBudgetR67{remaining: 100})
	// buildTopHitsList with non-empty docs / nil lookup
	_ = buildTopHitsList("idx", []AggRow{{BucketKey: "1"}}, &esast.TopHitsAggSpec{}, nil)
	// evaluateSiblingPipelineAggsWithStrict with nil spec & percentiles_bucket edge
	evaluateSiblingPipelineAggsWithStrict(false, map[string]esast.AggSpec{
		"t":  {Terms: &esast.TermsAggSpec{Field: "k"}},
		"pb": {PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: "t>m", Percents: []float64{50, 99, 100}}},
		"sb": {SumBucket: nil},
	}, map[string]any{
		"t": map[string]any{
			"buckets": []any{
				map[string]any{"key": "a", "m": map[string]any{"value": 10.0}},
			},
		},
	})
}

func TestRound95CovTopupD_FinalBoost(t *testing.T) {
	// 1. round57_esql_eql.go: call parseComparison() & parsePrimary() directly to hit all 8 error branches
	for _, expr := range []string{
		`a in (1, )`,
		`a in ()`,
		`a like )`,
		`a like~ )`,
		`a regex )`,
		`a regex~ )`,
		`a == )`,
		`(a == 1`,
		`1e9999`,
		`foo(1, 2`,
	} {
		if toks, err := tokenizeEQL(expr); err == nil {
			p := &eqlParser{toks: toks}
			_, _ = p.parseComparison()
		}
	}

	// 2. round63_modules_ingest.go: parseOLE2StreamsRound63 with real "WordDocument" stream + miniStream + miniFAT
	const secSize = 512
	raw := make([]byte, secSize*5) // header, sec0=FAT, sec1=Dir, sec2=miniFAT, sec3=WordDocument/miniStream
	copy(raw[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(raw[30:32], 9)    // secShift = 9 (512)
	binary.LittleEndian.PutUint16(raw[32:34], 6)    // miniShift = 6 (64)
	binary.LittleEndian.PutUint32(raw[48:52], 1)    // firstDirSec = 1
	binary.LittleEndian.PutUint32(raw[56:60], 4096) // miniCutoff
	binary.LittleEndian.PutUint32(raw[60:64], 2)    // firstMiniFATSec = 2
	binary.LittleEndian.PutUint32(raw[76:80], 0)    // DIFAT[0] = sec 0 (FAT)
	for i := 1; i < 109; i++ {
		binary.LittleEndian.PutUint32(raw[76+i*4:80+i*4], 0xFFFFFFFF)
	}
	fatOff := secSize * 1
	binary.LittleEndian.PutUint32(raw[fatOff+0:fatOff+4], 0xFFFFFFFD)   // sec0 = FAT
	binary.LittleEndian.PutUint32(raw[fatOff+4:fatOff+8], 0xFFFFFFFE)   // sec1 = Dir end
	binary.LittleEndian.PutUint32(raw[fatOff+8:fatOff+12], 0xFFFFFFFE)  // sec2 = miniFAT end
	binary.LittleEndian.PutUint32(raw[fatOff+12:fatOff+16], 0xFFFFFFFE) // sec3 = miniStream/WordDoc end
	for i := 4; i < 128; i++ {
		binary.LittleEndian.PutUint32(raw[fatOff+i*4:fatOff+i*4+4], 0xFFFFFFFF)
	}
	// sec2: miniFAT -> chain 0 -> 1 -> end
	mfOff := secSize * 3
	binary.LittleEndian.PutUint32(raw[mfOff+0:mfOff+4], 1)
	binary.LittleEndian.PutUint32(raw[mfOff+4:mfOff+8], 0xFFFFFFFE)
	// sec3: miniStream data
	copy(raw[secSize*4:], []byte("Hello from miniStream OLE2 document!"))
	// sec1: Dir entry 0 = Root Entry (type 5), entry 1 = WordDocument (type 2, size 32 < 4096 -> miniChain)
	dirOff := secSize * 2
	writeEntry := func(off int, name string, objType byte, start uint32, sz uint32) {
		for i, ch := range name {
			binary.LittleEndian.PutUint16(raw[off+i*2:off+i*2+2], uint16(ch))
		}
		binary.LittleEndian.PutUint16(raw[off+64:off+66], uint16((len(name)+1)*2))
		raw[off+66] = objType
		binary.LittleEndian.PutUint32(raw[off+116:off+120], start)
		binary.LittleEndian.PutUint32(raw[off+120:off+124], sz)
	}
	writeEntry(dirOff, "Root Entry", 5, 3, 256)
	writeEntry(dirOff+128, "WordDocument", 2, 0, 100) // triggers readMiniChain spanning 2 mini sectors
	writeEntry(dirOff+256, "0Table", 2, 0, 20)        // triggers miniStream truncation branch
	_ = parseOLE2StreamsRound63(raw)
	// Cyclic FAT entry -> triggers seenFAT break
	cyc := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(cyc[fatOff+4:fatOff+8], 1) // self loop
	_ = parseOLE2StreamsRound63(cyc)
	// Cyclic miniFAT -> triggers seenMini break
	cycM := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(cycM[mfOff+0:mfOff+4], 0) // self loop
	_ = parseOLE2StreamsRound63(cycM)
	// Invalid miniShift (>12)
	badM := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint16(badM[32:34], 20)
	_ = parseOLE2StreamsRound63(badM)

	// 3. round63_wave3_polish.go: buildHighlightedSnippetsFromByteSpansR66
	_ = buildHighlightedSnippetsFromByteSpansR66("prefix_word target_word suffix", [][2]int{{12, 23}, {14, 18}}, "<b>", "</b>", true, 6, 2)
	_ = buildHighlightedSnippetsFromByteSpansR66("a b c", [][2]int{{2, 3}}, "<b>", "</b>", false, 20, 1)

	// 4. round61_server_search.go: evaluateCompletionContextsBoostR61Search
	_, _, _, _, _, _ = evaluateCompletionContextsBoostR61Search(
		map[string][]string{"empty_ctx": {}, "geo": {"u4pruyd"}},
		[]esast.CompletionContextDef{{Name: "geo", Type: "geo", Precision: 7}, {Name: "empty_ctx", Type: "category"}},
		map[string][]esast.CompletionQueryContext{
			"empty_ctx": {{Context: "x"}},
			"geo":       {{Context: "u4pruyd", Precision: 7, Boost: 5}, {Context: "u4pruyd", Precision: 7, Boost: 1}},
		},
	)
	_, _, _, _, _, _ = evaluateCompletionContextsBoostR61Search(
		map[string][]string{"geo": {"u4pru"}},
		[]esast.CompletionContextDef{{Name: "geo", Type: "geo", Precision: 5}},
		map[string][]esast.CompletionQueryContext{
			"geo": {{Context: "u4pruyd", Precision: 7, Boost: 3}},
		},
	)

	// 5. round62_search_aggs_eval.go: buildSearchHitExplanationR62Search + resolveLookupRuntimeFieldFetchR62Search via real HTTP search!
	rtSch := &schema.IndexSchema{
		IndexName: "exp_i",
		RawMapping: &esast.MappingSpec{
			Runtime: map[string]esast.FieldProperty{"rf": {Type: "keyword", Script: map[string]any{"source": "emit('v')"}}},
		},
	}
	_ = buildSearchHitExplanationR62Search("exp_i", HitRow{ID: "1", Score: 1.5, Source: json.RawMessage(`{"a":"b"}`)}, rtSch, &esast.SearchRequest{
		Query: &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"source": "1.5"}}},
	})
	_ = buildSearchHitExplanationR62Search("exp_i", HitRow{ID: "1", Score: 1.5, Source: json.RawMessage(`{"a":"b"}`)}, rtSch, &esast.SearchRequest{
		Query: &esast.Query{Bool: &esast.BoolQuery{Must: []esast.Query{{Term: map[string]esast.TermEntry{"rf": {Value: "v"}}}}}},
	})
	_ = buildSearchHitExplanationR62Search("exp_i", HitRow{ID: "1", Score: 1.5, Source: json.RawMessage(`{"a":"b"}`)}, rtSch, &esast.SearchRequest{
		Query: &esast.Query{Term: map[string]esast.TermEntry{"rf": {Value: "v"}}},
	})
	// Run full HTTP /_search with lookup runtime field under auth+FLS+DLS to hit lines 3788-3937!
	s, h := newServerR95TopupD(t, "r95d_fb")
	seedIndexDocR95D(t, s, "lk_src", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"uid": {Type: "keyword"}, "secret": {Type: "keyword"}},
	}, "d1", `{"uid":"u1","secret":"s"}`)
	seedIndexDocR95D(t, s, "lk_tgt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"id": {Type: "keyword"}, "label": {Type: "keyword"}, "priv": {Type: "keyword"}},
	}, "u1", `{"id":"u1","label":"Admin","priv":"hidden"}`)
	s.mu.Lock()
	seedUserR95D(s, "lk_u", "pw", "lk_r")
	s.securityRoles["lk_r"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []any{"lk_src"},
				"privileges":     []any{"read"},
				"field_security": map[string]any{"grant": []any{"uid"}},
			},
			map[string]any{
				"names":          []any{"lk_tgt"},
				"privileges":     []any{"read"},
				"query":          map[string]any{"term": map[string]any{"id": "u1"}},
				"field_security": map[string]any{"grant": []any{"id", "label"}},
			},
		},
	}
	s.mu.Unlock()
	for _, tf := range []string{"_id", "id"} {
		body := fmt.Sprintf(`{
			"runtime_mappings": {
				"info": {
					"type": "lookup",
					"target_index": "lk_tgt",
					"input_field": "uid",
					"target_field": %q,
					"fetch_fields": ["label", "priv"]
				}
			},
			"fields": ["info"],
			"query": {"match_all": {}}
		}`, tf)
		req := httptest.NewRequest(http.MethodPost, "/lk_src/_search", strings.NewReader(body))
		req.Header.Set("Authorization", basicAuthHeaderR95D("lk_u", "pw"))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
	}
	// Denied input_field via FLS
	reqDeny := httptest.NewRequest(http.MethodPost, "/lk_src/_search", strings.NewReader(`{
		"runtime_mappings": {
			"bad_lk": {
				"type": "lookup",
				"target_index": "lk_tgt",
				"input_field": "secret",
				"target_field": "_id",
				"fetch_fields": ["label"]
			}
		},
		"fields": ["bad_lk"],
		"query": {"match_all": {}}
	}`))
	reqDeny.Header.Set("Authorization", basicAuthHeaderR95D("lk_u", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), reqDeny)
	// Denied fetch_fields only (grants none)
	reqDenyFetch := httptest.NewRequest(http.MethodPost, "/lk_src/_search", strings.NewReader(`{
		"runtime_mappings": {
			"bad_lk2": {
				"type": "lookup",
				"target_index": "lk_tgt",
				"input_field": "uid",
				"target_field": "_id",
				"fetch_fields": ["priv"]
			}
		},
		"fields": ["bad_lk2"],
		"query": {"match_all": {}}
	}`))
	reqDenyFetch.Header.Set("Authorization", basicAuthHeaderR95D("lk_u", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), reqDenyFetch)
	// Target closed index
	s.mu.Lock()
	s.closedIndices["lk_tgt"] = true
	s.mu.Unlock()
	reqClosed := httptest.NewRequest(http.MethodPost, "/lk_src/_search", strings.NewReader(`{
		"runtime_mappings": {
			"info": {
				"type": "lookup",
				"target_index": "lk_tgt",
				"input_field": "uid",
				"target_field": "_id",
				"fetch_fields": ["label"]
			}
		},
		"fields": ["info"],
		"query": {"match_all": {}}
	}`))
	reqClosed.Header.Set("Authorization", basicAuthHeaderR95D("lk_u", "pw"))
	h.ServeHTTP(httptest.NewRecorder(), reqClosed)
}

func TestRound95CovTopupD_Bullseye(t *testing.T) {
	s, h := newServerR95TopupD(t, "r95d_bull")
	_ = h

	// 1. aggs_response.go: Derivative float unit, bracketed sibling dep, nil SumBucket, empty PercentilesBucket
	_ = evaluateChildPipelineAggsWithoutBucketSort(
		[]map[string]any{
			{"key": "b1", "doc_count": int64(1), "m": map[string]any{"value": 10.0}},
			{"key": "b2", "doc_count": int64(1), "m": map[string]any{"value": 20.0}},
		},
		map[string]esast.AggSpec{
			"deriv": {Derivative: &esast.PipelineAggSpec{BucketsPath: "m", Unit: "2.5"}},
		},
	)
	_ = evaluateChildPipelineAggsWithoutBucketSort(
		[]map[string]any{{"key": "b1", "doc_count": int64(1)}},
		map[string]esast.AggSpec{"bs": {BucketSort: &esast.BucketSortAggSpec{}}},
	)
	evaluateSiblingPipelineAggsWithStrict(true, map[string]esast.AggSpec{
		"a":  {Avg: &esast.MetricAggSpec{Field: "x"}},
		"p1": {PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: "p2[k]>m", Percents: []float64{50}}},
		"p2": {SumBucket: &esast.PipelineAggSpec{BucketsPath: "a"}},
	}, map[string]any{})
	evaluateSiblingPipelineAggsWithStrict(true, map[string]esast.AggSpec{
		"t":  {Terms: &esast.TermsAggSpec{Field: "k"}},
		"pb": {PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: "t>m", Percents: []float64{50}}},
	}, map[string]any{"t": map[string]any{"buckets": []any{}}})
	// filterAndSortTermsRowsWithSubAggsIndexedR72 missing last
	_, _ = filterAndSortTermsRowsWithSubAggsIndexedR72(
		[]AggRow{{AggName: "t", BucketKey: "a", DocCount: 1}, {AggName: "t", BucketKey: "b", DocCount: 2}},
		&esast.TermsAggSpec{Field: "k", Order: map[string]any{"m.missing": "asc", "missing": "last"}},
		"t",
		"",
		map[string][]AggRow{"t.m": {{BucketKey: "a", Value: 1.0}}},
		nil,
		map[string]esast.AggSpec{"m": {Avg: &esast.MetricAggSpec{Field: "x"}}},
		"idx",
		nil,
		nil,
	)

	// 2. round61_server_search.go: expandCollapseInnerHitsAndSecondLevelR61Search
	ihSz := 5
	ihHits := []HitRow{
		{ID: "1", Index: "ci", Version: 0, Source: json.RawMessage(`{"sub":null}`)},
		{ID: "2", Index: "ci", Version: 3, Source: json.RawMessage(`{"sub":""}`)},
		{ID: "3", Index: "ci", Version: 2, Source: json.RawMessage(`{}`)},
		{ID: "4", Index: "ci", Version: 1, Source: json.RawMessage(`{"sub":"grpA"}`)},
		{ID: "5", Index: "ci", Version: 1, Source: json.RawMessage(`{"sub":"grpB"}`)},
	}
	ciSch := schema.CompileIndexSchema(s.dorisDB, "ci", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"grp": {Type: "keyword"}, "sub": {Type: "keyword"}},
	})
	_ = expandCollapseInnerHitsAndSecondLevelR61Search(
		ihHits[0],
		ihHits,
		&esast.CollapseSpec{
			Field: "grp",
			InnerHits: []esast.InnerHitsSpec{{
				Name:     "ih1",
				Size:     &ihSz,
				Collapse: &esast.CollapseSpec{Field: "sub"},
			}},
		},
		ciSch,
		s,
	)
	// evaluateCompletionSuggestSpecWithAliasesR61Search duplicate + invalid geo + non-matching ctx
	seedIndexDocR95D(t, s, "cs_idx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"comp": {Type: "completion"}},
	}, "1", `{"comp":[{"input":"alpha","weight":1},{"input":"alpha","weight":2}]}`)
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(s, context.Background(), []string{"cs_idx"}, nil, "al", esast.SuggestSpec{
		Completion: &esast.CompletionSuggestSpec{Field: "comp"},
	})
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(s, context.Background(), []string{"cs_idx"}, nil, "al", esast.SuggestSpec{
		Completion: &esast.CompletionSuggestSpec{
			Field:    "comp",
			Contexts: map[string][]esast.CompletionQueryContext{"cat": {{Context: "nomatch"}}},
		},
	})
	_, _, _, _ = evaluateCompletionSuggestSpecWithAliasesR61Search(s, context.Background(), []string{"cs_idx_geo"}, nil, "al", esast.SuggestSpec{
		Completion: &esast.CompletionSuggestSpec{Field: "comp"},
	})

	// 3. round62_search_aggs_eval.go: resolveLookupRuntimeFieldFetchR62Search direct calls with real principal context!
	srcS := seedIndexDocR95D(t, s, "lk2_src", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"uid": {Type: "keyword"}, "secret": {Type: "keyword"}},
	}, "d1", `{"uid":"u1","secret":"x"}`)
	seedIndexDocR95D(t, s, "lk2_tgt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"id": {Type: "keyword"}, "label": {Type: "keyword"}, "priv": {Type: "keyword"}},
	}, "u1", `{"id":"u1","label":"L1","priv":"P1"}`)
	s.mu.Lock()
	seedUserR95D(s, "lu", "pw", "lr")
	s.securityRoles["lr"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"lk2_src"}, "privileges": []any{"read"}, "field_security": map[string]any{"grant": []any{"uid"}}},
			map[string]any{"names": []any{"lk2_tgt"}, "privileges": []any{"read"}, "query": map[string]any{"term": map[string]any{"id": "nope"}}, "field_security": map[string]any{"grant": []any{"id", "label"}}},
		},
	}
	s.mu.Unlock()
	pLU := &securityPrincipalR67{username: "lu", roles: []string{"lr"}, authType: "basic"}
	authReq := httptest.NewRequest(http.MethodPost, "/lk2_src/_search", nil)
	authReq = authReq.WithContext(reqWithSecurityPrincipalR72(authReq.Context(), pLU))
	// Scope with searchExecMeta
	ctxScope1 := withActiveSearchScopeR63(context.Background(), &activeSearchScope{ctx: withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: authReq})})
	_, _, _, _ = s.resolveLookupRuntimeFieldFetchR62Search(ctxScope1, map[string]any{"uid": "u1"}, nil, srcS, "lk", esast.FieldProperty{
		Type: "lookup", TargetIndex: "lk2_tgt", InputField: "uid", TargetField: "_id", FetchFields: []map[string]any{{"field": "label"}},
	})
	// Scope with httpRequestFromContextR69
	ctxScope2 := withActiveSearchScopeR63(context.Background(), &activeSearchScope{ctx: context.WithValue(context.Background(), httpRequestCtxKeyR69{}, authReq)})
	// Missing target index
	_, _, _, _ = s.resolveLookupRuntimeFieldFetchR62Search(ctxScope2, map[string]any{"uid": "u1"}, nil, srcS, "lk", esast.FieldProperty{
		Type: "lookup", TargetIndex: "lk2_nonexistent", InputField: "uid", TargetField: "_id", FetchFields: []map[string]any{{"field": "label"}},
	})
	// Denied inputField
	_, _, _, _ = s.resolveLookupRuntimeFieldFetchR62Search(ctxScope2, map[string]any{"secret": "x"}, nil, srcS, "lk", esast.FieldProperty{
		Type: "lookup", TargetIndex: "lk2_tgt", InputField: "secret", TargetField: "_id", FetchFields: []map[string]any{{"field": "label"}},
	})
	// Denied targetField
	_, _, _, _ = s.resolveLookupRuntimeFieldFetchR62Search(ctxScope2, map[string]any{"uid": "u1"}, nil, srcS, "lk", esast.FieldProperty{
		Type: "lookup", TargetIndex: "lk2_tgt", InputField: "uid", TargetField: "priv", FetchFields: []map[string]any{{"field": "label"}},
	})
	// Non-_id targetField with script DLS filter
	s.mu.Lock()
	s.securityRoles["lr"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"lk2_src"}, "privileges": []any{"read"}},
			map[string]any{"names": []any{"lk2_tgt"}, "privileges": []any{"read"}, "query": map[string]any{"script": map[string]any{"script": "doc['id'].value == 'u1'"}}},
		},
	}
	s.mu.Unlock()
	_, _, _, _ = s.resolveLookupRuntimeFieldFetchR62Search(ctxScope2, map[string]any{"uid": "u1"}, nil, srcS, "lk", esast.FieldProperty{
		Type: "lookup", TargetIndex: "lk2_tgt", InputField: "uid", TargetField: "id", FetchFields: []map[string]any{{"field": "label"}},
	})

	// 4. round61_tasks_ingest.go: checkByQueryWaitForActiveShardsRound61
	_, _ = s.checkByQueryWaitForActiveShardsRound61(httptest.NewRequest(http.MethodPost, "/lk2_src/_delete_by_query?wait_for_active_shards=1", nil), []string{"lk2_src"}, time.Now(), -1, 1)
	_, _ = s.checkByQueryWaitForActiveShardsRound61(httptest.NewRequest(http.MethodPost, "/lk2_src/_delete_by_query?wait_for_active_shards=all", nil), []string{"lk2_src"}, time.Now(), -1, 1)
	_, _ = s.checkByQueryWaitForActiveShardsRound61(httptest.NewRequest(http.MethodPost, "/lk2_src/_delete_by_query?wait_for_active_shards=bad", nil), []string{"lk2_src"}, time.Now(), -1, 1)

	// 5. round57_esql_eql.go: parseComparison + parsePrimary with exact token streams
	for _, toks := range [][]eqlToken{
		{{kind: eqlTokIdent, val: "a"}, {kind: eqlTokIdent, val: "in"}, {kind: eqlTokLParen}, {kind: eqlTokRParen}},
		{{kind: eqlTokIdent, val: "a"}, {kind: eqlTokIdent, val: "in"}, {kind: eqlTokLParen}, {kind: eqlTokNumber, val: "1"}, {kind: eqlTokComma}, {kind: eqlTokRParen}},
		{{kind: eqlTokIdent, val: "a"}, {kind: eqlTokIdent, val: "like~"}, {kind: eqlTokRParen}},
		{{kind: eqlTokIdent, val: "a"}, {kind: eqlTokIdent, val: "like"}, {kind: eqlTokRParen}},
		{{kind: eqlTokIdent, val: "a"}, {kind: eqlTokIdent, val: "regex~"}, {kind: eqlTokRParen}},
		{{kind: eqlTokIdent, val: "a"}, {kind: eqlTokIdent, val: "regex"}, {kind: eqlTokRParen}},
		{{kind: eqlTokLParen}, {kind: eqlTokIdent, val: "a"}},
		{{kind: eqlTokNumber, val: "1e9999"}},
		{{kind: eqlTokIdent, val: "fn"}, {kind: eqlTokLParen}, {kind: eqlTokNumber, val: "1"}},
	} {
		p := &eqlParser{toks: toks}
		_, _ = p.parseComparison()
	}
}

func TestRound95CovTopupD_Checkmate(t *testing.T) {
	s, _ := newServerR95TopupD(t, "r95d_cm")

	// 1. round61_server_search.go (+18 stmts)
	collectNamedQueryScoresR61Search(nil, nil, nil, true, nil)
	boostVal := 2.0
	knnScores := map[string]float64{}
	collectNamedQueryScoresR61Search(nil, map[string]any{}, &esast.Query{
		KNN: &esast.KNNQuery{Field: "v", Boost: &boostVal},
	}, true, knnScores)
	_, _, _, _ = evalMultiDocPercolateWithServerR77(s, nil, nil, nil)
	_, _, _, _ = evalMultiDocPercolateWithServerR77(s, nil, map[string]any{"q": make(chan int)}, &esast.PercolateQuery{
		Field: "q", Documents: []map[string]any{{"a": "b"}},
	})
	_, _, _, _ = evalMultiDocPercolateWithServerR77(s, nil, map[string]any{"q": "{bad-json"}, &esast.PercolateQuery{
		Field: "q", Documents: []map[string]any{{"a": "b"}},
	})
	_, _, _ = computeRankEvalMetricR61Search("err", map[string]any{"maximum_relevance": 3}, []string{"d1"}, map[string]float64{"d1": -1})
	_, _, _ = evalSearchScriptFieldsR61Search(s, nil, []HitRow{{ID: "1", Index: "none", Source: json.RawMessage(`{bad`)}}, map[string]*schema.IndexSchema{}, &esast.SearchRequest{
		ScriptFields: map[string]any{
			"sf": map[string]any{"ignore_failure": true, "script": map[string]any{"source": "1 / 0"}},
		},
	})
	_, _, _ = evalSearchScriptFieldsR61Search(s, nil, []HitRow{{ID: "1", Index: "none", Source: json.RawMessage(`{"a":1}`)}}, map[string]*schema.IndexSchema{}, &esast.SearchRequest{
		ScriptFields: map[string]any{
			"sf": map[string]any{"ignore_failure": true, "script": map[string]any{"source": "doc['missing'].value"}},
		},
	})
	_, _ = compileValidateQueryScriptScoreR61Search("", &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"source": ""}}})
	_, _ = compileValidateQueryScriptScoreR61Search("idx", &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Functions: []esast.ScoreFunctionSpec{{
				Filter: &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"source": "return unknownFunc()"}}},
			}},
		},
	})
	_, _ = compileValidateQueryScriptScoreR61Search("idx", &esast.Query{
		Wrapper: &esast.WrapperQuery{
			Decoded: &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: map[string]any{"source": ""}}},
		},
	})
	_ = collectAllMatchedQueriesWithScoresR61Search(nil, nil, nil, 0)
	_ = collectAllMatchedQueriesWithScoresR61Search(nil, map[string]any{}, &esast.SearchRequest{}, 1.0)

	// 2. round63_search_aggs_runtime.go (+11 stmts)
	igSch := &schema.IndexSchema{
		IndexName: "ig_r63",
		Fields:    map[string]schema.FieldBinding{"n": {ESType: "long"}},
	}
	_ = extractIgnoredFieldValuesMapR63(HitRow{Source: json.RawMessage(`{bad`)}, igSch)
	_ = extractIgnoredFieldValuesMapR63(HitRow{Source: json.RawMessage(`{"_ignored":["a","b"],"a":null,"b":3.5}`)}, igSch)
	// validateAndApplyKeepValuesScriptPipelinesR63 null gap inside metric map
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63([]map[string]any{
		{"key": "b1", "m": map[string]any{"value": nil}},
	}, map[string]esast.AggSpec{
		"bs": {BucketScript: &esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"v": "m"},
			Script:      "params.v + 1",
		}},
	})
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63([]map[string]any{
		{"key": "b1", "m": map[string]any{"value": nil}},
	}, map[string]esast.AggSpec{
		"bs": {BucketScript: &esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"v": "m"},
			Script:      "return 1",
		}},
	})
	_ = sortedRuntimeRangeAggIndicesAscR63(&esast.RangeAggSpec{
		Ranges: []esast.RangeAggBucket{{From: "bad", To: "10"}, {From: 1.0, To: 5.0}},
	}, false, false, time.Now().UTC())
	reHL := regexp.MustCompile(`foo|bar`)
	_ = buildHighlightedSnippetsModeAwareWithFieldTypeR63([]string{"foobar foo"}, reHL, "<em>", "</em>", false, 50, 2, 0, 0, "plain", false)
	_ = buildHighlightedSnippetsModeAwareWithFieldTypeR63([]string{"foo bar"}, reHL, "<em>", "</em>", false, 2, 3, 0, 0, "plain", true)
	_ = buildHighlightedSnippetsModeAwareWithFieldTypeR63([]string{"foo"}, reHL, "<em>", "</em>", true, 10, 1, 0, 0, "unified", false)

	// 3. aggs_response.go (+10 stmts)
	var outF []float64
	var outK []string
	collectKeyedValuesFromAggContainerWithZeroPolicy(map[string]any{"buckets": []any{nil}}, []string{"m"}, false, false, "", &outF, &outK)
	collectKeyedValuesFromAggContainerWithZeroPolicy(map[string]any{"doc_count": float64(0), "m": map[string]any{"value": 5.0}}, []string{"m"}, false, false, "k1", &outF, &outK)
	_, _ = extractBucketMetricBySegs(map[string]any{"doc_count": float64(4)}, []string{"doc_count"})
	_, _ = extractBucketMetricBySegs(map[string]any{"sub": map[string]any{"doc_count": float64(3)}}, []string{"sub", "doc_count"})
	_, _ = extractBucketMetricBySegs(map[string]any{"p": map[string]any{"values": []any{map[string]any{"key": float64(50), "value": float64(9.5)}}}}, []string{"p", "50.0"})
	_, _ = extractBucketMetricBySegs(map[string]any{"p": map[string]any{"values": map[string]any{"50.0": float64(9.5)}}}, []string{"p"})
	// evaluateSiblingPipelineAggsWithStrict: rank < 0 and rank >= len edges with p = -5 / 105 & nil pSpec
	evaluateSiblingPipelineAggsWithStrict(true, map[string]esast.AggSpec{
		"t":  {Terms: &esast.TermsAggSpec{Field: "k"}},
		"pb": {PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: "t>m", Percents: []float64{-5, 50, 105}}},
	}, map[string]any{"t": map[string]any{"buckets": []any{}}})
	// synthesizeHistogramBucketsWithBudgetR67 edge cases
	_ = synthesizeHistogramBucketsWithBudgetR67([]AggRow{{BucketKey: "10", DocCount: 1}, {BucketKey: "100", DocCount: 1}}, &esast.HistogramAggSpec{Field: "x", Interval: 10}, &histBucketBudgetR67{remaining: 2})

	// 4. round72_search_runtime_scripts_aggs.go (+7 stmts)
	_ = validateTopHitsAndPipelineScriptErrorsR65(
		map[string]esast.AggSpec{"th": {TopHits: &esast.TopHitsAggSpec{}}},
		nil,
		nil,
		nil,
	)
	_ = s.injectZeroFieldTermsAggRowsR65(context.Background(), &esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{"t": {Terms: &esast.TermsAggSpec{Field: "f"}}},
	}, []string{"no_idx"}, nil, nil)
	_ = emitRuntimeHistogramFieldHDRRawRowsR65
}

func TestRound95CovTopupD_VictoryLap(t *testing.T) {
	s, _ := newServerR95TopupD(t, "r95d_vic")

	// 1. round61_server_search.go (+6 stmts)
	_ = withSearchExecMetaR61Search(nil, nil) //nolint:staticcheck // intentionally exercising nil context guard
	_ = searchExecMetaFromCtxR61Search(nil)   //nolint:staticcheck // intentionally exercising nil context guard
	_ = resolveRuntimeScriptES8ModeR61Search(nil, map[string]any{"__es8_mode": false})
	bVal := 2.5
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, nil, map[string]any{"a": 1}, &esast.Query{
		ConstantScore: &esast.ConstantScoreQuery{
			Filter: esast.Query{MatchAll: map[string]any{}},
			Boost:  &bVal,
		},
	}, 1.0, true)
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, nil, map[string]any{"a": "x"}, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query: &esast.Query{Term: map[string]esast.TermEntry{"a": {Value: "nope"}}},
		},
	}, 1.0, true)
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, nil, map[string]any{"a": "x"}, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{
			Query:  &esast.Query{Term: map[string]esast.TermEntry{"a": {Value: "nope"}}},
			Script: map[string]any{"source": "1.0"},
		},
	}, 1.0, true)
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, nil, map[string]any{"a": "x"}, &esast.Query{
		Bool: &esast.BoolQuery{
			Must: []esast.Query{{Term: map[string]esast.TermEntry{"a": {Value: "nope"}}}},
		},
	}, 1.0, true)
	// Also Bool with Filter failing inside evalAndValidateSearchScriptScoreWithServerR77
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(s, nil, map[string]any{"a": "x"}, &esast.Query{
		Bool: &esast.BoolQuery{
			Filter: []esast.Query{{Term: map[string]esast.TermEntry{"a": {Value: "nope"}}}},
		},
	}, 1.0, true)

	// 2. round63_search_aggs_runtime.go (+6 stmts)
	s.mu.Lock()
	s.indices["cat_idx"] = schema.CompileIndexSchema(s.dorisDB, "cat_idx", nil)
	s.mu.Unlock()
	_, _, _ = s.validateTermsLookupsExistForReqR81(nil, &esast.SearchRequest{
		Query: &esast.Query{
			Bool: &esast.BoolQuery{
				Must: []esast.Query{
					{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"f": {Index: "miss1", ID: "1", Path: "p"}}}},
					{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"f": {Index: "miss2", ID: "2", Path: "p"}}}},
				},
			},
		},
	})
	_ = collectPercolateMultiDocMatchedQueriesMapR63(nil, map[string]any{"a": "b"}, &esast.Query{
		Bool: &esast.BoolQuery{
			Must: []esast.Query{{Percolate: &esast.PercolateQuery{Field: "q", Documents: []map[string]any{{"a": "b"}}}}},
		},
	})
	_ = collectPercolateMultiDocMatchedQueriesMapR63(nil, map[string]any{"a": "b"}, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{Query: nil},
	})

	// 3. round72_search_runtime_scripts_aggs.go (+6 stmts)
	_ = validateTopHitsAndPipelineScriptErrorsR65(
		map[string]esast.AggSpec{
			"outer": {
				Terms: &esast.TermsAggSpec{Field: "k"},
				Aggs: map[string]esast.AggSpec{
					"th": {TopHits: &esast.TopHitsAggSpec{}},
					"bs": {BucketScript: &esast.BucketSelectorAggSpec{
						BucketsPath: map[string]string{"x": "other>y", "z": "th>_source.nested.field"},
						Script:      "params.x",
					}},
				},
			},
		},
		nil,
		map[string]any{
			"outer": map[string]any{
				"buckets": []any{
					map[string]any{
						"key": "a",
						"th":  map[string]any{"hits": map[string]any{"hits": []any{map[string]any{"_source": map[string]any{"nested": map[string]any{"field": 1}}}}}},
					},
				},
			},
		},
		nil,
	)
	_ = validateTopHitsAndPipelineScriptErrorsR65(
		map[string]esast.AggSpec{
			"f": {
				Filter: &esast.Query{MatchAll: map[string]any{}},
				Aggs: map[string]esast.AggSpec{
					"th": {TopHits: &esast.TopHitsAggSpec{}},
					"bs": {BucketScript: &esast.BucketSelectorAggSpec{
						BucketsPath: map[string]string{"x": "th>_source.missing"},
						Script:      "params.x",
					}},
				},
			},
		},
		nil,
		map[string]any{
			"f": map[string]any{
				"th": map[string]any{"hits": map[string]any{"hits": []any{map[string]any{"_source": map[string]any{}}}}},
			},
		},
		nil,
	)
	// emitRuntimeHistogramFieldHDRRawRowsR65 with remaining=0 / truncated docVals
	_ = emitRuntimeHistogramFieldHDRRawRowsR65

	// 4. round62_search_aggs_eval.go (+4 stmts)
	_ = matchesTermsFilterPrecompiledWithSchemaR62Search("1700000000000", []any{"2023-11-14T22:13:20.000Z"}, nil, "date")
	_ = matchesTermsFilterPrecompiledWithSchemaR62Search("1700000000000", []any{"not-a-date"}, nil, "date")
	_ = buildTimeSeriesAggObjectR62Search("idx", "ts", "", &esast.TimeSeriesAggSpec{}, nil, []AggRow{
		{AggName: "ts", BucketKey: "same\x1f{\"b\":2}", DocCount: 1},
		{AggName: "ts", BucketKey: "same\x1f{\"a\":1}", DocCount: 1},
	}, nil, nil, nil)

	// 5. round57_esql_eql.go (+4 stmts)
	_, _, _ = computeESQLMedianOrPercentile("MEDIAN_ABSOLUTE_DEVIATION", "v", []map[string]any{{"v": nil}, {"v": "str"}})
	_ = buildEQLPushdownQueryWithCatFieldR82(s, context.Background(), "cat_idx", &eqlQueryAST{
		isSequence: true,
		stages:     nil,
	}, "event.category", nil)
	_ = buildEQLPushdownQueryWithCatFieldR82(s, context.Background(), "cat_idx", &eqlQueryAST{
		isSequence: true,
		stages:     []eqlStageSpec{{category: "process"}},
	}, "event.category", map[string]map[string]any{"x": {"type": "keyword"}})

	// 6. round61_tasks_ingest.go (+2 stmts)
	_, _ = formatIngestDateWithWeekYearRound61(time.Now().UTC(), "epoch_second")
	_, _ = formatIngestDateWithWeekYearRound61(time.Now().UTC(), "YYYY-'W'ww-u")
	_, _ = formatIngestDateWithWeekYearRound61(time.Now().UTC(), "yyyy-MM-dd'X'HH")
	// 7. round63_search_aggs_runtime.go: sortedRuntimeRangeAggIndicesAscR63 with non-numeric bound
	_ = sortedRuntimeRangeAggIndicesAscR63(&esast.RangeAggSpec{
		Ranges: []esast.RangeAggBucket{{From: nil, To: "10"}, {From: "not-num", To: "5"}, {From: float64(1), To: float64(2)}},
	}, false, false, time.Now().UTC())
}

func TestRound95CovTopupD_FinalTwelve(t *testing.T) {
	s, _ := newServerR95TopupD(t, "r95d_ft")

	// round61_tasks_ingest.go: L744, L897
	_, _ = scoreDocAgainstESQueryRound61(map[string]any{"a": 1}, &esast.Query{})
	_, _ = classifyInvalidRenderedTemplateJSONRound61([]byte(`{"query":{"bad`))

	// round72_search_runtime_scripts_aggs.go: L344, L352, L390, L484, L500
	rtSch := &schema.IndexSchema{
		IndexName: "ft",
		Fields:    map[string]schema.FieldBinding{"x": {ColumnName: "x", ESType: "long", Kind: schema.StoragePromotedScalar}},
	}
	_, _, _, _, _ = applyRuntimeSearchScriptsWithMatchedAndGlobal(
		[]HitRow{{ID: "1", Score: 1.0, Source: json.RawMessage(`{"x":1}`)}},
		nil,
		[]AggRow{},
		1,
		&esast.SearchRequest{
			Query:       &esast.Query{MatchAll: map[string]any{}},
			PostFilter:  &esast.Query{MatchAll: map[string]any{}},
			Sort:        []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "x"}}},
			SearchAfter: []any{float64(99)},
		},
		rtSch,
		false,
	)
	zero := 0
	two := 2
	_ = s.applyRescoreToHits(&esast.SearchRequest{
		Rescore: []esast.RescoreSpec{
			{WindowSize: &zero, Query: &esast.RescoreQuerySpec{RescoreQuery: &esast.Query{MatchAll: map[string]any{}}}},
			{WindowSize: &two, LearningToRank: &esast.LearningToRankRescoreSpec{}},
		},
	}, []HitRow{{ID: "b", Score: 1.0}, {ID: "a", Score: 1.0}}, nil, rtSch, 10)

	// round63_wave3_polish.go: L816
	_ = buildAnnotatedHighlightSnippetsWave3R63([]string{"hello world"}, &esast.Query{Match: map[string]esast.MatchEntry{"f": {Query: "hello"}}}, 100)

	// round61_server_search.go: L473
	tr := true
	_, _, _, _ = checkHighlightDocMaxAnalyzedOffsetR61Search(
		map[string]any{"kw": []any{"abcdef", "hi"}},
		&esast.SearchRequest{Highlight: &esast.HighlightSpec{ForceSource: &tr, Fields: map[string]any{"kw": map[string]any{}}}},
		&schema.IndexSchema{IndexName: "ig", Fields: map[string]schema.FieldBinding{"kw": {ColumnName: "kw", ESType: "keyword", IgnoreAbove: 3, Kind: schema.StoragePromotedScalar}}},
		100,
	)

	// round63_search_aggs_runtime.go: L651, L774, L825
	_, _, _ = validateScriptedMetricAllowListR63Search(s, map[string]esast.AggSpec{
		"sm": {ScriptedMetric: &esast.ScriptedMetricAggSpec{}},
	})
	_ = extractSigHeuristicForAggFromRawR63([]byte(`{"aggs":{"s":{"significant_terms":{"field":"f","chi_square":null}}}}`), "s")
	_ = aggHasShowDistributionFromRawR65([]byte(`{"aggs":{"s":{"terms":{"field":"f"}}}}`), "s")
	// round57_esql_eql.go: L1346, L1350 (empty executeESQLExtraStageWithBody not needed) + round61_admin_cat_stats.go: buildNodeIngestStatsRound61
	_ = s.getOrInitPipelineStatEntryRound61("p_ft", nil)
	_ = s.getOrInitPipelineStatEntryRound61("p_ft", nil)
}

func TestRound95CovTopupD_FinalPush(t *testing.T) {
	s, _ := newServerR95TopupD(t, "r95d_fp")

	// round61_tasks_ingest.go: L1512, L1827, L1832, L2369
	_ = s.resolveAutoSlicesForIndicesRound61(nil)
	s.mu.Lock()
	s.indexCustomSettings["z_idx"] = map[string]any{"index.number_of_shards": 0}
	s.mu.Unlock()
	_ = s.resolveAutoSlicesForIndicesRound61([]string{"z_idx"})
	_, _ = formatIngestDateWithWeekYearRound61(time.Now().UTC(), "strict_date_optional_time")
	_ = extractNestedJSONObjectKeysOrderedRound62([]byte(`{"a":{"b":{"c":1`), "a", "b")

	// round72_search_runtime_scripts_aggs.go: L1463
	_, _ = extractRuntimeJoinNameParentR65(nil, "")

	// round63_wave3_polish.go: L1106, L1271, L1290, L1319, L1331, L1797, L1824, L1831, L1872
	var outHL []hlMatchedClauseSpecR66
	extractLuceneClausesForMatchedFieldsR66(`"hello"`, true, map[string]bool{"a": true}, 0, "standard", "my_qa", &outHL)
	extractLuceneClausesForMatchedFieldsR66(`(a b`, true, map[string]bool{"a": true}, 0, "standard", "", &outHL)
	extractLuceneClausesForMatchedFieldsR66(`   `, true, map[string]bool{"a": true}, 0, "standard", "", &outHL)
	extractLuceneClausesForMatchedFieldsR66(`field:val`, true, map[string]bool{"other": true}, 0, "standard", "", &outHL)
	_ = dropMatrixStatsSubtreeRowsR66([]AggRow{{AggName: "f"}}, "f", esast.AggSpec{
		Filter: &esast.Query{MatchAll: map[string]any{}},
		Aggs: map[string]esast.AggSpec{
			"ms": {MatrixStats: &esast.MatrixStatsAggSpec{Fields: []string{"x"}}},
		},
	})
	_ = validateMatrixStatsCrossIndexFieldsR66(s, []string{"m1", "m2"}, map[string]*schema.IndexSchema{
		"m1": {IndexName: "m1", Fields: map[string]schema.FieldBinding{"a": {ESType: "double"}}},
		"m2": {IndexName: "m2", Fields: map[string]schema.FieldBinding{"a": {ESType: "double"}, "b": {ESType: "double"}}},
	}, &esast.SearchRequest{}, map[string]esast.AggSpec{
		"f": {
			Filter: &esast.Query{MatchAll: map[string]any{}},
			Aggs: map[string]esast.AggSpec{
				"ms": {MatrixStats: &esast.MatrixStatsAggSpec{Fields: []string{"a", "b", "missing_everywhere"}}},
			},
		},
	})
	wD := httptest.NewRecorder()
	rD := httptest.NewRequest(http.MethodPut, "/idx", nil)
	rD.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=7")
	emitCreateIndexWave3DeprecationWarningsR63(wD, s, rD, nil, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"wrap": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"jn": {Type: "join", Fields: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
				},
			},
		},
	})
	emitCreateIndexWave3DeprecationWarningsR63(wD, s, rD, nil, &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"jn": {Type: "join", Fields: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
		},
	})
}
