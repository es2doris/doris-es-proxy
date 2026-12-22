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
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func buildMinimalZipBytesR82Extra(t *testing.T, entries [][2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		name, content := entry[0], entry[1]
		fw, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := fw.Write([]byte(content)); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func buildMinimalOLE2WithMiniStreamR82Extra() []byte {
	const secSize = 512
	// Sectors: 0=FAT, 1=Directory, 2=MiniFAT, 3=MiniStream (contains 64-byte stream "test")
	raw := make([]byte, secSize*(1+4))
	copy(raw[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	// Header: sector shift=9 (512), mini shift=6 (64)
	binary.LittleEndian.PutUint16(raw[30:32], 9)
	binary.LittleEndian.PutUint16(raw[32:34], 6)
	binary.LittleEndian.PutUint32(raw[48:52], 1)    // firstDirSec
	binary.LittleEndian.PutUint32(raw[56:60], 4096) // miniCutoff
	binary.LittleEndian.PutUint32(raw[60:64], 2)    // firstMiniFATSec
	// Fill DIFAT with free/end-of-chain sentinel, then set entry 0 = sector 0
	for i := 0; i < 109; i++ {
		binary.LittleEndian.PutUint32(raw[76+i*4:80+i*4], 0xFFFFFFFF)
	}
	binary.LittleEndian.PutUint32(raw[76:80], 0)

	// Sector 0 (offset 512): FAT
	fatOff := secSize
	for i := 0; i < secSize/4; i++ {
		binary.LittleEndian.PutUint32(raw[fatOff+i*4:fatOff+i*4+4], 0xFFFFFFFE)
	}
	// Sectors 0,1,2,3 are all single-sector chains (ENDOFCHAIN = 0xFFFFFFFE).

	// Sector 1 (offset 1024): Directory (two 128-byte entries: Root Entry + "MiniDoc")
	dirOff := secSize * 2
	rootName := "Root Entry"
	for i, r := range rootName {
		binary.LittleEndian.PutUint16(raw[dirOff+i*2:dirOff+i*2+2], uint16(r))
	}
	binary.LittleEndian.PutUint16(raw[dirOff+64:dirOff+66], uint16((len(rootName)+1)*2))
	raw[dirOff+66] = 5                                            // Root storage
	binary.LittleEndian.PutUint32(raw[dirOff+116:dirOff+120], 3)  // rootStart = sec 3
	binary.LittleEndian.PutUint32(raw[dirOff+120:dirOff+124], 64) // rootSize = 64 bytes

	entOff := dirOff + 128
	entName := "WordDocument"
	for i, r := range entName {
		binary.LittleEndian.PutUint16(raw[entOff+i*2:entOff+i*2+2], uint16(r))
	}
	binary.LittleEndian.PutUint16(raw[entOff+64:entOff+66], uint16((len(entName)+1)*2))
	raw[entOff+66] = 2                                            // Stream object
	binary.LittleEndian.PutUint32(raw[entOff+116:entOff+120], 0)  // mini start = 0
	binary.LittleEndian.PutUint32(raw[entOff+120:entOff+124], 11) // stream size = 11

	// Sector 2 (offset 1536): MiniFAT
	mfOff := secSize * 3
	for i := 0; i < secSize/4; i++ {
		binary.LittleEndian.PutUint32(raw[mfOff+i*4:mfOff+i*4+4], 0xFFFFFFFE)
	}

	// Sector 3 (offset 2048): MiniStream data
	msOff := secSize * 4
	copy(raw[msOff:], "hello mini!")
	return raw
}

func TestRound82Cov_Extra_ModulesIngestHelpers(t *testing.T) {
	t.Parallel()

	// storedPercolatorQueryHasNamesRound63
	if storedPercolatorQueryHasNamesRound63(nil, "query") {
		t.Fatalf("expected false for nil docMap")
	}
	if storedPercolatorQueryHasNamesRound63(map[string]any{"query": map[string]any{"match_all": map[string]any{}}}, "") {
		t.Fatalf("expected false for unnamed match_all")
	}

	// collectMatchedNamedRawQueriesRound63
	gotNamed := collectMatchedNamedRawQueriesRound63("not-a-map", map[string]any{}, func(any, map[string]any) bool { return true })
	if len(gotNamed) != 0 {
		t.Fatalf("expected empty for non-map query, got %v", gotNamed)
	}
	gotNamed = collectMatchedNamedRawQueriesRound63(map[string]any{"match_all": map[string]any{}}, map[string]any{}, func(any, map[string]any) bool { return false })
	if len(gotNamed) != 0 {
		t.Fatalf("expected empty when evalFn returns false, got %v", gotNamed)
	}
	gotNamed = collectMatchedNamedRawQueriesRound63(map[string]any{"bad": "scalar"}, map[string]any{}, func(any, map[string]any) bool { return true })
	if len(gotNamed) != 0 {
		t.Fatalf("expected empty for non-map query body, got %v", gotNamed)
	}

	// decodeBase64FlexibleRound63
	encoded := base64.RawURLEncoding.EncodeToString([]byte("hello world"))
	decoded, err := decodeBase64FlexibleRound63(encoded)
	if err != nil || string(decoded) != "hello world" {
		t.Fatalf("decodeBase64FlexibleRound63 failed: %q err=%v", string(decoded), err)
	}

	// readZipFileBoundedRemainingRound63
	var rem int64 = 0
	if _, err := readZipFileBoundedRemainingRound63(nil, &rem); err == nil {
		t.Fatalf("expected error for zero remaining budget")
	}
	rem = 10
	if _, err := readZipFileBoundedRemainingRound63(nil, &rem); err == nil {
		t.Fatalf("expected error for nil zip file")
	}

	// extractOOXMLDocxAttachmentRound63 (pptx & xlsx early-exit branches)
	pptxZip := buildMinimalZipBytesR82Extra(t, [][2]string{
		{"ppt/presentation.xml", `<p:presentation/>`},
		{"word/document.xml", `<w:document><w:body><w:p><w:r><w:t>slide hello</w:t></w:r></w:p></w:body></w:document>`},
		{"docProps/core.xml", `<cp:coreProperties><dc:title>Deck</dc:title></cp:coreProperties>`},
		{"extra.xml", `<x/>`},
	})
	pptxMeta := extractOOXMLDocxAttachmentRound63(pptxZip, 0, false)
	if pptxMeta["content_type"] != "application/vnd.openxmlformats-officedocument.presentationml.presentation" {
		t.Fatalf("unexpected pptx content_type: %v", pptxMeta["content_type"])
	}
	xlsxZip := buildMinimalZipBytesR82Extra(t, [][2]string{
		{"word/document.xml", `<w:document><w:body><w:p><w:r><w:t>sheet</w:t></w:r></w:p></w:body></w:document>`},
		{"xl/workbook.xml", `<workbook/>`},
	})
	xlsxMeta := extractOOXMLDocxAttachmentRound63(xlsxZip, 0, true)
	if xlsxMeta["content_type"] != "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" {
		t.Fatalf("unexpected xlsx content_type: %v", xlsxMeta["content_type"])
	}

	// parseOLE2StreamsRound63 (valid mini-stream + too-short + zero FAT)
	if got := parseOLE2StreamsRound63([]byte("tiny")); len(got) != 0 {
		t.Fatalf("expected empty for tiny OLE2 input")
	}
	streams := parseOLE2StreamsRound63(buildMinimalOLE2WithMiniStreamR82Extra())
	if string(streams["WordDocument"]) != "hello mini!" {
		t.Fatalf("unexpected WordDocument stream: %q", string(streams["WordDocument"]))
	}

	// parseWordClxPieceTableRound63 (ANSI OOB + ANSI ccpText limit + UTF-16)
	clx := make([]byte, 5+16)
	clx[0] = 0x02 // Pcdt
	binary.LittleEndian.PutUint32(clx[1:5], 16)
	// CP0=0, CP1=5
	binary.LittleEndian.PutUint32(clx[5:9], 0)
	binary.LittleEndian.PutUint32(clx[9:13], 5)
	// PCD: fc with ANSI bit set at offset 0 -> byteOff=0
	binary.LittleEndian.PutUint32(clx[13+2:13+6], 0x40000000)
	txt, ok := parseWordClxPieceTableRound63([]byte("hello"), clx, 3)
	if !ok || txt != "hel" {
		t.Fatalf("expected ANSI ccpText-trimmed 'hel', got %q ok=%v", txt, ok)
	}
	// Out-of-bounds ANSI piece
	if txt2, ok2 := parseWordClxPieceTableRound63([]byte("hi"), clx, 0); ok2 || txt2 != "" {
		t.Fatalf("expected empty for OOB ANSI piece, got %q ok=%v", txt2, ok2)
	}
	// Piece table with 2 pieces where ccpText breaks outer loop
	clx2 := make([]byte, 5+28)
	clx2[0] = 0x02
	binary.LittleEndian.PutUint32(clx2[1:5], 28)
	binary.LittleEndian.PutUint32(clx2[5:9], 0)
	binary.LittleEndian.PutUint32(clx2[9:13], 3)
	binary.LittleEndian.PutUint32(clx2[13:17], 6)
	binary.LittleEndian.PutUint32(clx2[17+2:17+6], 0x40000000)
	binary.LittleEndian.PutUint32(clx2[25+2:25+6], 0x40000006)
	if txt3, ok3 := parseWordClxPieceTableRound63([]byte("abcdef"), clx2, 3); !ok3 || txt3 != "abc" {
		t.Fatalf("expected 'abc' breaking on ccpText, got %q ok=%v", txt3, ok3)
	}

	// cleanWordTextRunRound63
	cleaned := cleanWordTextRunRound63("a\rb\x07c\x0Bd\x0Ce\nf\tg\x01h")
	if cleaned != "a\nb\nc\nd\ne\nf\tgh" {
		t.Fatalf("unexpected cleaned word run: %q", cleaned)
	}

	// parseOLE2SummaryInfoRound63 (truncated VT_LPSTR & VT_LPWSTR entries)
	sum := make([]byte, 48+8+16+4)
	binary.LittleEndian.PutUint32(sum[44:48], 48)
	binary.LittleEndian.PutUint32(sum[48+4:48+8], 2) // 2 props
	// prop 0: VT_LPSTR pointing to end with only 4 bytes left
	binary.LittleEndian.PutUint32(sum[56:60], 2)
	binary.LittleEndian.PutUint32(sum[60:64], 24)
	binary.LittleEndian.PutUint16(sum[72:74], 0x001E)
	// prop 1: VT_LPWSTR pointing to end with only 4 bytes left
	binary.LittleEndian.PutUint32(sum[64:68], 3)
	binary.LittleEndian.PutUint32(sum[68:72], 24)
	// call once with LPSTR then overwrite vt with LPWSTR
	outSum := map[string]any{}
	parseOLE2SummaryInfoRound63(sum, outSum, false)
	binary.LittleEndian.PutUint16(sum[72:74], 0x001F)
	parseOLE2SummaryInfoRound63(sum, outSum, false)
	if len(outSum) != 0 {
		t.Fatalf("expected empty outSum for truncated summary properties, got %v", outSum)
	}

	// RecordESQLFeatureUsageR64
	RecordESQLFeatureUsageR64(nil, "FROM logs")
	counters := map[string]int64{}
	RecordESQLFeatureUsageR64(counters, "FROM logs METADATA _id | DISSECT message '%{a}'")
	if counters["dissect"] != 1 || counters["meta"] != 1 {
		t.Fatalf("unexpected esql feature counters: %v", counters)
	}

	// lookupFieldESTypeInSchemaR64
	if lookupFieldESTypeInSchemaR64(nil, "a") != "" || lookupFieldESTypeInSchemaR64(&schema.IndexSchema{}, "") != "" {
		t.Fatalf("expected empty type for nil schema or empty path")
	}
	sch := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"user": {
					Properties: map[string]esast.FieldProperty{
						"name": {
							Type: "text",
							Fields: map[string]esast.FieldProperty{
								"raw": {Type: "keyword"},
							},
						},
					},
				},
			},
		},
	}
	if got := lookupFieldESTypeInSchemaR64(sch, "user.name.raw"); got != "keyword" {
		t.Fatalf("expected keyword, got %q", got)
	}
	if got := lookupFieldESTypeInSchemaR64(sch, "user.name.missing"); got != "" {
		t.Fatalf("expected empty for missing multi-field, got %q", got)
	}

	// parseTermsEnumDLSMinShouldMatchR65
	if _, ok := parseTermsEnumDLSMinShouldMatchR65(int64(-1), 2); ok {
		t.Fatalf("expected false for negative int64")
	}
	if v, ok := parseTermsEnumDLSMinShouldMatchR65(int64(2), 3); !ok || v != 2 {
		t.Fatalf("expected 2,true for int64(2), got %d,%v", v, ok)
	}
	if _, ok := parseTermsEnumDLSMinShouldMatchR65(float64(-1), 2); ok {
		t.Fatalf("expected false for negative float64")
	}
	if _, ok := parseTermsEnumDLSMinShouldMatchR65(math.NaN(), 2); ok {
		t.Fatalf("expected false for NaN float64")
	}
	if _, ok := parseTermsEnumDLSMinShouldMatchR65(1.5, 2); ok {
		t.Fatalf("expected false for fractional float64")
	}
	if _, ok := parseTermsEnumDLSMinShouldMatchR65(json.Number("bad"), 2); ok {
		t.Fatalf("expected false for bad json.Number")
	}
	if _, ok := parseTermsEnumDLSMinShouldMatchR65(true, 2); ok {
		t.Fatalf("expected false for bool default")
	}

	// esqlExprHasBareIdentR64
	if esqlExprHasBareIdentR64(`'status' == 'ok'`, "status") {
		t.Fatalf("expected false when ident only appears inside single quotes")
	}
	if !esqlExprHasBareIdentR64(`status == 'status'`, "status") {
		t.Fatalf("expected true when ident appears outside quotes")
	}
}

func TestRound82Cov_Extra_ModulesIngestServer(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	ctx := context.Background()

	// preResolveMoreLikeThisQueryRound63: empty index/docID and missing index
	q, err := srv.preResolveMoreLikeThisQueryRound63(ctx, nil, &esast.MoreLikeThisQuery{
		Fields: []string{"title"},
		Like:   []any{map[string]any{"_id": "1"}},
	})
	if err != nil || q == nil {
		t.Fatalf("expected non-nil match_none fallback, got q=%v err=%v", q, err)
	}
	_, _ = srv.preResolveMoreLikeThisQueryRound63(ctx, []string{"no_such_idx"}, &esast.MoreLikeThisQuery{
		Fields: []string{"title"},
		Like:   []any{map[string]any{"_index": "no_such_idx", "_id": "1"}},
	})

	// finalizeReroutedDestinationWithPrincipalR71 with pipeline mutating dynamic template + rerouting
	srv.mu.Lock()
	srv.pipelines["r82_reroute_pipe"] = map[string]any{
		"processors": []any{
			map[string]any{
				"set": map[string]any{"field": "extra", "value": "val"},
			},
		},
	}
	srv.indexDefaultPipelines["r82_dest"] = "r82_reroute_pipe"
	srv.mu.Unlock()
	res := &IngestWriteResultRound61{
		TargetIndex: "r82_dest",
		DocID:       "d1",
		Doc:         json.RawMessage(`{"a":1}`),
	}
	st, _, _ := srv.finalizeReroutedDestinationWithPrincipalR71("r82_src", res, nil)
	if st != 0 {
		t.Fatalf("expected status 0 from finalizeReroutedDestinationWithPrincipalR71, got %d", st)
	}
}

func TestRound82Cov_Extra_MemBackendHelpers(t *testing.T) {
	t.Parallel()

	// checkStrictNereidsSQLTypesR63Mem
	if err := checkStrictNereidsSQLTypesR63Mem(`SELECT MY_CONV(a) & 1, 'CONV(a) & 1', CONV(a`); err != nil {
		t.Fatalf("expected nil for non-matching CONV sites, got %v", err)
	}
	if err := checkStrictNereidsSQLTypesR63Mem(`SELECT 1 & CONV(a, 16, 10)`); err == nil {
		t.Fatalf("expected error for `1 & CONV(...)`")
	}
	if err := checkStrictNereidsSQLTypesR63Mem(`SELECT MY_JSON_TYPE(a), 'JSON_TYPE(a)'`); err != nil {
		t.Fatalf("expected nil for quoted/prefixed JSON_TYPE, got %v", err)
	}

	// hasNestedLambdaExprR66Mem
	if hasNestedLambdaExprR66Mem("SELECT ARRAY_MAP(x -> x") {
		t.Fatalf("expected false for unclosed ARRAY_MAP")
	}
	if hasNestedLambdaExprR66Mem("SELECT ARRAY_MAP() -> 1") {
		t.Fatalf("expected false for empty ARRAY_MAP body")
	}

	// findSelectStartBackwardR65Mem
	if got := findSelectStartBackwardR65Mem("(foo UNION ALL bar", len("(foo UNION ALL bar")); got != 1 {
		t.Fatalf("expected 1, got %d", got)
	}
	if got := findSelectStartBackwardR65Mem("foo bar", 7); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}

	// hasMatchInCastCoalesceR65Mem
	if hasMatchInCastCoalesceR65Mem("CAST 1 MATCH(a, 'b')") {
		t.Fatalf("expected false when CAST lacks '('")
	}
	if hasMatchInCastCoalesceR65Mem("CAST(a MATCH(a, 'b')") {
		t.Fatalf("expected false for unclosed CAST paren")
	}
	if hasMatchInCastCoalesceR65Mem("CAST(a AS INT) AND MATCH(b, 'x')") {
		t.Fatalf("expected false when MATCH is outside CAST")
	}

	// hasUnparenthesizedOrderByInUnionAllR65Mem
	if hasUnparenthesizedOrderByInUnionAllR65Mem("SELECT 'UNION ALL' FROM t") {
		t.Fatalf("expected false for quoted UNION ALL")
	}
	if !hasUnparenthesizedOrderByInUnionAllR65Mem("(SELECT a FROM t) ORDER BY a UNION ALL (SELECT a FROM t)") {
		t.Fatalf("expected true for ORDER BY outside parenthesized UNION ALL branch")
	}
	if hasUnparenthesizedOrderByInUnionAllR65Mem("SELECT a FROM t UNION ALL ") {
		t.Fatalf("expected false for empty second branch")
	}

	// skipLeadingWithCTEsForUnionR65Mem
	if got := skipLeadingWithCTEsForUnionR65Mem("WITH a AS (SELECT 1) SELECT * FROM a"); !strings.HasPrefix(got, "SELECT") {
		t.Fatalf("expected SELECT prefix, got %q", got)
	}
	if got := skipLeadingWithCTEsForUnionR65Mem("WITH a AS (SELECT 1), b AS (SELECT 2) SELECT * FROM a"); got == "" {
		t.Fatalf("expected non-empty result for multi-CTE input")
	}
	if got := skipLeadingWithCTEsForUnionR65Mem("WITH a AS (SELECT 1"); got == "" {
		t.Fatalf("expected non-empty fallback")
	}

	// extractStrictNumericCastSitesR65Mem
	sites := extractStrictNumericCastSitesR65Mem("SELECT 'CAST(x AS INT)', CAST(x, CAST(x), CAST(`base_matched`.`_doc` AS INT)")
	if len(sites) != 0 {
		t.Fatalf("expected 0 sites, got %v", sites)
	}

	// checkStrictCastRowsR65Mem
	tbl := map[string]map[string]any{
		"del": {"__DORIS_DELETE_SIGN__": 1, "x": "bad"},
		"ok":  {"x": "10", "arr": nil},
	}
	if err := checkStrictCastRowsR65Mem(tbl, "SELECT x FROM t"); err != nil {
		t.Fatalf("expected nil with no cast sites, got %v", err)
	}
	if err := checkStrictCastRowsR65Mem(tbl, "SELECT ARRAY_MAP(el -> CAST(el AS INT), arr) FROM t"); err != nil {
		t.Fatalf("expected nil for nil arr and tombstone, got %v", err)
	}
	if err := checkStrictCastRowsR65Mem(tbl, "SELECT CAST(x AS INT) FROM t"); err != nil {
		t.Fatalf("expected nil for valid cast skipping tombstone, got %v", err)
	}

	// evalStrictBitwiseOperandInt64R63Mem
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(map[string]any{}, "9223372036854775807"); !ok || v != math.MaxInt64 {
		t.Fatalf("expected MaxInt64, got %d %v", v, ok)
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(map[string]any{}, "1 + 2"); !ok || v != 3 {
		t.Fatalf("expected 3 for arithmetic expr, got %d %v", v, ok)
	}

	// dorisJSONTypeNameR63Mem
	if dorisJSONTypeNameR63Mem(int64(5), true) != "int" {
		t.Fatalf("expected int")
	}
	if dorisJSONTypeNameR63Mem(float64(1.5), true) != "double" {
		t.Fatalf("expected double")
	}
	if dorisJSONTypeNameR63Mem(struct{}{}, true) != "string" {
		t.Fatalf("expected default string")
	}

	// evalTryCastBodyR63Mem
	row := map[string]any{
		"_doc":  `{"j":"42"}`,
		"ints":  []any{int64(1), uint64(2), json.Number("3")},
		"empty": []any{},
		"fstr":  "[1.5, NaN]",
		"bad":   "not-json",
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "'123' AS INT", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil for string literal TRY_CAST")
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "42.5 AS DOUBLE", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil for float literal TRY_CAST")
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "_source AS JSON", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil for _source JSON fallback")
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "bad AS ARRAY<STRING>", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for bad ARRAY<STRING> JSON, got %v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "ints AS ARRAY<DOUBLE>", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil for ARRAY<DOUBLE> int64/uint64")
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "empty AS ARRAY<DOUBLE>", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for empty ARRAY<DOUBLE>, got %v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(row, "bad AS JSON", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("expected nil for bad JSON cast, got %v", got)
	}

	// resolveDorisJSONArgValueR66Mem
	if _, ok := resolveDorisJSONArgValueR66Mem(map[string]any{"p": "$.a", "d": map[string]any{"a": 1}}, "d", "p"); !ok {
		t.Fatalf("expected ok for column pathArg and marshaled map doc")
	}
	if _, ok := resolveDorisJSONArgValueR66Mem(map[string]any{"d": `{"a":1}`}, "d", "missing_p"); ok {
		t.Fatalf("expected false for empty rawPath")
	}

	// hasNullArithmeticOperandMemoR63Mem
	if !hasNullArithmeticOperandMemoR63MemRowR85(map[string]any{}, "UNIX_TIMESTAMP(missing_ts) + 1", map[string]bool{}, 0, newMemExprEvalMemoR85()) {
		t.Fatalf("expected true for missing UNIX_TIMESTAMP operand")
	}

	// hasNullScalarCallOperandMemoR64Mem
	memo := map[string]bool{"sc:ABS(x)": true}
	if !hasNullScalarCallOperandMemoR64MemRowR85(map[string]any{}, "ABS(x)", memo, 0, newMemExprEvalMemoR85()) {
		t.Fatalf("expected memo cache hit")
	}
	if hasNullScalarCallOperandMemoR64MemRowR85(map[string]any{}, "CAST( AS INT)", map[string]bool{}, 0, newMemExprEvalMemoR85()) {
		t.Fatalf("expected false for empty CAST inner")
	}
	if !hasNullScalarCallOperandMemoR64MemRowR85(map[string]any{}, "DAYS_ADD('2024-01-01', missing_col)", map[string]bool{}, 0, newMemExprEvalMemoR85()) {
		t.Fatalf("expected true for bare nil col arg in DAYS_ADD")
	}

	// luceneSmallFloatLengthR63Mem
	if luceneSmallFloatLengthR63Mem(0) != 0 {
		t.Fatalf("expected 0 for length 0")
	}
	if luceneSmallFloatLengthR63Mem(42) != 42 {
		t.Fatalf("expected 42 for small msb<=4")
	}
	if luceneSmallFloatLengthR63Mem(math.MaxInt32+1) <= 0 {
		t.Fatalf("expected clamped positive value for overflow length")
	}

	// recordDDLStringColumnsR63Mem
	recordDDLStringColumnsR63Mem(nil, "CREATE TABLE t (a VARCHAR)")
	cols := map[string]map[string]bool{}
	recordDDLStringColumnsR63Mem(cols, "SELECT * FROM t")
	if len(cols) != 0 {
		t.Fatalf("expected empty cols for SELECT DDL")
	}
	recordDDLStringColumnsR63Mem(cols, "CREATE TABLE `es_db`.`t` (`_doc` STRING, `name` STRING)")
	if cols["t"]["_doc"] || !cols["t"]["name"] {
		t.Fatalf("unexpected recorded string cols: %v", cols)
	}
}

func TestRound82Cov_Extra_SearchFetchHelpers(t *testing.T) {
	t.Parallel()

	// validateSingleKNNClauseR61Search
	nan := math.NaN()
	neg := -1.0
	pos := 1.0
	if st, _, _ := validateSingleKNNClauseR61Search(&esast.KNNQuery{Field: "v", QueryVector: []float64{1}, K: 1, NumCandidates: 2, MinScore: &nan}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for NaN min_score, got %d", st)
	}
	if st, _, _ := validateSingleKNNClauseR61Search(&esast.KNNQuery{Field: "v", QueryVector: []float64{1}, K: 1, NumCandidates: 2, MaxDistance: &neg}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative max_distance, got %d", st)
	}
	if st, _, _ := validateSingleKNNClauseR61Search(&esast.KNNQuery{Field: "v", QueryVector: []float64{1}, K: 1, NumCandidates: 2, MinScore: &pos, MaxDistance: &pos}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for both min_score and max_distance, got %d", st)
	}

	// extractNestedChildInnerHitFieldsR61Search
	sch := &schema.IndexSchema{
		IndexName: "idx",
		Fields: map[string]schema.FieldBinding{
			"items.meta.tag": {ESFieldPath: "items.meta.tag", ESType: "keyword"},
		},
	}
	ih := &esast.InnerHitsSpec{
		Fields: []esast.FieldRequestSpec{{Field: "items.meta.tag"}},
	}
	outFields := extractNestedChildInnerHitFieldsR61Search(
		"1", "idx", "items",
		map[string]any{"meta": map[string]any{"tag": "x"}},
		json.RawMessage(`{"items":[{"meta":{"tag":"x"}}]}`),
		ih, sch,
	)
	_ = outFields

	// validateAndResolveForceSyntheticSourceR61Search
	req := httptest.NewRequest(http.MethodGet, "/_search?force_synthetic_source=false", nil)
	force, st, _, _ := validateAndResolveForceSyntheticSourceR61Search(req, []*schema.IndexSchema{nil, sch})
	if st != 0 || force {
		t.Fatalf("expected force=false st=0, got %v %d", force, st)
	}

	// canonicalizeSyntheticIPsInMapR61Search
	canonicalizeSyntheticIPsInMapR61Search(nil, sch)
	ipSch := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"ip": {ESFieldPath: "ip", ESType: "ip"},
		},
	}
	dstIP := map[string]any{"ip": []any{"2001:0db8:0000:0000:0000:0000:0000:0001"}}
	canonicalizeSyntheticIPsInMapR61Search(dstIP, ipSch)
	if dstIP["ip"] != "2001:db8::1" {
		t.Fatalf("expected canonical IPv6, got %v", dstIP["ip"])
	}

	// injectMissingConstantKeywordsInSyntheticMapR61Search
	injectMissingConstantKeywordsInSyntheticMapR61Search(nil, nil, ipSch)
	ckSch := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"env":        {ESFieldPath: "env", ESType: "constant_keyword", HasConstantValue: true, ConstantValue: "prod"},
			"env_alias":  {ESFieldPath: "env_alias", ESType: "constant_keyword", HasConstantValue: true, ConstantValue: "prod", AliasTarget: "env"},
			"t.keyword":  {ESFieldPath: "t.keyword", ESType: "constant_keyword", HasConstantValue: true, ConstantValue: "x"},
			"nested.sub": {ESFieldPath: "nested.sub", ESType: "constant_keyword", HasConstantValue: true, ConstantValue: "y", Kind: schema.StorageNestedSubfield},
		},
	}
	dstCK := map[string]any{}
	injectMissingConstantKeywordsInSyntheticMapR61Search(dstCK, map[string]any{}, ckSch)
	if dstCK["env"] != "prod" {
		t.Fatalf("expected env=prod injected, got %v", dstCK)
	}

	// extractRawStoredValuesForFieldR61Search
	storeTrue := true
	rawVals := extractRawStoredValuesForFieldR61Search(map[string]any{"title": "hello"}, "title.raw", &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"title.raw": {ESFieldPath: "title.raw", ESType: "keyword", SourceJSONPath: []string{"title"}},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"title": {Type: "text", Fields: map[string]esast.FieldProperty{"raw": {Type: "keyword", Store: &storeTrue}}},
			},
		},
	})
	if len(rawVals) != 1 || rawVals[0] != "hello" {
		t.Fatalf("expected [hello], got %v", rawVals)
	}

	// extractHitIgnoredFieldsR61Search
	ig := extractHitIgnoredFieldsR61Search(HitRow{Source: json.RawMessage(`{"_ignored":["a"]}`)}, nil)
	if len(ig) != 1 || ig[0] != "a" {
		t.Fatalf("expected [a], got %v", ig)
	}

	// stripEmptyNestedSliceR64
	if res, ok := stripEmptyNestedSliceR64(nil); ok || len(res) != 0 {
		t.Fatalf("expected empty,false for nil slice")
	}
	nested := []any{"scalar", map[string]any{"sub": []any{map[string]any{}}}}
	cleaned, wasNested := stripEmptyNestedSliceR64(nested)
	if !wasNested || len(cleaned) != 1 || cleaned[0] != "scalar" {
		t.Fatalf("unexpected stripEmptyNestedSliceR64 result: %v %v", cleaned, wasNested)
	}

	// extractMetadataFieldR61Search
	srv, _ := newTestServer()
	srv.mu.Lock()
	srv.SetTargetESVersion("8.15.0")
	srv.mu.Unlock()
	if v, ok, _, _, _ := extractMetadataFieldR61Search(HitRow{}, "idx", "_routing", "", false, nil); !ok || v != nil {
		t.Fatalf("expected nil routing, got %v %v", v, ok)
	}
	if v, ok, _, _, _ := extractMetadataFieldR61Search(HitRow{Version: 0}, "idx", "_version", "", false, nil); !ok || v[0] != int64(1) {
		t.Fatalf("expected default version 1, got %v", v)
	}
	if v, ok, _, _, _ := extractMetadataFieldR61Search(HitRow{Version: 0}, "idx", "_seq_no", "", false, nil); !ok || v[0] != int64(0) {
		t.Fatalf("expected default seq_no 0, got %v", v)
	}
	srv.SetTargetESVersion("8.15.0")
	if _, _, st, _, _ := extractMetadataFieldR61Search(HitRow{SearchScope: &activeSearchScope{srv: srv}}, "idx", "_primary_term", "", false, nil); st != http.StatusInternalServerError {
		t.Fatalf("expected 500 for _primary_term in fields, got %d", st)
	}
	if v, ok, _, _, _ := extractMetadataFieldR61Search(HitRow{}, "idx", "_tsid", "", false, nil); !ok || v != nil {
		t.Fatalf("expected nil _tsid, got %v %v", v, ok)
	}
	if v, ok, _, _, _ := extractMetadataFieldR61Search(HitRow{}, "idx", "_ts_routing_hash", "", false, nil); !ok || v != nil {
		t.Fatalf("expected nil _ts_routing_hash, got %v %v", v, ok)
	}

	// extractFlattenedSubkeyValuesR61Search
	if got := extractFlattenedSubkeyValuesR61Search(map[string]any{}, "labels", "env"); got != nil {
		t.Fatalf("expected nil for missing flatRoot")
	}
	if got := extractFlattenedSubkeyValuesR61Search(map[string]any{"labels": map[string]any{}}, "labels", "env"); got != nil {
		t.Fatalf("expected nil for empty values")
	}
	if got := extractFlattenedSubkeyValuesR61Search(map[string]any{"labels": map[string]any{"env": []any{nil, "prod"}}}, "labels", "env"); len(got) != 1 || got[0] != "prod" {
		t.Fatalf("expected [prod], got %v", got)
	}

	// parseExactUint64R61Search
	if _, _, ok := parseExactUint64R61Search(int(-5), false); ok {
		t.Fatalf("expected false for negative int")
	}
	if _, _, ok := parseExactUint64R61Search(int64(-5), false); ok {
		t.Fatalf("expected false for negative int64")
	}
	if _, _, ok := parseExactUint64R61Search(math.Inf(1), false); ok {
		t.Fatalf("expected false for +Inf")
	}
}

func TestRound82Cov_Extra_ServerSearchHelpers(t *testing.T) {
	t.Parallel()

	// validateHighlightRequestR61Search (tag mismatch + FVH multi-valued unstored synthetic source)
	req := &esast.SearchRequest{
		Highlight: &esast.HighlightSpec{
			Type: "fvh",
			Fields: map[string]any{
				"tags": map[string]any{"pre_tags": []any{"<b>"}, "post_tags": []any{"</b>", "</i>"}},
			},
		},
	}
	sc := &schema.IndexSchema{
		IndexName:       "r82_hl",
		SyntheticSource: true,
		Fields: map[string]schema.FieldBinding{
			"tags": {ESFieldPath: "tags", ESType: "text", IsMultiValued: true},
		},
	}
	st, _, _ := validateHighlightRequestR61Search(req, []*schema.IndexSchema{nil, sc}, map[string]map[string]any{
		"other": {"index": map[string]any{"highlight.max_analyzed_offset": "500"}},
	})
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched field tags, got %d", st)
	}
	reqFVH := &esast.SearchRequest{
		Highlight: &esast.HighlightSpec{
			Type:   "fvh",
			Fields: map[string]any{"tags": map[string]any{}},
		},
	}
	stFVH, _, _ := validateHighlightRequestR61Search(reqFVH, []*schema.IndexSchema{nil, sc}, map[string]map[string]any{
		"r82_hl": {"__term_vector.tags": "with_positions_offsets"},
	})
	if stFVH != http.StatusBadRequest {
		t.Fatalf("expected 400 for FVH multi-valued synthetic source, got %d", stFVH)
	}

	// parseMaxAnalyzedOffsetFromSettingsMapR61Search
	if _, ok := parseMaxAnalyzedOffsetFromSettingsMapR61Search(nil); ok {
		t.Fatalf("expected false for empty settings map")
	}
	if lim, ok := parseMaxAnalyzedOffsetFromSettingsMapR61Search(map[string]any{"index": map[string]any{"highlight.max_analyzed_offset": 123}}); !ok || lim != 123 {
		t.Fatalf("expected 123,true, got %d,%v", lim, ok)
	}

	// expandHighlightTargetFieldsInSchemaR61Search
	if expandHighlightTargetFieldsInSchemaR61Search(nil, "body") != nil {
		t.Fatalf("expected nil for nil schema")
	}
	rawSch := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"body": {Type: "text", Fields: map[string]esast.FieldProperty{"raw": {Type: "keyword"}}},
			},
		},
	}
	if got := expandHighlightTargetFieldsInSchemaR61Search(rawSch, "body.raw"); len(got) != 1 || got[0] != "body.raw" {
		t.Fatalf("expected [body.raw], got %v", got)
	}
	if got := expandHighlightTargetFieldsInSchemaR61Search(rawSch, "missing"); got != nil {
		t.Fatalf("expected nil for missing field, got %v", got)
	}

	// geohashCenterAndEightNeighboursR61Search
	if got := geohashCenterAndEightNeighboursR61Search("!!!"); len(got) != 1 || got[0] != "!!!" {
		t.Fatalf("expected passthrough for invalid geohash, got %v", got)
	}
	// Pole and antimeridian cells
	_ = geohashCenterAndEightNeighboursR61Search("z")
	_ = geohashCenterAndEightNeighboursR61Search("0")
	_ = geohashCenterAndEightNeighboursR61Search("b")

	// parseCompletionGeoPrecisionR61Search
	if got := parseCompletionGeoPrecisionR61Search(nil); got != 6 {
		t.Fatalf("expected default 6, got %d", got)
	}
	if got := parseCompletionGeoPrecisionR61Search(int64(8)); got != 8 {
		t.Fatalf("expected 8, got %d", got)
	}

	// parseCompletionGeoContextHashR61Search
	if h, ok := parseCompletionGeoContextHashR61Search("u09tun", 4); !ok || h != "u09t" {
		t.Fatalf("expected u09t,true, got %q,%v", h, ok)
	}
	if h, ok := parseCompletionGeoContextHashR61Search("u09", 6); !ok || h != "u09" {
		t.Fatalf("expected u09,true, got %q,%v", h, ok)
	}

	// damerauLevenshteinDistanceR61Search
	if got := damerauLevenshteinDistanceR61Search(nil, []rune("abc"), true); got != 3 {
		t.Fatalf("expected 3, got %d", got)
	}
	if got := damerauLevenshteinDistanceR61Search([]rune("ab"), nil, true); got != 2 {
		t.Fatalf("expected 2, got %d", got)
	}

	// splitESExceptionErrorR61Search
	if et, msg := splitESExceptionErrorR61Search(nil, "default"); et != "" || msg != "" {
		t.Fatalf("expected empty for nil error")
	}
	if et, _ := splitESExceptionErrorR61Search(errors.New("Upper: reason"), "fallback"); et != "fallback" {
		t.Fatalf("expected fallback type, got %q", et)
	}

	// queryContainsScriptScoreR61Search
	ss := &esast.Query{ScriptScore: &esast.ScriptScoreQuery{Script: "1"}}
	if !queryContainsScriptScoreR61Search(&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{Filter: ss}}}}) {
		t.Fatalf("expected true for script_score inside function_score filter")
	}
	if !queryContainsScriptScoreR61Search(&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Query: ss}}) {
		t.Fatalf("expected true for script_score inside function_score query")
	}
	if !queryContainsScriptScoreR61Search(&esast.Query{Bool: &esast.BoolQuery{Filter: []esast.Query{*ss}}}) {
		t.Fatalf("expected true for script_score inside bool filter")
	}
	if !queryContainsScriptScoreR61Search(&esast.Query{Wrapper: &esast.WrapperQuery{Decoded: ss}}) {
		t.Fatalf("expected true for script_score inside wrapper")
	}
	if !queryContainsScriptScoreR61Search(&esast.Query{Pinned: &esast.PinnedQuery{Organic: ss}}) {
		t.Fatalf("expected true for script_score inside pinned")
	}

	// extractSingleTermOrMatchForExplainR61Search
	if f, v, ok := extractSingleTermOrMatchForExplainR61Search(&esast.Query{Match: map[string]esast.MatchEntry{"msg": {Query: "hello world"}}}); !ok || f != "msg" || v != "hello world" {
		t.Fatalf("unexpected match explain: %q %q %v", f, v, ok)
	}
	if f, v, ok := extractSingleTermOrMatchForExplainR61Search(&esast.Query{Bool: &esast.BoolQuery{Should: []esast.Query{{Term: map[string]esast.TermEntry{"k": {Value: "v"}}}}}}); !ok || f != "k" || v != "v" {
		t.Fatalf("unexpected bool.should explain: %q %q %v", f, v, ok)
	}
	if f, v, ok := extractSingleTermOrMatchForExplainR61Search(&esast.Query{Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "v"}}}}}); !ok || f != "k" || v != "v" {
		t.Fatalf("unexpected wrapper explain: %q %q %v", f, v, ok)
	}
}

func TestRound82Cov_Extra_TasksIngestHelpers(t *testing.T) {
	t.Parallel()

	// getOrCompileCachedIngestRegexRound61 (hit cache on second call)
	pat := "^r82_cov_extra_regex_[0-9]+$"
	re1, err := getOrCompileCachedIngestRegexRound61(pat, regexp.Compile)
	if err != nil || re1 == nil {
		t.Fatalf("first regex compile failed: %v", err)
	}
	re2, err := getOrCompileCachedIngestRegexRound61(pat, regexp.Compile)
	if err != nil || re2 != re1 {
		t.Fatalf("expected cached regex instance")
	}

	// classifyTemplateJSONErrRound61
	if et, _ := classifyTemplateJSONErrRound61([]byte("{"), 1, errors.New("unexpected end of JSON input")); et != "x_content_e_o_f_exception" {
		t.Fatalf("expected EOF exception, got %q", et)
	}
	if et, _ := classifyTemplateJSONErrRound61([]byte("abc"), 3, errors.New("syntax error")); et != "x_content_e_o_f_exception" {
		t.Fatalf("expected EOF exception at offset>=len, got %q", et)
	}

	// levenshteinDistanceRound61
	if got := levenshteinDistanceRound61("", "abcd"); got != 4 {
		t.Fatalf("expected 4, got %d", got)
	}
	if got := levenshteinDistanceRound61("abc", ""); got != 3 {
		t.Fatalf("expected 3, got %d", got)
	}

	// buildPipelineProcessorStatHoldersRound61
	holders := buildPipelineProcessorStatHoldersRound61(map[string]any{
		"processors": []any{
			"not-a-map",
			map[string]any{},
			map[string]any{"set": map[string]any{"field": "a", "value": 1}},
		},
	})
	if len(holders) != 1 {
		t.Fatalf("expected 1 holder, got %d", len(holders))
	}

	// recordIngestProcessorExecutionStatRound61
	var nilSrv *Server
	nilSrv.recordIngestProcessorExecutionStatRound61("p", 0, 5, false)
	srv, _ := newTestServer()
	srv.mu.Lock()
	srv.pipelines["r82_stat_pipe"] = map[string]any{
		"processors": []any{map[string]any{"set": map[string]any{"field": "a", "value": 1}}},
	}
	srv.mu.Unlock()
	srv.recordIngestProcessorExecutionStatRound61("r82_stat_pipe", 0, 12, false)

	// isAliasOrDataStreamTargetRound61
	if nilSrv.isAliasOrDataStreamTargetRound61("x") {
		t.Fatalf("expected false for nil server")
	}
	srv.mu.Lock()
	srv.dataStreams["ds_r82"] = map[string]any{}
	srv.mu.Unlock()
	if !srv.isAliasOrDataStreamTargetRound61("ds_r82") {
		t.Fatalf("expected true for data stream target")
	}

	// getRemoteReindexAllowPrivateIPsRound62
	if nilSrv.getRemoteReindexAllowPrivateIPsRound62() {
		t.Fatalf("expected false for nil server")
	}
	if srv.getRemoteReindexAllowPrivateIPsRound62() {
		t.Fatalf("expected false for unconfigured server")
	}

	// emitESDeprecationWarningRound61 & emitSystemIndexTasksWarningIfNeededRound61
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/.tasks/_search?expand_wildcards=hidden", nil)
	emitESDeprecationWarningRound61(rec, nil, req, "   ")
	srv.emitSystemIndexTasksWarningIfNeededRound61(rec, req, []string{".tasks"})
	if len(rec.Header().Values("Warning")) == 0 {
		t.Fatalf("expected Warning header for .tasks access with expand_wildcards=hidden")
	}
	rec8 := httptest.NewRecorder()
	req8 := httptest.NewRequest(http.MethodGet, "/.tasks/_search", nil)
	srv.SetTargetESVersion("8.15.0")
	srv.emitSystemIndexTasksWarningIfNeededRound61(rec8, req8, []string{".tasks"})
	if len(rec8.Header().Values("Warning")) == 0 {
		t.Fatalf("expected Warning header for direct .tasks access in ES8 mode")
	}
	rec8All := httptest.NewRecorder()
	req8All := httptest.NewRequest(http.MethodGet, "/_all/_search", nil)
	srv.emitSystemIndexTasksWarningIfNeededRound61(rec8All, req8All, []string{"_all"})
	if len(rec8All.Header().Values("Warning")) != 0 {
		t.Fatalf("expected no Warning header for _all in ES8 default mode without expand_wildcards")
	}

	// validateMaxDocsAndSizePreflightRound61
	reqSz := httptest.NewRequest(http.MethodPost, "/_reindex?size=5", nil)
	if _, st, _, _ := validateMaxDocsAndSizePreflightRound61(httptest.NewRecorder(), srv, reqSz, true, map[string]any{"size": "not-an-int"}, 0, false, false); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-int size, got %d", st)
	}
	if maxD, st, _, _ := validateMaxDocsAndSizePreflightRound61(httptest.NewRecorder(), srv, reqSz, false, map[string]any{"size": float64(5)}, 0, false, false); st != 0 || maxD != 5 {
		t.Fatalf("expected maxDocs=5 st=0, got %d %d", maxD, st)
	}
	if _, st, _, _ := validateMaxDocsAndSizePreflightRound61(httptest.NewRecorder(), srv, reqSz, true, map[string]any{}, 0, false, false); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for ES8 query size on reindex, got %d", st)
	}

	// extractJSONObjectKeysOrderedRound61 & extractNestedJSONObjectKeysOrderedRound62
	if keys := extractJSONObjectKeysOrderedRound61([]byte(`[]`)); keys != nil {
		t.Fatalf("expected nil for array JSON, got %v", keys)
	}
	if keys := extractJSONObjectKeysOrderedRound61([]byte(`{"a":`)); len(keys) != 1 || keys[0] != "a" {
		t.Fatalf("unexpected truncated object keys: %v", keys)
	}
	if keys := extractNestedJSONObjectKeysOrderedRound62([]byte(`{"other":1,"outer":{"inner":{"k1":1,"k2":2}}}`), "outer", "inner"); len(keys) != 2 || keys[0] != "k1" {
		t.Fatalf("unexpected nested keys: %v", keys)
	}
	if keys := extractNestedJSONObjectKeysOrderedRound62([]byte(`{"other":1}`), "outer", "inner"); keys != nil {
		t.Fatalf("expected nil when outer key missing, got %v", keys)
	}
}

func TestRound82Cov_Extra_RuntimeScriptsAggsHelpers(t *testing.T) {
	t.Parallel()

	// applyRuntimeScriptAggsOnlyWithGlobal
	pf := &esast.Query{MatchAll: map[string]any{}}
	rows := applyRuntimeScriptAggsOnlyWithGlobal(
		[]HitRow{{ID: "1"}}, nil,
		[]AggRow{{AggName: "__meta_query_total"}},
		5,
		&esast.SearchRequest{PostFilter: pf},
		nil,
	)
	if len(rows) == 0 || rows[0].DocCount != 5 {
		t.Fatalf("expected __meta_query_total updated to 5, got %v", rows)
	}

	// evalHitRescoreQuery
	srv, _ := newTestServer()
	minSc := 100.0
	sc := &schema.IndexSchema{IndexName: "r82_rs", Fields: map[string]schema.FieldBinding{}}
	if _, ok := srv.evalHitRescoreQuery(HitRow{ID: "1", Source: json.RawMessage(`not-json`)}, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{MinScore: &minSc},
	}, sc); ok {
		t.Fatalf("expected false when below function_score min_score")
	}
	if _, ok := srv.evalHitRescoreQuery(HitRow{ID: "1", Source: json.RawMessage(`{}`)}, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{MatchAll: map[string]any{}}, Script: "1.0", MinScore: &minSc},
	}, sc); ok {
		t.Fatalf("expected false when below script_score min_score")
	}

	// evalHitScriptFields
	sfOut := evalHitScriptFields(HitRow{ID: "1", Source: json.RawMessage(`{"x":1}`)}, map[string]any{
		"empty": map[string]any{"source": ""},
		"arr":   map[string]any{"source": "return [1, 2]"},
		"one":   map[string]any{"source": "doc['x'].value"},
	}, sc)
	if len(sfOut["arr"]) != 2 {
		t.Fatalf("expected 2 elements in script field array, got %v", sfOut)
	}

	// resolveMultiTermsFieldTypeR65
	uSch := &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"n": {ESType: "unsigned_long"}}}
	uSch2 := &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"n": {ESType: "unsigned_long"}}}
	if got := resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "n"}, uSch, map[string]*schema.IndexSchema{"a": uSch2}); got != "unsigned_long" {
		t.Fatalf("expected unsigned_long, got %q", got)
	}

	// unboundNullParamInBucketScriptR65
	if unboundNullParamInBucketScriptR65("", nil) {
		t.Fatalf("expected false for empty script")
	}
	if unboundNullParamInBucketScriptR65("params.x==null", map[string]any{}) {
		t.Fatalf("expected false for guarded ==null check")
	}
	if unboundNullParamInBucketScriptR65("null==params.x", map[string]any{}) {
		t.Fatalf("expected false for guarded null== check")
	}
	if !unboundNullParamInBucketScriptR65("params.x + 1", map[string]any{}) {
		t.Fatalf("expected true for unguarded unbound params.x")
	}
	if unboundNullParamInBucketScriptR65("myparams.x + 1", map[string]any{}) {
		t.Fatalf("expected false for myparams.x")
	}

	// extractBucketAnyValueBySegsR65
	if _, ok := extractBucketAnyValueBySegsR65(map[string]any{
		"tm": map[string]any{"top": []any{map[string]any{"metrics": map[string]any{"a": 1}}}},
	}, []string{"tm"}); ok {
		t.Fatalf("expected false for top_metrics empty remainder")
	}
	if v, ok := extractBucketAnyValueBySegsR65(map[string]any{
		"sub": map[string]any{"leaf": 7},
	}, []string{"sub", "leaf"}); !ok {
		t.Fatalf("expected 7,true, got %v (%T),%v", v, v, ok)
	} else if fv, okF := toFloat64(v); !okF || fv != 7 {
		t.Fatalf("expected numeric 7, got %v (%T)", v, v)
	}

	// extractTopMetricsNumericMetricR65
	if _, ok := extractTopMetricsNumericMetricR65(map[string]any{"top": []any{}}, []string{"x"}); ok {
		t.Fatalf("expected false for nil firstTop")
	}
	if _, ok := extractTopMetricsNumericMetricR65(map[string]any{"top": []any{map[string]any{}}}, []string{"x"}); ok {
		t.Fatalf("expected false for nil metrics")
	}
	if _, ok := extractTopMetricsNumericMetricR65(map[string]any{"top": []any{map[string]any{"metrics": map[string]any{"y": 1}}}}, []string{"x"}); ok {
		t.Fatalf("expected false for missing metric")
	}

	// extractRawHistBoundsFromBodyR65
	if extractRawHistBoundsFromBodyR65([]byte("   ")) != nil {
		t.Fatalf("expected nil for empty body")
	}
	_ = extractRawHistBoundsFromBodyR65([]byte(`{"aggs":{"bad":"scalar","comp":{"composite":{"sources":["bad"]}},"outer":{"aggregations":{"inner":{"histogram":{"field":"x"}}}}}}`))

	// injectZeroFieldTermsAggRowsR65
	zero := 0
	if got := srv.injectZeroFieldTermsAggRowsR65(context.Background(), &esast.SearchRequest{}, nil, nil, nil); len(got) != 0 {
		t.Fatalf("expected empty for no aggs")
	}
	_ = srv.injectZeroFieldTermsAggRowsR65(context.Background(), &esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{"t": {Terms: &esast.TermsAggSpec{Field: "missing", MinDocCount: &zero}}},
	}, []string{"no_such_idx"}, nil, nil)
}

func TestRound82Cov_Extra_ESQLMVTModulesHelpers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var nilSrv *Server
	if resolveSQLTableFieldsR74(nilSrv, ctx, "t", false) != nil {
		t.Fatalf("expected nil for nil server")
	}
	srv, _ := newTestServer()
	if resolveSQLTableFieldsR74(srv, ctx, "   ", false) != nil {
		t.Fatalf("expected nil for empty table")
	}
	_ = resolveSQLTableFieldsR74(srv, ctx, "missing_table", false)

	// findTokenLineColInQueryRound63
	if l, c := findTokenLineColInQueryRound63("a", ""); l != 1 || c != 1 {
		t.Fatalf("expected 1,1 for empty ident")
	}
	if l, c := findTokenLineColInQueryRound63("'line1\nline2' missing", "nope"); l != 1 || c != 1 {
		t.Fatalf("expected 1,1 when not found, got %d,%d", l, c)
	}

	// validateEQLQueryColumnsRound63
	if err := validateEQLQueryColumnsRound63(nil, ctx, nil, "t", "", nil, nil); err != nil {
		t.Fatalf("expected nil for nil server/ast")
	}
	ast := &eqlQueryAST{single: eqlStageSpec{category: "any", where: &eqlFieldExpr{name: "usr"}}}
	if err := validateEQLQueryColumnsRound63(srv, ctx, nil, "missing*", "", ast, nil); err != nil {
		t.Fatalf("expected nil when no targets")
	}
	srv.mu.Lock()
	srv.indices["r82_eql_empty"] = &schema.IndexSchema{IndexName: "r82_eql_empty", Fields: map[string]schema.FieldBinding{}}
	srv.mu.Unlock()
	if err := validateEQLQueryColumnsRound63(srv, ctx, nil, "r82_eql_empty", "any where usr", ast, nil); err != nil {
		t.Fatalf("expected nil for empty schema")
	}
	srv.mu.Lock()
	srv.indices["r82_eql_full"] = &schema.IndexSchema{IndexName: "r82_eql_full", Fields: map[string]schema.FieldBinding{"users": {ESType: "keyword"}}}
	srv.mu.Unlock()
	_ = validateEQLQueryColumnsRound63(srv, ctx, nil, "r82_eql_full", "any where usr", ast, nil)

	// applyTypedKeysToAsyncSearchResponseRound63
	applyTypedKeysToAsyncSearchResponseRound63(nil, nil)
	respAsync := map[string]any{"response": map[string]any{"aggregations": map[string]any{"sterms#a": map[string]any{}}}}
	applyTypedKeysToAsyncSearchResponseRound63(respAsync, nil)

	// parseDownsampleTimestampNanosRound63
	if _, ok := parseDownsampleTimestampNanosRound63(float64(1000), ""); !ok {
		t.Fatalf("expected ok for float64 millis")
	}
	if _, ok := parseDownsampleTimestampNanosRound63(json.Number("1000.5"), ""); !ok {
		t.Fatalf("expected ok for json.Number float")
	}
	if _, ok := parseDownsampleTimestampNanosRound63("   ", ""); ok {
		t.Fatalf("expected false for empty string")
	}

	// normalizeESQLWKTStringRound63
	if got := normalizeESQLWKTStringRound63("not wkt"); got != "not wkt" {
		t.Fatalf("expected passthrough, got %q", got)
	}
	if got := normalizeESQLWKTStringRound63("UNKNOWN(1 2)"); got != "UNKNOWN(1 2)" {
		t.Fatalf("expected passthrough for unknown geom, got %q", got)
	}
	_ = normalizeESQLWKTStringRound63("POINT (1.50 -2.0)")

	// extractInlineLookupTableDocsRound63
	if _, _, _, ok := extractInlineLookupTableDocsRound63(map[string]any{"tables": map[string]any{}}, "missing"); ok {
		t.Fatalf("expected false for missing table")
	}
	if _, _, _, ok := extractInlineLookupTableDocsRound63(map[string]any{"tables": map[string]any{"t": "scalar"}}, "t"); ok {
		t.Fatalf("expected false for non-map table")
	}
	docs, types, _, ok := extractInlineLookupTableDocsRound63(map[string]any{
		"tables": map[string]any{
			"t": map[string]any{
				"a": []any{[]any{float64(1)}},
				"b": map[string]any{"weird_custom_type": []any{"v1"}},
			},
		},
	}, "t")
	if !ok || len(docs) != 1 || types["b"] != "weird_custom_type" {
		t.Fatalf("unexpected inline lookup extraction: docs=%v types=%v ok=%v", docs, types, ok)
	}

	// serveILMRetryRound63
	rec7 := httptest.NewRecorder()
	req7 := httptest.NewRequest(http.MethodPost, "/no_such_idx/_ilm/retry", nil)
	req7.SetPathValue("index", "no_such_idx")
	srv.serveILMRetryRound63(rec7, req7)
	if rec7.Code != http.StatusNotFound {
		t.Fatalf("expected 404 in ES7 mode, got %d", rec7.Code)
	}
	srv.SetTargetESVersion("8.15.0")
	rec8 := httptest.NewRecorder()
	srv.serveILMRetryRound63(rec8, req7)
	if rec8.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 in ES8 mode, got %d", rec8.Code)
	}
}

func TestRound82Cov_Extra_Round60FeaturesHelpers(t *testing.T) {
	t.Parallel()
	var nilSrv *Server
	if nilSrv.getTargetESVersion() != "7.10.2" {
		t.Fatalf("expected default ES version for nil server")
	}
	srv, _ := newTestServer()
	if srv.getTargetESVersion() != "7.10.2" {
		t.Fatalf("expected default ES version for empty targetESVersion")
	}

	// negotiateAcceptESCompatRound65
	_, _ = negotiateAcceptESCompatRound65([]string{", application/json;q=0, application/vnd.elasticsearch+json;compatible-with=8"})

	// recordDocWriteMetaLockedR71 & recordDocDeleteMetaLockedR71
	srv.mu.Lock()
	srv.docVersions = nil
	srv.docSeqNos = nil
	srv.docDeleted = nil
	srv.docExtTombstones = nil
	srv.recordDocWriteMetaLockedR71("", "1", 1, 0)
	srv.recordDocWriteMetaLockedR71("idx", "1", 1, 0)
	srv.recordDocDeleteMetaLockedR71("", "1", 2, 1, false)
	srv.docSeqNos = nil
	srv.docDeleted = nil
	srv.docExtTombstones = nil
	srv.recordDocDeleteMetaLockedR71("idx", "1", 2, 1, true)
	srv.mu.Unlock()

	// esMurmur3Shard
	if esMurmur3Shard("k", 1, 1) != 0 {
		t.Fatalf("expected shard 0 for numShards=1")
	}
	_ = esMurmur3Shard("k", 3, 2)

	// parseRequestedIndexStatMetricsWithPathRound61
	m, err := parseRequestedIndexStatMetricsWithPathRound61(" , _all", "/_stats")
	if err != nil || !m["docs"] {
		t.Fatalf("expected docs metric selected for _all, got %v err=%v", m, err)
	}

	// localNodeMatchesFilterRound60
	if !localNodeMatchesFilterRound60(" , _all") {
		t.Fatalf("expected true for _all")
	}
	if !localNodeMatchesFilterRound60("-nonexistent_node") {
		t.Fatalf("expected true for negative-only filter")
	}

	// validateRestTotalHitsAsIntWithRawBody
	if _, msg := validateRestTotalHitsAsIntWithRawBody(httptest.NewRequest(http.MethodGet, "/_search", nil), []byte("{"), true); msg != "" {
		t.Fatalf("expected empty err on invalid json")
	}
	if _, msg := validateRestTotalHitsAsIntWithRawBody(httptest.NewRequest(http.MethodGet, "/_search", nil), []byte(`{}`), true); msg != "" {
		t.Fatalf("expected empty err on missing track_total_hits")
	}
	if _, msg := validateRestTotalHitsAsIntWithRawBody(httptest.NewRequest(http.MethodGet, "/_search", nil), []byte(`{"track_total_hits":99999999999999999999999}`), true); msg == "" {
		t.Fatalf("expected error on overflowing track_total_hits")
	}
	if neg, msg := validateRestTotalHitsAsIntWithRawBody(httptest.NewRequest(http.MethodGet, "/_search", nil), []byte(`{"track_total_hits":"true"}`), true); neg || msg != "" {
		t.Fatalf("expected false,'' for string true")
	}
	if neg, msg := validateRestTotalHitsAsIntWithRawBody(httptest.NewRequest(http.MethodGet, "/_search", nil), []byte(`{"track_total_hits":"-1"}`), true); !neg || msg != "" {
		t.Fatalf("expected true,'' for string -1")
	}

	// applyDocTypeToSearchResponseRound60
	srv.applyDocTypeToSearchResponseRound60(nil, httptest.NewRequest(http.MethodGet, "/_search", nil))
	resp := map[string]any{
		"hits": map[string]any{
			"hits": []any{nil, map[string]any{"_index": "idx", "_id": "1"}},
		},
	}
	srv.applyDocTypeToSearchResponseRound60(resp, httptest.NewRequest(http.MethodGet, "/_search", nil))
	resp2 := map[string]any{
		"hits": map[string]any{
			"hits": []map[string]any{nil, {"_index": "idx", "_id": "1"}},
		},
	}
	srv.applyDocTypeToSearchResponseRound60(resp2, httptest.NewRequest(http.MethodGet, "/_search", nil))
}

func TestRound82Cov_Extra_Round49And57Helpers(t *testing.T) {
	t.Parallel()

	// round49_features_transforms_rules.go
	if err := validateAutoscalingDecidersR65(map[string]any{"fixed": "bad"}); err == nil {
		t.Fatalf("expected error for non-map fixed decider")
	}
	if err := validateAutoscalingDecidersR65(map[string]any{"fixed": map[string]any{"storage": "not_a_size"}}); err == nil {
		t.Fatalf("expected error for invalid storage size")
	}
	if err := validateAutoscalingDecidersR65(map[string]any{"fixed": map[string]any{"unknown_k": 1}}); err == nil {
		t.Fatalf("expected error for unknown fixed decider key")
	}

	if validateSingleQueryRule(nil) == nil {
		t.Fatalf("expected error for nil rule")
	}
	if validateSingleQueryRule(map[string]any{"type": "pinned"}) == nil {
		t.Fatalf("expected error for missing rule_id")
	}
	if validateSingleQueryRule(map[string]any{"rule_id": "r1", "type": "pinned"}) == nil {
		t.Fatalf("expected error for missing criteria")
	}
	if validateSingleQueryRule(map[string]any{"rule_id": "r1", "type": "pinned", "criteria": []any{"bad"}}) == nil {
		t.Fatalf("expected error for non-map criterion")
	}
	if validateSingleQueryRule(map[string]any{"rule_id": "r1", "type": "pinned", "criteria": []any{map[string]any{"type": "bogus"}}}) == nil {
		t.Fatalf("expected error for bogus criterion type")
	}
	if validateSingleQueryRule(map[string]any{"rule_id": "r1", "type": "pinned", "criteria": []any{map[string]any{"type": "always"}}}) == nil {
		t.Fatalf("expected error for missing actions")
	}

	if queryRuleLevenshtein("", "ab") != 2 || queryRuleLevenshtein("abc", "") != 3 {
		t.Fatalf("unexpected queryRuleLevenshtein result")
	}
	if ruleMatchesCriteria(map[string]any{}, map[string]any{}) {
		t.Fatalf("expected false for empty criteria")
	}
	if ruleMatchesCriteria(map[string]any{"criteria": []any{"bad"}}, map[string]any{}) {
		t.Fatalf("expected false for non-map criterion")
	}
	_ = ruleMatchesCriteria(map[string]any{
		"criteria": []any{map[string]any{"type": "fuzzy", "metadata": "q", "values": []any{"ab"}}},
	}, map[string]any{"q": "ab"})

	srv, _ := newTestServer()
	_ = srv.expandRuleQuerySpec(map[string]any{"ruleset_ids": "rs1"})
	_, ch := srv.rewriteQueryRulesInTree(map[string]any{
		"nested": []any{
			map[string]any{"rule_query": map[string]any{"ruleset_id": "rs1", "match_criteria": map[string]any{"q": "x"}, "organic": map[string]any{"match_all": map[string]any{}}}},
		},
	})
	if !ch {
		t.Fatalf("expected rewriteQueryRulesInTree to rewrite rule_query")
	}

	srv.mu.Lock()
	srv.indices["logs-2026"] = &schema.IndexSchema{IndexName: "logs-2026"}
	if srv.isRoleGrantedIndexPrivLockedR67(nil, "logs-*", "read") {
		srv.mu.Unlock()
		t.Fatalf("expected false for nil role")
	}
	granted := srv.isRoleGrantedIndexPrivLockedR67(map[string]any{
		"indices": []any{nil, map[string]any{"names": []any{"logs-20*"}, "privileges": []any{"read"}}},
	}, "logs-*", "read")
	srv.mu.Unlock()
	if !granted {
		t.Fatalf("expected wildcard target match to be granted")
	}

	// round49_features_license_ml.go
	var nilSrv *Server
	getAnalyticsUsageTrackerR65(nilSrv).record("boxplot")
	(*analyticsUsageTrackerR65)(nil).record("boxplot")
	getHealthAPIUsageTrackerR65(nilSrv).record(true, map[string]any{"status": "green", "indicators": map[string]any{"bad": "not-a-map"}})
	(*healthAPIUsageR65)(nil).record(false, nil)
	if srv.maskFieldUsageStatsByFLSR76(nil, "idx", nil) != nil {
		t.Fatalf("expected nil passthrough")
	}
	if mlJobUsesFilter(map[string]any{}, "f1") {
		t.Fatalf("expected false when analysis_config missing")
	}
	if mlJobUsesFilter(map[string]any{"analysis_config": map[string]any{"detectors": []any{nil, map[string]any{"custom_rules": []any{nil}}}}}, "f1") {
		t.Fatalf("expected false for nil detector/rule")
	}
	r := httptest.NewRequest(http.MethodGet, "/_cat/ml/jobs?h=id", nil)
	if rewriteCatMLShortColsQuery(nil, map[string]string{"a": "b"}) != nil {
		t.Fatalf("expected nil passthrough")
	}
	if rewriteCatMLShortColsQuery(r, map[string]string{"x": "y"}) != r {
		t.Fatalf("expected unchanged request when no short cols match")
	}
	if srv.computeTargetsTotalShardsR64("missing_*") != 0 {
		t.Fatalf("expected 0 shards for unmatched wildcard target")
	}
	srv.mu.Lock()
	srv.indices["r82_closed"] = &schema.IndexSchema{IndexName: "r82_closed"}
	srv.closedIndices["r82_closed"] = true
	srv.mu.Unlock()
	if srv.computeTargetsTotalShardsR64("r82_closed") != 0 {
		t.Fatalf("expected 0 shards for closed index")
	}

	// round57_features.go
	if validateSynonymRuleString("  ") == nil {
		t.Fatalf("expected error for empty synonym rule")
	}
	if validateSynonymRuleString("a =>   ") == nil {
		t.Fatalf("expected error for empty RHS synonym rule")
	}
	if validateSynonymRuleString("a, , b") == nil {
		t.Fatalf("expected error for empty term in synonym rule")
	}
	an, fl := extractIndexAnalysisMaps(map[string]any{
		"analysis.analyzer.my_an": map[string]any{"type": "custom"},
		"analysis.filter.my_flt":  map[string]any{"type": "synonym_graph", "synonyms_set": "s1"},
	})
	if an["my_an"] == nil || fl["my_flt"] == nil {
		t.Fatalf("expected analyzer and filter extracted, got %v %v", an, fl)
	}
	srv.mu.Lock()
	if srv.findIndicesUsingSynonymSetLocked("") != nil {
		srv.mu.Unlock()
		t.Fatalf("expected nil for empty setID")
	}
	srv.indices["r82_syn"] = &schema.IndexSchema{IndexName: "r82_syn"}
	srv.indexCustomSettings["r82_syn"] = map[string]any{
		"analysis.filter.my_syn": map[string]any{"type": "synonym_graph", "synonyms_set": "r82_set"},
	}
	synUsed := srv.findIndicesUsingSynonymSetLocked("r82_set")
	srv.mu.Unlock()
	if len(synUsed) == 0 {
		t.Fatalf("expected synonym set usage detected")
	}
	if _, ok := extractInferenceInputStrings(nil); ok {
		t.Fatalf("expected false for nil inference body")
	}
	if _, ok := extractInferenceInputStrings(map[string]any{"input": []any{}}); ok {
		t.Fatalf("expected false for empty inference input slice")
	}
	if got, ok := extractInferenceInputStrings(map[string]any{"input": 12345}); !ok || len(got) != 1 || got[0] != "12345" {
		t.Fatalf("unexpected default inference input: %v %v", got, ok)
	}
}
