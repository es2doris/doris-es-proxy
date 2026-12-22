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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r68Top2FeatNewServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	be := NewMemoryBackend(false)
	srv := NewServer("es_r68_top2_feat", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = srv.Close(context.Background())
	})
	return srv, srv.Handler()
}

func r68Top2FeatNewES8Server(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	be := NewMemoryBackend(false)
	srv := NewServer("es_r68_top2_feat8", be, transpiler.TranspilerOptions{})
	srv.SetTargetESVersion("8.12.0")
	t.Cleanup(func() {
		_ = srv.Close(context.Background())
	})
	return srv, srv.Handler()
}

func r68Top2FeatHTTP(t *testing.T, h http.Handler, method, target, body string, headers ...[2]string) (int, http.Header, map[string]any, string) {
	t.Helper()
	var br *bytes.Reader
	if body != "" {
		br = bytes.NewReader([]byte(body))
	} else {
		br = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, br)
	if body != "" {
		hasCT := false
		for _, hdr := range headers {
			if strings.EqualFold(hdr[0], "Content-Type") {
				hasCT = true
				break
			}
		}
		if !hasCT {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	for _, hdr := range headers {
		req.Header.Set(hdr[0], hdr[1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, rec.Header(), parsed, raw
}

func r68Top2FeatMustHTTP(t *testing.T, h http.Handler, method, target, body string, wantCode int, headers ...[2]string) map[string]any {
	t.Helper()
	code, _, parsed, raw := r68Top2FeatHTTP(t, h, method, target, body, headers...)
	if code != wantCode {
		t.Fatalf("%s %s expected status %d, got %d: %s", method, target, wantCode, code, raw)
	}
	return parsed
}

func r68Top2FeatDirect(t *testing.T, fn func(http.ResponseWriter, *http.Request), method, target, body string, pathVals map[string]string, headers ...[2]string) (int, map[string]any, string) {
	t.Helper()
	var br *bytes.Reader
	if body != "" {
		br = bytes.NewReader([]byte(body))
	} else {
		br = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, br)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range pathVals {
		req.SetPathValue(k, v)
	}
	for _, hdr := range headers {
		req.Header.Set(hdr[0], hdr[1])
	}
	rec := httptest.NewRecorder()
	fn(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, parsed, raw
}

func r68Top2FeatBasic(user, pass string) [2]string {
	return [2]string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))}
}

func r68Top2FeatBearer(tok string) [2]string {
	return [2]string{"Authorization", "Bearer " + tok}
}

func r68Top2FeatAPIKey(encoded string) [2]string {
	return [2]string{"Authorization", "ApiKey " + encoded}
}

func TestR68Top2Feat_IngestProcessorsAndApplyMeta(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewServer(t)

	// 1. Direct applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta edge branches
	outRaw, outIdx, outID, _, outRoute, dropped, trace, outMeta, err := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(
		s, nil, "p", "idx", "1", "r1", json.RawMessage(`{"a":1}`), false, map[string]any{
			"_subst_pipes":         map[string]map[string]any{},
			"_inline_sim_pipeline": true,
			"_is_es8_mode":         true,
			"pipeline":             "x",
			"_doc_type":            "_doc",
			"custom_k":             "custom_v",
		},
	)
	if err != nil || dropped || outIdx != "idx" || outID != "1" || outRoute != "r1" || len(outRaw) == 0 || outMeta["custom_k"] != "custom_v" || trace != nil {
		t.Fatalf("unexpected nil pipe result: err=%v dropped=%v meta=%v", err, dropped, outMeta)
	}
	// Empty processors with initialIngestMeta lacking timestamp
	var outTS string
	_, _, _, outTS, _, _, _, outMeta, err = applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(
		s, map[string]any{"processors": []any{}}, "p", "idx", "1", "", json.RawMessage(`{"a":1}`), false, map[string]any{"foo": "bar"},
	)
	if err != nil || outTS == "" || outMeta["foo"] != "bar" {
		t.Fatalf("unexpected empty procs result: err=%v ts=%s meta=%v", err, outTS, outMeta)
	}
	// Invalid JSON doc
	_, _, _, _, _, _, _, _, err = applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(
		s, map[string]any{"processors": []any{map[string]any{"set": map[string]any{"field": "a", "value": 1}}}},
		"p", "idx", "1", "", json.RawMessage(`{bad`), false, nil,
	)
	if err == nil {
		t.Fatalf("expected error for invalid JSON doc")
	}
	// Seed __mutated_dynamic_templates & restore orig routing/version/version_type/if_seq_no/if_primary_term/dynamic_templates & clear _id
	_, _, outID2, _, _, _, _, outMeta2, err := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(
		s,
		map[string]any{
			"processors": []any{
				map[string]any{"set": map[string]any{"field": "_id", "value": ""}},
				map[string]any{"set": map[string]any{"field": "_version", "value": 5}},
				map[string]any{"set": map[string]any{"field": "_version_type", "value": "external"}},
				map[string]any{"set": map[string]any{"field": "_if_seq_no", "value": 3}},
				map[string]any{"set": map[string]any{"field": "_if_primary_term", "value": 2}},
			},
		},
		"", "", "orig_id", "",
		json.RawMessage(`{"_routing":"orig_r","_version":1,"_version_type":"internal","_if_seq_no":1,"_if_primary_term":1,"_dynamic_templates":{"k":"v"},"a":1}`),
		false,
		map[string]any{"__mutated_dynamic_templates": map[string]string{"x": "y"}},
	)
	if err != nil || outID2 == "" || outID2 == "orig_id" || outMeta2["__mutated_version"] == nil {
		t.Fatalf("unexpected orig metadata restore result: id=%s err=%v meta=%v", outID2, err, outMeta2)
	}
	// Also test seeding __mutated_dynamic_templates when doc does NOT have _dynamic_templates
	_, _, _, _, _, _, _, outMeta3, err := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(
		s,
		map[string]any{"processors": []any{map[string]any{"set": map[string]any{"field": "x", "value": 1}}}},
		"p1", "idx", "1", "r1",
		json.RawMessage(`{"a":1}`),
		false,
		map[string]any{
			"__mutated_dynamic_templates": map[string]string{"dt1": "keyword"},
			"timestamp":                   12345,
		},
	)
	if err != nil || outMeta3["__mutated_dynamic_templates"] == nil {
		t.Fatalf("expected __mutated_dynamic_templates propagated, got err=%v meta=%v", err, outMeta3)
	}
	// Pipe-level on_failure with drop & with recovery clearing on_failure_* fields
	_, _, _, _, _, droppedFail, _, _, err := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(
		s,
		map[string]any{
			"processors": []any{map[string]any{"fail": map[string]any{"message": "boom"}}},
			"on_failure": []any{map[string]any{"drop": map[string]any{}}},
		},
		"", "idx", "1", "", json.RawMessage(`{"a":1}`), false, nil,
	)
	if err != nil || !droppedFail {
		t.Fatalf("expected pipe on_failure drop=true, got err=%v dropped=%v", err, droppedFail)
	}

	// 2. Simulate endpoint covering executeSingleIngestProcessor error & edge branches
	sim := func(procs []any, docs []any, extraPipes map[string]any, verbose bool) (int, map[string]any) {
		payload := map[string]any{
			"pipeline": map[string]any{"processors": procs},
			"docs":     docs,
		}
		if extraPipes != nil {
			payload["subst_pipes"] = extraPipes
		}
		b, _ := json.Marshal(payload)
		path := "/_ingest/pipeline/_simulate"
		if verbose {
			path += "?verbose=true"
		}
		code, _, m, _ := r68Top2FeatHTTP(t, h, http.MethodPost, path, string(b))
		return code, m
	}

	// Register a sub-pipeline with on_failure that restores previous on_failure_* metadata
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/sub_recover", `{
		"processors": [{"fail": {"message": "inner_err"}}],
		"on_failure": [{"set": {"field": "recovered", "value": true}}]
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/sub_drop", `{
		"processors": [{"fail": {"message": "inner_drop"}}],
		"on_failure": [{"drop": {}}]
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/parent_wrap", `{
		"processors": [
			{"fail": {"message": "outer_err"}}
		],
		"on_failure": [
			{"pipeline": {"name": "sub_recover"}},
			{"set": {"field": "after_sub", "value": "{{_ingest.on_failure_message}}"}}
		]
	}`, http.StatusOK)

	// Sub-pipeline direct execution via executeSingleIngestProcessor without _ingest / __internal_ingest_orig
	docNoMeta := map[string]any{"a": "v"}
	_, _, _, _, _, pErr := executeSingleIngestProcessorBudgetedR81(s, docNoMeta, map[string]any{"pipeline": map[string]any{"name": "sub_recover"}}, 0, nil, new(int))
	if pErr != nil {
		t.Fatalf("expected sub_recover to succeed without _ingest, got %v", pErr)
	}
	// Sub-pipeline drop in on_failure
	_, droppedSub, _, _, _, pErr := executeSingleIngestProcessorBudgetedR81(s, map[string]any{"a": "v"}, map[string]any{"pipeline": map[string]any{"name": "sub_drop"}}, 0, nil, new(int))
	if pErr != nil || !droppedSub {
		t.Fatalf("expected sub_drop to drop doc, got err=%v dropped=%v", pErr, droppedSub)
	}
	// Pipeline with fail + nested sub_recover preserving outer on_failure_* metadata
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ingest/pipeline/parent_wrap/_simulate", `{"docs":[{"_id":"1","_source":{"x":1}}]}`, http.StatusOK)

	// Template errors across processors (fail, pipeline, set, default, rename, copy, remove, split, gsub, dot_expander, date, date_index_name, inference)
	badTplCases := []map[string]any{
		{"fail": map[string]any{"message": "{{bad"}},
		{"pipeline": map[string]any{"name": "{{bad"}},
		{"set": map[string]any{"field": "{{bad", "value": 1}},
		{"set": map[string]any{"field": "x", "copy_from": "{{bad"}},
		{"set": map[string]any{"field": "x", "copy_from": "missing", "ignore_empty_value": false}},
		{"set": map[string]any{"field": "x", "copy_from": "empty_str", "ignore_empty_value": true}},
		{"set": map[string]any{"field": "x", "value": "{{bad"}},
		{"set": map[string]any{"field": "x", "value": "{bad", "media_type": "application/json"}},
		{"default": map[string]any{"field": "{{bad", "value": 1}},
		{"default": map[string]any{"field": "new_f", "value": "{{bad"}},
		{"rename": map[string]any{"field": "{{bad", "target_field": "b"}},
		{"rename": map[string]any{"field": "a", "target_field": "{{bad"}},
		{"copy": map[string]any{"field": "{{bad", "target_field": "b"}},
		{"copy": map[string]any{"field": "a", "target_field": "{{bad"}},
		{"remove": map[string]any{"field": "{{bad"}},
		{"remove": map[string]any{"field": []any{"{{bad"}}},
		{"remove": map[string]any{"keep": "{{bad"}},
		{"remove": map[string]any{"keep": []any{"{{bad"}}},
		{"split": map[string]any{"field": "a", "separator": "{{bad"}},
		{"append": map[string]any{"field": "arr", "value": "{{bad"}},
		{"gsub": map[string]any{"field": "{{bad", "pattern": "a", "replacement": "b"}},
		{"gsub": map[string]any{"field": "a", "pattern": "a", "replacement": "{{bad"}},
		{"gsub": map[string]any{"field": "a", "pattern": "a", "replacement": "b", "target_field": "{{bad"}},
		{"dot_expander": map[string]any{"field": "{{bad"}},
		{"dot_expander": map[string]any{"field": "a.b", "path": "{{bad"}},
		{"date": map[string]any{"field": "ts", "formats": []any{"ISO8601"}, "timezone": "{{bad"}},
		{"date": map[string]any{"field": "ts", "formats": []any{"ISO8601"}, "locale": "{{bad"}},
		{"date": map[string]any{"field": "ts", "formats": []any{"ISO8601"}, "output_format": "{{bad"}},
		{"date": map[string]any{"field": "ts", "formats": []any{"ISO8601"}, "output_format": "invalid_fmt_xyz"}},
		{"date_index_name": map[string]any{"field": "ts", "index_name_prefix": "{{bad"}},
		{"date_index_name": map[string]any{"field": "ts", "index_name_format": "{{bad"}},
		{"date_index_name": map[string]any{"field": "ts", "index_name_format": "invalid_fmt_xyz"}},
		{"date_index_name": map[string]any{"field": "ts", "timezone": "{{bad"}},
		{"date_index_name": map[string]any{"field": "ts", "locale": "{{bad"}},
		{"date_index_name": map[string]any{"field": "{{bad"}},
		{"inference": map[string]any{"model_id": "{{bad"}},
	}
	for i, proc := range badTplCases {
		doc := map[string]any{"_id": "1", "_source": map[string]any{"a": "hello", "empty_str": "", "ts": "2026-01-01T00:00:00Z"}}
		c, _ := sim([]any{proc}, []any{doc}, nil, false)
		if c == 0 {
			t.Fatalf("case %d unexpected 0 status", i)
		}
	}

	// Copy override:false with scalar ancestor & append with scalar value
	sim([]any{
		map[string]any{"copy": map[string]any{"field": "s", "target_field": "scalar.sub", "override": false}},
		map[string]any{"append": map[string]any{"field": "tags", "value": "single_val"}},
	}, []any{map[string]any{"_id": "1", "_source": map[string]any{"s": "val", "scalar": "not_map"}}}, nil, false)

	// Dissect oversize & array errors
	huge := strings.Repeat("a ", maxIngestGrokDissectBytesRound63/2+50)
	sim([]any{map[string]any{"dissect": map[string]any{"field": "msg", "pattern": "%{a} %{b}"}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"msg": huge}}}, nil, false)
	sim([]any{map[string]any{"dissect": map[string]any{"field": "msg", "pattern": "%{a}-%{b}"}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"msg": []any{huge}}}}, nil, false)
	sim([]any{map[string]any{"dissect": map[string]any{"field": "msg", "pattern": "%{a}-%{b}"}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"msg": []any{"no_delim"}}}}, nil, false)

	// Split array empty
	sim([]any{map[string]any{"split": map[string]any{"field": "arr", "separator": ","}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{}}}}, nil, false)

	// Convert array error
	sim([]any{map[string]any{"convert": map[string]any{"field": "arr", "type": "integer"}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{"bad_int"}}}}, nil, false)

	// Gsub array errors
	sim([]any{map[string]any{"gsub": map[string]any{"field": "arr", "pattern": "a", "replacement": "$99"}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{"abc"}}}}, nil, false)
	sim([]any{map[string]any{"gsub": map[string]any{"field": "arr", "pattern": "a", "replacement": "b"}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{123}}}}, nil, false)

	// JSON processor branches
	jsonCases := []struct {
		proc map[string]any
		src  map[string]any
	}{
		{map[string]any{"json": map[string]any{"field": "j", "target_field": "out", "add_to_root": true}}, map[string]any{"j": "{}"}},
		{map[string]any{"json": map[string]any{"field": "missing", "ignore_missing": true}}, map[string]any{"a": 1}},
		{map[string]any{"json": map[string]any{"field": "j"}}, map[string]any{"j": nil}},
		{map[string]any{"json": map[string]any{"field": "j"}}, map[string]any{"j": "{invalid"}},
		{map[string]any{"json": map[string]any{"field": "j", "strict_json_parsing": true}}, map[string]any{"j": `{"a":1} trailing`}},
		{map[string]any{"json": map[string]any{"field": "j"}}, map[string]any{"j": []any{1, "a"}}},
		{map[string]any{"json": map[string]any{"field": "j"}}, map[string]any{"j": []any{`{"a":1,"a":2}`}}},
		{map[string]any{"json": map[string]any{"field": "j"}}, map[string]any{"j": []any{`{bad`}}},
		{map[string]any{"json": map[string]any{"field": "j", "strict_json_parsing": true}}, map[string]any{"j": []any{`{"a":1} extra`}}},
		{map[string]any{"json": map[string]any{"field": "j", "add_to_root": true}}, map[string]any{"j": 42}},
		{map[string]any{"json": map[string]any{"field": "j", "add_to_root": true}}, map[string]any{"j": map[string]any{"k": "v"}}},
		{map[string]any{"json": map[string]any{"field": "j", "target_field": "out"}}, map[string]any{"j": 42}},
	}
	for _, jc := range jsonCases {
		sim([]any{jc.proc}, []any{map[string]any{"_id": "1", "_source": jc.src}}, nil, false)
	}

	// KV processor branches (escaped quotes in brackets, empty pairs, regex non-match, split error)
	sim([]any{map[string]any{"kv": map[string]any{"field": "m", "field_split": " ", "value_split": "[:=]", "strip_brackets": true}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"m": `[a="x\"y"  badpair b='z']`}}}, nil, false)
	sim([]any{map[string]any{"kv": map[string]any{"field": "m", "field_split": " ", "value_split": "=", "strip_brackets": true}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"m": `[unclosed="abc`}}}, nil, false)

	// Dot expander branches (scalar ancestor, leaf conflict, non-map path, nested dotted field)
	sim([]any{
		map[string]any{"dot_expander": map[string]any{"field": "a.b", "override": false}},
		map[string]any{"dot_expander": map[string]any{"field": "c.d", "override": false}},
		map[string]any{"dot_expander": map[string]any{"field": "x.y", "path": "not_a_map"}},
		map[string]any{"dot_expander": map[string]any{"field": "missing.p", "path": "no_such_path"}},
		map[string]any{"dot_expander": map[string]any{"field": "nested.sub.k"}},
	}, []any{map[string]any{"_id": "1", "_source": map[string]any{
		"a":         "scalar",
		"a.b":       1,
		"c":         map[string]any{"d": map[string]any{"e": 1}},
		"c.d":       "scalar_val",
		"not_a_map": "str",
		"nested":    map[string]any{"sub.k": "expanded"},
	}}}, nil, false)

	// urlencode / urldecode / bytes / html_strip missing & errors
	sim([]any{map[string]any{"urlencode": map[string]any{"field": "missing"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
	sim([]any{map[string]any{"urlencode": map[string]any{"field": "arr"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{123}}}}, nil, false)
	sim([]any{map[string]any{"urldecode": map[string]any{"field": "missing"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
	sim([]any{map[string]any{"urldecode": map[string]any{"field": "s"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"s": "%ZZ"}}}, nil, false)
	sim([]any{map[string]any{"urldecode": map[string]any{"field": "arr"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{"%ZZ"}}}}, nil, false)
	sim([]any{map[string]any{"urldecode": map[string]any{"field": "arr"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{123}}}}, nil, false)
	sim([]any{map[string]any{"urldecode": map[string]any{"field": "n"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"n": 123}}}, nil, false)
	sim([]any{map[string]any{"bytes": map[string]any{"field": "arr"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{"bad"}}}}, nil, false)
	sim([]any{map[string]any{"html_strip": map[string]any{"field": "missing"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)

	// date & date_index_name branches (UNIX_MS, UNIX, YYYY week-year, rounding y/M/w/d/h/m/s, array error)
	sim([]any{
		map[string]any{"date": map[string]any{"field": "ts", "formats": []any{"ISO8601"}, "output_format": "UNIX_MS", "target_field": "t_ms"}},
		map[string]any{"date": map[string]any{"field": "ts", "formats": []any{"ISO8601"}, "output_format": "UNIX", "target_field": "t_s"}},
		map[string]any{"date": map[string]any{"field": "ts", "formats": []any{"ISO8601"}, "output_format": "YYYY-ww", "target_field": "t_wy"}},
	}, []any{map[string]any{"_id": "1", "_source": map[string]any{"ts": "2026-05-03T12:34:56Z"}}}, nil, false)
	sim([]any{map[string]any{"date": map[string]any{"field": "ts_arr", "formats": []any{"ISO8601"}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"ts_arr": []any{"bad_date"}}}}, nil, false)
	for _, rnd := range []string{"y", "M", "w", "d", "h", "m", "s"} {
		for _, fmtStr := range []string{"yyyy-MM-dd", "UNIX_MS", "UNIX", "YYYY-ww"} {
			sim([]any{map[string]any{"date_index_name": map[string]any{"field": "ts", "date_rounding": rnd, "index_name_format": fmtStr, "index_name_prefix": "idx-"}}},
				[]any{map[string]any{"_id": "1", "_source": map[string]any{"ts": "2026-05-03T12:34:56Z"}}}, nil, false)
		}
	}

	// grok branches
	sim([]any{map[string]any{"grok": map[string]any{"field": "m", "patterns": []any{"%{WORD:w}"}, "pattern_definitions": map[string]any{"BAD": "("}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"m": "hi"}}}, nil, false)
	sim([]any{map[string]any{"grok": map[string]any{"field": "m", "patterns": []any{"%{WORD:w}"}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"m": []any{123}}}}, nil, false)
	sim([]any{map[string]any{"grok": map[string]any{"field": "m", "patterns": []any{"%{WORD:w}"}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"m": huge}}}, nil, false)
	sim([]any{map[string]any{
		"grok": map[string]any{
			"field":             "m",
			"patterns":          []any{"", "%{BAD[", "%{QS:[q][s]} %{WORD:w} %{WORD:w}"},
			"ecs_compatibility": "v1",
			"trace_match":       true,
		},
	}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"m": `'a\'b' one two`}}}, nil, false)
	sim([]any{map[string]any{
		"grok": map[string]any{
			"field":             "m",
			"patterns":          []any{"%{QS:q} %{DATA:num:int}"},
			"ecs_compatibility": "v1",
			"trace_match":       true,
		},
	}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"m": `'a\'b' notint`}}}, nil, false)
	sim([]any{map[string]any{
		"grok": map[string]any{
			"field":             "m",
			"patterns":          []any{"%{QS:q} %{WORD:w} %{WORD:w}"},
			"ecs_compatibility": "v1",
			"trace_match":       true,
		},
	}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"m": `'a\'b' one two`}}}, nil, false)

	// dedup, fingerprint, redact, attachment, csv, user_agent, uri_parts, registered_domain, network_direction, community_id, geoip, enrich
	sim([]any{map[string]any{"dedup": map[string]any{"field": "missing"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
	sim([]any{map[string]any{"fingerprint": map[string]any{"fields": []any{"a"}, "exclude_fields": []any{"b"}}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"a": 1}}}, nil, false)
	sim([]any{map[string]any{"fingerprint": map[string]any{"exclude_fields": []any{"nested"}, "method": "MURMUR3"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"nested": map[string]any{"sub": 1}, "keep": "v"}}}, nil, false)
	sim([]any{map[string]any{"fingerprint": map[string]any{"fields": []any{"a"}, "method": "NO_SUCH_ALGO"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"a": 1}}}, nil, false)

	sim([]any{map[string]any{"redact": map[string]any{"field": "m", "patterns": []any{"%{WORD:w}"}, "pattern_definitions": map[string]any{"BAD": "("}}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"m": "hi"}}}, nil, false)
	sim([]any{map[string]any{"redact": map[string]any{"field": "missing", "patterns": []any{"a"}, "ignore_missing": true}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
	sim([]any{map[string]any{"redact": map[string]any{"field": "missing", "patterns": []any{"a"}, "ignore_missing": false}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
	sim([]any{map[string]any{"redact": map[string]any{"field": "m", "patterns": []any{"", "("}}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"m": "hi"}}}, nil, false)
	sim([]any{map[string]any{"redact": map[string]any{"field": "m", "patterns": []any{"(?P<A>abc)tail"}}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"m": "abctail"}}}, nil, false)
	sim([]any{map[string]any{"redact": map[string]any{"field": "arr", "patterns": []any{"a"}}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{123}}}}, nil, false)
	sim([]any{map[string]any{"redact": map[string]any{"field": "arr", "patterns": []any{"("}}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{"hi"}}}}, nil, false)

	sim([]any{map[string]any{"attachment": map[string]any{"field": "missing"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
	sim([]any{map[string]any{"csv": map[string]any{"field": "c", "target_fields": []any{"f1", "f2"}, "separator": string([]byte{0xff}), "quote": string([]byte{0xff})}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"c": "a,b"}}}, nil, false)
	sim([]any{map[string]any{"user_agent": map[string]any{"field": "missing"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
	sim([]any{map[string]any{"user_agent": map[string]any{"field": "ua", "properties": []any{"os_name", "os_major", "os_minor"}}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"ua": "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0.1.2"}}}, nil, false)
	sim([]any{map[string]any{"uri_parts": map[string]any{"field": "u"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"u": "http://[::1]:badport/path"}}}, nil, false)
	sim([]any{map[string]any{"registered_domain": map[string]any{"field": "missing"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
	sim([]any{map[string]any{"registered_domain": map[string]any{"field": "d", "target_field": "out1"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"d": "co.uk"}}}, nil, false)
	sim([]any{map[string]any{"registered_domain": map[string]any{"field": "d", "target_field": "out2"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"d": "sub.app.co.uk"}}}, nil, false)
	sim([]any{map[string]any{"registered_domain": map[string]any{"field": "d", "target_field": "out3"}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"d": "sub.example.com"}}}, nil, false)

	// network_direction, community_id, geoip, enrich errors
	sim([]any{map[string]any{"network_direction": map[string]any{"source_ip": "src", "destination_ip": "dst", "internal_networks": []any{"bad_cidr"}}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"src": "10.0.0.1", "dst": "8.8.8.8"}}}, nil, false)
	sim([]any{map[string]any{"community_id": map[string]any{"source_ip": "missing", "ignore_missing": false}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
	sim([]any{map[string]any{"geoip": map[string]any{"field": "missing", "ignore_missing": false}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
	sim([]any{map[string]any{"enrich": map[string]any{"policy_name": "p", "field": "k", "target_field": "t", "max_matches": 999}}}, []any{map[string]any{"_id": "1", "_source": map[string]any{"k": "v"}}}, nil, false)

	// foreach branches: array with error after mutation, array with terminate/reroute, map with error/terminate/reroute/key delete/rename, missing/null
	sim([]any{map[string]any{"foreach": map[string]any{"field": "arr", "processor": map[string]any{"fail": map[string]any{"if": "ctx._ingest._value == 'bad'", "message": "stop"}}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{"ok", "bad"}}}}, nil, false)
	sim([]any{map[string]any{"foreach": map[string]any{"field": "arr", "processor": map[string]any{"uppercase": map[string]any{"field": "_ingest._value"}}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{"a", "b"}}}}, nil, false)
	sim([]any{map[string]any{"foreach": map[string]any{"field": "arr", "processors": []any{map[string]any{"terminate": map[string]any{}}}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{"a", "b"}}}}, nil, false)
	sim([]any{map[string]any{"foreach": map[string]any{"field": "arr", "processors": []any{map[string]any{"reroute": map[string]any{"destination": "new_idx"}}}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"arr": []any{"a", "b"}}}}, nil, false)
	sim([]any{map[string]any{"foreach": map[string]any{"field": "mp", "processor": map[string]any{"fail": map[string]any{"message": "boom"}}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"mp": map[string]any{"k": "v"}}}}, nil, false)
	sim([]any{map[string]any{"foreach": map[string]any{"field": "mp", "processor": map[string]any{"terminate": map[string]any{}}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"mp": map[string]any{"k1": "v1", "k2": "v2"}}}}, nil, false)
	sim([]any{map[string]any{"foreach": map[string]any{"field": "mp", "processor": map[string]any{"reroute": map[string]any{"destination": "new_idx"}}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"mp": map[string]any{"k1": "v1", "k2": "v2"}}}}, nil, false)
	sim([]any{map[string]any{"foreach": map[string]any{"field": "mp", "processor": map[string]any{"remove": map[string]any{"field": "_ingest._key"}}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"mp": map[string]any{"k1": "v1"}}}}, nil, false)
	sim([]any{map[string]any{"foreach": map[string]any{"field": "nullf", "processor": map[string]any{"set": map[string]any{"field": "x", "value": 1}}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"nullf": nil}}}, nil, false)
	sim([]any{map[string]any{"foreach": map[string]any{"field": "missingf", "processor": map[string]any{"set": map[string]any{"field": "x", "value": 1}}}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)

	// script, inference, circle, geo_grid branches
	sim([]any{map[string]any{"script": map[string]any{"inline": "ctx.x = 2; ctx._version = null;"}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"x": 1}}}, nil, false)
	sim([]any{map[string]any{"script": map[string]any{"source": "ctx.op = 'noop'; ctx._index = 'other_idx';"}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"x": 1}}}, nil, false)
	sim([]any{map[string]any{"script": map[string]any{"source": "ctx.self = ctx;"}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"x": 1}}}, nil, false)
	sim([]any{map[string]any{"inference": map[string]any{"model_id": "m1"}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{"x": 1}}}, nil, false)
	sim([]any{map[string]any{"circle": map[string]any{"field": "missing"}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
	sim([]any{map[string]any{"geo_grid": map[string]any{"field": "missing", "target_field": "g", "precision": 4}}},
		[]any{map[string]any{"_id": "1", "_source": map[string]any{}}}, nil, false)
}

func TestR68Top2Feat_EnrichAPIAndProcessor(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewES8Server(t)

	// Setup source indices for match, range, geo_match enrich policies
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_en_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"val":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_en_src/_doc/1?refresh=true", `{"k":"u1","val":"alice"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_en_src/_doc/2?refresh=true", `{"k":"u2","val":"bob"}`, http.StatusCreated)

	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_en_rng", `{"mappings":{"properties":{"ip_range":{"type":"ip_range"},"net":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_en_rng/_doc/1?refresh=true", `{"ip_range":{"gte":"10.0.0.0","lte":"10.0.0.255"},"net":"corp"}`, http.StatusCreated)

	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_en_geo", `{"mappings":{"properties":{"loc":{"type":"geo_shape"},"zone":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_en_geo/_doc/1?refresh=true", `{"loc":{"type":"envelope","coordinates":[[-10,10],[10,-10]]},"zone":"center"}`, http.StatusCreated)

	// _enrich/_stats method checks
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_enrich/_stats", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_enrich/_stats", ``, http.StatusOK)

	// _execute wrong method
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_enrich/policy/p1/_execute", ``, http.StatusMethodNotAllowed)

	// Empty policy name & validation errors
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_enrich/policy/", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_enrich/policy/p_bad_read", `{"match":{"indices":"r68_en_src","match_field":"","enrich_fields":["val"]}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_enrich/policy/p_bad_ef", `{"match":{"indices":"r68_en_src","match_field":"k","enrich_fields":[]}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_enrich/policy/p_bad_json", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_enrich/policy/p_bad_obj", `{"match":"not_obj"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_enrich/policy/p_no_type", `{"elasticsearch_version":"8.12.0"}`, http.StatusBadRequest)

	// Create with inner elasticsearch_version -> deprecation warning in ES8
	code, hdrs, _, _ := r68Top2FeatHTTP(t, h, http.MethodPut, "/_enrich/policy/p_match", `{"match":{"indices":"r68_en_src","match_field":"k","enrich_fields":["val"],"elasticsearch_version":"8.12.0"}}`)
	if code != http.StatusOK || hdrs.Get("Warning") == "" {
		t.Fatalf("expected 200 with deprecation Warning header, got code=%d hdr=%v", code, hdrs)
	}
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_enrich/policy/p_range", `{"range":{"indices":"r68_en_rng","match_field":"ip_range","enrich_fields":["net"]}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_enrich/policy/p_geo", `{"geo_match":{"indices":"r68_en_geo","match_field":"loc","enrich_fields":["zone"],"shape_relation":"intersects"}}`, http.StatusOK)

	// HEAD variations
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_enrich/policy/*", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_enrich/policy/p_match,%20", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_enrich/policy/no_match_*", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPatch, "/_enrich/policy/p_match", ``, http.StatusMethodNotAllowed)

	// Test executeEnrichProcessor BEFORE _execute (live search paths: slice match keys, range, geo_match, scan fallback)
	doc := map[string]any{"k": []any{"u1", "u2"}, "ip": "10.0.0.5", "pt": map[string]any{"lat": 0.0, "lon": 0.0}}
	// empty field / target_field
	if mut, err := executeEnrichProcessor(s, doc, map[string]any{"field": "", "target_field": "t"}); mut || err != nil {
		t.Fatalf("expected false,nil for empty field, got mut=%v err=%v", mut, err)
	}
	// bad shape_relation
	if _, err := executeEnrichProcessor(s, doc, map[string]any{"field": "k", "target_field": "t", "shape_relation": 123}); err == nil {
		t.Fatalf("expected error for non-string shape_relation")
	}
	if _, err := executeEnrichProcessor(s, doc, map[string]any{"field": "k", "target_field": "t", "shape_relation": "BOGUS"}); err == nil {
		t.Fatalf("expected error for invalid shape_relation")
	}
	// override=false with existing target
	docExist := map[string]any{"k": "u1", "t": "already"}
	if mut, err := executeEnrichProcessor(s, docExist, map[string]any{"field": "k", "target_field": "t", "override": false}); mut || err != nil {
		t.Fatalf("expected no-op when override=false and target exists, got mut=%v err=%v", mut, err)
	}
	// []any and []string enrich_fields, inline lookup & entries, max_matches > 1
	docLookup := map[string]any{"k": "u1"}
	if mut, err := executeEnrichProcessor(s, docLookup, map[string]any{
		"field": "k", "target_field": "out", "enrich_fields": []any{"val", ""},
		"lookup": map[string]any{"u1": map[string]any{"k": "u1", "val": "v1"}},
	}); !mut || err != nil {
		t.Fatalf("expected lookup enrich to succeed, got mut=%v err=%v", mut, err)
	}
	docSliceEF := map[string]any{"k": "u1"}
	if mut, err := executeEnrichProcessor(s, docSliceEF, map[string]any{
		"field": "k", "target_field": "out", "enrich_fields": []string{"val"},
		"entries": map[string]any{"u1": map[string]any{"k": "u1", "val": "v1"}},
	}); !mut || err != nil {
		t.Fatalf("expected []string enrich_fields + entries to succeed, got mut=%v err=%v", mut, err)
	}
	// Live unexecuted match policy with slice key + max_matches: 2
	docLiveMatch := map[string]any{"k": []any{"u1", "u2"}}
	if mut, err := executeEnrichProcessor(s, docLiveMatch, map[string]any{
		"policy_name": "p_match", "field": "k", "target_field": "out", "max_matches": 2,
	}); !mut || err != nil {
		t.Fatalf("expected live match enrich to succeed, got mut=%v err=%v", mut, err)
	}
	// Live unexecuted range & geo_match policies
	docLiveRange := map[string]any{"ip": "10.0.0.5"}
	if _, err := executeEnrichProcessor(s, docLiveRange, map[string]any{
		"policy_name": "p_range", "field": "ip", "target_field": "out_rng",
	}); err != nil {
		t.Fatalf("unexpected error in live range enrich: %v", err)
	}
	docLiveGeo := map[string]any{"pt": "POINT (0 0)"}
	if _, err := executeEnrichProcessor(s, docLiveGeo, map[string]any{
		"policy_name": "p_geo", "field": "pt", "target_field": "out_geo",
	}); err != nil {
		t.Fatalf("unexpected error in live geo enrich: %v", err)
	}
	// Synthetic fallback when no configured source
	docSynth := map[string]any{"k": "u1"}
	if mut, err := executeEnrichProcessor(nil, docSynth, map[string]any{
		"policy_name": "nonexistent_pol", "field": "k", "target_field": "out_synth",
	}); !mut || err != nil {
		t.Fatalf("expected synthetic enrich fallback, got mut=%v err=%v", mut, err)
	}

	// Execute policies & test snapshot execution
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_enrich/policy/p_match/_execute", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_enrich/policy/p_range/_execute", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_enrich/policy/p_geo/_execute", ``, http.StatusOK)

	// Snapshot docs for range and geo_match
	_, _ = executeEnrichProcessor(s, map[string]any{"ip": "10.0.0.5"}, map[string]any{"policy_name": "p_range", "field": "ip", "target_field": "out"})
	_, _ = executeEnrichProcessor(s, map[string]any{"pt": "POINT (0 0)"}, map[string]any{"policy_name": "p_geo", "field": "pt", "target_field": "out"})

	// DELETE empty name & wildcard not found
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_enrich/policy/", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_enrich/policy/no_such_*", ``, http.StatusNotFound)
}

func TestR68Top2Feat_Reindex(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewServer(t)

	// Setup source indices + closed/blocked indices + data stream + pipeline
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx_s1", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx_s2", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx_s1/_doc/1?routing=r1&refresh=true", `{"k":"a","n":10}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx_s1/_doc/2?routing=r2&refresh=true", `{"k":"b","n":20}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx_s2/_doc/3?refresh=true", `{"k":"c","n":5}`, http.StatusCreated)

	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx_closed", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx_closed/_close", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx_blocked", `{"settings":{"index.blocks.read":true,"index.blocks.write":true}}`, http.StatusOK)

	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/r68_ds_tpl", `{"index_patterns":["r68_rx_ds*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_data_stream/r68_rx_ds", ``, http.StatusOK)

	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_rx_fail_pipe", `{"processors":[{"fail":{"message":"pipe_failed"}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_rx_drop_pipe", `{"processors":[{"drop":{}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_rx_reroute_bad", `{"processors":[{"set":{"field":"_index","value":"bad_alias_target"}}]}`, http.StatusOK)

	// Validation error branches
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_s1","query":{"script":{"script":{"id":"missing_script"}}}},"dest":{"index":"r68_rx_d"}}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"bad","source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d","op_type":"bad"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d","version_type":"bad"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d","routing":"bad"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":""},"dest":{"index":""}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_closed"},"dest":{"index":"r68_rx_d"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_blocked"},"dest":{"index":"r68_rx_d"}}`, http.StatusForbidden)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex?slices=3&max_docs=2", `{"source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_ds"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_closed"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_blocked"}}`, http.StatusForbidden)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_s1"},"dest":{"index":"INVALID_UPPER"}}`, http.StatusBadRequest)

	// Multi-index + slice + routing array + global sort + dest.routing=discard / =custom
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex?max_docs=2", `{
		"source":{
			"index":["r68_rx_s1","r68_rx_s2"],
			"routing":["r1","r2"],
			"sort":[{"n":"desc"}],
			"slice":{"id":0,"max":2}
		},
		"dest":{"index":"r68_rx_d_global","routing":"=custom_r"}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex?slices=auto", `{
		"source":{"index":["r68_rx_s1","r68_rx_s2"]},
		"dest":{"index":"r68_rx_d_slices"}
	}`, http.StatusOK)

	// Reindex with script changing _index, _id="", _version, op="delete", and dest.routing=discard
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx_d_script", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx_d_script/_doc/1?refresh=true", `{"old":1}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex?scroll_size=1", `{
		"source":{"index":"r68_rx_s1","_source":{"excludes":["*"]}},
		"dest":{"index":"r68_rx_d_script","routing":"discard","version_type":"external"},
		"script":{"source":"if (ctx._id == '1') { ctx.op = 'delete'; } else { ctx._id = ''; ctx._version = null; }"}
	}`, http.StatusOK)

	// External version conflict on tombstone & existing doc (abort and proceed)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx_d_ext", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx_d_ext/_doc/1?version=5&version_type=external&refresh=true", `{"k":"hi"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"abort","source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d_ext","version_type":"external"}}`, http.StatusConflict)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"proceed","source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d_ext","version_type":"external"}}`, http.StatusOK)

	// Delete doc in dest with high external version -> tombstone conflict on reindex
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/r68_rx_d_ext/_doc/1?version=10&version_type=external&refresh=true", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"abort","source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d_ext","version_type":"external"}}`, http.StatusConflict)

	// Pipeline fail and drop
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d_pipe","pipeline":"r68_rx_fail_pipe"}}`, http.StatusBadRequest)
	respDrop := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d_pipe","pipeline":"r68_rx_drop_pipe"}}`, http.StatusOK)
	if n, _ := toInt64(respDrop["noops"]); n == 0 {
		t.Fatalf("expected noops > 0 from drop pipeline, got %v", respDrop)
	}

	// Destination alias filter conflict (abort + proceed)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx_d_al_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_rx_d_al_idx","alias":"r68_rx_d_al","filter":{"term":{"k":"only_this"}}}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"abort","source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d_al"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"proceed","source":{"index":"r68_rx_s1"},"dest":{"index":"r68_rx_d_al"}}`, http.StatusOK)

	// Zero matched docs auto-creates empty destination index
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rx_s1","query":{"term":{"k":"no_such_val"}}},"dest":{"index":"r68_rx_empty_dest"}}`, http.StatusOK)
	s.mu.RLock()
	_, okEmptyDest := s.indices["r68_rx_empty_dest"]
	s.mu.RUnlock()
	if !okEmptyDest {
		t.Fatalf("expected r68_rx_empty_dest to be auto-created on zero matches")
	}
	_ = s
}

func TestR68Top2Feat_Rollover_TermsEnum_ExplainDoc(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewES8Server(t)

	// ---- handleRollover ----
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ro_al/_rollover", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_al/_rollover?dry_run=bogus", ``, http.StatusBadRequest)
	r68Top2FeatDirect(t, s.handleRollover, http.MethodPost, "/_rollover", `{}`, map[string]string{"alias": ""})

	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ro_concrete", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_concrete/_rollover", `{}`, http.StatusBadRequest)

	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ro-000001", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_ro-000001","alias":"r68_ro_al","is_write_index":true}}]}`, http.StatusOK)
	// Invalid settings & existing new_index & alias collision
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_al/_rollover", `{"settings":{"index.number_of_shards":-1}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_al/_rollover/r68_ro-000001", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_al/_rollover/r68_ro_bad_al", `{"aliases":{"r68_ro-000001":{}}}`, http.StatusBadRequest)

	// Rollover with mappings, settings (default/final pipeline), and extra aliases
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/p1", `{"processors":[]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/p2", `{"processors":[]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/dp", `{"processors":[]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/fp", `{"processors":[]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_al/_rollover", `{
		"mappings":{"properties":{"extra":{"type":"keyword"}}},
		"settings":{"index.default_pipeline":"p1","index.final_pipeline":"p2"},
		"aliases":{"r68_ro_extra":{}}
	}`, http.StatusOK)
	// Second rollover: auto newIdx collision if pre-created
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ro-000003", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_al/_rollover", `{}`, http.StatusBadRequest)

	// Data stream rollover + regular alias clearing pipelines
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/r68_ro_ds_tpl", `{"index_patterns":["r68_ro_ds*"],"data_stream":{},"template":{"settings":{"index.default_pipeline":"dp","index.final_pipeline":"fp"},"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_data_stream/r68_ro_ds", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_ds/_rollover", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ro_clr-000001", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_ro_clr-000001","alias":"r68_ro_clr"}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_clr/_rollover", `{"settings":{"index.default_pipeline":"","index.final_pipeline":""}}`, http.StatusOK)

	// ---- handleTermsEnum ----
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_te_idx", `{"mappings":{"properties":{"ver":{"type":"version"},"fl":{"type":"flattened"},"kw":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_doc/1?refresh=true", `{"ver":"1.2.0","fl":{"sub":"x"},"kw":"Alpha"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_doc/2?refresh=true", `{"ver":"1.10.0","fl":{"sub":"y"},"kw":"beta"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_te_idx","alias":"r68_te_al","filter":{"term":{"kw":"Alpha"}}}}]}`, http.StatusOK)

	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/r68_te_idx/_terms_enum", `{"field":"kw"}`, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_terms_enum?timeout=2m", `{"field":"kw"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_terms_enum?timeout=bogus", `{"field":"kw"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_terms_enum", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_terms_enum", `{"field":"kw","timeout":123}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_terms_enum", `{"field":"kw","timeout":"2m"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_terms_enum", `{"field":"kw","timeout":"bogus"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_terms_enum", fmt.Sprintf(`{"field":"kw","size":%d}`, maxTermsEnumSize+1), http.StatusBadRequest)
	r68Top2FeatDirect(t, s.handleTermsEnum, http.MethodPost, "/_terms_enum", `{"field":"ver","search_after":"1.2.0"}`, nil)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_al/_terms_enum", `{"field":"kw","case_insensitive":true,"search_after":"a","size":1}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_terms_enum", `{"field":"fl.sub"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_terms_enum", `{"field":"kw","search_after":"Alpha","size":1}`, http.StatusOK)

	// ---- handleExplainDoc ----
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ex_idx", `{"mappings":{"_routing":{"required":true},"properties":{"msg":{"type":"text"},"num":{"type":"long"},"arr":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ex_idx/_doc/1?routing=rt1&refresh=true", `{"msg":"hello world","num":10,"arr":["a","b"]}`, http.StatusCreated)

	// Invalid read index resolution & URI param error & missing routing & wrong routing
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ex_idx,r68_te_idx/_explain/1", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ex_idx/_explain/1?routing=rt1&lenient=bogus", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ex_idx/_explain/1", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ex_idx/_explain/1?routing=wrong", ``, http.StatusNotFound)
	// Invalid runtime mapping error in explain
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ex_idx/_explain/1?routing=rt1", `{"runtime_mappings":{"a":{"type":"keyword","script":"emit(doc['b'].value)"},"b":{"type":"keyword","script":"emit(doc['a'].value)"}}}`, http.StatusBadRequest)
	// script_score + post_filter + min_score + boost + stored_fields
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ex_idx/_explain/1?routing=rt1&stored_fields=arr,msg", `{
		"query":{"script_score":{"query":{"term":{"msg":"hello"}},"script":{"source":"_score * 2"},"min_score":100.0}}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ex_idx/_explain/1?routing=rt1", `{
		"query":{"function_score":{"functions":[{"weight":2}],"min_score":100.0}}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ex_idx/_explain/1?routing=rt1", `{
		"query":{"match_all":{"boost":2.5}},
		"post_filter":{"term":{"num":999}}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ex_idx/_explain/1?routing=rt1", `{
		"query":{"match_all":{"boost":2.5}},
		"min_score":99.0
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ex_idx/_explain/1?routing=rt1", `{
		"query":{"match_all":{"boost":2.5}}
	}`, http.StatusOK)
}

func TestR68Top2Feat_SecurityAPI_RBAC_QueryDSL(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewServer(t)

	// Open mode checks before security is configured
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/user/_password", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/_password", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/_password", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/_has_privileges", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/_has_privileges", `{"cluster":["monitor"]}`, http.StatusOK)

	// Create roles & users (including disabled user, limited user, admin user)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_security/role", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/role", `{"roles":"bad"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/role", `{"roles":{}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/role", `{"roles":{"bad":"not_obj","r_ok":{"cluster":["monitor"]}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/role", `{"roles":{"r_ok":{"cluster":["monitor"]}}}`, http.StatusOK) // noop
	r68Top2FeatMustHTTP(t, h, http.MethodPatch, "/_security/role", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/role", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/role?names=r_ok,no_such", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r_reader", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r_reader", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r_reader", `{"cluster":["monitor"],"indices":[{"names":["r68_sec_*"],"privileges":["read"]}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r_key_own", `{"cluster":["manage_own_api_key","read_security"]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r_admin", `{"cluster":["all"],"indices":[{"names":["*"],"privileges":["all"]}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/role/r_reader", ``, http.StatusOK)

	// Users + password endpoints
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/admin_u", `{"password":"pw1","roles":["r_admin"]}`, http.StatusOK)
	adminAuth := r68Top2FeatBasic("admin_u", "pw1")
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/u1", `{"password":"pw1","roles":["r_reader","r_key_own"]}`, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/u1", `{"roles":["r_reader","r_key_own"]}`, http.StatusOK, adminAuth) // update preserving hash
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/u1", `{bad`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/u_disabled", `{"password":"pw1","roles":["r_reader"],"enabled":false}`, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/user/u1,%20,u_disabled", ``, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_security/user/u1", ``, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_security/user/no_such", ``, http.StatusNotFound, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/elastic/_password", `{bad`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/elastic/_password", `{}`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/elastic/_password", `{"password":"elastic_pw"}`, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/_password", `{"password":"u1_pw2"}`, http.StatusOK, r68Top2FeatBasic("u1", "pw1"))
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/elastic/_has_privileges", `{"cluster":["all"]}`, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/_has_privileges", `{"cluster":["monitor"]}`, http.StatusUnauthorized)

	// Privileges API
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_security/privilege/_builtin", ``, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/privilege", `{bad`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/privilege", `{"bad":"not_obj","app1":{"p1":{"actions":["read"]}}}`, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/privilege/app1/p1,%20,missing", ``, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/privilege/app1/p1,%20", ``, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPatch, "/_security/privilege/app1/p1", ``, http.StatusMethodNotAllowed, adminAuth)

	// OAuth2 tokens & grant_type paths
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{bad`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{}`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"unknown"}`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"no_such","password":"x"}`, http.StatusUnauthorized, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"u_disabled","password":"pw1"}`, http.StatusUnauthorized, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"u1","password":"wrong"}`, http.StatusUnauthorized, adminAuth)
	tokResp := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"admin_u","password":"pw1"}`, http.StatusOK, adminAuth)
	accTok, _ := tokResp["access_token"].(string)
	refTok, _ := tokResp["refresh_token"].(string)

	// client_credentials with client_id / client_secret
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials","client_id":"u1","client_secret":"u1_pw2"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, http.StatusUnauthorized)
	// refresh_token missing / invalid / valid
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"refresh_token"}`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"refresh_token","refresh_token":"bogus"}`, http.StatusUnauthorized, adminAuth)
	refResp := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":"%s"}`, refTok), http.StatusOK, adminAuth)
	accTok2, _ := refResp["access_token"].(string)

	// Service tokens & credentials
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/service/elastic/kibana", ``, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/service/elastic/kibana/credential/token/t1", ``, http.StatusForbidden, r68Top2FeatBasic("u1", "u1_pw2"))
	svcTokResp := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/service/elastic/kibana/credential/token", ``, http.StatusOK, adminAuth)
	svcTokMap, _ := svcTokResp["token"].(map[string]any)
	svcTokVal, _ := svcTokMap["value"].(string)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_security/service/elastic/kibana/credential", ``, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/service/elastic/kibana/credential", ``, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/service/elastic/kibana/credential/token/t1", ``, http.StatusForbidden, r68Top2FeatBasic("u1", "u1_pw2"))

	// API Key create, grant (password & access_token), get, query DSL, invalidate
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key/k1/_clear_cache", ``, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/api_key/k1/_clear_cache", ``, http.StatusMethodNotAllowed, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/_clear_api_key_cache", ``, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"access_token"}`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"access_token","access_token":"abc","client_authentication":{}}`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"bogus"}`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", fmt.Sprintf(`{"grant_type":"access_token","access_token":"%s","api_key":{"name":"ak_oauth"}}`, accTok2), http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", fmt.Sprintf(`{"grant_type":"access_token","access_token":"%s","api_key":{"name":"ak_svc"}}`, svcTokVal), http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"access_token","access_token":"invalid_tok","api_key":{"name":"x"}}`, http.StatusUnauthorized, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"u1","password":"u1_pw2","run_as":"admin_u","api_key":{"name":"x"}}`, http.StatusForbidden, adminAuth)

	// Restricted API key
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r_grant_only", `{"cluster":["grant_api_key"]}`, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/u_grant_only", `{"password":"pw1","roles":["r_reader","r_grant_only"]}`, http.StatusOK, adminAuth)
	u1KeyResp := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"u1_key","expiration":"10s","role_descriptors":{"r":{"cluster":["manage_own_api_key"]}}}`, http.StatusOK, r68Top2FeatBasic("u1", "u1_pw2"))
	u1KeyEnc, _ := u1KeyResp["encoded"].(string)
	u1KeyID, _ := u1KeyResp["id"].(string)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"u_grant_only","password":"pw1","api_key":{"name":"exceed_key","role_descriptors":{"r":{"cluster":["all"]}}}}`, http.StatusForbidden, r68Top2FeatBasic("u_grant_only", "pw1"))
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/api_key?with_limited_by=true", ``, http.StatusForbidden, r68Top2FeatAPIKey(u1KeyEnc))
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/api_key?active_only=true&with_limited_by=true", ``, http.StatusOK, adminAuth)

	// _security/_query/{api_key,user,role} (handleSecurityQueryDSL)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/_query/user", ``, http.StatusMethodNotAllowed, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/_query/user", `{bad`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/_query/api_key", `{}`, http.StatusUnauthorized)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/_query/api_key", `{"with_limited_by":true}`, http.StatusForbidden, r68Top2FeatAPIKey(u1KeyEnc))
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/_query/user", `{"query":"bad"}`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/_query/user", `{"query":{"unknown_q":{}}}`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/_query/user", `{"with_profile_uid":true,"sort":[{"username":"desc"}],"search_after":["u_disabled"],"aggs":{"by_en":{"terms":{"field":"enabled"}}}}`, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/_query/api_key", `{"with_limited_by":true,"sort":[{"creation":"asc"}],"search_after":[0],"aggregations":{"by_u":{"terms":{"field":"username"}}}}`, http.StatusOK, adminAuth)

	// Delete API key unauthorized & authorized
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/api_key", `{bad`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/api_key", `{"username":"admin_u"}`, http.StatusForbidden, r68Top2FeatBasic("u1", "u1_pw2"))
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/api_key", `{"realm_name":"default_native"}`, http.StatusForbidden, r68Top2FeatBasic("u1", "u1_pw2"))
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/api_key", fmt.Sprintf(`{"ids":["%s"]}`, u1KeyID), http.StatusOK, adminAuth)

	// Delete OAuth2 token branches
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", `{bad`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", `{}`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", `{"token":"not_found"}`, http.StatusNotFound, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", fmt.Sprintf(`{"token":"%s"}`, accTok), http.StatusNotFound, adminAuth) // already rotated by refresh
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", fmt.Sprintf(`{"refresh_token":"%s"}`, refTok), http.StatusNotFound, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/oauth2/token", `{"realm_name":"default_native"}`, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPatch, "/_security/oauth2/token", ``, http.StatusMethodNotAllowed, adminAuth)

	// Role mapping HEAD & comma/wildcard
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_security/role_mapping", ``, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role_mapping/rm1", `{"roles":[]}`, http.StatusBadRequest, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role_mapping/rm1", `{"roles":["r_reader"],"role_templates":[{"template":{"source":"r_reader"}}]}`, http.StatusOK, adminAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/role_mapping/rm1,%20,rm*", ``, http.StatusOK, adminAuth)

	// Direct checkDynamicRBACR67 branches
	reqEmpty := httptest.NewRequest(http.MethodGet, "/", nil)
	if ok := s.checkDynamicRBACR67(httptest.NewRecorder(), reqEmpty, &securityPrincipalR67{username: "u1", roles: []string{"r_reader"}}); !ok {
		t.Fatalf("expected root path allowed")
	}
	for _, tc := range []struct {
		method string
		path   string
		roles  []string
		want   bool
	}{
		{http.MethodGet, "/_xpack/usage", []string{"r_reader"}, true},
		{http.MethodGet, "/_xpack/security/user/admin_u", []string{"r_reader"}, false},
		{http.MethodGet, "/_connector/_secret/s1", []string{"r_reader"}, false},
		{http.MethodPost, "/_connector/_secret/s1", []string{"r_reader"}, false},
		{http.MethodGet, "/_connector/c1", []string{"r_reader"}, true},
		{http.MethodGet, "/_query_rules/q1", []string{"r_reader"}, false},
		{http.MethodPost, "/_application/analytics/a1/event", []string{"r_reader"}, false},
		{http.MethodGet, "/_application/analytics/a1", []string{"r_reader"}, false},
		{http.MethodPost, "/_application/search_application/sa1/_search", []string{"r_reader"}, false},
		{http.MethodPost, "/_recovery", []string{"r_reader"}, false},
		{http.MethodPost, "/_recovery", []string{"r_admin"}, true},
		{http.MethodGet, "/_cat/indices", []string{"r_reader"}, true},
		{http.MethodGet, "/_mapping", []string{"r_reader"}, true},
		{http.MethodPut, "/_settings", []string{"r_reader"}, false},
		{http.MethodPost, "/_cache/clear", []string{"r_reader"}, false},
		{http.MethodGet, "/uncreated_idx/_search", []string{"r_reader"}, false},
		{http.MethodGet, "/_cat/indices", []string{"fleet_unprivileged"}, false},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		got := s.checkDynamicRBACR67(rec, req, &securityPrincipalR67{username: "testu", roles: tc.roles})
		if got != tc.want {
			t.Fatalf("%s %s roles=%v: expected %v, got %v", tc.method, tc.path, tc.roles, tc.want, got)
		}
	}
	_ = r68Top2FeatBearer(accTok2)
}

func TestR68Top2Feat_Transform_CCR_TextStructure_ML(t *testing.T) {
	t.Parallel()
	_, h := r68Top2FeatNewServer(t)

	// ---- Transform & TransformAction ----
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_tr_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"long"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_transform/_upgrade", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_transform/_node_stats", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/_node_stats", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_transform/", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_transform/"+strings.Repeat("a", 65), `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_transform/tr1", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_transform/tr1", `{"source":{"index":"r68_tr_src"},"dest":{"index":"r68_tr_dst"},"pivot":{"group_by":{"k":{"terms":{"field":"k"}}},"aggregations":{"cnt":{"value_count":{"field":"v"}}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_transform?from=-1", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_transform?size=2000", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_transform/missing?allow_no_match=false", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_transform/missing", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_transform/tr1?for_export=true", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPatch, "/_transform/tr1", ``, http.StatusMethodNotAllowed)

	// Transform actions
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_transform/tr1/_start", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/tr1/_start?from=", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/tr1/_start?from=bad_date", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/tr1/_start?from=2026-01-01T00:00:00Z", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_transform/tr1/_stop", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_transform/tr1/_update", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/tr1/_update", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/tr1/_update", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/missing/_update", `{"description":"d"}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_tr_tmp_pipe", `{"processors":[]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/tr1/_update", `{"dest":{"index":"r68_tr_dst","pipeline":"r68_tr_tmp_pipe"}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_ingest/pipeline/r68_tr_tmp_pipe", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/tr1/_start", ``, http.StatusBadRequest) // missing pipeline
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/tr1/_update", `{"dest":{"index":"r68_tr_dst"}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_transform/tr1/_reset", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/missing/_reset", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/tr1/_reset", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_transform/tr1/_schedule_now", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/_all/_schedule_now", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/missing/_schedule_now", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_transform/tr1/_schedule_now", ``, http.StatusOK)

	// ---- CCR ----
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ccr_f/_ccr/follow", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ccr_f/_ccr/follow", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ccr_f/_ccr/follow", `{"remote_cluster":"rc"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ccr_f/_ccr/info", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ccr_f/_ccr/info", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ccr_f/_ccr/stats", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ccr_f/_ccr/stats", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ccr_f/_ccr/pause_follow", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ccr_f/_ccr/resume_follow", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ccr_f/_ccr/unfollow", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ccr_f/_ccr/forget_follower", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ccr/stats", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ccr/auto_follow/af1/_pause", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ccr/auto_follow/af1/_unknown", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ccr/auto_follow/", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ccr/auto_follow/af1", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ccr/auto_follow/af1", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_ccr/auto_follow/", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPatch, "/_ccr/auto_follow/af1", ``, http.StatusMethodNotAllowed)

	// ---- TextStructureAPI ----
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_text_structure/test_grok_pattern", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_text_structure/test_grok_pattern", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_text_structure/test_grok_pattern", `{"grok_pattern":""}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_text_structure/test_grok_pattern", `{"grok_pattern":"%{WORD:w}"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_text_structure/test_grok_pattern", `{"grok_pattern":"%{INT:i:int} %{NUMBER:f:float}","messages":["42 3.14"]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_text_structure/test_grok_pattern", `{"grok_pattern":"%{WORD:w}","text":["hello"]}`, http.StatusOK)
	for _, cs := range []string{"UTF8", "ASCII", "LATIN1", "UTF-16"} {
		r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_text_structure/find_structure?explain=true&charset="+cs, `[{"time":1700000000,"v":1.5},{"time":1700000060,"v":2}]`, http.StatusOK)
	}
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_text_structure/find_structure?charset=BAD_CS", `hello`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_text_structure/find_structure", `[1,2]`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_text_structure/find_message_structure", `{"lines":["a,b","1,2"]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_text_structure/find_field_structure?index=r68_tr_src&field=k", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_text_structure/unknown", ``, http.StatusNotFound)

	// ---- ML Datafeeds ----
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/datafeeds/_stats", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ml/datafeeds/missing/_stats", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ml/datafeeds/_stats", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/datafeeds/_stats", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/datafeeds/", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/datafeeds/df1", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/datafeeds/df1", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/anomaly_detectors/j1", `{"analysis_config":{"detectors":[{"function":"count"}]}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/datafeeds/df1", `{"job_id":"j1"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ml/datafeeds/missing", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ml/datafeeds/df1", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/datafeeds/df1/_start", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/datafeeds/df1/_stop", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/datafeeds/df1/_update", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/datafeeds/df1/_update", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_ml/datafeeds/df1/_preview", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ml/datafeeds/df1/_preview", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_ml/datafeeds/_preview", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ml/datafeeds/_preview", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_ml/datafeeds/", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPatch, "/_ml/datafeeds/df1", ``, http.StatusMethodNotAllowed)

	// ---- ML TrainedModelSubRoute ----
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1", `{"input":{"field_names":["x"]},"definition":{"trained_model":{"tree":{"feature_names":["x"],"tree_structure":[{"node_index":0,"leaf_value":1.0}]}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm2", `{"input":{"field_names":["x"]},"definition":{"trained_model":{"tree":{"feature_names":["x"],"tree_structure":[{"node_index":0,"leaf_value":2.0}]}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/trained_models/tm1/deployment/_start", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_start", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/trained_models/missing/deployment/_start", `{}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_start", `{"deployment_id":"dep1","number_of_allocations":1,"threads_per_allocation":1,"queue_capacity":64,"priority":"low"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/trained_models/tm1/deployment/_update", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_update", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/trained_models/missing/deployment/_update", `{}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_update", `{"priority":"high"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_bogus", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/trained_models/tm1/deployment/_cache/_clear", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_cache/_clear", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm2/deployment/_cache/_clear", ``, http.StatusNotFound) // no deployment
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_cache/_clear", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/trained_models/tm1/deployment/_stop", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/trained_models/tm1/deployment/_stop", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1/model_aliases/al_one", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm2/model_aliases/al_one", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_ml/trained_models/tm2/model_aliases/al_one", ``, http.StatusConflict)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_ml/trained_models/tm2/model_aliases/missing_al", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPatch, "/_ml/trained_models/tm1/model_aliases/al_one", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/trained_models/tm1/definition/p0", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1/definition/p0", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/trained_models/missing/definition/p0", `{}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1/definition/p0", `{"ok":true}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ml/trained_models/missing/vocabulary", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ml/trained_models/tm1/vocabulary", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_ml/trained_models/tm1/vocabulary", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1/vocabulary", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1/vocabulary", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/trained_models/missing/vocabulary", `{"vocabulary":["a"]}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/trained_models/tm1/vocabulary", `{"vocabulary":["a","b"]}`, http.StatusOK)
}

func TestR68Top2Feat_FieldCaps_Templates_Downsample_ESQL(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewES8Server(t)

	// ---- handleFieldCapsRound61 ----
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_fc_1", `{
		"settings":{"index.mode":"time_series","index.routing_path":["dim1"]},
		"mappings":{
			"runtime":{
				"rt_comp":{"type":"composite","fields":{"sub_kw":{"type":"keyword"}}}
			},
			"properties":{
				"@timestamp":{"type":"date"},
				"dim1":{"type":"keyword","time_series_dimension":true,"meta":{"unit":"id"},"fields":{"kw":{"type":"keyword","time_series_dimension":true}}},
				"g1":{"type":"double","time_series_metric":"gauge","fields":{"g2":{"type":"double","time_series_metric":"gauge"}}},
				"sayt":{"type":"search_as_you_type"},
				"al_ok":{"type":"alias","path":"dim1"},
				"obj":{"properties":{"child":{"type":"boolean"}}},
				"txt":{"type":"text","fields":{"keyword":{"type":"keyword","enabled":false}}}
			}
		}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_fc_2", `{"mappings":{"properties":{"created_at":{"type":"long"},"b":{"type":"boolean"},"d":{"type":"double"},"s":{"type":"text"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_1/_doc?refresh=true", `{"@timestamp":"2026-05-01T00:00:00Z","dim1":"d1","g1":1.5,"obj":{"child":true},"txt":"hi","dyn_arr":[]}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_2/_doc/1?refresh=true", `{"created_at":1000,"b":true,"d":2.5,"s":"hello"}`, http.StatusCreated)

	// Runtime mappings cycle & inline script
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_1/_field_caps", `{"runtime_mappings":{"a":{"type":"keyword","script":"emit(doc['b'].value)"},"b":{"type":"keyword","script":"emit(doc['a'].value)"}}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_1/_field_caps", `{"runtime_mappings":{"rt_in":{"type":"keyword","script":{"inline":"emit('ok')"}}},"types":["keyword",""]}`, http.StatusOK)
	// Negative pattern with empty segment, include_empty_fields=false, include_unmapped=true, specific unmapped field
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/-no_such,/_field_caps?expand_wildcards=open", `{
		"fields":["missing_explicit","*"],
		"include_empty_fields":false,
		"include_unmapped":true,
		"index_filter":{"range":{"@timestamp":{"gte":"2020-01-01"}}}
	}`, http.StatusOK)

	// ---- handleComposableOrLegacyTemplateRound58 ----
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_index_template", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/t_bad", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/t_bad_lc", `{"index_patterns":["x*"],"template":{"lifecycle":{"data_retention":"invalid"}}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/t_miss_comp", `{"index_patterns":["x*"],"composed_of":["missing_comp"]}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/t_bad_map", `{"index_patterns":["x*"],"template":{"mappings":{"properties":{"f":{"type":"no_such_type"}}}}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/t_empty_pat", `{"index_patterns":[""]}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/t_ok", `{"index_patterns":["r68_tpl_*","-r68_tpl_ex*"],"data_stream":{},"priority":10,"version":1,"template":{"lifecycle":{"data_retention":"7d"}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/t_overlap", `{"index_patterns":["r68_tpl_*"],"priority":10}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/t_ok", `{"index_patterns":["r68_tpl_*"],"priority":11}`, http.StatusOK) // clears version & lifecycle
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_index_template/t_ok,%20", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_index_template/logs", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_index_template/missing_tpl", ``, http.StatusNotFound)
	r68Top2FeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleComposableOrLegacyTemplateRound58(w, r, "t_ok,missing_tpl")
	}, http.MethodGet, "/_index_template/t_ok,missing_tpl", ``, nil)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_index_template/", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_index_template/no_match_*", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPatch, "/_index_template/t_ok", ``, http.StatusMethodNotAllowed)

	// Legacy template with typed mapping & include_type_name
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_template/leg1", `{"index_patterns":["leg_*"],"mappings":{"_doc":{"properties":{"a":{"type":"keyword"}}}}}`, http.StatusBadRequest)
	r68Top2FeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleComposableOrLegacyTemplateRound58(w, r, "leg1")
	}, http.MethodPut, "/_template/leg1?include_type_name=true", `{"index_patterns":["leg_*"],"mappings":{"_doc":{"properties":{"a":{"type":"keyword"}}}}}`, nil)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_template/missing_leg", ``, http.StatusNotFound)
	r68Top2FeatDirect(t, func(w http.ResponseWriter, r *http.Request) {
		s.handleComposableOrLegacyTemplateRound58(w, r, "leg1,missing_leg")
	}, http.MethodGet, "/_template/leg1,missing_leg", ``, nil)

	// ---- serveDownsampleIndexRound63 ----
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_1/_downsample/", `{"fixed_interval":"1h"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_1/_downsample/BAD_NAME", `{"fixed_interval":"1h"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_1/_downsample/r68_ds_1", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_1/_downsample/r68_fc_1", `{"fixed_interval":"1h"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_1/_downsample/failed-downsample-test", `{"fixed_interval":"1h"}`, http.StatusInternalServerError)

	// TSDB index via indexCustomSettings["index"]["mode"] + coarse date + pre-1970 negative ts + empty array/map dims + gauge + counter
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ds_src", `{
		"settings":{"index":{"mode":"time_series","routing_path":["dim"]}},
		"mappings":{"properties":{
			"@timestamp":{"type":"date","format":"yyyy-MM-dd"},
			"dim":{"type":"keyword","time_series_dimension":true},
			"dim2":{"type":"keyword","time_series_dimension":true},
			"g":{"type":"double","time_series_metric":"gauge"},
			"c":{"type":"long","time_series_metric":"counter"}
		}}
	}`, http.StatusOK)
	// Inject a doc with pre-epoch date, empty dim2 array, and gauge/counter values
	s.mu.Lock()
	if s.indexCustomSettings["r68_ds_src"] == nil {
		s.indexCustomSettings["r68_ds_src"] = map[string]any{}
	}
	s.indexCustomSettings["r68_ds_src"]["index"] = map[string]any{"mode": "time_series", "blocks.read": false}
	s.mu.Unlock()
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ds_src/_doc?refresh=true", `{"@timestamp":"1969-12-30","dim":"d1","dim2":[],"g":10.5,"c":3,"_doc_count":2}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ds_src/_doc?refresh=true", `{"@timestamp":"2026-05-01","dim":"d1","dim2":"x","g":20.5,"c":7}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ds_src/_downsample/r68_ds_out", `{"fixed_interval":"1d"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ds_out/_downsample/r68_ds_out2", `{"fixed_interval":"7d"}`, http.StatusOK)

	// ---- executeESQLQueryEngine ----
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_esql_idx", `{
		"settings":{"index.mode":"time_series","index.routing_path":["env"]},
		"mappings":{"dynamic":false,"properties":{
			"@timestamp":{"type":"date"},
			"env":{"type":"keyword","time_series_dimension":true},
			"host":{"type":"keyword"},
			"cnt":{"type":"long","time_series_metric":"counter"},
			"ck":{"type":"constant_keyword","value":"const_v"},
			"gp":{"type":"geo_point"},
			"agg":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"],"default_metric":"min"},
			"txt":{"type":"text","fields":{"keyword":{"type":"keyword"}}}
		}}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_esql_idx/_doc?refresh=true", `{"@timestamp":"2026-05-01T00:00:00Z","env":"prod","host":"h1","cnt":5,"gp":"10,20","txt":"hello"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_esql_idx/_doc?refresh=true", `{"@timestamp":"2026-05-01T01:00:00Z","env":"prod","cnt":9,"txt":"world"}`, http.StatusCreated)

	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"ROW 1 + 2, \"abc\""}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query?columnar=true&keep_on_completion=false", `{"query":"FROM r68_esql_idx METADATA _ignored, _source | | EVAL x = txt.keyword, ck | KEEP host, x, | RENAME bad_no_as, x AS x2 | SORT host ASC NULLS LAST, x2 DESC NULLS FIRST"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_idx | STATS COUNT_DISTINCT(_source)"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_idx | STATS VALUES(gp)"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_idx | STATS MAX(agg)"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_idx | STATS MAX(no_such_col)"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_idx | STATS COUNT(*) BY cnt"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_idx | STATS COUNT(*) BY no_such_col"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_idx | EVAL cnt"}`, http.StatusBadRequest)

	// Touch unused schema/esast/time imports cleanly if needed
	_ = schema.DorisString
	_ = esast.Query{}
	_ = time.UTC
}

func TestR68Top2Feat_ExtraCoverage(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewES8Server(t)

	// ---- 1. Remote & Edge Reindex (handleReindex + executeRemoteReindexRound61) ----
	scrollHits := 0
	s.SetStaticRemoteReindexWhitelist("remote.test:9200")
	s.SetRemoteReindexTransport(roundTripperFuncRound61(func(r *http.Request) (*http.Response, error) {
		resp := func(code int, body string) *http.Response {
			return &http.Response{
				StatusCode: code,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
			}
		}
		switch {
		case strings.Contains(r.URL.Path, "/_search/scroll"):
			if r.Method == http.MethodDelete {
				return resp(http.StatusOK, `{"succeeded":true}`), nil
			}
			scrollHits++
			if scrollHits == 1 {
				return resp(http.StatusOK, `{"_scroll_id":"sc1","hits":{"total":{"value":2},"hits":[{"_id":"r2","_source":{"k":"v2"}}]}}`), nil
			}
			return resp(http.StatusOK, `{"_scroll_id":"sc1","hits":{"total":{"value":2},"hits":[]}}`), nil
		case strings.Contains(r.URL.Path, "/_search"):
			return resp(http.StatusOK, `{"_scroll_id":"sc1","hits":{"total":{"value":2},"hits":[{"_id":"r1","_source":{"k":"v1"}}]}}`), nil
		default:
			return resp(http.StatusNotFound, `{}`), nil
		}
	}))
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"http://remote.test:9200","headers":{"X-Test":"1"}},"index":"rem_idx","size":1},"dest":{"index":"r68_rem_dst"}}`, http.StatusOK)
	// Remote whitelist reject
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"http://other.test:9200"},"index":"rem_idx"},"dest":{"index":"r68_rem_dst"}}`, http.StatusBadRequest)

	// Reindex local edge cases: global sort with script_score + unrefreshed doc + delete branches
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx2_s1", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx2_s2", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx2_s1/_doc/1?routing=rtA&refresh=true", `{"k":"a","n":1}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx2_s1/_doc/2?routing=rtB&refresh=true", `{"k":"b","n":2}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx2_s2/_doc/3?refresh=true", `{"k":"c","n":3}`, http.StatusCreated)

	// Global sort with script_score & source.size
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex?max_docs=2", `{
		"source":{
			"index":["r68_rx2_s1","r68_rx2_s2"],
			"size":2,
			"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"_score + doc['n'].value"}}},
			"sort":[{"_score":{"order":"desc"}}]
		},
		"dest":{"index":"r68_rx2_d1"}
	}`, http.StatusOK)

	// Reindex script delete branches (missing doc -> noop, wrong routing -> noop, alias conflict -> abort/proceed, routing required -> 400, existing doc delete)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx2_del_dst", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx2_del_dst/_doc/1?routing=rtA&refresh=true", `{"k":"a"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx2_del_dst/_doc/2?routing=other&refresh=true", `{"k":"b"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{
		"source":{"index":"r68_rx2_s1"},
		"dest":{"index":"r68_rx2_del_dst","version_type":"external"},
		"script":{"source":"if (ctx._id == '1') { ctx.op = 'delete'; } else if (ctx._id == '2') { ctx.op = 'delete'; }"}
	}`, http.StatusOK)
	// Delete missing doc (id 1 now deleted, id 2 wrong routing) -> noops
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{
		"source":{"index":"r68_rx2_s1"},
		"dest":{"index":"r68_rx2_del_dst"},
		"script":{"source":"ctx.op = 'delete';"}
	}`, http.StatusOK)
	// Routing required on dest with delete missing routing
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx2_req_rt", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{
		"source":{"index":"r68_rx2_s2"},
		"dest":{"index":"r68_rx2_req_rt"},
		"script":{"source":"ctx.op = 'delete';"}
	}`, http.StatusBadRequest)
	// Delete with alias filter conflict (abort + proceed)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rx2_al_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx2_al_idx/_doc/1?routing=rtA&refresh=true", `{"k":"other"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_rx2_al_idx","alias":"r68_rx2_al","filter":{"term":{"k":"only_this"}}}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"abort","source":{"index":"r68_rx2_s1"},"dest":{"index":"r68_rx2_al"},"script":{"source":"ctx.op='delete';"}}`, http.StatusConflict)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"proceed","source":{"index":"r68_rx2_s1"},"dest":{"index":"r68_rx2_al"},"script":{"source":"ctx.op='delete';"}}`, http.StatusOK)
	// external_gte conflict
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rx2_del_dst/_doc/1?version=5&version_type=external&refresh=true", `{"k":"a"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"abort","source":{"index":"r68_rx2_s1"},"dest":{"index":"r68_rx2_del_dst","version_type":"external_gte"}}`, http.StatusConflict)

	// ---- 2. Rollover + TermsEnum + ExplainDoc extra branches ----
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ro2_1", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ro2_2", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_ro2_1","alias":"r68_ro2_nowrite","is_write_index":false}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro2_nowrite/_rollover", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_ro2_1","alias":"r68_ro2_multi"}},{"add":{"index":"r68_ro2_2","alias":"r68_ro2_multi"}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro2_multi/_rollover", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro2_nowrite/_rollover", `{"conditions":{"max_age":"bad"}}`, http.StatusBadRequest)

	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_te2_idx", `{"mappings":{"properties":{"n":{"type":"long"},"kw":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te2_idx/_doc/1?refresh=true", `{"n":1,"kw":"Alpha"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te2_idx/_doc/2?refresh=true", `{"n":2,"kw":"alpha"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te2_idx/_terms_enum", `{"field":"n"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te2_idx/_terms_enum", `{"field":"kw","case_insensitive":true,"string":"a*"}`, http.StatusOK)

	// ExplainDoc unknown key, script_score with nil subQuery, script_score division/error, _source=true
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te2_idx/_explain/1", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te2_idx/_explain/1", `{"bogus":1}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te2_idx/_explain/1?_source=true", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.5"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te2_idx/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"0"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te2_idx/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"if ("}}}}`, http.StatusBadRequest)

	// ---- 3. SecurityAPI + DynamicRBAC extra branches ----
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r2_admin", `{"cluster":["all"],"indices":[{"names":["*"],"privileges":["all"]}],"run_as":["r2_sub"]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r2_reader", `{"cluster":["monitor"],"indices":[{"names":["r68_*"],"privileges":["read"]}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r2_tasks", `{"cluster":["manage_tasks"]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r2_adm", `{"password":"pw","roles":["r2_admin"]}`, http.StatusOK)
	admAuth := r68Top2FeatBasic("r2_adm", "pw")
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r2_sub", `{"password":"pw","roles":["r2_reader"]}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r2_bad", `{"username":"other","password":"pw","roles":["r2_reader"]}`, http.StatusBadRequest, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r2_nopw", `{"roles":["r2_reader"]}`, http.StatusBadRequest, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r2_adm/_disable", ``, http.StatusBadRequest, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r2_sub/_disable", ``, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/r2_sub/_has_privileges", `{"cluster":["monitor"]}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r2_sub/_enable", ``, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/r2_sub/_clear_cache", ``, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/role/no_such_role", ``, http.StatusNotFound, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r2_tmp", `{"cluster":["monitor"]}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/role/r2_tmp", ``, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key", `{"name":"unauth"}`, http.StatusUnauthorized)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"r2_adm","password":"pw","run_as":"r2_sub","api_key":{"name":"ra_key"}}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/service/elastic/kibana/credential/token/t_named", ``, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/service/elastic/kibana/credential/token", ``, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_security/service/elastic/kibana/credential/token/t_named", ``, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role_mapping/rm2", `{bad`, http.StatusBadRequest, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/role_mapping/no_such_rm", ``, http.StatusNotFound, admAuth)

	// checkDynamicRBACR67 extra branches: token password block, service token user delete, search_application api_key & index read, _tasks manage_tasks, _cache manage
	s.mu.Lock()
	if s.searchApplications == nil {
		s.searchApplications = make(map[string]map[string]any)
	}
	s.searchApplications["sa1"] = map[string]any{"name": "sa1"}
	s.mu.Unlock()
	for _, tc := range []struct {
		method string
		path   string
		p      *securityPrincipalR67
		want   bool
	}{
		{http.MethodPost, "/_security/user/_password", &securityPrincipalR67{username: "r2_sub", authType: "token", roles: []string{"r2_reader"}}, false},
		{http.MethodDelete, "/_security/user/r2_sub", &securityPrincipalR67{username: "elastic/kibana", isServiceToken: true, roles: []string{"r2_reader"}}, false},
		{http.MethodPost, "/_application/search_application/sa1/_search", &securityPrincipalR67{username: "r2_sub", authType: "api_key", apiKeyID: "ak1", roles: []string{"r2_tasks"}}, false},
		{http.MethodPost, "/_application/search_application/sa1/_search", &securityPrincipalR67{username: "r2_sub", roles: []string{"r2_admin"}}, true},
		{http.MethodPost, "/_tasks/t1/_cancel", &securityPrincipalR67{username: "r2_sub", roles: []string{"r2_tasks"}}, true},
		{http.MethodPost, "/_tasks/t1/_cancel", &securityPrincipalR67{username: "r2_sub", roles: []string{"r2_reader"}}, false},
		{http.MethodPost, "/_cache/clear", &securityPrincipalR67{username: "r2_adm", roles: []string{"r2_admin"}}, true},
		{http.MethodPut, "/_mapping", &securityPrincipalR67{username: "r2_adm", roles: []string{"r2_admin"}}, true},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, nil)
		got := s.checkDynamicRBACR67(rec, req, tc.p)
		if got != tc.want {
			t.Fatalf("RBAC %s %s: expected %v, got %v", tc.method, tc.path, tc.want, got)
		}
	}

	// ---- 4. FieldCaps, Templates, Downsample, ESQL Extra Stages ----
	// FieldCaps: unmapped index + Doris fallback types + include_unmapped cross-index
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_dyn/_doc/1?refresh=true", `{"dyn_s":"v","dyn_b":true,"dyn_i":5,"dyn_f":1.5}`, http.StatusCreated, admAuth)
	s.mu.Lock()
	// Simulate an index with Doris-only fields (ESType == "") + missing field in second index for include_unmapped
	s.indices["r68_fc_doris"] = &schema.IndexSchema{
		IndexName:  "r68_fc_doris",
		DorisDB:    s.dorisDB,
		DorisTable: "t_fc_doris",
		Fields: map[string]schema.FieldBinding{
			"d_big_time": {DorisType: schema.DorisBigInt},
			"d_big_num":  {DorisType: schema.DorisBigInt},
			"d_dbl":      {DorisType: schema.DorisDouble},
			"d_bool":     {DorisType: schema.DorisBoolean},
			"d_str":      {DorisType: schema.DorisString, KeywordCompanion: "d_str.keyword"},
			"d_other":    {},
		},
	}
	s.mu.Unlock()
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_dyn,r68_fc_doris/_field_caps", `{"include_unmapped":true,"include_empty_fields":true}`, http.StatusOK, admAuth)

	// Templates: create=true duplicate, GET builtin, DELETE
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/r68_t_dup?create=true", `{"index_patterns":["r68_tdup_*"]}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/r68_t_dup?create=true", `{"index_patterns":["r68_tdup_*"]}`, http.StatusBadRequest, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_index_template/logs", ``, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_index_template/r68_t_dup", ``, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_template/r68_leg_dup?create=true", `{"index_patterns":["r68_ldup_*"]}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_template/r68_leg_dup?create=true", `{"index_patterns":["r68_ldup_*"]}`, http.StatusBadRequest, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_template/r68_leg_dup", ``, http.StatusOK, admAuth)

	// Downsample with date_nanos + indexCustomSettings["index.mode"]
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ds_nanos", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{
			"@timestamp":{"type":"date_nanos"},
			"host":{"type":"keyword","time_series_dimension":true},
			"val":{"type":"double","time_series_metric":"gauge"}
		}}
	}`, http.StatusOK, admAuth)
	s.mu.Lock()
	if s.indexCustomSettings["r68_ds_nanos"] == nil {
		s.indexCustomSettings["r68_ds_nanos"] = map[string]any{}
	}
	s.indexCustomSettings["r68_ds_nanos"]["index.mode"] = "time_series"
	s.mu.Unlock()
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ds_nanos/_doc?refresh=true", `{"@timestamp":"2026-05-01T00:00:00.123456789Z","host":"h1","val":4.2}`, http.StatusCreated, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ds_nanos/_downsample/r68_ds_nanos_out", `{"fixed_interval":"1m"}`, http.StatusOK, admAuth)

	// ESQL extra stages: DISSECT, GROK, ENRICH, MV_EXPAND, SHOW error, DROP, LIMIT
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_esql_en_src", `{"mappings":{"properties":{"ip":{"type":"ip"},"owner":{"type":"keyword"}}}}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_esql_en_src/_doc/1?refresh=true", `{"ip":"10.0.0.1","owner":"alice"}`, http.StatusCreated, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_enrich/policy/r68_esql_pol", `{"match":{"indices":"r68_esql_en_src","match_field":"ip","enrich_fields":["owner"]}}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_enrich/policy/r68_esql_pol/_execute", ``, http.StatusOK, admAuth)

	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_esql_data", `{"mappings":{"properties":{"msg":{"type":"keyword"},"ip":{"type":"ip"},"tags":{"type":"keyword"}}}}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_esql_data/_doc/1?refresh=true", `{"msg":"a-b 42 1.5 true","ip":"10.0.0.1","tags":["t1","t2"]}`, http.StatusCreated, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_data | DISSECT msg \"%{p1}-%{p2} %{rest}\" | GROK rest \"%{INT:gi:int} %{NUMBER:gf:float} %{WORD:gb:boolean}\" | ENRICH r68_esql_pol ON ip WITH owner | MV_EXPAND tags | DROP p2 | LIMIT 1"}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"SHOW TABLES"}`, http.StatusBadRequest, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_data | DISSECT msg"}`, http.StatusBadRequest, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_data | GROK msg \"(\""}`, http.StatusBadRequest, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_data | ENRICH no_such_pol"}`, http.StatusBadRequest, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_data | MV_EXPAND"}`, http.StatusBadRequest, admAuth)
}

func TestR68Top2Feat_Autoscaling_XPack_MPercolate(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewServer(t)

	// ---- handleAutoscaling ----
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_autoscaling/capacity", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_autoscaling/capacity", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_autoscaling/policy/", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_autoscaling/policy/ap1", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_autoscaling/policy/ap1", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_autoscaling/policy/ap1", `{"roles":"not_arr"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_autoscaling/policy/ap1", `{"roles":["invalid_role"]}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_autoscaling/policy/ap1", `{"roles":["data_hot"],"deciders":"not_obj"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_autoscaling/policy/ap1", `{"roles":[],"deciders":{}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_autoscaling/policy/ap1", `{"roles":["data_hot"],"deciders":{"fixed":{"storage":"1gb","memory":"512mb","processors":2,"nodes":2}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_autoscaling/capacity", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_autoscaling/policy/ap1", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_autoscaling/policy/ap1", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_autoscaling/policy/missing", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_autoscaling/policy/missing", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_autoscaling/policy", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_autoscaling/policy", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPatch, "/_autoscaling/policy/ap1", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_autoscaling/policy/", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_autoscaling/policy/missing", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_autoscaling/policy/ap*", ``, http.StatusOK)

	// ---- handleXPackAPI ----
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_xpack", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_xpack", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_xpack", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_xpack/usage", ``, http.StatusOK)
	s.mu.Lock()
	if s.queryRulesets == nil {
		s.queryRulesets = make(map[string][]map[string]any)
	}
	s.queryRulesets["qr1"] = []map[string]any{
		{"criteria": []any{map[string]any{"type": "exact"}}},
	}
	if s.dataStreams == nil {
		s.dataStreams = make(map[string]map[string]any)
	}
	s.dataStreams["ds_usage"] = map[string]any{
		"lifecycle": map[string]any{"enabled": true, "data_retention": "7d"},
	}
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	s.indices["r68_ss_idx"] = schema.CompileIndexSchema(s.dorisDB, "r68_ss_idx", nil)
	s.indexCustomSettings["r68_ss_idx"] = map[string]any{"store.type": "snapshot", "store.snapshot.storage": "full_copy"}
	s.mu.Unlock()
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_xpack/usage", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_xpack/unknown_ep", ``, http.StatusNotFound)

	// ---- handleMPercolate ----
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_perc_idx", `{"mappings":{"properties":{"message":{"type":"text"},"query":{"type":"percolator"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_perc_idx/_doc/q1?refresh=true", `{"query":{"match":{"message":"bonsai"}}}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_perc_src", `{"mappings":{"properties":{"message":{"type":"text"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_perc_src/_doc/d1?refresh=true", `{"message":"bonsai tree"}`, http.StatusCreated)

	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_mpercolate", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_mpercolate", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_mpercolate", "{}\n", http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_mpercolate", "{bad\n{}\n", http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_mpercolate", "{\"a\":1,\"b\":2}\n{}\n", http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_mpercolate", "{\"unknown\":{}}\n{}\n", http.StatusBadRequest)
	ndjson := strings.Join([]string{
		`{"percolate":{"index":"r68_perc_idx"}}`,
		`{"doc":{"message":"bonsai"},"size":5,"track_total_hits":true}`,
		`{"count":{"indices":["r68_perc_idx"]}}`,
		`{"documents":[{"message":"bonsai"},{"message":"oak"}]}`,
		`{"percolate":{"index":"r68_perc_idx","percolate_index":"r68_perc_src","id":"d1"}}`,
		`{}`,
		`{"percolate":{"index":"r68_perc_idx","percolate_index":"r68_perc_src","id":"missing_doc"}}`,
		`{}`,
		`{"percolate":{}}`,
		`{"doc":{"message":"x"}}`,
		`{"percolate":{"index":"r68_perc_idx"}}`,
		`{}`,
		`{"percolate":{"index":"r68_perc_idx"}}`,
		`{bad`,
	}, "\n") + "\n"
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_mpercolate", ndjson, http.StatusOK)
}

func TestR68Top2Feat_RemoteReindex_Analyze_Mappings_Scroll(t *testing.T) {
	t.Parallel()
	// 1. Remote reindex branches (executeRemoteReindexRound61)
	sRem, hRem := r68Top2FeatNewServer(t)
	sRem.SetStaticRemoteReindexWhitelist("remote.test:9200")
	r68Top2FeatMustHTTP(t, hRem, http.MethodPut, "/r68_rem_closed", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/r68_rem_closed/_close", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, hRem, http.MethodPut, "/r68_rem_m1", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, hRem, http.MethodPut, "/r68_rem_m2", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_aliases", `{"actions":[{"add":{"alias":"r68_rem_multi_al","indices":["r68_rem_m1","r68_rem_m2"]}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, hRem, http.MethodPut, "/r68_rem_dest", `{"mappings":{"properties":{"title":{"type":"keyword"},"count":{"type":"integer"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/r68_rem_dest/_doc/doc_conflict?refresh=true", `{"title":"orig","count":1}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/r68_rem_dest/_doc/doc_ver?refresh=true", `{"title":"v5","count":5}`, http.StatusCreated)
	// Bump doc_ver to version >= 5
	for i := 0; i < 4; i++ {
		r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/r68_rem_dest/_doc/doc_ver?refresh=true", fmt.Sprintf(`{"title":"v","count":%d}`, i), http.StatusOK)
	}

	mode := "redirect"
	pageCalls := 0
	sRem.SetRemoteReindexTransport(roundTripperFuncRound61(func(req *http.Request) (*http.Response, error) {
		mkResp := func(code int, body string) (*http.Response, error) {
			return &http.Response{
				StatusCode: code,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(body)),
				Request:    req,
			}, nil
		}
		if req.Method == http.MethodDelete && strings.Contains(req.URL.Path, "_search/scroll") {
			return mkResp(http.StatusOK, `{"succeeded":true}`)
		}
		switch mode {
		case "redirect":
			return mkResp(http.StatusFound, `{}`)
		case "err400":
			return mkResp(http.StatusBadRequest, `{"error":{"type":"illegal_argument_exception","reason":"remote bad req"}}`)
		case "scroll_err":
			if strings.Contains(req.URL.Path, "/_search/scroll") {
				return mkResp(http.StatusBadRequest, `{"error":{"type":"search_phase_execution_exception","reason":"scroll expired"}}`)
			}
			return mkResp(http.StatusOK, `{"_scroll_id":"sc1","hits":{"total":{"value":2},"hits":[{"_id":"s1","_version":1,"_source":{"title":"a","count":1}}]}}`)
		case "empty":
			return mkResp(http.StatusOK, `{"_scroll_id":"sc_empty","hits":{"total":{"value":0},"hits":[]}}`)
		case "full_flow":
			pageCalls++
			if pageCalls == 1 && !strings.Contains(req.URL.Path, "/_search/scroll") {
				return mkResp(http.StatusOK, `{"_scroll_id":"sc_full","hits":{"total":{"value":5},"hits":[{"_id":"doc_conflict","_version":1,"_routing":"src_rt","_parent":"p1","_source":{"title":"new","count":2}},{"_id":"doc_ver","_version":2,"_source":{"title":"older","count":9}},{"_id":"doc_noop","_version":1,"_source":{"title":"noop"}},{"_id":"doc_del","_version":1,"_source":{"title":"del"}}]}}`)
			}
			return mkResp(http.StatusOK, `{"_scroll_id":"sc_full","hits":{"total":{"value":5},"hits":[{"_id":"","_version":1,"_source":{"title":"empty_id"}}]}}`)
		case "ext_conflict":
			return mkResp(http.StatusOK, `{"_scroll_id":"","hits":{"total":{"value":1},"hits":[{"_id":"doc_ver","_version":2,"_source":{"title":"x"}}]}}`)
		default:
			return mkResp(http.StatusOK, `{"_scroll_id":"","hits":{"total":{"value":1},"hits":[{"_id":"doc_conflict","_version":1,"_source":{"title":"x"}}]}}`)
		}
	}))
	defer sRem.SetRemoteReindexTransport(nil)

	// Bad JSON & preflight validation
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_reindex", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"http://remote.test:9200"},"index":"s"},"dest":{"index":"r68_rem_closed"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"http://remote.test:9200"},"index":"s"},"dest":{"index":"r68_rem_multi_al"}}`, http.StatusBadRequest)

	// Redirect -> 500 connect_exception, err400 -> 400
	mode = "redirect"
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"http://remote.test:9200","username":"u","password":"p","headers":{"Host":"evil.local","X-Ok":"1"}},"index":["s1","s2"],"routing":"r1","size":10,"query":{"match_all":{}},"_source":["title"]},"dest":{"index":"r68_rem_dest"}}`, http.StatusInternalServerError)
	mode = "err400"
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"http://remote.test:9200"},"index":"s"},"dest":{"index":"r68_rem_dest"}}`, http.StatusBadRequest)

	// Empty remote results auto-create dest
	mode = "empty"
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_reindex?max_docs=5", `{"source":{"remote":{"host":"http://remote.test:9200"},"index":"s"},"dest":{"index":"r68_rem_autonew"}}`, http.StatusOK)

	// Scroll error on page 2
	mode = "scroll_err"
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"http://remote.test:9200"},"index":"s","size":1},"dest":{"index":"r68_rem_dest"}}`, http.StatusBadRequest)

	// Full flow with script noop/delete/empty-id + create conflict abort & proceed
	mode = "default"
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_reindex", `{"conflicts":"abort","source":{"remote":{"host":"http://remote.test:9200"},"index":"s"},"dest":{"index":"r68_rem_dest","op_type":"create","routing":"=custom_rt"}}`, http.StatusConflict)

	mode = "full_flow"
	pageCalls = 0
	remFullBody := `{
		"conflicts":"proceed",
		"source":{"remote":{"host":"http://remote.test:9200"},"index":"s","size":4},
		"dest":{"index":"r68_rem_dest","op_type":"create","routing":"keep"},
		"script":{"source":"if (ctx._source.title == 'noop') { ctx.op = 'noop'; } else if (ctx._source.title == 'del') { ctx.op = 'delete'; } else if (ctx._source.title == 'empty_id') { ctx._id = ''; }"}
	}`
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_reindex", remFullBody, http.StatusOK)

	// External_gte conflict abort + discard routing
	mode = "ext_conflict"
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_reindex", `{"conflicts":"abort","source":{"remote":{"host":"http://remote.test:9200"},"index":"s"},"dest":{"index":"r68_rem_dest","version_type":"external_gte","routing":"discard"}}`, http.StatusConflict)

	// Async remote reindex
	mode = "empty"
	r68Top2FeatMustHTTP(t, hRem, http.MethodPost, "/_reindex?wait_for_completion=false", `{"source":{"remote":{"host":"http://remote.test:9200"},"index":"s"},"dest":{"index":"r68_rem_dest"}}`, http.StatusOK)

	// 2. serveAnalyzeR62Admin + handleClusterHealthR61Admin + ES7 handleGetMappingsWithTypesR61CRUD & handlePutMappingR61CRUD + executeStatefulScrollR61CRUD + handleMPercolate
	_, h := r68Top2FeatNewServer(t)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_map7", `{"settings":{"number_of_shards":1,"number_of_replicas":1},"mappings":{"properties":{"msg":{"type":"text","analyzer":"standard"},"tag":{"type":"keyword"},"n":{"type":"integer"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_map7_b", `{"mappings":{"properties":{"msg":{"type":"text"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"alias":"r68_ana_multi","indices":["r68_map7","r68_map7_b"]}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_map7_closed", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_map7_closed/_close", ``, http.StatusOK)

	// Analyze branches
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_analyze", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ana_multi/_analyze", `{"text":"hi"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_map7_closed/_analyze", `{"text":"hi"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_analyze", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_analyze", `{"text":"hi","bogus":1}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_analyze", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_analyze", `{"text":123}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_analyze", `{"text":"hi","filter":[123]}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_analyze", `{"text":"hi","char_filter":[123]}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_analyze", `{"text":"hi","field":"msg"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_map7/_analyze", `{"text":"hi","field":"msg","analyzer":"standard"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_analyze?text=a&text=b", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_analyze?attributes=token,start_offset", `{"text":"Hello <b>World</b>","tokenizer":"standard","char_filter":["htmlStrip"],"explain":"true","attributes":"token,type"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_map7/_analyze", `{"text":"Hello World","field":"msg","explain":true}`, http.StatusOK)

	// Cluster health branches
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_cluster/health", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health?unknown_param=1", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health?level=bogus", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health?wait_for_status=purple", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health?wait_for_events=bogus", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health?local=notabool", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health?timeout=notadur", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health?wait_for_active_shards=bad", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health?expand_wildcards=bad", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health/r68_map7_b?wait_for_active_shards=all&expand_wildcards=open", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health?expand_wildcards=closed&level=indices", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health?expand_wildcards=none", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health/r68_map7?level=shards", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_cluster/health?level=shards", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cluster/health?wait_for_nodes=>5&timeout=1ms", ``, http.StatusRequestTimeout)

	// Mappings (ES7 types + CRUD)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_mapping/_doc", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_all/_mapping?expand_wildcards=closed", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/missing*/_mapping?expand_wildcards=none&allow_no_indices=false", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_map7/_mapping", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/r68_map7/_mapping/_doc", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_map7/_mapping/_doc,missing_t", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/r68_map7/_mapping/missing_t", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_mapping", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_map7/_mapping", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_map7/_mapping/_doc", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_map7/_mapping/_doc", `{"other_type":{"properties":{"x":{"type":"keyword"}}}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_map7/_mapping/_doc", `{"_doc":"not_a_map"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_map7/_mapping/_private", `{"properties":{"x":{"type":"keyword"}}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_map7_missing/_mapping", `{"properties":{"x":{"type":"keyword"}}}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_map7_missing*/_mapping?allow_no_indices=true", `{"properties":{"x":{"type":"keyword"}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_map7/_mapping/type2", `{"properties":{"x":{"type":"keyword"}}}`, http.StatusBadRequest)

	// TSDB mapping rejections on ES8
	_, h8 := r68Top2FeatNewES8Server(t)
	r68Top2FeatMustHTTP(t, h8, http.MethodPut, "/r68_ts_map", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long"}}}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h8, http.MethodPut, "/r68_ts_map/_mapping", `{"properties":{"new_dim":{"type":"keyword","time_series_dimension":true}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h8, http.MethodPut, "/r68_ts_map/_mapping", `{"properties":{"val":{"type":"text"}}}`, http.StatusBadRequest)
	_, _, _, _ = r68Top2FeatHTTP(t, h8, http.MethodPut, "/r68_ts_map/_mapping", `{"runtime":{"rfield":{"type":"keyword"}}}`, [2]string{"Content-Type", "application/json"})

	// Stateful scroll pagination + exhaustion + delete
	for i := 1; i <= 3; i++ {
		r68Top2FeatMustHTTP(t, h, http.MethodPost, fmt.Sprintf("/r68_map7/_doc/s%d?refresh=true", i), fmt.Sprintf(`{"msg":"m%d","tag":"t%d","n":%d}`, i, i, i), http.StatusCreated)
	}
	scrInit := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_map7/_search?scroll=1m", `{"size":1,"track_total_hits":true,"sort":["_id"]}`, http.StatusOK)
	scrollID, _ := scrInit["_scroll_id"].(string)
	if scrollID == "" {
		t.Fatalf("expected non-empty _scroll_id, got %v", scrInit)
	}
	for step := 0; step < 5; step++ {
		r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_search/scroll?rest_total_hits_as_int=true", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scrollID), http.StatusOK)
	}
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_search/scroll", fmt.Sprintf(`{"scroll_id":[%q]}`, scrollID), http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scrollID), http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"missing_scroll_token"}`, http.StatusNotFound)

	// Extra handleMPercolate branches (document, docs, filter query + aggs, routing, closed percolate_index)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_mp_idx", `{"mappings":{"properties":{"msg":{"type":"text"},"tag":{"type":"keyword"},"query":{"type":"percolator"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_mp_idx/_doc/q1?refresh=true", `{"query":{"match":{"msg":"cedar"}},"tag":"wood"}`, http.StatusCreated)
	mpExtra := strings.Join([]string{
		`{"percolate":{"index":"r68_mp_idx","routing":"r1","percolate_routing":"r2","preference":"_local","allow_no_indices":true}}`,
		`{"document":{"msg":"cedar"},"query":{"term":{"tag":"wood"}},"aggs":{"by_tag":{"terms":{"field":"tag"}}}}`,
		`{"percolate":{"index":"r68_mp_idx"}}`,
		`{"docs":[{"msg":"cedar"},{"msg":"pine"}]}`,
		`{"percolate":{"index":"r68_mp_idx","percolate_index":"r68_map7_closed","id":"d1"}}`,
		`{}`,
	}, "\n") + "\n"
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_mpercolate", mpExtra, http.StatusOK)
}

func TestR68Top2Feat_ByQuery_SQL_RemainingTargets(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewServer(t)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_bq_idx", `{"mappings":{"properties":{"cat":{"type":"keyword"},"score":{"type":"integer"},"note":{"type":"text"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_bq_idx2", `{"mappings":{"properties":{"cat":{"type":"keyword"},"score":{"type":"integer"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_bq_closed", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_closed/_close", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{
		"actions":[
			{"add":{"index":"r68_bq_idx","alias":"r68_bq_al","is_write_index":true,"filter":{"term":{"cat":"a"}}}}
		]
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_bq_pipe", `{"processors":[{"set":{"field":"piped","value":true}}]}`, http.StatusOK)

	for i := 1; i <= 6; i++ {
		cat := "a"
		if i > 4 {
			cat = "b"
		}
		r68Top2FeatMustHTTP(t, h, http.MethodPost, fmt.Sprintf("/r68_bq_idx/_doc/d%d?routing=r%d&refresh=true", i, i%2), fmt.Sprintf(`{"cat":%q,"score":%d,"note":"item %d"}`, cat, i*10, i), http.StatusCreated)
	}

	// handleUpdateByQuery validation + conflict + script + pipeline + slice + async
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/r68_bq_idx/_update_by_query", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_update_by_query?refresh=bogus", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_update_by_query", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_update_by_query?conflicts=bogus", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq*/_update_by_query?expand_wildcards=none&allow_no_indices=false", `{}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_closed/_update_by_query", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_update_by_query?slices=2&max_docs=1", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_update_by_query", `{"script":{"id":"missing_stored_script"}}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_update_by_query", `{"script":{"source":"int x = ;"}}`, http.StatusBadRequest)

	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_update_by_query?q=cat:a&scroll_size=1&max_docs=2&pipeline=r68_bq_pipe&refresh=true", `{
		"slices":"auto",
		"script":{"source":"if (ctx._id == 'd1') { ctx.op = 'noop'; } else { ctx._source.score += 1; }"}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_update_by_query?scroll_size=1&refresh=true", `{
		"query":{"term":{"cat":"a"}},
		"script":{"source":"ctx._id = 'nope';"}
	}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_bq_move", `{"processors":[{"set":{"field":"_index","value":"r68_bq_idx2"}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_update_by_query?scroll_size=1&pipeline=r68_bq_move&refresh=true", `{
		"query":{"term":{"_id":"d3"}}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_update_by_query?scroll_size=1&refresh=true", `{
		"query":{"term":{"cat":"a"}},
		"script":{"source":"if (ctx._id == 'd2') { ctx.op = 'delete'; } else { ctx.op = 'noop'; }"}
	}`, http.StatusOK)
	// Alias filter conflict on update via alias
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_al/_update_by_query", `{"conflicts":"abort","script":{"source":"ctx._source.cat = 'other'"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_al/_update_by_query", `{"conflicts":"proceed","script":{"source":"ctx._source.cat = 'other'"}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx2/_update_by_query?wait_for_completion=false", `{"script":{"source":"ctx._source.score += 1"}}`, http.StatusOK)

	// handleDeleteByQuery validation + query + slice + routing + async
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/r68_bq_idx/_delete_by_query", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_delete_by_query?refresh=bogus", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_delete_by_query", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_delete_by_query?conflicts=bogus", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq*/_delete_by_query?expand_wildcards=none&allow_no_indices=false", `{"query":{"match_all":{}}}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_closed/_delete_by_query", `{"query":{"match_all":{}}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_delete_by_query?slices=2&max_docs=1", `{"query":{"match_all":{}}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_delete_by_query", `{"query":{"script":{"script":{"id":"missing_q_script"}}}}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_delete_by_query?q=cat:b&routing=r1&scroll_size=1&max_docs=1&refresh=true", `{"slices":"auto","conflicts":"proceed"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_delete_by_query?refresh=true", `{"query":{"script":{"script":{"source":"doc['score'].value >= 50"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_bq_async_del", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_async_del/_delete_by_query?wait_for_completion=false", `{"query":{"match_all":{}}}`, http.StatusOK)

	// handleSQLQueryRound57
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", `{"query":""}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", `{"query":"INVALID SQL SYNTAX"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", `{"query":"DESCRIBE missing_sql_idx"}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", `{"query":"SHOW TABLES LIKE 'r68_bq%'"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", `{"query":"SHOW FUNCTIONS LIKE 'C%'"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", `{"query":"DESCRIBE r68_bq_idx"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", `{"query":"SHOW COLUMNS IN r68_bq_idx"}`, http.StatusOK)
	// Add rows for rich SQL queries
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_doc/sq1?refresh=true", `{"cat":"x","score":10,"note":"alpha"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_doc/sq2?refresh=true", `{"cat":"y","score":20,"note":"beta"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_bq_idx/_doc/sq3?refresh=true", `{"cat":"x","score":30,"note":"gamma"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", `{"query":"SELECT * FROM r68_bq_idx"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", `{"query":"SELECT DISTINCT cat, COUNT(*) AS cnt, SUM(score) AS tot FROM r68_bq_idx WHERE score >= ? GROUP BY cat HAVING COUNT(*) >= 1 ORDER BY tot DESC LIMIT 5","params":[5]}`, http.StatusOK)
	sqlPag := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", `{"query":"SELECT cat, score FROM r68_bq_idx ORDER BY score ASC","fetch_size":1,"columnar":true}`, http.StatusOK)
	if cur, ok := sqlPag["cursor"].(string); ok && cur != "" {
		r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", fmt.Sprintf(`{"cursor":%q}`, cur), http.StatusOK)
		r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql/close", fmt.Sprintf(`{"cursor":%q}`, cur), http.StatusOK)
	}
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql?format=csv", `{"query":"SELECT cat, score FROM r68_bq_idx"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql?format=tsv", `{"query":"SELECT cat, score FROM r68_bq_idx"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql?format=txt", `{"query":"SELECT cat, score FROM r68_bq_idx"}`, http.StatusOK)

	// executeESQLExtraStageWithBody: CIDR ENRICH + DISSECT APPEND_SEPARATOR + MV_EXPAND + LOOKUP
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ip_ref", `{"mappings":{"properties":{"cidr":{"type":"ip_range"},"net_name":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ip_ref/_doc/n1?refresh=true", `{"cidr":"10.0.0.0/8","net_name":"corp_net"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_enrich/policy/r68_ip_pol", `{"range":{"indices":"r68_ip_ref","match_field":"cidr","enrich_fields":["net_name"]}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_enrich/policy/r68_ip_pol/_execute", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_esql_ex", `{"mappings":{"properties":{"ip":{"type":"keyword"},"raw":{"type":"keyword"},"tags":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_esql_ex/_doc/1?refresh=true", `{"ip":"10.1.2.3","raw":"a:b:c","tags":["t1","t2"]}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_ex | DISSECT raw \"%{p1}:%{p2}\" APPEND_SEPARATOR=\",\" | ENRICH r68_ip_pol ON ip | MV_EXPAND tags"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_esql_ex/_doc/2?refresh=true", `{"ip":"bad_ip","raw":"x:y:z","tags":"single"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_ex | ENRICH r68_ip_pol ON ip"}`, http.StatusInternalServerError)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_esql_ex | LOOKUP JOIN r68_ip_ref ON ip"}`, http.StatusOK)

	// Extra handleReindex + handleTermsEnum + handleRollover branches
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex?wait_for_completion=false", `{"source":{"index":"r68_esql_ex","_source":["ip"]},"dest":{"index":"r68_reidx_async"}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_te_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_doc/1?refresh=true", `{"k":"Alpha"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_doc/2?refresh=true", `{"k":"alpine"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_terms_enum", `{"field":"k","string":"al","case_insensitive":true,"size":1}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_te_idx/_terms_enum", `{"field":"k","string":"al","search_after":"Alpha","index_filter":{"match_all":{}}}`, http.StatusOK)

	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ro_src-000001", `{"aliases":{"r68_ro_alias":{"is_write_index":true}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_alias/_doc/1?refresh=true", `{"x":1}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_alias/_rollover?dry_run=true", `{"conditions":{"max_docs":10,"max_age":"7d","max_size":"1gb"}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ro_alias/_rollover", `{"conditions":{"max_docs":1},"settings":{"number_of_replicas":0},"mappings":{"properties":{"y":{"type":"keyword"}}}}`, http.StatusOK)
	_ = s
}

func TestR68Top2Feat_HighYieldTargets(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewServer(t)

	// 1. handleReindex remaining validation & execution branches
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rh_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"integer"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rh_src/_doc/1?refresh=true", `{"k":"v1","n":1}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rh_src/_doc/2?refresh=true", `{"k":"v2","n":2}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rh_closed", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rh_closed/_close", ``, http.StatusOK)

	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rh_src"},"dest":{"index":"r68_rh_dst"},"script":{"id":"no_such_ss"}}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rh_src","query":{"script":{"script":{"id":"no_such_ss"}}}},"dest":{"index":"r68_rh_dst"}}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"bogus","source":{"index":"r68_rh_src"},"dest":{"index":"r68_rh_dst"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rh_src"},"dest":{"index":"r68_rh_dst","op_type":"bogus"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rh_src"},"dest":{"index":"r68_rh_dst","version_type":"bogus"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":""},"dest":{"index":""}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"r68_rh_closed"},"dest":{"index":"r68_rh_dst"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex?slices=2&max_docs=1", `{"source":{"index":"r68_rh_src"},"dest":{"index":"r68_rh_dst"}}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex?max_docs=2&size=2", `{"source":{"index":["r68_rh_src"],"routing":["r1","r2"]},"dest":{"index":"r68_rh_dst","op_type":"create"},"size":2}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"abort","source":{"index":"r68_rh_src"},"dest":{"index":"r68_rh_dst","op_type":"create"}}`, http.StatusConflict)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_reindex", `{"conflicts":"proceed","source":{"index":"r68_rh_src"},"dest":{"index":"r68_rh_dst","version_type":"external_gte"},"script":{"source":"if (ctx._id == '2') { ctx.op = 'delete'; } else { ctx._id = 'moved_1'; ctx._routing = 'rt1'; }"}}`, http.StatusOK)

	// 2. executeSingleIngestProcessor pipeline recursion, cycle, ignore_failure, on_failure
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_p_cyc_a", `{"processors":[{"pipeline":{"name":"r68_p_cyc_b"}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_p_cyc_b", `{"processors":[{"pipeline":{"name":"r68_p_cyc_a"}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ingest/pipeline/r68_p_cyc_a/_simulate?verbose=true", `{"docs":[{"_source":{"a":1}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_p_subfail", `{
		"processors":[{"fail":{"message":"sub boom"}}],
		"on_failure":[{"set":{"field":"recovered","value":true}}]
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_p_parent", `{
		"processors":[
			{"pipeline":{"name":"r68_p_subfail"}},
			{"pipeline":{"name":"missing_sub_pipe","ignore_failure":true}}
		]
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ingest/pipeline/r68_p_parent/_simulate?verbose=true", `{"docs":[{"_source":{"a":1}}]}`, http.StatusOK)
	// Depth > 16 chain
	for d := 18; d >= 1; d-- {
		if d == 18 {
			r68Top2FeatMustHTTP(t, h, http.MethodPut, fmt.Sprintf("/_ingest/pipeline/r68_d_%d", d), `{"processors":[{"set":{"field":"ok","value":true}}]}`, http.StatusOK)
		} else {
			r68Top2FeatMustHTTP(t, h, http.MethodPut, fmt.Sprintf("/_ingest/pipeline/r68_d_%d", d), fmt.Sprintf(`{"processors":[{"pipeline":{"name":"r68_d_%d"}}]}`, d+1), http.StatusOK)
		}
	}
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ingest/pipeline/r68_d_1/_simulate", `{"docs":[{"_source":{"a":1}}]}`, http.StatusOK)

	// 3. handleRollover (errors + data stream rollover) & handleIndexTemplate (component templates + invalid template names)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_ro_alias/_rollover", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rh_src/_rollover", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rh_src/_rollover?dry_run=notbool", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rh_src/_rollover/INVALID_UPPER", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rh_src/_rollover/r68_rh_dst", `{}`, http.StatusBadRequest)

	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_component_template/r68_ct_base", `{"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_component_template/r68_ct_bad", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_component_template/r68_ct_base", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_component_template/missing_ct", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_component_template/_all", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_component_template/r68_*", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/"+strings.Repeat("a", 260), `{}`, http.StatusBadRequest)
	_, _, _ = r68Top2FeatDirect(t, s.handleCreateIndex, http.MethodPut, "/dot", `{}`, map[string]string{"index": "."})
	_, _, _ = r68Top2FeatDirect(t, s.handleCreateIndex, http.MethodPut, "/dotdot", `{}`, map[string]string{"index": ".."})
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/r68_ds_ro_tpl", `{"index_patterns":["r68_ds_ro*"],"data_stream":{},"composed_of":["r68_ct_base"]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_data_stream/r68_ds_ro", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ds_ro/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ds_ro/_rollover", `{"conditions":{"max_docs":1}}`, http.StatusOK)

	// 4. handleFieldCapsRound61 (alias field + dynamic floats/ints/nested + data stream)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_fc_idx", `{
		"mappings":{
			"properties":{
				"orig":{"type":"keyword"},
				"al":{"type":"alias","path":"orig"},
				"fval":{"type":"float"},
				"obj":{"properties":{"sub":{"type":"text"}}}
			}
		}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_idx/_doc/1?refresh=true", `{"orig":"a","fval":1.5,"dyn_int":2.0,"dyn_flt":3.25,"dyn_obj":{"k":"v"}}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_fc_idx,r68_ds_ro/_field_caps?fields=*&include_unmapped=true&include_empty_fields=false&filters=%2Bmetadata", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_fc_idx/_field_caps?fields=al,orig,obj.*", `{}`, http.StatusOK)

	// 5. serveDownsampleIndexRound63 (aggregate_metric_double + nested index.mode:time_series + error paths)
	s8, h8 := r68Top2FeatNewES8Server(t)
	r68Top2FeatMustHTTP(t, h8, http.MethodPut, "/r68_dsamp_src", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"],"downsample":{"fixed_interval":"1m"}}},
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"host":{"type":"keyword","time_series_dimension":true},
			"lat":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"],"default_metric":"min"}
		}}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h8, http.MethodPost, "/r68_dsamp_src/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:10Z","host":"h1","lat":{"min":1.0,"max":5.0,"sum":6.0,"value_count":2}}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h8, http.MethodPost, "/r68_dsamp_src/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:40Z","host":"h1","lat":{"min":0.5,"max":9.0,"sum":9.5,"value_count":2}}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h8, http.MethodPost, "/r68_dsamp_src/_downsample/r68_dsamp_dst", `{"fixed_interval":"5m"}`, http.StatusOK)
	cDS, _, _ := r68Top2FeatDirect(t, func(w http.ResponseWriter, req *http.Request) {
		s8.serveDownsampleIndexRound63(w, req, "r68_dsamp_src", "")
	}, http.MethodPost, "/r68_dsamp_src/_downsample/", `{"fixed_interval":"5m"}`, nil)
	if cDS != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing downsample target, got %d", cDS)
	}

	// 6. evalSQLExprOnRow + evalEQLExpr + executeESQLQueryEngine branches
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_expr_idx", `{
		"mappings":{"properties":{"a":{"type":"integer"},"b":{"type":"integer"},"s":{"type":"keyword"},"ip":{"type":"ip"},"tags":{"type":"keyword"}}}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_expr_idx/_doc/1?refresh=true", `{"a":10,"b":0,"s":"alpha_z","ip":"10.1.2.3","tags":["x","y"]}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_expr_idx/_doc/2?refresh=true", `{"a":null,"b":3,"s":"beta","ip":"192.168.1.1"}`, http.StatusCreated)

	// SQL expression coverage: arithmetic, /0, %0, <=, >, BETWEEN, LIKE, COALESCE, NULL handling
	sqlExpr := `SELECT a + b AS addv, a - b AS subv, a * b AS mulv, a / b AS divzero, a % b AS modzero, b / 2 AS divok, b % 2 AS modok, COALESCE(a, b, 99) AS co FROM r68_expr_idx WHERE (a BETWEEN 1 AND 20 OR a IS NULL) AND (b <= 5 AND b > -1) AND (s LIKE 'alpha%' OR s IS NOT NULL)`
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", fmt.Sprintf(`{"query":%q}`, sqlExpr), http.StatusOK)

	// EQL expression coverage (evalEQLExpr)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/r68_expr_idx/_eql/search", `{"query":"any where a > 0 and b <= 3 and s like \"alpha*\" and startsWith(s, \"alpha\") and endsWith(s, \"z\") and cidrmatch(ip, \"10.0.0.0/8\") and length(tags) > 0"}`, [2]string{"Content-Type", "application/json"})
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/r68_expr_idx/_eql/search", `{"query":"any where a == null or b != null"}`, [2]string{"Content-Type", "application/json"})

	// ESQL engine edge cases
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_expr_idx | EVAL x = a + b, c = COALESCE(a, 0) | STATS cnt = COUNT(*) BY c | SORT cnt DESC"}`, [2]string{"Content-Type", "application/json"})

	// 7. handleSecurityAPI branches (elastic _password, _has_privileges on elastic & disabled user, _role_mapping bad rules, user preserve __password_sha256)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r68_sec_u1", `{"password":"p1","roles":["superuser"]}`, http.StatusOK)
	admAuth := r68Top2FeatBasic("r68_sec_u1", "p1")
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r68_sec_dis", `{"password":"p2","roles":["viewer"],"enabled":false}`, http.StatusOK, admAuth)
	// Unauth _password & valid user preserving password without specifying password field
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/_password", `{"password":"newpw"}`, http.StatusUnauthorized)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/user/elastic/_password", `{"password":"ElasticPw1!"}`, http.StatusOK, admAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r68_sec_u1", `{"roles":["superuser"],"full_name":"Updated"}`, http.StatusOK, admAuth)
	// Check privileges for elastic and disabled user
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/user/_has_privileges?user=elastic", ``, http.StatusOK, admAuth)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_security/user/_has_privileges?run_as=r68_sec_dis", `{"cluster":["monitor"]}`, admAuth, [2]string{"Content-Type", "application/json"})
	// Bad role_mapping rules (non-map element)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPut, "/_security/role_mapping/r68_rm_bad", `{"roles":["viewer"],"enabled":true,"rules":{"all":["not_a_map"]}}`, admAuth, [2]string{"Content-Type", "application/json"})
	_ = s
}

func TestR68Top2Feat_MoreFeatureHandlers(t *testing.T) {
	t.Parallel()
	_, h := r68Top2FeatNewServer(t)
	_, h8 := r68Top2FeatNewES8Server(t)

	// Setup sample index for search, rollup, snapshot, ML, EQL
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_mf_idx", `{
		"mappings":{
			"properties":{
				"@timestamp":{"type":"date"},
				"group":{"type":"keyword"},
				"sub_group":{"type":"keyword"},
				"body":{"type":"text"},
				"n":{"type":"integer"},
				"comments":{"type":"nested","properties":{"author":{"type":"keyword"},"score":{"type":"integer"}}}
			}
		}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_mf_idx/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","group":"g1","sub_group":"sg1","body":"quick brown fox jumps over lazy dog","n":10,"comments":[{"author":"alice","score":5},{"author":"bob","score":2}]}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_mf_idx/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:01:00Z","group":"g1","sub_group":"sg2","body":"quick red fox leaps","n":20,"comments":[{"author":"alice","score":9}]}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_mf_idx/_doc/3?refresh=true", `{"@timestamp":"2026-01-01T00:02:00Z","group":"g2","sub_group":"sg1","body":"slow turtle walks calmly","n":30,"comments":[{"author":"carol","score":1}]}`, http.StatusCreated)

	// 1. handleRollup (/ _rollup/job + /_rollup/data + /{idx}/_rollup/data)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_rollup/job/r68_ro_j1", `{
		"index_pattern":"r68_mf_*",
		"rollup_index":"r68_mf_rollup",
		"cron":"0 0 * * * ?",
		"page_size":10,
		"groups":{"date_histogram":{"field":"@timestamp","fixed_interval":"1h"},"terms":{"fields":["group"]}},
		"metrics":[{"field":"n","metrics":["min","max","sum"]}]
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_rollup/job/r68_ro_j2", `{
		"index_pattern":"r68_mf_*",
		"rollup_index":"r68_mf_rollup",
		"cron":"0 0 * * * ?",
		"page_size":10,
		"groups":{"date_histogram":{"field":"@timestamp","fixed_interval":"1d"}},
		"metrics":[{"field":"n","metrics":["avg"]}]
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_mf_idx","alias":"r68_mf_alias"}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_rollup/data", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_rollup/data/_all", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_rollup/data/r68_ro_j1", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_rollup/data/r68_ro_j1", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_rollup/data/r68_ro_j1", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_mf_idx/_rollup/data", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_mf_alias/_rollup/data", ``, http.StatusOK)

	// 2. handleSnapshotItemAction (_status + _restore + error paths)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_snapshot/r68_snap_repo", `{"type":"fs","settings":{"location":"r68_snap_loc"}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_snapshot/r68_snap_repo/s1?wait_for_completion=true", `{"indices":"r68_mf_idx"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_snapshot/_all/_status", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_snapshot/r68_snap_repo/_all/_status", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_snapshot/r68_snap_repo/s1/_status", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_snapshot/r68_snap_repo/s1/_status", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_snapshot/missing_repo/s1/_status", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_snapshot/r68_snap_repo/missing_snap/_status", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_snapshot/missing_repo/missing_snap/_status?ignore_unavailable=true", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_snapshot/r68_snap_repo/s1/_restore?wait_for_completion=true", `{"indices":"r68_mf_idx","rename_pattern":"r68_mf_idx","rename_replacement":"r68_mf_restored"}`, http.StatusOK)

	// 3. handleMLDataFrame (_ml/data_frame/...)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ml/data_frame/analytics/r68_dfa1", `{"source":{"index":"r68_mf_idx"},"dest":{"index":"r68_dfa_out"},"analysis":{"regression":{"dependent_variable":"n"}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/r68_dfa1/_start", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/data_frame/analytics/_stats", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/data_frame/analytics/r68_dfa1/_stats", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ml/data_frame/analytics/r68_dfa1/_stats", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ml/data_frame/analytics/missing_dfa/_stats", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/data_frame/analytics/missing_dfa/_stats", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/data_frame/analytics/missing_dfa*/_stats?allow_no_match=true", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/_stats", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/data_frame/analytics/r68_dfa1/_preview", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{"source":{"index":"r68_mf_idx"}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/data_frame/_evaluate", `{"index":"r68_mf_idx","evaluation":{"regression":{"actual_field":"n","predicted_field":"n"}}}`, http.StatusOK)

	// 4. handleSecurityRound56 (profile _activate & profile endpoints)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_security/profile/_activate", ``, http.StatusMethodNotAllowed)
	p1 := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/profile/_activate", `{"grant":{"username":"elastic"}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/profile/_activate", `{"grant":{"user":{"username":"r68_pu","roles":["viewer"],"email":"u@ex.com","full_name":"Profile User"}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/profile/_activate", `{"username":"unknown_pu"}`, http.StatusOK)
	if uid, ok := p1["uid"].(string); ok && uid != "" {
		_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPut, fmt.Sprintf("/_security/profile/%s/_data", uid), `{"app":{"theme":"dark"}}`, [2]string{"Content-Type", "application/json"})
		_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPut, fmt.Sprintf("/_security/profile/%s/_labels", uid), `{"env":"dev"}`, [2]string{"Content-Type", "application/json"})
		r68Top2FeatMustHTTP(t, h, http.MethodGet, fmt.Sprintf("/_security/profile/%s,missing_uid?data=app", uid), ``, http.StatusOK)
		r68Top2FeatMustHTTP(t, h, http.MethodHead, fmt.Sprintf("/_security/profile/%s", uid), ``, http.StatusOK)
		r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/profile/"+uid, ``, http.StatusMethodNotAllowed)
	}
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_security/profile/_suggest", `{"name":"elastic"}`, [2]string{"Content-Type", "application/json"})
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_security/profile/_has_privileges", `{"privileges":{"cluster":["monitor"]}}`, [2]string{"Content-Type", "application/json"})

	// 5. handleEQLSearchAPIRound57 + evalEQLExpr
	eqlAsync := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_mf_idx/_eql/search?wait_for_completion_timeout=0s&keep_on_completion=true", `{
		"query":"any where (not (n == 999)) and (group in (\"g1\", \"g2\")) and (group not in (\"z\")) and (body regex \".*fox.*\") and (n > 5 or n == 1)"
	}`, http.StatusOK)
	if eqlID, ok := eqlAsync["id"].(string); ok && eqlID != "" {
		r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_eql/search/status/"+eqlID, ``, http.StatusOK)
		r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_eql/search/status/"+eqlID, ``, http.StatusOK)
		r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_eql/search/"+eqlID, ``, http.StatusOK)
		r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_eql/search/"+eqlID, ``, http.StatusOK)
		r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_eql/search/"+eqlID, ``, http.StatusOK)
	}
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_eql/search/status/missing_eql_id", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_eql/search/status/missing_eql_id", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_eql/search/missing_eql_id", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_eql/search/missing_eql_id", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_eql/search/missing_eql_id", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_eql/search/missing_eql_id", ``, http.StatusMethodNotAllowed)

	// 6. writeCatResponseWithHelpCols & serveNodesStatsRound60
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cat/indices?help=true", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_cat/indices?help=true", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_cat/indices", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cat/indices?format=bogus", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cat/indices?v&h=index,docs.count,store.size&s=index:desc", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_cat/shards?help=true", ``, http.StatusOK)

	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_nodes/stats", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_nodes/stats", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_nodes/stats/indices/docs?human=true", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_nodes/stats/bogus_metric", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_nodes/stats/indices/bogus_idx_metric", ``, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h8, http.MethodGet, "/_nodes/stats", ``, http.StatusOK)

	// 7. Nested top_hits, intervals, collapse inner_hits + second-level collapse, script_score/function_score, significant_text
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_mf_idx/_search", `{
		"size":0,
		"aggs":{
			"nc":{"nested":{"path":"comments"},"aggs":{"th":{"top_hits":{"size":2,"sort":[{"comments.score":"desc"}]}}}},
			"nc_unsorted":{"nested":{"path":"comments"},"aggs":{"th2":{"top_hits":{"size":2,"track_scores":true}}}},
			"sig_txt":{"significant_text":{"field":"body","size":5,"filter_duplicate_text":true,"background_filter":{"term":{"group":"g2"}}}},
			"sig_trm":{"significant_terms":{"field":"group"}}
		}
	}`, http.StatusOK)

	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_mf_idx/_search", `{
		"query":{
			"intervals":{
				"body":{
					"all_of":{
						"ordered":true,
						"intervals":[
							{"match":{"query":"quick brown","max_gaps":1}},
							{"any_of":{"intervals":[{"prefix":{"prefix":"fo"}},{"wildcard":{"pattern":"*ox"}}]}}
						],
						"filter":{"script":{"source":"interval.start >= 0 && interval.gaps <= 2"}}
					}
				}
			}
		}
	}`, http.StatusOK)

	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_mf_idx/_search", `{
		"collapse":{
			"field":"group",
			"inner_hits":{"name":"ih","size":2,"sort":[{"n":"desc"}],"collapse":{"field":"sub_group"}}
		}
	}`, http.StatusOK)

	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_mf_idx/_search", `{
		"query":{
			"script_score":{
				"query":{"function_score":{"query":{"match_all":{}},"weight":2}},
				"script":{"source":"_score + doc['n'].value"}
			}
		}
	}`, http.StatusOK)

	// 8. executeRRFSearchR62Search on ES8
	r68Top2FeatMustHTTP(t, h8, http.MethodPut, "/r68_rrf_idx", `{"mappings":{"properties":{"group":{"type":"keyword"},"body":{"type":"text"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h8, http.MethodPost, "/r68_rrf_idx/_doc/1?refresh=true", `{"group":"g1","body":"quick fox"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h8, http.MethodPost, "/r68_rrf_idx/_doc/2?refresh=true", `{"group":"g1","body":"brown fox"}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h8, http.MethodPost, "/r68_rrf_idx/_search", `{
		"size":2,
		"retriever":{
			"rrf":{
				"rank_window_size":5,
				"rank_constant":20,
				"filter":{"term":{"group":"g1"}},
				"retrievers":[
					{"standard":{"query":{"match":{"body":"fox"}}}},
					{"standard":{"query":{"term":{"group":"g1"}}}}
				]
			}
		}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h8, http.MethodPost, "/r68_rrf_idx/_search", `{
		"size":10,
		"retriever":{"rrf":{"rank_window_size":2,"retrievers":[{"standard":{"query":{"match_all":{}}}},{"standard":{"query":{"match_all":{}}}}]}}
	}`, http.StatusBadRequest)
}

func TestR68Top2Feat_DeepFeatureBranches(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewServer(t)

	// 1. handleSLMAction (_slm/...)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_slm/_execute_retention", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_slm/_execute_retention", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_slm/stats", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_slm/stats", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_slm/stats", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_slm/stop", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_slm/start", ``, http.StatusOK)

	// 2. handleWatcherWatchAction (_watcher/watch/_execute)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_watcher/watch/_execute", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_watcher/watch/_execute", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_watcher/watch/_execute", `{
		"watch":{
			"trigger":{"schedule":{"interval":"10s"}},
			"input":{"simple":{"k":"v"}},
			"condition":{"always":{}},
			"actions":{"log1":{"logging":{"text":"hello"}}}
		}
	}`, http.StatusOK)

	// 3. handleMLAPI + resolveMaintenanceTargetIndices
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_df_src1", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"val":{"type":"integer"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_df_src2", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_df_src1","alias":"r68_df_al"}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/set_upgrade_mode", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/set_upgrade_mode?enabled=true", `{"enabled":true}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/missing_job/_open", `{}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/missing_job/_open", ``, http.StatusMethodNotAllowed)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPut, "/r68_df_src*/_flush", ``)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_df_src*,r68_df_al/_flush", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_df_src*,r68_df_al/_refresh", ``, http.StatusOK)

	// 4. handleMigrateToDataStream
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_data_stream/_migrate/r68_mig_al", ``, http.StatusMethodNotAllowed)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_mig_idx1", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_mig_idx2", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_mig_idx1","alias":"r68_mig_filt","filter":{"term":{"k":"v"}}}}]}`, http.StatusOK)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_data_stream/_migrate/r68_mig_filt", ``)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_mig_idx3", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_mig_idx3","alias":"r68_mig_nowrite","is_write_index":false}}]}`, http.StatusOK)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_data_stream/_migrate/r68_mig_nowrite", ``)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_mig_idx4", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_mig_idx2","alias":"r68_mig_multi"}},{"add":{"index":"r68_mig_idx4","alias":"r68_mig_multi"}}]}`, http.StatusOK)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_data_stream/_migrate/r68_mig_multi", ``)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_mig_idx5", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/r68_mig_tpl", `{"index_patterns":["r68_mig_ok"],"data_stream":{}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r68_mig_idx2","alias":"r68_mig_ok","is_write_index":false}},{"add":{"index":"r68_mig_idx5","alias":"r68_mig_ok","is_write_index":true}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_data_stream/_migrate/r68_mig_ok", ``, http.StatusOK)

	// 5. handleIngestGeoIPDatabase
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/geoip/database/r68_geo_bad", `{}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/geoip/database/r68_geo1", `{"name":"GeoLite2-City","sha256":"abc123","maxmind":{"account_id":"999"}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/geoip/database/r68_geo1", `{"database_file":"GeoLite2-City.mmdb"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ingest/geoip/database/missing_geo", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_ingest/geoip/database/_all", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_ingest/geoip/database/r68_geo1", ``, http.StatusOK)

	// 6. handleSnapshotRepoAnalyzeRound57
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_snapshot/r68_an_repo", `{"type":"fs","settings":{"location":"r68_an_loc"}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_snapshot/r68_an_repo/_analyze?read_node_count=1&early_read_node_count=1&rare_action_probability=0.5&max_total_file_size=1mb&concurrency=1", `{}`, http.StatusOK)

	// 7. executeRerouteProcessorRound58 (templates, arrays, ignore_missing, dataset errors)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{"processors":[{"reroute":{"destination":"logs-{{missing_fld}}"}}]},
		"docs":[{"_source":{"tag":"web"}}]
	}`, [2]string{"Content-Type", "application/json"})
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{"processors":[{"reroute":{"destination":["logs-{{missing_fld}}","logs-{{tag}}"]}}]},
		"docs":[{"_source":{"tag":"web"}}]
	}`, [2]string{"Content-Type", "application/json"})
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{"processors":[{"reroute":{"field":"missing_f","ignore_missing":false}}]},
		"docs":[{"_source":{"tag":"web"}}]
	}`, [2]string{"Content-Type", "application/json"})
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{"processors":[{"reroute":{"tag":["t1"]}}]},
		"docs":[{"_source":{"tag":"web"}}]
	}`, [2]string{"Content-Type", "application/json"})

	// 8. evalMovingFnWindowR61Search & resolveDocCompletionContextValuesR61Search
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_mv_idx", `{
		"mappings":{
			"properties":{
				"@timestamp":{"type":"date"},
				"val":{"type":"double"},
				"cat":{"type":"keyword"},
				"loc":{"type":"geo_point"},
				"sug":{
					"type":"completion",
					"contexts":[
						{"name":"cat_ctx","type":"category","path":"cat"},
						{"name":"geo_ctx","type":"geo","path":"loc","precision":"1km"}
					]
				}
			}
		}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_mv_idx/_doc/1?refresh=true", `{
		"@timestamp":"2026-01-01T00:00:00Z","val":10.0,"cat":"books","loc":[-73.9,40.7],
		"sug":{"input":["alpha"],"contexts":{"cat_ctx":["books"],"geo_ctx":[{"lat":40.7,"lon":-73.9}]}}
	}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_mv_idx/_doc/2?refresh=true", `{
		"@timestamp":"2026-01-01T01:00:00Z","val":20.0,"cat":"music","loc":{"lat":40.8,"lon":-74.0},
		"sug":{"input":["alpine"]}
	}`, http.StatusCreated)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/r68_mv_idx/_search", `{
		"size":0,
		"aggs":{
			"h":{
				"date_histogram":{"field":"@timestamp","fixed_interval":"1h"},
				"aggs":{
					"s":{"sum":{"field":"val"}},
					"m":{"moving_fn":{"buckets_path":"s","window":2,"script":"0.0 / 0.0"}}
				}
			}
		}
	}`, [2]string{"Content-Type", "application/json"})

	// 9. handleCapabilitiesR61Admin & resolveGetAliasTargetIndicesR61CRUD
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/_capabilities", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_capabilities", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_capabilities", ``, http.StatusOK)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodDelete, "/_capabilities", ``)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_al_closed", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_al_closed/_close", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/missing_al_idx/_alias", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/missing_al_idx/_alias?allow_no_indices=false", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_al_closed/_alias?expand_wildcards=closed", ``, http.StatusOK)

	// 10. authorizeMonitoringBulkRequestR66 (all auth error paths + valid auth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r68_mon_u", `{"password":"mp1","roles":["superuser"]}`, http.StatusOK)
	monAuth := r68Top2FeatBasic("r68_mon_u", "mp1")
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r68_mon_dis", `{"password":"mp2","roles":["superuser"],"enabled":false}`, http.StatusOK, monAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_monitoring/bulk", "{}\n", http.StatusUnauthorized)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_monitoring/bulk", "{}\n", http.StatusUnauthorized, [2]string{"Authorization", "Basic"})
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_monitoring/bulk", "{}\n", http.StatusUnauthorized, [2]string{"Authorization", "Basic !!!"})
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_monitoring/bulk", "{}\n", http.StatusUnauthorized, r68Top2FeatBasic("", "x"))
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_monitoring/bulk", "{}\n", http.StatusUnauthorized, r68Top2FeatBasic("r68_mon_u", "wrong"))
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_monitoring/bulk", "{}\n", http.StatusUnauthorized, r68Top2FeatBasic("r68_mon_dis", "mp2"))
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_monitoring/bulk?system_id=kibana&system_api_version=8&interval=10s", "{\"index\":{}}\n{\"type\":\"cluster_stats\"}\n", http.StatusOK, monAuth)
	_ = s
}

func TestR68Top2Feat_SurgicalUncovered(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewServer(t)

	// Setup sample indices & data stream
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_su_src", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"k":{"type":"keyword"},"n":{"type":"integer"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_su_src/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","k":"a'b|c","n":5}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_su_src/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T01:00:00Z","k":"alpha","n":10}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_su_closed", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_su_closed/_close", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_index_template/r68_su_ds_tpl", `{"index_patterns":["r68_su_ds*"],"data_stream":{}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_data_stream/r68_su_ds", ``, http.StatusOK)

	// 1. Direct handleReindex uncovered branches (features.go:14754)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex", `{bad`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex", `{"conflicts":"bogus","source":{"index":"r68_su_src"},"dest":{"index":"r68_su_dst"}}`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex", `{"source":{"index":"r68_su_src"},"dest":{"index":"r68_su_dst","op_type":"bogus"}}`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex", `{"source":{"index":"r68_su_src"},"dest":{"index":"r68_su_dst","version_type":"bogus"}}`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex", `{"source":{"index":""},"dest":{"index":""}}`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex", `{"source":{"index":"r68_su_closed"},"dest":{"index":"r68_su_dst"}}`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex", `{"source":{"index":"r68_su_src"},"dest":{"index":"r68_su_closed"}}`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex", `{"source":{"index":"r68_su_src"},"dest":{"index":"r68_su_ds"}}`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex", `{"source":{"index":"r68_su_src"},"dest":{"index":"INVALID_DEST"}}`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex?slices=2&max_docs=1", `{"source":{"index":"r68_su_src"},"dest":{"index":"r68_su_dst"}}`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex?max_docs=1", `{"source":{"index":["r68_su_src"],"routing":["r1"]},"dest":{"index":"r68_su_dst"},"size":1}`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex?wait_for_completion=false", `{"source":{"index":"r68_su_src"},"dest":{"index":"r68_su_dst_async"}}`, nil)

	// 2. Direct handleRollover uncovered branches (features.go:16403)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_su_ro-000001", `{"aliases":{"r68_su_ro_al":{"is_write_index":true}}}`, http.StatusOK)
	r68Top2FeatDirect(t, s.handleRollover, http.MethodGet, "/r68_su_ro_al/_rollover", ``, map[string]string{"alias": "r68_su_ro_al"})
	r68Top2FeatDirect(t, s.handleRollover, http.MethodPost, "/r68_su_ro_al/_rollover", `{bad`, map[string]string{"alias": "r68_su_ro_al"})
	r68Top2FeatDirect(t, s.handleRollover, http.MethodPost, "/r68_su_ro_al/_rollover?dry_run=bad", `{}`, map[string]string{"alias": "r68_su_ro_al"})
	r68Top2FeatDirect(t, s.handleRollover, http.MethodPost, "/r68_su_ro_al/_rollover/INVALID_UP", `{}`, map[string]string{"alias": "r68_su_ro_al", "target": "INVALID_UP"})
	r68Top2FeatDirect(t, s.handleRollover, http.MethodPost, "/r68_su_ro_al/_rollover/r68_su_src", `{}`, map[string]string{"alias": "r68_su_ro_al", "target": "r68_su_src"})
	r68Top2FeatDirect(t, s.handleRollover, http.MethodPost, "/r68_su_ro_al/_rollover/r68_su_ro_al", `{}`, map[string]string{"alias": "r68_su_ro_al", "target": "r68_su_ro_al"})
	r68Top2FeatDirect(t, s.handleRollover, http.MethodPost, "/r68_su_ds/_rollover", `{"conditions":{"max_docs":0}}`, map[string]string{"alias": "r68_su_ds"})

	// 3. handleExplainDoc script_score + missing doc + invalid query (features.go:17166)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_su_src/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"_score * 2"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_su_src/_explain/missing_doc", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"_score * 2"}}}}`, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_su_src/_explain/1", `{"query":{"unknown_clause_q":{}}}`, http.StatusBadRequest)

	// 4. executeSingleIngestProcessor set/default/rename/pipeline error & edge branches
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_su_subfail", `{"processors":[{"fail":{"message":"sub boom"}}],"on_failure":[{"set":{"field":"recovered","value":true}}]}`, http.StatusOK)
	procCases := []struct {
		doc  map[string]any
		proc map[string]any
	}{
		{map[string]any{"k": "v"}, map[string]any{"set": map[string]any{"field": "{{bad_tpl", "value": "x"}}},
		{map[string]any{"k": "v"}, map[string]any{"set": map[string]any{"field": "dst", "copy_from": "{{bad_tpl"}}},
		{map[string]any{"k": "v"}, map[string]any{"set": map[string]any{"field": "dst", "copy_from": "missing", "ignore_missing": false}}},
		{map[string]any{"k": "", "dst": "keep"}, map[string]any{"set": map[string]any{"field": "dst", "copy_from": "k", "ignore_empty_value": true}}},
		{map[string]any{"k": "src", "dst": "keep"}, map[string]any{"set": map[string]any{"field": "dst", "copy_from": "k", "override": false}}},
		{map[string]any{"dst": "keep"}, map[string]any{"set": map[string]any{"field": "dst", "value": "new", "override": false}}},
		{map[string]any{}, map[string]any{"set": map[string]any{"field": "dst", "value": "{bad", "media_type": "application/json"}}},
		{map[string]any{}, map[string]any{"set": map[string]any{"field": "dst", "value": "", "ignore_empty_value": true}}},
		{map[string]any{}, map[string]any{"set": map[string]any{"field": "dst", "value": "{{bad_tpl"}}},
		{map[string]any{}, map[string]any{"default": map[string]any{"field": "{{bad_tpl", "value": "x"}}},
		{map[string]any{}, map[string]any{"default": map[string]any{"field": "dst", "value": "{{bad_tpl"}}},
		{map[string]any{"a": 1}, map[string]any{"rename": map[string]any{"field": "a", "target_field": "a"}}},
		{map[string]any{"a": 1}, map[string]any{"rename": map[string]any{"field": "{{bad", "target_field": "b"}}},
		{map[string]any{"a": 1}, map[string]any{"rename": map[string]any{"field": "a", "target_field": "{{bad"}}},
		{map[string]any{}, map[string]any{"pipeline": map[string]any{"name": "{{bad_tpl"}}},
		{map[string]any{}, map[string]any{"pipeline": map[string]any{"name": "r68_su_subfail"}}},
	}
	for _, tc := range procCases {
		_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(s, tc.doc, tc.proc, 0, nil, new(int))
	}

	// 5. substituteSQLParams + parseSelect + splitESQLStages
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", `{"query":"SELECT TOP 2 \"k\" ka, 'it''s', 'a\\'b', ? AS v1, ? AS v2, ? AS v3 FROM r68_su_src","params":[{"value":true},false,null]}`, http.StatusOK)
	for _, badSQL := range []string{`SELECT`, `SELECT TOP bad FROM r68_su_src`, `SELECT TOP -1 k FROM r68_su_src`, `SELECT k AS 123 FROM r68_su_src`} {
		r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_sql", fmt.Sprintf(`{"query":%q}`, badSQL), http.StatusBadRequest)
	}
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_query", `{"query":"FROM r68_su_src /* block */ // line\n| WHERE k == 'a\\'b|c' OR k == \"x || y\" // eof"}`, [2]string{"Content-Type", "application/json"})

	// 6. evalSecurityDocQueryDSL malformed & valid branches
	dlsDoc := map[string]any{"k": "alpha", "tags": []any{"x", "y"}}
	for _, q := range []map[string]any{
		{"exists": "bad"},
		{"exists": map[string]any{"field": "missing"}},
		{"term": "bad"},
		{"terms": "bad"},
		{"terms": map[string]any{"k": "not_arr", "boost": 1.5}},
		{"terms": map[string]any{"k": []any{"nope"}, "boost": 1.5}},
		{"prefix": "bad"},
		{"wildcard": "bad"},
		{"wildcard": map[string]any{"k": map[string]any{"wildcard": "no*"}}},
	} {
		_, _ = evalSecurityDocQueryDSL(dlsDoc, q)
	}

	// 7. handleFieldCapsRound61 dynamic unmapped index fallback (`if !ok` branch)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_su_dyn", `{}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_su_dyn/_doc/1?refresh=true", `{"dyn_i":2.0,"dyn_f":3.5,"dyn_obj":{"nested":"hello"}}`, http.StatusCreated)
	_ = s.syncCatalogFromBackend(context.Background())
	s.mu.Lock()
	delete(s.indices, "r68_su_dyn")
	s.aliases["r68_su_dyn"] = []string{"r68_su_dyn"}
	s.mu.Unlock()
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_su_dyn,r68_su_ds/_field_caps?fields=*&include_empty_fields=false", ``, http.StatusOK)

	// 8. round49_features.go handleSecurityAPI oauth2_token + basicAuth + api_key grant
	s.authMu.Lock()
	s.basicAuthUser = "statadmin"
	s.basicAuthPass = "statpw"
	s.authMu.Unlock()
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r68_oa_u", `{"password":"opw","roles":["superuser"]}`, http.StatusOK, r68Top2FeatBasic("statadmin", "statpw"))
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r68_oa_dis", `{"password":"opw","roles":["superuser"],"enabled":false}`, http.StatusOK, r68Top2FeatBasic("statadmin", "statpw"))
	oaResp := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"password","username":"r68_oa_u","password":"opw"}`, http.StatusOK)
	if tok, ok := oaResp["access_token"].(string); ok && tok != "" {
		r68Top2FeatDirect(t, func(w http.ResponseWriter, req *http.Request) {
			s.handleSecurityAPI(w, req, []string{"_security", "api_key", "_grant"})
		}, http.MethodPost, "/_security/api_key/_grant", fmt.Sprintf(`{"grant_type":"access_token","access_token":%q,"api_key":{"name":"tok_k"}}`, tok), nil)
	}
	r68Top2FeatDirect(t, func(w http.ResponseWriter, req *http.Request) {
		s.handleSecurityAPI(w, req, []string{"_security", "api_key", "_grant"})
	}, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"statadmin","password":"wrong","api_key":{"name":"k1"}}`, nil)
	r68Top2FeatDirect(t, func(w http.ResponseWriter, req *http.Request) {
		s.handleSecurityAPI(w, req, []string{"_security", "api_key", "_grant"})
	}, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"statadmin","password":"statpw","api_key":{"name":"k2","expiration":"bad_dur"}}`, nil)
	r68Top2FeatDirect(t, func(w http.ResponseWriter, req *http.Request) {
		s.handleSecurityAPI(w, req, []string{"_security", "api_key", "_grant"})
	}, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"statadmin","password":"statpw","api_key":{"name":"k3"}}`, nil)
	r68Top2FeatDirect(t, func(w http.ResponseWriter, req *http.Request) {
		s.handleSecurityAPI(w, req, []string{"_security", "api_key", "_grant"})
	}, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"r68_oa_dis","password":"opw","api_key":{"name":"k4"}}`, nil)
	r68Top2FeatDirect(t, func(w http.ResponseWriter, req *http.Request) {
		s.handleSecurityAPI(w, req, []string{"_security", "api_key", "_grant"})
	}, http.MethodPost, "/_security/api_key/_grant", `{"grant_type":"password","username":"missing_u","password":"opw","api_key":{"name":"k5"}}`, nil)
	r68Top2FeatDirect(t, func(w http.ResponseWriter, req *http.Request) {
		s.handleSecurityAPI(w, req, []string{"_security", "api_key"})
	}, http.MethodPost, "/_security/api_key", `{"name":"bad_auth"}`, nil, [2]string{"Authorization", "Basic !!!"})
}

func TestR68Top2Feat_Over1000(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewServer(t)

	// 1. restoreSnapshotIndexArtifacts (default_pipeline, final_pipeline, ignore_index_settings wildcard + _none override)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_snap_p1", `{"processors":[{"set":{"field":"p","value":1}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_snap_p2", `{"processors":[{"set":{"field":"f","value":2}}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ov_src", `{
		"settings":{"index.default_pipeline":"r68_snap_p1","index.final_pipeline":"r68_snap_p2","number_of_replicas":0},
		"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"integer"},"ck":{"type":"constant_keyword","value":"fixed"},"raw":{"type":"keyword","doc_values":false},"dis":{"type":"object","enabled":false},"sc":{"type":"scaled_float","scaling_factor":100}}}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ov_src/_doc/1?routing=r1&refresh=true", `{"k":"alpha","n":10,"sc":1.23,"dis":{"x":1}}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ov_src/_doc/2?routing=r2&refresh=true", `{"k":"beta","n":20,"sc":2.34,"dis":{"x":2}}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_snapshot/r68_ov_repo", `{"type":"fs","settings":{"location":"r68_ov_loc"}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_snapshot/r68_ov_repo/s1?wait_for_completion=true", `{"indices":"r68_ov_src"}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/_snapshot/r68_ov_repo/s1/_restore?wait_for_completion=true", `{
		"indices":"r68_ov_src",
		"rename_pattern":"r68_ov_src",
		"rename_replacement":"r68_ov_restored",
		"ignore_index_settings":"index.number_of_*,index.default_pipeline",
		"index_settings":{"index.default_pipeline":"_none","index.final_pipeline":"_none"}
	}`, http.StatusOK)

	// 2. executeStatefulScrollR61CRUD (stateless scroll token rehydration + expired session)
	scInit := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ov_src/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`, http.StatusOK)
	scID, _ := scInit["_scroll_id"].(string)
	if scID != "" {
		st := getOrCreateServerStateR61CRUD(s)
		st.mu.Lock()
		delete(st.scrollSessions, scID)
		st.mu.Unlock()
		// Rehydrates from stateless scroll token if supported or cleanly handles missing
		_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scID), [2]string{"Content-Type", "application/json"})

		// Expired session
		scInit2 := r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ov_src/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`, http.StatusOK)
		scID2, _ := scInit2["_scroll_id"].(string)
		if scID2 != "" {
			st.mu.Lock()
			if sess := st.scrollSessions[scID2]; sess != nil {
				sess.ExpiresAtMs = 1
			}
			st.mu.Unlock()
			_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scID2), [2]string{"Content-Type", "application/json"})
		}
	}

	// 3. evalRuntimeMappingsOrderedOnDocWithOutR62Search + emitSingleMatchedFieldIntoOutR61Search
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/r68_ov_src/_search", `{
		"runtime_mappings":{
			"rt_dt":{"type":"date","format":"epoch_millis"},
			"rt_obj":{"type":"keyword","script":{"source":"emit(params._source.k)"}}
		},
		"fields":["*","ck","sc","dis","rt_obj"],
		"query":{"match_all":{}}
	}`, [2]string{"Content-Type", "application/json"})
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/r68_ov_src/_search", `{
		"runtime_mappings":{
			"rt_comp":{"type":"composite","fields":{"sub":{"type":"date","format":"epoch_millis"}},"script":{"source":"emit('sub', 1700000000000L)"}}
		},
		"fields":["rt_comp.*"],
		"query":{"match_all":{}}
	}`, [2]string{"Content-Type", "application/json"})

	// 4. evalAndValidateSearchScriptScoreR61Search (nested script_score / function_score, non-match, compile/eval error)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ov_src/_search", `{
		"query":{
			"script_score":{
				"query":{"script_score":{"query":{"term":{"k":"alpha"}},"script":{"source":"_score * 2"}}},
				"script":{"source":"_score + 1"}
			}
		}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ov_src/_search", `{
		"query":{
			"function_score":{
				"query":{"function_score":{"query":{"term":{"k":"alpha"}},"weight":3}},
				"weight":2
			}
		}
	}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ov_src/_search", `{
		"query":{"function_score":{"query":{"term":{"k":"missing_val"}},"weight":2}}
	}`, http.StatusOK)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/r68_ov_src/_search", `{
		"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"int bad = ;"}}}
	}`, [2]string{"Content-Type", "application/json"})
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPost, "/r68_ov_src/_search", `{
		"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1 / 0"}}}
	}`, [2]string{"Content-Type", "application/json"})

	// 5. handleReindex loop branches (unrefreshed docs + runtime query script + routing + _id sort tie-breaker)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_ov_unref", `{"mappings":{"properties":{"n":{"type":"integer"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_ov_unref/_doc/u1", `{"n":100}`, http.StatusCreated)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex", `{
		"source":{"index":"r68_ov_unref","sort":[{"n":"desc"},{"_id":"asc"}],"query":{"script":{"script":{"source":"doc['n'].value > 50"}}}},
		"dest":{"index":"r68_ov_unref_dst"}
	}`, nil)
	r68Top2FeatDirect(t, s.handleReindex, http.MethodPost, "/_reindex", `{
		"source":{"index":"r68_ov_src","routing":"r1","query":{"script":{"script":{"source":"doc['n'].value > 999"}}}},
		"dest":{"index":"r68_ov_unref_dst"}
	}`, nil)
}

func TestR68Top2Feat_FinalTopUp1050(t *testing.T) {
	t.Parallel()
	s, h := r68Top2FeatNewServer(t)

	// 1. handleIngestPipeline & validateIngestPipelineProcessors
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ingest/pipeline", ``, http.StatusNotFound)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_f_bad", `{bad`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_f_bad", `{"processors":[{"set":{"field":"a","value":1,"on_failure":[]}}]}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_f_bad", `{"processors":[{"set":{"field":"a","value":1,"tag":123}}]}`, http.StatusBadRequest)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_f_p1", `{"processors":[{"pipeline":{"name":"r68_f_p2"}}]}`, http.StatusOK)
	_, _, _, _ = r68Top2FeatHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r68_f_p2", `{"processors":[{"pipeline":{"name":"r68_f_p1"}}]}`, [2]string{"Content-Type", "application/json"})
	r68Top2FeatMustHTTP(t, h, http.MethodHead, "/_ingest/pipeline", ``, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodDelete, "/_ingest/pipeline/*", ``, http.StatusOK)

	// 2. formatIngestDateWithWeekYearRound61
	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	_, _ = formatIngestDateWithWeekYearRound61(now, "epoch_millis")
	_, _ = formatIngestDateWithWeekYearRound61(now, "YYYY-'W'ww-e''")
	_, _ = formatIngestDateWithWeekYearRound61(now, "YYYY-'unclosed")

	// 3. countTopLevelSQLCallArgsR64Mem & blankQuotedAndBacktickedR65Mem
	_ = countTopLevelSQLCallArgsR64Mem(`fn()`, 2)
	_ = countTopLevelSQLCallArgsR64Mem(`fn('a\'b''c', "d\"e", `+"`f``g`"+`, (1,2))`, 2)
	_ = countTopLevelSQLCallArgsR64Mem(`fn(x)`, -1)
	_ = countTopLevelSQLCallArgsR64Mem(`fn(x)`, 1)
	_ = blankQuotedAndBacktickedR65Mem(`SELECT 'a''b\'c', "d\"e", `+"`f``g`"+` FROM tbl`, true)
	_ = blankQuotedAndBacktickedR65Mem(`SELECT 'a''b\'c', "d\"e", `+"`f``g`"+` FROM tbl`, false)

	// 4. computeRuntimeCountedTermsBucketDocsR64 (date, date_nanos, missing, script)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/r68_rt_cnt", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"dn":{"type":"date_nanos"},"k":{"type":"keyword"},"n":{"type":"integer"}}}}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rt_cnt/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","dn":1700000000000000000,"k":"a","n":5}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rt_cnt/_doc/2?refresh=true", `{"@timestamp":"2026-01-02T00:00:00Z","dn":"2026-01-02T00:00:00Z","n":10}`, http.StatusCreated)
	r68Top2FeatMustHTTP(t, h, http.MethodPost, "/r68_rt_cnt/_search", `{
		"size":0,
		"runtime_mappings":{"rt_k":{"type":"keyword","script":{"source":"if (doc['k'].size() > 0) emit(doc['k'].value)"}}},
		"aggs":{
			"t_script":{"terms":{"field":"rt_k","missing":"N/A","script":{"source":"doc['n'].value * 2"}}},
			"t_dn":{"terms":{"field":"dn","missing":"0"}},
			"t_dt":{"terms":{"field":"@timestamp","missing":"0"}}
		}
	}`, http.StatusOK)

	// 5. filterAuthorizedTargetsStatusR68 (401 unauth, 403 empty/missing roles, wildcard match on empty targets, superuser)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r68_no_idx_role", `{"cluster":["monitor"]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/role/r68_wild_role", `{"indices":[{"names":["*"],"privileges":["read"]}]}`, http.StatusOK)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r68_sup_u", `{"password":"sp1","roles":["superuser"]}`, http.StatusOK)
	supAuth := r68Top2FeatBasic("r68_sup_u", "sp1")
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r68_no_idx_u", `{"password":"p1","roles":["r68_no_idx_role"]}`, http.StatusOK, supAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodPut, "/_security/user/r68_wild_u", `{"password":"p1","roles":["r68_wild_role"]}`, http.StatusOK, supAuth)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_rt_cnt/_search", ``, http.StatusUnauthorized)
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/r68_rt_cnt/_search", ``, http.StatusForbidden, r68Top2FeatBasic("r68_no_idx_u", "p1"))
	r68Top2FeatMustHTTP(t, h, http.MethodGet, "/nonexistent_idx*/_search?allow_no_indices=true", ``, http.StatusOK, r68Top2FeatBasic("r68_wild_u", "p1"))
	_ = s
}
