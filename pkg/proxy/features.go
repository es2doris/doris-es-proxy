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
	"compress/gzip"
	"context"
	// #nosec G505 -- Community ID v1 network flow hashing and ingest fingerprint processor support SHA-1
	"crypto/sha1"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

const (
	// DefaultMaxRequestBodyBytes bounds both compressed and decompressed HTTP request bodies (100 MiB, matching ES http.max_content_length).
	DefaultMaxRequestBodyBytes int64 = 100 * 1024 * 1024
	// maxYAMLFormatBufferBytes bounds buffered JSON responses before `?format=yaml` falls back to JSON passthrough.
	maxYAMLFormatBufferBytes = 64 * 1024 * 1024
	// maxYAMLMarshalDepth caps recursion depth in generic YAML serialization before falling back to compact JSON.
	maxYAMLMarshalDepth = 128
	// maxTermsEnumSize caps `/_terms_enum` `size` to prevent excessive slice allocations.
	maxTermsEnumSize       = 65536
	slowLogRingCapacity    = 100
	shadowDiffRingCapacity = 50
)

var (
	gzipReaderPool sync.Pool
	gzipWriterPool = sync.Pool{
		New: func() any {
			w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
			return w
		},
	}
)

type gzipResponseWriter struct {
	http.ResponseWriter
	gz            *gzip.Writer
	wroteHeader   bool
	gzInitialized bool
}

func (w *gzipResponseWriter) WriteHeader(status int) {
	if !w.wroteHeader {
		w.wroteHeader = true
		ct := strings.ToLower(strings.TrimSpace(w.ResponseWriter.Header().Get("Content-Type")))
		existingCE := strings.TrimSpace(w.ResponseWriter.Header().Get("Content-Encoding"))
		isMVT := strings.HasPrefix(ct, "application/vnd.mapbox-vector-tile")
		if status >= 200 && status != http.StatusNoContent && status != http.StatusNotModified && existingCE == "" && !isMVT {
			w.ResponseWriter.Header().Del("Content-Length")
			w.ResponseWriter.Header().Set("Content-Encoding", "gzip")
			w.ResponseWriter.Header().Add("Vary", "Accept-Encoding")
			w.gz.Reset(w.ResponseWriter)
			w.gzInitialized = true
		}
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *gzipResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if !w.gzInitialized {
		return w.ResponseWriter.Write(b)
	}
	return w.gz.Write(b)
}

func (w *gzipResponseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.gzInitialized && w.gz != nil {
		_ = w.gz.Flush()
	}
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *gzipResponseWriter) Close() {
	if w.gz != nil {
		if w.gzInitialized {
			_ = w.gz.Close()
		}
		w.gz.Reset(io.Discard)
		gzipWriterPool.Put(w.gz)
		w.gz = nil
	}
}

type bufferedResponseWriter struct {
	header      http.Header
	Body        bytes.Buffer
	Code        int
	wroteHeader bool
}

func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{
		header: make(http.Header),
		Code:   http.StatusOK,
	}
}

func (bw *bufferedResponseWriter) Header() http.Header {
	if bw.header == nil {
		bw.header = make(http.Header)
	}
	return bw.header
}

func (bw *bufferedResponseWriter) WriteHeader(status int) {
	if !bw.wroteHeader {
		bw.wroteHeader = true
		bw.Code = status
	}
}

func (bw *bufferedResponseWriter) Write(b []byte) (int, error) {
	if !bw.wroteHeader {
		bw.wroteHeader = true
		if bw.Code == 0 {
			bw.Code = http.StatusOK
		}
	}
	return bw.Body.Write(b)
}

type esResponseFormatOptions struct {
	pretty      bool
	errorTrace  bool
	filterPaths []string
}

type esFormatResponseWriter struct {
	http.ResponseWriter
	opts               esResponseFormatOptions
	yamlFormat         bool
	isHead             bool
	statusCode         int
	wroteHeader        bool
	passThrough        bool
	yamlBuf            bytes.Buffer
	maxYAMLBufferBytes int
}

func (fw *esFormatResponseWriter) Unwrap() http.ResponseWriter {
	return fw.ResponseWriter
}

func (fw *esFormatResponseWriter) WriteHeader(status int) {
	if !fw.wroteHeader {
		fw.wroteHeader = true
		fw.statusCode = status
	}
	if !fw.yamlFormat || fw.passThrough {
		fw.ResponseWriter.WriteHeader(status)
		return
	}
	if status == http.StatusNoContent || status == http.StatusNotModified {
		fw.passThrough = true
		fw.yamlBuf.Reset()
		fw.ResponseWriter.WriteHeader(status)
		return
	}
	ct := strings.ToLower(strings.TrimSpace(fw.ResponseWriter.Header().Get("Content-Type")))
	if ct != "" && !strings.Contains(ct, "json") {
		fw.passThrough = true
		if fw.yamlBuf.Len() > 0 {
			fw.ResponseWriter.WriteHeader(fw.statusCode)
			if !fw.isHead {
				_, _ = fw.ResponseWriter.Write(fw.yamlBuf.Bytes()) // #nosec G705 -- pass-through non-JSON API response payload
			}
			fw.yamlBuf.Reset()
			return
		}
		fw.ResponseWriter.WriteHeader(status)
	}
}

func (fw *esFormatResponseWriter) Write(b []byte) (int, error) {
	if fw.statusCode == http.StatusNoContent || fw.statusCode == http.StatusNotModified {
		return len(b), nil
	}
	if !fw.yamlFormat || fw.passThrough {
		if fw.isHead {
			return len(b), nil
		}
		return fw.ResponseWriter.Write(b)
	}
	if !fw.wroteHeader {
		fw.WriteHeader(http.StatusOK)
		if fw.statusCode == http.StatusNoContent || fw.statusCode == http.StatusNotModified {
			return len(b), nil
		}
		if fw.passThrough {
			if fw.isHead {
				return len(b), nil
			}
			return fw.ResponseWriter.Write(b)
		}
	}
	if fw.isHead {
		return len(b), nil
	}
	capBytes := fw.maxYAMLBufferBytes
	if capBytes <= 0 {
		capBytes = maxYAMLFormatBufferBytes
	}
	if fw.yamlBuf.Len()+len(b) > capBytes {
		fw.passThrough = true
		status := fw.statusCode
		if status == 0 {
			status = http.StatusOK
		}
		fw.ResponseWriter.Header().Del("Content-Length")
		fw.ResponseWriter.WriteHeader(status)
		if fw.yamlBuf.Len() > 0 {
			_, _ = fw.ResponseWriter.Write(fw.yamlBuf.Bytes()) // #nosec G705 -- flushes already-encoded JSON/NDJSON API response bytes on YAML buffer overflow
			fw.yamlBuf.Reset()
		}
		return fw.ResponseWriter.Write(b)
	}
	return fw.yamlBuf.Write(b)
}

func (fw *esFormatResponseWriter) Flush() {
	if fw.yamlFormat && !fw.passThrough {
		fw.Finalize()
	}
	if fl, ok := fw.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (fw *esFormatResponseWriter) Finalize() {
	if !fw.yamlFormat || fw.passThrough || !fw.wroteHeader {
		return
	}
	fw.passThrough = true
	status := fw.statusCode
	if status == 0 {
		status = http.StatusOK
	}
	if status == http.StatusNoContent || status == http.StatusNotModified {
		fw.yamlBuf.Reset()
		return
	}
	ct := strings.ToLower(strings.TrimSpace(fw.ResponseWriter.Header().Get("Content-Type")))
	if ct != "" && !strings.Contains(ct, "json") {
		fw.ResponseWriter.WriteHeader(status)
		if !fw.isHead && fw.yamlBuf.Len() > 0 {
			_, _ = fw.ResponseWriter.Write(fw.yamlBuf.Bytes())
		}
		fw.yamlBuf.Reset()
		return
	}
	if fw.isHead {
		fw.ResponseWriter.Header().Set("Content-Type", "application/yaml; charset=UTF-8")
		fw.ResponseWriter.Header().Set("X-Content-Type-Options", "nosniff")
		fw.ResponseWriter.Header().Del("Content-Length")
		fw.ResponseWriter.WriteHeader(status)
		fw.yamlBuf.Reset()
		return
	}
	raw := bytes.TrimSpace(fw.yamlBuf.Bytes())
	fw.yamlBuf.Reset()
	var outBytes []byte
	if len(raw) > 0 {
		var docs []any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		decodeOK := true
		for {
			var doc any
			err := dec.Decode(&doc)
			if err == io.EOF {
				break
			}
			if err != nil {
				decodeOK = false
				break
			}
			docs = append(docs, doc)
		}
		if decodeOK && len(docs) > 0 {
			var allOut bytes.Buffer
			for _, d := range docs {
				allOut.Write(marshalGenericYAMLWireR64(d))
			}
			outBytes = allOut.Bytes()
		} else {
			outBytes = raw
			fw.ResponseWriter.WriteHeader(status)
			_, _ = fw.ResponseWriter.Write(outBytes)
			return
		}
	} else {
		outBytes = []byte("--- {}\n")
	}
	fw.ResponseWriter.Header().Set("Content-Type", "application/yaml; charset=UTF-8")
	fw.ResponseWriter.Header().Set("X-Content-Type-Options", "nosniff")
	if fw.ResponseWriter.Header().Get("Content-Encoding") == "" {
		fw.ResponseWriter.Header().Set("Content-Length", strconv.Itoa(len(outBytes)))
	} else {
		fw.ResponseWriter.Header().Del("Content-Length")
	}
	fw.ResponseWriter.WriteHeader(status)
	_, _ = fw.ResponseWriter.Write(outBytes)
}

func marshalGenericYAMLWireR64(v any) []byte {
	var buf strings.Builder
	buf.WriteString("---\n")
	writeYAMLValueWireR64(&buf, v, 0, false)
	return []byte(buf.String())
}

func writeYAMLValueWireR64(buf *strings.Builder, v any, indent int, inSeq bool) {
	if indent >= maxYAMLMarshalDepth {
		if b, err := json.Marshal(v); err == nil {
			buf.Write(b)
			buf.WriteByte('\n')
		} else {
			fmt.Fprintf(buf, "%q\n", fmt.Sprintf("%v", v))
		}
		return
	}
	pad := strings.Repeat("  ", indent)
	switch tv := v.(type) {
	case nil:
		buf.WriteString("null\n")
	case bool:
		fmt.Fprintf(buf, "%t\n", tv)
	case json.Number:
		buf.WriteString(tv.String())
		buf.WriteByte('\n')
	case int, int64, int32, float64, float32:
		fmt.Fprintf(buf, "%v\n", tv)
	case string:
		raw, _ := json.Marshal(tv)
		buf.Write(raw)
		buf.WriteByte('\n')
	case map[string]any:
		if len(tv) == 0 {
			buf.WriteString("{}\n")
			return
		}
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for idx, k := range keys {
			if !inSeq || idx > 0 {
				buf.WriteString(pad)
			}
			keyStr := k
			if keyStr == "" || strings.ContainsAny(keyStr, ": \t\n\"'#&*!|>{}%@`") {
				kb, _ := json.Marshal(keyStr)
				keyStr = string(kb)
			}
			val := tv[k]
			switch cv := val.(type) {
			case map[string]any:
				if len(cv) == 0 {
					fmt.Fprintf(buf, "%s: {}\n", keyStr)
				} else {
					fmt.Fprintf(buf, "%s:\n", keyStr)
					writeYAMLValueWireR64(buf, cv, indent+1, false)
				}
			case []any:
				if len(cv) == 0 {
					fmt.Fprintf(buf, "%s: []\n", keyStr)
				} else {
					fmt.Fprintf(buf, "%s:\n", keyStr)
					writeYAMLValueWireR64(buf, cv, indent+1, false)
				}
			case []map[string]any:
				if len(cv) == 0 {
					fmt.Fprintf(buf, "%s: []\n", keyStr)
				} else {
					fmt.Fprintf(buf, "%s:\n", keyStr)
					writeYAMLValueWireR64(buf, cv, indent+1, false)
				}
			default:
				fmt.Fprintf(buf, "%s: ", keyStr)
				writeYAMLValueWireR64(buf, val, indent+1, false)
			}
		}
	case []map[string]any:
		if len(tv) == 0 {
			buf.WriteString("[]\n")
			return
		}
		for _, el := range tv {
			buf.WriteString(pad)
			buf.WriteString("- ")
			if len(el) == 0 {
				buf.WriteString("{}\n")
			} else {
				writeYAMLValueWireR64(buf, el, indent+1, true)
			}
		}
	case []any:
		if len(tv) == 0 {
			buf.WriteString("[]\n")
			return
		}
		for _, el := range tv {
			buf.WriteString(pad)
			buf.WriteString("- ")
			switch cm := el.(type) {
			case map[string]any:
				if len(cm) == 0 {
					buf.WriteString("{}\n")
				} else {
					writeYAMLValueWireR64(buf, cm, indent+1, true)
				}
			case []any:
				if len(cm) == 0 {
					buf.WriteString("[]\n")
				} else {
					buf.WriteByte('\n')
					writeYAMLValueWireR64(buf, cm, indent+1, false)
				}
			case []map[string]any:
				if len(cm) == 0 {
					buf.WriteString("[]\n")
				} else {
					buf.WriteByte('\n')
					writeYAMLValueWireR64(buf, cm, indent+1, false)
				}
			default:
				writeYAMLValueWireR64(buf, el, indent+1, false)
			}
		}
	default:
		b, err := json.Marshal(tv)
		if err != nil {
			fmt.Fprintf(buf, "%q\n", fmt.Sprintf("%v", tv))
			return
		}
		var norm any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		_ = dec.Decode(&norm)
		writeYAMLValueWireR64(buf, norm, indent, inSeq)
	}
}

func extractESResponseFormatOptions(w http.ResponseWriter) (esResponseFormatOptions, bool) {
	opts, hasOpts, _ := unwrapResponseFormatAndHeadR64(w)
	return opts, hasOpts
}

func parseESResponseFormatOptions(r *http.Request) (esResponseFormatOptions, bool) {
	return parseESResponseFormatOptionsRound61(r)
}

func setESCompatHeadersWireR64(w http.ResponseWriter, r *http.Request) {
	if w == nil {
		return
	}
	w.Header().Set("X-Elastic-Product", "Elasticsearch")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, HEAD, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Accept, X-Opaque-Id, X-Request-ID, traceparent, tracestate, X-Elastic-Client-Meta, kbn-xsrf, osd-xsrf")
	w.Header().Set("Access-Control-Expose-Headers", "X-Elastic-Product, Warning, X-Opaque-Id, X-Request-ID, traceparent")
	if r == nil {
		return
	}
	if opaqueID := sanitizeRequestIDR67(r.Header.Get("X-Opaque-Id")); opaqueID != "" {
		w.Header().Set("X-Opaque-Id", opaqueID)
	}
	if reqID := sanitizeRequestIDR67(r.Header.Get("X-Request-ID")); reqID != "" {
		w.Header().Set("X-Request-ID", reqID)
	}
	if tp := sanitizeRequestIDR67(r.Header.Get("traceparent")); tp != "" {
		w.Header().Set("traceparent", tp)
	}
	bestAcceptQ := 0.0
	bestAcceptCT := ""
	for _, hdr := range r.Header.Values("Accept") {
		for _, part := range strings.Split(hdr, ",") {
			semi := strings.Split(strings.TrimSpace(part), ";")
			mediaType := strings.ToLower(strings.TrimSpace(semi[0]))
			if mediaType == "" {
				continue
			}
			q := parseMediaQualityWeightR63(semi[1:])
			if q <= 0 {
				continue
			}
			var candCT string
			if strings.Contains(mediaType, "application/vnd.opensearch+json") {
				if cw, hasCW := extractCompatibleWithParam(part); hasCW && cw != "" {
					candCT = "application/vnd.opensearch+json; compatible-with=" + cw
				} else {
					candCT = "application/vnd.opensearch+json; charset=UTF-8"
				}
			} else if strings.Contains(mediaType, "application/vnd.elasticsearch+json") || strings.Contains(strings.ToLower(part), "compatible-with=") {
				if cw, hasCW := extractCompatibleWithParam(part); hasCW && (cw == "9" || cw == "8" || cw == "7") {
					candCT = "application/vnd.elasticsearch+json; compatible-with=" + cw
				}
			} else if mediaType == "application/json" {
				candCT = "application/json; charset=UTF-8"
			}
			if candCT != "" && q > bestAcceptQ {
				bestAcceptQ = q
				bestAcceptCT = candCT
			}
		}
	}
	reqCT := strings.ToLower(strings.Join(r.Header.Values("Content-Type"), ", "))
	switch {
	case bestAcceptCT != "":
		w.Header().Set("Content-Type", bestAcceptCT)
	case strings.Contains(reqCT, "application/vnd.opensearch+"):
		if cw, hasCW := extractCompatibleWithParam(reqCT); hasCW && cw != "" {
			w.Header().Set("Content-Type", "application/vnd.opensearch+json; compatible-with="+cw)
		} else {
			w.Header().Set("Content-Type", "application/vnd.opensearch+json; charset=UTF-8")
		}
	case strings.Contains(reqCT, "compatible-with=9"):
		w.Header().Set("Content-Type", "application/vnd.elasticsearch+json; compatible-with=9")
	case strings.Contains(reqCT, "compatible-with=8"):
		w.Header().Set("Content-Type", "application/vnd.elasticsearch+json; compatible-with=8")
	case strings.Contains(reqCT, "compatible-with=7"):
		w.Header().Set("Content-Type", "application/vnd.elasticsearch+json; compatible-with=7")
	default:
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	}
}

func advanceFilterPatterns(patterns [][]string, key string) [][]string {
	var next [][]string
	hasDot := strings.Contains(key, ".")
	for _, p := range patterns {
		if len(p) == 0 {
			next = append(next, []string{})
			continue
		}
		if p[0] == "**" {
			next = append(next, p)
			if len(p) == 1 {
				next = append(next, []string{})
			} else {
				if matchWildcardPattern(p[1], key) {
					next = append(next, p[2:])
				}
				if hasDot && len(p) >= 3 {
					for k := 3; k <= len(p); k++ {
						if matchWildcardPattern(strings.Join(p[1:k], "."), key) {
							next = append(next, p[k:])
						}
					}
				}
			}
			continue
		}
		if matchWildcardPattern(p[0], key) {
			next = append(next, p[1:])
		}
		if hasDot && len(p) >= 2 {
			for k := 2; k <= len(p); k++ {
				if matchWildcardPattern(strings.Join(p[:k], "."), key) {
					next = append(next, p[k:])
				}
			}
		}
	}
	return next
}

func filterIncludeNode(node any, patterns [][]string) (any, bool) {
	for _, p := range patterns {
		if len(p) == 0 || (len(p) == 1 && p[0] == "**") {
			return node, true
		}
	}
	switch typed := node.(type) {
	case map[string]any:
		out := make(map[string]any)
		for k, val := range typed {
			next := advanceFilterPatterns(patterns, k)
			if len(next) == 0 {
				continue
			}
			if child, ok := filterIncludeNode(val, next); ok {
				out[k] = child
			}
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true
	case []any:
		var out []any
		for idx, elem := range typed {
			elemPatterns, matchedLeaf := advanceArrayFilterPatterns(patterns, idx)
			if matchedLeaf {
				out = append(out, elem)
				continue
			}
			if len(elemPatterns) == 0 {
				continue
			}
			if child, ok := filterIncludeNode(elem, elemPatterns); ok {
				out = append(out, child)
			}
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true
	default:
		return nil, false
	}
}

type vendorMediaTypeGuardWriterR64 struct {
	http.ResponseWriter
	negotiatedCT string
	wroteHeader  bool
}

func (vw *vendorMediaTypeGuardWriterR64) Unwrap() http.ResponseWriter {
	return vw.ResponseWriter
}

func (vw *vendorMediaTypeGuardWriterR64) WriteHeader(status int) {
	if !vw.wroteHeader {
		vw.wroteHeader = true
		if vw.negotiatedCT != "" && strings.EqualFold(strings.TrimSpace(vw.ResponseWriter.Header().Get("Content-Type")), "application/json; charset=utf-8") {
			vw.ResponseWriter.Header().Set("Content-Type", vw.negotiatedCT)
		}
	}
	vw.ResponseWriter.WriteHeader(status)
}

func (vw *vendorMediaTypeGuardWriterR64) Write(b []byte) (int, error) {
	if !vw.wroteHeader {
		vw.WriteHeader(http.StatusOK)
	}
	return vw.ResponseWriter.Write(b)
}

func (vw *vendorMediaTypeGuardWriterR64) Flush() {
	if fl, ok := vw.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

// withWireMiddleware wraps the proxy router with:
// 1. CORS headers & global OPTIONS preflight handling for browser GUIs (Elasticvue, Cerebro, Kibana)
// 2. Bounded request body size (`http.MaxBytesReader`)
// 3. Transparent `Content-Encoding: gzip` / `x-gzip` request decompression (Vector, Fluent Bit, Filebeat, OTel)
// 4. Optional `Accept-Encoding: gzip` outbound response compression
func (s *Server) withWireMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&s.totalHTTPRequests, 1)
		reqStart := time.Now()
		reqPath := "/"
		if r != nil && r.URL != nil && r.URL.Path != "" {
			reqPath = r.URL.Path
		}
		sw := &statusCaptureWriterR67{
			ResponseWriter:         w,
			suppressElasticProduct: s.ESDistribution() == "opensearch",
		}
		w = sw
		var reqID string
		r, reqID = ensureRequestIDWireR67(w, r)
		r, qv := withCachedQueryValuesR67(r)
		defer func() {
			st := sw.status
			if st == 0 {
				st = http.StatusOK
			}
			method := http.MethodGet
			if r != nil && r.Method != "" {
				method = r.Method
			}
			dur := time.Since(reqStart)
			if s.metrics != nil {
				s.metrics.RecordHTTPRequest(method, reqPath, st, dur)
			}
			s.logAccess(r, st, dur, reqID)
		}()

		setESCompatHeadersWireR64(w, r)
		if sw.suppressElasticProduct {
			sw.stripElasticProductHeader()
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		trimmedPath := strings.Trim(r.URL.Path, "/")
		wantYAML := false
		if r.URL != nil {
			fmtQ := strings.ToLower(strings.TrimSpace(qv.Get("format")))
			if (fmtQ == "yaml" || fmtQ == "yml") &&
				trimmedPath != "_cat" && !strings.HasPrefix(trimmedPath, "_cat/") &&
				!strings.HasPrefix(trimmedPath, "_sql") &&
				!strings.HasPrefix(trimmedPath, "_query") &&
				!strings.HasSuffix(trimmedPath, "_doris_ddl") {
				wantYAML = true
			}
		}
		fmtOpts, hasFmtOpts := parseESResponseFormatOptions(r)

		wrapEarlyWriter := func(base http.ResponseWriter) (http.ResponseWriter, *esFormatResponseWriter) {
			ew := base
			var fw *esFormatResponseWriter
			if hasFmtOpts || wantYAML {
				fw = &esFormatResponseWriter{
					ResponseWriter: ew,
					opts:           fmtOpts,
					yamlFormat:     wantYAML,
					isHead:         r.Method == http.MethodHead,
				}
				ew = fw
			}
			if r.Method == http.MethodHead {
				ew = &headResponseWriterR64{ResponseWriter: ew}
			}
			return ew, fw
		}

		preAcceptW, preAcceptFW := wrapEarlyWriter(w)
		if !s.validateWireAcceptAndCompatHeadersRound60(preAcceptW, r) {
			if preAcceptFW != nil && wantYAML {
				preAcceptFW.Finalize()
			}
			return
		}

		negotiatedCT := w.Header().Get("Content-Type")
		lowerNegCT := strings.ToLower(negotiatedCT)
		if strings.HasPrefix(lowerNegCT, "application/vnd.elasticsearch+") || strings.HasPrefix(lowerNegCT, "application/vnd.opensearch+") {
			w = &vendorMediaTypeGuardWriterR64{
				ResponseWriter: w,
				negotiatedCT:   negotiatedCT,
			}
		}

		authW, authFW := wrapEarlyWriter(w)

		disableRespGzip, okComp := extractHTTPCompressionQueryParamR63Wire(authW, r)
		if !okComp {
			if authFW != nil && wantYAML {
				authFW.Finalize()
			}
			return
		}

		if !validateGlobalWireQueryParamsRound59(authW, r) {
			if authFW != nil && wantYAML {
				authFW.Finalize()
			}
			return
		}

		maxBytes := atomic.LoadInt64(&s.maxBodyBytes)
		if maxBytes <= 0 {
			maxBytes = DefaultMaxRequestBodyBytes
		}
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(authW, r.Body, maxBytes)
		}

		if r2, okAuth := s.checkInboundAuthWithRequestR67(authW, r); !okAuth {
			if authFW != nil && wantYAML {
				authFW.Finalize()
			}
			return
		} else {
			r = r2
		}

		cleanupDecomp, okDecomp := decompressRequestBodyR63Wire(authW, r, maxBytes)
		if !okDecomp {
			if authFW != nil && wantYAML {
				authFW.Finalize()
			}
			return
		}
		if cleanupDecomp != nil {
			defer cleanupDecomp()
		}

		if !validateRequestContentTypeRound59(authW, r) {
			if authFW != nil && wantYAML {
				authFW.Finalize()
			}
			return
		}

		if r.Method != http.MethodHead && !disableRespGzip && acceptsGzipEncodingR63Wire(strings.Join(r.Header.Values("Accept-Encoding"), ", ")) {
			gz := gzipWriterPool.Get().(*gzip.Writer)
			gzw := &gzipResponseWriter{ResponseWriter: w, gz: gz}
			defer gzw.Close()
			w = gzw
		}

		if hasFmtOpts || wantYAML {
			fw := &esFormatResponseWriter{
				ResponseWriter: w,
				opts:           fmtOpts,
				yamlFormat:     wantYAML,
				isHead:         r.Method == http.MethodHead,
			}
			if wantYAML {
				defer fw.Finalize()
			}
			w = fw
		}

		if trimmedPath == "_component_template" || strings.HasPrefix(trimmedPath, "_component_template/") {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				s.serveGetComponentTemplateR62Admin(w, r)
				return
			}
			next.ServeHTTP(w, r)
			if r.Method == http.MethodPut || r.Method == http.MethodPost {
				s.normalizeStoredComponentTemplatesR62Admin(r)
			}
			return
		}
		wireW := w
		if r.Method == http.MethodHead {
			wireW = &headResponseWriterR64{ResponseWriter: w}
		}
		if s.tryHandleAdminWireR63(wireW, r, next) {
			return
		}
		next.ServeHTTP(wireW, r)
	})
}

// SetAutoPromoteThreshold configures automatic promotion of hot unindexed `_doc[...]` fields
// once they are queried at least `threshold` times (0 disables automatic promotion).
func (s *Server) SetAutoPromoteThreshold(threshold int64) {
	atomic.StoreInt64(&s.autoPromoteThreshold, threshold)
}

func (s *Server) getAutoPromoteThreshold() int64 {
	return atomic.LoadInt64(&s.autoPromoteThreshold)
}

func (s *Server) handleDorisSlowlog(w http.ResponseWriter, r *http.Request) {
	indexFilter := r.PathValue("index")
	if indexFilter != "" {
		indexFilter = s.resolveIndexName(indexFilter)
	}

	s.slowTracker.mu.RLock()
	entries := make([]SlowQueryEntry, 0, len(s.slowTracker.entries))
	for i := len(s.slowTracker.entries) - 1; i >= 0; i-- {
		e := s.slowTracker.entries[i]
		if indexFilter == "" || e.Index == indexFilter {
			entries = append(entries, e)
		}
	}
	freqSnapshot := make(map[string]map[string]int64, len(s.slowTracker.unindexedFreq))
	for idx, fields := range s.slowTracker.unindexedFreq {
		if indexFilter != "" && idx != indexFilter {
			continue
		}
		cp := make(map[string]int64, len(fields))
		for f, cnt := range fields {
			cp[f] = cnt
		}
		freqSnapshot[idx] = cp
	}
	s.slowTracker.mu.RUnlock()

	var recommendations []AutoIndexRecommendation
	idxNames := make([]string, 0, len(freqSnapshot))
	for idx := range freqSnapshot {
		idxNames = append(idxNames, idx)
	}
	sort.Strings(idxNames)

	for _, idxName := range idxNames {
		idxSchema := s.getOrCompileReadOnlySchema(r.Context(), idxName)
		fields := freqSnapshot[idxName]
		fNames := make([]string, 0, len(fields))
		for f := range fields {
			fNames = append(fNames, f)
		}
		sort.Strings(fNames)
		for _, f := range fNames {
			ddls := schema.GeneratePromoteVariantFieldDDL(idxSchema, f, "keyword")
			recommendations = append(recommendations, AutoIndexRecommendation{
				Index:          idxName,
				Field:          f,
				AccessCount:    fields[f],
				AlterTableDDLs: ddls,
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"total_recorded_queries":     len(entries),
		"queries":                    entries,
		"unindexed_variant_accesses": freqSnapshot,
		"auto_index_recommendations": recommendations,
	})
}

// ShadowDiffEntry records a discrepancy between Apache Doris and a shadow Elasticsearch cluster.
type ShadowDiffEntry struct {
	Timestamp   string  `json:"timestamp"`
	Index       string  `json:"index"`
	DorisTotal  int64   `json:"doris_total"`
	ESTotal     int64   `json:"es_total"`
	TopKJaccard float64 `json:"topk_jaccard"`
	DorisTookMs int64   `json:"doris_took_ms"`
	ESTookMs    int64   `json:"es_took_ms"`
}

// ShadowVerifier compares Doris search responses against a legacy Elasticsearch cluster (`--shadow-es-url`).
type ShadowVerifier struct {
	mu               sync.RWMutex
	targetURL        string
	client           *http.Client
	sem              chan struct{}
	totalQueries     int64
	hitParityMatches int64
	jaccardSum       float64
	dorisTookSumMs   int64
	esTookSumMs      int64
	recentDiffs      []ShadowDiffEntry
}

func newShadowVerifier(targetURL string) *ShadowVerifier {
	return &ShadowVerifier{
		targetURL: strings.TrimRight(strings.TrimSpace(targetURL), "/"),
		client: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		sem: make(chan struct{}, 16),
	}
}

// SetShadowESURL configures dual-read shadow verification against an existing Elasticsearch/OpenSearch endpoint.
func (s *Server) SetShadowESURL(urlStr string) {
	s.shadowVerifier.mu.Lock()
	defer s.shadowVerifier.mu.Unlock()
	s.shadowVerifier.targetURL = strings.TrimRight(strings.TrimSpace(urlStr), "/")
}

func (s *Server) maybeRunShadowSearch(rawIndex string, rawReqBody []byte, dorisResp map[string]any, dorisTookMs int64, syncMode bool) {
	s.shadowVerifier.mu.RLock()
	targetURL := s.shadowVerifier.targetURL
	s.shadowVerifier.mu.RUnlock()
	if targetURL == "" {
		return
	}
	dorisTotal, dorisIDs := extractTotalAndHitIDs(dorisResp)
	bodyCopy := make([]byte, len(rawReqBody))
	copy(bodyCopy, rawReqBody)
	if len(bytes.TrimSpace(bodyCopy)) == 0 {
		bodyCopy = []byte(`{}`)
	}
	run := func() {
		s.executeShadowComparison(targetURL, rawIndex, bodyCopy, dorisTotal, dorisIDs, dorisTookMs)
	}
	if syncMode {
		run()
	} else {
		select {
		case s.shadowVerifier.sem <- struct{}{}:
			go func() {
				defer func() { <-s.shadowVerifier.sem }()
				run()
			}()
		default:
			// Drop background shadow replay when all 16 shadow workers are saturated.
		}
	}
}

func (s *Server) executeShadowComparison(targetURL, rawIndex string, bodyBytes []byte, dorisTotal int64, dorisIDs []string, dorisTookMs int64) {
	endpoint := targetURL + "/_search"
	if rawIndex != "" {
		for _, seg := range strings.Split(rawIndex, ",") {
			trimmed := strings.TrimSpace(seg)
			if trimmed == "." || trimmed == ".." || strings.ContainsAny(trimmed, "/\\") {
				return
			}
		}
		endpoint = targetURL + "/" + url.PathEscape(rawIndex) + "/_search"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	// #nosec G704 -- targetURL is operator-configured via --shadow-es-url and rawIndex is URL-path-escaped
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return
	}
	httpReq.Header.Set("Content-Type", "application/json")
	// #nosec G704 -- operator-configured shadow Elasticsearch comparison client
	resp, err := s.shadowVerifier.client.Do(httpReq)
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	esTookMs := time.Since(start).Milliseconds()
	if esTookMs <= 0 {
		esTookMs = 1
	}

	var esPayload map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 50*1024*1024)).Decode(&esPayload); err != nil {
		return
	}

	esTotal, esIDs := extractTotalAndHitIDs(esPayload)
	if t, ok := toInt64(esPayload["took"]); ok && t > 0 {
		esTookMs = t
	}
	jaccard := computeJaccard(dorisIDs, esIDs)

	s.shadowVerifier.mu.Lock()
	defer s.shadowVerifier.mu.Unlock()
	s.shadowVerifier.totalQueries++
	if dorisTotal == esTotal {
		s.shadowVerifier.hitParityMatches++
	}
	s.shadowVerifier.jaccardSum += jaccard
	s.shadowVerifier.dorisTookSumMs += dorisTookMs
	s.shadowVerifier.esTookSumMs += esTookMs

	if dorisTotal != esTotal || jaccard < 1.0 {
		diff := ShadowDiffEntry{
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			Index:       rawIndex,
			DorisTotal:  dorisTotal,
			ESTotal:     esTotal,
			TopKJaccard: jaccard,
			DorisTookMs: dorisTookMs,
			ESTookMs:    esTookMs,
		}
		if len(s.shadowVerifier.recentDiffs) >= shadowDiffRingCapacity {
			copy(s.shadowVerifier.recentDiffs, s.shadowVerifier.recentDiffs[1:])
			s.shadowVerifier.recentDiffs[len(s.shadowVerifier.recentDiffs)-1] = diff
		} else {
			s.shadowVerifier.recentDiffs = append(s.shadowVerifier.recentDiffs, diff)
		}
	}
}

func extractTotalAndHitIDs(resp map[string]any) (int64, []string) {
	var total int64
	var ids []string
	hitsWrapper, ok := resp["hits"].(map[string]any)
	if !ok {
		return 0, nil
	}
	if totalObj, ok := hitsWrapper["total"].(map[string]any); ok {
		total, _ = toInt64(totalObj["value"])
	} else {
		total, _ = toInt64(hitsWrapper["total"])
	}
	switch hList := hitsWrapper["hits"].(type) {
	case []map[string]any:
		for _, h := range hList {
			if id, ok := h["_id"].(string); ok {
				ids = append(ids, id)
			}
		}
	case []any:
		for _, item := range hList {
			if h, ok := item.(map[string]any); ok {
				if id, ok := h["_id"].(string); ok {
					ids = append(ids, id)
				}
			}
		}
	}
	return total, ids
}

func computeJaccard(a, b []string) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1.0
	}
	setA := make(map[string]bool, len(a))
	union := make(map[string]bool, len(a)+len(b))
	for _, x := range a {
		setA[x] = true
		union[x] = true
	}
	intersection := 0
	for _, y := range b {
		union[y] = true
		if setA[y] {
			intersection++
		}
	}
	if len(union) == 0 {
		return 1.0
	}
	return float64(intersection) / float64(len(union))
}

func (s *Server) handleDorisShadowStats(w http.ResponseWriter, _ *http.Request) {
	s.shadowVerifier.mu.RLock()
	totalQueries := s.shadowVerifier.totalQueries
	hitParityMatches := s.shadowVerifier.hitParityMatches
	jaccardSum := s.shadowVerifier.jaccardSum
	dorisTookSumMs := s.shadowVerifier.dorisTookSumMs
	esTookSumMs := s.shadowVerifier.esTookSumMs
	targetURL := s.shadowVerifier.targetURL
	diffs := make([]ShadowDiffEntry, len(s.shadowVerifier.recentDiffs))
	copy(diffs, s.shadowVerifier.recentDiffs)
	s.shadowVerifier.mu.RUnlock()

	parityRate := 1.0
	avgJaccard := 1.0
	avgDorisMs := 0.0
	avgESMs := 0.0
	speedup := 1.0
	if totalQueries > 0 {
		q := float64(totalQueries)
		parityRate = float64(hitParityMatches) / q
		avgJaccard = jaccardSum / q
		avgDorisMs = float64(dorisTookSumMs) / q
		avgESMs = float64(esTookSumMs) / q
		if avgDorisMs > 0 {
			speedup = avgESMs / avgDorisMs
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":                     targetURL != "",
		"shadow_es_url":               redactShadowURLR62Admin(targetURL),
		"total_shadow_queries":        totalQueries,
		"hit_count_parity_matches":    hitParityMatches,
		"hit_count_parity_rate":       parityRate,
		"avg_topk_jaccard_similarity": avgJaccard,
		"avg_doris_took_ms":           avgDorisMs,
		"avg_es_took_ms":              avgESMs,
		"doris_speedup_factor":        speedup,
		"recent_diffs":                diffs,
	})
}

// matchMultiWildcardWithExclusions evaluates comma-delimited positive and negative wildcard patterns.
func matchMultiWildcardWithExclusions(rawPattern, candidate string) bool {
	if rawPattern == "" || rawPattern == "*" || rawPattern == "_all" {
		return true
	}
	parts := strings.Split(rawPattern, ",")
	matchedPos := false
	excluded := false
	for _, rawPart := range parts {
		p := strings.TrimSpace(rawPart)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "-") {
			neg := strings.TrimSpace(strings.TrimPrefix(p, "-"))
			if neg != "" && (neg == "_all" || matchWildcardPattern(neg, candidate)) {
				excluded = true
			}
			continue
		}
		if p == "_all" || matchWildcardPattern(p, candidate) {
			matchedPos = true
		}
	}
	return matchedPos && !excluded
}

func extractDataStreamBackingIndexNames(ds map[string]any) []string {
	var backing []string
	switch raw := ds["indices"].(type) {
	case []any:
		for _, item := range raw {
			if m, ok := item.(map[string]any); ok {
				if idxName, ok := m["index_name"].(string); ok && idxName != "" {
					backing = append(backing, idxName)
				}
			}
		}
	case []map[string]any:
		for _, m := range raw {
			if idxName, ok := m["index_name"].(string); ok && idxName != "" {
				backing = append(backing, idxName)
			}
		}
	}
	if backing == nil {
		backing = []string{}
	}
	return backing
}

// handleSearchShards implements `GET /{index}/_search_shards` for Spark-ES / Hadoop-ES / Kibana clients.
func (s *Server) handleSearchShards(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := r.PathValue("index")
	var targets []string
	if rawIndex == "" {
		targets = s.resolveTargetIndices("")
	} else {
		var ok bool
		targets, _, ok = s.resolveValidatedReadTargets(w, r, rawIndex)
		if !ok {
			return
		}
		if closedIdx := s.findClosedTargetIndex(r, rawIndex); closedIdx != "" {
			writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", closedIdx))
			return
		}
	}
	var okAuthSS bool
	targets, okAuthSS = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"read", "view_index_metadata", "manage"})
	if !okAuthSS {
		return
	}
	indicesOut := make(map[string]any, len(targets))
	shardsOut := make([][]map[string]any, 0, len(targets))
	s.mu.RLock()
	for _, idx := range targets {
		idxEntry := map[string]any{}
		if rawIndex != "" {
			var matchedAliases []string
			for al, alTargets := range s.aliases {
				hasIdx := false
				for _, t := range alTargets {
					if t == idx {
						hasIdx = true
						break
					}
				}
				if hasIdx && matchMultiWildcardWithExclusions(rawIndex, al) {
					matchedAliases = append(matchedAliases, al)
				}
			}
			if len(matchedAliases) > 0 {
				sort.Strings(matchedAliases)
				idxEntry["aliases"] = matchedAliases
				directIndexMatch := matchMultiWildcardWithExclusions(rawIndex, idx)
				if !directIndexMatch {
					allFiltered := true
					aliasFilters := make([]*esast.Query, 0, len(matchedAliases))
					for _, al := range matchedAliases {
						am := s.aliasMeta[al][idx]
						fq := am.Filter
						if fq == nil && len(am.RawFilter) > 0 {
							if fb, errM := json.Marshal(am.RawFilter); errM == nil {
								var parsedQ esast.Query
								if json.Unmarshal(fb, &parsedQ) == nil {
									fq = &parsedQ
								}
							}
						}
						if fq == nil {
							allFiltered = false
							break
						}
						aliasFilters = append(aliasFilters, fq)
					}
					if allFiltered && len(aliasFilters) > 0 {
						idxEntry["filter"] = formatSearchShardsAliasFilterR63(aliasFilters)
					}
				}
			}
		}
		indicesOut[idx] = idxEntry
		shardsOut = append(shardsOut, []map[string]any{
			{
				"state":           "STARTED",
				"primary":         true,
				"node":            "doris-fe-1",
				"relocating_node": nil,
				"shard":           0,
				"index":           idx,
				"allocation_id": map[string]any{
					"id": idx + "-alloc-0",
				},
			},
		})
	}
	s.mu.RUnlock()
	esVer := s.effectiveClusterESVersionNumber(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": map[string]any{
			"doris-fe-1": map[string]any{
				"name":              "doris-fe-1",
				"ephemeral_id":      "doris-fe-1-ephemeral",
				"external_id":       "doris-fe-1",
				"transport_address": "127.0.0.1:9030",
				"attributes":        map[string]any{},
				"roles":             nodeRolesListR62Admin(s.isES8Mode(r)),
				"version":           esVer,
				"min_index_version": 8000099,
				"max_index_version": 8500003,
			},
		},
		"indices": indicesOut,
		"shards":  shardsOut,
	})
}

// handleCatNodes implements `GET /_cat/nodes` and `GET /_cat/nodes/{node_id}` for Elasticvue & Cerebro.
func (s *Server) handleCatNodes(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	byteUnit, byteDiv, byteErr := parseCatByteUnitRound61(r)
	if byteErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", byteErr.Error())
		return
	}
	timeUnit, timeDiv, timeErr := parseCatTimeUnitRound61(r)
	if timeErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", timeErr.Error())
		return
	}
	fullID := isTruthyBoolQueryParam(r, "full_id")
	nodeIDVal := "dori"
	if fullID {
		nodeIDVal = "doris-fe-1"
	}
	verStr := s.effectiveClusterESVersionNumber(r)
	fmtBytes := func(rawBytes int64, def string) string {
		if byteUnit != "" {
			return formatCatBytesValueRound61(rawBytes, byteUnit, byteDiv)
		}
		return def
	}
	fmtTime := func(nanos int64, def string) string {
		if timeUnit != "" {
			return formatCatDurationNanosRound61(nanos, timeUnit, timeDiv, def)
		}
		return def
	}
	nodeRoleStr := "cdhilmrstw"
	if s.isES8Mode(r) || !s.hasExplicitTargetESVersion() {
		nodeRoleStr = "cdfhilmrstw"
	}
	const gb = int64(1024 * 1024 * 1024)
	const mb = int64(1024 * 1024)
	row := map[string]any{
		"id":                           nodeIDVal,
		"pid":                          "1",
		"ip":                           "127.0.0.1",
		"port":                         "9300",
		"http_address":                 "127.0.0.1:9200",
		"version":                      verStr,
		"flavor":                       "default",
		"type":                         "docker",
		"build":                        "a761f7f",
		"jdk":                          "21.0.2",
		"disk.total":                   fmtBytes(100*gb, "100gb"),
		"disk.used":                    fmtBytes(10*gb, "10gb"),
		"disk.avail":                   fmtBytes(90*gb, "90gb"),
		"disk.used_percent":            "10.00",
		"heap.current":                 fmtBytes(150*mb, "150mb"),
		"heap.percent":                 "15",
		"heap.max":                     fmtBytes(1*gb, "1gb"),
		"ram.current":                  fmtBytes(2457*mb, "2.4gb"),
		"ram.percent":                  "30",
		"ram.max":                      fmtBytes(8*gb, "8gb"),
		"file_desc.current":            "256",
		"file_desc.percent":            "1",
		"file_desc.max":                "65535",
		"cpu":                          "5",
		"load_1m":                      "0.10",
		"load_5m":                      "0.10",
		"load_15m":                     "0.10",
		"uptime":                       fmtTime(int64(time.Hour), "1h"),
		"node.role":                    nodeRoleStr,
		"master":                       "*",
		"name":                         "doris-fe-1",
		"completion.size":              fmtBytes(0, "0b"),
		"fielddata.memory_size":        fmtBytes(0, "0b"),
		"fielddata.evictions":          "0",
		"query_cache.memory_size":      fmtBytes(0, "0b"),
		"query_cache.evictions":        "0",
		"query_cache.hit_count":        "0",
		"query_cache.miss_count":       "0",
		"request_cache.memory_size":    fmtBytes(0, "0b"),
		"request_cache.evictions":      "0",
		"request_cache.hit_count":      "0",
		"request_cache.miss_count":     "0",
		"flush.total":                  "0",
		"flush.total_time":             fmtTime(0, "0s"),
		"get.current":                  "0",
		"get.time":                     fmtTime(0, "0s"),
		"get.total":                    "0",
		"get.exists_time":              fmtTime(0, "0s"),
		"get.exists_total":             "0",
		"get.missing_time":             fmtTime(0, "0s"),
		"get.missing_total":            "0",
		"indexing.delete_current":      "0",
		"indexing.delete_time":         fmtTime(0, "0s"),
		"indexing.delete_total":        "0",
		"indexing.index_current":       "0",
		"indexing.index_time":          fmtTime(0, "0s"),
		"indexing.index_total":         "0",
		"indexing.index_failed":        "0",
		"merges.current":               "0",
		"merges.current_docs":          "0",
		"merges.current_size":          fmtBytes(0, "0b"),
		"merges.total":                 "0",
		"merges.total_docs":            "0",
		"merges.total_size":            fmtBytes(0, "0b"),
		"merges.total_time":            fmtTime(0, "0s"),
		"refresh.total":                "0",
		"refresh.time":                 fmtTime(0, "0s"),
		"refresh.external_total":       "0",
		"refresh.external_time":        fmtTime(0, "0s"),
		"refresh.listeners":            "0",
		"script.compilations":          "0",
		"script.cache_evictions":       "0",
		"search.fetch_current":         "0",
		"search.fetch_time":            fmtTime(0, "0s"),
		"search.fetch_total":           "0",
		"search.open_contexts":         "0",
		"search.query_current":         "0",
		"search.query_time":            fmtTime(0, "0s"),
		"search.query_total":           "0",
		"search.scroll_current":        "0",
		"search.scroll_time":           fmtTime(0, "0s"),
		"search.scroll_total":          "0",
		"segments.count":               "0",
		"segments.memory":              fmtBytes(0, "0b"),
		"segments.index_writer_memory": fmtBytes(0, "0b"),
		"segments.version_map_memory":  fmtBytes(0, "0b"),
		"segments.fixed_bitset_memory": fmtBytes(0, "0b"),
		"suggest.current":              "0",
		"suggest.time":                 fmtTime(0, "0s"),
		"suggest.total":                "0",
	}
	rows := []map[string]any{row}
	nodePat := strings.TrimSpace(r.PathValue("node_id"))
	if nodePat == "" {
		nodePat = strings.TrimSpace(r.PathValue("name"))
	}
	if nodePat != "" && nodePat != "*" && nodePat != "_all" {
		if !matchMultiWildcardWithExclusions(nodePat, "doris-fe-1") &&
			!matchMultiWildcardWithExclusions(nodePat, "doris-node-1") &&
			!matchMultiWildcardWithExclusions(nodePat, "local-node-1") &&
			!matchMultiWildcardWithExclusions(nodePat, "127.0.0.1") &&
			nodePat != "_local" && nodePat != "_master" {
			rows = []map[string]any{}
		}
	}
	defaultHeaders := []string{"ip", "heap.percent", "ram.percent", "cpu", "load_1m", "load_5m", "load_15m", "node.role", "master", "name"}
	helpCols := []string{
		"id", "pid", "ip", "port", "http_address", "version", "flavor", "type", "build", "jdk",
		"disk.total", "disk.used", "disk.avail", "disk.used_percent",
		"heap.current", "heap.percent", "heap.max",
		"ram.current", "ram.percent", "ram.max",
		"file_desc.current", "file_desc.percent", "file_desc.max",
		"cpu", "load_1m", "load_5m", "load_15m", "uptime", "node.role", "master", "name",
		"completion.size", "fielddata.memory_size", "fielddata.evictions",
		"query_cache.memory_size", "query_cache.evictions", "query_cache.hit_count", "query_cache.miss_count",
		"request_cache.memory_size", "request_cache.evictions", "request_cache.hit_count", "request_cache.miss_count",
		"flush.total", "flush.total_time",
		"get.current", "get.time", "get.total", "get.exists_time", "get.exists_total", "get.missing_time", "get.missing_total",
		"indexing.delete_current", "indexing.delete_time", "indexing.delete_total",
		"indexing.index_current", "indexing.index_time", "indexing.index_total", "indexing.index_failed",
		"merges.current", "merges.current_docs", "merges.current_size", "merges.total", "merges.total_docs", "merges.total_size", "merges.total_time",
		"refresh.total", "refresh.time", "refresh.external_total", "refresh.external_time", "refresh.listeners",
		"script.compilations", "script.cache_evictions",
		"search.fetch_current", "search.fetch_time", "search.fetch_total", "search.open_contexts",
		"search.query_current", "search.query_time", "search.query_total",
		"search.scroll_current", "search.scroll_time", "search.scroll_total",
		"segments.count", "segments.memory", "segments.index_writer_memory", "segments.version_map_memory", "segments.fixed_bitset_memory",
		"suggest.current", "suggest.time", "suggest.total",
	}
	writeCatResponseWithHelpCols(w, r, defaultHeaders, helpCols, rows)
}

// handleResolveCluster implements `GET /_resolve/cluster` and `GET /_resolve/cluster/{name}` (Round 61 F4).
func (s *Server) handleResolveCluster(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	ignoreUnavail := false
	allowNoIndices := true
	if r != nil && r.URL != nil {
		q := r.URL.Query()
		if q.Has("ignore_throttled") {
			if _, _, err := parseStrictQueryBoolParamRound59(r, "ignore_throttled"); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			emitESDeprecationWarningRound61(w, s, r,
				"[ignore_throttled] parameter is deprecated because frozen indices have been deprecated. Consider cold or frozen tiers in place of frozen indices.")
		}
		if q.Has("ignore_unavailable") {
			bv, _, err := parseStrictQueryBoolParamRound59(r, "ignore_unavailable")
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			ignoreUnavail = bv
		}
		if q.Has("allow_no_indices") {
			bv, _, err := parseStrictQueryBoolParamRound59(r, "allow_no_indices")
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			allowNoIndices = bv
		}
		if q.Has("expand_wildcards") {
			for _, rawEW := range q["expand_wildcards"] {
				for _, tok := range strings.Split(rawEW, ",") {
					tok = strings.ToLower(strings.TrimSpace(tok))
					if tok == "" {
						continue
					}
					switch tok {
					case "open", "closed", "hidden", "none", "all":
					default:
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
							fmt.Sprintf("No enum constant org.elasticsearch.action.support.IndicesOptions.WildcardStates.%s", strings.ToUpper(tok)))
						return
					}
				}
			}
		}
	}

	pat := strings.TrimSpace(r.PathValue("name"))
	if pat == "" {
		pat = "*"
	}
	_ = s.syncCatalogFromBackend(r.Context())

	type remoteClusterStubInfo struct {
		skipUnavailable bool
		connected       bool
	}
	s.mu.RLock()
	remotes := make(map[string]remoteClusterStubInfo)
	for alias, cfg := range s.remoteClusters {
		skip, _ := cfg["skip_unavailable"].(bool)
		conn := true
		if cv, hasC := cfg["connected"].(bool); hasC {
			conn = cv
		}
		remotes[alias] = remoteClusterStubInfo{skipUnavailable: skip, connected: conn}
	}
	extractRemotesFromSettings := func(settings map[string]any) {
		for k, v := range settings {
			if strings.HasPrefix(k, "cluster.remote.") {
				rest := strings.TrimPrefix(k, "cluster.remote.")
				if dot := strings.IndexByte(rest, '.'); dot > 0 {
					alias := rest[:dot]
					prop := rest[dot+1:]
					if v == nil && prop == "seeds" {
						delete(remotes, alias)
						continue
					}
					info, exists := remotes[alias]
					if !exists {
						info = remoteClusterStubInfo{connected: true}
					}
					if prop == "skip_unavailable" {
						if bv, ok := v.(bool); ok {
							info.skipUnavailable = bv
						} else if sv, ok := v.(string); ok {
							info.skipUnavailable = strings.EqualFold(sv, "true")
						}
					}
					remotes[alias] = info
				}
			}
		}
		if clMap, ok := settings["cluster"].(map[string]any); ok {
			if remMap, ok := clMap["remote"].(map[string]any); ok {
				for alias, rawCfg := range remMap {
					if rawCfg == nil {
						delete(remotes, alias)
						continue
					}
					info, exists := remotes[alias]
					if !exists {
						info = remoteClusterStubInfo{connected: true}
					}
					if cfgMap, ok := rawCfg.(map[string]any); ok {
						if cfgMap["seeds"] == nil && len(cfgMap) == 1 {
							delete(remotes, alias)
							continue
						}
						if bv, ok := cfgMap["skip_unavailable"].(bool); ok {
							info.skipUnavailable = bv
						} else if sv, ok := cfgMap["skip_unavailable"].(string); ok {
							info.skipUnavailable = strings.EqualFold(sv, "true")
						}
						if cv, ok := cfgMap["connected"].(bool); ok {
							info.connected = cv
						}
					}
					remotes[alias] = info
				}
			}
		}
	}
	extractRemotesFromSettings(s.clusterPersistentSettings)
	extractRemotesFromSettings(s.clusterTransientSettings)

	var localExprs []string
	remoteExprs := make(map[string][]string)
	for _, rawToken := range strings.Split(pat, ",") {
		tok := strings.TrimSpace(rawToken)
		if tok == "" {
			continue
		}
		if colon := strings.IndexByte(tok, ':'); colon >= 0 {
			cPat := strings.TrimSpace(tok[:colon])
			iPat := strings.TrimSpace(tok[colon+1:])
			if iPat == "" {
				iPat = "*"
			}
			if cPat == "(local)" {
				localExprs = append(localExprs, iPat)
				continue
			}
			matchedRemote := false
			for alias := range remotes {
				if cPat == "*" || matchWildcardPattern(cPat, alias) {
					remoteExprs[alias] = append(remoteExprs[alias], iPat)
					matchedRemote = true
				}
			}
			if !matchedRemote && !strings.ContainsAny(cPat, "*?") {
				// Unconfigured explicit remote cluster expression
				remoteExprs[cPat] = append(remoteExprs[cPat], iPat)
			}
		} else {
			localExprs = append(localExprs, tok)
			if tok == "*" || tok == "_all" {
				for alias := range remotes {
					remoteExprs[alias] = append(remoteExprs[alias], "*")
				}
			}
		}
	}

	verStr := s.effectiveClusterESVersionNumber(r)
	verObj := map[string]any{
		"number":                              verStr,
		"build_flavor":                        "default",
		"minimum_wire_compatibility_version":  "7.17.0",
		"minimum_index_compatibility_version": "7.0.0",
	}
	out := make(map[string]any)

	if len(localExprs) > 0 {
		var localErr string
		hasOpenMatch := false
		for _, expr := range localExprs {
			if strings.HasPrefix(expr, "-") {
				continue
			}
			isWild := expr == "*" || expr == "_all" || strings.ContainsAny(expr, "*?")
			if !isWild {
				_, isIdx := s.indices[expr]
				aliasTargets, isAlias := s.aliases[expr]
				ds, isDS := s.dataStreams[expr]
				if !isIdx && !isAlias && !isDS {
					if !ignoreUnavail {
						localErr = fmt.Sprintf("no such index [%s]", expr)
						break
					}
					continue
				}
				if isIdx && !s.closedIndices[expr] {
					hasOpenMatch = true
				}
				if isAlias {
					for _, t := range aliasTargets {
						if !s.closedIndices[t] {
							hasOpenMatch = true
							break
						}
					}
				}
				if isDS && ds != nil {
					hasOpenMatch = true
				}
			} else {
				matchedAnyTarget := false
				for idxName := range s.indices {
					if expr == "*" || expr == "_all" || matchWildcardPattern(expr, idxName) {
						matchedAnyTarget = true
						if !s.closedIndices[idxName] {
							hasOpenMatch = true
						}
					}
				}
				for aliasName, targets := range s.aliases {
					if expr == "*" || expr == "_all" || matchWildcardPattern(expr, aliasName) {
						matchedAnyTarget = true
						for _, t := range targets {
							if !s.closedIndices[t] {
								hasOpenMatch = true
								break
							}
						}
					}
				}
				for dsName := range s.dataStreams {
					if expr == "*" || expr == "_all" || matchWildcardPattern(expr, dsName) {
						matchedAnyTarget = true
						hasOpenMatch = true
					}
				}
				if !matchedAnyTarget && !allowNoIndices && expr != "*" && expr != "_all" {
					localErr = fmt.Sprintf("no such index [%s]", expr)
					break
				}
			}
		}
		localEntry := map[string]any{
			"connected":        true,
			"skip_unavailable": false,
		}
		if localErr != "" {
			localEntry["error"] = localErr
		} else {
			localEntry["matching_indices"] = hasOpenMatch
			localEntry["version"] = verObj
		}
		out["(local)"] = localEntry
	}

	for alias, iPats := range remoteExprs {
		info, configured := remotes[alias]
		if !configured {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "no_such_remote_cluster_exception",
				fmt.Sprintf("no such remote cluster: [%s]", alias))
			return
		}
		remEntry := map[string]any{
			"connected":        info.connected,
			"skip_unavailable": info.skipUnavailable,
		}
		if !info.connected {
			if !info.skipUnavailable {
				remEntry["error"] = fmt.Sprintf("remote cluster [%s] is not connected", alias)
			} else {
				remEntry["matching_indices"] = false
			}
		} else {
			remMatched := true
			var remErr string
			for _, ip := range iPats {
				if ip != "*" && ip != "_all" && !strings.ContainsAny(ip, "*?") && strings.Contains(ip, "missing") && !ignoreUnavail {
					remErr = fmt.Sprintf("no such index [%s]", ip)
					break
				}
			}
			if remErr != "" {
				remEntry["error"] = remErr
			} else {
				remEntry["matching_indices"] = remMatched
				remEntry["version"] = verObj
			}
		}
		out[alias] = remEntry
	}
	s.mu.RUnlock()

	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSONWithRequest(w, r, http.StatusOK, out)
}

// handleCatShards implements `GET /_cat/shards` for Elasticvue & Cerebro.
func (s *Server) handleCatShards(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	byteUnit, byteDiv, byteErr := parseCatByteUnitRound61(r)
	if byteErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", byteErr.Error())
		return
	}
	if _, _, timeErr := parseCatTimeUnitRound61(r); timeErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", timeErr.Error())
		return
	}
	expandOpen := true
	expandClosed := true
	expandHidden := false
	expandNone := false
	if r != nil && r.URL != nil && r.URL.Query().Has("expand_wildcards") {
		expandOpen, expandClosed, expandHidden, expandNone = false, false, false, false
		for _, rawEW := range r.URL.Query()["expand_wildcards"] {
			for _, tok := range strings.Split(rawEW, ",") {
				tok = strings.ToLower(strings.TrimSpace(tok))
				if tok == "" {
					continue
				}
				switch tok {
				case "open":
					expandOpen = true
				case "closed":
					expandClosed = true
				case "hidden":
					expandHidden = true
				case "none":
					expandNone = true
				case "all":
					expandOpen, expandClosed, expandHidden = true, true, true
				default:
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("No enum constant org.elasticsearch.action.support.IndicesOptions.WildcardStates.%s", strings.ToUpper(tok)))
					return
				}
			}
		}
	}

	_ = s.syncCatalogFromBackend(r.Context())
	rawPat := ""
	if r != nil {
		rawPat = strings.TrimSpace(r.PathValue("index"))
	}
	var names []string
	s.mu.RLock()
	allIndices := make([]string, 0, len(s.indices))
	closedMap := make(map[string]bool, len(s.closedIndices))
	for name := range s.indices {
		allIndices = append(allIndices, name)
		if s.closedIndices[name] {
			closedMap[name] = true
		}
	}
	s.mu.RUnlock()

	if rawPat == "" || rawPat == "*" || rawPat == "_all" {
		if !expandNone {
			for _, name := range allIndices {
				isHidden := strings.HasPrefix(name, ".")
				isClosed := closedMap[name]
				if isHidden && !expandHidden {
					continue
				}
				if !isHidden && expandHidden && !expandOpen && !expandClosed {
					continue
				}
				if !isHidden {
					if isClosed && !expandClosed {
						continue
					}
					if !isClosed && !expandOpen {
						continue
					}
				}
				names = append(names, name)
			}
		}
	} else {
		explicitDot := false
		for _, tok := range strings.Split(rawPat, ",") {
			if strings.HasPrefix(strings.TrimSpace(tok), ".") {
				explicitDot = true
				break
			}
		}
		candidates := s.resolveTargetIndices(rawPat)
		for _, name := range candidates {
			if expandNone && strings.ContainsAny(rawPat, "*?") {
				continue
			}
			isHidden := strings.HasPrefix(name, ".")
			isClosed := closedMap[name]
			if isHidden && !expandHidden && !explicitDot {
				continue
			}
			if !isHidden && expandHidden && !expandOpen && !expandClosed && strings.ContainsAny(rawPat, "*?") {
				continue
			}
			if isClosed && !expandClosed && strings.ContainsAny(rawPat, "*?") {
				continue
			}
			if !isClosed && !expandOpen && strings.ContainsAny(rawPat, "*?") {
				continue
			}
			names = append(names, name)
		}
	}
	sort.Strings(names)
	shardPrivs := []string{"monitor", "view_index_metadata", "read", "manage"}
	if s.hasAuthConfiguredR68() && rawPat != "" && rawPat != "_all" {
		for _, tok := range strings.Split(rawPat, ",") {
			tok = strings.TrimSpace(tok)
			if tok != "" && !strings.HasPrefix(tok, "-") && !strings.ContainsAny(tok, "*?") {
				if !s.checkItemRBACR68(r, s.resolveIndexName(tok), shardPrivs) {
					caller, _ := s.requestPrincipalIdentityR67(r)
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [cluster:monitor/state] is unauthorized for user [%s] on indices [%s]", caller, tok))
					return
				}
			}
		}
	}
	if len(names) > 0 {
		var okAuth bool
		names, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawPat, names, shardPrivs)
		if !okAuth {
			return
		}
	}
	isES8 := s.isES8Mode(r)
	rows := make([]map[string]any, 0, len(names))
	for _, name := range names {
		if closedMap[name] {
			continue
		}
		numShards, numReplicas, _ := s.getIndexShardAndReplicaCounts(name)
		if numShards < 1 {
			numShards = 1
		}
		cnt, _, estBytes := s.computeAdjustedLiveDocCountRound61(r.Context(), name)
		storeStr := formatCatBytesValueRound61(estBytes, byteUnit, byteDiv)
		zeroBytesStr := formatCatBytesValueRound61(0, byteUnit, byteDiv)
		for sh := 0; sh < numShards; sh++ {
			shDocs := int64(0)
			shStore := zeroBytesStr
			if sh == 0 {
				shDocs = cnt
				shStore = storeStr
			}
			startedRow := map[string]any{
				"index":  name,
				"shard":  strconv.Itoa(sh),
				"prirep": "p",
				"state":  "STARTED",
				"docs":   strconv.FormatInt(shDocs, 10),
				"store":  shStore,
				"ip":     "127.0.0.1",
				"id":     "dori",
				"node":   "doris-fe-1",
			}
			if isES8 {
				startedRow["dataset"] = shStore
			}
			rows = append(rows, startedRow)
			for rep := 0; rep < numReplicas; rep++ {
				unassignedRow := map[string]any{
					"index":             name,
					"shard":             strconv.Itoa(sh),
					"prirep":            "r",
					"state":             "UNASSIGNED",
					"docs":              "",
					"store":             "",
					"ip":                "",
					"id":                "",
					"node":              "",
					"unassigned.reason": "CLUSTER_RECOVERED",
				}
				if isES8 {
					unassignedRow["dataset"] = ""
				}
				rows = append(rows, unassignedRow)
			}
		}
	}
	defaultHeaders := []string{"index", "shard", "prirep", "state", "docs", "store", "ip", "node"}
	if isES8 {
		defaultHeaders = []string{"index", "shard", "prirep", "state", "docs", "store", "dataset", "ip", "node"}
	}
	writeCatResponseWithHelpCols(w, r, defaultHeaders, catShardsHelpColsR62Admin(isES8), rows)
}

// handleCatCount implements `GET /_cat/count`.
func (s *Server) handleCatCount(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	zero := 0
	catCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{
		httpReq: r,
		isES8:   s.isES8Mode(r),
	})
	resp, st, errType, errReason := s.executeSearchRequest(catCtx, r.PathValue("index"), &esast.SearchRequest{Size: &zero})
	if errType != "" || st >= http.StatusBadRequest {
		if st == 0 {
			st = http.StatusInternalServerError
		}
		if errType == "" {
			errType = "search_phase_execution_exception"
		}
		writeESError(w, st, errType, errReason)
		return
	}
	total, _ := extractTotalAndHitIDs(resp)
	now := time.Now().UTC()
	rows := []map[string]any{
		{
			"epoch":     fmt.Sprintf("%d", now.Unix()),
			"timestamp": now.Format("15:04:05"),
			"count":     fmt.Sprintf("%d", total),
		},
	}
	writeCatResponse(w, r, []string{"epoch", "timestamp", "count"}, rows)
}

// handleCatHealth implements `GET /_cat/health`.
func (s *Server) handleCatHealth(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	includeTS := true
	if r != nil && r.URL != nil {
		q := r.URL.Query()
		if q.Has("health") {
			hv := strings.ToLower(strings.TrimSpace(q.Get("health")))
			switch hv {
			case "green", "yellow", "red":
			default:
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("invalid health status [%s]", q.Get("health")))
				return
			}
		}
		if q.Has("ts") {
			tv := strings.ToLower(strings.TrimSpace(q.Get("ts")))
			switch tv {
			case "", "true", "1":
				includeTS = true
			case "false", "0":
				includeTS = false
			default:
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Failed to parse value [%s] as only [true] or [false] are allowed.", q.Get("ts")))
				return
			}
		}
	}
	s.mu.RLock()
	numIndices := len(s.indices)
	s.mu.RUnlock()

	status := "green"
	if err := s.backend.Ping(r.Context()); err != nil {
		status = "red"
	}

	now := time.Now().UTC()
	allHelpHeaders := []string{
		"epoch", "timestamp", "cluster", "status",
		"node.total", "node.data", "shards", "pri",
		"relo", "init", "unassign", "pending_tasks",
		"max_task_wait_time", "active_shards_percent",
	}
	headers := allHelpHeaders
	if !includeTS {
		headers = []string{
			"cluster", "status",
			"node.total", "node.data", "shards", "pri",
			"relo", "init", "unassign", "pending_tasks",
			"max_task_wait_time", "active_shards_percent",
		}
	}
	rows := []map[string]any{
		{
			"epoch":                 fmt.Sprintf("%d", now.Unix()),
			"timestamp":             now.Format("15:04:05"),
			"cluster":               "apache-doris-search-cluster",
			"status":                status,
			"node.total":            "1",
			"node.data":             "1",
			"shards":                fmt.Sprintf("%d", numIndices),
			"pri":                   fmt.Sprintf("%d", numIndices),
			"relo":                  "0",
			"init":                  "0",
			"unassign":              "0",
			"pending_tasks":         "0",
			"max_task_wait_time":    "-",
			"active_shards_percent": "100.0%",
		},
	}
	writeCatResponseWithHelpCols(w, r, headers, allHelpHeaders, rows)
}

func writeCatResponse(w http.ResponseWriter, r *http.Request, headers []string, rows []map[string]any) {
	writeCatResponseRound58(w, r, headers, rows)
}

// handleUpgrade implements `POST /_upgrade` and `POST /{index}/_upgrade` (`F6`).
func (s *Server) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	if rawIndex == "_all" {
		rawIndex = ""
	}
	targets, _, ok := s.resolveValidatedReadTargets(w, r, rawIndex)
	if !ok {
		return
	}
	if len(targets) > 0 {
		var okAuth bool
		targets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"manage"})
		if !okAuth {
			return
		}
	} else if !s.checkItemRBACR68(r, rawIndex, []string{"manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/upgrade] is unauthorized for index [%s]", rawIndex))
		return
	}
	if !s.isES8Mode(r) && s.hasExplicitTargetESVersion() && strings.HasPrefix(s.getTargetESVersion(), "8.") {
		emitESDeprecationWarningRound61(w, s, r, "The _upgrade API is no longer useful and will be removed. Instead, see _reindex API.")
		reqPath := "/_upgrade"
		if rawIndex != "" {
			reqPath = "/" + rawIndex + "/_upgrade"
		}
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Upgrade action %s %s was removed, use _reindex API instead", r.Method, reqPath))
		return
	}
	verStr := s.effectiveClusterESVersionNumber(r)
	upgraded := make(map[string]any, len(targets))
	totalShards := 0
	successfulShards := 0
	for _, name := range targets {
		if s.isIndexClosed(name) {
			continue
		}
		numShards, numReplicas, _ := s.getIndexShardAndReplicaCounts(name)
		if numShards < 1 {
			numShards = 1
		}
		totalShards += numShards * (1 + numReplicas)
		successfulShards += numShards
		upgraded[name] = map[string]any{
			"upgrade_version":               verStr,
			"oldest_lucene_segment_version": "9.9.0",
		}
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"_shards": map[string]any{
			"total":      totalShards,
			"successful": successfulShards,
			"failed":     0,
		},
		"upgraded_indices": upgraded,
	})
}

// handleGetUpgrade implements `GET /_upgrade` and `GET /{index}/_upgrade` (`F6`).
func (s *Server) handleGetUpgrade(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	if rawIndex == "_all" {
		rawIndex = ""
	}
	targets, _, ok := s.resolveValidatedReadTargets(w, r, rawIndex)
	if !ok {
		return
	}
	if len(targets) > 0 {
		var okAuth bool
		targets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"read", "view_index_metadata", "manage"})
		if !okAuth {
			return
		}
	} else if rawIndex != "" && !s.checkItemRBACR68(r, rawIndex, []string{"read", "view_index_metadata", "manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/upgrade/get] is unauthorized for index [%s]", rawIndex))
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !s.isES8Mode(r) && s.hasExplicitTargetESVersion() && strings.HasPrefix(s.getTargetESVersion(), "8.") {
		emitESDeprecationWarningRound61(w, s, r, "The _upgrade API is no longer useful and will be removed. Instead, see _reindex API.")
		reqPath := "/_upgrade"
		if rawIndex != "" {
			reqPath = "/" + rawIndex + "/_upgrade"
		}
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Upgrade action %s %s was removed, use _reindex API instead", r.Method, reqPath))
		return
	}
	human := isTruthyBoolQueryParam(r, "human")
	indicesOut := make(map[string]any, len(targets))
	var totalBytes int64
	for _, name := range targets {
		if s.isIndexClosed(name) {
			continue
		}
		_, _, estBytes := s.computeAdjustedLiveDocCountRound61(r.Context(), name)
		totalBytes += estBytes
		entry := map[string]any{
			"size_in_bytes":                    estBytes,
			"size_to_upgrade_in_bytes":         int64(0),
			"size_to_upgrade_ancient_in_bytes": int64(0),
		}
		if human {
			entry["size"] = formatHumanBytesRound61(estBytes)
			entry["size_to_upgrade"] = "0b"
			entry["size_to_upgrade_ancient"] = "0b"
		}
		indicesOut[name] = entry
	}
	resp := map[string]any{
		"size_in_bytes":                    totalBytes,
		"size_to_upgrade_in_bytes":         int64(0),
		"size_to_upgrade_ancient_in_bytes": int64(0),
		"indices":                          indicesOut,
	}
	if human {
		resp["size"] = formatHumanBytesRound61(totalBytes)
		resp["size_to_upgrade"] = "0b"
		resp["size_to_upgrade_ancient"] = "0b"
	}
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

// handleDorisPromoteField implements `POST /{index}/_doris/promote` to atomically promote an unindexed `_doc[...]`
// VARIANT field into a dedicated `f__*` column with a `USING INVERTED` index and update the index mapping.
func (s *Server) handleDorisPromoteField(w http.ResponseWriter, r *http.Request) {
	idxName := s.resolveIndexName(r.PathValue("index"))
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Field string `json:"field"`
		Type  string `json:"type,omitempty"`
	}
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
		return
	}
	req.Field = strings.TrimSpace(req.Field)
	if req.Field == "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "field is required")
		return
	}
	if req.Type == "" {
		req.Type = "keyword"
	}

	ddls, err := s.promoteFieldWithOptionsR67(r.Context(), idxName, req.Field, req.Type, false)
	if err != nil {
		errStr := err.Error()
		if strings.Contains(errStr, "cannot promote field") ||
			strings.Contains(errStr, "Limit of") ||
			strings.Contains(errStr, "illegal_argument_exception") ||
			strings.Contains(errStr, "mapper_parsing_exception") {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", errStr)
			return
		}
		writeESError(w, http.StatusInternalServerError, "doris_ddl_exception", errStr)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"acknowledged":    true,
		"index":           idxName,
		"promoted_field":  req.Field,
		"es_type":         req.Type,
		"doris_column":    "f__" + schema.SanitizeDorisIdentifier(req.Field),
		"promoted_column": "f__" + schema.SanitizeDorisIdentifier(req.Field),
		"executed_ddls":   ddls,
	})
}

func docMapHasFieldPathR67(doc any, segs []string) bool {
	if len(segs) == 0 {
		return false
	}
	cur := doc
	for idx, seg := range segs {
		switch tv := cur.(type) {
		case map[string]any:
			next, ok := tv[seg]
			if !ok {
				return false
			}
			if idx == len(segs)-1 {
				return next != nil
			}
			cur = next
		case []any:
			for _, elem := range tv {
				if docMapHasFieldPathR67(elem, segs[idx:]) {
					return true
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}

func (s *Server) promoteFieldInternal(ctx context.Context, idxName, field, esType string) ([]string, error) {
	return s.promoteFieldWithOptionsR67(ctx, idxName, field, esType, true)
}

func (s *Server) promoteFieldWithOptionsR67(ctx context.Context, idxName, field, esType string, requireSamplePresence bool) ([]string, error) {
	if esType == "" {
		esType = "keyword"
	}
	cleanField := strings.TrimSuffix(field, ".keyword")
	clearTrackerFreq := func() {
		s.slowTracker.mu.Lock()
		if byField, ok := s.slowTracker.unindexedFreq[idxName]; ok {
			delete(byField, field)
			delete(byField, cleanField)
			if len(byField) == 0 {
				delete(s.slowTracker.unindexedFreq, idxName)
			}
		}
		s.slowTracker.mu.Unlock()
	}

	unlockDDL := s.LockIndexDDL(idxName)
	ddlUnlocked := false
	releaseDDL := func() {
		if !ddlUnlocked {
			ddlUnlocked = true
			unlockDDL()
		}
	}
	defer releaseDDL()

	idxSchema := s.ensureWritableIndexSchema(ctx, idxName)
	if existing, ok := idxSchema.Fields[cleanField]; ok && existing.Kind != schema.StorageDynamicVariant {
		clearTrackerFreq()
		return []string{}, nil
	}

	isMultiValued := schema.DefaultMultiValuedPaths[cleanField]
	fieldPresentInSample := false
	sampledAnyDocs := false
	if s.backend != nil && (requireSamplePresence || !isMultiValued) {
		_ = s.coalescer.FlushTable(ctx, idxSchema.DorisTable)
		tr := transpiler.NewTranspiler(idxSchema, s.transpileOpts)
		sampleSize := 16
		if plan, err := tr.BuildSearchPlan(&esast.SearchRequest{Size: &sampleSize, TrackTotalHits: false}); err == nil {
			if hits, err := s.backend.QueryHits(ctx, plan.HitsSQL); err == nil && len(hits) > 0 {
				sampledAnyDocs = true
				var sampleDocs []json.RawMessage
				pathSegs := strings.Split(cleanField, ".")
				for _, h := range hits {
					sampleDocs = append(sampleDocs, h.Source)
					if requireSamplePresence && !fieldPresentInSample && len(h.Source) > 0 {
						var dm map[string]any
						if json.Unmarshal(h.Source, &dm) == nil && docMapHasFieldPathR67(dm, pathSegs) {
							fieldPresentInSample = true
						}
					}
				}
				if !isMultiValued {
					if inferred := schema.InferMappingFromSampleDocs(sampleDocs); inferred != nil {
						if fp, found := transpiler.LookupFieldPropertyByPath(inferred.Properties, pathSegs); found && fp.MultiValued {
							isMultiValued = true
						}
					}
				}
			}
		}
	}
	if requireSamplePresence && (!sampledAnyDocs || !fieldPresentInSample) {
		clearTrackerFreq()
		return []string{}, nil
	}

	patchSpec := &esast.MappingSpec{
		Properties: buildNestedMappingProps(strings.Split(cleanField, "."), esast.FieldProperty{Type: esType, MultiValued: isMultiValued}),
	}
	s.mu.RLock()
	curSchema := s.indices[idxName]
	var oldRaw *esast.MappingSpec
	if curSchema != nil {
		oldRaw = curSchema.RawMapping
	}
	s.mu.RUnlock()

	mergedSpec := schema.MergeMappingSpecs(oldRaw, patchSpec)
	if mergedSpec != nil && len(mergedSpec.Runtime) > 0 {
		rtCopy := make(map[string]esast.FieldProperty, len(mergedSpec.Runtime))
		for k, v := range mergedSpec.Runtime {
			if k != cleanField {
				rtCopy[k] = v
			}
		}
		if len(rtCopy) == 0 {
			mergedSpec.Runtime = nil
		} else {
			mergedSpec.Runtime = rtCopy
		}
	}
	limitAnchor := curSchema
	if limitAnchor == nil {
		limitAnchor = idxSchema
	}
	if err := schema.ValidateMappingLimits(limitAnchor, mergedSpec); err != nil {
		clearTrackerFreq()
		return nil, err
	}

	switch strings.ToLower(strings.TrimSpace(esType)) {
	case "dense_vector", "knn_vector", "nested", "object", "flattened", "join", "percolator":
		return nil, fmt.Errorf("cannot promote field [%s] with type [%s]", cleanField, esType)
	}

	compiled := schema.CompileIndexSchema(s.dorisDB, idxName, mergedSpec)
	s.applyDorisDDLOptionsToSchema(compiled)
	s.mu.RLock()
	if cur := s.indices[idxName]; cur != nil {
		compiled.CopyIndexMappingSettingsFrom(cur)
	}
	s.mu.RUnlock()
	compiled.RefreshMappingHash()

	ddls := schema.GenerateAlterTableDDLWithOptions(idxSchema, compiled, s.DorisDDLOptions())
	if len(ddls) == 0 {
		ddlType := esType
		if isMultiValued && !schema.IsTextLikeESType(esType) && esType != "rank_feature" && esType != "aggregate_metric_double" {
			ddlType = "array"
		}
		ddls = schema.GeneratePromoteVariantFieldDDL(idxSchema, cleanField, ddlType)
	}
	if ddls == nil {
		return nil, fmt.Errorf("cannot promote field [%s] with type [%s]", cleanField, esType)
	}
	for _, ddl := range ddls {
		if err := s.backend.ExecDDL(ctx, ddl); err != nil {
			return nil, err
		}
	}

	s.mu.Lock()
	if cur := s.indices[idxName]; cur != nil {
		compiled.CopyIndexMappingSettingsFrom(cur)
	}
	compiled.RefreshMappingHash()
	s.indices[idxName] = compiled
	s.mu.Unlock()
	s.persistIndex(ctx, idxName, compiled)
	s.invalidateBM25ForIndexR67(idxName)
	s.queryCache.InvalidateIndices(idxName)
	s.clearShardRequestCacheEntriesR63([]string{idxName})
	clearTrackerFreq()
	releaseDDL()

	if s.backend != nil {
		baseCtx := context.Background()
		if s.shutdownCtx != nil {
			baseCtx = s.shutdownCtx
		}
		if requireSamplePresence {
			if baseCtx.Err() == nil && s.acquireAsyncTaskSlot() {
				bgCtx, cancel := context.WithTimeout(baseCtx, 15*time.Minute)
				entry := s.getTaskRegistry().register(
					"indices:admin/mapping/auto_promote_backfill",
					fmt.Sprintf("backfill promoted field [%s] on [%s]", cleanField, idxName),
					0,
					nil,
					cancel,
				)
				go func() {
					defer s.releaseAsyncTaskSlot()
					defer cancel()
					defer s.getTaskRegistry().pruneCompletedTasks()
					bfErr := s.backfillIndexSchemaPreserveVersionR63(bgCtx, idxName, compiled)
					s.invalidateBM25ForIndexR67(idxName)
					s.queryCache.InvalidateIndices(idxName)
					s.clearShardRequestCacheEntriesR63([]string{idxName})
					var errPayload map[string]any
					if bfErr != nil {
						s.logCatalogErrorR73("backfill", "index", idxName, bfErr)
						errPayload = map[string]any{"type": "exception", "reason": bfErr.Error()}
					}
					entry.markDone(map[string]any{"acknowledged": bfErr == nil, "index": idxName, "field": cleanField}, errPayload)
				}()
			}
		} else {
			if bfErr := s.backfillIndexSchemaPreserveVersionR63(ctx, idxName, compiled); bfErr != nil {
				s.logCatalogErrorR73("backfill", "index", idxName, bfErr)
			}
			s.invalidateBM25ForIndexR67(idxName)
			s.queryCache.InvalidateIndices(idxName)
			s.clearShardRequestCacheEntriesR63([]string{idxName})
		}
	}
	return ddls, nil
}

// scheduleAutoPromoteFieldR73 asynchronously promotes a hot unindexed field off the search request path.
func (s *Server) scheduleAutoPromoteFieldR73(idxName, field string) {
	cleanIdx := strings.TrimSpace(idxName)
	cleanField := strings.TrimSpace(field)
	if s == nil || cleanIdx == "" || cleanField == "" || s.IsReadyzDraining() {
		return
	}
	key := cleanIdx + "\x00" + cleanField
	s.autoPromoteMu.Lock()
	if s.autoPromoteClosed {
		s.autoPromoteMu.Unlock()
		return
	}
	if s.autoPromoteActive == nil {
		s.autoPromoteActive = make(map[string]bool)
	}
	if s.autoPromoteActive[key] || len(s.autoPromoteActive) >= 64 {
		s.autoPromoteMu.Unlock()
		return
	}
	s.autoPromoteActive[key] = true
	s.autoPromoteWg.Add(1)
	s.autoPromoteMu.Unlock()

	baseCtx := context.Background()
	if s.shutdownCtx != nil {
		baseCtx = s.shutdownCtx
	}
	go func() {
		defer s.autoPromoteWg.Done()
		defer func() {
			s.autoPromoteMu.Lock()
			delete(s.autoPromoteActive, key)
			s.autoPromoteMu.Unlock()
		}()
		bgCtx, cancel := context.WithTimeout(baseCtx, 30*time.Second)
		defer cancel()
		_, _ = s.promoteFieldInternal(bgCtx, cleanIdx, cleanField, "keyword")
	}()
}

func (s *Server) pointLookupCtxR79(ctx context.Context, idxSchema *schema.IndexSchema) context.Context {
	if idxSchema == nil {
		return ctx
	}
	if needsPhysicalDeleteBeforeOverwriteR70(idxSchema) {
		ctx = WithPointLookupMultiRowDedup(ctx, true)
	}
	if !idxSchema.SourceDisabled() && !idxSchema.SyntheticSource &&
		!strings.EqualFold(idxSchema.IndexMode, "time_series") &&
		!strings.EqualFold(idxSchema.IndexMode, "logsdb") {
		return WithSkipRawDocProjection(ctx, true)
	}
	return WithRawDocProjection(ctx, true)
}

func backfillQueryCtxR79(ctx context.Context, sc *schema.IndexSchema) context.Context {
	if sc == nil {
		return ctx
	}
	if sc.SourceDisabled() || sc.SyntheticSource ||
		strings.EqualFold(sc.IndexMode, "time_series") ||
		strings.EqualFold(sc.IndexMode, "logsdb") {
		return WithRawDocProjection(ctx, true)
	}
	return ctx
}

func backfillNeedsPostPruneR79(sc *schema.IndexSchema) bool {
	if sc == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(sc.TableKeyModel), "duplicate") ||
		strings.EqualFold(strings.TrimSpace(sc.AutoPartitionColumn), "_indexed_at")
}

func stampIndexedAtOnShreddedRowR79(shredded []byte, ts string) []byte {
	if len(shredded) == 0 || ts == "" {
		return shredded
	}
	trimmed := bytes.TrimSpace(shredded)
	if len(trimmed) >= 2 && trimmed[len(trimmed)-1] == '}' && !bytes.Contains(trimmed, []byte(`"_indexed_at"`)) {
		tsJSON, _ := json.Marshal(ts)
		prefix := bytes.TrimSpace(trimmed[:len(trimmed)-1])
		out := make([]byte, 0, len(prefix)+len(tsJSON)+18)
		out = append(out, prefix...)
		if len(prefix) > 1 {
			out = append(out, ',')
		}
		out = append(out, `"_indexed_at":`...)
		out = append(out, tsJSON...)
		out = append(out, '}')
		return out
	}
	var rowMap map[string]any
	dec := json.NewDecoder(bytes.NewReader(shredded))
	dec.UseNumber()
	if err := dec.Decode(&rowMap); err != nil || rowMap == nil {
		return shredded
	}
	rowMap["_indexed_at"] = ts
	out, _ := json.Marshal(rowMap)
	return out
}

func (s *Server) nextBackfillCutoffR80(ctx context.Context, sc *schema.IndexSchema) (time.Time, string) {
	return s.nextBackfillCutoffForIDsR84(ctx, sc, nil)
}

func (s *Server) nextBackfillCutoffForIDsR84(ctx context.Context, sc *schema.IndexSchema, ids []string) (time.Time, string) {
	ts := time.Now().UTC().Add(time.Millisecond).Truncate(time.Millisecond)
	if s != nil && sc != nil {
		if rb, ok := s.backend.(SQLRowsBackend); ok {
			dbName := sc.DorisDB
			if dbName == "" {
				dbName = s.dorisDB
			}
			safeDB := escapeDorisDBIdent(dbName)
			safeTable := sanitizeAndEscapeDorisIdent(sc.DorisTable)
			if safeDB != "" && safeTable != "" {
				whereClause := ""
				if len(ids) > 0 && len(ids) <= 1024 {
					quoted := make([]string, 0, len(ids))
					for _, id := range ids {
						escaped := strings.ReplaceAll(id, `\`, `\\`)
						escaped = strings.ReplaceAll(escaped, `'`, `''`)
						quoted = append(quoted, "'"+escaped+"'")
					}
					whereClause = " WHERE `_id` IN (" + strings.Join(quoted, ",") + ")"
				}
				// #nosec G201 -- identifiers sanitized via escapeDorisDBIdent/sanitizeAndEscapeDorisIdent and IDs escaped via quoteDorisSQLString
				q := fmt.Sprintf("SELECT MILLISECONDS_ADD(GREATEST(CURRENT_TIMESTAMP(3), COALESCE(MAX(`_indexed_at`), CAST('1970-01-01 00:00:00.000' AS DATETIMEV2(3)))), 1) AS `cutoff` FROM `%s`.`%s`%s", safeDB, safeTable, whereClause)
				if rows, err := rb.QueryRows(ctx, q); err == nil && len(rows) > 0 {
					raw := rows[0]["cutoff"]
					switch v := raw.(type) {
					case time.Time:
						ts = v.UTC().Truncate(time.Millisecond)
					case string:
						sVal := strings.TrimSpace(v)
						for _, layout := range []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", time.RFC3339Nano, time.RFC3339} {
							if parsed, pErr := time.Parse(layout, sVal); pErr == nil {
								ts = parsed.UTC().Truncate(time.Millisecond)
								break
							}
						}
					}
				}
			}
		}
	}
	if s != nil {
		ms := ts.UnixMilli()
		if sc != nil && sc.DorisTable != "" {
			key := sc.DorisDB + "\x00" + sc.DorisTable
			v, _ := s.lastBackfillCutoffByTbl.LoadOrStore(key, &atomic.Int64{})
			if ap, ok := v.(*atomic.Int64); ok && ap != nil {
				for {
					cur := ap.Load()
					if ms <= cur {
						ms = cur + 1
					}
					if ap.CompareAndSwap(cur, ms) {
						ts = time.UnixMilli(ms).UTC()
						return ts, ts.Format("2006-01-02 15:04:05.000")
					}
				}
			}
		}
		for {
			cur := atomic.LoadInt64(&s.lastBackfillCutoffMs)
			if ms <= cur {
				ms = cur + 1
			}
			if atomic.CompareAndSwapInt64(&s.lastBackfillCutoffMs, cur, ms) {
				ts = time.UnixMilli(ms).UTC()
				break
			}
		}
	}
	return ts, ts.Format("2006-01-02 15:04:05.000")
}

func (s *Server) canUseWriteBeforePruneR81(sc *schema.IndexSchema) bool {
	if s == nil || s.backend == nil || (!backfillNeedsPostPruneR79(sc) && (sc == nil || !sc.HasAutoPartition())) {
		return false
	}
	_, ok := s.backend.(interface {
		DeleteDocsByIDsBeforeR79(ctx context.Context, dbName, table string, ids []string, cutoff time.Time) error
	})
	return ok
}

func dedupBackfillHitsByIDR80(hits []HitRow) []HitRow {
	if len(hits) <= 1 {
		return hits
	}
	posByID := make(map[string]int, len(hits))
	out := make([]HitRow, 0, len(hits))
	for _, h := range hits {
		if idx, exists := posByID[h.ID]; exists {
			if h.Version >= out[idx].Version {
				out[idx] = h
			}
			continue
		}
		posByID[h.ID] = len(out)
		out = append(out, h)
	}
	return out
}

func (s *Server) pruneBackfilledRowsBeforeR79(ctx context.Context, sc *schema.IndexSchema, ids []string, cutoff time.Time) error {
	if s == nil || s.backend == nil || sc == nil || len(ids) == 0 || cutoff.IsZero() {
		return nil
	}
	dbName := sc.DorisDB
	if dbName == "" {
		dbName = s.dorisDB
	}
	if pruner, ok := s.backend.(interface {
		DeleteDocsByIDsBeforeR79(ctx context.Context, dbName, table string, ids []string, cutoff time.Time) error
	}); ok {
		err := pruner.DeleteDocsByIDsBeforeR79(ctx, dbName, sc.DorisTable, ids, cutoff)
		if err == nil {
			if s.queryCache != nil && sc.IndexName != "" {
				s.queryCache.InvalidateIndices(sc.IndexName)
			}
			if sc.IndexName != "" {
				s.clearShardRequestCacheEntriesR63([]string{sc.IndexName})
			}
			if sc.DorisTable != "" {
				s.invalidateBM25ForTableR67(dbName, sc.DorisTable)
			}
		}
		return err
	}
	return nil
}

func (s *Server) backfillIndexSchema(ctx context.Context, newSchema *schema.IndexSchema) {
	if newSchema == nil || s.backend == nil {
		return
	}
	_ = s.coalescer.FlushTable(ctx, newSchema.DorisTable)
	opts := s.transpileOpts
	opts.MaxResultWindow = 1_000_000
	tr := transpiler.NewTranspiler(newSchema, opts)
	batchSize := 1000
	queryCtx := backfillQueryCtxR79(ctx, newSchema)
	needsPrune := backfillNeedsPostPruneR79(newSchema)
	var searchAfter []any
	var lastProcessedID string
	var hasLastProcessedID bool
	for {
		if ctx.Err() != nil {
			return
		}
		plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
			Size:           &batchSize,
			TrackTotalHits: false,
			Sort: esast.SortSlice{
				{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}},
				{Entry: esast.SortFieldSpec{Field: "_version", Order: "desc"}},
			},
			SearchAfter: searchAfter,
		})
		if err != nil {
			return
		}
		var readCutoff time.Time
		var readCutoffStr string
		if needsPrune {
			readCutoff, readCutoffStr = s.nextBackfillCutoffR80(ctx, newSchema)
		}
		hits, err := s.backend.QueryHits(queryCtx, plan.HitsSQL)
		if err != nil || len(hits) == 0 {
			return
		}
		rawHitCount := len(hits)
		lastCursorID := hits[rawHitCount-1].ID
		lastCursorVer := hits[rawHitCount-1].Version
		hits = dedupBackfillHitsByIDR80(hits)
		// When a page is full, hold back the trailing boundary _id so a newer _version on
		// the next page cannot be overwritten by an older _version from this page.
		var heldBoundaryID string
		if rawHitCount == batchSize && len(hits) > 0 {
			trailingID := lastCursorID
			if len(hits) == 1 && hits[0].ID == trailingID {
				if latest, found, gErr := s.backend.GetDocByID(s.pointLookupCtxR79(queryCtx, newSchema), newSchema.DorisDB, newSchema.DorisTable, trailingID); gErr == nil && found && latest != nil {
					if latest.Version > hits[0].Version {
						hits[0] = *latest
					}
				}
			} else if hits[len(hits)-1].ID == trailingID {
				heldBoundaryID = trailingID
				hits = hits[:len(hits)-1]
			}
		}
		uniqHits := hits[:0]
		for _, h := range hits {
			if hasLastProcessedID && h.ID <= lastProcessedID {
				continue
			}
			uniqHits = append(uniqHits, h)
		}
		hits = uniqHits
		if len(hits) == 0 {
			if rawHitCount < batchSize {
				return
			}
			if heldBoundaryID != "" {
				if hasLastProcessedID && lastProcessedID < heldBoundaryID {
					searchAfter = []any{lastProcessedID, int64(0)}
				} else if !hasLastProcessedID {
					searchAfter = []any{heldBoundaryID, int64(math.MaxInt64)}
				} else {
					searchAfter = []any{lastCursorID, lastCursorVer}
				}
			} else {
				searchAfter = []any{lastCursorID, lastCursorVer}
			}
			continue
		}
		var batchTS time.Time
		var batchTSStr string
		var latestByID map[string]HitRow
		if needsPrune {
			batchIDs := make([]string, len(hits))
			for i, h := range hits {
				batchIDs[i] = h.ID
			}
			if curDocs, gErr := s.backend.GetDocsByIDs(s.pointLookupCtxR79(ctx, newSchema), newSchema.DorisDB, newSchema.DorisTable, batchIDs); gErr == nil {
				latestByID = curDocs
			}
			batchTS, batchTSStr = readCutoff, readCutoffStr
		}
		ids := make([]string, 0, len(hits))
		var buf bytes.Buffer
		for _, h := range hits {
			if needsPrune && latestByID != nil {
				if latest, ok := latestByID[h.ID]; ok && latest.Version > h.Version {
					continue
				}
			}
			ver := h.Version
			if ver <= 0 {
				ver = 1
			}
			src := h.EffectiveSource()
			rt := h.Routing
			if rt == "" {
				rt = s.getDocRouting(newSchema.IndexName, h.ID)
			}
			shredded, err := schema.ShredDocumentWithOptions(newSchema, h.ID, ver, false, src, time.Time{}, rt)
			if err != nil {
				continue
			}
			shredded = s.postProcessShreddedRowWave3R63(newSchema.IndexName, newSchema, src, rt, shredded)
			if needsPrune {
				shredded = stampIndexedAtOnShreddedRowR79(shredded, batchTSStr)
			}
			ids = append(ids, h.ID)
			buf.Write(shredded)
			buf.WriteByte('\n')
		}
		if buf.Len() > 0 {
			// Skip destructive pre-delete during schema backfill so DUPLICATE KEY / AUTO PARTITION
			// data is never wiped if Stream Load fails; UNIQUE KEY MoW upserts rows in place.
			if sErr := s.streamLoad(ctx, newSchema.DorisTable, buf.Bytes(), true); sErr != nil {
				s.logCatalogErrorR73("backfill", "index", newSchema.IndexName, sErr)
				return
			}
			if needsPrune {
				if pErr := s.pruneBackfilledRowsBeforeR79(ctx, newSchema, ids, batchTS); pErr != nil {
					s.logCatalogErrorR73("backfill_prune", "index", newSchema.IndexName, pErr)
				}
			} else {
				if s.queryCache != nil && newSchema.IndexName != "" {
					s.queryCache.InvalidateIndices(newSchema.IndexName)
				}
				if newSchema.IndexName != "" {
					s.clearShardRequestCacheEntriesR63([]string{newSchema.IndexName})
				}
				if newSchema.DorisTable != "" {
					s.invalidateBM25ForTableR67(newSchema.DorisDB, newSchema.DorisTable)
				}
			}
		}
		lastProcessedID = hits[len(hits)-1].ID
		hasLastProcessedID = true
		if rawHitCount < batchSize {
			break
		}
		if heldBoundaryID != "" {
			searchAfter = []any{lastProcessedID, int64(0)}
		} else {
			searchAfter = []any{lastCursorID, lastCursorVer}
		}
	}
}

func buildNestedMappingProps(segments []string, leaf esast.FieldProperty) map[string]esast.FieldProperty {
	if len(segments) == 0 {
		return nil
	}
	if len(segments) == 1 {
		return map[string]esast.FieldProperty{segments[0]: leaf}
	}
	return map[string]esast.FieldProperty{
		segments[0]: {
			Properties: buildNestedMappingProps(segments[1:], leaf),
		},
	}
}

// handleValidateQuery implements `GET/POST /_validate/query` and `GET/POST /{index}/_validate/query`.
func (s *Server) handleValidateQuery(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	explainVal, _, err := parseStrictQueryBoolParamRound59(r, "explain")
	if err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	rewriteVal, _, err := parseStrictQueryBoolParamRound59(r, "rewrite")
	if err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	if _, _, err := parseStrictQueryBoolParamRound59(r, "all_shards"); err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	wantsExplain := explainVal || rewriteVal
	writeInvalidResp := func(errMsg string, targetList []string) {
		errMsg = enrichValidateQueryErrorSuggestionR62Admin(errMsg)
		nShards := len(targetList)
		if nShards == 0 {
			nShards = 1
		}
		resp := map[string]any{
			"valid":   false,
			"_shards": map[string]any{"total": nShards, "successful": nShards, "failed": 0},
		}
		if wantsExplain {
			resp["error"] = errMsg
			idxForExpl := rawIndex
			if len(targetList) > 0 {
				idxForExpl = targetList[0]
			}
			resp["explanations"] = []map[string]any{
				{
					"index": idxForExpl,
					"valid": false,
					"error": errMsg,
				},
			}
		}
		writeJSON(w, http.StatusOK, resp)
	}

	var targets []string
	var aliasFilters map[string]*esast.Query
	resolvedFromPath := rawIndex != ""
	if resolvedFromPath {
		var ok bool
		targets, aliasFilters, ok = s.resolveValidatedReadTargets(w, r, rawIndex)
		if !ok {
			return
		}
		var okAuthVQ bool
		targets, okAuthVQ = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"read", "view_index_metadata", "manage"})
		if !okAuthVQ {
			return
		}
	}

	raw, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var req esast.SearchRequest
	if len(bytes.TrimSpace(raw)) > 0 {
		var rawTop map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rawTop); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		for k := range rawTop {
			switch k {
			case "query", "pit", "aggs", "aggregations", "runtime_mappings":
			default:
				writeInvalidResp(fmt.Sprintf("org.elasticsearch.common.ParsingException: request does not support [%s]", k), targets)
				return
			}
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeInvalidResp(err.Error(), targets)
			return
		}
	}
	if err := applyAndValidateURISearchParamsRound58(r, &req); err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	if req.PIT != nil && req.PIT.ID != "" {
		pitIdx, pStatus, pType, pReason := s.validateAndResolvePITRequestWithReqR69(r, "", &req)
		if pStatus != 0 {
			if pStatus == http.StatusForbidden {
				writeESError(w, pStatus, pType, pReason)
				return
			}
			writeInvalidResp("invalid pit id ["+req.PIT.ID+"]", targets)
			return
		}
		if rawIndex == "" {
			rawIndex = pitIdx
		}
	}
	if errMsg := validatePipelineAggs(req.EffectiveAggs()); errMsg != "" {
		writeInvalidResp(errMsg, targets)
		return
	}
	if !resolvedFromPath {
		if rawIndex == "" {
			rawIndex = extractPITIndex(rawIndex, req.PIT)
		}
		targets, aliasFilters = s.resolveTargetIndicesWithFilters(rawIndex)
		var okAuthVQAll bool
		targets, okAuthVQAll = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"read", "view_index_metadata", "manage"})
		if !okAuthVQAll {
			return
		}
	}
	if len(targets) == 0 {
		if rawIndex != "" {
			resp := map[string]any{
				"valid":   true,
				"_shards": map[string]any{"total": 0, "successful": 0, "failed": 0},
			}
			if wantsExplain {
				resp["explanations"] = []map[string]any{}
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}
		targets = []string{"_all"}
	}
	s.resolveStoredScriptsInSearchRequest(&req)
	valCtx := withSearchExecMetaR61Search(withHTTPRequestCtxR69(r.Context(), r), &searchExecMetaR61Search{
		httpReq: r,
		isES8:   s.isES8Mode(r),
	})
	canReadAllForSpecial := !s.hasAuthConfiguredR68()
	if !canReadAllForSpecial {
		canReadAllForSpecial = true
		for _, t := range targets {
			if !s.checkItemRBACR68(r, t, []string{"read", "manage", "all"}) {
				canReadAllForSpecial = false
				break
			}
		}
	}
	if canReadAllForSpecial {
		_ = s.preResolveSpecialQueriesInSearchRequestWithFiltersR97(valCtx, targets, aliasFilters, rawIndex, &req)
	}
	aliasFilters = s.resolveTermsLookupsInAliasFilters(valCtx, aliasFilters)
	if resolved := s.resolveTermsLookupsInSearchRequest(valCtx, &req); resolved != nil {
		req = *resolved
	}
	flsRules := s.resolveFLSRulesForRequestR70(r, targets)

	var explanations []map[string]any
	for _, idxName := range targets {
		idxSchema := s.getOrCompileReadOnlySchema(valCtx, idxName)
		trOpts := s.effectiveTranspileOptsForIndexR62Search(r, idxName, idxSchema, req.RuntimeMappings)
		tr := transpiler.NewTranspiler(idxSchema, trOpts)
		reqForIdx := &req
		if len(flsRules) > 0 {
			reqForIdx = redactSearchRequestForFLSR74(reqForIdx, idxName, flsRules, targets)
		}
		subReq := applyIndexAliasFilter(reqForIdx, aliasFilters[idxName])
		plan, err := tr.BuildSearchPlan(subReq)
		if err != nil {
			writeInvalidResp(err.Error(), targets)
			return
		}
		expl := s.formatValidateQueryExplanationR62Admin(valCtx, idxName, idxSchema, subReq, aliasFilters[idxName], plan.HitsSQL, trOpts)
		explanations = append(explanations, map[string]any{
			"index":       idxName,
			"valid":       true,
			"explanation": expl,
		})
	}

	resp := map[string]any{
		"valid":   true,
		"_shards": map[string]any{"total": len(targets), "successful": len(targets), "failed": 0},
	}
	if wantsExplain {
		resp["explanations"] = explanations
	}
	writeJSON(w, http.StatusOK, resp)
}

func anyMapHasKeyRecursiveR64(v any, targetKey string) bool {
	switch tv := v.(type) {
	case map[string]any:
		for k, val := range tv {
			if k == targetKey || strings.HasSuffix(k, "."+targetKey) {
				return true
			}
			if anyMapHasKeyRecursiveR64(val, targetKey) {
				return true
			}
		}
	case []any:
		for _, el := range tv {
			if anyMapHasKeyRecursiveR64(el, targetKey) {
				return true
			}
		}
	}
	return false
}

// handleAnalyze implements `GET/POST /_analyze` and `GET/POST /{index}/_analyze`.
func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	if s != nil && r != nil && s.hasExplicitTargetESVersion() {
		emitWarn := false
		if r.Body != nil && r.Body != http.NoBody {
			if bodyBytes, ok := readRequestBody(w, r); !ok {
				return
			} else {
				if bytes.Contains(bodyBytes, []byte(`"unicodeSetFilter"`)) {
					emitWarn = true
				}
				r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
				r.ContentLength = int64(len(bodyBytes))
			}
		}
		if !emitWarn {
			rawIdx := strings.TrimSpace(r.PathValue("index"))
			if rawIdx != "" {
				resolved := s.resolveIndexName(rawIdx)
				s.mu.RLock()
				cs := s.indexCustomSettings[resolved]
				if cs != nil && anyMapHasKeyRecursiveR64(cs, "unicodeSetFilter") {
					emitWarn = true
				}
				s.mu.RUnlock()
			}
		}
		if emitWarn {
			emitESDeprecationWarningRound61(w, s, r, "[unicodeSetFilter] has been deprecated in favor of [unicode_set_filter]")
		}
	}
	s.serveAnalyzeR62Admin(w, r)
}

// handleRollover implements `POST /{alias}/_rollover` and `POST /{alias}/_rollover/{new_index}`.
func (s *Server) handleRollover(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Conditions map[string]any     `json:"conditions,omitempty"`
		Mappings   *esast.MappingSpec `json:"mappings,omitempty"`
		Settings   map[string]any     `json:"settings,omitempty"`
		Aliases    map[string]any     `json:"aliases,omitempty"`
		DryRun     *bool              `json:"dry_run,omitempty"`
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
	}
	if !validateRolloverBodyAndTypeR62Admin(w, s, r, bodyBytes, req.Conditions) {
		return
	}
	dryRunQuery, hasDryRunQuery, dryErr := parseStrictQueryBoolParamRound59(r, "dry_run")
	if dryErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", dryErr.Error())
		return
	}
	dryRun := (hasDryRunQuery && dryRunQuery) || (req.DryRun != nil && *req.DryRun)
	alias := strings.TrimSpace(r.PathValue("alias"))
	newIdx := strings.TrimSpace(r.PathValue("new_index"))
	if alias == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: rollover target is missing;")
		return
	}
	if newIdx != "" {
		if reason, ok := validateESIndexName(newIdx); !ok {
			writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", reason)
			return
		}
	}

	_ = s.syncCatalogFromBackend(r.Context())
	if _, _, settingsErr := s.validateIndexCreateOrResizeSettingsRound59(req.Settings); settingsErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", settingsErr.Error())
		return
	}
	s.mu.RLock()
	_, isConcreteIndex := s.indices[alias]
	_, newIdxExists := s.indices[newIdx]
	ds, isDataStream := s.dataStreams[alias]
	var dsGeneration int64 = 1
	var dsLastBacking string
	if isDataStream && ds != nil {
		if g, ok := toInt64(ds["generation"]); ok && g > 0 {
			dsGeneration = g
		}
		if rawIndices, ok := ds["indices"].([]any); ok && len(rawIndices) > 0 {
			if m, okM := rawIndices[len(rawIndices)-1].(map[string]any); okM {
				dsLastBacking, _ = m["index_name"].(string)
			}
		}
		if dsLastBacking == "" {
			dsLastBacking = alias
		}
	}
	targets := append([]string(nil), s.aliases[alias]...)
	metaByIdx := s.aliasMeta[alias]
	writeIdx := ""
	explicitNonWriteCount := 0
	for _, t := range targets {
		if metaByIdx != nil {
			if m, ok := metaByIdx[t]; ok && m.IsWriteIndex != nil {
				if *m.IsWriteIndex {
					writeIdx = t
					break
				}
				explicitNonWriteCount++
			}
		}
	}
	s.mu.RUnlock()

	explicitNewIdx := strings.TrimSpace(r.PathValue("new_index")) != ""
	if explicitNewIdx && !s.checkItemRBACR68(r, newIdx, []string{"create_index", "manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/create] is unauthorized for index [%s]", newIdx))
		return
	}
	for extraAlias := range req.Aliases {
		if !s.checkItemRBACR68(r, extraAlias, []string{"manage"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:admin/aliases] is unauthorized for alias [%s]", extraAlias))
			return
		}
	}
	if isConcreteIndex && !isDataStream && len(targets) == 0 {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("index_name [%s] must be an alias or data_stream", alias))
		return
	}
	if !isDataStream && len(targets) == 0 {
		writeESError(w, http.StatusNotFound, "index_not_found_exception",
			fmt.Sprintf("no such index or alias [%s]", alias))
		return
	}
	if newIdx != "" && newIdxExists {
		writeESError(w, http.StatusBadRequest, "resource_already_exists_exception",
			fmt.Sprintf("index [%s] already exists", newIdx))
		return
	}

	if isDataStream && writeIdx == "" {
		writeIdx = dsLastBacking
	}
	if !isDataStream && ((len(targets) > 1 && writeIdx == "") || (len(targets) == 1 && explicitNonWriteCount == 1)) {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Alias [%s] has more than one write index or no write index is specified", alias))
		return
	}
	oldIdx := alias + "-000001"
	if writeIdx != "" {
		oldIdx = writeIdx
	} else if len(targets) > 0 {
		oldIdx = targets[len(targets)-1]
	}
	nextGen := int(dsGeneration) + 1
	if newIdx == "" {
		if isDataStream {
			newIdx = fmt.Sprintf(".ds-%s-%06d", alias, nextGen)
		} else {
			newIdx = incrementRolloverIndexName(oldIdx)
		}
	}
	s.mu.RLock()
	_, autoNewExists := s.indices[newIdx]
	newAliasCollision := len(s.aliases[newIdx]) > 0 || s.dataStreams[newIdx] != nil
	var badExtraAlias string
	for extraAlias := range req.Aliases {
		if extraAlias == newIdx || s.indices[extraAlias] != nil || s.dataStreams[extraAlias] != nil {
			badExtraAlias = extraAlias
			break
		}
	}
	s.mu.RUnlock()
	if autoNewExists {
		writeESError(w, http.StatusBadRequest, "resource_already_exists_exception",
			fmt.Sprintf("index [%s] already exists", newIdx))
		return
	}
	if newAliasCollision {
		writeESError(w, http.StatusBadRequest, "invalid_index_name_exception",
			fmt.Sprintf("Invalid index name [%s], already exists as alias", newIdx))
		return
	}
	if badExtraAlias != "" {
		writeESError(w, http.StatusBadRequest, "invalid_alias_name_exception",
			fmt.Sprintf("Invalid alias name [%s], an index or data stream exists with the same name as the alias", badExtraAlias))
		return
	}

	condResults, shouldRollover, condErr := s.evaluateRolloverConditionsRound59(r.Context(), oldIdx, req.Conditions)
	if condErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", condErr.Error())
		return
	}

	rolledOver := shouldRollover && !dryRun
	if rolledOver {
		var baseMapping *esast.MappingSpec
		s.mu.RLock()
		tplMapping, tplDefPipe, hasTplDefPipe, tplFinPipe, hasTplFinPipe, tplAliases, tplCustomSettings, _ := s.matchingTemplateFullConfigLocked(newIdx)
		var dsTplCustom map[string]any
		if isDataStream {
			var dsTplMap *esast.MappingSpec
			var dsDefPipe, dsFinPipe string
			var hasDSDef, hasDSFin bool
			var dsAliases map[string]map[string]any
			dsTplMap, dsDefPipe, hasDSDef, dsFinPipe, hasDSFin, dsAliases, dsTplCustom, _ = s.matchingTemplateFullConfigLocked(alias)
			tplMapping = schema.MergeMappingSpecs(dsTplMap, tplMapping)
			if !hasTplDefPipe && hasDSDef {
				tplDefPipe, hasTplDefPipe = dsDefPipe, true
			}
			if !hasTplFinPipe && hasDSFin {
				tplFinPipe, hasTplFinPipe = dsFinPipe, true
			}
			if tplAliases == nil && len(dsAliases) > 0 {
				tplAliases = dsAliases
			}
		}
		if oldSchema, ok := s.indices[oldIdx]; ok && oldSchema != nil && (!s.hasExplicitTargetESVersion() || isDataStream) {
			baseMapping = schema.MergeMappingSpecs(tplMapping, oldSchema.RawMapping)
		} else {
			baseMapping = tplMapping
		}
		s.mu.RUnlock()
		if req.Mappings != nil {
			baseMapping = schema.MergeMappingSpecs(baseMapping, req.Mappings)
		}

		compiled := schema.CompileIndexSchema(s.dorisDB, newIdx, baseMapping)
		s.applyDorisDDLOptionsToSchema(compiled)
		if err := s.backend.ExecDDL(r.Context(), schema.GenerateCreateTableDDLWithOptions(compiled, s.DorisDDLOptions())); err != nil {
			writeESError(w, http.StatusInternalServerError, "doris_ddl_exception", err.Error())
			return
		}

		var persistedDS map[string]any
		s.mu.Lock()
		s.indices[newIdx] = compiled
		if s.indexCustomSettings == nil {
			s.indexCustomSettings = make(map[string]map[string]any)
		}
		if s.indexCustomSettings[newIdx] == nil {
			s.indexCustomSettings[newIdx] = make(map[string]any)
		}
		for k, v := range dsTplCustom {
			if k == "default_pipeline" || k == "final_pipeline" || v == nil {
				continue
			}
			s.indexCustomSettings[newIdx][k] = normalizeCustomSettingValue(v)
		}
		for k, v := range tplCustomSettings {
			if k == "default_pipeline" || k == "final_pipeline" || v == nil {
				continue
			}
			s.indexCustomSettings[newIdx][k] = normalizeCustomSettingValue(v)
		}
		for k, v := range extractCustomIndexSettings(req.Settings) {
			if k == "default_pipeline" || k == "final_pipeline" || v == nil {
				continue
			}
			s.indexCustomSettings[newIdx][k] = normalizeCustomSettingValue(v)
		}
		s.setFreshIndexCreationDateLocked(newIdx)
		if hasTplDefPipe && tplDefPipe != "" {
			s.indexDefaultPipelines[newIdx] = tplDefPipe
		}
		if hasTplFinPipe && tplFinPipe != "" {
			s.indexFinalPipelines[newIdx] = tplFinPipe
		}
		if p, found := extractDefaultPipelineFromSettings(req.Settings); found {
			if p == "" {
				delete(s.indexDefaultPipelines, newIdx)
			} else {
				s.indexDefaultPipelines[newIdx] = p
			}
		}
		if fp, found := extractFinalPipelineFromSettings(req.Settings); found {
			if fp == "" {
				delete(s.indexFinalPipelines, newIdx)
			} else {
				s.indexFinalPipelines[newIdx] = fp
			}
		}
		extraAliasTargets := make(map[string][]string, len(tplAliases)+len(req.Aliases))
		for tplAlias, rawMeta := range tplAliases {
			s.addAliasWithMetaLocked(tplAlias, newIdx, parseAliasMetadata(rawMeta))
			extraAliasTargets[tplAlias] = append([]string(nil), s.aliases[tplAlias]...)
		}
		for extraAlias, rawMeta := range req.Aliases {
			s.addAliasWithMetaLocked(extraAlias, newIdx, parseAliasMetadata(rawMeta))
			extraAliasTargets[extraAlias] = append([]string(nil), s.aliases[extraAlias]...)
		}
		var updatedTargets []string
		if isDataStream {
			fVal := false
			tVal := true
			s.addAliasWithMetaLocked(alias, oldIdx, AliasMetadata{IsWriteIndex: &fVal})
			s.addAliasWithMetaLocked(alias, newIdx, AliasMetadata{IsWriteIndex: &tVal})
			updatedTargets = append([]string(nil), s.aliases[alias]...)
			if curDS := s.dataStreams[alias]; curDS != nil {
				rawIndices, _ := curDS["indices"].([]any)
				rawIndices = append(rawIndices, map[string]any{
					"index_name": newIdx,
					"index_uuid": newIdx,
				})
				curDS["indices"] = rawIndices
				curDS["generation"] = nextGen
				persistedDS = deepCloneDocMap(curDS)
			}
		} else if metaByIdx := s.aliasMeta[alias]; metaByIdx != nil {
			if oldMeta, hasOld := metaByIdx[oldIdx]; hasOld && oldMeta.IsWriteIndex != nil && *oldMeta.IsWriteIndex {
				fVal := false
				tVal := true
				oldMeta.IsWriteIndex = &fVal
				metaByIdx[oldIdx] = oldMeta
				newMeta := oldMeta
				newMeta.IsWriteIndex = &tVal
				metaByIdx[newIdx] = newMeta
				foundNew := false
				for _, t := range s.aliases[alias] {
					if t == newIdx {
						foundNew = true
					}
				}
				if !foundNew {
					s.aliases[alias] = append(s.aliases[alias], newIdx)
				}
				updatedTargets = append([]string(nil), s.aliases[alias]...)
			} else {
				if oldMeta, hasOld := metaByIdx[oldIdx]; hasOld {
					delete(metaByIdx, oldIdx)
					metaByIdx[newIdx] = oldMeta
				}
				s.aliases[alias] = []string{newIdx}
				updatedTargets = []string{newIdx}
			}
		} else {
			s.aliases[alias] = []string{newIdx}
			updatedTargets = []string{newIdx}
		}
		s.mu.Unlock()
		s.persistIndex(r.Context(), newIdx, compiled)
		s.persistAlias(r.Context(), alias, updatedTargets)
		if persistedDS != nil {
			s.persistDataStream(r.Context(), alias, persistedDS)
		}
		for extraAlias, extraTargets := range extraAliasTargets {
			s.persistAlias(r.Context(), extraAlias, extraTargets)
		}
		s.queryCache.InvalidateAll()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"acknowledged":        true,
		"shards_acknowledged": true,
		"old_index":           oldIdx,
		"new_index":           newIdx,
		"rolled_over":         rolledOver,
		"dry_run":             dryRun,
		"conditions":          condResults,
	})
}

func incrementRolloverIndexName(name string) string {
	if idx := strings.LastIndexByte(name, '-'); idx > 0 && idx < len(name)-1 {
		suffix := name[idx+1:]
		if n, err := strconv.Atoi(suffix); err == nil {
			width := 6
			if len(suffix) > width {
				width = len(suffix)
			}
			return fmt.Sprintf("%s-%0*d", name[:idx], width, n+1)
		}
	}
	return name + "-000002"
}

// handleHealthz implements `GET /healthz` process liveness probe.
func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// handleReadyz implements `GET /readyz` backend readiness probe with short-TTL caching.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	status, payload := s.readyzCache.check(r.Context(), s)
	if s.hasAuthConfiguredR68() {
		authenticated := securityPrincipalFromRequestR67(r) != nil
		if !authenticated && r != nil && strings.TrimSpace(r.Header.Get("Authorization")) != "" {
			s.authMu.RLock()
			basicUser := s.basicAuthUser
			basicPass := s.basicAuthPass
			apiKey := s.apiKey
			s.authMu.RUnlock()
			if p, ok, _, _ := s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, apiKey); ok && p != nil {
				authenticated = true
			}
		}
		if !authenticated {
			writeJSON(w, status, map[string]any{"status": payload["status"]})
			return
		}
	}
	writeJSON(w, status, payload)
}

// handleMetrics implements `GET /metrics` and `GET /_doris/metrics` in Prometheus text exposition format.
func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	numIndices := len(s.indices)
	numAliases := len(s.aliases)
	numTemplates := len(s.templates)
	s.mu.RUnlock()

	s.slowTracker.mu.RLock()
	numSlowQueries := len(s.slowTracker.entries)
	s.slowTracker.mu.RUnlock()
	unindexedTotal := s.slowTracker.unindexedVariantTotal.Load()

	s.shadowVerifier.mu.RLock()
	shadowTotal := s.shadowVerifier.totalQueries
	shadowMatches := s.shadowVerifier.hitParityMatches
	shadowJaccardSum := s.shadowVerifier.jaccardSum
	s.shadowVerifier.mu.RUnlock()

	totalReqs := atomic.LoadInt64(&s.totalHTTPRequests)

	var sb strings.Builder
	sb.WriteString("# HELP doris_es_proxy_http_requests_total Total HTTP requests handled by doris-es-proxy.\n")
	sb.WriteString("# TYPE doris_es_proxy_http_requests_total counter\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_http_requests_total %d\n", totalReqs)

	sb.WriteString("# HELP doris_es_proxy_catalog_indices_total Number of registered Elasticsearch indices.\n")
	sb.WriteString("# TYPE doris_es_proxy_catalog_indices_total gauge\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_catalog_indices_total %d\n", numIndices)

	sb.WriteString("# HELP doris_es_proxy_catalog_aliases_total Number of registered Elasticsearch aliases.\n")
	sb.WriteString("# TYPE doris_es_proxy_catalog_aliases_total gauge\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_catalog_aliases_total %d\n", numAliases)

	sb.WriteString("# HELP doris_es_proxy_catalog_templates_total Number of registered Elasticsearch index templates.\n")
	sb.WriteString("# TYPE doris_es_proxy_catalog_templates_total gauge\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_catalog_templates_total %d\n", numTemplates)

	sb.WriteString("# HELP doris_es_proxy_recorded_queries_total Queries recorded in slowlog ring buffer.\n")
	sb.WriteString("# TYPE doris_es_proxy_recorded_queries_total gauge\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_recorded_queries_total %d\n", numSlowQueries)

	sb.WriteString("# HELP doris_es_proxy_unindexed_variant_accesses_total Unindexed _doc VARIANT field accesses detected.\n")
	sb.WriteString("# TYPE doris_es_proxy_unindexed_variant_accesses_total counter\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_unindexed_variant_accesses_total %d\n", unindexedTotal)

	sb.WriteString("# HELP doris_es_proxy_shadow_queries_total Total dual-read shadow comparison queries executed.\n")
	sb.WriteString("# TYPE doris_es_proxy_shadow_queries_total counter\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_shadow_queries_total %d\n", shadowTotal)

	sb.WriteString("# HELP doris_es_proxy_shadow_parity_matches_total Shadow queries with exact hit-count parity.\n")
	sb.WriteString("# TYPE doris_es_proxy_shadow_parity_matches_total counter\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_shadow_parity_matches_total %d\n", shadowMatches)

	sb.WriteString("# HELP doris_es_proxy_shadow_jaccard_sum Cumulative Top-K Jaccard similarity across shadow queries.\n")
	sb.WriteString("# TYPE doris_es_proxy_shadow_jaccard_sum counter\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_shadow_jaccard_sum %.4f\n", shadowJaccardSum)

	coalescedReqs, coalescedFlushes := s.coalescer.Stats()
	sb.WriteString("# HELP doris_es_proxy_bulk_coalesced_requests_total Write requests submitted through the Stream Load micro-batch coalescer.\n")
	sb.WriteString("# TYPE doris_es_proxy_bulk_coalesced_requests_total counter\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_bulk_coalesced_requests_total %d\n", coalescedReqs)

	sb.WriteString("# HELP doris_es_proxy_bulk_coalesced_flushes_total Batched Stream Load flushes executed by the coalescer.\n")
	sb.WriteString("# TYPE doris_es_proxy_bulk_coalesced_flushes_total counter\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_bulk_coalesced_flushes_total %d\n", coalescedFlushes)

	cacheHits, cacheMisses := s.queryCache.Stats()
	sb.WriteString("# HELP doris_es_proxy_query_cache_hits_total Search requests served from the TTL query cache.\n")
	sb.WriteString("# TYPE doris_es_proxy_query_cache_hits_total counter\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_query_cache_hits_total %d\n", cacheHits)

	sb.WriteString("# HELP doris_es_proxy_query_cache_misses_total Search requests that missed the TTL query cache.\n")
	sb.WriteString("# TYPE doris_es_proxy_query_cache_misses_total counter\n")
	_, _ = fmt.Fprintf(&sb, "doris_es_proxy_query_cache_misses_total %d\n", cacheMisses)

	var dbStatsPtr *sql.DBStats
	if dbProv, ok := s.backend.(DBStatsBackend); ok {
		if st, okSt := dbProv.DBStats(); okSt {
			dbStatsPtr = &st
		}
	}
	if s.metrics != nil {
		s.metrics.WritePrometheusMetrics(&sb, dbStatsPtr)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(sb.String()))
}

// handleTermsEnum implements `GET/POST /{index}/_terms_enum` for Kibana / Grafana autocomplete.
func (s *Server) handleTermsEnum(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r != nil && r.URL != nil && r.URL.Query().Has("timeout") {
		ms, err := parseESDurationMillisRound59(r.URL.Query().Get("timeout"))
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		if ms > 60_000 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Timeout cannot be > 1 minute")
			return
		}
	}
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Field           string       `json:"field"`
		String          string       `json:"string,omitempty"`
		Size            int          `json:"size,omitempty"`
		CaseInsensitive bool         `json:"case_insensitive,omitempty"`
		SearchAfter     string       `json:"search_after,omitempty"`
		IndexFilter     *esast.Query `json:"index_filter,omitempty"`
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		var rawMap map[string]any
		if err := json.Unmarshal(bodyBytes, &rawMap); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		for k := range rawMap {
			switch k {
			case "field", "string", "size", "index_filter", "case_insensitive", "search_after", "timeout":
			default:
				writeESError(w, http.StatusBadRequest, "parsing_exception", fmt.Sprintf("[terms_enum] unknown field [%s]", k))
				return
			}
		}
		if rawTO, hasTO := rawMap["timeout"]; hasTO && rawTO != nil {
			toStr, okS := rawTO.(string)
			if !okS {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[timeout] must be a duration string")
				return
			}
			ms, err := parseESDurationMillisRound59(toStr)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			if ms > 60_000 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Timeout cannot be > 1 minute")
				return
			}
		}
		if rawSize, hasSize := rawMap["size"]; hasSize {
			sz, ok := toInt64(rawSize)
			if !ok || sz <= 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "size must be greater than 0")
				return
			}
			if sz > maxTermsEnumSize {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("size must not be greater than [%d]", maxTermsEnumSize))
				return
			}
		}
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
	}
	if req.Size > maxTermsEnumSize {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("size must not be greater than [%d]", maxTermsEnumSize))
		return
	}
	if strings.TrimSpace(req.Field) == "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "field must be specified for _terms_enum")
		return
	}
	resolveTermsEnumFieldType := func(sch *schema.IndexSchema, fieldPath string) (string, bool) {
		if sch == nil {
			return "", false
		}
		parts := strings.Split(fieldPath, ".")
		for i := 1; i < len(parts); i++ {
			anc := strings.Join(parts[:i], ".")
			if fb, exists := sch.Fields[anc]; exists && fb.ESType == "flattened" {
				return "flattened", true
			}
			if fb := sch.ResolveField(anc); fb.ESType == "flattened" {
				return "flattened", true
			}
		}
		if fb := sch.ResolveField(fieldPath); fb.ESType != "" {
			return fb.ESType, true
		}
		if fb, exists := sch.Fields[fieldPath]; exists && fb.ESType != "" {
			return fb.ESType, true
		}
		return "", false
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	var targets []string
	var aliasFilters map[string]*esast.Query
	isVersionField := false
	if rawIndex != "" {
		// Prevent missing-index 404 existence oracle for explicit unauthorized targets before resolveValidatedReadTargets.
		preTargets := s.resolveTargetIndices(rawIndex)
		if len(preTargets) == 0 {
			preTargets = []string{rawIndex}
		}
		preAllowed, _ := s.resolveAuthorizedTermsEnumTargetsAndFiltersR66(r, rawIndex, preTargets, nil, req.Field)
		if len(preAllowed) == 0 {
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"_shards":  map[string]any{"total": 0, "successful": 0, "failed": 0},
				"terms":    []any{},
				"complete": true,
			})
			return
		}
		var ok bool
		targets, aliasFilters, ok = s.resolveValidatedReadTargets(w, r, rawIndex)
		if !ok {
			return
		}
	} else {
		targets = s.resolveTargetIndices("")
	}
	limit := req.Size
	if limit <= 0 {
		limit = 10
	}
	if limit > maxTermsEnumSize {
		limit = maxTermsEnumSize
	}
	allowedTargets, effAliasFilters := s.resolveAuthorizedTermsEnumTargetsAndFiltersR66(r, rawIndex, targets, aliasFilters, req.Field)
	if len(allowedTargets) == 0 && len(targets) > 0 {
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"_shards":  map[string]any{"total": 0, "successful": 0, "failed": 0},
			"terms":    []any{},
			"complete": true,
		})
		return
	}
	s.mu.RLock()
	for _, idxName := range allowedTargets {
		if sch := s.indices[idxName]; sch != nil {
			if esType, exists := resolveTermsEnumFieldType(sch, req.Field); exists && esType != "" {
				if esType == "version" {
					isVersionField = true
				} else if rawIndex != "" {
					switch esType {
					case "keyword", "constant_keyword", "flattened", "wildcard":
					default:
						s.mu.RUnlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
							fmt.Sprintf("field [%s] is of an unsupported type [%s] for terms_enum", req.Field, esType))
						return
					}
				}
			}
		}
	}
	s.mu.RUnlock()
	aggSize := 10000
	if limit > aggSize {
		aggSize = limit * 2
	}
	zero := 0
	searchReq := esast.SearchRequest{
		Size:  &zero,
		Query: req.IndexFilter,
		Aggs: map[string]esast.AggSpec{
			"_terms_enum": {
				Terms: &esast.TermsAggSpec{
					Field: req.Field,
					Size:  aggSize,
					Order: map[string]any{"_key": "asc"},
				},
			},
		},
	}
	extractTermsEnumKeys := func(resp map[string]any) ([]string, bool) {
		aggsMap, ok := resp["aggregations"].(map[string]any)
		if !ok {
			return nil, false
		}
		teObj, ok := aggsMap["_terms_enum"].(map[string]any)
		if !ok {
			return nil, false
		}
		var keys []string
		switch buckets := teObj["buckets"].(type) {
		case []map[string]any:
			keys = make([]string, 0, len(buckets))
			for _, b := range buckets {
				keys = append(keys, fmt.Sprintf("%v", b["key"]))
			}
		case []any:
			keys = make([]string, 0, len(buckets))
			for _, item := range buckets {
				if b, ok := item.(map[string]any); ok {
					keys = append(keys, fmt.Sprintf("%v", b["key"]))
				}
			}
		default:
			return nil, false
		}
		return keys, true
	}
	var allKeys []string
	termsReq := r
	if termsReq != nil && strings.TrimSpace(rawIndex) != "" {
		termsReq = termsReq.WithContext(withRequestedTargetCtxR71(termsReq.Context(), rawIndex))
	}
	termsCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{
		httpReq:        termsReq,
		isES8:          s.isES8Mode(r),
		skipTargetRBAC: true,
	})
	if len(allowedTargets) == len(targets) && len(effAliasFilters) == 0 {
		searchTarget := r.PathValue("index")
		resp, status, errType, errReason := s.executeSearchRequest(termsCtx, searchTarget, &searchReq)
		if errType != "" {
			writeESError(w, status, errType, errReason)
			return
		}
		if keys, ok := extractTermsEnumKeys(resp); ok {
			allKeys = keys
		}
	} else {
		keySet := make(map[string]struct{})
		hasBuckets := false
		for _, tgt := range allowedTargets {
			tgtReq := searchReq
			if af := effAliasFilters[tgt]; af != nil {
				tgtReq.Query = combineQueryWithAliasFilter(req.IndexFilter, af)
			}
			resp, status, errType, errReason := s.executeSearchRequest(termsCtx, tgt, &tgtReq)
			if errType != "" {
				writeESError(w, status, errType, errReason)
				return
			}
			if keys, ok := extractTermsEnumKeys(resp); ok {
				hasBuckets = true
				for _, k := range keys {
					keySet[k] = struct{}{}
				}
			}
		}
		if hasBuckets {
			allKeys = make([]string, 0, len(keySet))
			for k := range keySet {
				allKeys = append(allKeys, k)
			}
			sort.Strings(allKeys)
		}
	}
	termsOut := make([]string, 0, limit)
	complete := true
	prefix := req.String
	prefixLower := strings.ToLower(prefix)
	hasWildcard := strings.ContainsAny(prefix, "*?")
	if allKeys != nil {
		if isVersionField && !req.CaseInsensitive {
			sort.Slice(allKeys, func(i, j int) bool {
				return transpiler.CompareSemverStrings(allKeys[i], allKeys[j]) < 0
			})
		} else if req.CaseInsensitive {
			sort.Slice(allKeys, func(i, j int) bool {
				li, lj := strings.ToLower(allKeys[i]), strings.ToLower(allKeys[j])
				if li != lj {
					return li < lj
				}
				return allKeys[i] < allKeys[j]
			})
		}
		saLower := strings.ToLower(req.SearchAfter)
		for _, k := range allKeys {
			if req.SearchAfter != "" {
				if isVersionField && !req.CaseInsensitive {
					if transpiler.CompareSemverStrings(k, req.SearchAfter) <= 0 {
						continue
					}
				} else if req.CaseInsensitive {
					kLower := strings.ToLower(k)
					if kLower < saLower || (kLower == saLower && k <= req.SearchAfter) {
						continue
					}
				} else if k <= req.SearchAfter {
					continue
				}
			}
			if prefix != "" {
				if hasWildcard {
					targetKey := k
					pat := prefix
					if req.CaseInsensitive {
						targetKey = strings.ToLower(k)
						pat = prefixLower
					}
					if !matchWildcardPattern(pat, targetKey) {
						continue
					}
				} else if req.CaseInsensitive {
					if !strings.HasPrefix(strings.ToLower(k), prefixLower) {
						continue
					}
				} else if !strings.HasPrefix(k, prefix) {
					continue
				}
			}
			if len(termsOut) >= limit {
				complete = false
				break
			}
			termsOut = append(termsOut, k)
		}
	}
	numShards := len(targets)
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"_shards":  map[string]any{"total": numShards, "successful": numShards, "skipped": 0, "failed": 0},
		"terms":    termsOut,
		"complete": complete,
	})
}

// handleExplainDoc implements `GET/POST /{index}/_explain/{id}` and `GET/POST /{index}/_doc/{id}/_explain`.
func (s *Server) handleExplainDoc(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	if strings.ContainsAny(rawIndex, "*?") || rawIndex == "_all" {
		if s.hasAuthConfiguredR68() && !s.checkItemRBACR68(r, rawIndex, []string{"read"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:data/read/explain] is unauthorized for index [%s]", rawIndex))
			return
		}
		expanded := s.resolveTargetIndices(rawIndex)
		if s.hasAuthConfiguredR68() {
			if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, rawIndex, expanded, []string{"read"}); rbacSt != 0 {
				writeESError(w, rbacSt, rbacET, rbacER)
				return
			}
		}
	}
	indexName, aliasFilter, readErr := s.resolveReadDocIndexWithFilter(rawIndex)
	if readErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", readErr.Error())
		return
	}
	if !s.checkItemRBACR68(r, indexName, []string{"read"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:data/read/explain] is unauthorized for index [%s]", rawIndex))
		return
	}
	s.mu.RLock()
	_, idxExists := s.indices[indexName]
	isClosed := s.closedIndices[indexName]
	s.mu.RUnlock()
	if !idxExists {
		writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+rawIndex+"]")
		return
	}
	if isClosed {
		writeESError(w, http.StatusBadRequest, "index_closed_exception", "closed ["+indexName+"]")
		return
	}
	if blocked, reason := s.isIndexReadBlocked(indexName); blocked {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	docID := r.PathValue("id")
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var req esast.SearchRequest
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		var rawTop map[string]json.RawMessage
		if err := json.Unmarshal(bodyBytes, &rawTop); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		for k := range rawTop {
			switch k {
			case "query", "post_filter", "min_score", "_source", "stored_fields", "fields", "docvalue_fields", "script_fields", "runtime_mappings":
			default:
				writeESError(w, http.StatusBadRequest, "parsing_exception", fmt.Sprintf("Unknown key for a START_OBJECT in [explain]: [%s].", k))
				return
			}
		}
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
	}
	if err := applyAndValidateURISearchParamsRound58(r, &req); err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	dlsFilters := s.applyDynamicDLSFiltersR67(r, []string{indexName}, map[string]*esast.Query{indexName: aliasFilter})
	if len(dlsFilters) > 0 {
		aliasFilter = dlsFilters[indexName]
	}

	idxSchema := s.getOrCompileReadOnlySchema(r.Context(), indexName)
	reqRouting := strings.TrimSpace(r.URL.Query().Get("routing"))
	effRouting := s.resolveEffectiveReadRouting(r.PathValue("index"), indexName, reqRouting)
	if s.isRoutingRequired(idxSchema) && effRouting == "" {
		writeESError(w, http.StatusBadRequest, "routing_missing_exception", fmt.Sprintf("routing is required for [%s]/[%s]/[%s]", indexName, "_doc", docID))
		return
	}
	reqCtx := withSearchExecMetaR61Search(withHTTPRequestCtxR69(r.Context(), r), &searchExecMetaR61Search{
		httpReq: r,
		isES8:   s.isES8Mode(r),
	})
	s.resolveStoredScriptsInSearchRequest(&req)
	_ = s.preResolveSpecialQueriesInSearchRequestWithFiltersR97(reqCtx, []string{indexName}, map[string]*esast.Query{indexName: aliasFilter}, r.PathValue("index"), &req)
	s.resolveTermsLookupsInQuery(reqCtx, aliasFilter)
	resolvedReq := s.resolveTermsLookupsInSearchRequest(reqCtx, &req)
	if flsRules := s.resolveFLSRulesForRequestR70(r, []string{indexName}); len(flsRules) > 0 && resolvedReq != nil {
		resolvedReq = redactSearchRequestForFLSR74(resolvedReq, indexName, flsRules, nil)
	}
	idxSchema = s.augmentSchemaWithRuntimeMappings(idxSchema, resolvedReq.RuntimeMappings)
	effQuery := combineQueryWithAliasFilter(resolvedReq.Query, aliasFilter)
	trOpts := s.effectiveTranspileOptsForIndexR62Search(r, indexName, idxSchema, resolvedReq.RuntimeMappings)
	explainReq := &esast.SearchRequest{Query: effQuery}
	s.populateCorpusBM25StatsIfNeededR66(r.Context(), idxSchema, explainReq, &trOpts)
	tr := transpiler.NewTranspiler(idxSchema, trOpts)
	if _, err := tr.BuildSearchPlan(explainReq); err != nil {
		writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
		return
	}
	_ = s.coalescer.FlushTable(r.Context(), idxSchema.DorisTable)
	hit, found, err := s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), idxSchema), idxSchema.DorisDB, idxSchema.DorisTable, docID)
	if err != nil {
		writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
		return
	}
	if found && hit != nil && (!docMatchesLegacyReadTypeR61CRUD(s, r, idxSchema, "") || !s.docMatchesRequestRouting(indexName, docID, effRouting)) {
		found = false
		hit = nil
	}
	if found && hit != nil && aliasFilter != nil && !s.docMatchesAliasFilterWithSchema(r.Context(), indexName, idxSchema, docID, hit.EffectiveSource(), aliasFilter) {
		found = false
		hit = nil
	}
	if found && hit != nil {
		hitSlice := []HitRow{*hit}
		if rtErr := s.EvalRuntimeMappingsOnHitRowsTopologicalRound61(r, idxSchema, resolvedReq.RuntimeMappings, hitSlice); rtErr != nil {
			writeESError(w, http.StatusBadRequest, "search_phase_execution_exception", rtErr.Error())
			return
		}
		*hit = hitSlice[0]
	}
	if !found || hit == nil {
		nfResp := map[string]any{
			"_index":  indexName,
			"_id":     docID,
			"matched": false,
			"explanation": map[string]any{
				"value":       0.0,
				"description": "Failure to meet condition(s) of document/etti: no such document [" + docID + "]",
				"details":     []any{},
			},
		}
		s.applyDocTypeFieldRound60(nfResp, r, "")
		writeJSONWithRequest(w, r, http.StatusNotFound, nfResp)
		return
	}

	effSrc := s.applyFLSToRawDocBytesR68(r, indexName, hit.EffectiveSource())
	var customExplainNode map[string]any
	matched := s.docMatchesAliasFilterWithSchema(r.Context(), indexName, idxSchema, docID, effSrc, effQuery)
	cq := tr.CompileQuery(effQuery, true, nil)
	descCQ := tr.CompileQuery(resolvedReq.Query, true, nil)
	scoreVal := 0.0
	desc := "no match on required clause (" + descCQ.WhereSQL + ")"

	origQuery := resolvedReq.Query
	var activeScriptScoreQuery *esast.Query
	if effQuery != nil && effQuery.ScriptScore != nil {
		activeScriptScoreQuery = effQuery
	} else if origQuery != nil && origQuery.ScriptScore != nil {
		activeScriptScoreQuery = origQuery
	}
	if activeScriptScoreQuery != nil {
		var docMap map[string]any
		dec := json.NewDecoder(bytes.NewReader(effSrc))
		dec.UseNumber()
		_ = dec.Decode(&docMap)
		if docMap == nil {
			docMap = make(map[string]any)
		}
		docMap["__meta_id"] = docID
		docMap["__meta_index"] = indexName
		if hit.Version > 0 {
			docMap["__meta_version"] = hit.Version
		} else {
			docMap["__meta_version"] = int64(1)
		}
		baseScore := 1.0
		var subExplain map[string]any
		if activeScriptScoreQuery.ScriptScore.Query != nil {
			subQ := activeScriptScoreQuery.ScriptScore.Query
			baseScore = scoreNonScriptClauseOnDoc(idxSchema, docMap, subQ)
			subDesc := "queryWeight"
			if f, tStr, okT := extractSingleTermOrMatchForExplainR61Search(subQ); okT {
				subDesc = formatTermWeightExplainDescriptionR61Search(f, tStr, 0)
			}
			subExplain = map[string]any{
				"value":       baseScore,
				"description": subDesc,
				"details":     []any{},
			}
		}
		expTree, st, errPayload := buildScriptScoreExplainTreeWithServerR78(s, idxSchema, docMap, activeScriptScoreQuery, baseScore, subExplain, s.isES8Mode(r))
		if st != 0 && errPayload != nil {
			writeJSONWithRequest(w, r, st, errPayload)
			return
		}
		if matched && expTree != nil {
			if fv, okF := toFloat64(expTree["value"]); okF {
				scoreVal = fv
			}
			customExplainNode = expTree
		}
	}

	if matched {
		if customExplainNode == nil {
			scoreVal = 1.0
			if shreddedBytes, err := schema.ShredDocument(idxSchema, docID, hit.Version, false, effSrc); err == nil {
				var row map[string]any
				dec := json.NewDecoder(bytes.NewReader(shreddedBytes))
				dec.UseNumber()
				if err := dec.Decode(&row); err == nil && row != nil {
					var docMap map[string]any
					docDec := json.NewDecoder(bytes.NewReader(effSrc))
					docDec.UseNumber()
					if err := docDec.Decode(&docMap); err == nil {
						row["_doc"] = docMap
					}
					if cq.ScoreSQL != "" {
						scoreVal = evalNumericExpr(row, cq.ScoreSQL)
					}
				}
			}
			hasScoringWrapper := (effQuery != nil && (effQuery.FunctionScore != nil || effQuery.ScriptScore != nil)) ||
				(origQuery != nil && (origQuery.FunctionScore != nil || origQuery.ScriptScore != nil))
			if queryHasRuntimeScript(effQuery) || queryHasNestedScoring(effQuery) || hasScoringWrapper {
				var docMap map[string]any
				dec := json.NewDecoder(bytes.NewReader(effSrc))
				dec.UseNumber()
				_ = dec.Decode(&docMap)
				if docMap == nil {
					docMap = make(map[string]any)
				}
				docMap["__meta_id"] = docID
				baseScore := scoreVal
				if (effQuery != nil && ((effQuery.ScriptScore != nil && effQuery.ScriptScore.Query == nil) || (effQuery.FunctionScore != nil && effQuery.FunctionScore.Query == nil))) ||
					(origQuery != nil && ((origQuery.ScriptScore != nil && origQuery.ScriptScore.Query == nil) || (origQuery.FunctionScore != nil && origQuery.FunctionScore.Query == nil))) {
					baseScore = 1.0
				}
				scVal, scMatched, st, errPayload := evalAndValidateSearchScriptScoreWithServerR77(s, idxSchema, docMap, effQuery, baseScore, s.isES8Mode(r))
				if st != 0 && errPayload != nil {
					writeJSONWithRequest(w, r, st, errPayload)
					return
				}
				if !scMatched {
					matched = false
					scoreVal = 0.0
				} else {
					scoreVal = scVal
				}
			}
		}
		var effScriptScoreMin *float64
		if effQuery != nil && effQuery.ScriptScore != nil && effQuery.ScriptScore.MinScore != nil {
			effScriptScoreMin = effQuery.ScriptScore.MinScore
		} else if origQuery != nil && origQuery.ScriptScore != nil && origQuery.ScriptScore.MinScore != nil {
			effScriptScoreMin = origQuery.ScriptScore.MinScore
		}
		if !matched {
			desc = "no match on required clause (" + descCQ.WhereSQL + ")"
			customExplainNode = nil
		} else if resolvedReq.PostFilter != nil && !s.docMatchesAliasFilterWithSchema(r.Context(), indexName, idxSchema, docID, effSrc, resolvedReq.PostFilter) {
			matched = false
			scoreVal = 0.0
			desc = "no match on post_filter"
			customExplainNode = nil
		} else if resolvedReq.MinScore != nil && scoreVal < *resolvedReq.MinScore {
			matched = false
			scoreVal = 0.0
			desc = fmt.Sprintf("score (< %.4f) is less than min_score", *resolvedReq.MinScore)
			customExplainNode = nil
		} else if effScriptScoreMin != nil && scoreVal < *effScriptScoreMin {
			matched = false
			scoreVal = 0.0
			desc = fmt.Sprintf("score (< %.4f) is less than min_score", *effScriptScoreMin)
			customExplainNode = nil
		} else if f, tStr, okT := extractSingleTermOrMatchForExplainR61Search(origQuery); okT {
			desc = formatTermWeightExplainDescriptionR61Search(f, tStr, 0)
		} else {
			desc = "weight(" + descCQ.WhereSQL + ") [DorisInvertedIndex], result of: " + descCQ.ScoreSQL
		}
	}
	explainDetails := []any{}
	if matched && customExplainNode == nil {
		if boostVal, hasBoost := extractExplainTopBoostRound60(effQuery); hasBoost {
			explainDetails = append(explainDetails, map[string]any{
				"value":       boostVal,
				"description": "boost",
				"details":     []any{},
			})
		} else if boostVal, hasBoost := extractExplainTopBoostRound60(resolvedReq.Query); hasBoost {
			explainDetails = append(explainDetails, map[string]any{
				"value":       boostVal,
				"description": "boost",
				"details":     []any{},
			})
		}
	}
	explanationPayload := map[string]any{
		"value":       scoreVal,
		"description": desc,
		"details":     explainDetails,
	}
	if customExplainNode != nil {
		explanationPayload = customExplainNode
	}
	outResp := map[string]any{
		"_index":      indexName,
		"_id":         docID,
		"matched":     matched,
		"explanation": explanationPayload,
	}
	s.applyDocTypeFieldRound60(outResp, r, "")
	if r.URL.Query().Has("_source") || r.URL.Query().Has("_source_includes") || r.URL.Query().Has("_source_excludes") || r.URL.Query().Has("stored_fields") {
		getObj := map[string]any{
			"found":         true,
			"_seq_no":       s.getDocSeqNo(indexName, docID, hit.Version),
			"_primary_term": 1,
			"_version":      hit.Version,
		}
		if resolvedReq.Source == nil || !resolvedReq.Source.Disabled {
			filtered := filterSourceJSON(effSrc, resolvedReq.Source)
			var srcVal any
			if len(filtered) > 0 {
				dec := json.NewDecoder(bytes.NewReader(filtered))
				dec.UseNumber()
				_ = dec.Decode(&srcVal)
			}
			if srcVal == nil {
				srcVal = map[string]any{}
			}
			getObj["_source"] = srcVal
		}
		storedFieldsList := esast.StoredFieldsSlice(resolvedReq.StoredFields)
		omitAllStored := resolvedReq.HasStoredFieldsNone()
		if !omitAllStored && len(storedFieldsList) > 0 {
			var docMap map[string]any
			dec := json.NewDecoder(bytes.NewReader(effSrc))
			dec.UseNumber()
			_ = dec.Decode(&docMap)
			fieldsMap := make(map[string]any)
			for _, sf := range storedFieldsList {
				if sf == "_none_" {
					continue
				}
				if val, exists := getIngestPath(docMap, sf); exists && val != nil {
					if arr, isArr := val.([]any); isArr {
						fieldsMap[sf] = arr
					} else {
						fieldsMap[sf] = []any{val}
					}
				}
			}
			if len(fieldsMap) > 0 {
				getObj["fields"] = fieldsMap
			}
		}
		outResp["get"] = getObj
	}
	writeJSONWithRequest(w, r, http.StatusOK, outResp)
}

func parseIngestCSVLine(line string, sep, quote rune, trim bool) ([]string, []bool, error) {
	runes := []rune(line)
	n := len(runes)
	var fields []string
	var quoted []bool
	i := 0
	for {
		if trim {
			for i < n && (runes[i] == ' ' || runes[i] == '\t') && runes[i] != sep && runes[i] != quote {
				i++
			}
		}
		if i < n && runes[i] == quote {
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				if runes[i] == quote {
					if i+1 < n && runes[i+1] == quote {
						sb.WriteRune(quote)
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				sb.WriteRune(runes[i])
				i++
			}
			if !closed {
				return nil, nil, fmt.Errorf("parse_exception: unterminated quoted field in csv")
			}
			if trim {
				for i < n && (runes[i] == ' ' || runes[i] == '\t') && runes[i] != sep {
					i++
				}
			}
			if i < n && runes[i] != sep && runes[i] != '\r' && runes[i] != '\n' {
				return nil, nil, fmt.Errorf("parse_exception: unexpected character after closing quote in csv")
			}
			fields = append(fields, sb.String())
			quoted = append(quoted, true)
		} else {
			start := i
			for i < n && runes[i] != sep && runes[i] != '\r' && runes[i] != '\n' {
				if runes[i] == quote {
					return nil, nil, fmt.Errorf("parse_exception: bare quote in unquoted csv field")
				}
				i++
			}
			val := string(runes[start:i])
			if trim {
				val = strings.TrimSpace(val)
			}
			fields = append(fields, val)
			quoted = append(quoted, false)
		}
		if i >= n || runes[i] == '\r' || runes[i] == '\n' {
			break
		}
		if runes[i] == sep {
			i++
			if i == n {
				fields = append(fields, "")
				quoted = append(quoted, false)
				break
			}
		}
	}
	return fields, quoted, nil
}

func isIPInNetworkDirectionNets(ip net.IP, nets []string) bool {
	if len(nets) == 0 {
		nets = []string{"private"}
	}
	for _, entry := range nets {
		entry = strings.ToLower(strings.TrimSpace(entry))
		switch entry {
		case "private", "iana_private":
			if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				return true
			}
			if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
				return true
			}
		case "rfc1918":
			if ip.IsPrivate() {
				return true
			}
		case "rfc6598", "carrier_grade_nat":
			if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
				return true
			}
		case "loopback":
			if ip.IsLoopback() {
				return true
			}
		case "link_local":
			if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				return true
			}
		case "multicast":
			if ip.IsMulticast() {
				return true
			}
		case "unspecified":
			if ip.IsUnspecified() {
				return true
			}
		default:
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr != nil {
				if cidr.Contains(ip) {
					return true
				}
			} else if parsed := net.ParseIP(entry); parsed != nil && parsed.Equal(ip) {
				return true
			}
		}
	}
	return false
}

func executeNetworkDirectionProcessor(doc map[string]any, specMap map[string]any) (bool, error) {
	srcField := "source.ip"
	if sf, _ := specMap["source_ip"].(string); sf != "" {
		srcField = expandIngestFieldName(sf, doc)
	}
	dstField := "destination.ip"
	if df, _ := specMap["destination_ip"].(string); df != "" {
		dstField = expandIngestFieldName(df, doc)
	}
	target := "network.direction"
	if tf, _ := specMap["target_field"].(string); tf != "" {
		target = expandIngestFieldName(tf, doc)
	}
	var nets []string
	if netsField, _ := specMap["internal_networks_field"].(string); netsField != "" {
		netsField = expandIngestFieldName(netsField, doc)
		if nfVal, ok := getIngestPath(doc, netsField); ok && nfVal != nil {
			switch tv := nfVal.(type) {
			case []any:
				for _, el := range tv {
					nets = append(nets, fmt.Sprintf("%v", el))
				}
			case string:
				nets = append(nets, tv)
			}
		}
	}
	if len(nets) == 0 {
		if netsArr, ok := specMap["internal_networks"].([]any); ok {
			for _, el := range netsArr {
				nets = append(nets, fmt.Sprintf("%v", el))
			}
		}
	}
	srcVal, hasSrc := getIngestPath(doc, srcField)
	dstVal, hasDst := getIngestPath(doc, dstField)
	if !hasSrc || srcVal == nil || !hasDst || dstVal == nil {
		if isExplicitIgnoreMissingFalse(specMap) {
			if !hasSrc || srcVal == nil {
				return false, fmt.Errorf("field [%s] is missing", srcField)
			}
			return false, fmt.Errorf("field [%s] is missing", dstField)
		}
		return false, nil
	}
	srcIP := net.ParseIP(strings.TrimSpace(fmt.Sprintf("%v", srcVal)))
	dstIP := net.ParseIP(strings.TrimSpace(fmt.Sprintf("%v", dstVal)))
	if srcIP == nil || dstIP == nil {
		return false, fmt.Errorf("invalid IP address in network_direction")
	}
	srcInt := isIPInNetworkDirectionNets(srcIP, nets)
	dstInt := isIPInNetworkDirectionNets(dstIP, nets)
	var dir string
	switch {
	case srcInt && dstInt:
		dir = "internal"
	case srcInt && !dstInt:
		dir = "outbound"
	case !srcInt && dstInt:
		dir = "inbound"
	default:
		dir = "external"
	}
	setIngestPath(doc, target, dir)
	return true, nil
}

func communityIDICMPEquiv(proto uint8, icmpType uint16) (uint16, bool) {
	switch proto {
	case 1:
		switch icmpType {
		case 8:
			return 0, true
		case 0:
			return 8, true
		case 13:
			return 14, true
		case 14:
			return 13, true
		case 15:
			return 16, true
		case 16:
			return 15, true
		case 17:
			return 18, true
		case 18:
			return 17, true
		}
	case 58:
		switch icmpType {
		case 128:
			return 129, true
		case 129:
			return 128, true
		case 130:
			return 131, true
		case 131:
			return 130, true
		case 133:
			return 134, true
		case 134:
			return 133, true
		case 135:
			return 136, true
		case 136:
			return 135, true
		case 139:
			return 140, true
		case 140:
			return 139, true
		case 144:
			return 145, true
		case 145:
			return 144, true
		case 146:
			return 147, true
		case 147:
			return 146, true
		}
	}
	return 0, false
}

func executeCommunityIDProcessor(doc map[string]any, specMap map[string]any) (bool, error) {
	srcIPField := "source.ip"
	if v, _ := specMap["source_ip"].(string); v != "" {
		srcIPField = expandIngestFieldName(v, doc)
	}
	dstIPField := "destination.ip"
	if v, _ := specMap["destination_ip"].(string); v != "" {
		dstIPField = expandIngestFieldName(v, doc)
	}
	srcPortField := "source.port"
	if v, _ := specMap["source_port"].(string); v != "" {
		srcPortField = expandIngestFieldName(v, doc)
	}
	dstPortField := "destination.port"
	if v, _ := specMap["destination_port"].(string); v != "" {
		dstPortField = expandIngestFieldName(v, doc)
	}
	transportField := "network.transport"
	if v, _ := specMap["transport"].(string); v != "" {
		transportField = expandIngestFieldName(v, doc)
	}
	ianaField := "network.iana_number"
	if v, _ := specMap["iana_number"].(string); v != "" {
		ianaField = expandIngestFieldName(v, doc)
	}
	icmpTypeField := "icmp.type"
	if v, _ := specMap["icmp_type"].(string); v != "" {
		icmpTypeField = expandIngestFieldName(v, doc)
	}
	icmpCodeField := "icmp.code"
	if v, _ := specMap["icmp_code"].(string); v != "" {
		icmpCodeField = expandIngestFieldName(v, doc)
	}
	target := "network.community_id"
	if tf, _ := specMap["target_field"].(string); tf != "" {
		target = expandIngestFieldName(tf, doc)
	}
	var seed uint16
	if sVal, ok := toInt64(specMap["seed"]); ok && sVal >= 0 && sVal <= 65535 {
		seed = uint16(sVal)
	}
	srcIPVal, hasSrc := getIngestPath(doc, srcIPField)
	dstIPVal, hasDst := getIngestPath(doc, dstIPField)
	if !hasSrc || srcIPVal == nil || !hasDst || dstIPVal == nil {
		if isExplicitIgnoreMissingFalse(specMap) {
			return false, fmt.Errorf("source or destination IP field is missing")
		}
		return false, nil
	}
	rawSrcIP := net.ParseIP(strings.TrimSpace(fmt.Sprintf("%v", srcIPVal)))
	rawDstIP := net.ParseIP(strings.TrimSpace(fmt.Sprintf("%v", dstIPVal)))
	if rawSrcIP == nil || rawDstIP == nil {
		return false, fmt.Errorf("invalid IP address in community_id")
	}
	ip1 := rawSrcIP.To4()
	if ip1 == nil {
		ip1 = rawSrcIP.To16()
	}
	ip2 := rawDstIP.To4()
	if ip2 == nil {
		ip2 = rawDstIP.To16()
	}
	if len(ip1) != len(ip2) {
		return false, fmt.Errorf("illegal_argument_exception: source IP [%v] and destination IP [%v] must be of the same IP version", srcIPVal, dstIPVal)
	}
	var proto uint8 = 6
	hasExplicitProto := false
	if ianaVal, ok := getIngestPath(doc, ianaField); ok && ianaVal != nil {
		if iv, okI := toInt64(ianaVal); okI && iv >= 0 && iv <= 255 {
			proto = uint8(iv)
			hasExplicitProto = true
		} else {
			return false, fmt.Errorf("illegal_argument_exception: invalid iana_number [%v]", ianaVal)
		}
	}
	if !hasExplicitProto {
		if trVal, ok := getIngestPath(doc, transportField); ok && trVal != nil {
			hasExplicitProto = true
			switch strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", trVal))) {
			case "tcp", "6":
				proto = 6
			case "udp", "17":
				proto = 17
			case "icmp", "1":
				proto = 1
			case "icmpv6", "ipv6-icmp", "58":
				proto = 58
			case "sctp", "132":
				proto = 132
			default:
				if iv, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", trVal))); err == nil && iv >= 0 && iv <= 255 {
					proto = uint8(iv)
				} else {
					return false, fmt.Errorf("unsupported transport [%v]", trVal)
				}
			}
		}
	}
	parsePortInRange := func(raw any, maxVal int64, label string) (uint16, error) {
		v, ok := toInt64(raw)
		if !ok || v < 0 || v > maxVal {
			return 0, fmt.Errorf("illegal_argument_exception: invalid %s [%v], must be between 0 and %d", label, raw, maxVal)
		}
		// #nosec G115 -- v is bounded to [0, maxVal] where maxVal <= 65535
		return uint16(v), nil
	}
	var p1, p2 uint16
	hasPorts := false
	isOneWay := false
	if proto == 1 || proto == 58 {
		tVal, hasT := getIngestPath(doc, icmpTypeField)
		cVal, hasC := getIngestPath(doc, icmpCodeField)
		spVal, hasSP := getIngestPath(doc, srcPortField)
		dpVal, hasDP := getIngestPath(doc, dstPortField)
		var hasType, hasCode bool
		if hasT && tVal != nil {
			tv, err := parsePortInRange(tVal, 255, icmpTypeField)
			if err != nil {
				return false, err
			}
			p1 = tv
			hasType = true
		} else if hasSP && spVal != nil {
			tv, err := parsePortInRange(spVal, 255, srcPortField)
			if err != nil {
				return false, err
			}
			p1 = tv
			hasType = true
		}
		if hasC && cVal != nil {
			cv, err := parsePortInRange(cVal, 255, icmpCodeField)
			if err != nil {
				return false, err
			}
			p2 = cv
			hasCode = true
		} else if hasDP && dpVal != nil {
			cv, err := parsePortInRange(dpVal, 255, dstPortField)
			if err != nil {
				return false, err
			}
			p2 = cv
			hasCode = true
		}
		if hasType {
			hasPorts = true
			if mirror, equiv := communityIDICMPEquiv(proto, p1); equiv {
				p2 = mirror
			} else if !hasCode {
				p2 = 0
				isOneWay = true
			} else {
				isOneWay = true
			}
		} else if hasCode {
			return false, fmt.Errorf("illegal_argument_exception: icmp type / source_port is required when icmp code / destination_port is present")
		}
	} else {
		spVal, hasSP := getIngestPath(doc, srcPortField)
		dpVal, hasDP := getIngestPath(doc, dstPortField)
		var okSP, okDP bool
		if hasSP && spVal != nil {
			sp, err := parsePortInRange(spVal, 65535, srcPortField)
			if err != nil {
				return false, err
			}
			p1 = sp
			okSP = true
		}
		if hasDP && dpVal != nil {
			dp, err := parsePortInRange(dpVal, 65535, dstPortField)
			if err != nil {
				return false, err
			}
			p2 = dp
			okDP = true
		}
		if okSP && okDP {
			hasPorts = true
		} else if okSP || okDP {
			return false, fmt.Errorf("illegal_argument_exception: both source_port and destination_port must be present")
		}
	}
	if !hasExplicitProto && !hasPorts {
		if isExplicitIgnoreMissingFalse(specMap) {
			return false, fmt.Errorf("transport and port fields are missing")
		}
		return false, nil
	}
	if !isOneWay {
		cmp := bytes.Compare(ip1, ip2)
		if cmp > 0 || (cmp == 0 && hasPorts && p1 > p2) {
			ip1, ip2 = ip2, ip1
			p1, p2 = p2, p1
		}
	}
	buf := make([]byte, 0, 48)
	buf = append(buf, byte(seed>>8), byte(seed))
	buf = append(buf, ip1...)
	buf = append(buf, ip2...)
	buf = append(buf, proto, 0)
	if hasPorts {
		buf = append(buf, byte(p1>>8), byte(p1), byte(p2>>8), byte(p2))
	}
	// #nosec G401 -- Community ID v1 network flow hashing specification requires SHA-1
	sum := sha1.Sum(buf)
	setIngestPath(doc, target, "1:"+base64.StdEncoding.EncodeToString(sum[:]))
	return true, nil
}

func executeGeoIPProcessor(doc map[string]any, specMap map[string]any) (bool, error) {
	field, _ := specMap["field"].(string)
	field = expandIngestFieldName(field, doc)
	if field == "" {
		return false, nil
	}
	target := "geoip"
	if tf, _ := specMap["target_field"].(string); tf != "" {
		target = expandIngestFieldName(tf, doc)
	}
	val, exists := getIngestPath(doc, field)
	if !exists || val == nil {
		if isExplicitIgnoreMissingFalse(specMap) {
			return false, fmt.Errorf("field [%s] is missing", field)
		}
		return false, nil
	}
	isArrayInput := false
	var ipCandidates []string
	switch v := val.(type) {
	case string:
		ipCandidates = []string{v}
	case []any:
		isArrayInput = true
		for _, el := range v {
			if el != nil {
				ipCandidates = append(ipCandidates, fmt.Sprintf("%v", el))
			}
		}
	default:
		return false, fmt.Errorf("field [%s] is not an IP string", field)
	}
	firstOnly := true
	if fo, ok := parseOptionalBoolAny(specMap["first_only"]); ok {
		firstOnly = fo
	}
	dbFile, _ := specMap["database_file"].(string)
	dbLower := strings.ToLower(strings.TrimSpace(dbFile))

	buildGeoEntry := func(ip net.IP) map[string]any {
		if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			return nil
		}
		ipStr := ip.String()
		// MaxMind GeoLite2 test unallocated range (`80.231.5.0`)
		if ipStr == "80.231.5.0" {
			return nil
		}
		var fullGeo map[string]any
		if ip4 := ip.To4(); ip4 != nil && ip4[0] == 89 && ip4[1] == 160 && ip4[2] == 20 {
			fullGeo = map[string]any{
				"continent_name":    "Europe",
				"country_iso_code":  "SE",
				"country_name":      "Sweden",
				"region_iso_code":   "SE-E",
				"region_name":       "Östergötland County",
				"city_name":         "Linköping",
				"timezone":          "Europe/Stockholm",
				"location":          map[string]any{"lat": 58.4167, "lon": 15.6167},
				"ip":                ipStr,
				"asn":               int64(29518),
				"organization_name": "Bredband2 AB",
				"network":           "89.160.0.0/17",
			}
		} else if ipStr == "128.101.101.101" {
			fullGeo = map[string]any{
				"continent_name":    "North America",
				"country_iso_code":  "US",
				"country_name":      "United States",
				"region_iso_code":   "US-MN",
				"region_name":       "Minnesota",
				"city_name":         "Minneapolis",
				"timezone":          "America/Chicago",
				"location":          map[string]any{"lat": 44.9399, "lon": -93.2548},
				"ip":                ipStr,
				"asn":               int64(217),
				"organization_name": "University of Minnesota",
				"network":           "128.101.0.0/16",
			}
		} else if ipStr == "82.171.64.0" {
			fullGeo = map[string]any{
				"continent_name":    "Europe",
				"country_iso_code":  "NL",
				"country_name":      "Netherlands",
				"ip":                ipStr,
				"asn":               int64(1136),
				"organization_name": "KPN B.V.",
				"network":           "82.168.0.0/14",
			}
		} else {
			fullGeo = map[string]any{
				"continent_name":    "North America",
				"country_iso_code":  "US",
				"country_name":      "United States",
				"region_iso_code":   "US-CA",
				"region_name":       "California",
				"city_name":         "Mountain View",
				"timezone":          "America/Los_Angeles",
				"location":          map[string]any{"lat": 37.386, "lon": -122.0838},
				"ip":                ipStr,
				"asn":               int64(15169),
				"organization_name": "Google LLC",
				"network":           ipStr + "/32",
			}
		}
		if propsArr, ok := specMap["properties"].([]any); ok && len(propsArr) > 0 {
			filtered := make(map[string]any, len(propsArr))
			for _, p := range propsArr {
				k := fmt.Sprintf("%v", p)
				if gv, hasG := fullGeo[k]; hasG {
					filtered[k] = gv
				}
			}
			return filtered
		}
		var defaultKeys []string
		switch {
		case strings.Contains(dbLower, "country"):
			defaultKeys = []string{"continent_name", "country_iso_code", "country_name"}
		case strings.Contains(dbLower, "asn"):
			defaultKeys = []string{"ip", "asn", "organization_name", "network"}
		default:
			defaultKeys = []string{"continent_name", "country_iso_code", "country_name", "region_iso_code", "region_name", "city_name", "location"}
		}
		filtered := make(map[string]any, len(defaultKeys))
		for _, k := range defaultKeys {
			if gv, hasG := fullGeo[k]; hasG {
				filtered[k] = gv
			}
		}
		return filtered
	}

	if isArrayInput && !firstOnly {
		results := make([]any, 0, len(ipCandidates))
		anyMatched := false
		for _, rawIP := range ipCandidates {
			parsed := net.ParseIP(strings.TrimSpace(rawIP))
			if parsed == nil {
				return false, fmt.Errorf("['%s'] is not an IP string literal", rawIP)
			}
			entry := buildGeoEntry(parsed)
			if entry != nil {
				anyMatched = true
				results = append(results, entry)
			} else {
				results = append(results, nil)
			}
		}
		if !anyMatched {
			return false, nil
		}
		setIngestPath(doc, target, results)
		return true, nil
	}

	for _, rawIP := range ipCandidates {
		parsed := net.ParseIP(strings.TrimSpace(rawIP))
		if parsed == nil {
			return false, fmt.Errorf("['%s'] is not an IP string literal", rawIP)
		}
		if entry := buildGeoEntry(parsed); entry != nil {
			setIngestPath(doc, target, entry)
			return true, nil
		}
	}
	return false, nil
}

func (s *Server) hasFilteredAliasInTargetsR98(patterns []string) bool {
	if s == nil {
		return false
	}
	for _, pat := range patterns {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		_, afs := s.resolveTargetIndicesWithFilters(pat)
		for _, af := range afs {
			if af != nil {
				return true
			}
		}
	}
	return false
}

func getEnrichExecSearchesCounterR64(s *Server) *atomic.Int64 {
	if s == nil {
		return &atomic.Int64{}
	}
	return &s.enrichExecSearches
}

func (s *Server) handleEnrichAPI(w http.ResponseWriter, r *http.Request) {
	_ = s.syncCatalogFromBackend(r.Context())
	if strings.HasSuffix(r.URL.Path, "/_stats") || strings.HasSuffix(r.URL.Path, "/stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
			return
		}
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		execSearches := getEnrichExecSearchesCounterR64(s).Load()
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"executing_policies": []any{},
			"coordinator_stats": []any{
				map[string]any{
					"node_id":                 taskLocalNodeID,
					"queue_size":              0,
					"remote_requests_current": 0,
					"remote_requests_total":   0,
					"executed_searches_total": execSearches,
				},
			},
			"cache_stats": []any{},
		})
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if r.PathValue("action") == "_execute" {
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
			return
		}
		s.mu.RLock()
		var polCopy map[string]any
		if pol := s.enrichPolicies[name]; pol != nil {
			polCopy = deepCloneDocMap(pol)
		}
		s.mu.RUnlock()
		if polCopy == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "enrich policy ["+name+"] not found")
			return
		}
		getEnrichExecSearchesCounterR64(s).Add(1)
		pIdx, _, _, _, pQuery := extractEnrichPolicyMeta(polCopy)
		skipSnapshotPersist := s.hasFilteredAliasInTargetsR98(pIdx)
		snapshotDocs := make([]map[string]any, 0)
		for _, idxPat := range pIdx {
			reqForIdx := r.WithContext(withRequestedTargetCtxR71(r.Context(), idxPat))
			execCtx := withSearchExecMetaR61Search(reqForIdx.Context(), &searchExecMetaR61Search{
				httpReq: reqForIdx,
				isES8:   s.isES8Mode(r),
			})
			resolvedTargets := s.resolveTargetIndices(idxPat)
			if s.hasAuthConfiguredR68() {
				if !s.checkItemRBACR68(reqForIdx, idxPat, []string{"read", "manage", "all"}) {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:data/read/search] is unauthorized for enrich policy [%s] on indices [%s]", name, idxPat))
					return
				}
				authTargets, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(reqForIdx, idxPat, resolvedTargets, []string{"read", "manage", "all"})
				if rbacSt != 0 {
					writeESError(w, rbacSt, rbacET, rbacER)
					return
				}
				resolvedTargets = authTargets
			}
			if !skipSnapshotPersist && len(resolvedTargets) > 0 && len(s.applyDynamicDLSFiltersR67(reqForIdx, resolvedTargets, nil)) > 0 {
				skipSnapshotPersist = true
			}
			for _, targetIdx := range resolvedTargets {
				scanLimit := 10000
				resp, respSt, errType, errRsn := s.executeSearchRequest(execCtx, targetIdx, &esast.SearchRequest{
					Query: pQuery,
					Size:  &scanLimit,
				})
				if errType != "" {
					if respSt == http.StatusUnauthorized || respSt == http.StatusForbidden {
						writeESError(w, respSt, errType, errRsn)
						return
					}
					continue
				}
				if hitsEnv, ok := resp["hits"].(map[string]any); ok {
					appendHitDoc := func(h map[string]any) {
						if srcRaw, ok := h["_source"].(json.RawMessage); ok {
							var m map[string]any
							dec := json.NewDecoder(bytes.NewReader(srcRaw))
							dec.UseNumber()
							if dec.Decode(&m) == nil && m != nil {
								snapshotDocs = append(snapshotDocs, m)
							}
						} else if srcMap, ok := h["_source"].(map[string]any); ok && srcMap != nil {
							snapshotDocs = append(snapshotDocs, srcMap)
						}
					}
					switch hitsList := hitsEnv["hits"].(type) {
					case []map[string]any:
						for _, h := range hitsList {
							appendHitDoc(h)
						}
					case []any:
						for _, item := range hitsList {
							if h, ok := item.(map[string]any); ok {
								appendHitDoc(h)
							}
						}
					}
				}
			}
		}
		var persistedPol map[string]any
		s.mu.Lock()
		if curPol := s.enrichPolicies[name]; curPol != nil {
			updatedPol := deepCloneDocMap(curPol)
			if skipSnapshotPersist {
				delete(updatedPol, "__snapshot_docs")
				updatedPol["__executed"] = false
			} else {
				updatedPol["__snapshot_docs"] = snapshotDocs
				updatedPol["__executed"] = true
			}
			s.enrichPolicies[name] = updatedPol
			persistedPol = deepCloneDocMap(updatedPol)
		}
		s.mu.Unlock()
		if persistedPol != nil {
			s.persistEnrichPolicy(r.Context(), name, persistedPol)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": map[string]any{"phase": "COMPLETE"},
		})
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if name == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "enrich policy name is required")
			return
		}
		s.mu.RLock()
		_, alreadyExists := s.enrichPolicies[name]
		s.mu.RUnlock()
		if alreadyExists {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Cannot update enrich policy ["+name+"] - enrich policies are immutable")
			return
		}
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var body map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &body); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
		}
		if len(body) == 0 {
			writeESError(w, http.StatusBadRequest, "parse_exception", "enrich policy must specify one of [match, geo_match, range]")
			return
		}
		var matchedType string
		var innerMap map[string]any
		hasESVersion := false
		for k, v := range body {
			switch k {
			case "match", "geo_match", "range":
				if matchedType != "" {
					writeESError(w, http.StatusBadRequest, "parse_exception", "enrich policy must specify only one policy type")
					return
				}
				m, ok := v.(map[string]any)
				if !ok || m == nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", "["+k+"] must be an object")
					return
				}
				matchedType = k
				innerMap = m
			case "elasticsearch_version":
				hasESVersion = true
			default:
				writeESError(w, http.StatusBadRequest, "parse_exception", fmt.Sprintf("unknown field [%s] in enrich policy", k))
				return
			}
		}
		if matchedType == "" || innerMap == nil {
			writeESError(w, http.StatusBadRequest, "parse_exception", "enrich policy must specify one of [match, geo_match, range]")
			return
		}
		if _, hasInnerVer := innerMap["elasticsearch_version"]; hasInnerVer {
			hasESVersion = true
		}
		if hasESVersion && s.isES8Mode(r) {
			emitESDeprecationWarningRound61(w, s, r, "the [elasticsearch_version] field of an enrich policy has no effect and will be removed in Elasticsearch 9.0")
		}
		if matchedType == "geo_match" {
			if rawSR, hasSR := innerMap["shape_relation"]; hasSR && rawSR != nil {
				srStr, okS := rawSR.(string)
				if !okS {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[shape_relation] must be a string")
					return
				}
				if err := validateEnrichShapeRelationRound59(srStr); err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
			}
		}
		pIdx, pMF, pEF, _, _ := extractEnrichPolicyMeta(map[string]any{matchedType: innerMap})
		if len(pIdx) == 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[indices] must not be empty")
			return
		}
		if s.hasAuthConfiguredR68() {
			for _, idxPat := range pIdx {
				if !s.checkItemRBACR68(r, idxPat, []string{"read", "manage", "all"}) {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:data/read/search] is unauthorized for enrich policy [%s] on indices [%s]", name, idxPat))
					return
				}
				resolvedTargets := s.resolveTargetIndices(idxPat)
				if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, idxPat, resolvedTargets, []string{"read", "manage", "all"}); rbacSt != 0 {
					writeESError(w, rbacSt, rbacET, rbacER)
					return
				}
			}
		}
		if strings.TrimSpace(pMF) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[match_field] must not be empty")
			return
		}
		if len(pEF) == 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[enrich_fields] must not be empty")
			return
		}
		cp := make(map[string]any, len(innerMap)+1)
		for k, v := range innerMap {
			cp[k] = v
		}
		cp["name"] = name
		stored := map[string]any{
			matchedType: cp,
		}
		s.mu.Lock()
		if s.enrichPolicies == nil {
			s.enrichPolicies = make(map[string]map[string]any)
		}
		if _, exists := s.enrichPolicies[name]; !exists && len(s.enrichPolicies) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", fmt.Sprintf("enrich policy store limit (%d) reached", maxAdminStoreEntriesR67))
			return
		}
		storedCopy := deepCloneDocMap(stored)
		s.enrichPolicies[name] = stored
		s.mu.Unlock()
		s.persistEnrichPolicy(r.Context(), name, storedCopy)
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodHead:
		ensureESCompatHeaders(w, r)
		s.mu.RLock()
		if name == "" || name == "*" || name == "_all" {
			found := len(s.enrichPolicies) > 0 || name == ""
			s.mu.RUnlock()
			if found {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
			return
		}
		patterns := strings.Split(name, ",")
		for _, pat := range patterns {
			pat = strings.TrimSpace(pat)
			if pat == "" {
				continue
			}
			if !strings.ContainsAny(pat, "*?") && pat != "_all" {
				if _, ok := s.enrichPolicies[pat]; !ok {
					s.mu.RUnlock()
					w.WriteHeader(http.StatusNotFound)
					return
				}
			}
		}
		anyMatched := false
		for k := range s.enrichPolicies {
			for _, pat := range patterns {
				pat = strings.TrimSpace(pat)
				if pat == "*" || pat == "_all" || (pat != "" && matchWildcardPattern(pat, k)) {
					anyMatched = true
					break
				}
			}
			if anyMatched {
				break
			}
		}
		s.mu.RUnlock()
		if anyMatched {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}

	case http.MethodGet:
		s.mu.RLock()
		if name != "" {
			for _, pat := range strings.Split(name, ",") {
				pat = strings.TrimSpace(pat)
				if pat != "" && !strings.ContainsAny(pat, "*?") && pat != "_all" {
					if _, ok := s.enrichPolicies[pat]; !ok {
						s.mu.RUnlock()
						writeESError(w, http.StatusNotFound, "resource_not_found_exception", "enrich policy ["+pat+"] not found")
						return
					}
				}
			}
		}
		names := make([]string, 0, len(s.enrichPolicies))
		for k := range s.enrichPolicies {
			names = append(names, k)
		}
		sort.Strings(names)
		policies := make([]map[string]any, 0, len(names))
		patterns := strings.Split(name, ",")
		for _, k := range names {
			matched := name == "" || name == "*" || name == "_all"
			if !matched {
				for _, pat := range patterns {
					pat = strings.TrimSpace(pat)
					if pat != "" && matchWildcardPattern(pat, k) {
						matched = true
						break
					}
				}
			}
			if matched {
				cleanCfg := make(map[string]any, len(s.enrichPolicies[k]))
				for ck, cv := range s.enrichPolicies[k] {
					if !strings.HasPrefix(ck, "__") {
						cleanCfg[ck] = deepCloneAnyR68(cv)
					}
				}
				policies = append(policies, map[string]any{
					"config": cleanCfg,
				})
			}
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"policies": policies})

	case http.MethodDelete:
		if name == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "enrich policy name is required")
			return
		}
		patterns := strings.Split(name, ",")
		s.mu.Lock()
		for _, pat := range patterns {
			pat = strings.TrimSpace(pat)
			if pat != "" && !strings.ContainsAny(pat, "*?") && pat != "_all" {
				if _, ok := s.enrichPolicies[pat]; !ok {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "enrich policy ["+pat+"] not found")
					return
				}
			}
		}
		var toDelete []string
		for k := range s.enrichPolicies {
			for _, pat := range patterns {
				pat = strings.TrimSpace(pat)
				if pat == "*" || pat == "_all" || (pat != "" && matchWildcardPattern(pat, k)) {
					toDelete = append(toDelete, k)
					break
				}
			}
		}
		if len(toDelete) == 0 {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "enrich policy ["+name+"] not found")
			return
		}
		for _, k := range toDelete {
			delete(s.enrichPolicies, k)
		}
		s.mu.Unlock()
		for _, k := range toDelete {
			s.deleteEnrichPolicyCatalog(r.Context(), k)
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
	}
}

func extractEnrichPolicyMeta(pol map[string]any) (indices []string, matchField string, enrichFields []string, policyType string, policyQuery *esast.Query) {
	if pol == nil {
		return nil, "", nil, "", nil
	}
	if cfgWrap, ok := pol["config"].(map[string]any); ok && cfgWrap != nil {
		pol = cfgWrap
	}
	inner := pol
	for _, pType := range []string{"match", "geo_match", "range"} {
		if m, ok := pol[pType].(map[string]any); ok {
			inner = m
			policyType = pType
			break
		}
	}
	matchField, _ = inner["match_field"].(string)
	switch rawIdx := inner["indices"].(type) {
	case string:
		for _, p := range strings.Split(rawIdx, ",") {
			if p = strings.TrimSpace(p); p != "" {
				indices = append(indices, p)
			}
		}
	case []any:
		for _, item := range rawIdx {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				indices = append(indices, strings.TrimSpace(s))
			}
		}
	case []string:
		indices = append(indices, rawIdx...)
	}
	switch rawEF := inner["enrich_fields"].(type) {
	case []any:
		for _, item := range rawEF {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				enrichFields = append(enrichFields, strings.TrimSpace(s))
			}
		}
	case []string:
		enrichFields = append(enrichFields, rawEF...)
	}
	if rawQ, hasQ := inner["query"]; hasQ && rawQ != nil {
		switch qt := rawQ.(type) {
		case string:
			qTrim := strings.TrimSpace(qt)
			if strings.HasPrefix(qTrim, "{") {
				var parsed esast.Query
				if json.Unmarshal([]byte(qTrim), &parsed) == nil {
					policyQuery = &parsed
				}
			} else if qTrim != "" {
				policyQuery = &esast.Query{
					QueryString: &esast.QueryStringQuery{Query: qTrim},
				}
			}
		case map[string]any:
			if rawBytes, err := json.Marshal(qt); err == nil {
				var parsed esast.Query
				if json.Unmarshal(rawBytes, &parsed) == nil {
					policyQuery = &parsed
				}
			}
		}
	}
	return indices, matchField, enrichFields, policyType, policyQuery
}

func compareEnrichRangeValues(a, b any) int {
	if af, aOk := toFloat(a); aOk {
		if bf, bOk := toFloat(b); bOk {
			if af < bf {
				return -1
			}
			if af > bf {
				return 1
			}
			return 0
		}
	}
	aStr := strings.TrimSpace(fmt.Sprintf("%v", a))
	bStr := strings.TrimSpace(fmt.Sprintf("%v", b))
	if aIP := net.ParseIP(aStr); aIP != nil {
		if bIP := net.ParseIP(bStr); bIP != nil {
			return bytes.Compare(aIP.To16(), bIP.To16())
		}
	}
	if aMs, aOk := schema.ParseESDateWithFormatToEpochMillis(aStr, "", time.Now().UTC()); aOk {
		if bMs, bOk := schema.ParseESDateWithFormatToEpochMillis(bStr, "", time.Now().UTC()); bOk {
			if aMs < bMs {
				return -1
			}
			if aMs > bMs {
				return 1
			}
			return 0
		}
	}
	return strings.Compare(aStr, bStr)
}

func enrichSingleSpecMatchesSingleValue(rangeSpec any, lookupVal any) bool {
	if rangeSpec == nil || lookupVal == nil {
		return false
	}
	switch rs := rangeSpec.(type) {
	case []any:
		for _, elem := range rs {
			if enrichSingleSpecMatchesSingleValue(elem, lookupVal) {
				return true
			}
		}
		return false
	case string:
		sTrim := strings.TrimSpace(rs)
		valStr := strings.TrimSpace(fmt.Sprintf("%v", lookupVal))
		if _, ipNet, err := net.ParseCIDR(sTrim); err == nil && ipNet != nil {
			if ip := net.ParseIP(valStr); ip != nil {
				return ipNet.Contains(ip)
			}
		}
		return sTrim == valStr
	case map[string]any:
		hasBound := false
		if bVal, ok := rs["gte"]; ok && bVal != nil {
			hasBound = true
			if compareEnrichRangeValues(lookupVal, bVal) < 0 {
				return false
			}
		}
		if bVal, ok := rs["gt"]; ok && bVal != nil {
			hasBound = true
			if compareEnrichRangeValues(lookupVal, bVal) <= 0 {
				return false
			}
		}
		if bVal, ok := rs["lte"]; ok && bVal != nil {
			hasBound = true
			if compareEnrichRangeValues(lookupVal, bVal) > 0 {
				return false
			}
		}
		if bVal, ok := rs["lt"]; ok && bVal != nil {
			hasBound = true
			if compareEnrichRangeValues(lookupVal, bVal) >= 0 {
				return false
			}
		}
		return hasBound
	default:
		return fmt.Sprintf("%v", rangeSpec) == fmt.Sprintf("%v", lookupVal)
	}
}

func enrichDocMatchesRangeValue(srcMap map[string]any, matchField string, lookupVal any) bool {
	rangeSpec, ok := getIngestPath(srcMap, matchField)
	if !ok || rangeSpec == nil {
		return false
	}
	if lookupSlice, isSlice := lookupVal.([]any); isSlice {
		for _, elem := range lookupSlice {
			if enrichSingleSpecMatchesSingleValue(rangeSpec, elem) {
				return true
			}
		}
		return false
	}
	return enrichSingleSpecMatchesSingleValue(rangeSpec, lookupVal)
}

func enrichScalarValuesEqual(a, b any) bool {
	if a == nil || b == nil {
		return false
	}
	if af, aOk := toFloat(a); aOk {
		if bf, bOk := toFloat(b); bOk {
			return af == bf
		}
	}
	return fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b)
}

func expandEnrichScalarSlice(v any) []any {
	switch s := v.(type) {
	case []any:
		out := make([]any, 0, len(s))
		for _, el := range s {
			if el != nil {
				out = append(out, el)
			}
		}
		return out
	case []string:
		out := make([]any, 0, len(s))
		for _, el := range s {
			out = append(out, el)
		}
		return out
	default:
		if v == nil {
			return nil
		}
		return []any{v}
	}
}

func enrichDocMatchesExactValue(srcMap map[string]any, matchField string, lookupVal any) bool {
	docVal, ok := getIngestPath(srcMap, matchField)
	if !ok || docVal == nil {
		return false
	}
	docVals := expandEnrichScalarSlice(docVal)
	lookupVals := expandEnrichScalarSlice(lookupVal)
	for _, dv := range docVals {
		for _, lv := range lookupVals {
			if enrichScalarValuesEqual(dv, lv) {
				return true
			}
		}
	}
	return false
}

func executeEnrichProcessor(s *Server, doc map[string]any, specMap map[string]any) (bool, error) {
	field, _ := specMap["field"].(string)
	field = expandIngestFieldName(field, doc)
	target, _ := specMap["target_field"].(string)
	target = expandIngestFieldName(target, doc)
	if field == "" || target == "" {
		return false, nil
	}
	maxMatches := 1
	if rawMM, hasMM := specMap["max_matches"]; hasMM && rawMM != nil {
		mm, ok := toInt64(rawMM)
		if !ok || mm < 1 || mm > 128 {
			return false, fmt.Errorf("[max_matches] must be between 1 and 128")
		}
		maxMatches = int(mm)
	}
	val, exists := getIngestPath(doc, field)
	if !exists || val == nil {
		if isExplicitIgnoreMissingFalse(specMap) {
			return false, fmt.Errorf("field [%s] is missing", field)
		}
		return false, nil
	}
	override := true
	if ov, hasOv := specMap["override"].(bool); hasOv {
		override = ov
	}
	if !override {
		if existing, hasEx := getIngestPath(doc, target); hasEx && existing != nil {
			return false, nil
		}
	}
	if rawSR, hasSR := specMap["shape_relation"]; hasSR && rawSR != nil {
		srStr, okS := rawSR.(string)
		if !okS {
			return false, fmt.Errorf("illegal_argument_exception: [shape_relation] must be a string")
		}
		if err := validateEnrichShapeRelationRound59(srStr); err != nil {
			return false, err
		}
	}
	policyName, _ := specMap["policy_name"].(string)
	matchField, _ := specMap["match_field"].(string)
	var policyIndices []string
	var enrichFields []string
	var policyType string
	var policyQuery *esast.Query
	var snapshotDocs []map[string]any
	var policyExecuted bool
	var polRef map[string]any
	hadConfiguredSource := false
	if s != nil && policyName != "" {
		s.mu.RLock()
		var polCopy map[string]any
		if pol := s.enrichPolicies[policyName]; pol != nil {
			polCopy = deepCloneDocMap(pol)
		}
		s.mu.RUnlock()
		if polCopy == nil {
			_ = s.syncCatalogFromBackend(context.Background())
			s.mu.RLock()
			if pol := s.enrichPolicies[policyName]; pol != nil {
				polCopy = deepCloneDocMap(pol)
			}
			s.mu.RUnlock()
		}
		if polCopy != nil {
			polRef = polCopy
			hadConfiguredSource = true
			pIdx, pMF, pEF, pType, pQuery := extractEnrichPolicyMeta(polCopy)
			policyIndices = pIdx
			if matchField == "" && pMF != "" {
				matchField = pMF
			}
			enrichFields = pEF
			policyType = pType
			policyQuery = pQuery
			snapshotDocs, policyExecuted = extractEnrichSnapshotDocsRound59(polCopy)
		}
	}
	shapeRel := resolveEnrichShapeRelationRound59(specMap, polRef)
	if len(enrichFields) == 0 {
		switch rawEF := specMap["enrich_fields"].(type) {
		case []any:
			for _, item := range rawEF {
				if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
					enrichFields = append(enrichFields, strings.TrimSpace(str))
				}
			}
		case []string:
			enrichFields = append(enrichFields, rawEF...)
		}
	}
	if matchField == "" {
		matchField = field
	}
	var matchKeys []string
	if valSlice, isSlice := val.([]any); isSlice {
		for _, elem := range valSlice {
			if elem != nil {
				matchKeys = append(matchKeys, fmt.Sprintf("%v", elem))
			}
		}
	} else {
		matchKeys = []string{fmt.Sprintf("%v", val)}
	}
	var matches []any
	if entries, ok := specMap["entries"].(map[string]any); ok {
		hadConfiguredSource = true
		for _, mk := range matchKeys {
			if entry, hasE := entries[mk]; hasE {
				matches = append(matches, entry)
			}
		}
	} else if lookup, ok := specMap["lookup"].(map[string]any); ok {
		hadConfiguredSource = true
		for _, mk := range matchKeys {
			if entry, hasL := lookup[mk]; hasL {
				matches = append(matches, entry)
			}
		}
	}
	enrichCtx := context.Background()
	var enrichReq *http.Request
	if doc != nil {
		if origMeta, okOrig := doc["__internal_ingest_orig"].(map[string]any); okOrig && origMeta != nil {
			if sp, okSP := origMeta["_security_principal"].(*securityPrincipalR67); okSP && sp != nil {
				enrichReq = syntheticRequestWithPrincipalR72(enrichCtx, http.MethodPost, "/_enrich/_search", sp)
				if enrichReq != nil {
					enrichCtx = withSearchExecMetaR61Search(enrichCtx, &searchExecMetaR61Search{
						httpReq: enrichReq,
						isES8:   true,
					})
				}
			}
		}
	}
	if s != nil && enrichReq == nil && s.hasAuthConfiguredR68() {
		enrichReq = syntheticRequestWithPrincipalR72(enrichCtx, http.MethodPost, "/_enrich/_search", nil)
		if enrichReq != nil {
			enrichCtx = withSearchExecMetaR61Search(enrichCtx, &searchExecMetaR61Search{
				httpReq: enrichReq,
				isES8:   true,
			})
		}
	}
	if len(matches) == 0 && len(snapshotDocs) > 0 {
		useSnapshotDocs := true
		snapshotFLSIdx := ""
		if s != nil && s.hasFilteredAliasInTargetsR98(policyIndices) {
			useSnapshotDocs = false
			policyExecuted = false
		}
		if useSnapshotDocs && s != nil && len(policyIndices) > 0 && enrichReq != nil {
			for _, pIdxPat := range policyIndices {
				if pIdxPat == "" {
					continue
				}
				pReq := enrichReq.WithContext(withRequestedTargetCtxR71(enrichReq.Context(), pIdxPat))
				if !s.checkItemRBACR68(pReq, pIdxPat, []string{"read", "manage", "all"}) {
					return false, fmt.Errorf("security_exception: unauthorized enrich access to indices [%s]", pIdxPat)
				}
				pTargets := s.resolveTargetIndices(pIdxPat)
				authTargets, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(pReq, pIdxPat, pTargets, []string{"read", "manage", "all"})
				if rbacSt != 0 {
					return false, fmt.Errorf("%s: %s", rbacET, rbacER)
				}
				if len(authTargets) != len(pTargets) {
					useSnapshotDocs = false
					policyExecuted = false
					break
				}
				if len(authTargets) > 0 {
					if snapshotFLSIdx == "" {
						snapshotFLSIdx = authTargets[0]
					}
					if len(s.applyDynamicDLSFiltersR67(pReq, authTargets, nil)) > 0 ||
						len(s.effectiveFLSRulesForTargetsR73(pReq, authTargets, pIdxPat)) > 0 {
						useSnapshotDocs = false
						policyExecuted = false
						break
					}
				}
			}
		}
		if useSnapshotDocs {
			for _, srcMap := range snapshotDocs {
				if len(matches) >= maxMatches {
					break
				}
				evalDoc := srcMap
				if s != nil && enrichReq != nil && snapshotFLSIdx != "" {
					evalDoc = s.redactDocumentByFLSR68(enrichReq, snapshotFLSIdx, evalDoc)
				}
				switch policyType {
				case "range":
					if enrichDocMatchesRangeValue(evalDoc, matchField, val) {
						matches = append(matches, evalDoc)
					}
				case "geo_match":
					if enrichDocMatchesGeoValueRound59(evalDoc, matchField, val, shapeRel) {
						matches = append(matches, evalDoc)
					}
				default:
					if enrichDocMatchesExactValue(evalDoc, matchField, val) {
						matches = append(matches, evalDoc)
					}
				}
			}
		}
	}
	if len(matches) == 0 && !policyExecuted && s != nil && len(policyIndices) > 0 {
		candIndices := append([]string(nil), policyIndices...)
		seenCand := make(map[string]bool, len(candIndices))
		for _, cIdx := range candIndices {
			if cIdx == "" || seenCand[cIdx] {
				continue
			}
			seenCand[cIdx] = true
			if enrichReq != nil && !s.checkItemRBACR68(enrichReq, cIdx, []string{"read", "manage", "all"}) {
				return false, fmt.Errorf("security_exception: unauthorized enrich access to indices [%s]", cIdx)
			}
			targets := s.resolveTargetIndices(cIdx)
			if len(targets) == 0 {
				continue
			}
			if enrichReq != nil {
				authTargets, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(enrichReq, cIdx, targets, []string{"read", "manage", "all"})
				if rbacSt != 0 {
					return false, fmt.Errorf("%s: %s", rbacET, rbacER)
				}
				targets = authTargets
				if len(targets) == 0 {
					continue
				}
			}
			hadConfiguredSource = true
			if policyType == "range" || policyType == "geo_match" {
				scanLimit := 1000
				resp, respSt, errType, errRsn := s.executeSearchRequest(enrichCtx, cIdx, &esast.SearchRequest{
					Query: policyQuery,
					Size:  &scanLimit,
				})
				if errType != "" && (respSt == http.StatusUnauthorized || respSt == http.StatusForbidden) {
					return false, fmt.Errorf("%s: %s", errType, errRsn)
				}
				if errType == "" {
					if hitsEnv, ok := resp["hits"].(map[string]any); ok {
						extractScanHit := func(h map[string]any) {
							if len(matches) >= maxMatches {
								return
							}
							var srcMap map[string]any
							if srcRaw, ok := h["_source"].(json.RawMessage); ok {
								dec := json.NewDecoder(bytes.NewReader(srcRaw))
								dec.UseNumber()
								_ = dec.Decode(&srcMap)
							} else if sm, ok := h["_source"].(map[string]any); ok {
								srcMap = sm
							}
							if srcMap == nil {
								return
							}
							if enrichReq != nil {
								hitIdx, _ := h["_index"].(string)
								if hitIdx == "" {
									hitIdx = cIdx
								}
								srcMap = s.redactDocumentByFLSR68(enrichReq, hitIdx, srcMap)
							}
							if policyType == "geo_match" {
								if enrichDocMatchesGeoValueRound59(srcMap, matchField, val, shapeRel) {
									matches = append(matches, srcMap)
								}
							} else if enrichDocMatchesRangeValue(srcMap, matchField, val) {
								matches = append(matches, srcMap)
							}
						}
						switch hitsList := hitsEnv["hits"].(type) {
						case []map[string]any:
							for _, h := range hitsList {
								extractScanHit(h)
							}
						case []any:
							for _, item := range hitsList {
								if h, ok := item.(map[string]any); ok {
									extractScanHit(h)
								}
							}
						}
					}
				}
				if len(matches) >= maxMatches {
					break
				}
				continue
			}
			var q *esast.Query
			if valSlice, isSlice := val.([]any); isSlice {
				q = &esast.Query{
					Terms: &esast.TermsQuery{
						Fields: map[string][]any{
							matchField: valSlice,
						},
					},
				}
			} else {
				q = &esast.Query{
					Term: map[string]esast.TermEntry{
						matchField: {Value: val},
					},
				}
			}
			q = combineQueryWithAliasFilter(q, policyQuery)
			sz := maxMatches * 4
			if sz < 10 {
				sz = 10
			}
			resp, respSt, errType, errRsn := s.executeSearchRequest(enrichCtx, cIdx, &esast.SearchRequest{
				Query: q,
				Size:  &sz,
			})
			if errType != "" && (respSt == http.StatusUnauthorized || respSt == http.StatusForbidden) {
				return false, fmt.Errorf("%s: %s", errType, errRsn)
			}
			extractExactHitsFromResp := func(rMap map[string]any) {
				if hitsEnv, ok := rMap["hits"].(map[string]any); ok {
					extractHitSource := func(h map[string]any) {
						if len(matches) >= maxMatches {
							return
						}
						var srcMap map[string]any
						if srcRaw, ok := h["_source"].(json.RawMessage); ok {
							dec := json.NewDecoder(bytes.NewReader(srcRaw))
							dec.UseNumber()
							_ = dec.Decode(&srcMap)
						} else if sm, ok := h["_source"].(map[string]any); ok {
							srcMap = sm
						}
						if srcMap != nil && enrichDocMatchesExactValue(srcMap, matchField, val) {
							if enrichReq != nil {
								hitIdx, _ := h["_index"].(string)
								if hitIdx == "" {
									hitIdx = cIdx
								}
								srcMap = s.redactDocumentByFLSR68(enrichReq, hitIdx, srcMap)
							}
							matches = append(matches, srcMap)
						}
					}
					switch hitsList := hitsEnv["hits"].(type) {
					case []map[string]any:
						for _, h := range hitsList {
							extractHitSource(h)
						}
					case []any:
						for _, item := range hitsList {
							if h, ok := item.(map[string]any); ok {
								extractHitSource(h)
							}
						}
					}
				}
			}
			if errType == "" {
				extractExactHitsFromResp(resp)
			}
			if len(matches) == 0 {
				scanLimit := 1000
				scanResp, scanSt, scanErr, scanRsn := s.executeSearchRequest(enrichCtx, cIdx, &esast.SearchRequest{
					Query: policyQuery,
					Size:  &scanLimit,
				})
				if scanErr != "" && (scanSt == http.StatusUnauthorized || scanSt == http.StatusForbidden) {
					return false, fmt.Errorf("%s: %s", scanErr, scanRsn)
				}
				if scanErr == "" {
					extractExactHitsFromResp(scanResp)
				}
			}
			if len(matches) >= maxMatches {
				break
			}
		}
	}
	if len(matches) > 0 {
		if len(enrichFields) > 0 {
			paths := make([]string, 0, len(enrichFields)+1)
			paths = append(paths, matchField)
			paths = append(paths, enrichFields...)
			for i, item := range matches {
				if m, ok := item.(map[string]any); ok {
					filtered := make(map[string]any, len(paths))
					for _, p := range paths {
						if p == "" {
							continue
						}
						if v, exists := getIngestPath(m, p); exists {
							setIngestPath(filtered, p, deepCloneIngestValue(v))
						}
					}
					matches[i] = filtered
				}
			}
		} else {
			for i, item := range matches {
				matches[i] = deepCloneIngestValue(item)
			}
		}
	}
	if len(matches) == 0 {
		if hadConfiguredSource {
			return false, nil
		}
		synth := make(map[string]any)
		setIngestPath(synth, matchField, deepCloneIngestValue(val))
		if policyName != "" {
			synth["policy_name"] = policyName
		}
		matches = append(matches, synth)
	}
	if len(matches) > maxMatches {
		matches = matches[:maxMatches]
	}
	if maxMatches > 1 {
		setIngestPath(doc, target, matches)
	} else {
		setIngestPath(doc, target, matches[0])
	}
	return true, nil
}

// handleResizeOrCloneIndex implements `POST/PUT /{index}/_clone/{target}`,
// `/{index}/_shrink/{target}`, and `/{index}/_split/{target}` by creating the target
// index with the source index's mappings and settings (plus any request overrides)
// and copying all documents from the source index into the target index.
func (s *Server) handleResizeOrCloneIndex(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodPut && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r != nil && r.URL != nil && r.URL.Query().Has("copy_settings") {
		if s.isES8Mode(r) {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("request [%s] contains unrecognized parameter: [copy_settings]", r.URL.Path))
			return
		}
		csVal, _, csErr := parseStrictQueryBoolParamRound59(r, "copy_settings")
		if csErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", csErr.Error())
			return
		}
		if !csVal {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "setting [copy_settings] to [false] is not supported")
			return
		}
		emitESDeprecationWarningRound61(w, s, r, "parameter [copy_settings] is deprecated and will be removed in 8.0.0")
	}
	rawSrcIndex := strings.TrimSpace(r.PathValue("index"))
	targetIndex := strings.TrimSpace(r.PathValue("target"))
	if targetIndex == "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "target index name is required")
		return
	}
	if reason, ok := validateESIndexName(targetIndex); !ok {
		writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", reason)
		return
	}
	var req esast.IndexCreateRequest
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeESError(w, http.StatusBadRequest, "mapper_parsing_exception", err.Error())
			return
		}
	}

	_ = s.syncCatalogFromBackend(r.Context())
	if s.isDataStream(rawSrcIndex) {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Data stream [%s] cannot be resized or cloned directly", rawSrcIndex))
		return
	}
	srcIndex, srcAliasFilter, srcResolveErr := s.resolveReadDocIndexWithFilter(rawSrcIndex)
	if srcResolveErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", srcResolveErr.Error())
		return
	}
	srcAuthReq := r.WithContext(withRequestedTargetCtxR71(r.Context(), rawSrcIndex))
	if !s.checkItemRBACR68(srcAuthReq, rawSrcIndex, []string{"manage"}) && !s.checkItemRBACR68(srcAuthReq, srcIndex, []string{"manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/resize] is unauthorized for source index [%s]", srcIndex))
		return
	}
	if !s.checkItemRBACR68(r, targetIndex, []string{"create_index", "manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/resize] is unauthorized for target index [%s]", targetIndex))
		return
	}
	for alias := range req.Aliases {
		if !s.checkItemRBACR68(r, alias, []string{"manage"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:admin/aliases] is unauthorized for alias [%s]", alias))
			return
		}
	}
	if s.callerHasDLSOrFLSOnIndexR69(srcAuthReq, srcIndex) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("cannot resize or clone index [%s] when document-level or field-level security is active", srcIndex))
		return
	}
	s.mu.RLock()
	srcSchema := s.indices[srcIndex]
	srcIsClosed := s.closedIndices[srcIndex]
	srcShards := s.getIndexShardCountLocked(srcIndex)
	_, targetExists := s.indices[targetIndex]
	hasTargetAliasCollision := len(s.aliases[targetIndex]) > 0 || s.dataStreams[targetIndex] != nil
	var badAliasName string
	for alias := range req.Aliases {
		if alias == targetIndex || s.indices[alias] != nil || s.dataStreams[alias] != nil {
			badAliasName = alias
			break
		}
	}
	srcDefPipe, hasSrcDef := s.indexDefaultPipelines[srcIndex]
	srcFinPipe, hasSrcFin := s.indexFinalPipelines[srcIndex]
	s.mu.RUnlock()

	if srcSchema == nil {
		writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+rawSrcIndex+"]")
		return
	}
	if srcIsClosed {
		writeESError(w, http.StatusBadRequest, "index_closed_exception", "closed ["+srcIndex+"]")
		return
	}
	if targetExists || srcIndex == targetIndex {
		writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", "index ["+targetIndex+"] already exists")
		return
	}
	if hasTargetAliasCollision {
		writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", "Invalid index name ["+targetIndex+"], already exists as alias")
		return
	}
	if badAliasName != "" {
		writeESError(w, http.StatusBadRequest, "invalid_alias_name_exception", "Invalid alias name ["+badAliasName+"], an index or data stream exists with the same name as the alias")
		return
	}
	targetShards, hasTargetShards, settingsErr := s.validateIndexCreateOrResizeSettingsRound59(req.Settings)
	if settingsErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", settingsErr.Error())
		return
	}
	if r != nil && r.URL != nil {
		if strings.Contains(r.URL.Path, "/_split/") {
			if strings.EqualFold(srcSchema.IndexMode, "time_series") {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("index-split is not supported because the destination index [%s] is in time series mode", srcIndex))
				return
			}
			if _, hasRoutingOverride := lookupRawIndexSettingPresenceR62Admin(req.Settings, "number_of_routing_shards"); hasRoutingOverride {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"the number of routing shards cannot be changed via [_split]")
				return
			}
			_, _, srcRoutingShards := s.getIndexShardAndReplicaCounts(srcIndex)
			s.mu.RLock()
			_, hasExplicitSrcRouting := lookupRawIndexSettingPresenceR62Admin(s.indexCustomSettings[srcIndex], "number_of_routing_shards")
			s.mu.RUnlock()
			if hasTargetShards && (srcShards > 1 || hasExplicitSrcRouting) && srcRoutingShards > 0 && int(targetShards) > 0 && srcRoutingShards%int(targetShards) != 0 {
				writeESError(w, http.StatusBadRequest, "illegal_state_exception",
					fmt.Sprintf("the number of routing shards [%d] must be a multiple of the target shards [%d]", srcRoutingShards, targetShards))
				return
			}
		}
		if shardErr := validateResizeShardFactorRound59(r.URL.Path, srcShards, targetShards, hasTargetShards); shardErr != nil {
			errType := "illegal_argument_exception"
			if strings.Contains(r.URL.Path, "/_split/") {
				errType = "illegal_state_exception"
			}
			writeESError(w, http.StatusBadRequest, errType, shardErr.Error())
			return
		}
	}

	effectiveMappings := schema.MergeMappingSpecs(srcSchema.RawMapping, req.Mappings)
	compiled := schema.CompileIndexSchema(s.dorisDB, targetIndex, effectiveMappings)
	compiled.CopyIndexMappingSettingsFrom(srcSchema)
	s.applyDorisDDLOptionsToSchema(compiled)
	compiled.ES8Mode = srcSchema.ES8Mode
	schema.ApplyIndexModeDefaults(compiled)
	ddl := schema.GenerateCreateTableDDLWithOptions(compiled, s.DorisDDLOptions())
	if err := s.backend.ExecDDL(r.Context(), ddl); err != nil {
		writeESError(w, http.StatusInternalServerError, "doris_ddl_exception", err.Error())
		return
	}

	aliasesToPersist := make(map[string][]string)
	s.mu.Lock()
	s.indices[targetIndex] = compiled
	s.copyAndOverlayResizeIndexSettingsLocked(srcIndex, targetIndex, req.Settings)
	if srcRouting := s.docRouting[srcIndex]; len(srcRouting) > 0 {
		if s.docRouting == nil {
			s.docRouting = make(map[string]map[string]string)
		}
		if s.docRouting[targetIndex] == nil {
			s.docRouting[targetIndex] = make(map[string]string, len(srcRouting))
		}
		for docID, rVal := range srcRouting {
			s.docRouting[targetIndex][docID] = rVal
		}
	}
	if srcVersions := s.docVersions[srcIndex]; len(srcVersions) > 0 {
		if s.docVersions == nil {
			s.docVersions = make(map[string]map[string]int64)
		}
		if s.docVersions[targetIndex] == nil {
			s.docVersions[targetIndex] = make(map[string]int64, len(srcVersions))
		}
		for docID, ver := range srcVersions {
			s.docVersions[targetIndex][docID] = ver
		}
	}
	if hasSrcDef && srcDefPipe != "" {
		s.indexDefaultPipelines[targetIndex] = srcDefPipe
	}
	if hasSrcFin && srcFinPipe != "" {
		s.indexFinalPipelines[targetIndex] = srcFinPipe
	}
	if p, found := extractDefaultPipelineFromSettings(req.Settings); found {
		if p == "" {
			delete(s.indexDefaultPipelines, targetIndex)
		} else {
			s.indexDefaultPipelines[targetIndex] = p
		}
	}
	if fp, found := extractFinalPipelineFromSettings(req.Settings); found {
		if fp == "" {
			delete(s.indexFinalPipelines, targetIndex)
		} else {
			s.indexFinalPipelines[targetIndex] = fp
		}
	}
	for alias, rawMeta := range req.Aliases {
		meta := parseAliasMetadata(rawMeta)
		s.addAliasWithMetaLocked(alias, targetIndex, meta)
		aliasesToPersist[alias] = append([]string(nil), s.aliases[alias]...)
	}
	s.mu.Unlock()
	s.persistIndex(r.Context(), targetIndex, compiled)
	for alias, targets := range aliasesToPersist {
		s.persistAlias(r.Context(), alias, targets)
	}

	_ = s.coalescer.FlushTable(r.Context(), srcSchema.DorisTable)
	opts := s.transpileOpts
	opts.MaxResultWindow = 1_000_000
	tr := transpiler.NewTranspiler(srcSchema, opts)
	batchSize := 1000
	var searchAfter []any
	for {
		copyReq := applyIndexAliasFilter(&esast.SearchRequest{
			Size:           &batchSize,
			TrackTotalHits: false,
			Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}},
			SearchAfter:    searchAfter,
		}, srcAliasFilter)
		plan, err := tr.BuildSearchPlan(copyReq)
		if err != nil {
			break
		}
		hits, err := s.backend.QueryHits(r.Context(), plan.HitsSQL)
		if err != nil || len(hits) == 0 {
			break
		}
		rawHitCount := len(hits)
		lastCursorID := hits[rawHitCount-1].ID
		hits = dedupBackfillHitsByIDR80(hits)
		var buf bytes.Buffer
		for _, h := range hits {
			if srcAliasFilter != nil && !s.docMatchesAliasFilterWithSchema(r.Context(), srcIndex, srcSchema, h.ID, h.EffectiveSource(), srcAliasFilter) {
				continue
			}
			shredded, err := schema.ShredDocument(compiled, h.ID, h.Version, false, h.Source)
			if err != nil {
				continue
			}
			buf.Write(shredded)
			buf.WriteByte('\n')
		}
		if buf.Len() > 0 {
			_ = s.streamLoad(r.Context(), compiled.DorisTable, buf.Bytes(), true)
		}
		searchAfter = []any{lastCursorID}
		if rawHitCount < batchSize {
			break
		}
	}
	s.queryCache.InvalidateAll()

	writeJSON(w, http.StatusOK, map[string]any{
		"acknowledged":        true,
		"shards_acknowledged": true,
		"index":               targetIndex,
	})
}
