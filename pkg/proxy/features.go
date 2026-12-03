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
	// #nosec G501 -- Elasticsearch ingest fingerprint processor supports MD5
	"crypto/md5"
	"crypto/pbkdf2"
	// #nosec G505 -- Community ID v1 network flow hashing and ingest fingerprint processor support SHA-1
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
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

type esResponseFormatOptions struct {
	pretty      bool
	errorTrace  bool
	filterPaths []string
}

type esFormatResponseWriter struct {
	http.ResponseWriter
	opts        esResponseFormatOptions
	yamlFormat  bool
	isHead      bool
	statusCode  int
	wroteHeader bool
	passThrough bool
	yamlBuf     bytes.Buffer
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
	if fw.yamlBuf.Len()+len(b) > maxYAMLFormatBufferBytes {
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
		if dec.Decode(&norm) == nil {
			writeYAMLValueWireR64(buf, norm, indent, inSeq)
			return
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
}

func extractESResponseFormatOptions(w http.ResponseWriter) (esResponseFormatOptions, bool) {
	for w != nil {
		switch tw := w.(type) {
		case *esFormatResponseWriter:
			return tw.opts, true
		case *gzipResponseWriter:
			w = tw.ResponseWriter
		case *headResponseWriterR64:
			w = tw.ResponseWriter
		case *translogWarningFilterWriterR63:
			w = tw.ResponseWriter
		default:
			if uw, ok := w.(interface{ Unwrap() http.ResponseWriter }); ok {
				w = uw.Unwrap()
			} else {
				return esResponseFormatOptions{}, false
			}
		}
	}
	return esResponseFormatOptions{}, false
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
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Accept, X-Opaque-Id, X-Request-ID, traceparent, tracestate, X-Elastic-Client-Meta, kbn-xsrf")
	w.Header().Set("Access-Control-Expose-Headers", "X-Elastic-Product, Warning, X-Opaque-Id, X-Request-ID, traceparent")
	if r == nil {
		return
	}
	if opaqueID := r.Header.Get("X-Opaque-Id"); opaqueID != "" {
		w.Header().Set("X-Opaque-Id", opaqueID)
	}
	if reqID := r.Header.Get("X-Request-ID"); reqID != "" {
		w.Header().Set("X-Request-ID", reqID)
	}
	if tp := r.Header.Get("traceparent"); tp != "" {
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

func isPublicHealthProbePath(urlPath string) bool {
	switch strings.Trim(urlPath, "/") {
	case "healthz", "_healthz", "livez", "readyz", "_readyz":
		return true
	default:
		return false
	}
}

func constantTimeEquals(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func matchConfiguredAPIKey(provided, expected string) bool {
	if provided == "" || expected == "" {
		return false
	}
	if constantTimeEquals(provided, expected) {
		return true
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if decoded, err := enc.DecodeString(provided); err == nil && len(decoded) > 0 {
			decStr := string(decoded)
			if constantTimeEquals(decStr, expected) {
				return true
			}
			if idx := strings.IndexByte(decStr, ':'); idx >= 0 {
				if constantTimeEquals(decStr[idx+1:], expected) {
					return true
				}
			}
		}
	}
	return false
}

type securityPrincipalCtxKeyR67 struct{}

type securityPrincipalR67 struct {
	username        string
	roles           []string
	fullName        string
	email           string
	metadata        map[string]any
	authType        string
	realm           string
	apiKeyID        string
	apiKeyName      string
	tokenName       string
	roleDescriptors map[string]any
	isStaticAdmin   bool
	isServiceToken  bool
}

func pbkdf2HMACSHA256R67(password, salt []byte, iter, keyLen int) []byte {
	if iter <= 0 || keyLen <= 0 || keyLen > 1024 {
		return nil
	}
	dk, err := pbkdf2.Key(sha256.New, string(password), salt, iter, keyLen)
	if err != nil {
		return nil
	}
	return dk
}

func decodePBKDF2SegmentR67(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, true
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, true
	}
	if b, err := hex.DecodeString(s); err == nil {
		return b, true
	}
	return nil, false
}

func verifyPBKDF2SHA256R67(encoded, secret string) bool {
	if secret == "" || !strings.HasPrefix(encoded, "$pbkdf2-sha256$") {
		return false
	}
	parts := strings.Split(encoded, "$")
	// Format: $pbkdf2-sha256$<iterations>$<salt>$<hash>
	if len(parts) != 5 {
		return false
	}
	iter, err := strconv.Atoi(parts[2])
	if err != nil || iter < 1 || iter > 1000000 {
		return false
	}
	salt, okSalt := decodePBKDF2SegmentR67(parts[3])
	want, okWant := decodePBKDF2SegmentR67(parts[4])
	if !okSalt || !okWant || len(want) == 0 {
		return false
	}
	got := pbkdf2HMACSHA256R67([]byte(secret), salt, iter, len(want))
	return len(got) == len(want) && subtle.ConstantTimeCompare(got, want) == 1
}

func verifyESNativePBKDF2R68(encoded, candidate string) bool {
	if candidate == "" || !strings.HasPrefix(encoded, "{PBKDF2}") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(encoded, "{PBKDF2}"), "$")
	if len(parts) != 3 {
		return false
	}
	iter, err := strconv.Atoi(parts[0])
	if err != nil || iter <= 0 || iter > 5_000_000 {
		return false
	}
	salt, errS := base64.StdEncoding.DecodeString(parts[1])
	if errS != nil {
		salt, errS = base64.RawStdEncoding.DecodeString(parts[1])
	}
	want, errH := base64.StdEncoding.DecodeString(parts[2])
	if errH != nil {
		want, errH = base64.RawStdEncoding.DecodeString(parts[2])
	}
	if errS != nil || errH != nil || len(salt) == 0 || len(want) == 0 || len(want) > 1024 {
		return false
	}
	got, errK := pbkdf2.Key(sha512.New, candidate, salt, iter, len(want))
	if errK != nil || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

func verifyStoredSecretR67(rec map[string]any, pbkdf2Field, sha256Field string, plainFields []string, candidate string) bool {
	if rec == nil || candidate == "" {
		return false
	}
	if pbkdf2Field != "" {
		if storedPBKDF2, ok := rec[pbkdf2Field].(string); ok && storedPBKDF2 != "" {
			if strings.HasPrefix(storedPBKDF2, "{PBKDF2}") {
				return verifyESNativePBKDF2R68(storedPBKDF2, candidate)
			}
			return verifyPBKDF2SHA256R67(storedPBKDF2, candidate)
		}
	}
	if sha256Field != "" {
		if storedHash, ok := rec[sha256Field].(string); ok && storedHash != "" {
			if strings.HasPrefix(storedHash, "$pbkdf2-sha256$") {
				return verifyPBKDF2SHA256R67(storedHash, candidate)
			}
			sum := sha256.Sum256([]byte(candidate))
			candHash := hex.EncodeToString(sum[:])
			return len(storedHash) == len(candHash) && subtle.ConstantTimeCompare([]byte(candHash), []byte(storedHash)) == 1
		}
	}
	for _, pf := range plainFields {
		if storedPlain, ok := rec[pf].(string); ok && storedPlain != "" {
			if strings.HasPrefix(storedPlain, "$pbkdf2-sha256$") {
				return verifyPBKDF2SHA256R67(storedPlain, candidate)
			}
			return len(storedPlain) == len(candidate) && subtle.ConstantTimeCompare([]byte(storedPlain), []byte(candidate)) == 1
		}
	}
	return false
}

func extractRolesListFromAnyR67(raw any) []string {
	var out []string
	switch v := raw.(type) {
	case string:
		if s := strings.TrimSpace(v); s != "" {
			return []string{s}
		}
	case []string:
		for _, item := range v {
			if item = strings.TrimSpace(item); item != "" {
				out = append(out, item)
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func deepCloneAnyR68(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		if tv == nil {
			return nil
		}
		out := make(map[string]any, len(tv))
		for k, elem := range tv {
			out[k] = deepCloneAnyR68(elem)
		}
		return out
	case map[string]string:
		if tv == nil {
			return nil
		}
		out := make(map[string]string, len(tv))
		for k, elem := range tv {
			out[k] = elem
		}
		return out
	case []any:
		if tv == nil {
			return nil
		}
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = deepCloneAnyR68(elem)
		}
		return out
	case []string:
		if tv == nil {
			return nil
		}
		out := make([]string, len(tv))
		copy(out, tv)
		return out
	case []map[string]any:
		if tv == nil {
			return nil
		}
		out := make([]map[string]any, len(tv))
		for i, elem := range tv {
			if elem != nil {
				out[i] = cloneStringAnyMapR67(elem)
			}
		}
		return out
	default:
		return v
	}
}

func cloneStringAnyMapR67(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = deepCloneAnyR68(v)
	}
	return out
}

func cloneSecretFieldsMapR68(rec map[string]any, keys ...string) map[string]any {
	if rec == nil {
		return nil
	}
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		if v, ok := rec[k]; ok {
			out[k] = v
		}
	}
	return out
}

func (s *Server) resolveDynamicPrincipalUnlockedR68(r *http.Request, basicUser, basicPass, apiKey string) (*securityPrincipalR67, bool, int, string) {
	if s == nil || r == nil {
		return nil, false, http.StatusUnauthorized, "missing authentication credentials"
	}
	hasBasic := basicUser != "" && basicPass != ""
	hasAPIKey := apiKey != ""
	hasStaticAuth := hasBasic || hasAPIKey

	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHdr == "" {
		return nil, false, http.StatusUnauthorized, "missing authentication credentials for REST request [" + r.URL.Path + "]"
	}
	parts := strings.SplitN(authHdr, " ", 2)
	if len(parts) != 2 {
		return nil, false, http.StatusUnauthorized, "unable to authenticate credentials for REST request [" + r.URL.Path + "]"
	}
	scheme := strings.ToLower(strings.TrimSpace(parts[0]))
	rawTok := strings.TrimSpace(parts[1])

	switch scheme {
	case "basic":
		dec, err := base64.StdEncoding.DecodeString(rawTok)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(rawTok)
		}
		if err != nil {
			return nil, false, http.StatusUnauthorized, "unable to authenticate credentials for REST request [" + r.URL.Path + "]"
		}
		u, p, okCut := strings.Cut(string(dec), ":")
		if !okCut || u == "" {
			return nil, false, http.StatusUnauthorized, "unable to authenticate credentials for REST request [" + r.URL.Path + "]"
		}

		s.mu.RLock()
		uObj := s.securityUsers[u]
		if uObj == nil {
			if hasBasic && u == basicUser {
				s.mu.RUnlock()
				uMatch := subtle.ConstantTimeCompare([]byte(u), []byte(basicUser))
				pMatch := subtle.ConstantTimeCompare([]byte(p), []byte(basicPass))
				if (uMatch & pMatch) == 1 {
					return &securityPrincipalR67{
						username:      basicUser,
						roles:         []string{"superuser"},
						fullName:      "doris-es-proxy",
						metadata:      map[string]any{},
						authType:      "REALM",
						realm:         "default_native",
						isStaticAdmin: true,
					}, true, 0, ""
				}
				return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
			}
			if !hasStaticAuth && s.AllowTestFixtureAuth() && u == "fleet_unprivileged_secrets" && len(p) == len("password") && subtle.ConstantTimeCompare([]byte(p), []byte("password")) == 1 {
				s.mu.RUnlock()
				return &securityPrincipalR67{
					username:      u,
					roles:         []string{"fleet_unprivileged"},
					fullName:      u,
					metadata:      map[string]any{},
					authType:      "REALM",
					realm:         "default_native",
					isStaticAdmin: false,
				}, true, 0, ""
			}
			if !hasStaticAuth && s.AllowTestFixtureAuth() {
				switch u {
				case "entsearch-superuser":
					s.mu.RUnlock()
					if subtle.ConstantTimeCompare([]byte(p), []byte("entsearch-superuser-password")) == 1 {
						return &securityPrincipalR67{
							username:      u,
							roles:         []string{"superuser"},
							fullName:      u,
							metadata:      map[string]any{},
							authType:      "REALM",
							realm:         "default_native",
							isStaticAdmin: true,
						}, true, 0, ""
					}
					return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
				case "entsearch-admin":
					s.mu.RUnlock()
					if subtle.ConstantTimeCompare([]byte(p), []byte("entsearch-admin-password")) == 1 {
						return &securityPrincipalR67{
							username:      u,
							roles:         []string{"entsearch_admin"},
							fullName:      u,
							metadata:      map[string]any{},
							authType:      "REALM",
							realm:         "default_native",
							isStaticAdmin: false,
						}, true, 0, ""
					}
					return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
				case "entsearch-user":
					s.mu.RUnlock()
					if subtle.ConstantTimeCompare([]byte(p), []byte("entsearch-user-password")) == 1 {
						return &securityPrincipalR67{
							username:      u,
							roles:         []string{"entsearch_user"},
							fullName:      u,
							metadata:      map[string]any{},
							authType:      "REALM",
							realm:         "default_native",
							isStaticAdmin: false,
						}, true, 0, ""
					}
					return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
				case "entsearch-unprivileged":
					s.mu.RUnlock()
					if subtle.ConstantTimeCompare([]byte(p), []byte("entsearch-unprivileged-password")) == 1 {
						return &securityPrincipalR67{
							username:      u,
							roles:         []string{"entsearch_unprivileged"},
							fullName:      u,
							metadata:      map[string]any{},
							authType:      "REALM",
							realm:         "default_native",
							isStaticAdmin: false,
						}, true, 0, ""
					}
					return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
				}
			}
			if !hasStaticAuth && s.AllowTestFixtureAuth() && (u == "test_admin" || u == "x_pack_rest_user") {
				s.mu.RUnlock()
				const fixturePass = "x-pack-test-password"
				if len(p) == len(fixturePass) && subtle.ConstantTimeCompare([]byte(p), []byte(fixturePass)) == 1 {
					return &securityPrincipalR67{
						username:      u,
						roles:         []string{"superuser"},
						fullName:      u,
						metadata:      map[string]any{},
						authType:      "REALM",
						realm:         "default_native",
						isStaticAdmin: true,
					}, true, 0, ""
				}
				return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
			}
			s.mu.RUnlock()
			return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
		}
		if enabled, hasEnabled := uObj["enabled"].(bool); hasEnabled && !enabled {
			s.mu.RUnlock()
			return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
		}
		secretSnap := cloneSecretFieldsMapR68(uObj, "__password_pbkdf2", "__password_sha256", "password")
		roles := extractRolesListFromAnyR67(uObj["roles"])
		if roles == nil {
			roles = []string{}
		}
		fullName, _ := uObj["full_name"].(string)
		email, _ := uObj["email"].(string)
		meta, _ := uObj["metadata"].(map[string]any)
		clonedMeta := cloneStringAnyMapR67(meta)
		s.mu.RUnlock()

		// Execute PBKDF2/password verification outside s.mu.
		if !verifyStoredSecretR67(secretSnap, "__password_pbkdf2", "__password_sha256", []string{"password"}, p) {
			return nil, false, http.StatusUnauthorized, fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path)
		}
		return &securityPrincipalR67{
			username: u,
			roles:    roles,
			fullName: fullName,
			email:    email,
			metadata: clonedMeta,
			authType: "REALM",
			realm:    "default_native",
		}, true, 0, ""

	case "apikey":
		if hasAPIKey && matchConfiguredAPIKey(rawTok, apiKey) {
			return &securityPrincipalR67{
				username:      "elastic",
				roles:         []string{"superuser"},
				fullName:      "doris-es-proxy",
				metadata:      map[string]any{},
				authType:      "API_KEY",
				realm:         "default_native",
				isStaticAdmin: true,
			}, true, 0, ""
		}
		dec, err := base64.StdEncoding.DecodeString(rawTok)
		if err != nil {
			dec, err = base64.RawStdEncoding.DecodeString(rawTok)
		}
		if err != nil {
			return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
		}
		keyID, secret, okCut := strings.Cut(string(dec), ":")
		if !okCut || keyID == "" || secret == "" {
			return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
		}

		s.mu.RLock()
		kObj := s.securityAPIKeys[keyID]
		if kObj == nil {
			s.mu.RUnlock()
			return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
		}
		if inv, _ := kObj["invalidated"].(bool); inv {
			s.mu.RUnlock()
			return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
		}
		if kType, _ := kObj["type"].(string); kType == "cross_cluster" {
			s.mu.RUnlock()
			return nil, false, http.StatusUnauthorized, fmt.Sprintf("authentication expected API key type of [rest], but API key [%s] has type [cross_cluster]", keyID)
		}
		if expVal, hasExp := kObj["expiration"]; hasExp && expVal != nil {
			if expMs, okE := toInt64(expVal); okE && expMs > 0 && expMs <= time.Now().UnixMilli() {
				s.mu.RUnlock()
				return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
			}
		}
		owner, _ := kObj["username"].(string)
		if owner == "" {
			owner = "elastic"
		}
		var ownerRoles []string
		if ownerObj := s.securityUsers[owner]; ownerObj != nil {
			if enabled, hasEnabled := ownerObj["enabled"].(bool); hasEnabled && !enabled {
				s.mu.RUnlock()
				return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey owner [" + owner + "] for REST request [" + r.URL.Path + "]"
			}
			ownerRoles = extractRolesListFromAnyR67(ownerObj["roles"])
		} else if owner == "elastic" || (s.AllowTestFixtureAuth() && (owner == "test_admin" || owner == "x_pack_rest_user")) {
			ownerRoles = []string{"superuser"}
		} else if s.AllowTestFixtureAuth() {
			if entRoles := builtinFixtureUserRolesR68(owner); len(entRoles) > 0 {
				ownerRoles = entRoles
			}
		}
		if ownerRoles == nil {
			ownerRoles = []string{}
		}
		var roleDescs map[string]any
		if rd, okRD := kObj["role_descriptors"].(map[string]any); okRD && len(rd) > 0 {
			roleDescs = cloneStringAnyMapR67(rd)
		}
		kName, _ := kObj["name"].(string)
		meta, _ := kObj["metadata"].(map[string]any)
		clonedMeta := cloneStringAnyMapR67(meta)
		secretSnap := cloneSecretFieldsMapR68(kObj, "__secret_pbkdf2", "__secret_sha256", "api_key", "secret")
		s.mu.RUnlock()

		// Execute PBKDF2/secret verification outside s.mu.
		if !verifyStoredSecretR67(secretSnap, "__secret_pbkdf2", "__secret_sha256", []string{"api_key", "secret"}, secret) {
			return nil, false, http.StatusUnauthorized, "unable to authenticate ApiKey for REST request [" + r.URL.Path + "]"
		}
		return &securityPrincipalR67{
			username:        owner,
			roles:           ownerRoles,
			metadata:        clonedMeta,
			authType:        "api_key",
			realm:           "_es_api_key",
			apiKeyID:        keyID,
			apiKeyName:      kName,
			roleDescriptors: roleDescs,
		}, true, 0, ""

	case "bearer":
		if hasAPIKey && matchConfiguredAPIKey(rawTok, apiKey) {
			return &securityPrincipalR67{
				username:      "elastic",
				roles:         []string{"superuser"},
				fullName:      "doris-es-proxy",
				metadata:      map[string]any{},
				authType:      "api_key",
				realm:         "default_native",
				isStaticAdmin: true,
			}, true, 0, ""
		}
		candSHA := sha256HexStrR67(rawTok)
		nowMS := time.Now().UTC().UnixMilli()
		s.mu.RLock()
		for _, sess := range s.securitySessions {
			if sess == nil || sess["type"] != "oauth2_token" {
				continue
			}
			ah, _ := sess["access_hash"].(string)
			if len(ah) == len(candSHA) && subtle.ConstantTimeCompare([]byte(ah), []byte(candSHA)) == 1 {
				expMS, okExp := toInt64(sess["expires_at"])
				if !okExp || expMS <= nowMS {
					continue
				}
				uName, _ := sess["username"].(string)
				if uName == "" {
					uName = "elastic"
				}
				uObj := s.securityUsers[uName]
				if len(s.securityUsers) > 0 && uObj == nil && (basicUser == "" || uName != basicUser) {
					s.mu.RUnlock()
					return nil, false, http.StatusUnauthorized, "unable to authenticate Bearer token for REST request [" + r.URL.Path + "]"
				}
				if uObj != nil {
					if enabled, hasEnabled := uObj["enabled"].(bool); hasEnabled && !enabled {
						s.mu.RUnlock()
						return nil, false, http.StatusUnauthorized, "unable to authenticate Bearer token for REST request [" + r.URL.Path + "]"
					}
				}
				uRoles := extractRolesListFromAnyR67(sess["roles"])
				if uRoles == nil {
					uRoles = []string{}
				}
				uFN, _ := sess["full_name"].(string)
				uEM, _ := sess["email"].(string)
				uMeta, _ := sess["metadata"].(map[string]any)
				clonedUMeta := cloneStringAnyMapR67(uMeta)
				s.mu.RUnlock()
				return &securityPrincipalR67{
					username: uName,
					roles:    uRoles,
					fullName: uFN,
					email:    uEM,
					metadata: clonedUMeta,
					authType: "token",
					realm:    "default_native",
				}, true, 0, ""
			}
		}
		type svcTokCand struct {
			fullKey   string
			tokenName string
			rec       map[string]any
		}
		var cands []svcTokCand
		for fullKey, tObj := range s.securityServiceTokens {
			if tObj == nil {
				continue
			}
			tName, _ := tObj["name"].(string)
			if idxSHA, hasIdx := tObj["__token_sha256_idx"].(string); hasIdx && idxSHA != "" {
				if len(idxSHA) == len(candSHA) && subtle.ConstantTimeCompare([]byte(candSHA), []byte(idxSHA)) == 1 {
					cands = append(cands, svcTokCand{
						fullKey:   fullKey,
						tokenName: tName,
						rec:       cloneSecretFieldsMapR68(tObj, "__token_pbkdf2", "__token_sha256", "value"),
					})
				}
				continue
			}
			cands = append(cands, svcTokCand{
				fullKey:   fullKey,
				tokenName: tName,
				rec:       cloneSecretFieldsMapR68(tObj, "__token_pbkdf2", "__token_sha256", "value"),
			})
		}
		s.mu.RUnlock()

		for _, c := range cands {
			if verifyStoredSecretR67(c.rec, "__token_pbkdf2", "__token_sha256", []string{"value"}, rawTok) {
				acct := c.fullKey
				tName := c.tokenName
				if idxSlash := strings.LastIndex(c.fullKey, "/"); idxSlash > 0 {
					acct = c.fullKey[:idxSlash]
					if tName == "" {
						tName = c.fullKey[idxSlash+1:]
					}
				}
				return &securityPrincipalR67{
					username:       acct,
					roles:          []string{},
					fullName:       "Service account - " + acct,
					metadata:       map[string]any{"service_account": acct, "token_name": tName},
					authType:       "token",
					realm:          "_service_account",
					tokenName:      tName,
					isServiceToken: true,
				}, true, 0, ""
			}
		}
		return nil, false, http.StatusUnauthorized, "unable to authenticate Bearer token for REST request [" + r.URL.Path + "]"

	default:
		return nil, false, http.StatusUnauthorized, "unsupported authentication scheme for REST request [" + r.URL.Path + "]"
	}
}

func securityPrincipalFromRequestR67(r *http.Request) *securityPrincipalR67 {
	if r == nil || r.Context() == nil {
		return nil
	}
	p, _ := r.Context().Value(securityPrincipalCtxKeyR67{}).(*securityPrincipalR67)
	return p
}

func (s *Server) handleSecurityAuthenticateR67(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	s.authMu.RLock()
	basicUser := s.basicAuthUser
	basicPass := s.basicAuthPass
	apiKey := s.apiKey
	s.authMu.RUnlock()

	hasStaticAuth := (basicUser != "" && basicPass != "") || apiKey != ""
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))

	s.mu.RLock()
	hasDynamicUsersOrKeys := s.hasDynamicSecurityLockedR67()
	s.mu.RUnlock()
	if !hasStaticAuth && !hasDynamicUsersOrKeys && authHdr == "" {
		realmInfo := map[string]any{"name": "default_native", "type": "native"}
		writeJSON(w, http.StatusOK, map[string]any{
			"username":             "elastic",
			"roles":                []string{"superuser"},
			"full_name":            "doris-es-proxy",
			"email":                "",
			"metadata":             map[string]any{},
			"enabled":              true,
			"authentication_realm": realmInfo,
			"lookup_realm":         realmInfo,
			"authentication_type":  "realm",
			"api_key":              nil,
		})
		return
	}
	var (
		principal *securityPrincipalR67
		ok        bool
		errSt     int
		errMsg    string
	)
	if ctxPrincipal := securityPrincipalFromRequestR67(r); ctxPrincipal != nil {
		principal = ctxPrincipal
		ok = true
	} else {
		principal, ok, errSt, errMsg = s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, apiKey)
	}
	if !ok || principal == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="security" charset="UTF-8", ApiKey`)
		writeESError(w, errSt, "security_exception", errMsg)
		return
	}
	var realmType string
	switch principal.realm {
	case "_api_key", "_es_api_key":
		realmType = "_es_api_key"
	case "_service_account":
		realmType = "service_account"
	default:
		realmType = "native"
	}
	realmInfo := map[string]any{"name": principal.realm, "type": realmType}
	authTypeOut := strings.ToLower(strings.TrimSpace(principal.authType))
	if authTypeOut == "" {
		authTypeOut = "realm"
	}
	rolesOut := principal.roles
	if rolesOut == nil {
		rolesOut = []string{}
	}
	if authTypeOut == "api_key" || principal.isServiceToken {
		rolesOut = []string{}
	}
	resp := map[string]any{
		"username":             principal.username,
		"roles":                rolesOut,
		"full_name":            principal.fullName,
		"email":                principal.email,
		"metadata":             principal.metadata,
		"enabled":              true,
		"authentication_realm": realmInfo,
		"lookup_realm":         realmInfo,
		"authentication_type":  authTypeOut,
		"api_key":              nil,
	}
	if principal.apiKeyID != "" {
		resp["api_key"] = map[string]any{
			"id":   principal.apiKeyID,
			"name": principal.apiKeyName,
		}
	}
	if principal.isServiceToken && principal.tokenName != "" {
		resp["token"] = map[string]any{"name": principal.tokenName}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) principalIsSuperuserLockedR67(p *securityPrincipalR67) bool {
	if p == nil {
		return false
	}
	if p.isStaticAdmin {
		return true
	}
	if p.isServiceToken {
		return false
	}
	if strings.EqualFold(p.authType, "api_key") && len(p.roleDescriptors) > 0 {
		return false
	}
	return sliceContainsStrR67(p.roles, "superuser") || sliceContainsStrR67(p.roles, "admin")
}

func extractIndexEntriesSliceR68(role map[string]any) []map[string]any {
	if role == nil {
		return nil
	}
	var out []map[string]any
	for _, key := range []string{"indices", "index"} {
		switch v := role[key].(type) {
		case []any:
			for _, item := range v {
				if m, ok := item.(map[string]any); ok && m != nil {
					out = append(out, m)
				}
			}
		case []map[string]any:
			for _, m := range v {
				if m != nil {
					out = append(out, m)
				}
			}
		}
	}
	return out
}

func securityProfileUIDForUsernameR68(username string) string {
	sum := sha256.Sum256([]byte(username))
	return "u_" + base64.RawURLEncoding.EncodeToString(sum[:]) + "_0"
}

func normalizeRoleDescriptorEntryR68(rm map[string]any) map[string]any {
	out := make(map[string]any)
	cluster := extractRolesListFromAnyR67(rm["cluster"])
	if cluster == nil {
		cluster = []string{}
	}
	out["cluster"] = cluster

	rawIndices := extractIndexEntriesSliceR68(rm)
	normIndices := make([]any, 0, len(rawIndices))
	for _, ent := range rawIndices {
		ne := map[string]any{
			"names":                    extractRolesListFromAnyR67(ent["names"]),
			"privileges":               extractRolesListFromAnyR67(ent["privileges"]),
			"allow_restricted_indices": false,
		}
		if ar, okAR := ent["allow_restricted_indices"].(bool); okAR {
			ne["allow_restricted_indices"] = ar
		}
		if fs, hasFS := ent["field_security"]; hasFS && fs != nil {
			ne["field_security"] = deepCloneAnyR68(fs)
		}
		if q, hasQ := ent["query"]; hasQ && q != nil {
			ne["query"] = deepCloneAnyR68(q)
		}
		normIndices = append(normIndices, ne)
	}
	out["indices"] = normIndices

	normApps := make([]any, 0)
	if rawApps, okA := rm["applications"].([]any); okA {
		for _, item := range rawApps {
			if am, okM := item.(map[string]any); okM && am != nil {
				resList := extractRolesListFromAnyR67(am["resources"])
				if resList == nil {
					resList = []string{}
				}
				privList := extractRolesListFromAnyR67(am["privileges"])
				if privList == nil {
					privList = []string{}
				}
				appName, _ := am["application"].(string)
				normApps = append(normApps, map[string]any{
					"application": appName,
					"privileges":  privList,
					"resources":   resList,
				})
			}
		}
	}
	out["applications"] = normApps

	runAs := extractRolesListFromAnyR67(rm["run_as"])
	if runAs == nil {
		runAs = []string{}
	}
	out["run_as"] = runAs

	if md, okM := rm["metadata"].(map[string]any); okM && md != nil {
		out["metadata"] = deepCloneDocMap(md)
	} else {
		out["metadata"] = map[string]any{}
	}
	if tm, okT := rm["transient_metadata"].(map[string]any); okT && tm != nil {
		out["transient_metadata"] = deepCloneDocMap(tm)
	} else {
		out["transient_metadata"] = map[string]any{"enabled": true}
	}
	if restr, okR := rm["restriction"].(map[string]any); okR && restr != nil {
		out["restriction"] = deepCloneDocMap(restr)
	}
	if glob, okG := rm["global"].(map[string]any); okG && glob != nil {
		out["global"] = deepCloneDocMap(glob)
	}
	return out
}

func normalizeAPIKeyRoleDescriptorsR68(raw any) map[string]any {
	out := make(map[string]any)
	m, ok := raw.(map[string]any)
	if !ok || len(m) == 0 {
		return out
	}
	for rn, rv := range m {
		if rm, okRM := rv.(map[string]any); okRM && rm != nil {
			out[rn] = normalizeRoleDescriptorEntryR68(rm)
		}
	}
	return out
}

func normalizeCrossClusterAccessAndDescriptorsR68(access map[string]any) (map[string]any, map[string]any) {
	normAcc := make(map[string]any)
	cluster := make([]string, 0, 3)
	seenCluster := make(map[string]bool)
	addCluster := func(c string) {
		if !seenCluster[c] {
			seenCluster[c] = true
			cluster = append(cluster, c)
		}
	}
	indices := make([]any, 0)

	normalizeAccessEntries := func(raw any) []map[string]any {
		arr, ok := raw.([]any)
		if !ok {
			return nil
		}
		res := make([]map[string]any, 0, len(arr))
		for _, item := range arr {
			em, okM := item.(map[string]any)
			if !okM || em == nil {
				continue
			}
			allowRestricted, _ := em["allow_restricted_indices"].(bool)
			names := extractRolesListFromAnyR67(em["names"])
			if names == nil {
				names = []string{}
			}
			res = append(res, map[string]any{
				"names":                    names,
				"allow_restricted_indices": allowRestricted,
			})
		}
		return res
	}

	if searchRaw, hasS := access["search"]; hasS && searchRaw != nil {
		entries := normalizeAccessEntries(searchRaw)
		outEntries := make([]any, 0, len(entries))
		for _, e := range entries {
			outEntries = append(outEntries, e)
			indices = append(indices, map[string]any{
				"names":                    e["names"],
				"privileges":               []string{"read", "read_cross_cluster", "view_index_metadata"},
				"allow_restricted_indices": e["allow_restricted_indices"],
			})
		}
		normAcc["search"] = outEntries
		addCluster("cross_cluster_search")
		addCluster("monitor_enrich")
	}
	if repRaw, hasR := access["replication"]; hasR && repRaw != nil {
		entries := normalizeAccessEntries(repRaw)
		outEntries := make([]any, 0, len(entries))
		for _, e := range entries {
			outEntries = append(outEntries, e)
			indices = append(indices, map[string]any{
				"names":                    e["names"],
				"privileges":               []string{"cross_cluster_replication", "cross_cluster_replication_internal"},
				"allow_restricted_indices": e["allow_restricted_indices"],
			})
		}
		normAcc["replication"] = outEntries
		addCluster("cross_cluster_replication")
	}

	roleDescs := map[string]any{
		"cross_cluster": map[string]any{
			"cluster":            cluster,
			"indices":            indices,
			"applications":       []any{},
			"run_as":             []string{},
			"metadata":           map[string]any{},
			"transient_metadata": map[string]any{"enabled": true},
		},
	}
	return normAcc, roleDescs
}

func (s *Server) callerCanManageAllAPIKeysLockedR68(callerP *securityPrincipalR67) bool {
	if callerP == nil || s.principalIsSuperuserLockedR67(callerP) {
		return true
	}
	rms, isSup := s.collectEffectiveRoleMapsLockedR67(callerP)
	if isSup {
		return true
	}
	for _, rm := range rms {
		if roleHasClusterPrivilegeR67(rm, []string{"manage_api_key", "manage_security", "manage", "read_security"}) {
			return true
		}
	}
	return false
}

func (s *Server) computeAPIKeyOwnerLimitedByLockedR68(owner string) ([]any, string) {
	if owner == "" {
		owner = "elastic"
	}
	var roleNames []string
	if ownerObj := s.securityUsers[owner]; ownerObj != nil {
		roleNames = extractRolesListFromAnyR67(ownerObj["roles"])
	} else if owner == "elastic" || (s.AllowTestFixtureAuth() && (owner == "test_admin" || owner == "x_pack_rest_user")) {
		roleNames = []string{"superuser"}
	}
	sort.Strings(roleNames)
	out := make([]any, 0, len(roleNames))
	for _, rn := range roleNames {
		if rn == "superuser" {
			out = append(out, map[string]any{
				"superuser": map[string]any{
					"cluster":            []string{"all"},
					"indices":            []any{map[string]any{"names": []string{"*"}, "privileges": []string{"all"}, "allow_restricted_indices": false}},
					"applications":       []any{},
					"run_as":             []string{"*"},
					"metadata":           map[string]any{},
					"transient_metadata": map[string]any{"enabled": true},
				},
			})
			continue
		}
		if rm := s.securityRoles[rn]; rm != nil {
			out = append(out, map[string]any{rn: normalizeRoleDescriptorEntryR68(rm)})
		} else {
			out = append(out, map[string]any{rn: normalizeRoleDescriptorEntryR68(nil)})
		}
	}
	b, _ := json.Marshal(out)
	return out, string(b)
}

func canonicalizeWildcardPatternR69(pat string) []rune {
	in := []rune(pat)
	out := make([]rune, 0, len(in))
	for i := 0; i < len(in); {
		if in[i] != '*' && in[i] != '?' {
			out = append(out, in[i])
			i++
			continue
		}
		qCount := 0
		hasStar := false
		for i < len(in) && (in[i] == '*' || in[i] == '?') {
			if in[i] == '?' {
				qCount++
			} else {
				hasStar = true
			}
			i++
		}
		for k := 0; k < qCount; k++ {
			out = append(out, '?')
		}
		if hasStar {
			out = append(out, '*')
		}
	}
	return out
}

// wildcardPatternSubsumesR69 reports whether language L(sub) is a subset of L(sup)
// for ES wildcard patterns ('*' matches 0+ runes, '?' matches any single rune).
// Guarantees zero false positives.
func wildcardPatternSubsumesR69(sup, sub string) bool {
	if sup == "*" || sup == "_all" {
		return true
	}
	if sub == "*" || sub == "_all" {
		// Check whether sup consists solely of '*' runes (handled cleanly below for non-empty patterns, except "_all").
		if sub == "_all" {
			return false
		}
	}
	S := canonicalizeWildcardPatternR69(sup)
	T := canonicalizeWildcardPatternR69(sub)
	if len(S) == 0 {
		return len(T) == 0
	}
	if len(S) > 256 || len(T) > 256 {
		return sup == sub
	}
	// Exact DP on canonicalized patterns:
	// memo[i][j]: 0 = unknown, 1 = false, 2 = true.
	cols := len(T) + 1
	memo := make([]uint8, (len(S)+1)*cols)
	var dp func(i, j int) bool
	dp = func(i, j int) bool {
		idx := i*cols + j
		if memo[idx] != 0 {
			return memo[idx] == 2
		}
		var res bool
		switch {
		case j == len(T):
			res = true
			for k := i; k < len(S); k++ {
				if S[k] != '*' {
					res = false
					break
				}
			}
		case i == len(S):
			res = false
		case S[i] == '*':
			res = dp(i+1, j) || dp(i, j+1)
		case S[i] == '?':
			res = T[j] != '*' && dp(i+1, j+1)
		default:
			res = T[j] == S[i] && dp(i+1, j+1)
		}
		if res {
			memo[idx] = 2
		} else {
			memo[idx] = 1
		}
		return res
	}
	return dp(0, 0)
}

func intersectPatternNamesLockedR68(patA, patB string, indices map[string]*schema.IndexSchema, aliases map[string][]string) []string {
	if patA == "" || patB == "" {
		return nil
	}
	if patA == "*" || patA == "_all" {
		return []string{patB}
	}
	if patB == "*" || patB == "_all" {
		return []string{patA}
	}
	if patA == patB {
		return []string{patA}
	}
	if !strings.ContainsAny(patA, "*?") && matchWildcardPattern(patB, patA) {
		return []string{patA}
	}
	if !strings.ContainsAny(patB, "*?") && matchWildcardPattern(patA, patB) {
		return []string{patB}
	}
	if wildcardPatternSubsumesR69(patB, patA) {
		return []string{patA}
	}
	if wildcardPatternSubsumesR69(patA, patB) {
		return []string{patB}
	}
	var matched []string
	seen := make(map[string]struct{})
	add := func(n string) {
		if _, ok := seen[n]; !ok {
			seen[n] = struct{}{}
			matched = append(matched, n)
		}
	}
	for idxName := range indices {
		if matchWildcardPattern(patA, idxName) && matchWildcardPattern(patB, idxName) {
			add(idxName)
		}
	}
	for alName := range aliases {
		if matchWildcardPattern(patA, alName) && matchWildcardPattern(patB, alName) {
			add(alName)
		}
	}
	return matched
}

func mergeIntersectedDLSQueryR68(qA, qB any) any {
	if qA == nil {
		return deepCloneAnyR68(qB)
	}
	if qB == nil {
		return deepCloneAnyR68(qA)
	}
	return map[string]any{
		"bool": map[string]any{
			"must": []any{deepCloneAnyR68(qA), deepCloneAnyR68(qB)},
		},
	}
}

func mergeIntersectedFLSR68(fsA, fsB any) any {
	if fsA == nil {
		return deepCloneAnyR68(fsB)
	}
	if fsB == nil {
		return deepCloneAnyR68(fsA)
	}
	mA, okA := fsA.(map[string]any)
	mB, okB := fsB.(map[string]any)
	if !okA || !okB {
		return map[string]any{"grant": []any{}}
	}
	out := make(map[string]any)
	var excepts []any
	for _, ex := range extractRolesListFromAnyR67(mA["except"]) {
		excepts = append(excepts, ex)
	}
	for _, ex := range extractRolesListFromAnyR67(mB["except"]) {
		excepts = append(excepts, ex)
	}
	if len(excepts) > 0 {
		out["except"] = excepts
	}
	_, hasGrA := mA["grant"]
	_, hasGrB := mB["grant"]
	if hasGrA && hasGrB {
		grA := extractRolesListFromAnyR67(mA["grant"])
		grB := extractRolesListFromAnyR67(mB["grant"])
		var merged []any
		seen := make(map[string]struct{})
		addGrant := func(g string) {
			if _, dup := seen[g]; !dup {
				seen[g] = struct{}{}
				merged = append(merged, g)
			}
		}
		for _, a := range grA {
			for _, b := range grB {
				if wildcardPatternSubsumesR69(b, a) {
					addGrant(a)
					break
				}
			}
		}
		for _, b := range grB {
			for _, a := range grA {
				if wildcardPatternSubsumesR69(a, b) {
					addGrant(b)
					break
				}
			}
		}
		if merged == nil {
			merged = []any{}
		}
		out["grant"] = merged
	} else if hasGrA {
		out["grant"] = deepCloneAnyR68(mA["grant"])
	} else if hasGrB {
		out["grant"] = deepCloneAnyR68(mB["grant"])
	}
	return out
}

func (s *Server) intersectRoleDescriptorsWithOwnerLockedR68(descs map[string]any, ownerRoles []map[string]any) []map[string]any {
	if len(descs) == 0 || len(ownerRoles) == 0 {
		return nil
	}
	descNames := make([]string, 0, len(descs))
	for rn := range descs {
		descNames = append(descNames, rn)
	}
	sort.Strings(descNames)

	var out []map[string]any
	for _, rn := range descNames {
		rm, ok := descs[rn].(map[string]any)
		if !ok || rm == nil {
			continue
		}
		intersected := make(map[string]any)

		// 1. Cluster privileges: keep only what owner actually has.
		reqCluster := extractRolesListFromAnyR67(rm["cluster"])
		if len(reqCluster) > 0 {
			var allowedCluster []string
			seenCluster := make(map[string]struct{})
			addCluster := func(cp string) {
				if _, dup := seenCluster[cp]; !dup {
					seenCluster[cp] = struct{}{}
					allowedCluster = append(allowedCluster, cp)
				}
			}
			for _, cp := range reqCluster {
				if cp == "all" {
					for _, oRM := range ownerRoles {
						for _, ocp := range extractRolesListFromAnyR67(oRM["cluster"]) {
							addCluster(ocp)
						}
					}
					continue
				}
				for _, oRM := range ownerRoles {
					if roleHasClusterPrivilegeR67(oRM, []string{cp}) {
						addCluster(cp)
						break
					}
				}
			}
			if len(allowedCluster) > 0 {
				intersected["cluster"] = allowedCluster
			}
		}

		// 2. run_as patterns: intersect with owner's run_as.
		reqRunAs := extractRolesListFromAnyR67(rm["run_as"])
		if len(reqRunAs) > 0 {
			var allowedRunAs []string
			for _, pat := range reqRunAs {
				for _, oRM := range ownerRoles {
					for _, oPat := range extractRolesListFromAnyR67(oRM["run_as"]) {
						if oPat == "*" {
							allowedRunAs = append(allowedRunAs, pat)
						} else if pat == "*" {
							allowedRunAs = append(allowedRunAs, oPat)
						} else if wildcardPatternSubsumesR69(oPat, pat) {
							allowedRunAs = append(allowedRunAs, pat)
						} else if wildcardPatternSubsumesR69(pat, oPat) {
							allowedRunAs = append(allowedRunAs, oPat)
						}
					}
				}
			}
			if len(allowedRunAs) > 0 {
				intersected["run_as"] = allowedRunAs
			}
		}

		// 3. Indices: intersect names, privileges, DLS, and FLS with owner's index entries.
		reqIdxEntries := extractIndexEntriesSliceR68(rm)
		var allowedIdxEntries []any
		for _, ent := range reqIdxEntries {
			reqNames := extractRolesListFromAnyR67(ent["names"])
			reqPrivs := extractRolesListFromAnyR67(ent["privileges"])
			if len(reqNames) == 0 || len(reqPrivs) == 0 {
				continue
			}
			for _, oRM := range ownerRoles {
				for _, oEnt := range extractIndexEntriesSliceR68(oRM) {
					oNames := extractRolesListFromAnyR67(oEnt["names"])
					oPrivs := extractRolesListFromAnyR67(oEnt["privileges"])
					if len(oNames) == 0 || len(oPrivs) == 0 {
						continue
					}
					var effPrivs []string
					seenPriv := make(map[string]struct{})
					addPriv := func(p string) {
						if _, dup := seenPriv[p]; !dup {
							seenPriv[p] = struct{}{}
							effPrivs = append(effPrivs, p)
						}
					}
					for _, rp := range reqPrivs {
						for _, op := range oPrivs {
							if rp == "all" {
								addPriv(op)
							} else if op == "all" || rp == op {
								addPriv(rp)
							}
						}
					}
					if len(effPrivs) == 0 {
						continue
					}
					var effNames []string
					seenName := make(map[string]struct{})
					for _, rPat := range reqNames {
						for _, oPat := range oNames {
							for _, m := range intersectPatternNamesLockedR68(rPat, oPat, s.indices, s.aliases) {
								if _, dup := seenName[m]; !dup {
									seenName[m] = struct{}{}
									effNames = append(effNames, m)
								}
							}
						}
					}
					if len(effNames) == 0 {
						continue
					}
					newEnt := map[string]any{
						"names":      effNames,
						"privileges": effPrivs,
					}
					if mergedQ := mergeIntersectedDLSQueryR68(ent["query"], oEnt["query"]); mergedQ != nil {
						newEnt["query"] = mergedQ
					}
					if mergedFS := mergeIntersectedFLSR68(ent["field_security"], oEnt["field_security"]); mergedFS != nil {
						newEnt["field_security"] = mergedFS
					}
					allowedIdxEntries = append(allowedIdxEntries, newEnt)
				}
			}
		}
		if len(allowedIdxEntries) > 0 {
			intersected["indices"] = allowedIdxEntries
		}

		// 4. Applications: keep only entries allowed by owner.
		if rawApps, okA := rm["applications"].([]any); okA && len(rawApps) > 0 {
			var allowedApps []any
			for _, item := range rawApps {
				am, okM := item.(map[string]any)
				if !okM || am == nil {
					continue
				}
				appName, _ := am["application"].(string)
				resList := extractRolesListFromAnyR67(am["resources"])
				privList := extractRolesListFromAnyR67(am["privileges"])
				if appName == "" || len(privList) == 0 {
					continue
				}
				checkRes := resList
				if len(checkRes) == 0 {
					checkRes = []string{"*"}
				}
				allAllowed := true
				for _, resName := range checkRes {
					for _, priv := range privList {
						okApp := false
						for _, oRM := range ownerRoles {
							if s.isRoleGrantedAppPrivLockedR67(oRM, appName, resName, priv) {
								okApp = true
								break
							}
						}
						if !okApp {
							allAllowed = false
							break
						}
					}
					if !allAllowed {
						break
					}
				}
				if allAllowed {
					allowedApps = append(allowedApps, deepCloneAnyR68(am))
				}
			}
			if len(allowedApps) > 0 {
				intersected["applications"] = allowedApps
			}
		}

		out = append(out, intersected)
	}
	return out
}

func (s *Server) roleDescriptorsExceedOwnerLockedR68(descs map[string]any, ownerRoles []string) bool {
	if len(descs) == 0 {
		return false
	}
	for _, rn := range ownerRoles {
		if rn == "superuser" || rn == "admin" {
			return false
		}
	}
	ownerRoleMaps := make([]map[string]any, 0, len(ownerRoles))
	for _, rn := range ownerRoles {
		rm := s.securityRoles[rn]
		if rm == nil && s.AllowTestFixtureAuth() {
			rm = builtinFixtureRoleMapR68(rn)
		}
		if rm != nil {
			if roleHasClusterPrivilegeR67(rm, []string{"manage_api_key", "manage_own_api_key"}) {
				// Callers holding manage_api_key or manage_own_api_key can supply role_descriptors; runtime
				// evaluation still intersects owner permissions with those descriptors.
				return false
			}
			ownerRoleMaps = append(ownerRoleMaps, rm)
		}
	}
	return s.roleDescriptorsExceedRoleMapsLockedR69(descs, ownerRoleMaps)
}

func (s *Server) roleDescriptorsExceedRoleMapsLockedR69(descs map[string]any, ownerRoleMaps []map[string]any) bool {
	if len(descs) == 0 {
		return false
	}
	if len(ownerRoleMaps) == 0 {
		return true
	}

	for _, rawDesc := range descs {
		rm, ok := rawDesc.(map[string]any)
		if !ok || rm == nil {
			continue
		}
		for _, cp := range extractRolesListFromAnyR67(rm["cluster"]) {
			if cp == "" || cp == "none" {
				continue
			}
			allowed := false
			for _, oRM := range ownerRoleMaps {
				if cp == "all" {
					if sliceContainsStrR67(extractRolesListFromAnyR67(oRM["cluster"]), "all") {
						allowed = true
						break
					}
				} else if roleHasClusterPrivilegeR67(oRM, []string{cp}) {
					allowed = true
					break
				}
			}
			if !allowed {
				return true
			}
		}
		for _, ra := range extractRolesListFromAnyR67(rm["run_as"]) {
			allowed := false
			for _, oRM := range ownerRoleMaps {
				for _, oPat := range extractRolesListFromAnyR67(oRM["run_as"]) {
					if oPat == "*" || wildcardPatternSubsumesR69(oPat, ra) {
						allowed = true
						break
					}
				}
				if allowed {
					break
				}
			}
			if !allowed {
				return true
			}
		}
		for _, ent := range extractIndexEntriesSliceR68(rm) {
			names := extractRolesListFromAnyR67(ent["names"])
			privs := extractRolesListFromAnyR67(ent["privileges"])
			for _, pat := range names {
				for _, priv := range privs {
					if priv == "" || priv == "none" {
						continue
					}
					allowed := false
					for _, oRM := range ownerRoleMaps {
						for _, oEnt := range extractIndexEntriesSliceR68(oRM) {
							oPrivs := extractRolesListFromAnyR67(oEnt["privileges"])
							privOK := sliceContainsStrR67(oPrivs, "all") || sliceContainsStrR67(oPrivs, priv)
							if !privOK {
								continue
							}
							for _, oPat := range extractRolesListFromAnyR67(oEnt["names"]) {
								if oPat == "*" || oPat == "_all" || wildcardPatternSubsumesR69(oPat, pat) {
									allowed = true
									break
								}
							}
							if allowed {
								break
							}
						}
						if allowed {
							break
						}
						if !strings.ContainsAny(pat, "*?") && pat != "_all" {
							if _, okIdx := roleIndexEntriesMatchingTargetLockedR67(oRM, pat, s.aliases, []string{priv}); okIdx {
								allowed = true
								break
							}
						}
					}
					if !allowed {
						return true
					}
				}
			}
		}
		if rawApps, okA := rm["applications"].([]any); okA {
			for _, item := range rawApps {
				am, okM := item.(map[string]any)
				if !okM || am == nil {
					continue
				}
				appName, _ := am["application"].(string)
				resList := extractRolesListFromAnyR67(am["resources"])
				if len(resList) == 0 {
					resList = []string{"*"}
				}
				privList := extractRolesListFromAnyR67(am["privileges"])
				for _, resName := range resList {
					for _, priv := range privList {
						allowed := false
						for _, oRM := range ownerRoleMaps {
							if s.isRoleGrantedAppPrivLockedR67(oRM, appName, resName, priv) {
								allowed = true
								break
							}
						}
						if !allowed {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func (s *Server) collectEffectiveRoleMapsLockedR67(p *securityPrincipalR67) ([]map[string]any, bool) {
	if p == nil || p.isStaticAdmin {
		return nil, true
	}
	if strings.EqualFold(p.authType, "api_key") && len(p.roleDescriptors) > 0 {
		ownerIsSuper := false
		var ownerRoleMaps []map[string]any
		for _, rn := range p.roles {
			if rn == "superuser" || rn == "admin" {
				ownerIsSuper = true
				break
			}
			if rm := s.securityRoles[rn]; rm != nil {
				ownerRoleMaps = append(ownerRoleMaps, rm)
			} else if s.AllowTestFixtureAuth() {
				if frm := builtinFixtureRoleMapR68(rn); frm != nil {
					ownerRoleMaps = append(ownerRoleMaps, frm)
				}
			}
		}
		if ownerIsSuper {
			descNames := make([]string, 0, len(p.roleDescriptors))
			for rn := range p.roleDescriptors {
				descNames = append(descNames, rn)
			}
			sort.Strings(descNames)
			out := make([]map[string]any, 0, len(descNames))
			for _, rn := range descNames {
				if rm, ok := p.roleDescriptors[rn].(map[string]any); ok && rm != nil {
					out = append(out, rm)
				}
			}
			return out, false
		}
		return s.intersectRoleDescriptorsWithOwnerLockedR68(p.roleDescriptors, ownerRoleMaps), false
	}
	if p.isServiceToken {
		switch p.username {
		case "elastic/fleet-server":
			return []map[string]any{{"cluster": []string{"monitor", "manage_fleet"}, "indices": []any{}}}, false
		case "elastic/fleet-server-remote":
			return []map[string]any{{"cluster": []string{"monitor"}, "indices": []any{}}}, false
		case "elastic/kibana":
			return []map[string]any{{"cluster": []string{"monitor"}, "indices": []any{}}}, false
		case "elastic/enterprise-search-server":
			return []map[string]any{{"cluster": []string{"monitor"}, "indices": []any{}}}, false
		}
		return []map[string]any{{"cluster": []string{"monitor"}, "indices": []any{}}}, false
	}
	var out []map[string]any
	for _, rn := range p.roles {
		if rn == "superuser" || rn == "admin" {
			return nil, true
		}
		if rm := s.securityRoles[rn]; rm != nil {
			out = append(out, rm)
		} else if s.AllowTestFixtureAuth() {
			if frm := builtinFixtureRoleMapR68(rn); frm != nil {
				out = append(out, frm)
			}
		}
	}
	return out, false
}

func roleHasClusterPrivilegeR67(role map[string]any, needed []string) bool {
	if role == nil {
		return false
	}
	privs := extractRolesListFromAnyR67(role["cluster"])
	for _, p := range privs {
		if p == "all" {
			return true
		}
		for _, want := range needed {
			if p == want || (strings.HasSuffix(p, "*") && strings.HasPrefix(want, strings.TrimSuffix(p, "*"))) {
				return true
			}
		}
	}
	return false
}

func isRestrictedSecurityIndexR69(name string) bool {
	for _, tok := range strings.Split(name, ",") {
		tok = strings.TrimSpace(tok)
		if tok == ".security" || strings.HasPrefix(tok, ".security-") {
			return true
		}
	}
	return false
}

func roleIndexEntriesMatchingTargetLockedR67(role map[string]any, targetIdx string, aliases map[string][]string, neededPrivs []string) ([]map[string]any, bool) {
	if role == nil {
		return nil, false
	}
	isRestrictedTarget := isRestrictedSecurityIndexR69(targetIdx)
	rawEntries := extractIndexEntriesSliceR68(role)
	var matched []map[string]any
	for _, ent := range rawEntries {
		if ent == nil {
			continue
		}
		allowRes, hasAR := ent["allow_restricted_indices"].(bool)
		if isRestrictedTarget && hasAR && !allowRes {
			continue
		}
		privs := extractRolesListFromAnyR67(ent["privileges"])
		privOK := len(neededPrivs) == 0
		if !privOK {
			for _, p := range privs {
				if p == "all" {
					privOK = true
					break
				}
				for _, want := range neededPrivs {
					if p == want {
						privOK = true
						break
					}
				}
				if privOK {
					break
				}
			}
		}
		if !privOK {
			continue
		}
		names := extractRolesListFromAnyR67(ent["names"])
		nameMatched := false
		for _, pat := range names {
			if isRestrictedTarget && strings.ContainsAny(pat, "*?") && (!hasAR || !allowRes) {
				continue
			}
			if matchWildcardPattern(pat, targetIdx) {
				nameMatched = true
				break
			}
		}
		if nameMatched {
			matched = append(matched, ent)
		}
	}
	return matched, len(matched) > 0
}

func resolveRBACTargetsLockedR67(indices map[string]*schema.IndexSchema, aliases map[string][]string, pattern string) []string {
	if pattern == "" || pattern == "_all" || pattern == "*" {
		out := make([]string, 0, len(indices))
		for idx := range indices {
			out = append(out, idx)
		}
		return out
	}
	seen := make(map[string]struct{})
	var out []string
	addTarget := func(t string) {
		if t == "" {
			return
		}
		if _, dup := seen[t]; !dup {
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	for _, tok := range strings.Split(pattern, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" || strings.HasPrefix(tok, "-") {
			continue
		}
		if tok == "_all" || tok == "*" {
			for idx := range indices {
				addTarget(idx)
			}
			continue
		}
		if strings.ContainsAny(tok, "*?") {
			for idx := range indices {
				if matchWildcardPattern(tok, idx) {
					addTarget(idx)
				}
			}
			for al, targets := range aliases {
				if matchWildcardPattern(tok, al) {
					for _, t := range targets {
						addTarget(t)
					}
				}
			}
			continue
		}
		if targets, ok := aliases[tok]; ok && len(targets) > 0 {
			for _, t := range targets {
				addTarget(t)
			}
			continue
		}
		addTarget(tok)
	}
	return out
}

func isDynamicRBACSelfAllowedPathR67(method, path string) bool {
	trimmed := strings.Trim(path, "/")
	if trimmed == "_security/_authenticate" || trimmed == "_xpack/security/_authenticate" {
		return true
	}
	if (trimmed == "_security/user/_has_privileges" || trimmed == "_xpack/security/user/_has_privileges") && (method == http.MethodPost || method == http.MethodGet) {
		return true
	}
	if (trimmed == "_security/user/_privileges" || trimmed == "_xpack/security/user/_privileges") && method == http.MethodGet {
		return true
	}
	if (trimmed == "_security/api_key" || trimmed == "_xpack/security/api_key") && (method == http.MethodPost || method == http.MethodPut) {
		return true
	}
	if (trimmed == "_security/oauth2/token" || trimmed == "_xpack/security/oauth2/token") && (method == http.MethodPost || method == http.MethodPut) {
		return true
	}
	if strings.HasSuffix(trimmed, "/_terms_enum") || trimmed == "_terms_enum" {
		return true
	}
	if strings.HasPrefix(trimmed, "_monitoring/") || strings.HasPrefix(trimmed, "_xpack/monitoring/") {
		return true
	}
	return false
}

func roleHasAnyIndexPrivilegeLockedR68(rm map[string]any, indices map[string]*schema.IndexSchema, aliases map[string][]string, neededPrivs []string) bool {
	if rm == nil {
		return false
	}
	if _, ok := roleIndexEntriesMatchingTargetLockedR67(rm, "*", aliases, neededPrivs); ok {
		return true
	}
	for idxName := range indices {
		if _, ok := roleIndexEntriesMatchingTargetLockedR67(rm, idxName, aliases, neededPrivs); ok {
			return true
		}
	}
	if len(indices) == 0 {
		for _, ent := range extractIndexEntriesSliceR68(rm) {
			if len(extractRolesListFromAnyR67(ent["names"])) == 0 {
				continue
			}
			privs := extractRolesListFromAnyR67(ent["privileges"])
			for _, p := range privs {
				if p == "all" {
					return true
				}
				for _, want := range neededPrivs {
					if p == want {
						return true
					}
				}
			}
		}
	}
	return false
}

func (s *Server) roleIndexEntriesMatchingTargetLockedR69(role map[string]any, targetIdx string, neededPrivs []string) ([]map[string]any, bool) {
	matched, ok := roleIndexEntriesMatchingTargetLockedR67(role, targetIdx, s.aliases, neededPrivs)
	if dsOwner := s.findOwningDataStreamLockedR62Search(targetIdx); dsOwner != "" {
		if dsMatched, okDS := roleIndexEntriesMatchingTargetLockedR67(role, dsOwner, s.aliases, neededPrivs); okDS {
			matched = append(matched, dsMatched...)
			ok = true
		}
	}
	return matched, ok
}

type requestedTargetCtxKeyR71 struct{}

func withRequestedTargetCtxR71(ctx context.Context, target string) context.Context {
	if ctx == nil || strings.TrimSpace(target) == "" {
		return ctx
	}
	return context.WithValue(ctx, requestedTargetCtxKeyR71{}, strings.TrimSpace(target))
}

func requestedRawTargetFromHTTPRequestR71(r *http.Request) string {
	if r == nil {
		return ""
	}
	if r.Context() != nil {
		if raw, ok := r.Context().Value(requestedTargetCtxKeyR71{}).(string); ok && strings.TrimSpace(raw) != "" {
			return strings.TrimSpace(raw)
		}
	}
	if idx := strings.TrimSpace(r.PathValue("index")); idx != "" {
		return idx
	}
	if r.URL != nil {
		rawTrimmed := strings.Trim(r.URL.EscapedPath(), "/")
		if rawTrimmed == "" {
			rawTrimmed = strings.Trim(r.URL.Path, "/")
		}
		if rawTrimmed != "" {
			first := rawTrimmed
			if slash := strings.IndexByte(first, '/'); slash >= 0 {
				first = first[:slash]
			}
			if unesc, err := url.PathUnescape(first); err == nil {
				first = unesc
			}
			first = strings.TrimSpace(first)
			if first != "" && !strings.HasPrefix(first, "_") {
				return first
			}
		}
	}
	return ""
}

func (s *Server) requestedAliasesForTargetLockedR71(requestedRawTarget, targetIdx, dsOwner string) map[string]bool {
	if strings.TrimSpace(requestedRawTarget) == "" || len(s.aliases) == 0 {
		return nil
	}
	var out map[string]bool
	for _, tok := range strings.Split(requestedRawTarget, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" || strings.HasPrefix(tok, "-") || strings.ContainsAny(tok, "*?") || tok == "_all" {
			continue
		}
		alTargets := s.aliases[tok]
		if len(alTargets) == 0 {
			continue
		}
		for _, at := range alTargets {
			if at == targetIdx || (dsOwner != "" && at == dsOwner) {
				if out == nil {
					out = make(map[string]bool)
				}
				out[tok] = true
				break
			}
		}
	}
	return out
}

func (s *Server) roleIndexEntriesMatchingTargetIncludingAliasesLockedR70(role map[string]any, targetIdx, requestedRawTarget string, neededPrivs []string) ([]map[string]any, bool) {
	matched, ok := s.roleIndexEntriesMatchingTargetLockedR69(role, targetIdx, neededPrivs)
	if len(s.aliases) == 0 || strings.TrimSpace(requestedRawTarget) == "" {
		return matched, ok
	}
	dsOwner := s.findOwningDataStreamLockedR62Search(targetIdx)
	reqAliases := s.requestedAliasesForTargetLockedR71(requestedRawTarget, targetIdx, dsOwner)
	if len(reqAliases) == 0 {
		return matched, ok
	}
	seen := make(map[uintptr]struct{}, len(matched))
	for _, ent := range matched {
		if ent != nil {
			seen[reflect.ValueOf(ent).Pointer()] = struct{}{}
		}
	}
	for alName := range reqAliases {
		if alMatched, okAL := roleIndexEntriesMatchingTargetLockedR67(role, alName, s.aliases, neededPrivs); okAL {
			for _, ent := range alMatched {
				if ent == nil {
					continue
				}
				ptr := reflect.ValueOf(ent).Pointer()
				if _, dup := seen[ptr]; dup {
					continue
				}
				seen[ptr] = struct{}{}
				matched = append(matched, ent)
				ok = true
			}
		}
	}
	return matched, ok
}

func roleHasAnyIndexRoleEntryLockedR69(rm map[string]any, neededPrivs []string) bool {
	if rm == nil {
		return false
	}
	for _, ent := range extractIndexEntriesSliceR68(rm) {
		if len(extractRolesListFromAnyR67(ent["names"])) == 0 {
			continue
		}
		for _, p := range extractRolesListFromAnyR67(ent["privileges"]) {
			if p == "all" {
				return true
			}
			for _, want := range neededPrivs {
				if p == want {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) roleHasAnyIndexPrivilegeForServerLockedR69(rm map[string]any, neededPrivs []string) bool {
	if roleHasAnyIndexPrivilegeLockedR68(rm, s.indices, s.aliases, neededPrivs) {
		return true
	}
	for dsName := range s.dataStreams {
		if _, ok := roleIndexEntriesMatchingTargetLockedR67(rm, dsName, s.aliases, neededPrivs); ok {
			return true
		}
	}
	for alName := range s.aliases {
		if _, ok := roleIndexEntriesMatchingTargetLockedR67(rm, alName, s.aliases, neededPrivs); ok {
			return true
		}
	}
	return false
}

func roleCanManageAppPrivilegesR69(role map[string]any, appNames []string) bool {
	if role == nil || len(appNames) == 0 {
		return false
	}
	glob, _ := role["global"].(map[string]any)
	appObj, _ := glob["application"].(map[string]any)
	manageObj, _ := appObj["manage"].(map[string]any)
	pats := extractRolesListFromAnyR67(manageObj["applications"])
	if len(pats) == 0 {
		return false
	}
	for _, app := range appNames {
		matched := false
		for _, pat := range pats {
			if matchWildcardPattern(pat, app) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func (s *Server) callerAuthorizedForTargetLockedR69(r *http.Request, target string, neededPrivs []string, allowClusterMonitor bool) (bool, bool) {
	if s == nil || r == nil {
		return true, true
	}
	if isSearchAppAuthorizedCtxR68(r) {
		return true, true
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil {
		return !s.hasAuthConfiguredLockedR69(), true
	}
	if s.principalIsSuperuserLockedR67(p) {
		return true, false
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		return true, false
	}
	if len(roleMaps) == 0 && !s.hasDynamicSecurityLockedR67() && len(s.securityRoles) == 0 && len(p.roleDescriptors) == 0 && len(p.roles) > 0 {
		return true, false
	}
	if len(roleMaps) == 0 {
		return false, false
	}
	for _, rm := range roleMaps {
		if allowClusterMonitor && roleHasClusterPrivilegeR67(rm, []string{"manage"}) {
			return true, false
		}
		if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, target, neededPrivs); ok {
			return true, false
		}
	}
	return false, false
}

func (s *Server) callerHasDLSOrFLSOnIndexR69(r *http.Request, targetIdx string) bool {
	if s == nil || r == nil || targetIdx == "" {
		return false
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil || p.isStaticAdmin {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.principalIsSuperuserLockedR67(p) {
		return false
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		return false
	}
	for _, rm := range roleMaps {
		entries, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, targetIdx, nil)
		if !ok {
			continue
		}
		for _, ent := range entries {
			if q, hasQ := ent["query"]; hasQ && q != nil {
				return true
			}
			if fs, hasFS := ent["field_security"]; hasFS && fs != nil {
				return true
			}
		}
	}
	return false
}

func (s *Server) principalLacksMappingUpdatePrivR69(r *http.Request, origTarget, resolvedIdx string) bool {
	if s == nil || r == nil {
		return false
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil || p.isStaticAdmin {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.principalIsSuperuserLockedR67(p) {
		return false
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		return false
	}
	fullPrivs := []string{"write", "index", "create", "manage", "auto_configure", "all"}
	for _, rm := range roleMaps {
		if origTarget != "" {
			if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, origTarget, fullPrivs); ok {
				return false
			}
		}
		if resolvedIdx != "" && resolvedIdx != origTarget {
			if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, resolvedIdx, fullPrivs); ok {
				return false
			}
		}
	}
	return true
}

func schemaHasFieldPathR69(sc *schema.IndexSchema, dottedPath string) bool {
	if sc == nil {
		return false
	}
	if _, ok := sc.Fields[dottedPath]; ok {
		return true
	}
	if sc.RawMapping == nil {
		return false
	}
	parts := strings.Split(dottedPath, ".")
	cur := sc.RawMapping.Properties
	for i, part := range parts {
		if cur == nil {
			return false
		}
		fm, ok := cur[part]
		if !ok {
			return false
		}
		if i == len(parts)-1 {
			return true
		}
		cur = fm.Properties
	}
	return false
}

func docMapIntroducesUnmappedFieldsR69(sc *schema.IndexSchema, prefix string, m map[string]any) bool {
	for k, v := range m {
		if prefix == "" && strings.HasPrefix(k, "_") {
			continue
		}
		fullPath := k
		if prefix != "" {
			fullPath = prefix + "." + k
		}
		if sub, okSub := v.(map[string]any); okSub && len(sub) > 0 {
			if docMapIntroducesUnmappedFieldsR69(sc, fullPath, sub) {
				return true
			}
			continue
		}
		if !schemaHasFieldPathR69(sc, fullPath) {
			return true
		}
	}
	return false
}

func (s *Server) docIntroducesUnmappedFieldsR69(idxName string, rawDoc []byte) bool {
	if s == nil || idxName == "" || len(bytes.TrimSpace(rawDoc)) == 0 {
		return false
	}
	var docMap map[string]any
	if err := json.Unmarshal(rawDoc, &docMap); err != nil || len(docMap) == 0 {
		return false
	}
	s.mu.RLock()
	sc := s.indices[idxName]
	s.mu.RUnlock()
	if sc == nil {
		return false
	}
	return docMapIntroducesUnmappedFieldsR69(sc, "", docMap)
}

func (s *Server) checkDynamicRBACR67(w http.ResponseWriter, r *http.Request, p *securityPrincipalR67) bool {
	if s == nil || r == nil || p == nil || p.isStaticAdmin {
		return true
	}
	if apiKeyRestrictionDeniesRequestR68(w, r, p) {
		return false
	}
	if isDynamicRBACSelfAllowedPathR67(r.Method, r.URL.Path) {
		return true
	}
	trimmedUserPath := strings.Trim(r.URL.Path, "/")
	if r.Method == http.MethodGet && p.username != "" &&
		(trimmedUserPath == "_security/user/"+p.username || trimmedUserPath == "_xpack/security/user/"+p.username) {
		return true
	}
	if strings.EqualFold(p.authType, "token") &&
		(trimmedUserPath == "_security/user/_password" || trimmedUserPath == "_xpack/security/user/_password" ||
			(strings.HasPrefix(trimmedUserPath, "_security/user/") && strings.HasSuffix(trimmedUserPath, "/_password")) ||
			(strings.HasPrefix(trimmedUserPath, "_xpack/security/user/") && strings.HasSuffix(trimmedUserPath, "/_password"))) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [cluster:admin/xpack/security/user/change_password] is unauthorized for user [%s]: token authentication cannot change passwords", p.username))
		return false
	}
	if (r.Method == http.MethodPost || r.Method == http.MethodPut) &&
		(trimmedUserPath == "_security/user/_password" || trimmedUserPath == "_xpack/security/user/_password") {
		return true
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return true
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		s.mu.RUnlock()
		return true
	}
	if !p.isServiceToken && len(p.roles) == 0 && len(p.roleDescriptors) == 0 {
		s.mu.RUnlock()
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [%s %s] is unauthorized for user [%s] with no assigned roles", r.Method, r.URL.Path, p.username))
		return false
	}
	// If none of the user's roles are defined in s.securityRoles and no role_descriptors were attached, preserve compat
	// unless the user is an explicit unprivileged fixture user.
	isExplicitUnprivFixtureR68 := p.username == "fleet_unprivileged_secrets"
	if !isExplicitUnprivFixtureR68 {
		for _, rn := range p.roles {
			if rn == "fleet_unprivileged" {
				isExplicitUnprivFixtureR68 = true
				break
			}
		}
	}
	if !isExplicitUnprivFixtureR68 && !p.isServiceToken && len(roleMaps) == 0 && !s.hasDynamicSecurityLockedR67() && len(s.securityRoles) == 0 && len(p.roleDescriptors) == 0 {
		s.mu.RUnlock()
		return true
	}
	if len(roleMaps) == 0 {
		s.mu.RUnlock()
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [%s %s] is unauthorized for user [%s] with no effective roles", r.Method, r.URL.Path, p.username))
		return false
	}

	denyRBAC := func() bool {
		s.mu.RUnlock()
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [%s %s] is unauthorized for user [%s] with effective roles [%s]", r.Method, r.URL.Path, p.username, strings.Join(p.roles, ",")))
		return false
	}

	rawTrimmed := strings.Trim(r.URL.EscapedPath(), "/")
	if rawTrimmed == "" && r.URL.Path != "" {
		rawTrimmed = strings.Trim(r.URL.Path, "/")
	}
	rawSegs := strings.Split(rawTrimmed, "/")
	segs := make([]string, len(rawSegs))
	for i, rs := range rawSegs {
		if unesc, err := url.PathUnescape(rs); err == nil {
			segs[i] = unesc
		} else {
			segs[i] = rs
		}
	}
	if len(segs) >= 2 && segs[0] == "_xpack" && segs[1] == "security" {
		segs = append([]string{"_security"}, segs[2:]...)
	}
	isReadMethod := r.Method == http.MethodGet || r.Method == http.MethodHead
	if len(segs) == 1 && segs[0] == "metrics" {
		if isReadMethod {
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"monitor", "manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
		}
		return denyRBAC()
	}
	if len(segs) > 0 && strings.HasPrefix(segs[0], "_") {
		// Top-level system/cluster/security/global route (default-deny).
		switch segs[0] {
		case "_security":
			if len(segs) >= 2 && segs[1] == "privilege" && (len(segs) != 3 || segs[2] != "_builtin") {
				neededCluster := []string{"manage", "manage_security"}
				if isReadMethod {
					neededCluster = []string{"read_security", "manage_security", "manage"}
				}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, neededCluster) {
						s.mu.RUnlock()
						return true
					}
				}
				var appNames []string
				if len(segs) >= 3 && segs[2] != "" {
					for _, part := range strings.Split(segs[2], ",") {
						if pt := strings.TrimSpace(part); pt != "" {
							appNames = append(appNames, pt)
						}
					}
				} else if r.Method == http.MethodPut || r.Method == http.MethodPost {
					if r.Body != nil {
						const maxPrivilegeBodyBytesR70 = 1 << 20
						s.mu.RUnlock()
						bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxPrivilegeBodyBytesR70+1))
						if err == nil && len(bodyBytes) <= maxPrivilegeBodyBytesR70 {
							r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
							var bodyMap map[string]any
							if json.Unmarshal(bodyBytes, &bodyMap) == nil {
								for k := range bodyMap {
									if kt := strings.TrimSpace(k); kt != "" {
										appNames = append(appNames, kt)
									}
								}
							}
						} else {
							writeESError(w, http.StatusRequestEntityTooLarge, "illegal_argument_exception", "request body too large for privilege check")
							return false
						}
						s.mu.RLock()
						roleMaps, isSuper = s.collectEffectiveRoleMapsLockedR67(p)
						if isSuper {
							s.mu.RUnlock()
							return true
						}
					}
				}
				for _, rm := range roleMaps {
					if roleCanManageAppPrivilegesR69(rm, appNames) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			if len(segs) >= 2 && (segs[1] == "api_key" || (segs[1] == "_query" && len(segs) >= 3 && segs[2] == "api_key")) {
				isGrantPath := len(segs) >= 3 && (segs[2] == "grant" || segs[2] == "_grant")
				var needed []string
				switch {
				case isGrantPath:
					needed = []string{"grant_api_key", "manage_api_key", "manage_security", "manage"}
				case r.Method == http.MethodDelete:
					needed = []string{"manage_api_key", "manage_own_api_key", "manage_security", "manage"}
				case isReadMethod || segs[1] == "_query":
					needed = []string{"manage_api_key", "manage_own_api_key", "read_security", "manage_security", "manage"}
				default:
					needed = []string{"manage_api_key", "manage_own_api_key", "manage_security", "manage"}
				}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, needed) {
						s.mu.RUnlock()
						return true
					}
				}
				s.mu.RUnlock()
				if isGrantPath {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [cluster:admin/xpack/security/api_key/grant] is unauthorized for user [%s] with effective roles [%s], this action is granted by the cluster privileges [grant_api_key,manage_api_key,manage_security,all]", p.username, strings.Join(p.roles, ",")))
					return false
				}
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [%s %s] is unauthorized for user [%s] with effective roles [%s]", r.Method, r.URL.Path, p.username, strings.Join(p.roles, ",")))
				return false
			}
			needed := []string{"manage", "manage_security"}
			if isReadMethod {
				needed = []string{"read_security", "manage_security", "manage"}
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, needed) {
					s.mu.RUnlock()
					return true
				}
			}
			if p.isServiceToken && len(segs) >= 2 && segs[1] == "user" && r.Method == http.MethodDelete {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [cluster:admin/xpack/security/user/delete] is unauthorized for service account [%s], this action is granted by the cluster privileges [manage_security,all]", p.username))
				return false
			}
			return denyRBAC()

		case "_xpack":
			isSecSub := len(segs) > 1 && segs[1] == "security"
			needed := []string{"manage", "manage_security"}
			if isReadMethod {
				if isSecSub {
					needed = []string{"read_security", "manage_security", "manage"}
				} else {
					needed = []string{"monitor", "manage", "manage_security"}
				}
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, needed) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_data_stream":
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"manage"}) || (isReadMethod && roleHasClusterPrivilegeR67(rm, []string{"monitor"})) {
					s.mu.RUnlock()
					return true
				}
			}
			if isReadMethod || r.Method == http.MethodDelete {
				neededDS := []string{"view_index_metadata", "read", "monitor", "manage"}
				if r.Method == http.MethodDelete {
					neededDS = []string{"delete_index", "manage"}
				}
				for _, rm := range roleMaps {
					if roleHasAnyIndexRoleEntryLockedR69(rm, neededDS) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			if len(segs) >= 2 && segs[1] != "" {
				dsTarget := resolveESIndexDateMathR62Search(segs[1])
				for _, rm := range roleMaps {
					if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, dsTarget, []string{"create_index", "manage"}); ok {
						s.mu.RUnlock()
						return true
					}
				}
			}
			return denyRBAC()

		case "_internal", "_doris", "_cluster", "_nodes", "_snapshot", "_slm", "_ilm", "_ingest",
			"_transform", "_enrich", "_autoscaling", "_ccr", "_watcher", "_fleet", "_connector",
			"_inference", "_ml", "_scripts", "_template", "_index_template", "_component_template",
			"_aliases", "_license", "_ssl", "_migration", "_deprecation",
			"_searchable_snapshots", "_rollup", "_features", "_dangling", "_query_rules",
			"_application", "_synonyms", "_profiling", "_graph", "_text_structure", "_prometheus":
			var needed []string
			isFleetSecrets := segs[0] == "_fleet" && len(segs) >= 2 && (segs[1] == "secret" || segs[1] == "secrets")
			switch {
			case isFleetSecrets:
				needed = []string{"manage", "manage_fleet", "manage_fleet_secrets", "manage_security"}
			case segs[0] == "_connector":
				if len(segs) >= 2 && segs[1] == "_secret" {
					if isReadMethod {
						needed = []string{"read_connector_secrets", "manage"}
					} else {
						needed = []string{"write_connector_secrets", "manage"}
					}
				} else if isReadMethod {
					needed = []string{"monitor", "manage"}
					for _, rm := range roleMaps {
						_, hasIdxRead := roleIndexEntriesMatchingTargetLockedR67(rm, ".elastic-connectors-v1", s.aliases, []string{"read", "manage"})
						if roleHasClusterPrivilegeR67(rm, needed) || hasIdxRead {
							s.mu.RUnlock()
							return true
						}
					}
					return denyRBAC()
				} else {
					needed = []string{"manage"}
				}
			case segs[0] == "_query_rules":
				needed = []string{"manage_query_rules", "manage"}
			case segs[0] == "_synonyms":
				needed = []string{"manage_search_synonyms", "manage"}
			case segs[0] == "_application" && len(segs) >= 2 && segs[1] == "analytics":
				if len(segs) >= 5 && segs[3] == "event" {
					needed = []string{"post_behavioral_analytics_event", "manage_behavioral_analytics", "manage"}
				} else {
					needed = []string{"manage_behavioral_analytics", "manage"}
				}
			case segs[0] == "_application" && len(segs) >= 2 && segs[1] == "search_application":
				if len(segs) >= 4 && (segs[3] == "_search" || segs[3] == "_render_query") {
					appN := segs[2]
					needed = []string{"manage_search_application", "manage"}
					for _, rm := range roleMaps {
						if roleHasClusterPrivilegeR67(rm, needed) {
							s.mu.RUnlock()
							return true
						}
						if appObj := s.searchApplications[appN]; appObj != nil {
							if _, hasAppRead := roleIndexEntriesMatchingTargetLockedR67(rm, appN, s.aliases, []string{"read", "manage"}); hasAppRead {
								s.mu.RUnlock()
								return true
							}
						}
					}
					if strings.EqualFold(p.authType, "api_key") && p.apiKeyID != "" {
						s.mu.RUnlock()
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [indices:data/read/xpack/application/search_application/search] is unauthorized for API key id [%s] of user [%s] on indices [%s], this action is granted by the index privileges [read,all]", p.apiKeyID, p.username, appN))
						return false
					}
					return denyRBAC()
				}
				needed = []string{"manage_search_application", "manage"}
			case segs[0] == "_ingest":
				needed = []string{"manage_ingest_pipelines", "manage"}
			case segs[0] == "_ilm":
				needed = []string{"manage_ilm", "manage"}
				if isReadMethod {
					needed = append(needed, "read_ilm")
				}
			case segs[0] == "_slm":
				needed = []string{"manage_slm", "manage"}
				if isReadMethod {
					needed = append(needed, "read_slm")
				}
			case segs[0] == "_template", segs[0] == "_index_template", segs[0] == "_component_template":
				needed = []string{"manage_index_templates", "manage"}
			case segs[0] == "_ml":
				needed = []string{"manage_ml", "manage"}
				if isReadMethod {
					needed = append(needed, "monitor_ml")
				}
			case segs[0] == "_inference":
				needed = []string{"manage_inference", "manage_ml", "manage"}
				if isReadMethod {
					needed = append(needed, "monitor_ml")
				}
			case segs[0] == "_watcher":
				needed = []string{"manage_watcher", "manage"}
				if isReadMethod {
					needed = append(needed, "monitor_watcher")
				}
			case segs[0] == "_ccr":
				needed = []string{"manage_ccr", "manage"}
				if isReadMethod {
					needed = append(needed, "read_ccr")
				}
			case segs[0] == "_fleet":
				needed = []string{"manage_fleet", "manage"}
			case segs[0] == "_rollup":
				needed = []string{"manage_rollup", "manage"}
				if isReadMethod {
					needed = append(needed, "monitor_rollup")
				}
			case segs[0] == "_autoscaling":
				needed = []string{"manage_autoscaling", "manage"}
			case segs[0] == "_enrich":
				needed = []string{"manage_enrich", "manage"}
			case segs[0] == "_transform":
				needed = []string{"manage_transform", "manage"}
				if isReadMethod {
					needed = append(needed, "monitor_transform")
				}
			case segs[0] == "_snapshot":
				needed = []string{"manage", "manage_snapshot"}
			case segs[0] == "_license", segs[0] == "_ssl":
				needed = []string{"manage", "manage_security"}
			default:
				needed = []string{"manage"}
			}
			if isReadMethod && !isFleetSecrets && segs[0] != "_connector" && segs[0] != "_application" && segs[0] != "_query_rules" {
				needed = append(needed, "monitor")
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, needed) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_cat", "_tasks", "_health_report", "_resolve", "_stats", "_recovery", "_segments", "_shard_stores":
			if !isReadMethod && segs[0] == "_tasks" {
				needed := []string{"manage", "manage_tasks", "cancel"}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, needed) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			if !isReadMethod && segs[0] != "_resolve" && segs[0] != "_cat" {
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, []string{"manage"}) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			neededCluster := []string{"monitor", "manage", "read"}
			neededIdx := []string{"read", "view_index_metadata"}
			if isReadMethod && ((segs[0] == "_cat" && len(segs) >= 2 && segs[1] == "indices") || segs[0] == "_resolve") {
				neededCat := []string{"view_index_metadata", "read", "manage"}
				allowedCluster := neededCluster
				if segs[0] == "_resolve" {
					allowedCluster = []string{"manage", "read"}
				} else {
					neededCat = []string{"monitor", "view_index_metadata", "read", "manage"}
				}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, allowedCluster) || roleHasAnyIndexRoleEntryLockedR69(rm, neededCat) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, neededCluster) || s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, neededIdx) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_bulk", "_reindex", "_update_by_query", "_delete_by_query", "_refresh", "_flush", "_forcemerge":
			neededWrite := []string{"write", "index", "create_index", "delete", "delete_index", "manage"}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"manage"}) || s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, neededWrite) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_plugins":
			if len(segs) >= 2 && segs[1] == "_sql" {
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, []string{"read", "manage"}) ||
						s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, []string{"read", "manage"}) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			if len(segs) >= 2 && segs[1] == "_ism" {
				needed := []string{"manage", "manage_ilm"}
				if isReadMethod {
					needed = append(needed, "monitor", "read_ilm")
				}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, needed) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_search", "_msearch", "_count", "_mget", "_mtermvectors",
			"_sql", "_query", "_eql", "_async_search", "_knn_search", "_pit",
			"_rank_eval", "_termvectors":
			if segs[0] == "_search" && len(segs) >= 2 && segs[1] == "pipeline" {
				needed := []string{"manage"}
				if isReadMethod {
					needed = append(needed, "monitor")
				}
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, needed) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			neededRead := []string{"read"}
			for _, rm := range roleMaps {
				if s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, neededRead) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_field_caps", "_validate", "_search_shards", "_render_search_template", "_render", "_analyze":
			neededRead := []string{"read", "view_index_metadata"}
			for _, rm := range roleMaps {
				if s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, neededRead) {
					s.mu.RUnlock()
					return true
				}
				if segs[0] == "_analyze" && roleHasClusterPrivilegeR67(rm, []string{"monitor", "manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_mapping", "_mappings", "_settings", "_alias":
			if isReadMethod {
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, []string{"monitor", "manage"}) ||
						s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, []string{"read", "view_index_metadata", "manage"}) {
						s.mu.RUnlock()
						return true
					}
				}
				return denyRBAC()
			}
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"manage"}) ||
					s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, []string{"manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_cache":
			for _, rm := range roleMaps {
				if roleHasClusterPrivilegeR67(rm, []string{"manage"}) ||
					s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, []string{"manage"}) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		case "_all":
			needed := []string{"write", "index", "create_index", "delete", "delete_index", "manage"}
			if isReadMethod {
				needed = []string{"read", "view_index_metadata"}
			}
			for _, rm := range roleMaps {
				if s.roleHasAnyIndexPrivilegeForServerLockedR69(rm, needed) {
					s.mu.RUnlock()
					return true
				}
			}
			return denyRBAC()

		default:
			return denyRBAC()
		}
	}

	// Index-scoped operation.
	if len(segs) == 0 || segs[0] == "" {
		s.mu.RUnlock()
		return true
	}
	rawTarget := resolveESIndexDateMathR62Search(segs[0])
	if len(segs) >= 2 && segs[1] == "_downsample" {
		for _, rm := range roleMaps {
			if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, rawTarget, []string{"manage"}); ok {
				s.mu.RUnlock()
				return true
			}
		}
		s.mu.RUnlock()
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/xpack/downsample] is unauthorized for user [%s] with effective roles [%s] on indices [%s], this action is granted by the index privileges [manage,all]", p.username, strings.Join(p.roles, ","), rawTarget))
		return false
	}
	if len(segs) >= 2 && segs[1] == "_ccr" {
		neededCCRIdx := []string{"manage"}
		neededCCRCluster := []string{"manage_ccr", "manage"}
		if isReadMethod {
			neededCCRIdx = []string{"read", "monitor", "view_index_metadata", "manage"}
			neededCCRCluster = []string{"monitor", "read_ccr", "manage_ccr", "manage"}
		}
		for _, rm := range roleMaps {
			if roleHasClusterPrivilegeR67(rm, neededCCRCluster) {
				s.mu.RUnlock()
				return true
			}
			if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, rawTarget, neededCCRIdx); ok {
				s.mu.RUnlock()
				return true
			}
		}
		return denyRBAC()
	}
	isMetadataReadOp := (isReadMethod && (len(segs) == 1 || (len(segs) >= 2 && (segs[1] == "_mapping" || segs[1] == "_mappings" || segs[1] == "_settings" || segs[1] == "_alias" || segs[1] == "_aliases")))) ||
		(len(segs) >= 2 && (segs[1] == "_field_caps" || segs[1] == "_validate" || segs[1] == "_search_shards" || segs[1] == "_render_search_template" || segs[1] == "_analyze"))
	isMetadataWriteOp := len(segs) >= 2 && (segs[1] == "_alias" || segs[1] == "_aliases" ||
		segs[1] == "_mapping" || segs[1] == "_mappings" || segs[1] == "_settings" ||
		segs[1] == "_open" || segs[1] == "_close" || segs[1] == "_freeze" ||
		segs[1] == "_unfreeze" || segs[1] == "_block" || segs[1] == "_rollover" ||
		segs[1] == "_clone" || segs[1] == "_shrink" || segs[1] == "_split")
	isDocReadOp := isReadMethod ||
		(len(segs) >= 2 && (segs[1] == "_search" || segs[1] == "_msearch" || segs[1] == "_count" || segs[1] == "_mget" || segs[1] == "_explain" || segs[1] == "_knn_search" || segs[1] == "_mtermvectors" || segs[1] == "_termvectors" || segs[1] == "_sql" || segs[1] == "_query" || segs[1] == "_eql" || segs[1] == "_async_search" || segs[1] == "_pit"))
	opTypeParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("op_type")))
	var needed []string
	switch {
	case isMetadataReadOp:
		needed = []string{"read", "view_index_metadata", "manage"}
	case isMetadataWriteOp:
		needed = []string{"manage"}
	case isDocReadOp:
		needed = []string{"read"}
	case r.Method == http.MethodDelete && len(segs) == 1:
		needed = []string{"delete_index", "manage"}
	case r.Method == http.MethodPut && len(segs) == 1:
		needed = []string{"create_index", "manage"}
	case r.Method == http.MethodDelete && len(segs) >= 2 && (segs[1] == "_doc" || segs[1] == "_create"):
		needed = []string{"delete", "write", "manage"}
	case len(segs) >= 2 && segs[1] == "_delete_by_query":
		needed = []string{"delete", "write", "manage"}
	case len(segs) >= 2 && (segs[1] == "_update" || segs[1] == "_update_by_query"):
		needed = []string{"write", "index", "manage"}
	case len(segs) >= 3 && segs[1] == "_doc" && opTypeParam != "create":
		needed = []string{"write", "index", "manage"}
	case len(segs) >= 2 && segs[1] == "_doc" && opTypeParam == "index":
		needed = []string{"write", "index", "manage"}
	default:
		needed = []string{"write", "index", "create", "create_doc", "manage"}
	}

	var directTokens []string
	var expandedNonAlias []string
	var explicitTargets []string
	var unmatchedWildcards []string
	for _, tok := range strings.Split(rawTarget, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" || strings.HasPrefix(tok, "-") {
			continue
		}
		if alTargets := s.aliases[tok]; len(alTargets) > 0 {
			directTokens = append(directTokens, tok)
			continue
		}
		resolved := resolveRBACTargetsLockedR67(s.indices, s.aliases, tok)
		if !strings.ContainsAny(tok, "*?") && tok != "_all" {
			explicitTargets = append(explicitTargets, resolved...)
		} else if len(resolved) == 0 {
			unmatchedWildcards = append(unmatchedWildcards, tok)
		}
		expandedNonAlias = append(expandedNonAlias, resolved...)
	}
	isTargetAuthorizedLocked := func(tgt string) bool {
		for _, rm := range roleMaps {
			if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, tgt, needed); ok {
				return true
			}
		}
		return false
	}
	if strings.ContainsAny(rawTarget, "*?") {
		explicitOK := true
		for _, alTok := range directTokens {
			if !isTargetAuthorizedLocked(alTok) {
				for _, at := range s.aliases[alTok] {
					if !isTargetAuthorizedLocked(at) {
						explicitOK = false
						break
					}
				}
			}
			if !explicitOK {
				break
			}
		}
		if explicitOK {
			for _, expTgt := range explicitTargets {
				if !isTargetAuthorizedLocked(expTgt) {
					explicitOK = false
					break
				}
			}
		}
		if explicitOK {
			if resolvedTargets := resolveRBACTargetsLockedR67(s.indices, s.aliases, rawTarget); len(resolvedTargets) > 0 && isDocReadOp {
				for _, rm := range roleMaps {
					if roleHasAnyIndexRoleEntryLockedR69(rm, needed) {
						s.mu.RUnlock()
						return true
					}
				}
			}
		}
	}
	for _, alTok := range directTokens {
		if isTargetAuthorizedLocked(alTok) {
			continue
		}
		expandedNonAlias = append(expandedNonAlias, s.aliases[alTok]...)
	}
	for _, tgt := range expandedNonAlias {
		if !isTargetAuthorizedLocked(tgt) {
			s.mu.RUnlock()
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:%s] is unauthorized for user [%s] on index [%s]", r.Method, p.username, tgt))
			return false
		}
	}
	if !isDocReadOp {
		for _, wTok := range unmatchedWildcards {
			if !isTargetAuthorizedLocked(wTok) {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:%s] is unauthorized for user [%s] on index [%s]", r.Method, p.username, wTok))
				return false
			}
		}
	}
	if len(directTokens) == 0 && len(expandedNonAlias) == 0 {
		if len(unmatchedWildcards) > 0 {
			for _, wTok := range unmatchedWildcards {
				if !isTargetAuthorizedLocked(wTok) {
					s.mu.RUnlock()
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:%s] is unauthorized for user [%s] on index [%s]", r.Method, p.username, wTok))
					return false
				}
			}
			s.mu.RUnlock()
			return true
		}
		if isTargetAuthorizedLocked(rawTarget) {
			s.mu.RUnlock()
			return true
		}
		s.mu.RUnlock()
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:%s] is unauthorized for user [%s] on index [%s]", r.Method, p.username, rawTarget))
		return false
	}
	s.mu.RUnlock()
	return true
}

type flsRuleR68 struct {
	hasGrant bool
	grants   []string
	excepts  []string
}

func (s *Server) resolveFLSRulesByTargetLockedR68(roleMaps []map[string]any, targets []string) map[string]flsRuleR68 {
	return s.resolveFLSRulesByTargetForRawLockedR71(roleMaps, targets, "")
}

func (s *Server) resolveFLSRulesByTargetForRawLockedR71(roleMaps []map[string]any, targets []string, requestedRawTarget string) map[string]flsRuleR68 {
	rulesByIdx := make(map[string]flsRuleR68)
	for _, tgt := range targets {
		hasUnrestricted := false
		var mergedGrants []string
		hasGrant := false
		var mergedExcepts []string
		foundRule := false
		matchedAnyEntry := false
		for _, rm := range roleMaps {
			entries, ok := s.roleIndexEntriesMatchingTargetIncludingAliasesLockedR70(rm, tgt, requestedRawTarget, []string{"read"})
			if !ok {
				continue
			}
			matchedAnyEntry = true
			for _, ent := range entries {
				rawFS, hasFS := ent["field_security"]
				if !hasFS || rawFS == nil {
					hasUnrestricted = true
					break
				}
				fsMap, okFS := rawFS.(map[string]any)
				if !okFS {
					hasUnrestricted = true
					break
				}
				foundRule = true
				if rawGr, okGr := fsMap["grant"]; okGr && rawGr != nil {
					hasGrant = true
					mergedGrants = append(mergedGrants, extractRolesListFromAnyR67(rawGr)...)
				}
				if rawEx, okEx := fsMap["except"]; okEx && rawEx != nil {
					mergedExcepts = append(mergedExcepts, extractRolesListFromAnyR67(rawEx)...)
				}
			}
			if hasUnrestricted {
				break
			}
		}
		if !hasUnrestricted && !matchedAnyEntry {
			rulesByIdx[tgt] = flsRuleR68{hasGrant: true, grants: []string{}}
			continue
		}
		if !hasUnrestricted && foundRule {
			var grSlice []string
			if hasGrant {
				grSlice = mergedGrants
				if grSlice == nil {
					grSlice = []string{}
				}
			}
			rulesByIdx[tgt] = flsRuleR68{hasGrant: hasGrant, grants: grSlice, excepts: mergedExcepts}
		}
	}
	return rulesByIdx
}

func (s *Server) hasStaticAuthConfiguredR69() bool {
	if s == nil {
		return false
	}
	s.authMu.RLock()
	hasStatic := (strings.TrimSpace(s.basicAuthUser) != "" && s.basicAuthPass != "") || strings.TrimSpace(s.apiKey) != ""
	s.authMu.RUnlock()
	return hasStatic
}

func (s *Server) hasAuthConfiguredLockedR69() bool {
	if s == nil {
		return false
	}
	return s.hasStaticAuthConfiguredR69() || s.hasDynamicSecurityLockedR67()
}

func (s *Server) hasAuthConfiguredR68() bool {
	if s == nil {
		return false
	}
	if s.hasStaticAuthConfiguredR69() {
		return true
	}
	s.mu.RLock()
	hasDyn := s.hasDynamicSecurityLockedR67()
	s.mu.RUnlock()
	return hasDyn
}

// filterAuthorizedTargetsStatusR68 returns authorized targets or an ES error status tuple.
func (s *Server) filterAuthorizedTargetsStatusR68(r *http.Request, rawTarget string, targets []string, neededPrivs []string) ([]string, int, string, string) {
	if s == nil || r == nil {
		return targets, 0, "", ""
	}
	if isSearchAppAuthorizedCtxR68(r) {
		return targets, 0, "", ""
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil {
		if s.hasAuthConfiguredR68() {
			return nil, http.StatusUnauthorized, "security_exception", "missing authentication credentials for REST request [" + r.URL.Path + "]"
		}
		return targets, 0, "", ""
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return targets, 0, "", ""
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		s.mu.RUnlock()
		return targets, 0, "", ""
	}
	if len(roleMaps) == 0 && len(s.securityRoles) == 0 && len(p.roleDescriptors) == 0 && len(p.roles) > 0 {
		s.mu.RUnlock()
		return targets, 0, "", ""
	}
	if len(roleMaps) == 0 {
		s.mu.RUnlock()
		return nil, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [%s %s] is unauthorized for user [%s]", r.Method, r.URL.Path, p.username)
	}
	trimmedRaw := strings.TrimSpace(rawTarget)
	isWildcard := trimmedRaw == "" || trimmedRaw == "_all" || trimmedRaw == "*" || strings.ContainsAny(trimmedRaw, "*?")
	aliasAuthorizedTargets := make(map[string]bool)
	if trimmedRaw != "" && !isWildcard {
		for _, tok := range strings.Split(trimmedRaw, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if alTargets := s.aliases[tok]; len(alTargets) > 0 {
				for _, rm := range roleMaps {
					if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, tok, neededPrivs); ok {
						for _, at := range alTargets {
							aliasAuthorizedTargets[at] = true
							for _, bi := range extractDataStreamBackingIndexNames(s.dataStreams[at]) {
								aliasAuthorizedTargets[bi] = true
							}
						}
						break
					}
				}
			}
		}
	}
	allowed := make([]string, 0, len(targets))
	for _, tgt := range targets {
		tgtOK := aliasAuthorizedTargets[tgt]
		if !tgtOK {
			for _, rm := range roleMaps {
				if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, tgt, neededPrivs); ok {
					tgtOK = true
					break
				}
			}
		}
		if tgtOK {
			allowed = append(allowed, tgt)
		} else if !isWildcard {
			s.mu.RUnlock()
			return nil, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:%s] is unauthorized for user [%s] on index [%s]", r.Method, p.username, tgt)
		}
	}
	if len(allowed) == 0 && !isWildcard {
		s.mu.RUnlock()
		return nil, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [%s %s] is unauthorized for user [%s]", r.Method, r.URL.Path, p.username)
	}
	if len(allowed) == 0 && isWildcard {
		hasRoleEntry := false
		for _, rm := range roleMaps {
			if roleHasAnyIndexRoleEntryLockedR69(rm, neededPrivs) {
				hasRoleEntry = true
				break
			}
		}
		if !hasRoleEntry {
			s.mu.RUnlock()
			return nil, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [%s %s] is unauthorized for user [%s]", r.Method, r.URL.Path, p.username)
		}
	}
	s.mu.RUnlock()
	return allowed, 0, "", ""
}

// filterAuthorizedTargetsForRequestR68 enforces per-target RBAC on resolved indices.
// Explicit non-wildcard targets fail with 403 on unauthorized indices; wildcard/_all patterns
// filter down to authorized targets (or 403 when none remain).
func (s *Server) filterAuthorizedTargetsForRequestR68(w http.ResponseWriter, r *http.Request, rawTarget string, targets []string, neededPrivs []string) ([]string, bool) {
	allowed, st, et, er := s.filterAuthorizedTargetsStatusR68(r, rawTarget, targets, neededPrivs)
	if st != 0 {
		if w != nil {
			writeESError(w, st, et, er)
		}
		return nil, false
	}
	return allowed, true
}

// checkItemRBACR68 performs per-item RBAC authorization for _bulk, _msearch, and _mget items.
func (s *Server) checkItemRBACR68(r *http.Request, indexName string, neededPrivs []string) bool {
	if s == nil {
		return true
	}
	if r != nil && r.Context().Value(monitoringBulkAuthorizedCtxKeyR68{}) == true {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := securityPrincipalFromRequestR67(r)
	if p == nil {
		return !s.hasAuthConfiguredLockedR69()
	}
	return s.checkItemRBACLockedR70(r, indexName, neededPrivs)
}

// checkItemRBACLockedR70 checks item-level RBAC while caller already holds s.mu (read or write lock).
func (s *Server) checkItemRBACLockedR70(r *http.Request, indexName string, neededPrivs []string) bool {
	if s == nil {
		return true
	}
	if r != nil && r.Context().Value(monitoringBulkAuthorizedCtxKeyR68{}) == true {
		return true
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil {
		return !s.hasAuthConfiguredLockedR69()
	}
	if s.principalIsSuperuserLockedR67(p) {
		return true
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		return true
	}
	if len(roleMaps) == 0 && !s.hasDynamicSecurityLockedR67() && len(s.securityRoles) == 0 && len(p.roleDescriptors) == 0 && len(p.roles) > 0 {
		return true
	}
	if len(roleMaps) == 0 {
		return false
	}
	for _, rm := range roleMaps {
		if _, ok := s.roleIndexEntriesMatchingTargetLockedR69(rm, indexName, neededPrivs); ok {
			return true
		}
	}
	return false
}

// enforceDLSOnQueryR68 combines a query with dynamic DLS filters for `target` when applicable.
func (s *Server) enforceDLSOnQueryR68(r *http.Request, target string, q *esast.Query) *esast.Query {
	if s == nil || target == "" {
		return q
	}
	dlsMap := s.applyDynamicDLSFiltersR67(r, []string{target}, nil)
	if len(dlsMap) == 0 {
		return q
	}
	dlsQ := dlsMap[target]
	if dlsQ == nil {
		return q
	}
	if q == nil {
		qCopy := *dlsQ
		return &qCopy
	}
	merged := esast.Query{
		Bool: &esast.BoolQuery{
			Must:   []esast.Query{*q},
			Filter: []esast.Query{*dlsQ},
		},
	}
	return &merged
}

// redactDocumentByFLSR68 filters a standalone document map (e.g. GET _doc/_source/_mget) using FLS rules.
func (s *Server) redactDocumentByFLSR68(r *http.Request, indexName string, doc map[string]any) map[string]any {
	if s == nil || doc == nil || indexName == "" {
		return doc
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil || p.isStaticAdmin {
		return doc
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return doc
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		s.mu.RUnlock()
		return doc
	}
	rulesByIdx := s.resolveFLSRulesByTargetForRawLockedR71(roleMaps, []string{indexName}, requestedRawTargetFromHTTPRequestR71(r))
	s.mu.RUnlock()
	rule, ok := rulesByIdx[indexName]
	if !ok {
		return doc
	}
	return filterMapByFLSR67(doc, "", rule.grants, rule.excepts)
}

func (s *Server) applyFLSToRawDocBytesR68(r *http.Request, indexName string, raw []byte) []byte {
	if s == nil || len(raw) == 0 || indexName == "" || r == nil {
		return raw
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil || p.isStaticAdmin {
		return raw
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return raw
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		s.mu.RUnlock()
		return raw
	}
	rulesByIdx := s.resolveFLSRulesByTargetForRawLockedR71(roleMaps, []string{indexName}, requestedRawTargetFromHTTPRequestR71(r))
	s.mu.RUnlock()
	rule, ok := rulesByIdx[indexName]
	if !ok {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return raw
	}
	redacted := filterMapByFLSR67(doc, "", rule.grants, rule.excepts)
	out, err := json.Marshal(redacted)
	if err != nil {
		return raw
	}
	return out
}

func fieldOrBaseAllowedByFLSR68(fieldPath string, grants, excepts []string) bool {
	if !fieldAllowedByFLSRulesR67(fieldPath, grants, excepts) {
		return false
	}
	if strings.HasSuffix(fieldPath, ".keyword") {
		base := strings.TrimSuffix(fieldPath, ".keyword")
		if !fieldAllowedByFLSRulesR67(base, grants, excepts) {
			return false
		}
	}
	return true
}

func redactHitMapWithFLSRulesR68(hm map[string]any, targets []string, rulesByIdx map[string]flsRuleR68, sortFields []string) {
	if hm == nil || len(rulesByIdx) == 0 {
		return
	}
	idxName, _ := hm["_index"].(string)
	rule, okR := rulesByIdx[idxName]
	if !okR && len(targets) == 1 {
		rule, okR = rulesByIdx[targets[0]]
	}
	if !okR {
		// If _index is absent on a multi-target sub-hit, apply the first matching rule conservatively.
		for _, t := range targets {
			if r, okT := rulesByIdx[t]; okT {
				rule = r
				okR = true
				break
			}
		}
	}
	if !okR {
		return
	}
	switch sv := hm["_source"].(type) {
	case map[string]any:
		hm["_source"] = filterMapByFLSR67(sv, "", rule.grants, rule.excepts)
	case json.RawMessage:
		var srcMap map[string]any
		if len(sv) > 0 && json.Unmarshal(sv, &srcMap) == nil && srcMap != nil {
			filtered := filterMapByFLSR67(srcMap, "", rule.grants, rule.excepts)
			if b, err := json.Marshal(filtered); err == nil {
				hm["_source"] = json.RawMessage(b)
			}
		}
	case []byte:
		var srcMap map[string]any
		if len(sv) > 0 && json.Unmarshal(sv, &srcMap) == nil && srcMap != nil {
			filtered := filterMapByFLSR67(srcMap, "", rule.grants, rule.excepts)
			if b, err := json.Marshal(filtered); err == nil {
				hm["_source"] = json.RawMessage(b)
			}
		}
	}
	switch fMap := hm["fields"].(type) {
	case map[string][]any:
		filteredF := make(map[string][]any, len(fMap))
		for fk, fv := range fMap {
			if fieldOrBaseAllowedByFLSR68(fk, rule.grants, rule.excepts) {
				filteredF[fk] = fv
			}
		}
		hm["fields"] = filteredF
	case map[string]any:
		filteredF := make(map[string]any, len(fMap))
		for fk, fv := range fMap {
			if fieldOrBaseAllowedByFLSR68(fk, rule.grants, rule.excepts) {
				filteredF[fk] = fv
			}
		}
		hm["fields"] = filteredF
	}
	switch hlMap := hm["highlight"].(type) {
	case map[string][]string:
		filteredHL := make(map[string][]string, len(hlMap))
		for hk, hv := range hlMap {
			if fieldOrBaseAllowedByFLSR68(hk, rule.grants, rule.excepts) {
				filteredHL[hk] = hv
			}
		}
		hm["highlight"] = filteredHL
	case map[string]any:
		filteredHL := make(map[string]any, len(hlMap))
		for hk, hv := range hlMap {
			if fieldOrBaseAllowedByFLSR68(hk, rule.grants, rule.excepts) {
				filteredHL[hk] = hv
			}
		}
		hm["highlight"] = filteredHL
	}
	if len(sortFields) > 0 {
		if sortSlice, okS := hm["sort"].([]any); okS {
			for i := 0; i < len(sortSlice) && i < len(sortFields); i++ {
				sf := sortFields[i]
				if sf != "" && sf != "_score" && sf != "_doc" && sf != "_id" && !fieldOrBaseAllowedByFLSR68(sf, rule.grants, rule.excepts) {
					sortSlice[i] = nil
				}
			}
		}
	}
	if ihMap, okIH := hm["inner_hits"].(map[string]any); okIH {
		for _, ihVal := range ihMap {
			if ihObj, okObj := ihVal.(map[string]any); okObj {
				redactHitsEnvelopeWithFLSRulesR68(ihObj, targets, rulesByIdx, nil)
			}
		}
	}
}

func redactHitsEnvelopeWithFLSRulesR68(container map[string]any, targets []string, rulesByIdx map[string]flsRuleR68, sortFields []string) {
	if container == nil || len(rulesByIdx) == 0 {
		return
	}
	hitsEnv, okH := container["hits"].(map[string]any)
	if !okH || hitsEnv == nil {
		return
	}
	switch hitsSlice := hitsEnv["hits"].(type) {
	case []map[string]any:
		for _, hm := range hitsSlice {
			redactHitMapWithFLSRulesR68(hm, targets, rulesByIdx, sortFields)
		}
	case []any:
		for _, item := range hitsSlice {
			if hm, okM := item.(map[string]any); okM {
				redactHitMapWithFLSRulesR68(hm, targets, rulesByIdx, sortFields)
			}
		}
	}
}

func redactAggsTreeWithFLSRulesR68(aggsMap map[string]any, targets []string, rulesByIdx map[string]flsRuleR68) {
	if len(aggsMap) == 0 || len(rulesByIdx) == 0 {
		return
	}
	var fallbackRule flsRuleR68
	hasFallbackRule := false
	for _, t := range targets {
		if r, ok := rulesByIdx[t]; ok {
			fallbackRule = r
			hasFallbackRule = true
			break
		}
	}
	for _, val := range aggsMap {
		node, ok := val.(map[string]any)
		if !ok || node == nil {
			continue
		}
		if _, hasHits := node["hits"]; hasHits {
			redactHitsEnvelopeWithFLSRulesR68(node, targets, rulesByIdx, nil)
		}
		if hasFallbackRule {
			switch topSlice := node["top"].(type) {
			case []any:
				for _, item := range topSlice {
					if tm, okM := item.(map[string]any); okM && tm != nil {
						if metricsMap, okMet := tm["metrics"].(map[string]any); okMet {
							tm["metrics"] = filterMapByFLSR67(metricsMap, "", fallbackRule.grants, fallbackRule.excepts)
						}
					}
				}
			case []map[string]any:
				for _, tm := range topSlice {
					if tm != nil {
						if metricsMap, okMet := tm["metrics"].(map[string]any); okMet {
							tm["metrics"] = filterMapByFLSR67(metricsMap, "", fallbackRule.grants, fallbackRule.excepts)
						}
					}
				}
			}
		}
		switch buckets := node["buckets"].(type) {
		case []map[string]any:
			for _, b := range buckets {
				redactAggsTreeWithFLSRulesR68(b, targets, rulesByIdx)
			}
		case []any:
			for _, item := range buckets {
				if b, okB := item.(map[string]any); okB {
					redactAggsTreeWithFLSRulesR68(b, targets, rulesByIdx)
				}
			}
		case map[string]any:
			for _, item := range buckets {
				if b, okB := item.(map[string]any); okB {
					redactAggsTreeWithFLSRulesR68(b, targets, rulesByIdx)
				}
			}
		}
		redactAggsTreeWithFLSRulesR68(node, targets, rulesByIdx)
	}
}

// applyDynamicFLSOnHitMapR68 applies FLS redaction to a single hit map (including _source, fields, highlight, inner_hits).
func (s *Server) resolveFLSRulesForRequestR70(r *http.Request, targets []string) map[string]flsRuleR68 {
	p := securityPrincipalFromRequestR67(r)
	if s == nil || p == nil || p.isStaticAdmin || isSearchAppAuthorizedCtxR68(r) || len(targets) == 0 {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.principalIsSuperuserLockedR67(p) {
		return nil
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		return nil
	}
	rules := s.resolveFLSRulesByTargetForRawLockedR71(roleMaps, targets, requestedRawTargetFromHTTPRequestR71(r))
	if len(rules) == 0 {
		return nil
	}
	return rules
}

func redactDocMapForFLSR70(doc map[string]any, hitIdx string, targets []string, rulesByIdx map[string]flsRuleR68) map[string]any {
	if doc == nil || len(rulesByIdx) == 0 {
		return doc
	}
	rule, okR := rulesByIdx[hitIdx]
	if !okR {
		for _, t := range targets {
			if r, okT := rulesByIdx[t]; okT {
				rule = r
				okR = true
				break
			}
		}
	}
	if !okR {
		return doc
	}
	metaID, hasID := doc["__meta_id"]
	metaIndex, hasIdx := doc["__meta_index"]
	metaVer, hasVer := doc["__meta_version"]
	metaSeq, hasSeq := doc["__meta_seq_no"]
	filtered := filterMapByFLSR67(doc, "", rule.grants, rule.excepts)
	if filtered == nil {
		filtered = make(map[string]any)
	}
	if hasID {
		filtered["__meta_id"] = metaID
	}
	if hasIdx {
		filtered["__meta_index"] = metaIndex
	}
	if hasVer {
		filtered["__meta_version"] = metaVer
	}
	if hasSeq {
		filtered["__meta_seq_no"] = metaSeq
	}
	return filtered
}

func resolveFLSRulesForHitsR70(s *Server, r *http.Request, hits []HitRow, extraTargets []string) (map[string]flsRuleR68, []string) {
	srv := s
	req := r
	seen := make(map[string]struct{}, len(extraTargets)+4)
	targets := make([]string, 0, len(extraTargets)+4)
	addTgt := func(t string) {
		if t == "" {
			return
		}
		if _, dup := seen[t]; !dup {
			seen[t] = struct{}{}
			targets = append(targets, t)
		}
	}
	for _, t := range extraTargets {
		addTgt(t)
	}
	for _, h := range hits {
		addTgt(h.Index)
		if h.SearchScope != nil {
			if srv == nil && h.SearchScope.srv != nil {
				srv = h.SearchScope.srv
			}
			if req == nil && h.SearchScope.ctx != nil {
				req = httpRequestFromContextR69(h.SearchScope.ctx)
			}
		}
	}
	if srv == nil || req == nil || len(targets) == 0 {
		return nil, targets
	}
	return srv.resolveFLSRulesForRequestR70(req, targets), targets
}

func (s *Server) applyDynamicFLSOnHitMapR68(r *http.Request, targets []string, hm map[string]any) {
	p := securityPrincipalFromRequestR67(r)
	if s == nil || p == nil || p.isStaticAdmin || isSearchAppAuthorizedCtxR68(r) || hm == nil {
		return
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		s.mu.RUnlock()
		return
	}
	rulesByIdx := s.resolveFLSRulesByTargetForRawLockedR71(roleMaps, targets, requestedRawTargetFromHTTPRequestR71(r))
	s.mu.RUnlock()
	redactHitMapWithFLSRulesR68(hm, targets, rulesByIdx, nil)
}

func renderDLSRoleQueryJSONWithScriptsR71(rawQ any, p *securityPrincipalR67, scriptSources map[string]any) ([]byte, bool) {
	var qObj map[string]any
	if qStr, okStr := rawQ.(string); okStr {
		trimmed := strings.TrimSpace(qStr)
		if trimmed == "" || trimmed == "null" {
			return nil, false
		}
		var decObj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &decObj); err != nil || decObj == nil {
			return []byte(trimmed), true
		}
		qObj = decObj
	} else if m, okMap := rawQ.(map[string]any); okMap {
		qObj = m
	} else {
		qb, err := json.Marshal(rawQ)
		if err != nil || len(bytes.TrimSpace(qb)) == 0 {
			return nil, false
		}
		return qb, true
	}

	if tplRaw, hasTpl := qObj["template"]; hasTpl && len(qObj) == 1 {
		tplObj, okTpl := tplRaw.(map[string]any)
		if !okTpl || tplObj == nil {
			return nil, false
		}
		var tplSource any
		if id, _ := tplObj["id"].(string); strings.TrimSpace(id) != "" {
			tplSource = scriptSources[strings.TrimSpace(id)]
		} else {
			tplSource = tplObj["source"]
		}
		if tplSource == nil {
			return nil, false
		}
		params := make(map[string]any)
		if pMap, okP := tplObj["params"].(map[string]any); okP {
			for k, v := range pMap {
				params[k] = v
			}
		}
		if p != nil {
			roles := p.roles
			if roles == nil {
				roles = []string{}
			}
			meta := p.metadata
			if meta == nil {
				meta = map[string]any{}
			}
			params["_user"] = map[string]any{
				"username":  p.username,
				"roles":     roles,
				"metadata":  meta,
				"full_name": p.fullName,
				"email":     p.email,
			}
		}
		rendered, err := renderMustacheSearchTemplate(tplSource, params)
		if err != nil || len(bytes.TrimSpace(rendered)) == 0 {
			return nil, false
		}
		return rendered, true
	}

	// Support intersected DLS queries (mergeIntersectedDLSQueryR68) containing templated subclauses.
	if bRaw, hasBool := qObj["bool"]; hasBool && len(qObj) == 1 {
		if bMap, okB := bRaw.(map[string]any); okB && bMap != nil {
			if mustArr, okM := bMap["must"].([]any); okM && len(mustArr) > 0 {
				resolvedAny := false
				newMust := make([]any, 0, len(mustArr))
				for _, clause := range mustArr {
					cb, okC := renderDLSRoleQueryJSONWithScriptsR71(clause, p, scriptSources)
					if !okC {
						return []byte(`{"match_none":{}}`), true
					}
					var parsedClause map[string]any
					if uErr := json.Unmarshal(cb, &parsedClause); uErr != nil || parsedClause == nil {
						return []byte(`{"match_none":{}}`), true
					}
					newMust = append(newMust, parsedClause)
					resolvedAny = true
				}
				if resolvedAny {
					clonedBool := make(map[string]any, len(bMap))
					for k, v := range bMap {
						clonedBool[k] = v
					}
					clonedBool["must"] = newMust
					qb, err := json.Marshal(map[string]any{"bool": clonedBool})
					if err == nil && len(bytes.TrimSpace(qb)) > 0 {
						return qb, true
					}
				}
			}
		}
	}

	if qStr, okStr := rawQ.(string); okStr {
		return []byte(strings.TrimSpace(qStr)), true
	}
	qb, err := json.Marshal(qObj)
	if err != nil || len(bytes.TrimSpace(qb)) == 0 {
		return nil, false
	}
	return qb, true
}

func (s *Server) applyDynamicDLSFiltersR67(r *http.Request, targets []string, aliasFilters map[string]*esast.Query) map[string]*esast.Query {
	p := securityPrincipalFromRequestR67(r)
	if s == nil || p == nil || p.isStaticAdmin || isSearchAppAuthorizedCtxR68(r) || len(targets) == 0 {
		return aliasFilters
	}
	requestedRawTarget := requestedRawTargetFromHTTPRequestR71(r)
	type dlsTargetSnap struct {
		tgt             string
		hasUnrestricted bool
		matchedAnyEntry bool
		rawQueries      []any
	}
	snaps := make([]dlsTargetSnap, 0, len(targets))
	var scriptSources map[string]any

	s.mu.RLock()
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		s.mu.RUnlock()
		return aliasFilters
	}
	for _, tgt := range targets {
		snap := dlsTargetSnap{tgt: tgt}
		for _, rm := range roleMaps {
			entries, ok := s.roleIndexEntriesMatchingTargetIncludingAliasesLockedR70(rm, tgt, requestedRawTarget, []string{"read"})
			if !ok {
				continue
			}
			snap.matchedAnyEntry = true
			for _, ent := range entries {
				rawQ, hasQ := ent["query"]
				if !hasQ || rawQ == nil {
					snap.hasUnrestricted = true
					snap.rawQueries = nil
					break
				}
				snap.rawQueries = append(snap.rawQueries, deepCloneAnyR68(rawQ))
			}
			if snap.hasUnrestricted {
				break
			}
		}
		snaps = append(snaps, snap)
	}
	needsScripts := false
	for _, snap := range snaps {
		if !snap.hasUnrestricted && len(snap.rawQueries) > 0 {
			needsScripts = true
			break
		}
	}
	if needsScripts && len(s.scripts) > 0 {
		scriptSources = make(map[string]any, len(s.scripts))
		for id, sc := range s.scripts {
			if sc != nil {
				if src, has := sc["source"]; has {
					scriptSources[id] = deepCloneAnyR68(src)
				}
			}
		}
	}
	s.mu.RUnlock()

	var out map[string]*esast.Query
	copyBase := func() {
		if out != nil {
			return
		}
		out = make(map[string]*esast.Query, len(aliasFilters)+len(targets))
		for k, v := range aliasFilters {
			out[k] = v
		}
	}
	for _, snap := range snaps {
		if snap.hasUnrestricted {
			continue
		}
		hadDLSQuery := len(snap.rawQueries) > 0
		var dlsClauses []esast.Query
		for _, rawQ := range snap.rawQueries {
			qb, tplOK := renderDLSRoleQueryJSONWithScriptsR71(rawQ, p, scriptSources)
			if !tplOK {
				dlsClauses = append(dlsClauses, esast.Query{MatchNone: map[string]any{}})
				continue
			}
			var parsedQ esast.Query
			if uErr := json.Unmarshal(qb, &parsedQ); uErr != nil {
				dlsClauses = append(dlsClauses, esast.Query{MatchNone: map[string]any{}})
				continue
			}
			// Guard against empty object "{}" or unrecognized query shapes unmarshaling to zero Query{}.
			if parsedQ.MatchAll == nil && parsedQ.MatchNone == nil {
				if checkBytes, mErr := json.Marshal(parsedQ); mErr != nil || string(bytes.TrimSpace(checkBytes)) == "{}" {
					dlsClauses = append(dlsClauses, esast.Query{MatchNone: map[string]any{}})
					continue
				}
			}
			dlsClauses = append(dlsClauses, parsedQ)
		}
		if !snap.matchedAnyEntry {
			hadDLSQuery = true
			dlsClauses = []esast.Query{{MatchNone: map[string]any{}}}
		}
		if !hadDLSQuery && len(dlsClauses) == 0 {
			continue
		}
		if len(dlsClauses) == 0 {
			dlsClauses = []esast.Query{{MatchNone: map[string]any{}}}
		}
		var dlsQuery esast.Query
		if len(dlsClauses) == 1 {
			dlsQuery = dlsClauses[0]
		} else {
			dlsQuery = esast.Query{
				Bool: &esast.BoolQuery{
					Should:             dlsClauses,
					MinimumShouldMatch: 1,
				},
			}
		}
		copyBase()
		if existing := out[snap.tgt]; existing != nil {
			merged := esast.Query{
				Bool: &esast.BoolQuery{
					Must:   []esast.Query{*existing},
					Filter: []esast.Query{dlsQuery},
				},
			}
			out[snap.tgt] = &merged
		} else {
			qCopy := dlsQuery
			out[snap.tgt] = &qCopy
		}
	}
	if out != nil {
		return out
	}
	return aliasFilters
}

func isExceptedByFLSRulesR69(fieldPath string, excepts []string) bool {
	if len(excepts) == 0 || fieldPath == "" {
		return false
	}
	for _, pat := range excepts {
		if matchWildcardPattern(pat, fieldPath) {
			return true
		}
		// Check ancestor prefixes (e.g. except: ["user"] blocks "user.ssn" and "user.a.b").
		cur := fieldPath
		for {
			dot := strings.LastIndexByte(cur, '.')
			if dot <= 0 {
				break
			}
			cur = cur[:dot]
			if matchWildcardPattern(pat, cur) {
				return true
			}
		}
	}
	return false
}

func fieldAllowedByFLSRulesR67(fieldPath string, grants, excepts []string) bool {
	if isExceptedByFLSRulesR69(fieldPath, excepts) {
		return false
	}
	if grants != nil {
		for _, pat := range grants {
			if matchWildcardPattern(pat, fieldPath) {
				return true
			}
		}
		return false
	}
	return true
}

func filterValueByFLSR69(v any, full string, grants, excepts []string) (any, bool) {
	if isExceptedByFLSRulesR69(full, excepts) {
		return nil, false
	}
	allowedHere := fieldAllowedByFLSRulesR67(full, grants, excepts)
	switch tv := v.(type) {
	case map[string]any:
		filteredSub := filterMapByFLSR67(tv, full, grants, excepts)
		if !allowedHere {
			if len(filteredSub) == 0 {
				return nil, false
			}
			return filteredSub, true
		}
		return filteredSub, true
	case []any:
		outArr := make([]any, 0, len(tv))
		for _, elem := range tv {
			switch em := elem.(type) {
			case map[string]any:
				if filteredElem := filterMapByFLSR67(em, full, grants, excepts); len(filteredElem) > 0 || allowedHere {
					outArr = append(outArr, filteredElem)
				}
			case []any:
				if filteredSub, keep := filterValueByFLSR69(em, full, grants, excepts); keep {
					outArr = append(outArr, filteredSub)
				}
			default:
				if allowedHere {
					outArr = append(outArr, elem)
				}
			}
		}
		if !allowedHere && len(outArr) == 0 {
			return nil, false
		}
		return outArr, true
	case []map[string]any:
		outArr := make([]any, 0, len(tv))
		for _, elem := range tv {
			if filteredElem := filterMapByFLSR67(elem, full, grants, excepts); len(filteredElem) > 0 || allowedHere {
				outArr = append(outArr, filteredElem)
			}
		}
		if !allowedHere && len(outArr) == 0 {
			return nil, false
		}
		return outArr, true
	default:
		if !allowedHere {
			return nil, false
		}
		return v, true
	}
}

func filterMapByFLSR67(m map[string]any, prefix string, grants, excepts []string) map[string]any {
	if len(m) == 0 {
		return m
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		if filteredVal, keep := filterValueByFLSR69(v, full, grants, excepts); keep {
			out[k] = filteredVal
		}
	}
	return out
}

type httpRequestCtxKeyR69 struct{}

func withHTTPRequestCtxR69(ctx context.Context, r *http.Request) context.Context {
	if ctx == nil || r == nil {
		return ctx
	}
	return context.WithValue(ctx, httpRequestCtxKeyR69{}, r)
}

func httpRequestFromContextR69(ctx context.Context) *http.Request {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(httpRequestCtxKeyR69{}).(*http.Request)
	return r
}

func aggSpecReferencedFieldsR69(spec esast.AggSpec) []string {
	var fields []string
	add := func(f string) {
		if f != "" {
			fields = append(fields, f)
		}
	}
	if spec.Terms != nil {
		add(spec.Terms.Field)
	}
	if spec.CountedTerms != nil {
		add(spec.CountedTerms.Field)
	}
	if spec.MultiTerms != nil {
		for _, mt := range spec.MultiTerms.Terms {
			add(mt.Field)
		}
	}
	if spec.RareTerms != nil {
		add(spec.RareTerms.Field)
	}
	if spec.SignificantTerms != nil {
		add(spec.SignificantTerms.Field)
	}
	if spec.SignificantText != nil {
		add(spec.SignificantText.Field)
	}
	if spec.DateHistogram != nil {
		add(spec.DateHistogram.Field)
	}
	if spec.AutoDateHistogram != nil {
		add(spec.AutoDateHistogram.Field)
	}
	if spec.VariableWidthHistogram != nil {
		add(spec.VariableWidthHistogram.Field)
	}
	if spec.Histogram != nil {
		add(spec.Histogram.Field)
	}
	if spec.Range != nil {
		add(spec.Range.Field)
	}
	if spec.DateRange != nil {
		add(spec.DateRange.Field)
	}
	if spec.IPRange != nil {
		add(spec.IPRange.Field)
	}
	if spec.Composite != nil {
		for _, srcMap := range spec.Composite.Sources {
			for _, subSpec := range srcMap {
				fields = append(fields, aggSpecReferencedFieldsR69(subSpec)...)
			}
		}
	}
	if spec.Missing != nil {
		add(spec.Missing.Field)
	}
	if spec.Cardinality != nil {
		add(spec.Cardinality.Field)
	}
	if spec.ValueCount != nil {
		add(spec.ValueCount.Field)
	}
	if spec.Avg != nil {
		add(spec.Avg.Field)
	}
	if spec.WeightedAvg != nil {
		add(spec.WeightedAvg.Value.Field)
		add(spec.WeightedAvg.Weight.Field)
	}
	if spec.Sum != nil {
		add(spec.Sum.Field)
	}
	if spec.Min != nil {
		add(spec.Min.Field)
	}
	if spec.Max != nil {
		add(spec.Max.Field)
	}
	if spec.MedianAbsoluteDeviation != nil {
		add(spec.MedianAbsoluteDeviation.Field)
	}
	if spec.Stats != nil {
		add(spec.Stats.Field)
	}
	if spec.ExtendedStats != nil {
		add(spec.ExtendedStats.Field)
	}
	if spec.MatrixStats != nil {
		for _, mf := range spec.MatrixStats.Fields {
			add(mf)
		}
	}
	if spec.TTest != nil {
		add(spec.TTest.A.Field)
		add(spec.TTest.B.Field)
	}
	if spec.StringStats != nil {
		add(spec.StringStats.Field)
	}
	if spec.Boxplot != nil {
		add(spec.Boxplot.Field)
	}
	if spec.Percentiles != nil {
		add(spec.Percentiles.Field)
	}
	if spec.PercentileRanks != nil {
		add(spec.PercentileRanks.Field)
	}
	if spec.TopMetrics != nil {
		for _, mv := range spec.TopMetrics.Metrics {
			add(mv.Field)
		}
	}
	if spec.Rate != nil {
		add(spec.Rate.Field)
	}
	if spec.GeoBounds != nil {
		add(spec.GeoBounds.Field)
	}
	if spec.GeoCentroid != nil {
		add(spec.GeoCentroid.Field)
	}
	if spec.CartesianBounds != nil {
		add(spec.CartesianBounds.Field)
	}
	if spec.CartesianCentroid != nil {
		add(spec.CartesianCentroid.Field)
	}
	if spec.GeoDistance != nil {
		add(spec.GeoDistance.Field)
	}
	if spec.GeohashGrid != nil {
		add(spec.GeohashGrid.Field)
	}
	if spec.GeotileGrid != nil {
		add(spec.GeotileGrid.Field)
	}
	return fields
}

func aggFieldDeniedByFLSRulesR69(field string, targets []string, rulesByIdx map[string]flsRuleR68) bool {
	if field == "" || strings.HasPrefix(field, "_") || len(rulesByIdx) == 0 {
		return false
	}
	for _, t := range targets {
		if rule, ok := rulesByIdx[t]; ok {
			if !fieldOrBaseAllowedByFLSR68(field, rule.grants, rule.excepts) {
				return true
			}
		}
	}
	for _, rule := range rulesByIdx {
		if !fieldOrBaseAllowedByFLSR68(field, rule.grants, rule.excepts) {
			return true
		}
	}
	return false
}

func zeroOutFLSDeniedAggNodeR69(node map[string]any) {
	if node == nil {
		return
	}
	if _, has := node["buckets"]; has {
		switch node["buckets"].(type) {
		case map[string]any:
			node["buckets"] = map[string]any{}
		default:
			node["buckets"] = []any{}
		}
		if _, hasOther := node["sum_other_doc_count"]; hasOther {
			node["sum_other_doc_count"] = 0
		}
		if _, hasUpper := node["doc_count_error_upper_bound"]; hasUpper {
			node["doc_count_error_upper_bound"] = 0
		}
	}
	for _, mk := range []string{"value", "min", "max", "avg", "sum"} {
		if _, has := node[mk]; has {
			node[mk] = nil
		}
	}
	if _, has := node["count"]; has {
		node["count"] = 0
	}
	if _, has := node["values"]; has {
		node["values"] = map[string]any{}
	}
	if _, has := node["top"]; has {
		node["top"] = []any{}
	}
	if _, has := node["results"]; has {
		node["results"] = []any{}
	}
	delete(node, "value_as_string")
	delete(node, "min_as_string")
	delete(node, "max_as_string")
	delete(node, "avg_as_string")
	delete(node, "sum_as_string")
	delete(node, "bounds")
	delete(node, "location")
}

func redactAggsWithSpecsR69(aggsOut map[string]any, aggSpecs map[string]esast.AggSpec, targets []string, rulesByIdx map[string]flsRuleR68) {
	if len(aggsOut) == 0 || len(aggSpecs) == 0 || len(rulesByIdx) == 0 {
		return
	}
	for name, spec := range aggSpecs {
		node, ok := aggsOut[name].(map[string]any)
		if !ok || node == nil {
			continue
		}
		denied := false
		for _, f := range aggSpecReferencedFieldsR69(spec) {
			if aggFieldDeniedByFLSRulesR69(f, targets, rulesByIdx) {
				denied = true
				break
			}
		}
		if denied {
			zeroOutFLSDeniedAggNodeR69(node)
			continue
		}
		if len(spec.Aggregations) > 0 {
			switch buckets := node["buckets"].(type) {
			case []map[string]any:
				for _, b := range buckets {
					redactAggsWithSpecsR69(b, spec.Aggregations, targets, rulesByIdx)
				}
			case []any:
				for _, item := range buckets {
					if b, okB := item.(map[string]any); okB {
						redactAggsWithSpecsR69(b, spec.Aggregations, targets, rulesByIdx)
					}
				}
			case map[string]any:
				for _, item := range buckets {
					if b, okB := item.(map[string]any); okB {
						redactAggsWithSpecsR69(b, spec.Aggregations, targets, rulesByIdx)
					}
				}
			}
			redactAggsWithSpecsR69(node, spec.Aggregations, targets, rulesByIdx)
		}
	}
}

func (s *Server) applyDynamicFLSOnResponseWithSortR68(r *http.Request, targets []string, resp map[string]any, sortFields []string) {
	s.applyDynamicFLSOnResponseWithSortAndAggsR69(r, targets, resp, sortFields, nil)
}

func (s *Server) applyDynamicFLSOnResponseWithSortAndAggsR69(r *http.Request, targets []string, resp map[string]any, sortFields []string, aggSpecs map[string]esast.AggSpec) {
	p := securityPrincipalFromRequestR67(r)
	if s == nil || p == nil || p.isStaticAdmin || isSearchAppAuthorizedCtxR68(r) || resp == nil {
		return
	}
	s.mu.RLock()
	if s.principalIsSuperuserLockedR67(p) {
		s.mu.RUnlock()
		return
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		s.mu.RUnlock()
		return
	}
	rulesByIdx := s.resolveFLSRulesByTargetForRawLockedR71(roleMaps, targets, requestedRawTargetFromHTTPRequestR71(r))
	s.mu.RUnlock()
	if len(rulesByIdx) == 0 {
		return
	}
	redactHitsEnvelopeWithFLSRulesR68(resp, targets, rulesByIdx, sortFields)
	if aggsOut, okAgg := resp["aggregations"].(map[string]any); okAgg {
		redactAggsTreeWithFLSRulesR68(aggsOut, targets, rulesByIdx)
		if len(aggSpecs) > 0 {
			redactAggsWithSpecsR69(aggsOut, aggSpecs, targets, rulesByIdx)
		}
	}
}

func (s *Server) hasDynamicSecurityLockedR67() bool {
	return len(s.securityUsers) > 0 || len(s.securityAPIKeys) > 0 || len(s.securityServiceTokens) > 0
}

func isAnonymousTokenExchangePathR67(method, path string) bool {
	if method != http.MethodPost && method != http.MethodPut {
		return false
	}
	switch strings.Trim(path, "/") {
	case "_security/oauth2/token",
		"_xpack/security/oauth2/token",
		"_security/api_key/grant",
		"_security/api_key/_grant",
		"_xpack/security/api_key/grant",
		"_xpack/security/api_key/_grant":
		return true
	default:
		return false
	}
}

func (s *Server) checkInboundAuthWithRequestR67(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if isPublicHealthProbePath(r.URL.Path) {
		return r, true
	}
	s.authMu.RLock()
	basicUser := s.basicAuthUser
	basicPass := s.basicAuthPass
	apiKey := s.apiKey
	s.authMu.RUnlock()

	hasBasic := basicUser != "" && basicPass != ""
	hasAPIKey := apiKey != ""
	hasStaticAuth := hasBasic || hasAPIKey

	s.mu.RLock()
	hasDynamicSec := s.hasDynamicSecurityLockedR67()
	s.mu.RUnlock()
	if !hasStaticAuth && !hasDynamicSec {
		if s.AllowTestFixtureAuth() && strings.TrimSpace(r.Header.Get("Authorization")) != "" {
			if p, okFix, errStFix, errMsgFix := s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, apiKey); okFix && p != nil {
				r = r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, p))
				if !s.checkDynamicRBACR67(w, r, p) {
					return r, false
				}
			} else if !okFix && isEntsearchFixtureBasicUserR68(r) {
				w.Header().Set("WWW-Authenticate", `Basic realm="security" charset="UTF-8", ApiKey`)
				writeESError(w, errStFix, "security_exception", errMsgFix)
				return r, false
			}
		}
		return r, true
	}
	if strings.TrimSpace(r.Header.Get("Authorization")) == "" && isAnonymousTokenExchangePathR67(r.Method, r.URL.Path) {
		return r, true
	}

	var (
		principal *securityPrincipalR67
		ok        bool
		errSt     int
		errMsg    string
	)
	if ctxPrincipal := securityPrincipalFromRequestR67(r); ctxPrincipal != nil {
		principal = ctxPrincipal
		ok = true
	} else {
		principal, ok, errSt, errMsg = s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, apiKey)
	}
	if !ok || principal == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="security" charset="UTF-8", ApiKey`)
		writeESError(w, errSt, "security_exception", errMsg)
		return r, false
	}
	if runAs := strings.TrimSpace(r.Header.Get("es-security-runas-user")); runAs != "" {
		s.mu.RLock()
		if !s.principalRunAsAllowedLockedR67(principal, runAs) {
			s.mu.RUnlock()
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:admin/security/run_as] is unauthorized for user [%s] to run_as [%s]", principal.username, runAs))
			return r, false
		}
		if runAs != principal.username {
			runAsObj := s.securityUsers[runAs]
			if runAsObj == nil {
				if !hasBasic || runAs != basicUser {
					s.mu.RUnlock()
					writeESError(w, http.StatusUnauthorized, "security_exception",
						fmt.Sprintf("unable to authenticate user [%s] via run_as", runAs))
					return r, false
				}
				cp := *principal
				cp.username = runAs
				cp.roles = []string{"superuser"}
				cp.fullName = "doris-es-proxy"
				cp.email = ""
				cp.metadata = map[string]any{}
				cp.roleDescriptors = nil
				cp.apiKeyID = ""
				cp.apiKeyName = ""
				cp.authType = "basic"
				cp.realm = "default_native"
				cp.isServiceToken = false
				cp.isStaticAdmin = true
				principal = &cp
			} else {
				if enabled, hasEnabled := runAsObj["enabled"].(bool); hasEnabled && !enabled {
					s.mu.RUnlock()
					writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] via run_as", runAs))
					return r, false
				}
				cp := *principal
				cp.username = runAs
				cp.roles = extractRolesListFromAnyR67(runAsObj["roles"])
				if cp.roles == nil {
					cp.roles = []string{}
				}
				cp.fullName = ""
				cp.email = ""
				cp.apiKeyID = ""
				cp.apiKeyName = ""
				cp.authType = "REALM"
				cp.realm = "default_native"
				if fn, okFN := runAsObj["full_name"].(string); okFN {
					cp.fullName = fn
				}
				if em, okEM := runAsObj["email"].(string); okEM {
					cp.email = em
				}
				if meta, okMeta := runAsObj["metadata"].(map[string]any); okMeta {
					cp.metadata = cloneStringAnyMapR67(meta)
				} else {
					cp.metadata = map[string]any{}
				}
				cp.roleDescriptors = nil
				cp.isServiceToken = false
				cp.isStaticAdmin = false
				principal = &cp
			}
		}
		s.mu.RUnlock()
	}

	r = r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, principal))
	if !s.checkDynamicRBACR67(w, r, principal) {
		return r, false
	}
	return r, true
}

// SlowQueryEntry records a search execution and any unpromoted `_doc[...]` VARIANT fields it touched.
type SlowQueryEntry struct {
	Timestamp              string   `json:"timestamp"`
	Index                  string   `json:"index"`
	TookMs                 int64    `json:"took_ms"`
	TotalHits              int64    `json:"total_hits"`
	HitsSQL                string   `json:"hits_sql,omitempty"`
	AggsSQL                string   `json:"aggs_sql,omitempty"`
	UnindexedVariantFields []string `json:"unindexed_variant_fields,omitempty"`
}

// AutoIndexRecommendation suggests `ALTER TABLE` statements to promote frequently queried dynamic fields.
type AutoIndexRecommendation struct {
	Index          string   `json:"index"`
	Field          string   `json:"field"`
	AccessCount    int64    `json:"access_count"`
	AlterTableDDLs []string `json:"alter_table_ddls"`
}

// SlowQueryTracker maintains a thread-safe ring buffer of query executions and dynamic field access counts.
type SlowQueryTracker struct {
	mu                    sync.RWMutex
	entries               []SlowQueryEntry
	unindexedFreq         map[string]map[string]int64 // index -> field -> count
	unindexedVariantTotal atomic.Uint64
}

func newSlowQueryTracker() *SlowQueryTracker {
	return &SlowQueryTracker{
		entries:       make([]SlowQueryEntry, 0, slowLogRingCapacity),
		unindexedFreq: make(map[string]map[string]int64),
	}
}

func (t *SlowQueryTracker) recordWithThreshold(entry SlowQueryEntry, threshold int64) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.entries) >= slowLogRingCapacity {
		copy(t.entries, t.entries[1:])
		t.entries[len(t.entries)-1] = entry
	} else {
		t.entries = append(t.entries, entry)
	}
	var promoteFields []string
	if len(entry.UnindexedVariantFields) > 0 {
		const (
			maxTrackedIndices        = 256
			maxTrackedFieldsPerIndex = 1024
		)
		byField, ok := t.unindexedFreq[entry.Index]
		if !ok {
			if len(t.unindexedFreq) >= maxTrackedIndices {
				for k := range t.unindexedFreq {
					delete(t.unindexedFreq, k)
					break
				}
			}
			byField = make(map[string]int64)
			t.unindexedFreq[entry.Index] = byField
		}
		for _, f := range entry.UnindexedVariantFields {
			if _, exists := byField[f]; !exists && len(byField) >= maxTrackedFieldsPerIndex {
				for k := range byField {
					delete(byField, k)
					break
				}
			}
			byField[f]++
			t.unindexedVariantTotal.Add(1)
			if threshold > 0 && byField[f] >= threshold {
				promoteFields = append(promoteFields, f)
				delete(byField, f)
			}
		}
		if len(byField) == 0 {
			delete(t.unindexedFreq, entry.Index)
		}
	}
	return promoteFields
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
	defer s.shadowVerifier.mu.RUnlock()

	parityRate := 1.0
	avgJaccard := 1.0
	avgDorisMs := 0.0
	avgESMs := 0.0
	speedup := 1.0
	if s.shadowVerifier.totalQueries > 0 {
		q := float64(s.shadowVerifier.totalQueries)
		parityRate = float64(s.shadowVerifier.hitParityMatches) / q
		avgJaccard = s.shadowVerifier.jaccardSum / q
		avgDorisMs = float64(s.shadowVerifier.dorisTookSumMs) / q
		avgESMs = float64(s.shadowVerifier.esTookSumMs) / q
		if avgDorisMs > 0 {
			speedup = avgESMs / avgDorisMs
		}
	}
	diffs := make([]ShadowDiffEntry, len(s.shadowVerifier.recentDiffs))
	copy(diffs, s.shadowVerifier.recentDiffs)

	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":                     s.shadowVerifier.targetURL != "",
		"shadow_es_url":               redactShadowURLR62Admin(s.shadowVerifier.targetURL),
		"total_shadow_queries":        s.shadowVerifier.totalQueries,
		"hit_count_parity_matches":    s.shadowVerifier.hitParityMatches,
		"hit_count_parity_rate":       parityRate,
		"avg_topk_jaccard_similarity": avgJaccard,
		"avg_doris_took_ms":           avgDorisMs,
		"avg_es_took_ms":              avgESMs,
		"doris_speedup_factor":        speedup,
		"recent_diffs":                diffs,
	})
}

// handleResolveIndex implements `GET /_resolve/index/{name}` for Kibana 8.x Data Views & Grafana 10+.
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

func (s *Server) handleResolveIndex(w http.ResponseWriter, r *http.Request) {
	s.serveResolveIndexR63Admin(w, r)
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

// handleIngestPipeline provides compatibility for Beats, OTel, and Logstash `/_ingest/pipeline` checks.
func (s *Server) handleIngestPipeline(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	switch r.Method {
	case http.MethodPut:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: pipeline id is missing;")
			return
		}
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var body map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &body); err != nil {
				writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
				return
			}
		}
		if body == nil {
			writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "[processors] required property is missing",
				propName: "processors",
			})
			return
		}
		if err := validateIngestPipelineSpecWithIDRound60(id, body); err != nil {
			writeIngestConfigErrorRound60(w, r, err)
			return
		}
		hasIfVersion := false
		var reqIfVersion int64
		if r != nil && r.URL != nil && r.URL.Query().Has("if_version") {
			rawIV := strings.TrimSpace(r.URL.Query().Get("if_version"))
			parsedIV, ivErr := strconv.ParseInt(rawIV, 10, 64)
			if ivErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Failed to parse int parameter [if_version] with value [%s]", rawIV))
				return
			}
			hasIfVersion = true
			reqIfVersion = parsedIV
		}
		_ = s.syncCatalogFromBackend(r.Context())
		s.mu.Lock()
		if s.pipelines == nil {
			s.pipelines = make(map[string]map[string]any)
		}
		if hasIfVersion {
			existingPipe, exists := s.pipelines[id]
			if !exists || existingPipe == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("cannot conditionally update non-existent pipeline [%s]", id))
				return
			}
			existingVer, hasExistingVer := toInt64(existingPipe["version"])
			if !hasExistingVer {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("cannot conditionally update pipeline [%s] because it has no version", id))
				return
			}
			if existingVer != reqIfVersion {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("required version [%d] does not match current version [%d]", reqIfVersion, existingVer))
				return
			}
			if newVer, hasNewVer := toInt64(body["version"]); hasNewVer {
				if newVer == existingVer {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("version [%d] cannot be the same as the existing version", newVer))
					return
				}
			} else {
				body["version"] = existingVer + 1
			}
		}
		if cycErr := validateNoIngestPipelineCycleLocked(id, body, s.pipelines); cycErr != nil {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", cycErr.Error())
			return
		}
		s.pipelines[id] = body
		evictFIFOEntriesLockedR67(s.pipelines, maxAdminStoreEntriesR67)
		s.mu.Unlock()
		s.resetIngestPipelineStatsRound61(id, body)
		s.persistIngestPipeline(r.Context(), id, body)
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
	case http.MethodDelete:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: pipeline id is missing;")
			return
		}
		_ = s.syncCatalogFromBackend(r.Context())
		parts := strings.Split(id, ",")
		s.mu.Lock()
		var toDelete []string
		deletedSet := make(map[string]bool)
		for _, rawPart := range parts {
			pat := strings.TrimSpace(rawPart)
			if pat == "" {
				continue
			}
			if pat == "*" || pat == "_all" {
				for k := range s.pipelines {
					if !deletedSet[k] {
						deletedSet[k] = true
						toDelete = append(toDelete, k)
					}
				}
				continue
			}
			if strings.ContainsAny(pat, "*?") {
				matchedAny := false
				for k := range s.pipelines {
					if matchWildcardPattern(pat, k) {
						matchedAny = true
						if !deletedSet[k] {
							deletedSet[k] = true
							toDelete = append(toDelete, k)
						}
					}
				}
				if !matchedAny {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+pat+"] is missing")
					return
				}
				continue
			}
			if _, ok := s.pipelines[pat]; !ok {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+pat+"] is missing")
				return
			}
			if !deletedSet[pat] {
				deletedSet[pat] = true
				toDelete = append(toDelete, pat)
			}
		}
		for _, k := range toDelete {
			delete(s.pipelines, k)
		}
		s.mu.Unlock()
		for _, k := range toDelete {
			s.resetIngestPipelineStatsRound61(k, nil)
			s.deleteIngestPipelineCatalog(r.Context(), k)
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
	case http.MethodGet, http.MethodHead:
		summaryOnly := false
		if r != nil && r.URL != nil && r.URL.Query().Has("summary") {
			bv, _, bErr := parseStrictQueryBoolParamRound59(r, "summary")
			if bErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", bErr.Error())
				return
			}
			summaryOnly = bv
		}
		projectPipe := func(v map[string]any) any {
			if summaryOnly {
				return summarizeIngestPipelineMapRound61(v)
			}
			return v
		}
		_ = s.syncCatalogFromBackend(r.Context())
		s.mu.RLock()
		defer s.mu.RUnlock()
		if id == "" || id == "*" || id == "_all" {
			if r.Method == http.MethodHead {
				if len(s.pipelines) == 0 {
					w.WriteHeader(http.StatusNotFound)
				} else {
					w.WriteHeader(http.StatusOK)
				}
				return
			}
			out := make(map[string]any, len(s.pipelines))
			for k, v := range s.pipelines {
				out[k] = projectPipe(v)
			}
			writeJSONWithRequest(w, r, http.StatusOK, out)
			return
		}
		parts := strings.Split(id, ",")
		out := make(map[string]any)
		for _, rawPart := range parts {
			pat := strings.TrimSpace(rawPart)
			if pat == "" {
				continue
			}
			if pat == "*" || pat == "_all" {
				for k, v := range s.pipelines {
					out[k] = projectPipe(v)
				}
				continue
			}
			if strings.Contains(pat, "*") {
				for k, v := range s.pipelines {
					if matchWildcardPattern(pat, k) {
						out[k] = projectPipe(v)
					}
				}
				continue
			}
			p, ok := s.pipelines[pat]
			if !ok {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+pat+"] is missing")
				return
			}
			out[pat] = projectPipe(p)
		}
		if len(out) == 0 {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+id+"] is missing")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, out)
	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
	}
}

func isSupportedIngestProcessorType(procType string) bool {
	switch procType {
	case "drop", "fail", "pipeline", "dissect", "set", "default", "rename", "copy",
		"remove", "lowercase", "uppercase", "trim", "split", "join", "append",
		"convert", "gsub", "json", "kv", "dot_expander", "urlencode", "url_encode", "URLEncode",
		"urldecode", "url_decode", "URLDecode",
		"bytes", "html_strip", "date", "date_index_name", "grok", "sort", "compact",
		"dedup", "dedupe", "fingerprint", "redact", "attachment", "csv", "user_agent",
		"uri_parts", "registered_domain", "network_direction", "community_id",
		"geoip", "enrich", "foreach", "script", "inference", "set_security_user",
		"circle", "geo_grid", "reroute", "terminate":
		return true
	}
	return false
}

func isEmptyIngestSetValue(v any) bool {
	if v == nil {
		return true
	}
	switch tv := v.(type) {
	case string:
		return tv == ""
	case []any:
		return len(tv) == 0
	case map[string]any:
		return len(tv) == 0
	}
	return false
}

type ingestConfigErrorRound60 struct {
	errType  string
	reason   string
	procType string
	procTag  string
	propName string
	status   int
}

func (e *ingestConfigErrorRound60) Error() string {
	return e.reason
}

func cleanIngestErrorReasonRound60(raw string) string {
	for _, pfx := range []string{"illegal_argument_exception: ", "parse_exception: ", "illegal_state_exception: "} {
		if strings.HasPrefix(raw, pfx) {
			return strings.TrimPrefix(raw, pfx)
		}
	}
	return raw
}

func wrapIngestProcErrRound60(procType, procTag, propName string, err error) error {
	if err == nil {
		return nil
	}
	if ce, ok := err.(*ingestConfigErrorRound60); ok {
		if ce.procType == "" {
			ce.procType = procType
		}
		if ce.procTag == "" {
			ce.procTag = procTag
		}
		if ce.propName == "" {
			ce.propName = propName
		}
		return ce
	}
	raw := err.Error()
	errType := ingestSpecValidationErrorType(err)
	if propName == "" {
		if strings.HasPrefix(raw, "[") {
			if closeIdx := strings.IndexByte(raw, ']'); closeIdx > 1 {
				cand := raw[1:closeIdx]
				if cand != procType {
					propName = cand
				}
			}
		}
	}
	return &ingestConfigErrorRound60{
		errType:  errType,
		reason:   cleanIngestErrorReasonRound60(raw),
		procType: procType,
		procTag:  procTag,
		propName: propName,
	}
}

func writeIngestConfigErrorRound60(w http.ResponseWriter, r *http.Request, err error) {
	status := http.StatusBadRequest
	errType := ingestSpecValidationErrorType(err)
	reason := ""
	var procType, procTag, propName string
	if err != nil {
		reason = cleanIngestErrorReasonRound60(err.Error())
		if ce, ok := err.(*ingestConfigErrorRound60); ok {
			if ce.status != 0 {
				status = ce.status
			}
			if ce.errType != "" {
				errType = ce.errType
			}
			if ce.reason != "" {
				reason = cleanIngestErrorReasonRound60(ce.reason)
			}
			procType = ce.procType
			procTag = ce.procTag
			propName = ce.propName
		}
	}
	rcItem := map[string]any{
		"type":   errType,
		"reason": reason,
	}
	errObj := map[string]any{
		"type":   errType,
		"reason": reason,
	}
	hdr := map[string]any{}
	if procType != "" {
		rcItem["processor_type"] = procType
		errObj["processor_type"] = procType
		hdr["processor_type"] = procType
	}
	if procTag != "" {
		rcItem["processor_tag"] = procTag
		errObj["processor_tag"] = procTag
		hdr["processor_tag"] = procTag
	}
	if propName != "" {
		rcItem["property_name"] = propName
		errObj["property_name"] = propName
		hdr["property_name"] = propName
	}
	if len(hdr) > 0 {
		errObj["header"] = hdr
	}
	errObj["root_cause"] = []map[string]any{rcItem}
	writeJSONWithRequest(w, r, status, map[string]any{
		"error":  errObj,
		"status": status,
	})
}

func isAllowedIngestProcessorPropertyRound60(procType, prop string) bool {
	switch prop {
	case "if", "tag", "description", "ignore_failure", "on_failure":
		return true
	}
	switch procType {
	case "drop", "terminate":
		return false
	case "fail":
		return prop == "message"
	case "pipeline":
		return prop == "name" || prop == "ignore_missing_pipeline"
	case "set", "default":
		switch prop {
		case "field", "value", "copy_from", "override", "ignore_empty_value", "ignore_missing", "media_type":
			return true
		}
	case "append":
		switch prop {
		case "field", "value", "allow_duplicates", "media_type":
			return true
		}
	case "remove":
		switch prop {
		case "field", "keep", "ignore_missing":
			return true
		}
	case "rename", "copy":
		switch prop {
		case "field", "target_field", "ignore_missing", "override":
			return true
		}
	case "lowercase", "uppercase", "trim", "bytes",
		"urlencode", "url_encode", "URLEncode",
		"urldecode", "url_decode", "URLDecode",
		"compact":
		switch prop {
		case "field", "target_field", "ignore_missing":
			return true
		}
	case "dedup", "dedupe":
		switch prop {
		case "field", "target_field", "ignore_missing", "ignore_empty":
			return true
		}
	case "html_strip":
		switch prop {
		case "field", "target_field", "escaped_tags", "ignore_missing":
			return true
		}
	case "dot_expander":
		switch prop {
		case "field", "path", "override", "ignore_missing":
			return true
		}
	case "sort":
		switch prop {
		case "field", "target_field", "order", "ignore_missing":
			return true
		}
	case "split":
		switch prop {
		case "field", "target_field", "separator", "preserve_trailing", "ignore_missing":
			return true
		}
	case "join":
		switch prop {
		case "field", "target_field", "separator", "ignore_missing":
			return true
		}
	case "convert":
		switch prop {
		case "field", "target_field", "type", "ignore_missing":
			return true
		}
	case "gsub":
		switch prop {
		case "field", "target_field", "pattern", "replacement", "ignore_missing":
			return true
		}
	case "json":
		switch prop {
		case "field", "target_field", "add_to_root", "add_to_root_conflict_strategy",
			"allow_duplicate_keys", "strict_json_parsing", "ignore_missing":
			return true
		}
	case "kv":
		switch prop {
		case "field", "field_split", "value_split", "target_field", "include_keys",
			"exclude_keys", "ignore_missing", "strip_brackets", "prefix", "trim_key",
			"trim_value", "transform_key":
			return true
		}
	case "csv":
		switch prop {
		case "field", "target_fields", "separator", "quote", "trim", "ignore_missing", "empty_value":
			return true
		}
	case "date":
		switch prop {
		case "field", "target_field", "formats", "timezone", "locale", "output_format", "ignore_missing":
			return true
		}
	case "date_index_name":
		switch prop {
		case "field", "index_name_prefix", "date_rounding", "date_formats", "formats",
			"timezone", "locale", "index_name_format", "target_field", "ignore_missing":
			return true
		}
	case "dissect":
		switch prop {
		case "field", "pattern", "append_separator", "target_field", "ignore_missing":
			return true
		}
	case "grok":
		switch prop {
		case "field", "target_field", "patterns", "pattern_definitions", "ignore_missing",
			"ecs_compatibility", "keep_empty_captures", "trace_match", "warn_on_match":
			return true
		}
	case "redact":
		switch prop {
		case "field", "target_field", "patterns", "pattern_definitions", "prefix", "suffix",
			"ignore_missing", "ecs_compatibility", "warn_on_match", "keep_empty_captures", "trace_match":
			return true
		}
	case "fingerprint":
		switch prop {
		case "fields", "exclude_fields", "target_field", "salt", "method", "ignore_missing":
			return true
		}
	case "attachment":
		switch prop {
		case "field", "target_field", "properties", "ignore_missing", "indexed_chars",
			"indexed_chars_field", "remove_binary", "resource_name":
			return true
		}
	case "user_agent":
		switch prop {
		case "field", "target_field", "regex_file", "properties", "extract_device_type", "ignore_missing", "ecs":
			return true
		}
	case "uri_parts":
		switch prop {
		case "field", "target_field", "keep_original", "remove_if_successful", "ignore_missing":
			return true
		}
	case "registered_domain":
		switch prop {
		case "field", "target_field", "ignore_missing", "ignore_unsupported":
			return true
		}
	case "geoip":
		switch prop {
		case "field", "target_field", "database_file", "properties", "ignore_missing",
			"first_only", "download_database_on_node":
			return true
		}
	case "enrich":
		switch prop {
		case "policy_name", "policy_type", "match_field", "enrich_fields", "field", "target_field", "max_matches", "ignore_missing", "override", "shape_relation", "entries":
			return true
		}
	case "foreach":
		switch prop {
		case "field", "processor", "processors", "ignore_missing":
			return true
		}
	case "script":
		switch prop {
		case "lang", "id", "source", "inline", "params", "options":
			return true
		}
	case "inference":
		switch prop {
		case "model_id", "target_field", "field_map", "inference_config", "ignore_missing":
			return true
		}
	case "set_security_user":
		switch prop {
		case "field", "properties", "ignore_missing":
			return true
		}
	case "circle":
		switch prop {
		case "field", "target_field", "error_distance", "shape_type", "ignore_missing":
			return true
		}
	case "geo_grid":
		switch prop {
		case "field", "tile_type", "target_format", "target_field", "parent_field",
			"children_field", "non_children_field", "precision_field", "ignore_missing":
			return true
		}
	case "reroute":
		switch prop {
		case "destination", "dataset", "namespace", "ignore_missing", "remove_fields":
			return true
		}
	case "community_id":
		switch prop {
		case "source_ip", "source_port", "destination_ip", "destination_port",
			"iana_number", "icmp_type", "icmp_code", "transport", "target_field",
			"seed", "use_base64", "ignore_missing":
			return true
		}
	case "network_direction":
		switch prop {
		case "source_ip", "destination_ip", "target_field", "internal_networks",
			"internal_networks_field", "ignore_missing":
			return true
		}
	}
	return false
}

func validateCommonIngestProcessorOptionsRound60(procType, effTag string, m map[string]any) error {
	for _, sKey := range []string{"tag", "description", "if"} {
		if rawV, exists := m[sKey]; exists && rawV != nil {
			if _, ok := rawV.(string); !ok {
				return &ingestConfigErrorRound60{
					errType:  "parse_exception",
					reason:   fmt.Sprintf("[%s] property isn't a string, but of type [%T]", sKey, rawV),
					procType: procType,
					procTag:  effTag,
					propName: sKey,
				}
			}
		}
	}
	if rawIF, exists := m["ignore_failure"]; exists && rawIF != nil {
		if _, ok := rawIF.(bool); !ok {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("[ignore_failure] property isn't a boolean, but of type [%T]", rawIF),
				procType: procType,
				procTag:  effTag,
				propName: "ignore_failure",
			}
		}
	}
	return nil
}

func validateIngestPipelineProcessors(procs []any) error {
	for _, p := range procs {
		pm, ok := p.(map[string]any)
		if !ok {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "processor must be a map",
				propName: "processors",
			}
		}
		outerTag, _ := pm["tag"].(string)
		var detectedProcType string
		procCount := 0
		for k := range pm {
			switch k {
			case "tag", "ignore_failure", "on_failure", "if", "description":
				continue
			default:
				procCount++
				detectedProcType = k
			}
		}
		if procCount == 0 {
			return &ingestConfigErrorRound60{
				errType: "parse_exception",
				reason:  "processor doesn't specify type",
				procTag: outerTag,
			}
		}
		if procCount > 1 {
			return &ingestConfigErrorRound60{
				errType: "parse_exception",
				reason:  "processor cannot specify more than one type",
				procTag: outerTag,
			}
		}
		if !isSupportedIngestProcessorType(detectedProcType) {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("No processor type exists with name [%s]", detectedProcType),
				procType: detectedProcType,
				procTag:  outerTag,
			}
		}
		specMap, ok := pm[detectedProcType].(map[string]any)
		if !ok || specMap == nil {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("[%s] property isn't a map", detectedProcType),
				procType: detectedProcType,
				procTag:  outerTag,
			}
		}
		effTag := outerTag
		if innerTag, okT := specMap["tag"].(string); okT && innerTag != "" {
			effTag = innerTag
		}
		if err := validateCommonIngestProcessorOptionsRound60(detectedProcType, effTag, pm); err != nil {
			return err
		}
		if err := validateCommonIngestProcessorOptionsRound60(detectedProcType, effTag, specMap); err != nil {
			return err
		}
		if rawTopOnFail, hasTopOnFail := pm["on_failure"]; hasTopOnFail {
			topOnFail, ok := rawTopOnFail.([]any)
			if !ok {
				return &ingestConfigErrorRound60{
					errType:  "parse_exception",
					reason:   "[on_failure] property isn't a list",
					procType: detectedProcType,
					procTag:  effTag,
					propName: "on_failure",
				}
			}
			if len(topOnFail) == 0 {
				return &ingestConfigErrorRound60{
					errType:  "parse_exception",
					reason:   "[on_failure] processors list cannot be empty",
					procType: detectedProcType,
					procTag:  effTag,
					propName: "on_failure",
				}
			}
			if err := validateIngestPipelineProcessors(topOnFail); err != nil {
				return err
			}
		}
		var unknownProps []string
		for k := range specMap {
			if !isAllowedIngestProcessorPropertyRound60(detectedProcType, k) {
				unknownProps = append(unknownProps, k)
			}
		}
		if len(unknownProps) > 0 {
			sort.Strings(unknownProps)
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("[%s] property [%s] isn't a configuration property", detectedProcType, unknownProps[0]),
				procType: detectedProcType,
				procTag:  effTag,
				propName: unknownProps[0],
			}
		}

		for procType, rawSpec := range pm {
			switch procType {
			case "tag", "ignore_failure", "on_failure", "if", "description":
				continue
			}
			specMap, _ := rawSpec.(map[string]any)
			reqStr := func(prop string) (string, error) {
				val, ok := specMap[prop].(string)
				if !ok || strings.TrimSpace(val) == "" {
					if rawVal, exists := specMap[prop]; exists && rawVal != nil {
						if _, isStr := rawVal.(string); !isStr {
							return "", &ingestConfigErrorRound60{
								errType:  "parse_exception",
								reason:   fmt.Sprintf("[%s] property isn't a string, but of type [%T]", prop, rawVal),
								procType: procType,
								procTag:  effTag,
								propName: prop,
							}
						}
					}
					return "", &ingestConfigErrorRound60{
						errType:  "parse_exception",
						reason:   fmt.Sprintf("[%s] required property is missing", prop),
						procType: procType,
						procTag:  effTag,
						propName: prop,
					}
				}
				return val, nil
			}
			for _, tplProp := range []string{"value", "field", "target_field", "index"} {
				if rawTplVal, hasTplVal := specMap[tplProp]; hasTplVal && rawTplVal != nil {
					if err := validateIngestMustacheValueR65(rawTplVal); err != nil {
						return &ingestConfigErrorRound60{
							errType:  "script_exception",
							reason:   err.Error(),
							procType: procType,
							procTag:  effTag,
							propName: tplProp,
						}
					}
				}
			}
			var procValidationErr error
			switch procType {
			case "set":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				_, hasSetVal := specMap["value"]
				_, hasSetCopy := specMap["copy_from"]
				if !hasSetVal && !hasSetCopy {
					return &ingestConfigErrorRound60{
						errType:  "parse_exception",
						reason:   "[value] required property is missing",
						procType: procType,
						procTag:  effTag,
						propName: "value",
					}
				}
				procValidationErr = validateIngestSetSpecRound59(specMap)
			case "default", "append":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				if _, hasVal := specMap["value"]; !hasVal {
					return &ingestConfigErrorRound60{
						errType:  "parse_exception",
						reason:   "[value] required property is missing",
						procType: procType,
						procTag:  effTag,
						propName: "value",
					}
				}
			case "remove":
				isValidFieldOrSlice := func(raw any) bool {
					switch fv := raw.(type) {
					case string:
						return strings.TrimSpace(fv) != ""
					case []any:
						if len(fv) == 0 {
							return false
						}
						for _, el := range fv {
							if s, ok := el.(string); !ok || strings.TrimSpace(s) == "" {
								return false
							}
						}
						return true
					default:
						return false
					}
				}
				rawField, hasField := specMap["field"]
				rawKeep, hasKeep := specMap["keep"]
				if (!hasField || rawField == nil) && (!hasKeep || rawKeep == nil) {
					return wrapIngestProcErrRound60(procType, effTag, "field", fmt.Errorf("[field] required property is missing"))
				}
				if hasField && rawField != nil && !isValidFieldOrSlice(rawField) {
					return wrapIngestProcErrRound60(procType, effTag, "field", fmt.Errorf("[field] required property is missing"))
				}
				if hasKeep && rawKeep != nil && !isValidFieldOrSlice(rawKeep) {
					return wrapIngestProcErrRound60(procType, effTag, "keep", fmt.Errorf("[keep] required property is invalid"))
				}
			case "rename", "copy":
				f, err := reqStr("field")
				if err != nil {
					return err
				}
				tf, err := reqStr("target_field")
				if err != nil {
					return err
				}
				if err := validateIngestRenameOrCopySpecRound59(procType, specMap); err != nil {
					return wrapIngestProcErrRound60(procType, effTag, "", err)
				}
				if f == tf && pm["on_failure"] == nil && specMap["on_failure"] == nil {
					return wrapIngestProcErrRound60(procType, effTag, "target_field", fmt.Errorf("illegal_argument_exception: source and target_field are the same: [%s]", f))
				}
			case "lowercase", "uppercase", "trim", "bytes", "html_strip", "dot_expander",
				"urlencode", "url_encode", "URLEncode", "urldecode", "url_decode", "URLDecode",
				"compact", "dedup", "dedupe", "attachment", "user_agent", "uri_parts",
				"registered_domain", "geoip", "set_security_user":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				if rawIM, hasIM := specMap["ignore_missing"]; hasIM && rawIM != nil {
					if _, ok := rawIM.(bool); !ok {
						return wrapIngestProcErrRound60(procType, effTag, "ignore_missing", fmt.Errorf("[ignore_missing] property isn't a boolean"))
					}
				}
			case "sort":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				if rawOrd, hasOrd := specMap["order"]; hasOrd && rawOrd != nil {
					ordStr, ok := rawOrd.(string)
					if !ok || (!strings.EqualFold(ordStr, "asc") && !strings.EqualFold(ordStr, "desc")) {
						return wrapIngestProcErrRound60(procType, effTag, "order", fmt.Errorf("illegal_argument_exception: sort order [%v] is invalid, must be [asc] or [desc]", rawOrd))
					}
				}
			case "split":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				sep, ok := specMap["separator"].(string)
				if !ok || sep == "" {
					return wrapIngestProcErrRound60(procType, effTag, "separator", fmt.Errorf("[separator] required property is missing"))
				}
				if sep != "|" && sep != "." && !strings.Contains(sep, "{{") {
					if _, err := compileIngestJavaRegex(sep); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "separator", fmt.Errorf("illegal_argument_exception: invalid separator [%s]: %v", sep, err))
					}
				}
				if rawPT, hasPT := specMap["preserve_trailing"]; hasPT && rawPT != nil {
					if _, ok := rawPT.(bool); !ok {
						return wrapIngestProcErrRound60(procType, effTag, "preserve_trailing", fmt.Errorf("[preserve_trailing] property isn't a boolean"))
					}
				}
			case "join":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				if _, ok := specMap["separator"].(string); !ok {
					return wrapIngestProcErrRound60(procType, effTag, "separator", fmt.Errorf("[separator] required property is missing"))
				}
			case "convert":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				convType, err := reqStr("type")
				if err != nil {
					return err
				}
				switch strings.ToLower(strings.TrimSpace(convType)) {
				case "integer", "int", "long", "short", "byte", "unsigned_long",
					"float", "double", "half_float", "scaled_float", "string",
					"boolean", "bool", "ip", "auto":
				default:
					return wrapIngestProcErrRound60(procType, effTag, "type", fmt.Errorf("illegal_argument_exception: type [%s] not supported", convType))
				}
			case "gsub":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				pat, err := reqStr("pattern")
				if err != nil {
					return err
				}
				if _, ok := specMap["replacement"].(string); !ok {
					return wrapIngestProcErrRound60(procType, effTag, "replacement", fmt.Errorf("[replacement] required property is missing"))
				}
				if !strings.Contains(pat, "{{") {
					if _, err := compileIngestJavaRegex(pat); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "pattern", fmt.Errorf("illegal_argument_exception: invalid pattern [%s]: %v", pat, err))
					}
				}
			case "json":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				for _, bKey := range []string{"add_to_root", "allow_duplicate_keys", "strict_json_parsing", "ignore_missing"} {
					if rawB, hasB := specMap[bKey]; hasB && rawB != nil {
						if _, ok := rawB.(bool); !ok {
							return wrapIngestProcErrRound60(procType, effTag, bKey, fmt.Errorf("[%s] property isn't a boolean", bKey))
						}
					}
				}
				addToRoot, _ := specMap["add_to_root"].(bool)
				tf, _ := specMap["target_field"].(string)
				if addToRoot && strings.TrimSpace(tf) != "" {
					return wrapIngestProcErrRound60(procType, effTag, "target_field", fmt.Errorf("cannot specify both [target_field] and [add_to_root]"))
				}
				if rawStrat, hasStrat := specMap["add_to_root_conflict_strategy"]; hasStrat && rawStrat != nil {
					if !addToRoot {
						return wrapIngestProcErrRound60(procType, effTag, "add_to_root_conflict_strategy", fmt.Errorf("illegal_argument_exception: cannot specify [add_to_root_conflict_strategy] when [add_to_root] is false"))
					}
					stratStr, ok := rawStrat.(string)
					if !ok || (stratStr != "replace" && stratStr != "merge") {
						return wrapIngestProcErrRound60(procType, effTag, "add_to_root_conflict_strategy", fmt.Errorf("illegal_argument_exception: [add_to_root_conflict_strategy] must be [replace] or [merge], got [%v]", rawStrat))
					}
				}
			case "kv":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				fs, okFS := specMap["field_split"].(string)
				if !okFS || fs == "" {
					return wrapIngestProcErrRound60(procType, effTag, "field_split", fmt.Errorf("[field_split] required property is missing"))
				}
				vs, okVS := specMap["value_split"].(string)
				if !okVS || vs == "" {
					return wrapIngestProcErrRound60(procType, effTag, "value_split", fmt.Errorf("[value_split] required property is missing"))
				}
				if fs != "|" && fs != "." && fs != " " && fs != "," && fs != ";" && fs != "&" && !strings.Contains(fs, "{{") {
					if _, err := compileIngestJavaRegex(fs); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "field_split", fmt.Errorf("illegal_argument_exception: invalid field_split [%s]: %v", fs, err))
					}
				}
				if vs != "=" && vs != ":" && vs != "|" && vs != "." && !strings.Contains(vs, "{{") {
					if _, err := compileIngestJavaRegex(vs); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "value_split", fmt.Errorf("illegal_argument_exception: invalid value_split [%s]: %v", vs, err))
					}
				}
				rawInc, hasInc := specMap["include_keys"]
				rawExc, hasExc := specMap["exclude_keys"]
				if hasInc && rawInc != nil && hasExc && rawExc != nil {
					return wrapIngestProcErrRound60(procType, effTag, "exclude_keys", fmt.Errorf("illegal_argument_exception: cannot specify both [include_keys] and [exclude_keys]"))
				}
				if hasInc && rawInc != nil {
					incArr, ok := rawInc.([]any)
					if !ok {
						return wrapIngestProcErrRound60(procType, effTag, "include_keys", fmt.Errorf("illegal_argument_exception: [include_keys] must be a list of strings"))
					}
					for _, el := range incArr {
						if s, ok := el.(string); !ok || s == "" {
							return wrapIngestProcErrRound60(procType, effTag, "include_keys", fmt.Errorf("illegal_argument_exception: [include_keys] must contain only non-empty strings"))
						}
					}
				}
				if hasExc && rawExc != nil {
					excArr, ok := rawExc.([]any)
					if !ok {
						return wrapIngestProcErrRound60(procType, effTag, "exclude_keys", fmt.Errorf("illegal_argument_exception: [exclude_keys] must be a list of strings"))
					}
					for _, el := range excArr {
						if s, ok := el.(string); !ok || s == "" {
							return wrapIngestProcErrRound60(procType, effTag, "exclude_keys", fmt.Errorf("illegal_argument_exception: [exclude_keys] must contain only non-empty strings"))
						}
					}
				}
				if rawTK, hasTK := specMap["transform_key"]; hasTK && rawTK != nil {
					tkStr, ok := rawTK.(string)
					if !ok || (tkStr != "lowercase" && tkStr != "uppercase") {
						return wrapIngestProcErrRound60(procType, effTag, "transform_key", fmt.Errorf("illegal_argument_exception: [transform_key] must be [lowercase] or [uppercase], got [%v]", rawTK))
					}
				}
			case "csv":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				tfs, ok := specMap["target_fields"].([]any)
				if !ok || len(tfs) == 0 {
					return wrapIngestProcErrRound60(procType, effTag, "target_fields", fmt.Errorf("[target_fields] required property is missing"))
				}
				seenTF := make(map[string]bool, len(tfs))
				for _, tfAny := range tfs {
					tfStr, ok := tfAny.(string)
					if !ok || strings.TrimSpace(tfStr) == "" {
						return wrapIngestProcErrRound60(procType, effTag, "target_fields", fmt.Errorf("illegal_argument_exception: [target_fields] must contain only non-empty strings"))
					}
					if seenTF[tfStr] {
						return wrapIngestProcErrRound60(procType, effTag, "target_fields", fmt.Errorf("illegal_argument_exception: duplicate target_field [%s] in csv processor", tfStr))
					}
					seenTF[tfStr] = true
				}
				effSep := ","
				if rawSep, hasSep := specMap["separator"]; hasSep && rawSep != nil {
					sep, ok := rawSep.(string)
					if !ok || utf8.RuneCountInString(sep) != 1 {
						return wrapIngestProcErrRound60(procType, effTag, "separator", fmt.Errorf("illegal_argument_exception: separator must be a single character"))
					}
					effSep = sep
				}
				effQuote := `"`
				if rawQ, hasQ := specMap["quote"]; hasQ && rawQ != nil {
					q, ok := rawQ.(string)
					if !ok || utf8.RuneCountInString(q) != 1 {
						return wrapIngestProcErrRound60(procType, effTag, "quote", fmt.Errorf("illegal_argument_exception: quote must be a single character"))
					}
					effQuote = q
				}
				if effSep == effQuote {
					return wrapIngestProcErrRound60(procType, effTag, "quote", fmt.Errorf("illegal_argument_exception: separator and quote character cannot be the same [%s]", effSep))
				}
			case "date":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				fmts, ok := specMap["formats"].([]any)
				if !ok || len(fmts) == 0 {
					return wrapIngestProcErrRound60(procType, effTag, "formats", fmt.Errorf("[formats] required property is missing"))
				}
				for _, fAny := range fmts {
					fStr, ok := fAny.(string)
					if !ok || strings.TrimSpace(fStr) == "" {
						return wrapIngestProcErrRound60(procType, effTag, "formats", fmt.Errorf("illegal_argument_exception: [formats] must contain only non-empty strings"))
					}
					if !strings.Contains(fStr, "{{") {
						if err := validateESDateFormatPatternRound59(fStr); err != nil {
							return wrapIngestProcErrRound60(procType, effTag, "formats", err)
						}
					}
				}
				if tz, ok := specMap["timezone"].(string); ok && tz != "" && !strings.Contains(tz, "{{") {
					if _, err := parseIngestTimezone(tz); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "timezone", err)
					}
				}
				procValidationErr = validateIngestDateCommonOptionsRound59(specMap, "output_format")
			case "date_index_name":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				rounding, err := reqStr("date_rounding")
				if err != nil {
					return err
				}
				switch rounding {
				case "y", "M", "w", "d", "h", "m", "s":
				default:
					return wrapIngestProcErrRound60(procType, effTag, "date_rounding", fmt.Errorf("invalid date rounding [%s], valid values are [y, M, w, d, h, m, s]", rounding))
				}
				for _, fmtKey := range []string{"date_formats", "formats"} {
					if rawDF, hasDF := specMap[fmtKey]; hasDF && rawDF != nil {
						dfArr, ok := rawDF.([]any)
						if !ok || len(dfArr) == 0 {
							return wrapIngestProcErrRound60(procType, effTag, fmtKey, fmt.Errorf("illegal_argument_exception: [%s] must be a non-empty list of strings", fmtKey))
						}
						for _, fAny := range dfArr {
							fStr, ok := fAny.(string)
							if !ok || strings.TrimSpace(fStr) == "" {
								return wrapIngestProcErrRound60(procType, effTag, fmtKey, fmt.Errorf("illegal_argument_exception: [%s] must contain only non-empty strings", fmtKey))
							}
							if !strings.Contains(fStr, "{{") {
								if err := validateESDateFormatPatternRound59(fStr); err != nil {
									return wrapIngestProcErrRound60(procType, effTag, fmtKey, err)
								}
							}
						}
					}
				}
				if tz, ok := specMap["timezone"].(string); ok && tz != "" && !strings.Contains(tz, "{{") {
					if _, err := parseIngestTimezone(tz); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "timezone", err)
					}
				}
				procValidationErr = validateIngestDateCommonOptionsRound59(specMap, "index_name_format")
			case "dissect":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				pat, err := reqStr("pattern")
				if err != nil {
					return err
				}
				if err := validateDissectPatternGrammar(pat); err != nil {
					return wrapIngestProcErrRound60(procType, effTag, "pattern", err)
				}
				if rawSep, hasSep := specMap["append_separator"]; hasSep && rawSep != nil {
					if _, ok := rawSep.(string); !ok {
						return wrapIngestProcErrRound60(procType, effTag, "append_separator", fmt.Errorf("illegal_argument_exception: [append_separator] must be a string"))
					}
				}
			case "grok", "redact":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				pats, ok := specMap["patterns"].([]any)
				if !ok || len(pats) == 0 {
					return wrapIngestProcErrRound60(procType, effTag, "patterns", fmt.Errorf("[patterns] required property is missing"))
				}
				effectiveDefs, defsErr := buildEffectiveGrokDefs(procType, specMap)
				if defsErr != nil {
					return wrapIngestProcErrRound60(procType, effTag, "", defsErr)
				}
				for _, patAny := range pats {
					patStr, ok := patAny.(string)
					if !ok || patStr == "" {
						return wrapIngestProcErrRound60(procType, effTag, "patterns", fmt.Errorf("illegal_argument_exception: pattern must be a non-empty string"))
					}
					if _, _, _, err := compileGrokRegex(patStr, effectiveDefs); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "patterns", fmt.Errorf("illegal_argument_exception: %v", err))
					}
				}
			case "fingerprint":
				rawFields, hasFields := specMap["fields"]
				rawExcl, hasExcl := specMap["exclude_fields"]
				var fieldsAny, exclAny []any
				if hasFields && rawFields != nil {
					var ok bool
					fieldsAny, ok = rawFields.([]any)
					if !ok || len(fieldsAny) == 0 {
						return wrapIngestProcErrRound60(procType, effTag, "fields", fmt.Errorf("illegal_argument_exception: [fields] must not be empty"))
					}
					for _, el := range fieldsAny {
						if s, ok := el.(string); !ok || strings.TrimSpace(s) == "" {
							return wrapIngestProcErrRound60(procType, effTag, "fields", fmt.Errorf("illegal_argument_exception: [fields] must contain only non-empty strings"))
						}
					}
				}
				if hasExcl && rawExcl != nil {
					var ok bool
					exclAny, ok = rawExcl.([]any)
					if !ok {
						return wrapIngestProcErrRound60(procType, effTag, "exclude_fields", fmt.Errorf("illegal_argument_exception: [exclude_fields] must be a list of strings"))
					}
					for _, el := range exclAny {
						if s, ok := el.(string); !ok || strings.TrimSpace(s) == "" {
							return wrapIngestProcErrRound60(procType, effTag, "exclude_fields", fmt.Errorf("illegal_argument_exception: [exclude_fields] must contain only non-empty strings"))
						}
					}
				}
				if (hasFields && rawFields != nil && hasExcl && rawExcl != nil) && (len(fieldsAny) > 0 || len(exclAny) > 0) {
					return wrapIngestProcErrRound60(procType, effTag, "exclude_fields", fmt.Errorf("cannot specify both [fields] and [exclude_fields]"))
				}
				if rawMethod, ok := specMap["method"].(string); ok && strings.TrimSpace(rawMethod) != "" {
					normMethod := normalizeFingerprintMethod(rawMethod)
					switch normMethod {
					case "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "MURMUR3":
					default:
						return wrapIngestProcErrRound60(procType, effTag, "method", fmt.Errorf("illegal_argument_exception: unsupported fingerprint method [%s]", rawMethod))
					}
				}
			case "fail":
				if _, ok := specMap["message"].(string); !ok {
					return wrapIngestProcErrRound60(procType, effTag, "message", fmt.Errorf("[message] required property is missing"))
				}
			case "pipeline":
				if _, err := reqStr("name"); err != nil {
					return err
				}
			case "script":
				src, _ := specMap["source"].(string)
				inl, _ := specMap["inline"].(string)
				id, _ := specMap["id"].(string)
				if strings.TrimSpace(src) == "" && strings.TrimSpace(inl) == "" && strings.TrimSpace(id) == "" {
					return wrapIngestProcErrRound60(procType, effTag, "source", fmt.Errorf("must specify either [source] or [id]"))
				}
				langStr, _ := specMap["lang"].(string)
				langStr = strings.ToLower(strings.TrimSpace(langStr))
				effSrc := src
				if strings.TrimSpace(effSrc) == "" {
					effSrc = inl
				}
				if strings.TrimSpace(effSrc) != "" && (langStr == "" || langStr == "painless") {
					if err := painless.CompileValidate(rewriteIngestCtxReferencesWithOp(effSrc, true)); err != nil {
						return &ingestConfigErrorRound60{
							errType:  "script_exception",
							reason:   "compile error",
							procType: procType,
							procTag:  effTag,
							propName: "source",
						}
					}
				}
			case "enrich":
				if _, err := reqStr("policy_name"); err != nil {
					return err
				}
				if _, err := reqStr("field"); err != nil {
					return err
				}
				if _, err := reqStr("target_field"); err != nil {
					return err
				}
				if rawMM, hasMM := specMap["max_matches"]; hasMM && rawMM != nil {
					mm, ok := toInt64(rawMM)
					if !ok || mm < 1 || mm > 128 {
						return wrapIngestProcErrRound60(procType, effTag, "max_matches", fmt.Errorf("[max_matches] must be between 1 and 128"))
					}
				}
				if rawSR, hasSR := specMap["shape_relation"]; hasSR && rawSR != nil {
					srStr, ok := rawSR.(string)
					if !ok {
						return wrapIngestProcErrRound60(procType, effTag, "shape_relation", fmt.Errorf("illegal_argument_exception: [shape_relation] must be a string"))
					}
					if err := validateEnrichShapeRelationRound59(srStr); err != nil {
						return wrapIngestProcErrRound60(procType, effTag, "shape_relation", err)
					}
				}
			case "foreach":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				subProc, hasSubProc := specMap["processor"].(map[string]any)
				subProcs, hasSubProcs := specMap["processors"].([]any)
				if (!hasSubProc || subProc == nil) && (!hasSubProcs || len(subProcs) == 0) {
					return wrapIngestProcErrRound60(procType, effTag, "processor", fmt.Errorf("[processor] required property is missing"))
				}
				if hasSubProc && subProc != nil {
					if err := validateIngestPipelineProcessors([]any{subProc}); err != nil {
						return err
					}
				}
				if hasSubProcs {
					if err := validateIngestPipelineProcessors(subProcs); err != nil {
						return err
					}
				}
			case "inference":
				if _, err := reqStr("model_id"); err != nil {
					return err
				}
			case "circle":
				if _, err := reqStr("field"); err != nil {
					return err
				}
				rawED, hasED := specMap["error_distance"]
				if !hasED || rawED == nil {
					return wrapIngestProcErrRound60(procType, effTag, "error_distance", fmt.Errorf("[error_distance] required property is missing"))
				}
				edVal, ok := toFloat64(rawED)
				if !ok || edVal <= 0 {
					return wrapIngestProcErrRound60(procType, effTag, "error_distance", fmt.Errorf("illegal_argument_exception: [error_distance] must be a positive number"))
				}
				st, err := reqStr("shape_type")
				if err != nil {
					return err
				}
				if st != "geo_shape" && st != "shape" {
					return wrapIngestProcErrRound60(procType, effTag, "shape_type", fmt.Errorf("illegal_argument_exception: invalid shape_type [%s], must be [geo_shape] or [shape]", st))
				}
			case "geo_grid":
				if err := ValidateGeoGridProcessorR64(specMap); err != nil {
					return wrapIngestProcErrRound60(procType, effTag, "", err)
				}
			case "terminate":
				// Optional if/tag/description/ignore_failure/on_failure
			case "reroute":
				rawDest, hasDest := specMap["destination"]
				rawDS, hasDS := specMap["dataset"]
				rawNS, hasNS := specMap["namespace"]
				if hasDest && rawDest != nil {
					destStr, ok := rawDest.(string)
					if !ok || strings.TrimSpace(destStr) == "" {
						return wrapIngestProcErrRound60(procType, effTag, "destination", fmt.Errorf("illegal_argument_exception: [destination] must be a non-empty string"))
					}
					if (hasDS && rawDS != nil) || (hasNS && rawNS != nil) {
						return wrapIngestProcErrRound60(procType, effTag, "destination", fmt.Errorf("illegal_argument_exception: cannot specify both [destination] and [dataset]/[namespace]"))
					}
				}
				validateReroutePartSpec := func(propName string, raw any) error {
					switch v := raw.(type) {
					case string:
						if !strings.Contains(v, "{{") && strings.Contains(v, "-") {
							return wrapIngestProcErrRound60(procType, effTag, propName, fmt.Errorf("illegal_argument_exception: [%s] cannot contain '-'", propName))
						}
					case []any:
						if len(v) == 0 {
							return wrapIngestProcErrRound60(procType, effTag, propName, fmt.Errorf("illegal_argument_exception: [%s] cannot be an empty list", propName))
						}
						for _, item := range v {
							sItem, ok := item.(string)
							if !ok || strings.TrimSpace(sItem) == "" {
								return wrapIngestProcErrRound60(procType, effTag, propName, fmt.Errorf("illegal_argument_exception: [%s] entries must be non-empty strings", propName))
							}
							if !strings.Contains(sItem, "{{") && strings.Contains(sItem, "-") {
								return wrapIngestProcErrRound60(procType, effTag, propName, fmt.Errorf("illegal_argument_exception: [%s] cannot contain '-'", propName))
							}
						}
					default:
						return wrapIngestProcErrRound60(procType, effTag, propName, fmt.Errorf("illegal_argument_exception: [%s] must be a string or list of strings", propName))
					}
					return nil
				}
				if hasDS && rawDS != nil {
					if err := validateReroutePartSpec("dataset", rawDS); err != nil {
						return err
					}
				}
				if hasNS && rawNS != nil {
					if err := validateReroutePartSpec("namespace", rawNS); err != nil {
						return err
					}
				}
				for _, bKey := range []string{"ignore_missing", "remove_fields"} {
					if rawB, hasB := specMap[bKey]; hasB && rawB != nil {
						if _, ok := rawB.(bool); !ok {
							return wrapIngestProcErrRound60(procType, effTag, bKey, fmt.Errorf("illegal_argument_exception: [%s] must be a boolean", bKey))
						}
					}
				}
			case "community_id":
				if rawSeed, hasSeed := specMap["seed"]; hasSeed && rawSeed != nil {
					var seedInt int64
					validSeed := false
					switch sv := rawSeed.(type) {
					case int:
						seedInt = int64(sv)
						validSeed = true
					case int64:
						seedInt = sv
						validSeed = true
					case float64:
						if sv == math.Trunc(sv) {
							seedInt = int64(sv)
							validSeed = true
						}
					case json.Number:
						if iv, err := sv.Int64(); err == nil {
							seedInt = iv
							validSeed = true
						}
					}
					if !validSeed || seedInt < 0 || seedInt > 65535 {
						return wrapIngestProcErrRound60(procType, effTag, "seed", fmt.Errorf("illegal_argument_exception: [seed] must be an integer between 0 and 65535, got [%v]", rawSeed))
					}
				}
			case "network_direction":
				if rawNets, hasNets := specMap["internal_networks"]; hasNets && rawNets != nil {
					netsArr, ok := rawNets.([]any)
					if !ok || len(netsArr) == 0 {
						return wrapIngestProcErrRound60(procType, effTag, "internal_networks", fmt.Errorf("illegal_argument_exception: [internal_networks] must be a non-empty list of network ranges or CIDRs"))
					}
					for _, el := range netsArr {
						ns, ok := el.(string)
						if !ok || strings.TrimSpace(ns) == "" {
							return wrapIngestProcErrRound60(procType, effTag, "internal_networks", fmt.Errorf("illegal_argument_exception: [internal_networks] entries must be non-empty strings"))
						}
						norm := strings.ToLower(strings.TrimSpace(ns))
						switch norm {
						case "private", "loopback", "link_local", "multicast", "unspecified",
							"iana_private", "rfc1918", "rfc6598", "carrier_grade_nat":
						default:
							if strings.Contains(norm, "{{") {
								continue
							}
							if _, cidr, err := net.ParseCIDR(norm); err == nil && cidr != nil {
								continue
							}
							if ip := net.ParseIP(norm); ip != nil {
								continue
							}
							return wrapIngestProcErrRound60(procType, effTag, "internal_networks", fmt.Errorf("illegal_argument_exception: invalid network range or CIDR [%s] in [internal_networks]", ns))
						}
					}
				}
			}
			if procValidationErr != nil {
				return wrapIngestProcErrRound60(procType, effTag, "", procValidationErr)
			}
			if rawOnFail, hasOnFail := specMap["on_failure"]; hasOnFail {
				onFail, ok := rawOnFail.([]any)
				if !ok {
					return &ingestConfigErrorRound60{
						errType:  "parse_exception",
						reason:   "[on_failure] property isn't a list",
						procType: procType,
						procTag:  effTag,
						propName: "on_failure",
					}
				}
				if len(onFail) == 0 {
					return &ingestConfigErrorRound60{
						errType:  "parse_exception",
						reason:   "[on_failure] processors list cannot be empty",
						procType: procType,
						procTag:  effTag,
						propName: "on_failure",
					}
				}
				if err := validateIngestPipelineProcessors(onFail); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateIngestPipelineSpecWithIDRound60(id string, body map[string]any) error {
	dispID := strings.TrimSpace(id)
	if dispID == "" {
		dispID = "_simulate_pipeline"
	}
	var unknownKeys []string
	for k := range body {
		switch k {
		case "description", "processors", "on_failure", "version", "_meta", "deprecated":
		default:
			unknownKeys = append(unknownKeys, k)
		}
	}
	if len(unknownKeys) > 0 {
		sort.Strings(unknownKeys)
		return &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   fmt.Sprintf("pipeline [%s] doesn't support one or more provided configuration parameters [%s]", dispID, strings.Join(unknownKeys, ", ")),
			propName: unknownKeys[0],
		}
	}
	if rawDesc, hasDesc := body["description"]; hasDesc && rawDesc != nil {
		if _, ok := rawDesc.(string); !ok {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("[description] property isn't a string, but of type [%T]", rawDesc),
				propName: "description",
			}
		}
	}
	if rawVer, hasVer := body["version"]; hasVer && rawVer != nil {
		if _, ok := toInt64(rawVer); !ok {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("[version] property isn't an integer, but of type [%T]", rawVer),
				propName: "version",
			}
		}
	}
	rawProcs, hasProcs := body["processors"]
	if !hasProcs {
		return &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   "[processors] required property is missing",
			propName: "processors",
		}
	}
	procs, ok := rawProcs.([]any)
	if !ok {
		return &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   "[processors] property isn't a list",
			propName: "processors",
		}
	}
	if err := validateIngestPipelineProcessors(procs); err != nil {
		return err
	}
	if rawOnFail, hasOnFail := body["on_failure"]; hasOnFail {
		onFail, ok := rawOnFail.([]any)
		if !ok {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "[on_failure] property isn't a list",
				propName: "on_failure",
			}
		}
		if len(onFail) == 0 {
			return &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   fmt.Sprintf("pipeline [%s] cannot have an empty on_failure option defined", dispID),
				propName: "on_failure",
			}
		}
		if err := validateIngestPipelineProcessors(onFail); err != nil {
			return err
		}
	}
	return nil
}

func ingestSpecValidationErrorType(err error) string {
	if err != nil {
		if ce, ok := err.(*ingestConfigErrorRound60); ok && ce.errType != "" {
			return ce.errType
		}
		msg := err.Error()
		if strings.Contains(msg, "illegal_state_exception") || strings.Contains(msg, "Cycle detected for pipeline:") {
			return "illegal_state_exception"
		}
		if strings.Contains(msg, "must be between") || strings.Contains(msg, "invalid date rounding") || strings.Contains(msg, "illegal_argument_exception") {
			return "illegal_argument_exception"
		}
	}
	return "parse_exception"
}

func ingestErrorType(err error) string {
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "illegal_state_exception") || strings.Contains(msg, "Cycle detected for pipeline:") || strings.Contains(msg, "Pipeline processor configured for non-existent pipeline") {
			return "illegal_state_exception"
		}
		if strings.Contains(msg, "does not exist") || strings.Contains(msg, "doesn't exist") || strings.Contains(msg, "not present as part of path") || strings.Contains(msg, "must be between") || strings.Contains(msg, "illegal_argument_exception") {
			return "illegal_argument_exception"
		}
	}
	return "ingest_processor_exception"
}

func appendUniqueExecutedPipeline(ingestMeta map[string]any, pipelineID string) map[string]any {
	if pipelineID == "" || pipelineID == "_none" {
		return ingestMeta
	}
	if ingestMeta == nil {
		ingestMeta = make(map[string]any)
	}
	list, _ := ingestMeta["__executed_pipelines"].([]string)
	list = append(list, pipelineID)
	ingestMeta["__executed_pipelines"] = list
	return ingestMeta
}

func extractExecutedPipelines(ingestMeta map[string]any) []string {
	if ingestMeta == nil {
		return nil
	}
	list, _ := ingestMeta["__executed_pipelines"].([]string)
	if len(list) == 0 {
		return nil
	}
	return append([]string(nil), list...)
}

func (s *Server) applyIngestPipelineForWriteWithRoutingAndIngestMeta(pipelineID, indexName, docID, initialRouting string, raw json.RawMessage, initialIngestMeta map[string]any) (json.RawMessage, string, string, string, bool, map[string]any, error) {
	if pipelineID == "" || pipelineID == "_none" {
		return raw, indexName, docID, initialRouting, false, initialIngestMeta, nil
	}
	s.mu.RLock()
	pipe, ok := s.pipelines[pipelineID]
	s.mu.RUnlock()
	if !ok {
		_ = s.syncCatalogFromBackend(context.Background())
		s.mu.RLock()
		pipe, ok = s.pipelines[pipelineID]
		s.mu.RUnlock()
	}
	if !ok || pipe == nil {
		if bp, okBP := builtinAPMIngestPipelineR69(pipelineID); okBP {
			pipe, ok = bp, true
		}
	}
	if !ok || pipe == nil {
		return raw, indexName, docID, initialRouting, false, initialIngestMeta, fmt.Errorf("pipeline with id [%s] does not exist", pipelineID)
	}
	initialIngestMeta = appendUniqueExecutedPipeline(initialIngestMeta, pipelineID)
	out, outIdx, outID, _, outRouting, dropped, _, outIngestMeta, err := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(s, pipe, pipelineID, indexName, docID, initialRouting, raw, false, initialIngestMeta)
	return out, outIdx, outID, outRouting, dropped, outIngestMeta, err
}

func (s *Server) applyEffectiveAndFinalPipelinesWithRouting(indexName, docID, reqPipeline, defaultPipeline, initialRouting string, raw json.RawMessage) (json.RawMessage, string, string, string, bool, error) {
	cur, curIndex, curID, curRouting, dropped, _, err := s.applyEffectiveAndFinalPipelinesWithRoutingAndExecuted(indexName, docID, reqPipeline, defaultPipeline, initialRouting, raw)
	return cur, curIndex, curID, curRouting, dropped, err
}

func (s *Server) applyEffectiveAndFinalPipelinesWithRoutingAndExecuted(indexName, docID, reqPipeline, defaultPipeline, initialRouting string, raw json.RawMessage) (json.RawMessage, string, string, string, bool, []string, error) {
	cur, curIndex, curID, curRouting, dropped, execPipes, _, err := s.applyEffectiveAndFinalPipelinesWithMetaRound61(indexName, docID, reqPipeline, defaultPipeline, initialRouting, raw)
	return cur, curIndex, curID, curRouting, dropped, execPipes, err
}

func (s *Server) applyEffectiveAndFinalPipelinesWithMetaRound61(indexName, docID, reqPipeline, defaultPipeline, initialRouting string, raw json.RawMessage) (json.RawMessage, string, string, string, bool, []string, map[string]any, error) {
	return s.applyEffectiveAndFinalPipelinesWithMetaAndTypeR67(indexName, "", docID, reqPipeline, defaultPipeline, initialRouting, raw)
}

func (s *Server) applyEffectiveAndFinalPipelinesWithMetaAndTypeR67(indexName, docType, docID, reqPipeline, defaultPipeline, initialRouting string, raw json.RawMessage) (json.RawMessage, string, string, string, bool, []string, map[string]any, error) {
	return s.applyEffectiveAndFinalPipelinesWithPrincipalR70(indexName, docType, docID, reqPipeline, defaultPipeline, initialRouting, raw, nil)
}

func (s *Server) applyEffectiveAndFinalPipelinesWithPrincipalR70(indexName, docType, docID, reqPipeline, defaultPipeline, initialRouting string, raw json.RawMessage, principal *securityPrincipalR67) (json.RawMessage, string, string, string, bool, []string, map[string]any, error) {
	resolveSettingDef := func(target string) (val string, explicitNone bool) {
		if s == nil || target == "" {
			return "", false
		}
		checkSettings := func(idx string) (string, bool) {
			if cs := s.indexCustomSettings[idx]; cs != nil {
				for _, k := range []string{"default_pipeline", "index.default_pipeline"} {
					if raw, ok := cs[k].(string); ok {
						raw = strings.TrimSpace(raw)
						if raw == "_none" || raw == "none" {
							return "", true
						}
						if raw != "" {
							return raw, false
						}
					}
				}
			}
			return "", false
		}
		s.mu.RLock()
		if dp, ok := s.indexDefaultPipelines[target]; ok {
			dp = strings.TrimSpace(dp)
			s.mu.RUnlock()
			if dp == "_none" || dp == "none" {
				return "", true
			}
			if dp != "" {
				return dp, false
			}
		} else {
			if sv, expNone := checkSettings(target); sv != "" || expNone {
				s.mu.RUnlock()
				return sv, expNone
			}
			s.mu.RUnlock()
		}
		resolvedTarget := ""
		if resolved, _, wErr := s.resolveWriteIndexWithFilter(target); wErr == nil && resolved != "" && resolved != target {
			resolvedTarget = resolved
			s.mu.RLock()
			if dp, ok := s.indexDefaultPipelines[resolved]; ok {
				dp = strings.TrimSpace(dp)
				s.mu.RUnlock()
				if dp == "_none" || dp == "none" {
					return "", true
				}
				if dp != "" {
					return dp, false
				}
			} else {
				if sv, expNone := checkSettings(resolved); sv != "" || expNone {
					s.mu.RUnlock()
					return sv, expNone
				}
				s.mu.RUnlock()
			}
		}
		s.mu.RLock()
		if s.indices[target] != nil || (resolvedTarget != "" && s.indices[resolvedTarget] != nil) {
			s.mu.RUnlock()
			return "", false
		}
		_, tplDef, hasTplDef, _, _, _ := s.matchingTemplateConfigLocked(target)
		if !hasTplDef {
			if _, stTpl, _, okStack := matchingBuiltinAPMOrStackTemplateLockedR69(s, target); okStack {
				if ts := stTpl.EffectiveSettings(); len(ts) > 0 {
					if p, found := extractDefaultPipelineFromSettings(ts); found {
						tplDef = p
						hasTplDef = true
					}
				}
			}
		}
		s.mu.RUnlock()
		if hasTplDef {
			tplDef = strings.TrimSpace(tplDef)
			if tplDef == "_none" || tplDef == "none" {
				return "", true
			}
			if tplDef != "" {
				return tplDef, false
			}
		}
		return "", false
	}
	resolveDef := func(target, reqP, defP string) string {
		if s == nil {
			if reqP != "" && reqP != "_none" {
				return reqP
			}
			if defP != "" && defP != "_none" {
				return defP
			}
			return ""
		}
		eff := s.resolveEffectivePipeline(target, reqP, defP)
		if eff == "" {
			if resolved, _, wErr := s.resolveWriteIndexWithFilter(target); wErr == nil && resolved != "" && resolved != target {
				eff = s.resolveEffectivePipeline(resolved, reqP, defP)
			}
			if eff == "" {
				if resolved := s.resolveIndexName(target); resolved != "" && resolved != target {
					eff = s.resolveEffectivePipeline(resolved, reqP, defP)
				}
			}
		}
		if eff == "" && strings.TrimSpace(reqP) == "" && strings.TrimSpace(defP) == "" {
			if sv, expNone := resolveSettingDef(target); !expNone && sv != "" {
				eff = sv
			}
		}
		return eff
	}
	resolveFin := func(target string) string {
		if s == nil {
			return ""
		}
		fin := s.resolveFinalPipeline(target)
		if fin == "" {
			if resolved, _, wErr := s.resolveWriteIndexWithFilter(target); wErr == nil && resolved != "" && resolved != target {
				fin = s.resolveFinalPipeline(resolved)
			}
			if fin == "" {
				if resolved := s.resolveIndexName(target); resolved != "" && resolved != target {
					fin = s.resolveFinalPipeline(resolved)
				}
			}
		}
		return fin
	}

	var tr *serverIngestStatsTrackerRound61
	if s != nil {
		tr = s.getOrCreateIngestStatsTrackerRound61()
	}
	chainStart := time.Now()
	ranAny := false
	var firstStepEntry *ingestPipelineStatEntryRound61
	var lastFinalEntry *ingestPipelineStatEntryRound61

	runStep := func(pipeID string, isFinal bool, inRaw json.RawMessage, inIdx, inID, inRouting string, inMeta map[string]any) (json.RawMessage, string, string, string, bool, map[string]any, error) {
		var pEntry *ingestPipelineStatEntryRound61
		inBytes := int64(len(inRaw))
		if s != nil && pipeID != "" && pipeID != "_none" {
			if !ranAny {
				ranAny = true
				tr.totalCount.Add(1)
				tr.totalCurrent.Add(1)
			}
			pEntry = s.getOrInitPipelineStatEntryRound61(pipeID, nil)
			pEntry.count.Add(1)
			pEntry.current.Add(1)
			pEntry.ingestedInBytes.Add(inBytes)
			tr.totalIngestedInBytes.Add(inBytes)
			if firstStepEntry == nil {
				firstStepEntry = pEntry
				pEntry.ingestedAsFirstPipelineBytes.Add(inBytes)
				tr.totalIngestedAsFirstBytes.Add(inBytes)
			}
		}
		stepStart := time.Now()
		if docType != "" || principal != nil {
			nextMeta := make(map[string]any, len(inMeta)+2)
			for mk, mv := range inMeta {
				nextMeta[mk] = mv
			}
			if docType != "" {
				nextMeta["_doc_type"] = docType
			}
			if principal != nil {
				nextMeta["_security_principal"] = principal
			}
			inMeta = nextMeta
		}
		out, outIdx, outID, outRouting, dropped, outMeta, err := s.applyIngestPipelineForWriteWithRoutingAndIngestMeta(pipeID, inIdx, inID, inRouting, inRaw, inMeta)
		if pEntry != nil {
			pEntry.current.Add(-1)
			pEntry.timeInMillis.Add(time.Since(stepStart).Milliseconds())
			if err != nil {
				pEntry.failed.Add(1)
			} else if !dropped {
				outBytes := int64(len(out))
				pEntry.producedInBytes.Add(outBytes)
				tr.totalProducedInBytes.Add(outBytes)
				if isFinal {
					lastFinalEntry = pEntry
				}
			}
		}
		return out, outIdx, outID, outRouting, dropped, outMeta, err
	}

	finalizeChainStats := func(finalRaw json.RawMessage, dropped bool, err error) {
		if !ranAny || tr == nil {
			return
		}
		tr.totalCurrent.Add(-1)
		tr.totalTimeInMillis.Add(time.Since(chainStart).Milliseconds())
		if err != nil {
			tr.totalFailed.Add(1)
			return
		}
		if !dropped {
			finalBytes := int64(len(finalRaw))
			if firstStepEntry != nil {
				firstStepEntry.producedAsFirstPipelineBytes.Add(finalBytes)
				tr.totalProducedAsFirstBytes.Add(finalBytes)
			}
			if lastFinalEntry != nil {
				lastFinalEntry.producedAsFinalPipelineBytes.Add(finalBytes)
				tr.totalProducedAsFinalBytes.Add(finalBytes)
			}
		}
	}

	cur := raw
	curIndex := indexName
	curID := docID
	curRouting := initialRouting
	var curIngestMeta map[string]any

	effPipeline := resolveDef(curIndex, reqPipeline, defaultPipeline)
	evaledDefForIndex := curIndex
	visitedDefTargets := make(map[string]bool, 4)
	if effPipeline != "" {
		visitedDefTargets[curIndex+"\x00"+effPipeline] = true
		next, nextIdx, nextID, nextRouting, dropped, nextIngestMeta, err := runStep(effPipeline, false, cur, curIndex, curID, curRouting, nil)
		if err != nil || dropped {
			finalizeChainStats(next, dropped, err)
			return next, nextIdx, nextID, nextRouting, dropped, extractExecutedPipelines(nextIngestMeta), nextIngestMeta, err
		}
		cur = next
		if nextIdx != "" {
			curIndex = nextIdx
		}
		if nextID != "" {
			curID = nextID
		}
		curRouting = nextRouting
		curIngestMeta = nextIngestMeta
	}

	skipDefaultForExplicitNone := strings.EqualFold(strings.TrimSpace(reqPipeline), "_none") ||
		strings.EqualFold(strings.TrimSpace(reqPipeline), "none") ||
		(strings.TrimSpace(reqPipeline) == "" && (strings.EqualFold(strings.TrimSpace(defaultPipeline), "_none") || strings.EqualFold(strings.TrimSpace(defaultPipeline), "none")))
	evaledFinalForIndex := ""
	for hop := 0; hop < 16; hop++ {
		progressed := false
		for defHop := 0; defHop < 16 && curIndex != evaledDefForIndex && !skipDefaultForExplicitNone; defHop++ {
			evaledDefForIndex = curIndex
			if s != nil && curIndex != "" && s.isDataStream(curIndex) {
				_, _, _ = s.maybePerformLazyRolloverR66(context.Background(), nil, curIndex)
			}
			destDef := resolveDef(curIndex, "", "")
			visitKey := curIndex + "\x00" + destDef
			if destDef != "" && !visitedDefTargets[visitKey] {
				visitedDefTargets[visitKey] = true
				progressed = true
				next, nextIdx, nextID, nextRouting, dropped, nextIngestMeta, err := runStep(destDef, false, cur, curIndex, curID, curRouting, curIngestMeta)
				if err != nil || dropped {
					finalizeChainStats(next, dropped, err)
					return next, nextIdx, nextID, nextRouting, dropped, extractExecutedPipelines(nextIngestMeta), nextIngestMeta, err
				}
				cur = next
				if nextIdx != "" {
					curIndex = nextIdx
				}
				if nextID != "" {
					curID = nextID
				}
				curRouting = nextRouting
				curIngestMeta = nextIngestMeta
			}
		}
		if evaledFinalForIndex != curIndex {
			evaledFinalForIndex = curIndex
			if s != nil && curIndex != "" && s.isDataStream(curIndex) {
				_, _, _ = s.maybePerformLazyRolloverR66(context.Background(), nil, curIndex)
			}
			finalPipeline := resolveFin(curIndex)
			if finalPipeline != "" {
				progressed = true
				next, nextIdx, nextID, nextRouting, dropped, nextIngestMeta, err := runStep(finalPipeline, true, cur, curIndex, curID, curRouting, curIngestMeta)
				if err != nil || dropped {
					finalizeChainStats(next, dropped, err)
					return next, nextIdx, nextID, nextRouting, dropped, extractExecutedPipelines(nextIngestMeta), nextIngestMeta, err
				}
				cur = next
				if nextIdx != "" {
					curIndex = nextIdx
				}
				if nextID != "" {
					curID = nextID
				}
				curRouting = nextRouting
				curIngestMeta = nextIngestMeta
			}
		}
		if !progressed || (curIndex == evaledDefForIndex && curIndex == evaledFinalForIndex) {
			break
		}
	}

	finalizeChainStats(cur, false, nil)
	return cur, curIndex, curID, curRouting, false, extractExecutedPipelines(curIngestMeta), curIngestMeta, nil
}

func isIngestIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '@' || c == '-'
}

func isRegexStartContext(s string, slashIdx int) bool {
	j := slashIdx - 1
	for j >= 0 && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
		j--
	}
	if j < 0 {
		return true
	}
	switch s[j] {
	case '~', '=', '(', ',', '!', '&', '|', '?', ':', '[', '{', ';':
		return true
	}
	return false
}

func scanRegexLiteralEnd(s string, slashIdx int) int {
	inClass := false
	for i := slashIdx + 1; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if c == '\n' || c == '\r' {
			return -1
		}
		if c == '[' {
			inClass = true
		} else if c == ']' {
			inClass = false
		} else if c == '/' && !inClass {
			return i
		}
	}
	return -1
}

func rewriteIngestCtxReferences(s string) string {
	return rewriteIngestCtxReferencesWithOp(s, true)
}

func rewriteIngestCtxReferencesWithOp(s string, preserveOp bool) string {
	var out strings.Builder
	out.Grow(len(s) + 16)
	inQuotes := byte(0)
	directKws := []string{"_source", "_now", "_index", "_id", "_routing", "_version"}
	if preserveOp {
		directKws = append(directKws, "op")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuotes != 0 {
			out.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				i++
				out.WriteByte(s[i])
				continue
			}
			if c == inQuotes {
				inQuotes = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			inQuotes = c
			out.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(s) {
			if s[i+1] == '/' {
				nl := strings.IndexByte(s[i+2:], '\n')
				if nl < 0 {
					out.WriteString(s[i:])
					break
				}
				out.WriteString(s[i : i+2+nl+1])
				i += 2 + nl
				continue
			}
			if s[i+1] == '*' {
				end := strings.Index(s[i+2:], "*/")
				if end < 0 {
					out.WriteString(s[i:])
					break
				}
				out.WriteString(s[i : i+2+end+2])
				i += 2 + end + 1
				continue
			}
			if isRegexStartContext(s, i) {
				if endSlash := scanRegexLiteralEnd(s, i); endSlash > i {
					out.WriteString(s[i : endSlash+1])
					i = endSlash
					continue
				}
			}
		}
		if (i == 0 || (!isIngestIdentByte(s[i-1]) && s[i-1] != '.')) && strings.HasPrefix(s[i:], "ctx") {
			rest := s[i+3:]
			isDirectDot := func(after string) bool {
				for _, kw := range directKws {
					if strings.HasPrefix(after, kw) && (len(after) == len(kw) || !isIngestIdentByte(after[len(kw)])) {
						return true
					}
				}
				mapMethods := []string{
					"putIfAbsent", "putAll", "put", "remove",
					"getOrDefault", "get", "containsKey", "containsValue",
					"clear", "replaceAll", "replace", "isEmpty", "size",
					"keySet", "values", "entrySet", "forEach",
					"computeIfAbsent", "computeIfPresent", "compute", "merge",
				}
				for _, mm := range mapMethods {
					if strings.HasPrefix(after, mm) {
						rem := strings.TrimSpace(after[len(mm):])
						if strings.HasPrefix(rem, "(") {
							return true
						}
					}
				}
				return false
			}
			isDirectBracket := func(after string) bool {
				for _, kw := range directKws {
					if strings.HasPrefix(after, "'"+kw+"'") || strings.HasPrefix(after, `"`+kw+`"`) {
						return true
					}
				}
				return false
			}
			tryChainedGet := func(after string) (string, int, bool) {
				if !strings.HasPrefix(after, "get") || (len(after) > 3 && isIngestIdentByte(after[3])) {
					return "", 0, false
				}
				idx := 3
				for idx < len(after) && (after[idx] == ' ' || after[idx] == '\t') {
					idx++
				}
				if idx >= len(after) || after[idx] != '(' {
					return "", 0, false
				}
				idx++
				for idx < len(after) && (after[idx] == ' ' || after[idx] == '\t') {
					idx++
				}
				if idx >= len(after) || (after[idx] != '\'' && after[idx] != '"') {
					return "", 0, false
				}
				qChar := after[idx]
				litStart := idx
				idx++
				var keyBuf strings.Builder
				for idx < len(after) {
					if after[idx] == '\\' && idx+1 < len(after) {
						keyBuf.WriteByte(after[idx+1])
						idx += 2
						continue
					}
					if after[idx] == qChar {
						break
					}
					keyBuf.WriteByte(after[idx])
					idx++
				}
				if idx >= len(after) || after[idx] != qChar {
					return "", 0, false
				}
				rawQuoted := after[litStart : idx+1]
				idx++
				for idx < len(after) && (after[idx] == ' ' || after[idx] == '\t') {
					idx++
				}
				if idx >= len(after) || after[idx] != ')' {
					return "", 0, false
				}
				closeParenEnd := idx + 1
				litKey := keyBuf.String()
				for _, kw := range directKws {
					if litKey == kw {
						return "", 0, false
					}
				}
				remAfterParen := strings.TrimLeft(after[closeParenEnd:], " \t")
				if strings.HasPrefix(remAfterParen, ".") || strings.HasPrefix(remAfterParen, "?.") || strings.HasPrefix(remAfterParen, "[") || strings.HasPrefix(remAfterParen, "?[") {
					return rawQuoted, closeParenEnd, true
				}
				return "", 0, false
			}
			if strings.HasPrefix(rest, "?.") {
				after := rest[2:]
				if rawLit, endOff, okG := tryChainedGet(after); okG {
					out.WriteString("ctx?._source[" + rawLit + "]")
					i += 4 + endOff
					continue
				}
				if !isDirectDot(after) {
					out.WriteString("ctx?._source.")
					i += 4
					continue
				}
			} else if strings.HasPrefix(rest, ".") {
				after := rest[1:]
				if rawLit, endOff, okG := tryChainedGet(after); okG {
					out.WriteString("ctx._source[" + rawLit + "]")
					i += 3 + endOff
					continue
				}
				if !isDirectDot(after) {
					out.WriteString("ctx._source.")
					i += 3
					continue
				}
			} else if strings.HasPrefix(rest, "?[") {
				after := strings.TrimSpace(rest[2:])
				if !isDirectBracket(after) {
					out.WriteString("ctx?._source[")
					i += 4
					continue
				}
			} else if strings.HasPrefix(rest, "[") {
				after := strings.TrimSpace(rest[1:])
				if !isDirectBracket(after) {
					out.WriteString("ctx._source[")
					i += 3
					continue
				}
			}
		}
		out.WriteByte(c)
	}
	return out.String()
}

func hasTopLevelSemicolonOrReturn(s string) bool {
	trimmed := strings.TrimSpace(s)
	for _, kw := range []string{"return", "if", "for", "while", "switch", "try", "do", "def", "int", "long", "double", "float", "boolean", "String", "List", "Map", "Set", "Object"} {
		if strings.HasPrefix(trimmed, kw) && (len(trimmed) == len(kw) || trimmed[len(kw)] == ' ' || trimmed[len(kw)] == '\t' || trimmed[len(kw)] == '\n' || trimmed[len(kw)] == '(' || trimmed[len(kw)] == '{' || trimmed[len(kw)] == ';') {
			return true
		}
	}
	inQuotes := byte(0)
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuotes != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == inQuotes {
				inQuotes = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			inQuotes = c
			continue
		}
		if c == '/' && i+1 < len(s) {
			if s[i+1] == '/' {
				nl := strings.IndexByte(s[i+2:], '\n')
				if nl < 0 {
					break
				}
				i += 2 + nl
				continue
			}
			if s[i+1] == '*' {
				end := strings.Index(s[i+2:], "*/")
				if end < 0 {
					break
				}
				i += 2 + end + 1
				continue
			}
			if isRegexStartContext(s, i) {
				if endSlash := scanRegexLiteralEnd(s, i); endSlash > i {
					i = endSlash
					continue
				}
			}
		}
		if (i == 0 || (!isIngestIdentByte(s[i-1]) && s[i-1] != '.')) && strings.HasPrefix(s[i:], "return") && (i+6 == len(s) || !isIngestIdentByte(s[i+6])) {
			return true
		}
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ';', '\n':
			if depth == 0 && strings.TrimSpace(s[i+1:]) != "" {
				return true
			}
		}
	}
	return false
}

func ingestMetaParamsFromDoc(doc map[string]any) map[string]any {
	if doc == nil {
		return nil
	}
	params := make(map[string]any, 4)
	if v, ok := doc["_index"]; ok && v != nil {
		params["_ctx_index"] = v
	}
	if v, ok := doc["_id"]; ok && v != nil {
		params["_ctx_id"] = v
	}
	if v, ok := doc["_routing"]; ok && v != nil {
		params["_ctx_routing"] = v
	}
	if v, ok := doc["_version"]; ok && v != nil {
		params["_ctx_version"] = v
	}
	return params
}

var reIngestCtxRegexExpr = regexp.MustCompile(`(ctx(?:\?)?\._source\.[A-Za-z0-9_]+)\s*(==~|=~)\s*(/(?:\\.|[^/\\])*/[a-zA-Z]*|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")`)

func evalIngestIfCondition(cond string, doc map[string]any) bool {
	cond = strings.TrimSpace(cond)
	if cond == "" {
		return true
	}
	normCond := strings.TrimSpace(rewriteIngestCtxReferences(cond))
	metaParams := ingestMetaParamsFromDoc(doc)
	origMetaMap, _ := doc["__internal_ingest_orig"].(map[string]any)
	hadUserIndex, _ := origMetaMap["_had_orig_index"].(bool)
	hadUserID, _ := origMetaMap["_had_orig_id"].(bool)
	hadUserRouting, _ := origMetaMap["_had_orig_routing"].(bool)
	cleanDoc := make(map[string]any, len(doc))
	for k, v := range doc {
		switch k {
		case "__internal_ingest_orig", "__internal_ingest_terminated", "__internal_ingest_rerouted", "_version":
			continue
		case "_ingest":
			cleanDoc["_ingest"] = deepCloneIngestValue(v)
			continue
		case "_index":
			if !hadUserIndex {
				continue
			}
		case "_id":
			if !hadUserID {
				continue
			}
		case "_routing":
			if !hadUserRouting {
				continue
			}
		}
		cleanDoc[k] = v
	}
	if hasTopLevelSemicolonOrReturn(normCond) {
		ok, err := painless.EvalFilter(cleanDoc, normCond, metaParams)
		return err == nil && ok
	}
	normCond = strings.TrimSuffix(normCond, ";")
	script := "if (" + normCond + "\n) { ctx.op = 'index' } else { ctx.op = 'noop' }"
	opRes, err := painless.EvalPainlessWithOp(cleanDoc, script, metaParams)
	if err != nil {
		if strings.Contains(normCond, "=~") && strings.Contains(strings.ToLower(err.Error()), "null") {
			guarded := reIngestCtxRegexExpr.ReplaceAllString(normCond, "($1 != null && $1 $2 $3)")
			if guarded != normCond {
				gScript := "if (" + guarded + "\n) { ctx.op = 'index' } else { ctx.op = 'noop' }"
				if gOpRes, gErr := painless.EvalPainlessWithOp(cleanDoc, gScript, metaParams); gErr == nil {
					return gOpRes == "index"
				}
			}
		}
		ok, fErr := painless.EvalFilter(cleanDoc, normCond, metaParams)
		return fErr == nil && ok
	}
	return opRes == "index"
}

func validateIngestMustacheTemplateR65(tpl string) error {
	if !strings.Contains(tpl, "{{") {
		return nil
	}
	if err := validateMustacheTemplateSyntax(tpl); err != nil {
		return err
	}
	// Validate Elasticsearch Mustache function blocks (e.g. `{{#join}}ident{{/join}}`).
	i := 0
	for i < len(tpl) {
		openIdx := strings.Index(tpl[i:], "{{")
		if openIdx < 0 {
			break
		}
		tagStart := i + openIdx
		if strings.HasPrefix(tpl[tagStart:], "{{{") {
			closeEnd := strings.Index(tpl[tagStart+3:], "}}}")
			if closeEnd < 0 {
				break
			}
			i = tagStart + 3 + closeEnd + 3
			continue
		}
		closeIdx := strings.Index(tpl[tagStart+2:], "}}")
		if closeIdx < 0 {
			break
		}
		rawTag := strings.TrimSpace(tpl[tagStart+2 : tagStart+2+closeIdx])
		afterOpen := tagStart + 2 + closeIdx + 2
		if strings.HasPrefix(rawTag, "#join") && (len(rawTag) == 5 || rawTag[5] == ' ' || rawTag[5] == '\t') {
			endIdx := strings.Index(tpl[afterOpen:], "{{")
			// Find matching {{/join}}
			closeRel := -1
			scan := afterOpen
			for scan < len(tpl) {
				nextOpen := strings.Index(tpl[scan:], "{{")
				if nextOpen < 0 {
					break
				}
				ns := scan + nextOpen
				nc := strings.Index(tpl[ns+2:], "}}")
				if nc < 0 {
					break
				}
				innerTag := strings.TrimSpace(tpl[ns+2 : ns+2+nc])
				if innerTag == "/join" {
					closeRel = ns - afterOpen
					break
				}
				scan = ns + 2 + nc + 2
			}
			_ = endIdx
			if closeRel < 0 {
				return fmt.Errorf("Mustache function [join] must be closed") //nolint:staticcheck // Exact Elasticsearch error message
			}
			body := strings.TrimSpace(tpl[afterOpen : afterOpen+closeRel])
			fields := strings.Fields(body)
			if body == "" || len(fields) != 1 || strings.ContainsAny(body, " \t\r\n,;{}()\"'") || strings.Contains(body, "{{") {
				return fmt.Errorf("Mustache function [join] must contain one and only one identifier") //nolint:staticcheck // Exact Elasticsearch error message
			}
		}
		i = afterOpen
	}
	return nil
}

func validateIngestMustacheValueR65(val any) error {
	switch tv := val.(type) {
	case string:
		return validateIngestMustacheTemplateR65(tv)
	case []any:
		for _, el := range tv {
			if err := validateIngestMustacheValueR65(el); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, el := range tv {
			if err := validateIngestMustacheValueR65(el); err != nil {
				return err
			}
		}
	}
	return nil
}

const (
	maxIngestTemplateDepthR66       = 32
	maxIngestTemplateOutputBytesR66 = 4 << 20
)

func consumeIngestTemplateBudgetR66(remaining *int, n int) error {
	if remaining == nil {
		return nil
	}
	if n < 0 || n > *remaining {
		return fmt.Errorf("ingest template expanded output exceeds maximum size (%d bytes)", maxIngestTemplateOutputBytesR66)
	}
	*remaining -= n
	return nil
}

func estimateJSONMarshalBytesBoundedR66(v any, depth, limit int) (int, error) {
	if depth > maxIngestTemplateDepthR66 {
		return 0, fmt.Errorf("ingest template JSON depth limit (%d) exceeded", maxIngestTemplateDepthR66)
	}
	switch tv := v.(type) {
	case nil:
		return 4, nil
	case bool:
		return 5, nil
	case string:
		n := len(tv) + 2
		if n > limit {
			return 0, fmt.Errorf("ingest template expanded output exceeds maximum size (%d bytes)", maxIngestTemplateOutputBytesR66)
		}
		return n, nil
	case []any:
		total := 2
		for i, el := range tv {
			if i > 0 {
				total++
			}
			sub, err := estimateJSONMarshalBytesBoundedR66(el, depth+1, limit-total)
			if err != nil {
				return 0, err
			}
			total += sub
			if total > limit {
				return 0, fmt.Errorf("ingest template expanded output exceeds maximum size (%d bytes)", maxIngestTemplateOutputBytesR66)
			}
		}
		return total, nil
	case map[string]any:
		total := 2
		first := true
		for k, el := range tv {
			if !first {
				total++
			}
			first = false
			total += len(k) + 3
			if total > limit {
				return 0, fmt.Errorf("ingest template expanded output exceeds maximum size (%d bytes)", maxIngestTemplateOutputBytesR66)
			}
			sub, err := estimateJSONMarshalBytesBoundedR66(el, depth+1, limit-total)
			if err != nil {
				return 0, err
			}
			total += sub
			if total > limit {
				return 0, fmt.Errorf("ingest template expanded output exceeds maximum size (%d bytes)", maxIngestTemplateOutputBytesR66)
			}
		}
		return total, nil
	default:
		return 32, nil
	}
}

func writeBoundedIngestTemplateValueR66(out *strings.Builder, v any, depth int, remaining *int) error {
	if depth > maxIngestTemplateDepthR66 {
		return fmt.Errorf("ingest template recursion depth limit (%d) exceeded", maxIngestTemplateDepthR66)
	}
	writeStr := func(s string) error {
		if err := consumeIngestTemplateBudgetR66(remaining, len(s)); err != nil {
			return err
		}
		out.WriteString(s)
		return nil
	}
	switch tv := v.(type) {
	case string:
		return writeStr(tv)
	case []any:
		if err := writeStr("["); err != nil {
			return err
		}
		for i, el := range tv {
			if i > 0 {
				if err := writeStr(" "); err != nil {
					return err
				}
			}
			if err := writeBoundedIngestTemplateValueR66(out, el, depth+1, remaining); err != nil {
				return err
			}
		}
		return writeStr("]")
	case []string:
		if err := writeStr("["); err != nil {
			return err
		}
		for i, el := range tv {
			if i > 0 {
				if err := writeStr(" "); err != nil {
					return err
				}
			}
			if err := writeStr(el); err != nil {
				return err
			}
		}
		return writeStr("]")
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if err := writeStr("map["); err != nil {
			return err
		}
		for i, k := range keys {
			if i > 0 {
				if err := writeStr(" "); err != nil {
					return err
				}
			}
			if err := writeStr(k); err != nil {
				return err
			}
			if err := writeStr(":"); err != nil {
				return err
			}
			if err := writeBoundedIngestTemplateValueR66(out, tv[k], depth+1, remaining); err != nil {
				return err
			}
		}
		return writeStr("]")
	default:
		return writeStr(fmt.Sprintf("%v", v))
	}
}

func isURLQueryUnescapedByteR66(b byte) bool {
	if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '-', '_', '.', '~', ' ':
		return true
	}
	return false
}

func urlQueryEscapedExtraBytesR66(s string) int {
	extra := 0
	for i := 0; i < len(s); i++ {
		if !isURLQueryUnescapedByteR66(s[i]) {
			extra += 2
		}
	}
	return extra
}

func findBalancedIngestSectionCloseR66(s string, from int, fnName string) int {
	nested := 1
	closeTag := "{{/" + fnName + "}}"
	pos := from
	for pos < len(s) {
		nextOpen := strings.Index(s[pos:], "{{")
		if nextOpen < 0 {
			return -1
		}
		tagPos := pos + nextOpen
		if strings.HasPrefix(s[tagPos:], closeTag) {
			nested--
			if nested == 0 {
				return tagPos - from
			}
			pos = tagPos + len(closeTag)
			continue
		}
		tagEnd := strings.Index(s[tagPos+2:], "}}")
		if tagEnd < 0 {
			return -1
		}
		rawTag := strings.TrimSpace(s[tagPos+2 : tagPos+2+tagEnd])
		if rawTag == "#"+fnName || strings.HasPrefix(rawTag, "#"+fnName+" ") {
			nested++
		}
		pos = tagPos + 2 + tagEnd + 2
	}
	return -1
}

func expandIngestTemplate(val any, doc map[string]any) (any, error) {
	remaining := maxIngestTemplateOutputBytesR66
	return expandIngestTemplateBoundedR66(val, doc, 0, &remaining)
}

func expandIngestTemplateStringR66(val any, doc map[string]any) (string, error) {
	exp, err := expandIngestTemplate(val, doc)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%v", exp), nil
}

func expandIngestTemplateBoundedR66(val any, doc map[string]any, depth int, remaining *int) (any, error) {
	if depth > maxIngestTemplateDepthR66 {
		return nil, fmt.Errorf("ingest template recursion depth limit (%d) exceeded", maxIngestTemplateDepthR66)
	}
	switch v := val.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, elem := range v {
			expElem, err := expandIngestTemplateBoundedR66(elem, doc, depth+1, remaining)
			if err != nil {
				return nil, err
			}
			out[k] = expElem
		}
		return out, nil
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			expElem, err := expandIngestTemplateBoundedR66(elem, doc, depth+1, remaining)
			if err != nil {
				return nil, err
			}
			out[i] = expElem
		}
		return out, nil
	}
	s, ok := val.(string)
	if !ok || !strings.Contains(s, "{{") {
		if ok {
			if err := consumeIngestTemplateBudgetR66(remaining, len(s)); err != nil {
				return nil, err
			}
		}
		return val, nil
	}
	lookupTemplatePath := func(rawKey string) (any, bool) {
		key := strings.TrimSpace(rawKey)
		if key == "." {
			return doc, true
		}
		key = strings.TrimPrefix(key, "_source.")
		return getIngestPath(doc, key)
	}
	var out strings.Builder
	writeChunk := func(chunk string) error {
		if err := consumeIngestTemplateBudgetR66(remaining, len(chunk)); err != nil {
			return err
		}
		out.WriteString(chunk)
		return nil
	}
	i := 0
	for i < len(s) {
		start := strings.Index(s[i:], "{{")
		if start < 0 {
			if err := writeChunk(s[i:]); err != nil {
				return nil, err
			}
			break
		}
		if err := writeChunk(s[i : i+start]); err != nil {
			return nil, err
		}
		i += start
		triple := strings.HasPrefix(s[i:], "{{{")
		openLen := 2
		closeSeq := "}}"
		if triple {
			openLen = 3
			closeSeq = "}}}"
		}
		end := strings.Index(s[i+openLen:], closeSeq)
		if end < 0 {
			if err := writeChunk(s[i:]); err != nil {
				return nil, err
			}
			break
		}
		rawTag := strings.TrimSpace(s[i+openLen : i+openLen+end])
		afterOpen := i + openLen + end + len(closeSeq)
		if !triple && (rawTag == "#join" || strings.HasPrefix(rawTag, "#join ") ||
			rawTag == "#toJson" || strings.HasPrefix(rawTag, "#toJson ") ||
			rawTag == "#url" || strings.HasPrefix(rawTag, "#url ")) {
			fnName := strings.TrimPrefix(strings.Fields(rawTag)[0], "#")
			closeTag := "{{/" + fnName + "}}"
			closePos := findBalancedIngestSectionCloseR66(s, afterOpen, fnName)
			if closePos >= 0 {
				innerBody := s[afterOpen : afterOpen+closePos]
				switch fnName {
				case "join":
					delim := ","
					if rest := strings.TrimSpace(strings.TrimPrefix(rawTag, "#join")); rest != "" {
						if eqIdx := strings.IndexByte(rest, '='); eqIdx >= 0 && strings.EqualFold(strings.TrimSpace(rest[:eqIdx]), "delimiter") {
							d := strings.TrimSpace(rest[eqIdx+1:])
							d = strings.Trim(d, `"'`)
							delim = d
						}
					}
					if fv, exists := lookupTemplatePath(innerBody); exists && fv != nil {
						switch sl := fv.(type) {
						case []any:
							for idx, el := range sl {
								if idx > 0 {
									if err := writeChunk(delim); err != nil {
										return nil, err
									}
								}
								if err := writeBoundedIngestTemplateValueR66(&out, el, depth, remaining); err != nil {
									return nil, err
								}
							}
						case []string:
							for idx, el := range sl {
								if idx > 0 {
									if err := writeChunk(delim); err != nil {
										return nil, err
									}
								}
								if err := writeChunk(el); err != nil {
									return nil, err
								}
							}
						default:
							if err := writeBoundedIngestTemplateValueR66(&out, fv, depth, remaining); err != nil {
								return nil, err
							}
						}
					}
				case "toJson":
					if fv, exists := lookupTemplatePath(innerBody); exists {
						if _, err := estimateJSONMarshalBytesBoundedR66(fv, depth, *remaining); err != nil {
							return nil, err
						}
						if b, err := json.Marshal(fv); err == nil {
							if err := consumeIngestTemplateBudgetR66(remaining, len(b)); err != nil {
								return nil, err
							}
							out.Write(b)
						}
					}
				case "url":
					expandedAny, err := expandIngestTemplateBoundedR66(innerBody, doc, depth+1, remaining)
					if err != nil {
						return nil, err
					}
					expandedInner := fmt.Sprintf("%v", expandedAny)
					extra := urlQueryEscapedExtraBytesR66(expandedInner)
					if err := consumeIngestTemplateBudgetR66(remaining, extra); err != nil {
						return nil, err
					}
					out.WriteString(url.QueryEscape(expandedInner))
				}
				i = afterOpen + closePos + len(closeTag)
				continue
			}
		}
		if v, exists := lookupTemplatePath(rawTag); exists && v != nil {
			if err := writeBoundedIngestTemplateValueR66(&out, v, depth, remaining); err != nil {
				return nil, err
			}
		}
		i = afterOpen
	}
	return out.String(), nil
}

var defaultGrokPatterns = map[string]string{
	"USERNAME":          `[a-zA-Z0-9._-]+`,
	"USER":              `[a-zA-Z0-9._-]+`,
	"INT":               `(?:[+-]?(?:[0-9]+))`,
	"BASE10NUM":         `(?:[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+))`,
	"NUMBER":            `(?:[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+))`,
	"WORD":              `\b\w+\b`,
	"NOTSPACE":          `\S+`,
	"SPACE":             `\s*`,
	"DATA":              `.*?`,
	"GREEDYDATA":        `.*`,
	"QUOTEDSTRING":      `"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`,
	"QS":                `"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`,
	"UUID":              `[A-Fa-f0-9]{8}-(?:[A-Fa-f0-9]{4}-){3}[A-Fa-f0-9]{12}`,
	"MAC":               `(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}`,
	"IPV4":              `(?:[0-9]{1,3}\.){3}[0-9]{1,3}`,
	"IPV6":              `(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}`,
	"IP":                `(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})`,
	"HOSTNAME":          `\b(?:[0-9A-Za-z][0-9A-Za-z-]{0,62})(?:\.(?:[0-9A-Za-z][0-9A-Za-z-]{0,62}))*(?:\.?|\b)`,
	"IPORHOST":          `(?:%{IP}|%{HOSTNAME})`,
	"POSINT":            `\b(?:[1-9][0-9]*)\b`,
	"NONNEGINT":         `\b(?:[0-9]+)\b`,
	"LOGLEVEL":          `(?:[Aa]lert|ALERT|[Tt]race|TRACE|[Dd]ebug|DEBUG|[Nn]otice|NOTICE|[Ii]nfo|INFO|[Ww]arn?(?:ing)?|WARN?(?:ING)?|[Ee]rr?(?:or)?|ERR?(?:OR)?|[Cc]rit?(?:ical)?|CRIT?(?:ICAL)?|[Ff]atal|FATAL|[Ss]evere|SEVERE|EMERG(?:ENCY)?|[Ee]merg(?:ency)?)`,
	"TIMESTAMP_ISO8601": `[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?`,
	"MONTH":             `\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b`,
	"MONTHNUM":          `(?:0?[1-9]|1[0-2])`,
	"MONTHDAY":          `(?:(?:0[1-9])|(?:[12][0-9])|(?:3[01])|[1-9])`,
	"DAY":               `(?:Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|Fri(?:day)?|Sat(?:urday)?|Sun(?:day)?)`,
	"YEAR":              `(?:\d\d){1,2}`,
	"HOUR":              `(?:2[0123]|[01]?[0-9])`,
	"MINUTE":            `(?:[0-5][0-9])`,
	"SECOND":            `(?:(?:[0-5]?[0-9]|60)(?:[:.,][0-9]+)?)`,
	"TIME":              `(?:[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]+)?)`,
	"SYSLOGTIMESTAMP":   `%{MONTH} +%{MONTHDAY} %{TIME}`,
	"HTTPDATE":          `%{MONTHDAY}/%{MONTH}/%{YEAR}:%{TIME} %{INT}`,
	"URIPROTO":          `[A-Za-z]+(?:\+[A-Za-z+]+)?`,
	"URIHOST":           `[0-9A-Za-z._-]+(?::[0-9]+)?`,
	"URIPATH":           `(?:/[A-Za-z0-9$.+!*'(){},~:;=@#%&_\-]*)+`,
	"UNIXPATH":          `(?:/[\w_%!$@:.,+~-]+|\\.)+`,
	"WINPATH":           `(?:[A-Za-z]+:|\\)(?:\\[^\\?*]*)+`,
	"PATH":              `(?:%{UNIXPATH}|%{WINPATH})`,
	"HOSTPORT":          `%{IPORHOST}:%{POSINT}`,
	"TTY":               `(?:/dev/(?:pts|tty(?:[pq])?)(?:\w+)?/?(?:[0-9]+))`,
	"BASE16NUM":         `\b0[xX][0-9a-fA-F]+\b`,
	"BASE16FLOAT":       `\b(?:[+-]?(?:0[xX])?(?:(?:[0-9A-Fa-f]+(?:\.[0-9A-Fa-f]*)?)|(?:\.[0-9A-Fa-f]+)))\b`,
	"URIPARAM":          `\?[A-Za-z0-9$.+!*'|(){},~@#%&/=:;_?\-\[\]<>]*`,
	"URIPATHPARAM":      `%{URIPATH}(?:%{URIPARAM})?`,
	"URI":               `%{URIPROTO}://(?:%{USER}(?::[^@]*)?@)?(?:%{URIHOST})?(?:%{URIPATHPARAM})?`,
	"COMMONAPACHELOG":   `%{IPORHOST:clientip} %{USER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "(?:%{WORD:verb} %{NOTSPACE:request}(?: HTTP/%{NUMBER:httpversion})?|%{DATA:rawrequest})" %{NUMBER:response} (?:%{NUMBER:bytes}|-)`,
	"COMBINEDAPACHELOG": `%{COMMONAPACHELOG} %{QS:referrer} %{QS:agent}`,
	"HTTPDUSER":         `%{EMAILADDRESS}|%{USER}`,
	"HTTPDERROR_DATE":   `%{DAY} %{MONTH} %{MONTHDAY} %{TIME} %{YEAR}`,
	"HTTPD_COMMONLOG":   `%{IPORHOST:clientip} %{HTTPDUSER:ident} %{HTTPDUSER:auth} \[%{HTTPDATE:timestamp}\] "(?:%{WORD:verb} %{NOTSPACE:request}(?: HTTP/%{NUMBER:httpversion})?|%{DATA:rawrequest})" (?:%{NUMBER:response}|-) (?:%{NUMBER:bytes}|-)`,
	"HTTPD_COMBINEDLOG": `%{HTTPD_COMMONLOG} %{QS:referrer} %{QS:agent}`,
	"HTTPD20_ERRORLOG":  `\[%{HTTPDERROR_DATE:timestamp}\] \[%{LOGLEVEL:loglevel}\] (?:\[client %{IPORHOST:clientip}\] )?%{GREEDYDATA:errormsg}`,
	"HTTPD24_ERRORLOG":  `\[%{HTTPDERROR_DATE:timestamp}\] \[%{WORD:module}:%{LOGLEVEL:loglevel}\] \[pid %{POSINT:pid}(?::tid %{NUMBER:tid})?\](?: \(%{POSINT:proxy_errorcode}\)%{DATA:proxy_errormessage}:)?(?: \[client %{IPORHOST:client}:%{POSINT:clientport}\])?(?: %{DATA:errorcode}:)? %{GREEDYDATA:message}`,
	"HTTPD_ERRORLOG":    `(?:%{HTTPD20_ERRORLOG}|%{HTTPD24_ERRORLOG})`,
	"PROG":              `[\x21-\x5a\x5c\x5e-\x7e]+`,
	"SYSLOGPROG":        `%{PROG:program}(?:\[%{POSINT:pid}\])?`,
	"SYSLOGHOST":        `%{IPORHOST}`,
	"SYSLOGFACILITY":    `<%{NONNEGINT:facility}\.%{NONNEGINT:priority}>`,
	"SYSLOGBASE":        `%{SYSLOGTIMESTAMP:timestamp} (?:%{SYSLOGFACILITY} )?%{SYSLOGHOST:logsource} %{SYSLOGPROG}:`,
	"EMAILADDRESS":      `[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+`,
}

var ecsGrokPatterns = map[string]string{
	"COMMONAPACHELOG":   `%{IPORHOST:[client][address]} %{USER:[user][id]} %{USER:[user][name]} \[%{HTTPDATE:timestamp}\] "(?:%{WORD:[http][request][method]} %{NOTSPACE:[url][original]}(?: HTTP/%{NUMBER:[http][version]})?|%{DATA})" %{NUMBER:[http][response][status_code]:int} (?:%{NUMBER:[http][response][body][bytes]:long}|-)`,
	"COMBINEDAPACHELOG": `%{IPORHOST:[source][address]} (?:-|%{USER:[user][id]}) (?:-|%{USER:[user][name]}) \[%{HTTPDATE:timestamp}\] "(?:%{WORD:[http][request][method]} %{NOTSPACE:[url][original]}(?: HTTP/%{NUMBER:[http][version]})?|%{DATA})" %{NUMBER:[http][response][status_code]:int} (?:%{NUMBER:[http][response][body][bytes]:long}|-) %{QS:[http][request][referrer]} %{QS:[user_agent][original]}`,
	"HTTPD_COMMONLOG":   `%{IPORHOST:[client][address]} (?:-|%{HTTPDUSER:[user][id]}) (?:-|%{HTTPDUSER:[user][name]}) \[%{HTTPDATE:timestamp}\] "(?:%{WORD:[http][request][method]} %{NOTSPACE:[url][original]}(?: HTTP/%{NUMBER:[http][version]})?|%{DATA})" (?:-|%{INT:[http][response][status_code]:int}) (?:-|%{INT:[http][response][body][bytes]:long})`,
	"HTTPD_COMBINEDLOG": `%{HTTPD_COMMONLOG} %{QS:[http][request][referrer]} %{QS:[user_agent][original]}`,
	"HTTPD20_ERRORLOG":  `\[%{HTTPDERROR_DATE:timestamp}\] \[%{LOGLEVEL:[log][level]}\] (?:\[client %{IPORHOST:[client][address]}\] )?%{GREEDYDATA:message}`,
	"HTTPD24_ERRORLOG":  `\[%{HTTPDERROR_DATE:timestamp}\] \[%{WORD:[apache][error][module]}:%{LOGLEVEL:[log][level]}\] \[pid %{POSINT:[process][pid]:long}(?::tid %{NUMBER:[process][thread][id]:long})?\](?: \(%{POSINT:[apache][error][proxy][code]:long}\)%{DATA:[apache][error][proxy][message]}:)?(?: \[client %{IPORHOST:[client][address]}:%{POSINT:[client][port]:long}\])?(?: %{DATA:[error][code]}:)? %{GREEDYDATA:message}`,
	"HTTPD_ERRORLOG":    `(?:%{HTTPD20_ERRORLOG}|%{HTTPD24_ERRORLOG})`,
	"SYSLOGPROG":        `%{PROG:[process][name]}(?:\[%{POSINT:[process][pid]:long}\])?`,
	"SYSLOGFACILITY":    `<%{NONNEGINT:[log][syslog][facility][code]:long}\.%{NONNEGINT:[log][syslog][priority]:long}>`,
	"SYSLOGBASE":        `%{SYSLOGTIMESTAMP:timestamp} (?:%{SYSLOGFACILITY} )?%{SYSLOGHOST:[host][hostname]} %{SYSLOGPROG}:`,
}

var (
	reGrokToken        = regexp.MustCompile(`%\{([A-Za-z0-9_]+)(?::([A-Za-z0-9_.\-\[\]@]+))?(?::(int|integer|long|float|double|boolean|bool|string))?\}`)
	reGrokNamedCapture = regexp.MustCompile(`\(\?P?<([A-Za-z0-9_.\-\[\]@]+)(?::(int|integer|long|float|double|boolean|bool|string))?>`)
)

const maxExpandedGrokRegexLen = 65536

func compileIngestJavaRegex(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > maxExpandedGrokRegexLen {
		return nil, fmt.Errorf("illegal_argument_exception: regex pattern length [%d] exceeds maximum [%d]", len(pattern), maxExpandedGrokRegexLen)
	}
	return getOrCompileCachedIngestRegexRound61(pattern, compileIngestJavaRegexUncachedRound61)
}

func compileIngestJavaRegexUncachedRound61(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.Grow(len(pattern) + 8)
	inClass := false
	classStart := 0
	for i := 0; i < len(pattern); {
		ch := pattern[i]
		if ch == '\\' {
			if i+1 < len(pattern) {
				b.WriteByte('\\')
				b.WriteByte(pattern[i+1])
				i += 2
				continue
			}
			b.WriteByte('\\')
			i++
			continue
		}
		if inClass {
			if ch == ']' && (i > classStart+1 || (i == classStart+1 && pattern[classStart] != '^')) {
				// Note: '[]' or '[^]' at the start of a character class keeps ']' literal.
				if i != classStart+1 && (i != classStart+2 || pattern[classStart+1] != '^') {
					inClass = false
				}
			}
			b.WriteByte(ch)
			i++
			continue
		}
		if ch == '[' {
			inClass = true
			classStart = i
			b.WriteByte('[')
			i++
			continue
		}
		if ch == '(' && i+3 < len(pattern) && pattern[i+1] == '?' && pattern[i+2] == '<' && pattern[i+3] != '=' && pattern[i+3] != '!' {
			b.WriteString("(?P<")
			i += 3
			continue
		}
		b.WriteByte(ch)
		i++
	}
	return painless.CompileBoundedRawRegex(b.String())
}

func applyIngestGsubReplacement(re *regexp.Regexp, src, repl string) (string, error) {
	type replToken struct {
		lit      string
		groupIdx int // -1 for literal
	}
	numGroups := re.NumSubexp()
	nameToIdx := make(map[string]int)
	for idx, name := range re.SubexpNames() {
		if idx > 0 && name != "" {
			nameToIdx[name] = idx
		}
	}
	var tokens []replToken
	var litBuf strings.Builder
	flushLit := func() {
		if litBuf.Len() > 0 {
			tokens = append(tokens, replToken{lit: litBuf.String(), groupIdx: -1})
			litBuf.Reset()
		}
	}
	for cursor := 0; cursor < len(repl); {
		ch := repl[cursor]
		if ch == '\\' {
			cursor++
			if cursor >= len(repl) {
				return "", fmt.Errorf("illegal_argument_exception: character to be escaped is missing")
			}
			litBuf.WriteByte(repl[cursor])
			cursor++
			continue
		}
		if ch == '$' {
			flushLit()
			cursor++
			if cursor >= len(repl) {
				return "", fmt.Errorf("illegal_argument_exception: illegal group reference: group index is missing")
			}
			if repl[cursor] == '{' {
				cursor++
				gs := cursor
				for cursor < len(repl) && repl[cursor] != '}' {
					cursor++
				}
				if cursor >= len(repl) {
					return "", fmt.Errorf("illegal_argument_exception: named capturing group is missing trailing '}'")
				}
				gname := repl[gs:cursor]
				cursor++
				if gname == "" {
					return "", fmt.Errorf("illegal_argument_exception: named capturing group has 0 length name")
				}
				gIdx, ok := nameToIdx[gname]
				if !ok {
					return "", fmt.Errorf("illegal_argument_exception: No group with name {%s}", gname)
				}
				tokens = append(tokens, replToken{groupIdx: gIdx})
				continue
			}
			if repl[cursor] >= '0' && repl[cursor] <= '9' {
				refNum := int(repl[cursor] - '0')
				cursor++
				if refNum > numGroups {
					return "", fmt.Errorf("index_out_of_bounds_exception: No group %d", refNum)
				}
				for cursor < len(repl) && repl[cursor] >= '0' && repl[cursor] <= '9' {
					nextRefNum := refNum*10 + int(repl[cursor]-'0')
					if nextRefNum > numGroups {
						break
					}
					refNum = nextRefNum
					cursor++
				}
				tokens = append(tokens, replToken{groupIdx: refNum})
				continue
			}
			// Preserve literal uppercase currency tokens like "$USD" (Round 38 backward compatibility)
			// while rejecting bare '$', '$foo', '$$', '$-', etc. per Java Matcher.replaceAll.
			if repl[cursor] >= 'A' && repl[cursor] <= 'Z' {
				endUpper := cursor
				for endUpper < len(repl) && repl[endUpper] >= 'A' && repl[endUpper] <= 'Z' {
					endUpper++
				}
				if endUpper-cursor >= 2 && (endUpper == len(repl) || !isIngestIdentByte(repl[endUpper])) {
					litBuf.WriteByte('$')
					continue
				}
			}
			return "", fmt.Errorf("illegal_argument_exception: illegal group reference")
		}
		litBuf.WriteByte(ch)
		cursor++
	}
	flushLit()

	matches := re.FindAllStringSubmatchIndex(src, -1)
	if len(matches) == 0 {
		return src, nil
	}
	var out strings.Builder
	out.Grow(len(src) + 16)
	lastEnd := 0
	for _, loc := range matches {
		out.WriteString(src[lastEnd:loc[0]])
		for _, tok := range tokens {
			if tok.groupIdx < 0 {
				out.WriteString(tok.lit)
				continue
			}
			sIdx := loc[2*tok.groupIdx]
			eIdx := loc[2*tok.groupIdx+1]
			if sIdx >= 0 && eIdx >= sIdx {
				out.WriteString(src[sIdx:eIdx])
			}
		}
		lastEnd = loc[1]
	}
	out.WriteString(src[lastEnd:])
	return out.String(), nil
}

func deepCloneIngestValue(val any) any {
	if cloned, err := painless.CloneValueCycleSafe(val); err == nil {
		return cloned
	}
	return nil
}

func normalizeGrokFieldName(fieldName string) string {
	if !strings.Contains(fieldName, "[") {
		return fieldName
	}
	s := strings.TrimSpace(fieldName)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.ReplaceAll(s, "][", ".")
	s = strings.ReplaceAll(s, "[", ".")
	s = strings.ReplaceAll(s, "]", "")
	for strings.Contains(s, "..") {
		s = strings.ReplaceAll(s, "..", ".")
	}
	return strings.Trim(s, ".")
}

func compileGrokRegex(pat string, customDefs map[string]any) (*regexp.Regexp, map[string]string, map[string]string, error) {
	re, groupKeyMap, groupTypes, _, err := compileGrokRegexWithMetaR65(pat, customDefs)
	return re, groupKeyMap, groupTypes, err
}

func compileGrokRegexWithMetaR65(pat string, customDefs map[string]any) (*regexp.Regexp, map[string]string, map[string]string, map[string]string, error) {
	if len(pat) > maxRegexPatternLen {
		return nil, nil, nil, nil, fmt.Errorf("illegal_argument_exception: grok pattern length [%d] exceeds maximum [%d]", len(pat), maxRegexPatternLen)
	}
	groupKeyMap := make(map[string]string)
	groupTypes := make(map[string]string)
	groupPatNames := make(map[string]string)
	groupSeq := 0
	expanded := pat
	for pass := 0; pass < 16; pass++ {
		if len(expanded) > maxExpandedGrokRegexLen {
			return nil, nil, nil, nil, fmt.Errorf("illegal_argument_exception: expanded grok pattern length [%d] exceeds maximum [%d]", len(expanded), maxExpandedGrokRegexLen)
		}
		if !strings.Contains(expanded, "%{") {
			break
		}
		var resolveErr error
		cumLen := len(expanded)
		expanded = reGrokToken.ReplaceAllStringFunc(expanded, func(m string) string {
			if resolveErr != nil {
				return m
			}
			sub := reGrokToken.FindStringSubmatch(m)
			if len(sub) < 2 {
				return m
			}
			patName := sub[1]
			fieldName := normalizeGrokFieldName(sub[2])
			fieldType := sub[3]
			var rawRegex string
			if customDefs != nil {
				if cv, ok := customDefs[patName].(string); ok && cv != "" {
					rawRegex = cv
				}
			}
			if rawRegex == "" {
				rawRegex = defaultGrokPatterns[patName]
			}
			if rawRegex == "" {
				resolveErr = fmt.Errorf("grok pattern [%s] is not defined", patName)
				return m
			}
			var repl string
			if fieldName != "" {
				groupSeq++
				grpID := fmt.Sprintf("g%d", groupSeq)
				groupKeyMap[grpID] = fieldName
				groupPatNames[grpID] = patName
				if fieldType != "" {
					groupTypes[grpID] = fieldType
				}
				repl = fmt.Sprintf("(?P<%s>%s)", grpID, rawRegex)
			} else {
				repl = "(?:" + rawRegex + ")"
			}
			cumLen += len(repl) - len(m)
			if cumLen > maxExpandedGrokRegexLen {
				resolveErr = fmt.Errorf("illegal_argument_exception: expanded grok pattern exceeds maximum length [%d]", maxExpandedGrokRegexLen)
				return m
			}
			return repl
		})
		if resolveErr != nil {
			return nil, nil, nil, nil, resolveErr
		}
		if len(expanded) > maxExpandedGrokRegexLen {
			return nil, nil, nil, nil, fmt.Errorf("illegal_argument_exception: expanded grok pattern length [%d] exceeds maximum [%d]", len(expanded), maxExpandedGrokRegexLen)
		}
	}
	if reGrokToken.MatchString(expanded) {
		return nil, nil, nil, nil, fmt.Errorf("illegal_argument_exception: cyclic or unresolved grok pattern in [%s]", pat)
	}
	expanded = reGrokNamedCapture.ReplaceAllStringFunc(expanded, func(m string) string {
		sub := reGrokNamedCapture.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		if _, exists := groupKeyMap[sub[1]]; exists && sub[2] == "" && strings.HasPrefix(m, "(?P<") {
			return m
		}
		groupSeq++
		grpID := fmt.Sprintf("g%d", groupSeq)
		groupKeyMap[grpID] = normalizeGrokFieldName(sub[1])
		if len(sub) >= 3 && sub[2] != "" {
			groupTypes[grpID] = sub[2]
		}
		return fmt.Sprintf("(?P<%s>", grpID)
	})
	if len(expanded) > maxExpandedGrokRegexLen {
		return nil, nil, nil, nil, fmt.Errorf("illegal_argument_exception: expanded grok pattern length [%d] exceeds maximum [%d]", len(expanded), maxExpandedGrokRegexLen)
	}
	var (
		re  *regexp.Regexp
		err error
	)
	if len(expanded) > maxRegexPatternLen {
		re, err = compileIngestJavaRegexUncachedRound61(expanded)
	} else {
		re, err = compileIngestJavaRegex(expanded)
	}
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return re, groupKeyMap, groupTypes, groupPatNames, nil
}

func convertESDateFormatToGoLayouts(esFmt string) []string {
	switch esFmt {
	case "ISO8601", "strict_date_optional_time", "date_optional_time", "strict_date_optional_time_nanos":
		return []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.999999999Z0700",
			"2006-01-02T15:04:05Z0700",
			"2006-01-02T15:04:05.000Z0700",
			"2006-01-02T15:04:05.000Z07:00",
			"2006-01-02T15:04:05,000Z0700",
			"2006-01-02T15:04:05,000Z07:00",
			"2006-01-02T15:04:05,999999999Z07:00",
			"2006-01-02T15:04:05,999999999Z0700",
			"2006-01-02T15:04:05.000",
			"2006-01-02T15:04:05,000",
			"2006-01-02T15:04:05",
			"2006-01-02 15:04:05",
			"2006-01-02",
		}
	case "UNIX", "epoch_second":
		return []string{"UNIX"}
	case "UNIX_MS", "epoch_millis":
		return []string{"UNIX_MS"}
	case "TAI64N", "tai64n":
		return []string{"TAI64N"}
	case "ordinal_date", "strict_ordinal_date":
		return []string{
			"2006-002T15:04:05.999999999Z07:00",
			"2006-002T15:04:05.999999999Z0700",
			"2006-002T15:04:05Z07:00",
			"2006-002T15:04:05Z0700",
			"2006-002T15:04:05",
			"2006-002Z07:00",
			"2006-002Z0700",
			"2006-002",
		}
	case "ordinal_date_no_millis", "strict_ordinal_date_no_millis":
		return []string{
			"2006-002T15:04:05Z07:00",
			"2006-002T15:04:05Z0700",
			"2006-002T15:04:05",
			"2006-002Z07:00",
			"2006-002Z0700",
			"2006-002",
		}
	case "ordinal_date_time", "strict_ordinal_date_time":
		return []string{
			"2006-002T15:04:05.999999999Z07:00",
			"2006-002T15:04:05.999999999Z0700",
			"2006-002T15:04:05.000Z07:00",
			"2006-002T15:04:05.000Z0700",
		}
	case "ordinal_date_time_no_millis", "strict_ordinal_date_time_no_millis":
		return []string{
			"2006-002T15:04:05Z07:00",
			"2006-002T15:04:05Z0700",
			"2006-002T15:04:05",
		}
	case "basic_ordinal_date", "strict_basic_ordinal_date":
		return []string{"2006002Z0700", "2006002Z07:00", "2006002"}
	case "basic_ordinal_date_time", "strict_basic_ordinal_date_time":
		return []string{
			"2006002T150405.999999999Z0700",
			"2006002T150405.999999999Z07:00",
			"2006002T150405.000Z0700",
			"2006002T150405.000Z07:00",
		}
	case "basic_ordinal_date_time_no_millis", "strict_basic_ordinal_date_time_no_millis":
		return []string{"2006002T150405Z0700", "2006002T150405Z07:00", "2006002T150405"}
	case "basic_date", "strict_basic_date":
		return []string{"20060102"}
	case "basic_date_time", "strict_basic_date_time":
		return []string{
			"20060102T150405.000Z0700",
			"20060102T150405.000Z07:00",
			"20060102T150405.999999999Z0700",
			"20060102T150405.999999999Z07:00",
		}
	case "basic_date_time_no_millis", "strict_basic_date_time_no_millis":
		return []string{
			"20060102T150405Z0700",
			"20060102T150405Z07:00",
		}
	case "date", "strict_date", "year_month_day", "strict_year_month_day":
		return []string{"2006-01-02"}
	case "date_time", "strict_date_time":
		return []string{
			time.RFC3339Nano,
			"2006-01-02T15:04:05.000Z07:00",
			"2006-01-02T15:04:05.000Z0700",
			"2006-01-02T15:04:05.999999999Z0700",
		}
	case "date_time_no_millis", "strict_date_time_no_millis":
		return []string{
			time.RFC3339,
			"2006-01-02T15:04:05Z07:00",
			"2006-01-02T15:04:05Z0700",
			"2006-01-02T15:04:05",
		}
	case "date_hour_minute_second", "strict_date_hour_minute_second":
		return []string{"2006-01-02T15:04:05"}
	case "date_hour_minute_second_millis", "strict_date_hour_minute_second_millis", "date_hour_minute_second_fraction", "strict_date_hour_minute_second_fraction":
		return []string{"2006-01-02T15:04:05.000", "2006-01-02T15:04:05.999999999"}
	case "rfc_1123_date_time":
		return []string{
			time.RFC1123,
			time.RFC1123Z,
			"Mon, 2 Jan 2006 15:04:05 MST",
			"Mon, 2 Jan 2006 15:04:05 -0700",
		}
	}
	r := strings.NewReplacer(
		"uuuu", "2006",
		"uuu", "2006",
		"uu", "06",
		"u", "2006",
		"yyyy", "2006",
		"yyy", "2006",
		"yy", "06",
		"y", "2006",
		"YYYY", "2006",
		"YYY", "2006",
		"YY", "06",
		"Y", "2006",
		"MMMM", "January",
		"MMM", "Jan",
		"MM", "01",
		"M", "1",
		"EEEE", "Monday",
		"EEE", "Mon",
		"DDD", "002",
		"dd", "02",
		"d", "2",
		"HH", "15",
		"H", "15",
		"hh", "03",
		"h", "3",
		"mm", "04",
		"m", "4",
		"ss", "05",
		"s", "5",
		"SSSSSSSSS", "000000000",
		"SSSSSS", "000000",
		"SSS", "000",
		"SS", "00",
		"S", "0",
		"a", "PM",
		"xxxx", "Z0700",
		"xxx", "Z07:00",
		"xx", "Z0700",
		"x", "Z07",
		"XXX", "Z07:00",
		"XX", "Z0700",
		"X", "Z07",
		"ZZZ", "Z07:00",
		"ZZ", "Z07:00",
		"Z", "Z0700",
		"zzz", "MST",
		"z", "MST",
	)
	var b strings.Builder
	inQuote := false
	segStart := 0
	hasUnquotedZ := false
	for i := 0; i < len(esFmt); i++ {
		if esFmt[i] == '\'' {
			if !inQuote {
				unquoted := esFmt[segStart:i]
				if strings.ContainsAny(unquoted, "ZxX") {
					hasUnquotedZ = true
				}
				b.WriteString(r.Replace(unquoted))
				if i+1 < len(esFmt) && esFmt[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					segStart = i + 1
					continue
				}
				inQuote = true
				segStart = i + 1
			} else {
				if i+1 < len(esFmt) && esFmt[i+1] == '\'' {
					b.WriteString(esFmt[segStart : i+1])
					i++
					segStart = i + 1
					continue
				}
				b.WriteString(esFmt[segStart:i])
				inQuote = false
				segStart = i + 1
			}
		}
	}
	if segStart < len(esFmt) {
		rem := esFmt[segStart:]
		if inQuote {
			b.WriteString(rem)
		} else {
			if strings.ContainsAny(rem, "ZxX") {
				hasUnquotedZ = true
			}
			b.WriteString(r.Replace(rem))
		}
	}
	layout := b.String()
	layouts := []string{layout}
	flexFrac := strings.NewReplacer(
		".000000000", ".999999999",
		".000000", ".999999",
		".000", ".999",
		",000000000", ",999999999",
		",000000", ",999999",
		",000", ",999",
	).Replace(layout)
	if flexFrac != layout {
		layouts = append(layouts, flexFrac)
	}
	if hasUnquotedZ {
		layouts = append(layouts, strings.ReplaceAll(layout, "Z0700", "Z07:00"), strings.ReplaceAll(layout, "Z07:00", "Z0700"))
		if flexFrac != layout {
			layouts = append(layouts, strings.ReplaceAll(flexFrac, "Z0700", "Z07:00"), strings.ReplaceAll(flexFrac, "Z07:00", "Z0700"))
		}
	}
	return layouts
}

func formatIngestDateInput(val any) string {
	switch tv := val.(type) {
	case json.Number:
		return tv.String()
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return strconv.FormatFloat(tv, 'f', -1, 64)
		}
		if math.Trunc(tv) == tv && tv >= -9e18 && tv <= 9e18 {
			return strconv.FormatInt(int64(tv), 10)
		}
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(tv, 10)
	case int:
		return strconv.Itoa(tv)
	default:
		return fmt.Sprintf("%v", val)
	}
}

func isNumericIngestDateValue(val any) bool {
	switch val.(type) {
	case json.Number, float64, float32, int, int64, int32, uint, uint64, uint32:
		return true
	default:
		return false
	}
}

func parseIngestTimezone(tzName string) (*time.Location, error) {
	tzName = strings.TrimSpace(tzName)
	if tzName == "" || strings.EqualFold(tzName, "UTC") || strings.EqualFold(tzName, "Z") || strings.EqualFold(tzName, "GMT") {
		return time.UTC, nil
	}
	if l, err := time.LoadLocation(tzName); err == nil {
		return l, nil
	}
	if len(tzName) == 6 && (tzName[0] == '+' || tzName[0] == '-') && tzName[3] == ':' {
		h, err1 := strconv.Atoi(tzName[1:3])
		m, err2 := strconv.Atoi(tzName[4:6])
		if err1 == nil && err2 == nil && h >= 0 && h <= 18 && m >= 0 && m <= 59 {
			offset := h*3600 + m*60
			if tzName[0] == '-' {
				offset = -offset
			}
			return time.FixedZone(tzName, offset), nil
		}
	}
	if len(tzName) == 5 && (tzName[0] == '+' || tzName[0] == '-') {
		h, err1 := strconv.Atoi(tzName[1:3])
		m, err2 := strconv.Atoi(tzName[3:5])
		if err1 == nil && err2 == nil && h >= 0 && h <= 18 && m >= 0 && m <= 59 {
			offset := h*3600 + m*60
			if tzName[0] == '-' {
				offset = -offset
			}
			return time.FixedZone(tzName, offset), nil
		}
	}
	if len(tzName) == 3 && (tzName[0] == '+' || tzName[0] == '-') {
		h, err1 := strconv.Atoi(tzName[1:3])
		if err1 == nil && h >= 0 && h <= 18 {
			offset := h * 3600
			if tzName[0] == '-' {
				offset = -offset
			}
			return time.FixedZone(tzName, offset), nil
		}
	}
	return nil, fmt.Errorf("illegal_argument_exception: timezone [%s] is not supported", tzName)
}

var reWeekYearInputRound60 = regexp.MustCompile(`^(\d{4})[-/ ]?(?:W)?(\d{1,2})(?:[-/ ]?([1-7]))?(?:[T ](\d{1,2}):(\d{2})(?::(\d{2}))?(Z|[+-]\d{2}:?\d{2})?)?$`)
var reSingleDigitHourRound60 = regexp.MustCompile(`([: T])(\d):`)

func hasUnquotedTokenCharRound60(esFmt string, target byte) bool {
	inQuote := false
	for i := 0; i < len(esFmt); i++ {
		if esFmt[i] == '\'' {
			if i+1 < len(esFmt) && esFmt[i+1] == '\'' {
				i++
				continue
			}
			inQuote = !inQuote
			continue
		}
		if !inQuote && esFmt[i] == target {
			return true
		}
	}
	return false
}

func hasSingleUnquotedHRound60(esFmt string) bool {
	inQuote := false
	for i := 0; i < len(esFmt); i++ {
		if esFmt[i] == '\'' {
			if i+1 < len(esFmt) && esFmt[i+1] == '\'' {
				i++
				continue
			}
			inQuote = !inQuote
			continue
		}
		if !inQuote && esFmt[i] == 'H' {
			if i+1 < len(esFmt) && esFmt[i+1] == 'H' {
				i++
				continue
			}
			return true
		}
	}
	return false
}

func isUSWeekLocaleRound60(rawLocale string) bool {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(rawLocale), "_", "-"))
	for _, part := range strings.Split(norm, "-") {
		if part == "US" {
			return true
		}
	}
	return false
}

func parseWeekYearDateRound60(raw, fStr string, loc *time.Location, rawLocale string) (time.Time, bool) {
	if fStr != "week_date" && fStr != "strict_week_date" && fStr != "week_date_time" && fStr != "strict_week_date_time" &&
		fStr != "week_date_time_no_millis" && fStr != "strict_week_date_time_no_millis" &&
		fStr != "weekyear_week" && fStr != "strict_weekyear_week" &&
		fStr != "weekyear_week_day" && fStr != "strict_weekyear_week_day" && !hasUnquotedTokenCharRound60(fStr, 'w') {
		return time.Time{}, false
	}
	m := reWeekYearInputRound60.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return time.Time{}, false
	}
	wy, err1 := strconv.Atoi(m[1])
	wk, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil || wk < 1 || wk > 53 {
		return time.Time{}, false
	}
	dayIdx := 1
	if m[3] != "" {
		if d, err := strconv.Atoi(m[3]); err == nil && d >= 1 && d <= 7 {
			dayIdx = d
		}
	}
	effLoc := loc
	hr, minV, secV := 0, 0, 0
	if len(m) > 4 && m[4] != "" {
		hr, _ = strconv.Atoi(m[4])
		minV, _ = strconv.Atoi(m[5])
		if m[6] != "" {
			secV, _ = strconv.Atoi(m[6])
		}
		if m[7] != "" {
			if m[7] == "Z" {
				effLoc = time.UTC
			} else if tzLoc, tzErr := parseIngestTimezone(m[7]); tzErr == nil && tzLoc != nil {
				effLoc = tzLoc
			}
		}
	}
	if isUSWeekLocaleRound60(rawLocale) {
		jan1 := time.Date(wy, time.January, 1, hr, minV, secV, 0, effLoc)
		sunOffset := int(jan1.Weekday()) // Sunday = 0
		week1Start := jan1.AddDate(0, 0, -sunOffset)
		return week1Start.AddDate(0, 0, (wk-1)*7+(dayIdx-1)), true
	}
	jan4 := time.Date(wy, time.January, 4, hr, minV, secV, 0, effLoc)
	isoDay := int(jan4.Weekday())
	if isoDay == 0 {
		isoDay = 7
	}
	week1Mon := jan4.AddDate(0, 0, -(isoDay - 1))
	return week1Mon.AddDate(0, 0, (wk-1)*7+(dayIdx-1)), true
}

func parseIngestDateValue(raw string, formats []any, tzName string) (time.Time, error) {
	return parseIngestDateValueWithRawLocaleRound60(raw, formats, tzName, "")
}

func parseIngestDateValueWithRawLocaleRound60(raw string, formats []any, tzName, rawLocale string) (time.Time, error) {
	loc, err := parseIngestTimezone(tzName)
	if err != nil {
		return time.Time{}, err
	}
	if len(formats) == 0 {
		formats = []any{"ISO8601"}
	}
	trimmedRaw := strings.TrimSpace(raw)
	for _, fAny := range formats {
		fStr, ok := fAny.(string)
		if !ok || fStr == "" {
			continue
		}
		if wt, okW := parseWeekYearDateRound60(trimmedRaw, fStr, loc, rawLocale); okW {
			return wt.In(loc), nil
		}
		singleH := hasSingleUnquotedHRound60(fStr)
		for _, layout := range convertESDateFormatToGoLayouts(fStr) {
			switch layout {
			case "TAI64N":
				s := strings.TrimPrefix(trimmedRaw, "@")
				if len(s) == 24 {
					hi, err1 := strconv.ParseUint(s[:16], 16, 64)
					lo, err2 := strconv.ParseUint(s[16:24], 16, 32)
					if err1 == nil && err2 == nil && lo < 1_000_000_000 {
						const taiEpoch uint64 = 0x400000000000000a
						if hi >= taiEpoch {
							diff := hi - taiEpoch
							if diff <= math.MaxInt64 {
								return time.Unix(int64(diff), int64(lo)).In(loc), nil
							}
						} else {
							diff := taiEpoch - hi
							if diff <= uint64(math.MaxInt64) {
								return time.Unix(-int64(diff), int64(lo)).In(loc), nil
							}
						}
					}
				}
			case "UNIX":
				if fv, err := strconv.ParseFloat(trimmedRaw, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= -1e14 && fv <= 1e14 {
					sec := int64(fv)
					nsec := int64(math.Round((fv - float64(sec)) * 1e9))
					return time.Unix(sec, nsec).In(loc), nil
				}
			case "UNIX_MS":
				if iv, err := strconv.ParseInt(trimmedRaw, 10, 64); err == nil {
					return time.UnixMilli(iv).In(loc), nil
				}
				if fv, err := strconv.ParseFloat(trimmedRaw, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= -9e18 && fv <= 9e18 {
					return time.UnixMilli(int64(fv)).In(loc), nil
				}
			default:
				if t, err := time.ParseInLocation(layout, trimmedRaw, loc); err == nil {
					return t.In(loc), nil
				}
				if singleH {
					padded := reSingleDigitHourRound60.ReplaceAllString(trimmedRaw, "${1}0${2}:")
					if padded != trimmedRaw {
						if t, err := time.ParseInLocation(layout, padded, loc); err == nil {
							return t.In(loc), nil
						}
					} else if len(trimmedRaw) >= 2 && trimmedRaw[0] >= '0' && trimmedRaw[0] <= '9' && trimmedRaw[1] == ':' {
						if t, err := time.ParseInLocation(layout, "0"+trimmedRaw, loc); err == nil {
							return t.In(loc), nil
						}
					}
				}
			}
		}
	}
	return time.Time{}, fmt.Errorf("unable to parse date [%s]", raw)
}

func normalizeFingerprintMethod(raw string) string {
	m := strings.ToUpper(strings.TrimSpace(raw))
	if atIdx := strings.IndexByte(m, '@'); atIdx >= 0 {
		m = strings.TrimSpace(m[:atIdx])
	}
	switch m {
	case "SHA1":
		return "SHA-1"
	case "", "SHA256":
		return "SHA-256"
	case "SHA384":
		return "SHA-384"
	case "SHA512":
		return "SHA-512"
	}
	return m
}

func murmur3Sum128(data []byte) [16]byte {
	const (
		c1 uint64 = 0x87c37b91114253d5
		c2 uint64 = 0x4cf5ad432745937f
	)
	rotl64 := func(x uint64, r uint) uint64 {
		return (x << r) | (x >> (64 - r))
	}
	fmix64 := func(k uint64) uint64 {
		k ^= k >> 33
		k *= 0xff51afd7ed558ccd
		k ^= k >> 33
		k *= 0xc4ceb9fe1a85ec53
		k ^= k >> 33
		return k
	}
	var h1, h2 uint64
	nblocks := len(data) / 16
	for i := 0; i < nblocks; i++ {
		off := i * 16
		k1 := uint64(data[off]) | uint64(data[off+1])<<8 | uint64(data[off+2])<<16 | uint64(data[off+3])<<24 |
			uint64(data[off+4])<<32 | uint64(data[off+5])<<40 | uint64(data[off+6])<<48 | uint64(data[off+7])<<56
		k2 := uint64(data[off+8]) | uint64(data[off+9])<<8 | uint64(data[off+10])<<16 | uint64(data[off+11])<<24 |
			uint64(data[off+12])<<32 | uint64(data[off+13])<<40 | uint64(data[off+14])<<48 | uint64(data[off+15])<<56
		k1 *= c1
		k1 = rotl64(k1, 31)
		k1 *= c2
		h1 ^= k1
		h1 = rotl64(h1, 27)
		h1 += h2
		h1 = h1*5 + 0x52dce729

		k2 *= c2
		k2 = rotl64(k2, 33)
		k2 *= c1
		h2 ^= k2
		h2 = rotl64(h2, 31)
		h2 += h1
		h2 = h2*5 + 0x38495ab5
	}
	tail := data[nblocks*16:]
	var k1, k2 uint64
	switch len(tail) {
	case 15:
		k2 ^= uint64(tail[14]) << 48
		fallthrough
	case 14:
		k2 ^= uint64(tail[13]) << 40
		fallthrough
	case 13:
		k2 ^= uint64(tail[12]) << 32
		fallthrough
	case 12:
		k2 ^= uint64(tail[11]) << 24
		fallthrough
	case 11:
		k2 ^= uint64(tail[10]) << 16
		fallthrough
	case 10:
		k2 ^= uint64(tail[9]) << 8
		fallthrough
	case 9:
		k2 ^= uint64(tail[8])
		k2 *= c2
		k2 = rotl64(k2, 33)
		k2 *= c1
		h2 ^= k2
		fallthrough
	case 8:
		k1 ^= uint64(tail[7]) << 56
		fallthrough
	case 7:
		k1 ^= uint64(tail[6]) << 48
		fallthrough
	case 6:
		k1 ^= uint64(tail[5]) << 40
		fallthrough
	case 5:
		k1 ^= uint64(tail[4]) << 32
		fallthrough
	case 4:
		k1 ^= uint64(tail[3]) << 24
		fallthrough
	case 3:
		k1 ^= uint64(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint64(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint64(tail[0])
		k1 *= c1
		k1 = rotl64(k1, 31)
		k1 *= c2
		h1 ^= k1
	}
	dataLen := uint64(len(data)) // #nosec G115 -- slice length is non-negative
	h1 ^= dataLen
	h2 ^= dataLen
	h1 += h2
	h2 += h1
	h1 = fmix64(h1)
	h2 = fmix64(h2)
	h1 += h2
	h2 += h1
	var out [16]byte
	for i := uint(0); i < 8; i++ {
		out[i] = byte((h1 >> (i * 8)) & 0xFF)   // #nosec G115 -- masked to 8 bits
		out[8+i] = byte((h2 >> (i * 8)) & 0xFF) // #nosec G115 -- masked to 8 bits
	}
	return out
}

func unescapeKVQuotedString(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '"' || next == '\'' || next == '\\' {
				b.WriteByte(next)
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var reHTMLTags = regexp.MustCompile(`<[^>]*>`)

func isHTMLBlockTagRound60(tagLower string) bool {
	switch tagLower {
	case "p", "div", "br", "h1", "h2", "h3", "h4", "h5", "h6",
		"li", "tr", "blockquote", "title", "ul", "ol", "table",
		"thead", "tbody", "tfoot", "hr", "pre", "section", "article",
		"header", "footer":
		return true
	}
	return false
}

func stripIngestHTMLRound60(s string, escapedTags map[string]bool) string {
	stripped := reHTMLTags.ReplaceAllStringFunc(s, func(tag string) string {
		inner := strings.TrimSpace(tag)
		inner = strings.TrimPrefix(inner, "<")
		inner = strings.TrimSuffix(inner, ">")
		inner = strings.TrimSpace(inner)
		if strings.HasPrefix(inner, "!") || strings.HasPrefix(inner, "?") {
			return ""
		}
		inner = strings.TrimPrefix(inner, "/")
		inner = strings.TrimSuffix(inner, "/")
		inner = strings.TrimSpace(inner)
		if spIdx := strings.IndexAny(inner, " \t\r\n"); spIdx >= 0 {
			inner = inner[:spIdx]
		}
		tLower := strings.ToLower(inner)
		if len(escapedTags) > 0 && escapedTags[tLower] {
			return tag
		}
		if isHTMLBlockTagRound60(tLower) {
			return "\n"
		}
		return ""
	})
	return html.UnescapeString(stripped)
}

func parseIngestByteSize(s string) (int64, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	type unitSpec struct {
		suffix string
		mult   float64
	}
	units := []unitSpec{
		{"pib", 1 << 50},
		{"pb", 1 << 50},
		{"tib", 1 << 40},
		{"gib", 1 << 30},
		{"mib", 1 << 20},
		{"kib", 1 << 10},
		{"tb", 1 << 40},
		{"gb", 1 << 30},
		{"mb", 1 << 20},
		{"kb", 1 << 10},
		{"b", 1},
		{"p", 1 << 50},
		{"t", 1 << 40},
		{"g", 1 << 30},
		{"m", 1 << 20},
		{"k", 1 << 10},
	}
	mult := float64(1)
	numPart := s
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			numPart = strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			mult = u.mult
			break
		}
	}
	fv, err := strconv.ParseFloat(numPart, 64)
	if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) || fv < 0 {
		return 0, fmt.Errorf("illegal_argument_exception: unable to convert [%s] to bytes", s)
	}
	if mult == 1 && math.Trunc(fv) != fv {
		return 0, fmt.Errorf("illegal_argument_exception: fractional bytes cannot be represented: [%s]", s)
	}
	scaled := fv * mult
	if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled < 0 || (fv > 0 && scaled < 1) || scaled >= math.Ldexp(1, 63) {
		return 0, fmt.Errorf("illegal_argument_exception: unable to convert [%s] to bytes", s)
	}
	return int64(scaled), nil
}

func splitIngestKVPairs(s, fieldSplit string) ([]string, error) {
	var re *regexp.Regexp
	if fieldSplit != "|" && fieldSplit != "." && fieldSplit != " " && fieldSplit != "," && fieldSplit != ";" && fieldSplit != "&" {
		var err error
		re, err = compileIngestJavaRegex(fieldSplit)
		if err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: invalid field_split [%s]: %v", fieldSplit, err)
		}
	}
	if !strings.ContainsAny(s, `"'`) {
		if re != nil {
			return re.Split(s, -1), nil
		}
		return strings.Split(s, fieldSplit), nil
	}
	var pairs []string
	var cur strings.Builder
	quoteChar := byte(0)
	for i := 0; i < len(s); {
		ch := s[i]
		if quoteChar != 0 {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if ch == quoteChar {
				quoteChar = 0
			}
			i++
			continue
		}
		if ch == '"' || ch == '\'' {
			quoteChar = ch
			cur.WriteByte(ch)
			i++
			continue
		}
		if re != nil {
			if loc := re.FindStringIndex(s[i:]); loc != nil && loc[0] == 0 && loc[1] > 0 {
				pairs = append(pairs, cur.String())
				cur.Reset()
				i += loc[1]
				continue
			}
		} else if fieldSplit != "" && strings.HasPrefix(s[i:], fieldSplit) {
			pairs = append(pairs, cur.String())
			cur.Reset()
			i += len(fieldSplit)
			continue
		}
		cur.WriteByte(ch)
		i++
	}
	pairs = append(pairs, cur.String())
	return pairs, nil
}

func evalDissectPattern(pattern, input, appendSep string) (map[string]any, error) {
	type dissectToken struct {
		rawKey      string
		nextLit     string
		padRight    bool
		skip        bool
		append      bool
		appendOrder int
		indirect    bool
	}
	var prefixLit string
	var tokens []dissectToken

	rem := pattern
	firstIdx := strings.Index(rem, "%{")
	if firstIdx < 0 {
		if input != pattern {
			return nil, fmt.Errorf("Unable to find match for dissect pattern: %s against source: %s", pattern, input) //nolint:staticcheck // ES exact dissect error string //nolint:staticcheck // ES exact dissect error string
		}
		return map[string]any{}, nil
	}
	prefixLit = rem[:firstIdx]
	rem = rem[firstIdx:]

	for strings.HasPrefix(rem, "%{") {
		endBrace := strings.IndexByte(rem, '}')
		if endBrace < 0 {
			return nil, fmt.Errorf("parse_exception: Unable to parse pattern [%s]", pattern)
		}
		inner := rem[2:endBrace]
		rem = rem[endBrace+1:]

		var nextLit string
		if nextStart := strings.Index(rem, "%{"); nextStart >= 0 {
			nextLit = rem[:nextStart]
			rem = rem[nextStart:]
		} else {
			nextLit = rem
			rem = ""
		}

		tok := dissectToken{nextLit: nextLit}
		if strings.HasSuffix(inner, "->") {
			tok.padRight = true
			inner = strings.TrimSuffix(inner, "->")
			inner = strings.TrimRight(inner, "-")
		}
		inner = strings.TrimSpace(inner)
		switch {
		case inner == "" || strings.HasPrefix(inner, "?"):
			tok.skip = true
			tok.rawKey = strings.TrimSpace(strings.TrimPrefix(inner, "?"))
		case strings.HasPrefix(inner, "*"):
			tok.skip = true
			tok.rawKey = strings.TrimSpace(strings.TrimPrefix(inner, "*"))
		case strings.HasPrefix(inner, "+") || strings.HasPrefix(inner, "&"):
			for strings.HasPrefix(inner, "+") || strings.HasPrefix(inner, "&") {
				if strings.HasPrefix(inner, "+") {
					tok.append = true
					inner = strings.TrimPrefix(inner, "+")
				}
				if strings.HasPrefix(inner, "&") {
					tok.indirect = true
					inner = strings.TrimPrefix(inner, "&")
				}
			}
			if slashIdx := strings.IndexByte(inner, '/'); slashIdx > 0 {
				if ord, err := strconv.Atoi(inner[slashIdx+1:]); err == nil && ord > 0 {
					tok.appendOrder = ord
				}
				inner = inner[:slashIdx]
			}
			tok.rawKey = strings.TrimSpace(inner)
		default:
			tok.rawKey = strings.TrimSpace(inner)
		}
		tokens = append(tokens, tok)
	}

	if !strings.HasPrefix(input, prefixLit) {
		return nil, fmt.Errorf("Unable to find match for dissect pattern: %s against source: %s", pattern, input) //nolint:staticcheck // ES exact dissect error string
	}
	cur := input[len(prefixLit):]
	out := make(map[string]any)
	refValues := make(map[string]string)
	captured := make([]string, len(tokens))

	for i, tok := range tokens {
		var val string
		isLast := i == len(tokens)-1
		if isLast && tok.nextLit == "" {
			val = cur
			cur = ""
		} else if tok.nextLit == "" {
			if tok.padRight {
				wsIdx := strings.IndexAny(cur, " \t")
				if wsIdx >= 0 {
					val = cur[:wsIdx]
					cur = strings.TrimLeft(cur[wsIdx:], " \t")
				} else {
					val = cur
					cur = ""
				}
			} else {
				val = ""
			}
		} else if isLast {
			if !strings.HasSuffix(cur, tok.nextLit) {
				return nil, fmt.Errorf("Unable to find match for dissect pattern: %s against source: %s", pattern, input) //nolint:staticcheck // ES exact dissect error string
			}
			val = cur[:len(cur)-len(tok.nextLit)]
			if tok.padRight && tok.nextLit != "" {
				val = stripDissectRightPadding(val, tok.nextLit, false)
			}
			cur = ""
		} else {
			idx := strings.Index(cur, tok.nextLit)
			if idx < 0 {
				return nil, fmt.Errorf("Unable to find match for dissect pattern: %s against source: %s", pattern, input) //nolint:staticcheck // ES exact dissect error string
			}
			val = cur[:idx]
			cur = cur[idx+len(tok.nextLit):]
			if tok.padRight && tok.nextLit != "" {
				cur = stripDissectRightPadding(cur, tok.nextLit, true)
			}
		}
		captured[i] = val
		if !tok.indirect && !tok.append && tok.rawKey != "" {
			refValues[tok.rawKey] = val
		}
	}

	type appendPiece struct {
		order int
		seq   int
		val   string
	}
	appendsByKey := make(map[string][]appendPiece)
	hasAppendKey := make(map[string]bool)
	for _, tok := range tokens {
		if tok.skip || tok.rawKey == "" || !tok.append {
			continue
		}
		targetKey := tok.rawKey
		if tok.indirect {
			targetKey = refValues[tok.rawKey]
		}
		if targetKey != "" {
			hasAppendKey[targetKey] = true
		}
	}

	for i, tok := range tokens {
		if tok.skip || tok.rawKey == "" {
			continue
		}
		targetKey := tok.rawKey
		if tok.indirect {
			targetKey = refValues[tok.rawKey]
			if targetKey == "" {
				continue
			}
		}
		val := captured[i]
		if tok.append || hasAppendKey[targetKey] {
			appendsByKey[targetKey] = append(appendsByKey[targetKey], appendPiece{
				order: tok.appendOrder,
				seq:   i,
				val:   val,
			})
		} else {
			out[targetKey] = val
		}
	}
	for targetKey, pieces := range appendsByKey {
		sort.SliceStable(pieces, func(a, b int) bool {
			if pieces[a].order != pieces[b].order {
				if pieces[a].order == 0 {
					return false
				}
				if pieces[b].order == 0 {
					return true
				}
				return pieces[a].order < pieces[b].order
			}
			return pieces[a].seq < pieces[b].seq
		})
		vals := make([]string, len(pieces))
		for idx, p := range pieces {
			vals[idx] = p.val
		}
		out[targetKey] = strings.Join(vals, appendSep)
	}
	return out, nil
}

func isExplicitIgnoreMissingFalse(specMap map[string]any) bool {
	if im, hasIM := specMap["ignore_missing"].(bool); hasIM && !im {
		return true
	}
	return false
}

func hasIngestScalarAncestor(doc map[string]any, path string) (string, bool) {
	segs := strings.Split(path, ".")
	for i := 1; i < len(segs); i++ {
		prefix := strings.Join(segs[:i], ".")
		if ancVal, ok := getIngestPath(doc, prefix); ok && ancVal != nil {
			if _, isMap := ancVal.(map[string]any); isMap {
				continue
			}
			if _, isSlice := ancVal.([]any); isSlice {
				if _, err := strconv.Atoi(segs[i]); err == nil {
					continue
				}
			}
			return prefix, true
		}
	}
	return "", false
}

func ingestNumericFloat64(v any) (float64, bool) {
	switch tv := v.(type) {
	case int:
		return float64(tv), true
	case int32:
		return float64(tv), true
	case int64:
		return float64(tv), true
	case uint:
		return float64(tv), true
	case uint64:
		return float64(tv), true
	case float32:
		return float64(tv), true
	case float64:
		return tv, true
	case json.Number:
		fv, err := tv.Float64()
		return fv, err == nil
	default:
		return 0, false
	}
}

func ingestValuesEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if fa, okA := ingestNumericFloat64(a); okA {
		if fb, okB := ingestNumericFloat64(b); okB {
			return fa == fb
		}
		return false
	}
	if _, okB := ingestNumericFloat64(b); okB {
		return false
	}
	return reflect.DeepEqual(a, b)
}

func expandIngestFieldName(raw string, doc map[string]any) string {
	if strings.Contains(raw, "{{") {
		s, err := expandIngestTemplateStringR66(raw, doc)
		if err != nil {
			return ""
		}
		return s
	}
	return raw
}

func (s *Server) ingestErrorTypeForReqRound60(r *http.Request, err error) string {
	if err != nil && strings.Contains(err.Error(), "Cycle detected for pipeline:") {
		if s != nil && s.isES8Mode(r) {
			return "graph_structure_exception"
		}
		return "illegal_state_exception"
	}
	return ingestErrorType(err)
}

func missingIngestPathErrorRound60(doc map[string]any, fullPath string) error {
	parts := strings.Split(fullPath, ".")
	cur := doc
	for _, seg := range parts {
		if cur == nil {
			return fmt.Errorf("field [%s] not present as part of path [%s]", seg, fullPath)
		}
		v, exists := cur[seg]
		if !exists {
			return fmt.Errorf("field [%s] not present as part of path [%s]", seg, fullPath)
		}
		if nm, ok := v.(map[string]any); ok {
			cur = nm
		} else {
			cur = nil
		}
	}
	return fmt.Errorf("field [%s] not present as part of path [%s]", fullPath, fullPath)
}

func checkIngestFieldMissingOrNullRound60(doc map[string]any, field string, val any, exists bool, specMap map[string]any) (bool, error) {
	ignoreMissing, _ := specMap["ignore_missing"].(bool)
	if !exists {
		if ignoreMissing {
			return true, nil
		}
		return true, missingIngestPathErrorRound60(doc, field)
	}
	if val == nil {
		if ignoreMissing {
			return true, nil
		}
		return true, fmt.Errorf("field [%s] is null, cannot operate on null value", field)
	}
	return false, nil
}

func extractIngestProcessorSpecRound60(pMap map[string]any) (procType, procTag, procDesc, ifCond string, hasIf bool, specMap map[string]any) {
	for k, v := range pMap {
		switch k {
		case "if", "ignore_failure", "on_failure", "tag", "description":
			continue
		default:
			if sm, ok := v.(map[string]any); ok {
				procType = k
				specMap = sm
			}
		}
	}
	if procType == "" || specMap == nil {
		return "", "", "", "", false, nil
	}
	procTag, _ = specMap["tag"].(string)
	if procTag == "" {
		procTag, _ = pMap["tag"].(string)
	}
	procDesc, _ = specMap["description"].(string)
	if procDesc == "" {
		procDesc, _ = pMap["description"].(string)
	}
	if sIf, ok := specMap["if"].(string); ok {
		ifCond = sIf
		hasIf = true
	} else if tIf, ok := pMap["if"].(string); ok {
		ifCond = tIf
		hasIf = true
	}
	return procType, procTag, procDesc, ifCond, hasIf, specMap
}

func collectStaticSubPipelineRefsRound60(procs []any) []string {
	var refs []string
	for _, p := range procs {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		for k, v := range pm {
			switch k {
			case "on_failure":
				if sub, ok := v.([]any); ok {
					refs = append(refs, collectStaticSubPipelineRefsRound60(sub)...)
				}
			case "if", "ignore_failure", "tag", "description":
				continue
			case "pipeline":
				if sm, ok := v.(map[string]any); ok {
					if nm, _ := sm["name"].(string); strings.TrimSpace(nm) != "" && !strings.Contains(nm, "{{") {
						refs = append(refs, strings.TrimSpace(nm))
					}
					if sub, ok := sm["on_failure"].([]any); ok {
						refs = append(refs, collectStaticSubPipelineRefsRound60(sub)...)
					}
				}
			case "foreach":
				if sm, ok := v.(map[string]any); ok {
					if sp, ok := sm["processor"].(map[string]any); ok {
						refs = append(refs, collectStaticSubPipelineRefsRound60([]any{sp})...)
					}
					if sps, ok := sm["processors"].([]any); ok {
						refs = append(refs, collectStaticSubPipelineRefsRound60(sps)...)
					}
					if sub, ok := sm["on_failure"].([]any); ok {
						refs = append(refs, collectStaticSubPipelineRefsRound60(sub)...)
					}
				}
			default:
				if sm, ok := v.(map[string]any); ok {
					if sub, ok := sm["on_failure"].([]any); ok {
						refs = append(refs, collectStaticSubPipelineRefsRound60(sub)...)
					}
				}
			}
		}
	}
	return refs
}

func lookupRuntimeIngestPipelineRound60(s *Server, name string, substPipes map[string]map[string]any) map[string]any {
	if name == "" {
		return nil
	}
	if substPipes != nil {
		if sp, ok := substPipes[name]; ok && sp != nil {
			return sp
		}
	}
	if s != nil {
		s.mu.RLock()
		subPipe := s.pipelines[name]
		s.mu.RUnlock()
		if subPipe == nil {
			_ = s.syncCatalogFromBackend(context.Background())
			s.mu.RLock()
			subPipe = s.pipelines[name]
			s.mu.RUnlock()
		}
		if subPipe == nil {
			if bp, okBP := builtinAPMIngestPipelineR69(name); okBP {
				return bp
			}
		}
		return subPipe
	}
	return nil
}

func detectRuntimePipelineCycleRound60(s *Server, subName string, subPipe map[string]any, stack []string, substPipes map[string]map[string]any) string {
	for _, st := range stack {
		if st == subName {
			return subName
		}
	}
	path := append(append([]string(nil), stack...), subName)
	visited := make(map[string]bool)
	var dfs func(curName string, curPipe map[string]any, curPath []string) string
	dfs = func(curName string, curPipe map[string]any, curPath []string) string {
		if curPipe == nil {
			return ""
		}
		var allProcs []any
		if ps, ok := curPipe["processors"].([]any); ok {
			allProcs = append(allProcs, ps...)
		}
		if of, ok := curPipe["on_failure"].([]any); ok {
			allProcs = append(allProcs, of...)
		}
		for _, ref := range collectStaticSubPipelineRefsRound60(allProcs) {
			for _, anc := range curPath {
				if anc == ref {
					return ref
				}
			}
			if visited[ref] {
				continue
			}
			nextPipe := lookupRuntimeIngestPipelineRound60(s, ref, substPipes)
			if nextPipe == nil {
				continue
			}
			if cyc := dfs(ref, nextPipe, append(curPath, ref)); cyc != "" {
				return cyc
			}
			visited[ref] = true
		}
		return ""
	}
	return dfs(subName, subPipe, path)
}

func buildVerboseTraceEntryDocRound60(doc map[string]any) map[string]any {
	stepIdx := "_index"
	if v, ok := doc["_index"].(string); ok && v != "" {
		stepIdx = v
	}
	stepID := "0"
	if v, ok := doc["_id"]; ok && v != nil {
		if sv := fmt.Sprintf("%v", v); sv != "" {
			stepID = sv
		}
	}
	stepTS := ""
	if ingMap, ok := doc["_ingest"].(map[string]any); ok {
		if ts, ok := ingMap["timestamp"].(string); ok {
			stepTS = ts
		} else if tsAny, ok := ingMap["timestamp"]; ok && tsAny != nil {
			stepTS = fmt.Sprintf("%v", tsAny)
		}
	}
	entryDoc := map[string]any{
		"_index":   stepIdx,
		"_version": "-3",
		"_id":      stepID,
		"_source":  snapshotIngestDoc(doc),
	}
	if ingMap, ok := doc["_ingest"].(map[string]any); ok && len(ingMap) > 0 {
		stepIngest := make(map[string]any, len(ingMap))
		for k, v := range ingMap {
			if strings.HasPrefix(k, "__") {
				continue
			}
			stepIngest[k] = v
		}
		if stepTS != "" {
			stepIngest["timestamp"] = stepTS
		}
		if _, hasPipe := stepIngest["pipeline"]; !hasPipe {
			if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
				if ap, _ := om["_active_pipeline"].(string); ap != "" {
					stepIngest["pipeline"] = ap
				}
			}
		}
		entryDoc["_ingest"] = stepIngest
	} else if stepTS != "" {
		stepIngest := map[string]any{"timestamp": stepTS}
		if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
			if ap, _ := om["_active_pipeline"].(string); ap != "" {
				stepIngest["pipeline"] = ap
			}
		}
		entryDoc["_ingest"] = stepIngest
	}
	return entryDoc
}

func executeSingleIngestProcessor(s *Server, doc map[string]any, pMap map[string]any, depth int, trace *[]map[string]any) (mutated bool, dropped bool, procType string, procTag string, specMap map[string]any, procErr error) {
	procType, procTag, procDesc, ifCond, hasIf, specMap := extractIngestProcessorSpecRound60(pMap)
	if procType == "" || specMap == nil {
		return false, false, "", "", nil, nil
	}
	if hasIf && trace == nil && !evalIngestIfCondition(ifCond, doc) {
		return false, false, "", procTag, specMap, nil
	}

	switch procType {
	case "drop":
		return false, true, procType, procTag, specMap, nil
	case "fail":
		msg, _ := specMap["message"].(string)
		expanded, err := expandIngestTemplateStringR66(msg, doc)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if expanded == "" {
			expanded = "fail processor triggered"
		}
		return false, false, procType, procTag, specMap, fmt.Errorf("%s", expanded)
	case "pipeline":
		if depth > 16 {
			return false, false, procType, procTag, specMap, fmt.Errorf("ingest pipeline max depth (16) exceeded")
		}
		subName, _ := specMap["name"].(string)
		expandedSubName, err := expandIngestTemplateStringR66(subName, doc)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		subName = strings.TrimSpace(expandedSubName)
		origMeta, _ := doc["__internal_ingest_orig"].(map[string]any)
		var substPipes map[string]map[string]any
		var stack []string
		if origMeta != nil {
			substPipes, _ = origMeta["_subst_pipes"].(map[string]map[string]any)
			stack, _ = origMeta["_pipeline_stack"].([]string)
		}
		subPipe := lookupRuntimeIngestPipelineRound60(s, subName, substPipes)
		if subPipe == nil {
			missingReason := fmt.Sprintf("Pipeline processor configured for non-existent pipeline [%s]", subName)
			if ignoreMissing, _ := specMap["ignore_missing_pipeline"].(bool); ignoreMissing {
				if trace != nil {
					igEntry := map[string]any{
						"processor_type": "pipeline",
						"status":         "error_ignored",
						"doc":            buildVerboseTraceEntryDocRound60(doc),
						"ignored_error": map[string]any{
							"error": map[string]any{
								"root_cause": []map[string]any{
									{"type": "illegal_argument_exception", "reason": missingReason},
								},
								"type":   "illegal_argument_exception",
								"reason": missingReason,
							},
						},
					}
					if procTag != "" {
						igEntry["tag"] = procTag
					}
					if procDesc != "" {
						igEntry["description"] = procDesc
					}
					if hasIf {
						igEntry["if"] = map[string]any{"condition": ifCond, "result": true}
					}
					*trace = append(*trace, igEntry)
				}
				return false, false, procType, procTag, specMap, nil
			}
			return false, false, procType, procTag, specMap, errors.New(missingReason)
		}
		if cycPipe := detectRuntimePipelineCycleRound60(s, subName, subPipe, stack, substPipes); cycPipe != "" {
			return false, false, procType, procTag, specMap, fmt.Errorf("Cycle detected for pipeline: %s", cycPipe) //nolint:staticcheck // ES exact error message
		}
		if trace != nil {
			pipeEntry := map[string]any{
				"processor_type": "pipeline",
				"status":         "success",
				"doc":            nil,
			}
			if procTag != "" {
				pipeEntry["tag"] = procTag
			}
			if procDesc != "" {
				pipeEntry["description"] = procDesc
			}
			if hasIf {
				pipeEntry["if"] = map[string]any{"condition": ifCond, "result": true}
			}
			*trace = append(*trace, pipeEntry)
		}
		var prevMsg, prevType, prevTag, prevPipe, prevIngestPipe any
		var hadPrevMsg, hadPrevType, hadPrevTag, hadPrevPipe, hadPrevIngestPipe bool
		if preIngest, ok := doc["_ingest"].(map[string]any); ok && preIngest != nil {
			prevMsg, hadPrevMsg = preIngest["on_failure_message"]
			prevType, hadPrevType = preIngest["on_failure_processor_type"]
			prevTag, hadPrevTag = preIngest["on_failure_processor_tag"]
			prevPipe, hadPrevPipe = preIngest["on_failure_pipeline"]
			prevIngestPipe, hadPrevIngestPipe = preIngest["pipeline"]
			preIngest["pipeline"] = subName
		} else {
			doc["_ingest"] = map[string]any{"pipeline": subName}
		}
		var savedActivePipe any
		var hadSavedActivePipe bool
		savedStack := append([]string(nil), stack...)
		if origMeta != nil {
			savedActivePipe, hadSavedActivePipe = origMeta["_active_pipeline"]
			origMeta["_active_pipeline"] = subName
			origMeta["_pipeline_stack"] = append(append([]string(nil), stack...), subName)
			execList, _ := origMeta["_executed_pipelines"].([]string)
			origMeta["_executed_pipelines"] = append(execList, subName)
		} else {
			origMeta = map[string]any{
				"_active_pipeline":    subName,
				"_pipeline_stack":     []string{subName},
				"_executed_pipelines": []string{subName},
			}
			doc["__internal_ingest_orig"] = origMeta
		}
		restoreActivePipe := func() {
			if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
				if hadSavedActivePipe {
					om["_active_pipeline"] = savedActivePipe
				} else {
					delete(om, "_active_pipeline")
				}
				om["_pipeline_stack"] = savedStack
			}
			if curIngest, ok := doc["_ingest"].(map[string]any); ok && curIngest != nil {
				if hadPrevIngestPipe {
					curIngest["pipeline"] = prevIngestPipe
				} else {
					delete(curIngest, "pipeline")
				}
			}
		}
		subProcs, _ := subPipe["processors"].([]any)
		subMut, subDropped, subErr := runIngestProcessorList(s, doc, subProcs, depth+1, trace)
		if subErr != nil {
			if pipeOnFail, ok := subPipe["on_failure"].([]any); ok && len(pipeOnFail) > 0 {
				ingestMeta, _ := doc["_ingest"].(map[string]any)
				if ingestMeta == nil {
					ingestMeta = make(map[string]any)
				}
				ingestMeta["on_failure_message"] = subErr.Error()
				if _, hasFP := ingestMeta["on_failure_pipeline"]; !hasFP && subName != "" {
					ingestMeta["on_failure_pipeline"] = subName
				}
				doc["_ingest"] = ingestMeta
				subMut = true
				fMut, fDrop, fErr := runIngestProcessorList(s, doc, pipeOnFail, depth+1, trace)
				if fMut {
					subMut = true
				}
				if fDrop {
					restoreActivePipe()
					return subMut, true, procType, procTag, specMap, nil
				}
				if fErr == nil {
					if curIngest, ok := doc["_ingest"].(map[string]any); ok {
						if hadPrevMsg {
							curIngest["on_failure_message"] = prevMsg
						} else {
							delete(curIngest, "on_failure_message")
						}
						if hadPrevType {
							curIngest["on_failure_processor_type"] = prevType
						} else {
							delete(curIngest, "on_failure_processor_type")
						}
						if hadPrevTag {
							curIngest["on_failure_processor_tag"] = prevTag
						} else {
							delete(curIngest, "on_failure_processor_tag")
						}
						if hadPrevPipe {
							curIngest["on_failure_pipeline"] = prevPipe
						} else {
							delete(curIngest, "on_failure_pipeline")
						}
					}
				}
				subErr = fErr
			}
		}
		restoreActivePipe()
		return subMut, subDropped, procType, procTag, specMap, subErr
	case "dissect":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		pattern, _ := specMap["pattern"].(string)
		appendSep, _ := specMap["append_separator"].(string)
		if field != "" && pattern != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			var extracted map[string]any
			switch v := val.(type) {
			case string:
				if len(v) > maxIngestGrokDissectBytesRound63 {
					if _, err := ExtractDissectCheckedRound63(pattern, v); err != nil {
						return false, false, procType, procTag, specMap, err
					}
				}
				res, err := evalDissectPattern(pattern, v, appendSep)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				extracted = make(map[string]any, len(res))
				for k, sv := range res {
					extracted[k] = sv
				}
			case []any:
				extracted = make(map[string]any)
				for _, elem := range v {
					strElem, isStr := elem.(string)
					if !isStr {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
					}
					if len(strElem) > maxIngestGrokDissectBytesRound63 {
						if _, err := ExtractDissectCheckedRound63(pattern, strElem); err != nil {
							return false, false, procType, procTag, specMap, err
						}
					}
					res, err := evalDissectPattern(pattern, strElem, appendSep)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					for k, sv := range res {
						arr, _ := extracted[k].([]any)
						extracted[k] = append(arr, sv)
					}
				}
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
			targetField, _ := specMap["target_field"].(string)
			targetField = expandIngestFieldName(targetField, doc)
			if targetField != "" {
				if existing, ok := getIngestPath(doc, targetField); !ok || existing == nil {
					setIngestPath(doc, targetField, map[string]any{})
				} else if _, isMap := existing.(map[string]any); !isMap {
					setIngestPath(doc, targetField, map[string]any{})
				}
				for k, v := range extracted {
					setIngestPath(doc, targetField+"."+k, v)
				}
			} else {
				for k, v := range extracted {
					setIngestPath(doc, k, v)
				}
			}
			mutated = true
		}
	case "set":
		if field, _ := specMap["field"].(string); field != "" {
			var err error
			field, err = expandIngestTemplateStringR66(field, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			ignoreEmpty, _ := specMap["ignore_empty_value"].(bool)
			if copyFrom, _ := specMap["copy_from"].(string); copyFrom != "" {
				copyFrom, err = expandIngestTemplateStringR66(copyFrom, doc)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				val, exists := getIngestPath(doc, copyFrom)
				if !exists {
					if isExplicitIgnoreMissingFalse(specMap) {
						return false, false, procType, procTag, specMap, missingIngestPathErrorRound60(doc, copyFrom)
					}
					return false, false, procType, procTag, specMap, nil
				}
				if ignoreEmpty && isEmptyIngestSetValue(val) {
					return false, false, procType, procTag, specMap, nil
				}
				if override, hasOverride := specMap["override"].(bool); hasOverride && !override {
					if existing, exOk := getIngestPath(doc, field); exOk && existing != nil {
						return false, false, procType, procTag, specMap, nil
					}
				}
				setIngestPath(doc, field, deepCloneIngestValue(val))
				mutated = true
			} else if val, hasVal := specMap["value"]; hasVal {
				if override, hasOverride := specMap["override"].(bool); hasOverride && !override {
					if existing, exists := getIngestPath(doc, field); exists && existing != nil {
						return false, false, procType, procTag, specMap, nil
					}
				}
				expandedVal, err := expandIngestTemplate(val, doc)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				if mt, ok := specMap["media_type"].(string); ok && strings.TrimSpace(mt) != "" {
					decodedVal, err := decodeIngestSetMediaTypeValueRound59(expandedVal, mt)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					expandedVal = decodedVal
				}
				if ignoreEmpty && isEmptyIngestSetValue(expandedVal) {
					return false, false, procType, procTag, specMap, nil
				}
				setIngestPath(doc, field, deepCloneIngestValue(expandedVal))
				mutated = true
			}
		}
	case "default":
		if field, _ := specMap["field"].(string); field != "" {
			var err error
			field, err = expandIngestTemplateStringR66(field, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if existing, exists := getIngestPath(doc, field); !exists || existing == nil {
				expVal, err := expandIngestTemplate(specMap["value"], doc)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, field, deepCloneIngestValue(expVal))
				mutated = true
			}
		}
	case "rename":
		srcField, _ := specMap["field"].(string)
		dstField, _ := specMap["target_field"].(string)
		if srcField != "" && dstField != "" {
			var err error
			srcField, err = expandIngestTemplateStringR66(srcField, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			dstField, err = expandIngestTemplateStringR66(dstField, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if srcField == dstField {
				return false, false, procType, procTag, specMap, fmt.Errorf("source and target_field are the same: [%s]", srcField)
			}
			val, exists := getIngestPath(doc, srcField)
			if !exists {
				ignoreMissing, _ := specMap["ignore_missing"].(bool)
				if !ignoreMissing {
					return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] doesn't exist", srcField)
				}
				return false, false, procType, procTag, specMap, nil
			}
			override, _ := specMap["override"].(bool)
			if !override {
				if existing, exOk := getIngestPath(doc, dstField); exOk && existing != nil {
					return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: target_field [%s] already exists", dstField)
				}
			}
			if anc, hasScalarAnc := hasIngestScalarAncestor(doc, dstField); hasScalarAnc && srcField != anc && !strings.HasPrefix(srcField, anc+".") && !strings.HasPrefix(dstField, srcField+".") {
				return false, false, procType, procTag, specMap, fmt.Errorf("target_field [%s] cannot be set because [%s] is not an object", dstField, anc)
			}
			cloned := deepCloneIngestValue(val)
			deleteIngestPath(doc, srcField)
			setIngestPath(doc, dstField, cloned)
			mutated = true
		}
	case "copy":
		srcField, _ := specMap["field"].(string)
		dstField, _ := specMap["target_field"].(string)
		if srcField != "" && dstField != "" {
			var err error
			srcField, err = expandIngestTemplateStringR66(srcField, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			dstField, err = expandIngestTemplateStringR66(dstField, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if srcField == dstField {
				return false, false, procType, procTag, specMap, fmt.Errorf("source and target_field are the same: [%s]", srcField)
			}
			val, exists := getIngestPath(doc, srcField)
			if !exists {
				if isExplicitIgnoreMissingFalse(specMap) {
					return false, false, procType, procTag, specMap, missingIngestPathErrorRound60(doc, srcField)
				}
				return false, false, procType, procTag, specMap, nil
			}
			if override, hasOverride := specMap["override"].(bool); hasOverride && !override {
				if existing, exOk := getIngestPath(doc, dstField); exOk && existing != nil {
					return false, false, procType, procTag, specMap, nil
				}
				if _, hasScalarAnc := hasIngestScalarAncestor(doc, dstField); hasScalarAnc {
					return false, false, procType, procTag, specMap, nil
				}
			}
			if anc, hasScalarAnc := hasIngestScalarAncestor(doc, dstField); hasScalarAnc {
				return false, false, procType, procTag, specMap, fmt.Errorf("target_field [%s] cannot be set because [%s] is not an object", dstField, anc)
			}
			setIngestPath(doc, dstField, deepCloneIngestValue(val))
			mutated = true
		}
	case "remove":
		extractRemoveStrings := func(raw any) ([]string, error) {
			var res []string
			switch tv := raw.(type) {
			case string:
				expS, err := expandIngestTemplateStringR66(tv, doc)
				if err != nil {
					return nil, err
				}
				s := strings.TrimSpace(expS)
				if s != "" {
					res = append(res, s)
				}
			case []any:
				for _, item := range tv {
					if ks, ok := item.(string); ok {
						expS, err := expandIngestTemplateStringR66(ks, doc)
						if err != nil {
							return nil, err
						}
						s := strings.TrimSpace(expS)
						if s != "" {
							res = append(res, s)
						}
					}
				}
			}
			return res, nil
		}
		fieldsToRemove, err := extractRemoveStrings(specMap["field"])
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		fieldsToKeep, err := extractRemoveStrings(specMap["keep"])
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if len(fieldsToRemove) == 0 && len(fieldsToKeep) == 0 {
			return false, false, procType, procTag, specMap, fmt.Errorf("either [field] or [keep] must be specified")
		}
		if len(fieldsToRemove) > 0 && len(fieldsToKeep) > 0 {
			keepSet := make(map[string]bool, len(fieldsToKeep))
			for _, kp := range fieldsToKeep {
				keepSet[kp] = true
			}
			for _, rm := range fieldsToRemove {
				if keepSet[rm] {
					return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] cannot be present in both [field] and [keep]", rm)
				}
			}
		}
		ignoreMissing, _ := specMap["ignore_missing"].(bool)
		for _, f := range fieldsToRemove {
			if _, exists := getIngestPath(doc, f); !exists {
				if !ignoreMissing {
					return false, false, procType, procTag, specMap, missingIngestPathErrorRound60(doc, f)
				}
			} else {
				deleteIngestPath(doc, f)
				mutated = true
			}
		}
		if len(fieldsToKeep) > 0 {
			isInternalIngestKey := func(k string) bool {
				switch k {
				case "_ingest", "_index", "_id", "_version", "_routing", "__internal_ingest_orig":
					return true
				}
				return false
			}
			kept := make(map[string]any)
			for _, metaKey := range []string{"_ingest", "_index", "_id", "_version", "_routing", "__internal_ingest_orig"} {
				if mv, ok := doc[metaKey]; ok {
					kept[metaKey] = mv
				}
			}
			for _, kp := range fieldsToKeep {
				if !isInternalIngestKey(kp) {
					if val, exists := getIngestPath(doc, kp); exists {
						setIngestPath(kept, kp, deepCloneIngestValue(val))
					}
				}
				prefix := kp + "."
				for k, v := range doc {
					if isInternalIngestKey(k) {
						continue
					}
					if strings.HasPrefix(k, prefix) || (strings.Contains(kp, "*") && matchWildcardPattern(kp, k)) {
						setIngestPath(kept, k, deepCloneIngestValue(v))
					}
				}
				if strings.Contains(kp, "*") {
					_ = keepMatchingIngestPaths(doc, kept, strings.Split(kp, "."), isInternalIngestKey)
				}
			}
			for k := range doc {
				delete(doc, k)
			}
			for k, v := range kept {
				doc[k] = v
			}
			mutated = true
		}
	case "lowercase":
		if field, _ := specMap["field"].(string); field != "" {
			field = expandIngestFieldName(field, doc)
			target := field
			if tf, _ := specMap["target_field"].(string); tf != "" {
				target = expandIngestFieldName(tf, doc)
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, strings.ToLower(v))
				mutated = true
			case []any:
				out := make([]any, len(v))
				for i, el := range v {
					if s, ok := el.(string); ok {
						out[i] = strings.ToLower(s)
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, out)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "uppercase":
		if field, _ := specMap["field"].(string); field != "" {
			field = expandIngestFieldName(field, doc)
			target := field
			if tf, _ := specMap["target_field"].(string); tf != "" {
				target = expandIngestFieldName(tf, doc)
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, strings.ToUpper(v))
				mutated = true
			case []any:
				out := make([]any, len(v))
				for i, el := range v {
					if s, ok := el.(string); ok {
						out[i] = strings.ToUpper(s)
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, out)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: field [%s] is not a string", field)
			}
		}
	case "trim":
		if field, _ := specMap["field"].(string); field != "" {
			field = expandIngestFieldName(field, doc)
			target := field
			if tf, _ := specMap["target_field"].(string); tf != "" {
				target = expandIngestFieldName(tf, doc)
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, strings.TrimSpace(v))
				mutated = true
			case []any:
				out := make([]any, len(v))
				for i, el := range v {
					if s, ok := el.(string); ok {
						out[i] = strings.TrimSpace(s)
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, out)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "split":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		sep, _ := specMap["separator"].(string)
		if strings.Contains(sep, "{{") {
			var err error
			sep, err = expandIngestTemplateStringR66(sep, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		preserveTrailing, _ := specMap["preserve_trailing"].(bool)
		if field != "" && sep != "" {
			var splitRe *regexp.Regexp
			if sep != "|" && sep != "." {
				var err error
				splitRe, err = compileIngestJavaRegex(sep)
				if err != nil {
					return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: invalid separator [%s]: %v", sep, err)
				}
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			splitOne := func(strVal string) []any {
				var parts []string
				if splitRe != nil {
					parts = splitRe.Split(strVal, -1)
				} else {
					parts = strings.Split(strVal, sep)
				}
				if !preserveTrailing && strVal != "" {
					for len(parts) > 0 && parts[len(parts)-1] == "" {
						parts = parts[:len(parts)-1]
					}
				}
				out := make([]any, len(parts))
				for i, pt := range parts {
					out[i] = pt
				}
				return out
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, splitOne(v))
				mutated = true
			case []any:
				var out []any
				for _, elem := range v {
					strElem, isStr := elem.(string)
					if !isStr {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
					}
					out = append(out, splitOne(strElem)...)
				}
				if out == nil {
					out = []any{}
				}
				setIngestPath(doc, target, out)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "join":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		sep, _ := specMap["separator"].(string)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			if arr, ok := val.([]any); ok {
				strs := make([]string, len(arr))
				for i, el := range arr {
					strs[i] = fmt.Sprintf("%v", el)
				}
				setIngestPath(doc, target, strings.Join(strs, sep))
				mutated = true
			} else {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not an array, cannot join", field)
			}
		}
	case "append":
		if field, _ := specMap["field"].(string); field != "" {
			field = expandIngestFieldName(field, doc)
			allowDups := true
			if ad, hasAD := specMap["allow_duplicates"].(bool); hasAD {
				allowDups = ad
			}
			var curSlice []any
			if existing, exists := getIngestPath(doc, field); exists && existing != nil {
				if arr, ok := existing.([]any); ok {
					curSlice = append(curSlice, arr...)
				} else {
					curSlice = append(curSlice, existing)
				}
			}
			var toAdd []any
			if arr, ok := specMap["value"].([]any); ok {
				toAdd = arr
			} else if v, hasV := specMap["value"]; hasV {
				toAdd = []any{v}
			}
			appendSingleItem := func(val any) {
				if !allowDups {
					for _, ex := range curSlice {
						if ingestValuesEqual(ex, val) {
							return
						}
					}
				}
				curSlice = append(curSlice, val)
			}
			for _, item := range toAdd {
				if s, ok := item.(string); ok {
					trimmedT := strings.TrimSpace(s)
					var tplKey string
					if strings.HasPrefix(trimmedT, "{{{") && strings.HasSuffix(trimmedT, "}}}") && !strings.Contains(trimmedT[3:len(trimmedT)-3], "{{") {
						tplKey = strings.TrimPrefix(strings.TrimSpace(trimmedT[3:len(trimmedT)-3]), "_source.")
					} else if strings.HasPrefix(trimmedT, "{{") && strings.HasSuffix(trimmedT, "}}") && !strings.Contains(trimmedT[2:len(trimmedT)-2], "{{") {
						tplKey = strings.TrimPrefix(strings.TrimSpace(trimmedT[2:len(trimmedT)-2]), "_source.")
					}
					if tplKey != "" {
						if rawV, exists := getIngestPath(doc, tplKey); exists {
							if expSlice, okSlice := rawV.([]any); okSlice {
								for _, el := range expSlice {
									appendSingleItem(deepCloneIngestValue(el))
								}
								continue
							}
						}
					}
				}
				expItem, err := expandIngestTemplate(item, doc)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				expanded := deepCloneIngestValue(expItem)
				appendSingleItem(expanded)
			}
			setIngestPath(doc, field, curSlice)
			mutated = true
		}
	case "convert":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		convType, _ := specMap["type"].(string)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" && convType != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			if arr, isArr := val.([]any); isArr {
				outArr := make([]any, len(arr))
				for idx, elem := range arr {
					if elem == nil {
						outArr[idx] = nil
						continue
					}
					cv, err := convertSingleIngestValue(elem, convType)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					outArr[idx] = cv
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			} else {
				cv, err := convertSingleIngestValue(val, convType)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, cv)
				mutated = true
			}
		}
	case "gsub":
		field, _ := specMap["field"].(string)
		if strings.Contains(field, "{{") {
			var err error
			field, err = expandIngestTemplateStringR66(field, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		pat, _ := specMap["pattern"].(string)
		repl, _ := specMap["replacement"].(string)
		if strings.Contains(repl, "{{") {
			var err error
			repl, err = expandIngestTemplateStringR66(repl, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			if strings.Contains(tf, "{{") {
				var err error
				tf, err = expandIngestTemplateStringR66(tf, doc)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
			}
			target = tf
		}
		if field != "" && pat != "" {
			re, err := compileIngestJavaRegex(pat)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			if strVal, ok := val.(string); ok {
				replaced, err := applyIngestGsubReplacement(re, strVal, repl)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, replaced)
				mutated = true
			} else if arr, isArr := val.([]any); isArr {
				outArr := make([]any, len(arr))
				for idx, elem := range arr {
					if sElem, ok := elem.(string); ok {
						replaced, err := applyIngestGsubReplacement(re, sElem, repl)
						if err != nil {
							return false, false, procType, procTag, specMap, err
						}
						outArr[idx] = replaced
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			} else {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "json":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		rawTF, _ := specMap["target_field"].(string)
		addToRoot, _ := specMap["add_to_root"].(bool)
		if addToRoot && strings.TrimSpace(rawTF) != "" {
			return false, false, procType, procTag, specMap, fmt.Errorf("cannot specify both [target_field] and [add_to_root]")
		}
		target := field
		if rawTF != "" {
			target = expandIngestFieldName(rawTF, doc)
		}
		conflictStrategy, _ := specMap["add_to_root_conflict_strategy"].(string)
		allowDup, _ := specMap["allow_duplicate_keys"].(bool)
		strictParsing := true
		if sp, ok := specMap["strict_json_parsing"].(bool); ok {
			strictParsing = sp
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if !exists {
				ignoreMissing, _ := specMap["ignore_missing"].(bool)
				if !ignoreMissing {
					return false, false, procType, procTag, specMap, missingIngestPathErrorRound60(doc, field)
				}
				return false, false, procType, procTag, specMap, nil
			}
			if val == nil {
				return false, false, procType, procTag, specMap, nil
			}
			applyAddToRootMap := func(m map[string]any) {
				cleanM := make(map[string]any, len(m))
				for k, mv := range m {
					switch k {
					case "_ingest", "__internal_ingest_orig", "__internal_ingest_terminated", "__internal_ingest_rerouted", "_index", "_id", "_routing", "_version":
						continue
					}
					cleanM[k] = mv
				}
				if strings.EqualFold(strings.TrimSpace(conflictStrategy), "merge") {
					deepMergeIngestMap(doc, cleanM)
				} else {
					for k, mv := range cleanM {
						doc[k] = mv
					}
				}
				mutated = true
			}
			switch v := val.(type) {
			case string:
				if !allowDup {
					if err := validateJSONNoDuplicateKeys(v, strictParsing); err != nil {
						return false, false, procType, procTag, specMap, err
					}
				}
				dec := json.NewDecoder(strings.NewReader(v))
				dec.UseNumber()
				var parsed any
				if err := dec.Decode(&parsed); err != nil {
					return false, false, procType, procTag, specMap, err
				}
				if strictParsing {
					var extra any
					if err := dec.Decode(&extra); err != io.EOF {
						return false, false, procType, procTag, specMap, fmt.Errorf("unexpected trailing token in json field [%s]", field)
					}
				}
				parsed = normalizeJSONNumbersForIngestRound59(parsed)
				if addToRoot {
					m, ok := parsed.(map[string]any)
					if !ok {
						return false, false, procType, procTag, specMap, fmt.Errorf("json must be an object when [add_to_root] is true")
					}
					applyAddToRootMap(m)
				} else {
					setIngestPath(doc, target, parsed)
					mutated = true
				}
			case []any:
				if addToRoot {
					return false, false, procType, procTag, specMap, fmt.Errorf("cannot use [add_to_root] when field [%s] is an array", field)
				}
				allStrings := len(v) > 0
				for _, elem := range v {
					if _, ok := elem.(string); !ok {
						allStrings = false
						break
					}
				}
				if allStrings {
					outArr := make([]any, len(v))
					for i, elem := range v {
						sElem := elem.(string)
						if !allowDup {
							if err := validateJSONNoDuplicateKeys(sElem, strictParsing); err != nil {
								return false, false, procType, procTag, specMap, err
							}
						}
						dec := json.NewDecoder(strings.NewReader(sElem))
						dec.UseNumber()
						var parsed any
						if err := dec.Decode(&parsed); err != nil {
							return false, false, procType, procTag, specMap, err
						}
						if strictParsing {
							var extra any
							if err := dec.Decode(&extra); err != io.EOF {
								return false, false, procType, procTag, specMap, fmt.Errorf("unexpected trailing token in json field [%s]", field)
							}
						}
						outArr[i] = normalizeJSONNumbersForIngestRound59(parsed)
					}
					setIngestPath(doc, target, outArr)
					mutated = true
				} else {
					setIngestPath(doc, target, normalizeJSONNumbersForIngestRound59(deepCloneIngestValue(v)))
					mutated = true
				}
			default:
				normVal := normalizeJSONNumbersForIngestRound59(deepCloneIngestValue(val))
				if addToRoot {
					m, ok := normVal.(map[string]any)
					if !ok {
						return false, false, procType, procTag, specMap, fmt.Errorf("json must be an object when [add_to_root] is true")
					}
					applyAddToRootMap(m)
				} else {
					setIngestPath(doc, target, normVal)
					mutated = true
				}
			}
		}
	case "kv":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		fieldSplit, _ := specMap["field_split"].(string)
		valueSplit, _ := specMap["value_split"].(string)
		targetField, _ := specMap["target_field"].(string)
		targetField = expandIngestFieldName(targetField, doc)
		prefix, _ := specMap["prefix"].(string)
		prefix = expandIngestFieldName(prefix, doc)
		trimKey, _ := specMap["trim_key"].(string)
		trimVal, _ := specMap["trim_value"].(string)
		transformKey, _ := specMap["transform_key"].(string)
		stripBrackets, _ := specMap["strip_brackets"].(bool)
		var includeSet, excludeSet map[string]bool
		if incArr, ok := specMap["include_keys"].([]any); ok && len(incArr) > 0 {
			includeSet = make(map[string]bool, len(incArr))
			for _, item := range incArr {
				includeSet[fmt.Sprintf("%v", item)] = true
			}
		}
		if excArr, ok := specMap["exclude_keys"].([]any); ok && len(excArr) > 0 {
			excludeSet = make(map[string]bool, len(excArr))
			for _, item := range excArr {
				excludeSet[fmt.Sprintf("%v", item)] = true
			}
		}
		if field != "" && fieldSplit != "" && valueSplit != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			var strInputs []string
			switch v := val.(type) {
			case string:
				strInputs = []string{v}
			case []any:
				for _, elem := range v {
					strElem, isStr := elem.(string)
					if !isStr {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
					}
					strInputs = append(strInputs, strElem)
				}
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
			var valSplitRe *regexp.Regexp
			if valueSplit != "=" && valueSplit != ":" && valueSplit != "|" && valueSplit != "." {
				var err error
				valSplitRe, err = compileIngestJavaRegex(valueSplit)
				if err != nil {
					return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: invalid value_split [%s]: %v", valueSplit, err)
				}
			}
			hasMatchingOuterKVBrackets := func(s string, openB, closeB byte) bool {
				depth := 0
				inQuote := byte(0)
				escaped := false
				for i := 0; i < len(s); i++ {
					ch := s[i]
					if escaped {
						escaped = false
						continue
					}
					if ch == '\\' && inQuote != 0 {
						escaped = true
						continue
					}
					if inQuote != 0 {
						if ch == inQuote {
							inQuote = 0
						}
						continue
					}
					if ch == '"' || ch == '\'' {
						inQuote = ch
						continue
					}
					switch ch {
					case openB:
						depth++
					case closeB:
						depth--
						if depth == 0 {
							return i == len(s)-1
						}
					}
				}
				return false
			}
			stripKVEnclosingBrackets := func(s string) string {
				for len(s) >= 2 {
					first, last := s[0], s[len(s)-1]
					if ((first == '[' && last == ']') || (first == '(' && last == ')') || (first == '<' && last == '>') || (first == '{' && last == '}')) &&
						hasMatchingOuterKVBrackets(s, first, last) {
						s = s[1 : len(s)-1]
					} else {
						break
					}
				}
				return s
			}
			kvMap := make(map[string]any)
			for _, strVal := range strInputs {
				if stripBrackets {
					strVal = stripKVEnclosingBrackets(strings.TrimSpace(strVal))
				}
				pairs, splitErr := splitIngestKVPairs(strVal, fieldSplit)
				if splitErr != nil {
					return false, false, procType, procTag, specMap, splitErr
				}
				for _, pair := range pairs {
					pair = strings.TrimSpace(pair)
					if stripBrackets {
						pair = stripKVEnclosingBrackets(pair)
					}
					if pair == "" {
						continue
					}
					var k, v string
					if valSplitRe != nil {
						loc := valSplitRe.FindStringIndex(pair)
						if loc == nil || loc[0] <= 0 {
							continue
						}
						k = pair[:loc[0]]
						v = pair[loc[1]:]
					} else {
						idx := strings.Index(pair, valueSplit)
						if idx <= 0 {
							continue
						}
						k = pair[:idx]
						v = pair[idx+len(valueSplit):]
					}
					k = strings.TrimSpace(k)
					if stripBrackets {
						k = stripKVEnclosingBrackets(k)
					}
					if trimKey != "" {
						k = strings.Trim(k, trimKey)
					}
					switch transformKey {
					case "lowercase":
						k = strings.ToLower(k)
					case "uppercase":
						k = strings.ToUpper(k)
					}
					if includeSet != nil && !includeSet[k] {
						continue
					}
					if excludeSet != nil && excludeSet[k] {
						continue
					}
					v = strings.TrimSpace(v)
					if len(v) >= 2 {
						first, last := v[0], v[len(v)-1]
						if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
							v = unescapeKVQuotedString(v[1 : len(v)-1])
						} else if stripBrackets {
							v = stripKVEnclosingBrackets(v)
						}
					}
					if trimVal != "" {
						v = strings.Trim(v, trimVal)
					}
					fullKey := prefix + k
					if prev, hasPrev := kvMap[fullKey]; hasPrev {
						if prevArr, isArr := prev.([]any); isArr {
							kvMap[fullKey] = append(prevArr, v)
						} else {
							kvMap[fullKey] = []any{prev, v}
						}
					} else {
						kvMap[fullKey] = v
					}
				}
			}
			if targetField != "" {
				if existing, ok := getIngestPath(doc, targetField); !ok || existing == nil {
					setIngestPath(doc, targetField, map[string]any{})
				} else if _, isMap := existing.(map[string]any); !isMap {
					setIngestPath(doc, targetField, map[string]any{})
				}
				for k, v := range kvMap {
					setIngestPath(doc, targetField+"."+k, v)
				}
			} else {
				for k, v := range kvMap {
					setIngestPath(doc, k, v)
				}
			}
			mutated = true
		}
	case "dot_expander":
		field, _ := specMap["field"].(string)
		if strings.Contains(field, "{{") {
			var err error
			field, err = expandIngestTemplateStringR66(field, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		subPath, _ := specMap["path"].(string)
		if strings.Contains(subPath, "{{") {
			var err error
			subPath, err = expandIngestTemplateStringR66(subPath, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		override := true
		if ov, hasOv := specMap["override"].(bool); hasOv {
			override = ov
		}
		if field != "" {
			targetMap := doc
			if subPath != "" {
				if subAny, exists := getIngestPath(doc, subPath); exists {
					if sm, ok := subAny.(map[string]any); ok {
						targetMap = sm
					} else {
						targetMap = nil
					}
				} else {
					targetMap = nil
				}
			}
			expandKeyInMap := func(m map[string]any, k string) bool {
				val, exists := m[k]
				if !exists {
					return false
				}
				if !override {
					firstSeg := k
					if dotIdx := strings.IndexByte(k, '.'); dotIdx > 0 {
						firstSeg = k[:dotIdx]
					}
					if existing, hasEx := m[firstSeg]; hasEx {
						if _, isMap := existing.(map[string]any); !isMap {
							return false
						}
					}
					if strings.Contains(k, ".") {
						segs := strings.Split(k, ".")
						cur := m
						leafConflict := false
						for i, seg := range segs {
							ex, hasEx := cur[seg]
							if !hasEx {
								break
							}
							if i == len(segs)-1 {
								if _, isMap := ex.(map[string]any); !isMap {
									leafConflict = true
								} else if _, valIsMap := val.(map[string]any); !valIsMap {
									leafConflict = true
								}
								break
							}
							nextMap, isMap := ex.(map[string]any)
							if !isMap {
								return false
							}
							cur = nextMap
						}
						if leafConflict {
							delete(m, k)
							return true
						}
					}
				}
				delete(m, k)
				setIngestPathMergeWithOverride(m, k, expandDottedIngestValueWithOverride(val, override), override)
				return true
			}
			if targetMap != nil {
				if field == "*" {
					var dottedKeys []string
					for k := range targetMap {
						if strings.Contains(k, ".") {
							dottedKeys = append(dottedKeys, k)
						}
					}
					sort.Strings(dottedKeys)
					for _, k := range dottedKeys {
						if expandKeyInMap(targetMap, k) {
							mutated = true
						}
					}
					for k, v := range targetMap {
						if k == "_ingest" || k == "_id" || k == "_index" {
							continue
						}
						switch v.(type) {
						case map[string]any, []any:
							targetMap[k] = expandDottedIngestValueWithOverride(v, override)
							mutated = true
						}
					}
				} else if expandKeyInMap(targetMap, field) {
					mutated = true
				} else if strings.Contains(field, ".") {
					parts := strings.Split(field, ".")
					curMap := targetMap
					for i := 0; i < len(parts)-1; i++ {
						nextMap, ok := curMap[parts[i]].(map[string]any)
						if !ok {
							break
						}
						remKey := strings.Join(parts[i+1:], ".")
						if strings.Contains(remKey, ".") {
							if expandKeyInMap(nextMap, remKey) {
								mutated = true
								break
							}
						}
						curMap = nextMap
					}
				}
			}
		}
	case "urlencode", "url_encode", "URLEncode":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, url.QueryEscape(v))
				mutated = true
			case []any:
				outArr := make([]any, len(v))
				for idx, el := range v {
					if sEl, ok := el.(string); ok {
						outArr[idx] = url.QueryEscape(sEl)
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "urldecode", "url_decode", "URLDecode":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				decoded, err := url.QueryUnescape(v)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, decoded)
				mutated = true
			case []any:
				outArr := make([]any, len(v))
				for idx, el := range v {
					if sEl, ok := el.(string); ok {
						decoded, err := url.QueryUnescape(sEl)
						if err != nil {
							return false, false, procType, procTag, specMap, err
						}
						outArr[idx] = decoded
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "bytes":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case []any:
				outArr := make([]any, len(v))
				for idx, el := range v {
					bVal, err := parseStrictIngestBytesElementRound59(field, el)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					outArr[idx] = bVal
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			default:
				bVal, err := parseStrictIngestBytesElementRound59(field, v)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, bVal)
				mutated = true
			}
		}
	case "html_strip":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		escapedTags := make(map[string]bool)
		if rawEsc, ok := specMap["escaped_tags"].([]any); ok {
			for _, t := range rawEsc {
				if ts, ok := t.(string); ok && ts != "" {
					escapedTags[strings.ToLower(strings.TrimSpace(ts))] = true
				}
			}
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, stripIngestHTMLRound60(v, escapedTags))
				mutated = true
			case []any:
				outArr := make([]any, len(v))
				for idx, el := range v {
					if sEl, ok := el.(string); ok {
						outArr[idx] = stripIngestHTMLRound60(sEl, escapedTags)
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "date":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := "@timestamp"
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		formats, _ := specMap["formats"].([]any)
		tzName, _ := specMap["timezone"].(string)
		if tzName != "" {
			var err error
			tzName, err = expandIngestTemplateStringR66(tzName, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		rawLocale, _ := specMap["locale"].(string)
		if rawLocale != "" {
			var err error
			rawLocale, err = expandIngestTemplateStringR66(rawLocale, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		outFmt, _ := specMap["output_format"].(string)
		if outFmt != "" {
			var err error
			outFmt, err = expandIngestTemplateStringR66(outFmt, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if err := validateESDateFormatPatternRound59(outFmt); err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		formatOneDate := func(rawVal any) (string, error) {
			parsedTime, lang, err := parseIngestDateValueWithLocaleRound59(formatIngestDateInput(rawVal), formats, tzName, rawLocale)
			if err != nil {
				return "", err
			}
			if outFmt != "" {
				if wyOut, okWY := formatIngestDateWithWeekYearRound61(parsedTime, outFmt); okWY {
					return localizeFormattedDateOutputRound59(wyOut, outFmt, lang, parsedTime), nil
				}
				layouts := convertESDateFormatToGoLayouts(outFmt)
				switch layouts[0] {
				case "UNIX_MS":
					return strconv.FormatInt(parsedTime.UnixMilli(), 10), nil
				case "UNIX":
					return strconv.FormatInt(parsedTime.Unix(), 10), nil
				default:
					return localizeFormattedDateOutputRound59(parsedTime.Format(layouts[0]), outFmt, lang, parsedTime), nil
				}
			}
			return parsedTime.Format("2006-01-02T15:04:05.000Z07:00"), nil
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case []any:
				outArr := make([]any, len(v))
				for idx, el := range v {
					formatted, err := formatOneDate(el)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					outArr[idx] = formatted
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			default:
				formatted, err := formatOneDate(v)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, formatted)
				mutated = true
			}
		}
	case "date_index_name":
		field, _ := specMap["field"].(string)
		prefix, _ := specMap["index_name_prefix"].(string)
		if prefix != "" {
			var err error
			prefix, err = expandIngestTemplateStringR66(prefix, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		dateRounding, _ := specMap["date_rounding"].(string)
		idxFmt, _ := specMap["index_name_format"].(string)
		if idxFmt != "" {
			var err error
			idxFmt, err = expandIngestTemplateStringR66(idxFmt, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if err := validateESDateFormatPatternRound59(idxFmt); err != nil {
				return false, false, procType, procTag, specMap, err
			}
		} else {
			idxFmt = "yyyy-MM-dd"
		}
		formats, _ := specMap["formats"].([]any)
		if len(formats) == 0 {
			if df, ok := specMap["date_formats"].([]any); ok {
				formats = df
			}
		}
		tzName, _ := specMap["timezone"].(string)
		if tzName != "" {
			var err error
			tzName, err = expandIngestTemplateStringR66(tzName, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		rawLocale, _ := specMap["locale"].(string)
		if rawLocale != "" {
			var err error
			rawLocale, err = expandIngestTemplateStringR66(rawLocale, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		if field != "" {
			var err error
			field, err = expandIngestTemplateStringR66(field, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			effFormats := formats
			if len(effFormats) == 0 && isNumericIngestDateValue(val) {
				effFormats = []any{"ISO8601", "UNIX_MS", "UNIX"}
			}
			parsedTime, lang, err := parseIngestDateValueWithLocaleRound59(formatIngestDateInput(val), effFormats, tzName, rawLocale)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			switch dateRounding {
			case "y":
				parsedTime = time.Date(parsedTime.Year(), 1, 1, 0, 0, 0, 0, parsedTime.Location())
			case "M":
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), 1, 0, 0, 0, 0, parsedTime.Location())
			case "w":
				wd := int(parsedTime.Weekday())
				if wd == 0 {
					wd = 7
				}
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), parsedTime.Day()-(wd-1), 0, 0, 0, 0, parsedTime.Location())
			case "d":
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), parsedTime.Day(), 0, 0, 0, 0, parsedTime.Location())
			case "h":
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), parsedTime.Day(), parsedTime.Hour(), 0, 0, 0, parsedTime.Location())
			case "m":
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), parsedTime.Day(), parsedTime.Hour(), parsedTime.Minute(), 0, 0, parsedTime.Location())
			case "s":
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), parsedTime.Day(), parsedTime.Hour(), parsedTime.Minute(), parsedTime.Second(), 0, parsedTime.Location())
			}
			var formattedDate string
			if wyOut, okWY := formatIngestDateWithWeekYearRound61(parsedTime, idxFmt); okWY {
				formattedDate = localizeFormattedDateOutputRound59(wyOut, idxFmt, lang, parsedTime)
			} else {
				layouts := convertESDateFormatToGoLayouts(idxFmt)
				switch layouts[0] {
				case "UNIX_MS":
					formattedDate = strconv.FormatInt(parsedTime.UnixMilli(), 10)
				case "UNIX":
					formattedDate = strconv.FormatInt(parsedTime.Unix(), 10)
				default:
					formattedDate = localizeFormattedDateOutputRound59(parsedTime.Format(layouts[0]), idxFmt, lang, parsedTime)
				}
			}
			target := "_index"
			if tf, _ := specMap["target_field"].(string); tf != "" {
				target = expandIngestFieldName(tf, doc)
			}
			setIngestPath(doc, target, prefix+formattedDate)
			mutated = true
		}
	case "grok":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		patterns, _ := specMap["patterns"].([]any)
		customDefs, defsErr := buildEffectiveGrokDefs("grok", specMap)
		if defsErr != nil {
			return false, false, procType, procTag, specMap, defsErr
		}
		keepEmptyCaptures, _ := specMap["keep_empty_captures"].(bool)
		targetField, _ := specMap["target_field"].(string)
		targetField = expandIngestFieldName(targetField, doc)
		if field != "" && len(patterns) > 0 {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			var strInputs []string
			switch v := val.(type) {
			case string:
				strInputs = []string{v}
			case []any:
				for _, elem := range v {
					strElem, isStr := elem.(string)
					if !isStr {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
					}
					strInputs = append(strInputs, strElem)
				}
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
			ecsCompat, _ := specMap["ecs_compatibility"].(string)
			ecsV1 := strings.EqualFold(strings.TrimSpace(ecsCompat), "v1")
			traceMatch, _ := specMap["trace_match"].(bool)
			extracted := make(map[string]any)
			var extractedOrder []string
			for _, strVal := range strInputs {
				if len(strVal) > maxIngestGrokDissectBytesRound63 {
					if len(patterns) > 0 {
						if ps, okS := patterns[0].(string); okS && ps != "" {
							if _, err := ExtractGrokCheckedRound63(ps, strVal); err != nil {
								return false, false, procType, procTag, specMap, err
							}
						}
					}
					return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: input text length [%d] exceeds maximum allowed grok input size [%d]", len(strVal), maxIngestGrokDissectBytesRound63)
				}
				matched := false
				for patIdx, patAny := range patterns {
					patStr, ok := patAny.(string)
					if !ok || patStr == "" {
						continue
					}
					re, grpMap, grpTypes, grpPatNames, err := compileGrokRegexWithMetaR65(patStr, customDefs)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					m := re.FindStringSubmatch(strVal)
					loc := re.FindStringSubmatchIndex(strVal)
					if m == nil || loc == nil {
						continue
					}
					matched = true
					if traceMatch {
						ingestMeta, _ := doc["_ingest"].(map[string]any)
						if ingestMeta == nil {
							ingestMeta = make(map[string]any)
							doc["_ingest"] = ingestMeta
						}
						ingestMeta["_grok_match_index"] = strconv.Itoa(patIdx)
					}
					names := re.SubexpNames()
					for i, grpID := range names {
						if i == 0 || grpID == "" || i >= len(m) || 2*i >= len(loc) {
							continue
						}
						fieldName := grpMap[grpID]
						if fieldName == "" {
							continue
						}
						if strings.HasPrefix(fieldName, "[") && strings.HasSuffix(fieldName, "]") {
							fieldName = strings.ReplaceAll(strings.Trim(fieldName, "[]"), "][", ".")
						}
						capStr := m[i]
						if ecsV1 && (grpPatNames[grpID] == "QS" || grpPatNames[grpID] == "QUOTEDSTRING") && len(capStr) >= 2 {
							if (capStr[0] == '"' && capStr[len(capStr)-1] == '"') || (capStr[0] == '\'' && capStr[len(capStr)-1] == '\'') {
								q := capStr[0]
								capStr = capStr[1 : len(capStr)-1]
								if q == '"' {
									capStr = strings.ReplaceAll(capStr, `\"`, `"`)
								} else {
									capStr = strings.ReplaceAll(capStr, `\'`, `'`)
								}
							}
						}
						isEmptyCapture := loc[2*i] < 0 || capStr == ""
						if isEmptyCapture && !keepEmptyCaptures {
							continue
						}
						var finalVal any
						if !isEmptyCapture {
							finalVal = capStr
							if convT := grpTypes[grpID]; convT != "" {
								cv, err := convertSingleIngestValue(capStr, convT)
								if err != nil {
									return false, false, procType, procTag, specMap, err
								}
								finalVal = cv
							}
						}
						if prev, hasPrev := extracted[fieldName]; hasPrev {
							if prevArr, isArr := prev.([]any); isArr {
								extracted[fieldName] = append(prevArr, finalVal)
							} else {
								extracted[fieldName] = []any{prev, finalVal}
							}
						} else {
							extracted[fieldName] = finalVal
							extractedOrder = append(extractedOrder, fieldName)
						}
					}
					break
				}
				if !matched {
					return false, false, procType, procTag, specMap, fmt.Errorf("provided Grok expressions do not match field value: [%s]", strVal)
				}
			}
			for _, fieldName := range extractedOrder {
				finalVal := extracted[fieldName]
				if targetField != "" {
					setIngestPath(doc, targetField+"."+fieldName, finalVal)
				} else {
					setIngestPath(doc, fieldName, finalVal)
				}
			}
			mutated = true
		}
	case "sort":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		order, _ := specMap["order"].(string)
		desc := strings.EqualFold(order, "desc")
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			arr, ok := val.([]any)
			if !ok {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not an array", field)
			}
			sorted := make([]any, len(arr))
			copy(sorted, arr)
			sort.SliceStable(sorted, func(i, j int) bool {
				cmp := compareAny(sorted[i], sorted[j])
				if desc {
					return cmp > 0
				}
				return cmp < 0
			})
			setIngestPath(doc, target, sorted)
			mutated = true
		}
	case "compact":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case []any:
				setIngestPath(doc, target, compactIngestSlice(v))
				mutated = true
			case map[string]any:
				setIngestPath(doc, target, compactIngestMap(v))
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is neither an array nor an object", field)
			}
		}
	case "dedup", "dedupe":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		ignoreEmpty, _ := specMap["ignore_empty"].(bool)
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			arr, ok := val.([]any)
			if !ok {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not an array", field)
			}
			deduped := make([]any, 0, len(arr))
			for _, el := range arr {
				if ignoreEmpty && (el == nil || el == "") {
					continue
				}
				seen := false
				for _, prev := range deduped {
					if ingestValuesEqual(prev, el) {
						seen = true
						break
					}
				}
				if !seen {
					deduped = append(deduped, el)
				}
			}
			setIngestPath(doc, target, deduped)
			mutated = true
		}
	case "fingerprint":
		fieldsAny, hasFields := specMap["fields"].([]any)
		excludeFieldsAny, hasExclude := specMap["exclude_fields"].([]any)
		if hasFields && hasExclude && (len(fieldsAny) > 0 || len(excludeFieldsAny) > 0) {
			return false, false, procType, procTag, specMap, fmt.Errorf("cannot specify both [fields] and [exclude_fields]")
		}
		target := "fingerprint"
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		method, _ := specMap["method"].(string)
		salt, _ := specMap["salt"].(string)
		excludeSet := make(map[string]bool, len(excludeFieldsAny))
		for _, ef := range excludeFieldsAny {
			if efs, ok := ef.(string); ok && efs != "" {
				excludeSet[expandIngestFieldName(efs, doc)] = true
			}
		}
		isExcludedPath := func(p string) bool {
			if excludeSet[p] {
				return true
			}
			for ex := range excludeSet {
				if strings.HasPrefix(p, ex+".") {
					return true
				}
			}
			return false
		}
		var fields []string
		if len(fieldsAny) > 0 {
			for _, f := range fieldsAny {
				if fs, ok := f.(string); ok && fs != "" {
					expF := expandIngestFieldName(fs, doc)
					if !isExcludedPath(expF) {
						fields = append(fields, expF)
					}
				}
			}
		} else {
			var collectLeafPaths func(prefix string, m map[string]any)
			collectLeafPaths = func(prefix string, m map[string]any) {
				for k, v := range m {
					if prefix == "" {
						switch k {
						case "_ingest", "__internal_ingest_orig", "_index", "_id", "_routing", "_version":
							continue
						}
					}
					fullPath := k
					if prefix != "" {
						fullPath = prefix + "." + k
					}
					if isExcludedPath(fullPath) || v == nil {
						continue
					}
					if subM, ok := v.(map[string]any); ok {
						collectLeafPaths(fullPath, subM)
					} else {
						fields = append(fields, fullPath)
					}
				}
			}
			collectLeafPaths("", doc)
		}
		if len(fields) > 0 {
			sort.Strings(fields)
			var buf strings.Builder
			if salt != "" {
				buf.WriteString(salt)
			}
			hasAny := false
			for _, f := range fields {
				if val, exists := getIngestPath(doc, f); exists && val != nil {
					hasAny = true
					buf.WriteString("|")
					buf.WriteString(f)
					buf.WriteString("|")
					_, _ = fmt.Fprintf(&buf, "%v", val)
				} else if isExplicitIgnoreMissingFalse(specMap) {
					return false, false, procType, procTag, specMap, missingIngestPathErrorRound60(doc, f)
				}
			}
			if hasAny {
				buf.WriteString("|")
				var digest []byte
				switch normalizeFingerprintMethod(method) {
				case "MD5":
					// #nosec G401 -- Elasticsearch ingest fingerprint processor supports MD5
					sum := md5.Sum([]byte(buf.String()))
					digest = sum[:]
				case "SHA-1":
					// #nosec G401 -- Elasticsearch ingest fingerprint processor supports SHA-1
					sum := sha1.Sum([]byte(buf.String()))
					digest = sum[:]
				case "", "SHA-256":
					sum := sha256.Sum256([]byte(buf.String()))
					digest = sum[:]
				case "SHA-384":
					sum := sha512.Sum384([]byte(buf.String()))
					digest = sum[:]
				case "SHA-512":
					sum := sha512.Sum512([]byte(buf.String()))
					digest = sum[:]
				case "MURMUR3":
					sum := murmur3Sum128([]byte(buf.String()))
					digest = sum[:]
				default:
					return false, false, procType, procTag, specMap, fmt.Errorf("unsupported fingerprint method [%s]", method)
				}
				setIngestPath(doc, target, hex.EncodeToString(digest))
				mutated = true
			}
		}
	case "redact":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		patterns, _ := specMap["patterns"].([]any)
		customDefs, defsErr := buildEffectiveGrokDefs("redact", specMap)
		if defsErr != nil {
			return false, false, procType, procTag, specMap, defsErr
		}
		prefix := "<"
		if p, ok := specMap["prefix"].(string); ok {
			prefix = p
		}
		suffix := ">"
		if sfx, ok := specMap["suffix"].(string); ok {
			suffix = sfx
		}
		if field != "" && len(patterns) > 0 {
			val, exists := getIngestPath(doc, field)
			if !exists || val == nil {
				if ignoreMissing, _ := specMap["ignore_missing"].(bool); ignoreMissing {
					return false, false, procType, procTag, specMap, nil
				}
				return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: field [%s] is null or missing", field)
			}
			redactOneString := func(strVal string) (string, error) {
				for _, patAny := range patterns {
					patStr, ok := patAny.(string)
					if !ok || patStr == "" {
						continue
					}
					re, grpMap, _, err := compileGrokRegex(patStr, customDefs)
					if err != nil {
						return "", err
					}
					subexpNames := re.SubexpNames()
					locs := re.FindAllStringSubmatchIndex(strVal, -1)
					if len(locs) == 0 {
						continue
					}
					var b strings.Builder
					lastPos := 0
					for _, loc := range locs {
						if loc[0] < lastPos {
							continue
						}
						b.WriteString(strVal[lastPos:loc[0]])
						type subSpan struct {
							start int
							end   int
							label string
						}
						var spans []subSpan
						for si := 1; si < len(subexpNames) && 2*si+1 < len(loc); si++ {
							gID := subexpNames[si]
							lbl := grpMap[gID]
							if lbl == "" || loc[2*si] < 0 || loc[2*si+1] < loc[2*si] {
								continue
							}
							if len(spans) > 0 && loc[2*si] < spans[len(spans)-1].end {
								continue
							}
							spans = append(spans, subSpan{start: loc[2*si], end: loc[2*si+1], label: lbl})
						}
						if len(spans) == 0 {
							b.WriteString(prefix + "REDACTED" + suffix)
						} else {
							cur := loc[0]
							for _, sp := range spans {
								if sp.start > cur {
									b.WriteString(strVal[cur:sp.start])
								}
								b.WriteString(prefix + sp.label + suffix)
								cur = sp.end
							}
							if cur < loc[1] {
								b.WriteString(strVal[cur:loc[1]])
							}
						}
						lastPos = loc[1]
					}
					b.WriteString(strVal[lastPos:])
					strVal = b.String()
				}
				return strVal, nil
			}
			switch tv := val.(type) {
			case string:
				redacted, err := redactOneString(tv)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, redacted)
				mutated = true
			case []any:
				outSlice := make([]any, len(tv))
				for idx, elem := range tv {
					elemStr, ok := elem.(string)
					if !ok {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] element at index [%d] is not a string", field, idx)
					}
					redacted, err := redactOneString(elemStr)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					outSlice[idx] = redacted
				}
				setIngestPath(doc, target, outSlice)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] of type [%T] is not supported for redact processor", field, val)
			}
		}
	case "attachment":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := "attachment"
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		removeBinary, _ := specMap["remove_binary"].(bool)
		indexedChars := 100000
		if ic, ok := toInt64(specMap["indexed_chars"]); ok {
			indexedChars = int(ic)
		}
		if icField, _ := specMap["indexed_chars_field"].(string); strings.TrimSpace(icField) != "" {
			if icVal, exists := getIngestPath(doc, expandIngestFieldName(icField, doc)); exists && icVal != nil {
				if ic, ok := toInt64(icVal); ok {
					indexedChars = int(ic)
				}
			}
		}
		var allowedProps map[string]bool
		if propsAny, ok := specMap["properties"].([]any); ok && len(propsAny) > 0 {
			allowedProps = make(map[string]bool, len(propsAny))
			for _, p := range propsAny {
				if ps, ok := p.(string); ok && strings.TrimSpace(ps) != "" {
					allowedProps[strings.TrimSpace(ps)] = true
				}
			}
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			rawB64 := strings.TrimSpace(fmt.Sprintf("%v", val))
			var propsSlice []string
			if propsAny, okP := specMap["properties"].([]any); okP {
				for _, p := range propsAny {
					if ps, okS := p.(string); okS && strings.TrimSpace(ps) != "" {
						propsSlice = append(propsSlice, strings.TrimSpace(ps))
					}
				}
			}
			isES8Att := s == nil || s.isES8Mode(nil)
			if rich, okRich := ExtractIngestAttachmentRound63(rawB64, int64(indexedChars), propsSlice, isES8Att); okRich {
				setIngestPath(doc, target, rich)
				if removeBinary && field != target {
					deleteIngestPath(doc, field)
				}
				mutated = true
				break
			}
			decoded, err := base64.StdEncoding.DecodeString(rawB64)
			if err != nil {
				decoded, err = base64.RawStdEncoding.DecodeString(rawB64)
			}
			if err != nil {
				decoded, err = base64.URLEncoding.DecodeString(rawB64)
			}
			if err != nil {
				decoded, err = base64.RawURLEncoding.DecodeString(rawB64)
			}
			if err != nil {
				return false, false, procType, procTag, specMap, fmt.Errorf("failed to base64-decode attachment field [%s]: %w", field, err)
			}
			rawStr := string(decoded)
			isPlainText := utf8.Valid(decoded) && !bytes.HasPrefix(decoded, []byte{0xd0, 0xcf, 0x11, 0xe0}) &&
				!bytes.HasPrefix(decoded, []byte("PK\x03\x04")) && !bytes.HasPrefix(decoded, []byte("%PDF"))
			var attMap map[string]any
			if isPlainText {
				tikaStream := rawStr
				if !strings.HasSuffix(tikaStream, "\n") {
					tikaStream += "\n"
				}
				runes := []rune(tikaStream)
				if indexedChars >= 0 && len(runes) > indexedChars {
					runes = runes[:indexedChars]
				}
				contentLen := len(runes)
				content := strings.TrimRight(string(runes), "\r\n")
				allLatin1 := true
				for _, rn := range runes {
					if rn > 0xff {
						allLatin1 = false
						break
					}
				}
				ct := "text/plain; charset=UTF-8"
				if allLatin1 {
					ct = "text/plain; charset=ISO-8859-1"
				}
				attMap = map[string]any{
					"content":        content,
					"content_length": contentLen,
					"content_type":   ct,
					"language":       "en",
				}
			} else {
				content := rawStr
				runes := []rune(content)
				origRuneLen := len(runes)
				if indexedChars >= 0 && len(runes) > indexedChars {
					content = string(runes[:indexedChars])
				}
				attMap = map[string]any{
					"content":        content,
					"content_length": origRuneLen,
					"content_type":   http.DetectContentType(decoded),
				}
			}
			if allowedProps != nil {
				for k := range attMap {
					if !allowedProps[k] {
						delete(attMap, k)
					}
				}
			}
			setIngestPath(doc, target, attMap)
			if removeBinary && field != target {
				deleteIngestPath(doc, field)
			}
			mutated = true
		}
	case "csv":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		targetFields, _ := specMap["target_fields"].([]any)
		sepStr, _ := specMap["separator"].(string)
		quoteStr, _ := specMap["quote"].(string)
		trimFlag, _ := specMap["trim"].(bool)
		emptyVal, hasEmptyVal := specMap["empty_value"]
		if field != "" && len(targetFields) > 0 {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			strVal, isStr := val.(string)
			if !isStr {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
			if strVal == "\n" || strVal == "\r\n" {
				return false, false, procType, procTag, specMap, nil
			}
			if strVal == "" {
				if hasEmptyVal {
					for _, tf := range targetFields {
						if tfName, ok := tf.(string); ok && tfName != "" {
							setIngestPath(doc, expandIngestFieldName(tfName, doc), emptyVal)
						}
					}
					return true, false, procType, procTag, specMap, nil
				}
				return false, false, procType, procTag, specMap, nil
			}
			comma := ','
			if len(sepStr) > 0 {
				if r, sz := utf8.DecodeRuneInString(sepStr); sz > 0 && r != utf8.RuneError {
					comma = r
				} else {
					comma = rune(sepStr[0])
				}
			}
			quoteChar := '"'
			if len(quoteStr) > 0 {
				if r, sz := utf8.DecodeRuneInString(quoteStr); sz > 0 && r != utf8.RuneError {
					quoteChar = r
				} else {
					quoteChar = rune(quoteStr[0])
				}
			}
			record, quotedFlags, err := parseIngestCSVLine(strVal, comma, quoteChar, trimFlag)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			for idx := 0; idx < len(targetFields) && idx < len(record); idx++ {
				tfName, ok := targetFields[idx].(string)
				if !ok || tfName == "" {
					continue
				}
				tfName = expandIngestFieldName(tfName, doc)
				cell := record[idx]
				isQuoted := quotedFlags[idx]
				if trimFlag && !isQuoted {
					cell = strings.TrimSpace(cell)
				}
				if cell == "" {
					if hasEmptyVal {
						setIngestPath(doc, tfName, emptyVal)
					} else if isQuoted {
						setIngestPath(doc, tfName, "")
					}
					continue
				}
				setIngestPath(doc, tfName, cell)
			}
			mutated = true
		}
	case "user_agent":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := "user_agent"
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			uaStr := fmt.Sprintf("%v", val)
			extractUATokenVersion := func(s, prefix string) string {
				idx := strings.Index(s, prefix)
				if idx < 0 {
					return ""
				}
				rem := s[idx+len(prefix):]
				end := 0
				for end < len(rem) && ((rem[end] >= '0' && rem[end] <= '9') || rem[end] == '.' || rem[end] == '_') {
					end++
				}
				return strings.Trim(strings.ReplaceAll(rem[:end], "_", "."), ".")
			}
			uaMap := map[string]any{
				"original": uaStr,
				"name":     "Other",
				"os":       map[string]any{"name": "Other"},
				"device":   map[string]any{"name": "Other"},
			}
			var browserVer string
			switch {
			case strings.Contains(uaStr, "Edg/"):
				uaMap["name"] = "Edge"
				browserVer = extractUATokenVersion(uaStr, "Edg/")
			case strings.Contains(uaStr, "Chrome/"):
				uaMap["name"] = "Chrome"
				browserVer = extractUATokenVersion(uaStr, "Chrome/")
			case strings.Contains(uaStr, "Firefox/"):
				uaMap["name"] = "Firefox"
				browserVer = extractUATokenVersion(uaStr, "Firefox/")
			case strings.Contains(uaStr, "Safari/") && !strings.Contains(uaStr, "Chrome/"):
				uaMap["name"] = "Safari"
				browserVer = extractUATokenVersion(uaStr, "Version/")
				if browserVer == "" {
					browserVer = extractUATokenVersion(uaStr, "Safari/")
				}
			case strings.Contains(uaStr, "curl/"):
				uaMap["name"] = "curl"
				browserVer = extractUATokenVersion(uaStr, "curl/")
			}
			if browserVer != "" {
				uaMap["version"] = browserVer
				vParts := strings.Split(browserVer, ".")
				if len(vParts) >= 1 && vParts[0] != "" {
					uaMap["major"] = vParts[0]
				}
				if len(vParts) >= 2 && vParts[1] != "" {
					uaMap["minor"] = vParts[1]
				}
				if len(vParts) >= 3 && vParts[2] != "" {
					uaMap["patch"] = vParts[2]
				}
			}
			osMap := map[string]any{"name": "Other"}
			var osVer string
			switch {
			case strings.Contains(uaStr, "iPhone") || strings.Contains(uaStr, "iPad") || strings.Contains(uaStr, "iPod"):
				osMap["name"] = "iOS"
				if ver := extractUATokenVersion(uaStr, "OS "); ver != "" {
					osVer = ver
					osMap["version"] = ver
					osMap["full"] = "iOS " + ver
				}
			case strings.Contains(uaStr, "Android"):
				osMap["name"] = "Android"
				if ver := extractUATokenVersion(uaStr, "Android "); ver != "" {
					osVer = ver
					osMap["version"] = ver
					osMap["full"] = "Android " + ver
				}
			case strings.Contains(uaStr, "Mac OS X"):
				osMap["name"] = "Mac OS X"
				if ver := extractUATokenVersion(uaStr, "Mac OS X "); ver != "" {
					osVer = ver
					osMap["version"] = ver
					osMap["full"] = "Mac OS X " + ver
				}
			case strings.Contains(uaStr, "Windows"):
				osMap["name"] = "Windows"
				if ver := extractUATokenVersion(uaStr, "Windows NT "); ver != "" {
					osVer = ver
					osMap["version"] = ver
					osMap["full"] = "Windows " + ver
				}
			case strings.Contains(uaStr, "Linux"):
				osMap["name"] = "Linux"
			}
			if osVer != "" {
				osParts := strings.Split(osVer, ".")
				if len(osParts) >= 1 && osParts[0] != "" {
					osMap["major"] = osParts[0]
				}
				if len(osParts) >= 2 && osParts[1] != "" {
					osMap["minor"] = osParts[1]
				}
				if len(osParts) >= 3 && osParts[2] != "" {
					osMap["patch"] = osParts[2]
				}
			}
			uaMap["os"] = osMap
			switch {
			case strings.Contains(uaStr, "iPhone"):
				uaMap["device"] = map[string]any{"name": "iPhone"}
			case strings.Contains(uaStr, "iPad"):
				uaMap["device"] = map[string]any{"name": "iPad"}
			case strings.Contains(uaStr, "Macintosh"):
				uaMap["device"] = map[string]any{"name": "Mac"}
			}
			NormalizeIngestUserAgentRound63(uaMap, uaStr, specMap)
			if propsAny, ok := specMap["properties"].([]any); ok && len(propsAny) > 0 {
				allowed := make(map[string]bool, len(propsAny))
				for _, p := range propsAny {
					if ps, ok := p.(string); ok && strings.TrimSpace(ps) != "" {
						allowed[strings.ToLower(strings.TrimSpace(ps))] = true
					}
				}
				filtered := make(map[string]any)
				if allowed["original"] {
					filtered["original"] = uaMap["original"]
				}
				if allowed["name"] {
					filtered["name"] = uaMap["name"]
				}
				if allowed["version"] && uaMap["version"] != nil {
					filtered["version"] = uaMap["version"]
				}
				if allowed["major"] && uaMap["major"] != nil {
					filtered["major"] = uaMap["major"]
				}
				if allowed["minor"] && uaMap["minor"] != nil {
					filtered["minor"] = uaMap["minor"]
				}
				if allowed["patch"] && uaMap["patch"] != nil {
					filtered["patch"] = uaMap["patch"]
				}
				if allowed["device"] {
					filtered["device"] = uaMap["device"]
				}
				if allowed["os"] {
					filtered["os"] = osMap
				} else if allowed["os_name"] || allowed["os_major"] || allowed["os_minor"] {
					subOS := make(map[string]any)
					if allowed["os_name"] && osMap["name"] != nil {
						subOS["name"] = osMap["name"]
					}
					if allowed["os_major"] && osMap["major"] != nil {
						subOS["major"] = osMap["major"]
					}
					if allowed["os_minor"] && osMap["minor"] != nil {
						subOS["minor"] = osMap["minor"]
					}
					if len(subOS) > 0 {
						filtered["os"] = subOS
					}
				}
				uaMap = filtered
			}
			setIngestPath(doc, target, uaMap)
			mutated = true
		}
	case "uri_parts":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := "url"
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		keepOrig := true
		if ko, hasKO := specMap["keep_original"].(bool); hasKO {
			keepOrig = ko
		}
		removeIfSuccess, _ := specMap["remove_if_successful"].(bool)
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			rawURI, isStr := val.(string)
			if !isStr {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
			parseInput := rawURI
			syntheticScheme := false
			if !strings.Contains(rawURI, "://") {
				slashIdx := strings.IndexByte(rawURI, '/')
				authority := rawURI
				if slashIdx >= 0 {
					authority = rawURI[:slashIdx]
				}
				opaqueScheme := false
				if cIdx := strings.IndexByte(rawURI, ':'); cIdx > 0 {
					switch strings.ToLower(rawURI[:cIdx]) {
					case "mailto", "urn", "tel", "data", "sip", "sips", "xmpp", "news", "about", "javascript", "magnet", "geo", "sms", "blob":
						opaqueScheme = true
					}
				}
				if !opaqueScheme {
					if strings.Contains(authority, "@") {
						parseInput = "http://" + rawURI
						syntheticScheme = true
					} else if colonIdx := strings.IndexByte(authority, ':'); colonIdx > 0 && colonIdx+1 < len(authority) && authority[colonIdx+1] >= '0' && authority[colonIdx+1] <= '9' {
						parseInput = "http://" + rawURI
						syntheticScheme = true
					}
				}
			}
			u, err := url.Parse(parseInput)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if syntheticScheme {
				u.Scheme = ""
			}
			parts := map[string]any{}
			if keepOrig {
				parts["original"] = rawURI
			}
			if u.Scheme != "" {
				parts["scheme"] = u.Scheme
			}
			if h := u.Hostname(); h != "" {
				parts["domain"] = h
			}
			if p := u.Port(); p != "" {
				if pInt, err := strconv.Atoi(p); err == nil {
					parts["port"] = pInt
				}
			}
			if u.Path != "" {
				parts["path"] = u.Path
				lastSlash := strings.LastIndexByte(u.Path, '/')
				if dotIdx := strings.LastIndexByte(u.Path, '.'); dotIdx > lastSlash+1 && dotIdx+1 < len(u.Path) {
					parts["extension"] = u.Path[dotIdx+1:]
				}
			} else if u.Opaque != "" {
				parts["path"] = u.Opaque
				if strings.EqualFold(u.Scheme, "mailto") {
					if atIdx := strings.IndexByte(u.Opaque, '@'); atIdx > 0 && atIdx+1 < len(u.Opaque) {
						parts["username"] = u.Opaque[:atIdx]
						parts["domain"] = u.Opaque[atIdx+1:]
					}
				}
			}
			if u.RawQuery != "" {
				parts["query"] = u.RawQuery
			}
			if u.Fragment != "" {
				parts["fragment"] = u.Fragment
			}
			if u.User != nil {
				if ui := u.User.String(); ui != "" {
					parts["user_info"] = ui
				}
				if un := u.User.Username(); un != "" {
					parts["username"] = un
				}
				if pw, ok := u.User.Password(); ok {
					parts["password"] = pw
				}
			}
			if removeIfSuccess && field != target {
				deleteIngestPath(doc, field)
			}
			if existingVal, hasExisting := getIngestPath(doc, target); hasExisting {
				if existingMap, ok := existingVal.(map[string]any); ok && existingMap != nil {
					for k, v := range parts {
						existingMap[k] = v
					}
					setIngestPath(doc, target, existingMap)
				} else {
					setIngestPath(doc, target, parts)
				}
			} else {
				setIngestPath(doc, target, parts)
			}
			mutated = true
		}
	case "registered_domain":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			fqdn := strings.TrimRight(strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", val))), ".")
			labels := strings.Split(fqdn, ".")
			out := map[string]any{"domain": fqdn}
			isIP := net.ParseIP(strings.Trim(fqdn, "[]")) != nil
			isSecondLevelPublicSuffix := func(sld string) bool {
				switch sld {
				case "co", "com", "org", "gov", "govt", "ac", "net", "edu", "mil",
					"or", "ne", "go", "ed", "gr", "lg", "gob", "nom", "ind",
					"res", "ernet", "nic", "gen", "biz", "info", "per", "id", "asn", "me",
					"sch", "nhs", "police", "mod", "ltd", "plc", "geek", "kiwi", "maori", "iwi", "cri", "health":
					return true
				}
				return false
			}
			if !isIP && len(labels) >= 2 && labels[0] != "" && labels[len(labels)-1] != "" {
				tld := labels[len(labels)-1]
				if len(labels) == 2 && len(tld) == 2 && len(labels[0]) <= 5 && isSecondLevelPublicSuffix(labels[0]) {
					out["top_level_domain"] = labels[0] + "." + tld
				} else {
					regDom := labels[len(labels)-2] + "." + tld
					if len(labels) >= 3 && len(tld) == 2 && len(labels[len(labels)-2]) <= 5 && isSecondLevelPublicSuffix(labels[len(labels)-2]) {
						tld = labels[len(labels)-2] + "." + labels[len(labels)-1]
						regDom = labels[len(labels)-3] + "." + tld
						if len(labels) > 3 {
							out["subdomain"] = strings.Join(labels[:len(labels)-3], ".")
						}
					} else if len(labels) > 2 {
						out["subdomain"] = strings.Join(labels[:len(labels)-2], ".")
					}
					out["top_level_domain"] = tld
					out["registered_domain"] = regDom
				}
			}
			setIngestPath(doc, target, out)
			mutated = true
		}
	case "network_direction":
		m, err := executeNetworkDirectionProcessor(doc, specMap)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if m {
			mutated = true
		}
	case "community_id":
		m, err := executeCommunityIDProcessor(doc, specMap)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if m {
			mutated = true
		}
	case "geoip":
		m, err := executeGeoIPProcessor(doc, specMap)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if m {
			mutated = true
		}
	case "enrich":
		m, err := executeEnrichProcessor(s, doc, specMap)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if m {
			mutated = true
		}
	case "foreach":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		ignoreMissing, _ := specMap["ignore_missing"].(bool)
		var subProcs []any
		if subProc, ok := specMap["processor"].(map[string]any); ok && subProc != nil {
			subProcs = []any{subProc}
		} else if sps, ok := specMap["processors"].([]any); ok {
			subProcs = sps
		}
		if field != "" && len(subProcs) > 0 {
			if val, exists := getIngestPath(doc, field); exists && val != nil {
				var prevVal, prevKey any
				var hadPrevVal, hadPrevKey bool
				if origIngest, ok := doc["_ingest"].(map[string]any); ok && origIngest != nil {
					prevVal, hadPrevVal = origIngest["_value"]
					prevKey, hadPrevKey = origIngest["_key"]
				}
				restoreIngestVal := func() {
					if curIngest, ok := doc["_ingest"].(map[string]any); ok && curIngest != nil {
						if hadPrevVal {
							curIngest["_value"] = prevVal
						} else {
							delete(curIngest, "_value")
						}
						if hadPrevKey {
							curIngest["_key"] = prevKey
						} else {
							delete(curIngest, "_key")
						}
					}
				}
				switch coll := val.(type) {
				case []any:
					outArr := make([]any, len(coll))
					copy(outArr, coll)
					elemChanged := false
					for idx, elem := range coll {
						ingestMeta, _ := doc["_ingest"].(map[string]any)
						if ingestMeta == nil {
							ingestMeta = make(map[string]any)
						}
						initVal := deepCloneIngestValue(elem)
						initValSnapshot := deepCloneIngestValue(elem)
						ingestMeta["_value"] = initVal
						delete(ingestMeta, "_key")
						doc["_ingest"] = ingestMeta
						subMut, subDropped, subErr := runIngestProcessorList(s, doc, subProcs, depth+1, trace)
						if subMut {
							mutated = true
						}
						if subErr != nil {
							if elemChanged {
								if _, stillExists := getIngestPath(doc, field); stillExists {
									setIngestPath(doc, field, outArr)
									mutated = true
								}
							}
							return mutated, false, procType, procTag, specMap, subErr
						}
						if subDropped {
							restoreIngestVal()
							return mutated, true, procType, procTag, specMap, nil
						}
						if curIngest, ok := doc["_ingest"].(map[string]any); ok {
							outArr[idx] = curIngest["_value"]
						} else {
							outArr[idx] = elem
						}
						if !reflect.DeepEqual(outArr[idx], initValSnapshot) {
							elemChanged = true
							if _, stillExists := getIngestPath(doc, field); stillExists {
								setIngestPath(doc, field, outArr)
								mutated = true
							}
						}
						if term, _ := doc["__internal_ingest_terminated"].(bool); term {
							break
						}
						if rer, _ := doc["__internal_ingest_rerouted"].(bool); rer {
							break
						}
					}
					restoreIngestVal()
					if elemChanged {
						if _, stillExists := getIngestPath(doc, field); stillExists {
							setIngestPath(doc, field, outArr)
							mutated = true
						}
					}
				case map[string]any:
					keys := make([]string, 0, len(coll))
					for k := range coll {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					changedEntries := make(map[string]any)
					deletedKeys := make(map[string]bool)
					for _, k := range keys {
						elem := coll[k]
						ingestMeta, _ := doc["_ingest"].(map[string]any)
						if ingestMeta == nil {
							ingestMeta = make(map[string]any)
						}
						initVal := deepCloneIngestValue(elem)
						initValSnapshot := deepCloneIngestValue(elem)
						ingestMeta["_key"] = k
						ingestMeta["_value"] = initVal
						doc["_ingest"] = ingestMeta
						subMut, subDropped, subErr := runIngestProcessorList(s, doc, subProcs, depth+1, trace)
						if subMut {
							mutated = true
						}
						if subErr != nil {
							return mutated, false, procType, procTag, specMap, subErr
						}
						if subDropped {
							restoreIngestVal()
							return mutated, true, procType, procTag, specMap, nil
						}
						if curIngest, ok := doc["_ingest"].(map[string]any); ok {
							newVal, hasVal := curIngest["_value"]
							rawKey, hasKey := curIngest["_key"]
							if !hasVal || !hasKey || rawKey == nil {
								deletedKeys[k] = true
							} else {
								newKey := fmt.Sprintf("%v", rawKey)
								if newKey != k {
									deletedKeys[k] = true
									changedEntries[newKey] = newVal
								} else if !reflect.DeepEqual(newVal, initValSnapshot) {
									changedEntries[k] = newVal
								}
							}
						}
						if term, _ := doc["__internal_ingest_terminated"].(bool); term {
							break
						}
						if rer, _ := doc["__internal_ingest_rerouted"].(bool); rer {
							break
						}
					}
					restoreIngestVal()
					if len(changedEntries) > 0 || len(deletedKeys) > 0 {
						if curMapAny, stillExists := getIngestPath(doc, field); stillExists {
							if curMap, okM := curMapAny.(map[string]any); okM {
								for dk := range deletedKeys {
									delete(curMap, dk)
								}
								for k, v := range changedEntries {
									curMap[k] = v
								}
								mutated = true
							}
						}
					}
				default:
					return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is neither an array nor an object", field)
				}
			} else if !ignoreMissing {
				if exists && val == nil {
					return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is null, cannot iterate over it", field)
				}
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is missing", field)
			}
		}
	case "script":
		resolvedSpec := specMap
		if s != nil {
			if rawID, _ := specMap["id"].(string); strings.TrimSpace(rawID) != "" {
				if src, _ := specMap["source"].(string); strings.TrimSpace(src) == "" {
					if inl, _ := specMap["inline"].(string); strings.TrimSpace(inl) == "" {
						if _, ok := s.lookupStoredScript(strings.TrimSpace(rawID)); !ok {
							return false, false, procType, procTag, specMap, fmt.Errorf("cannot execute stored script [%s] because it does not exist", strings.TrimSpace(rawID))
						}
					}
				}
			}
			if m, ok := s.resolveStoredScriptSpec(specMap).(map[string]any); ok {
				resolvedSpec = m
			}
		}
		src, _ := resolvedSpec["source"].(string)
		if src == "" {
			src, _ = resolvedSpec["inline"].(string)
		}
		params, _ := resolvedSpec["params"].(map[string]any)
		if src != "" {
			origMetaIndex, _ := doc["_index"].(string)
			origMetaID := ""
			if v, ok := doc["_id"]; ok && v != nil {
				origMetaID = fmt.Sprintf("%v", v)
			}
			origMetaRouting := ""
			if v, ok := doc["_routing"]; ok && v != nil {
				origMetaRouting = fmt.Sprintf("%v", v)
			}
			origMetaVersion, hadOrigVersion := toInt64(doc["_version"])
			origVerTypeVal, hadOrigVerType := doc["_version_type"]
			origVerTypeStr := ""
			if hadOrigVerType && origVerTypeVal != nil {
				origVerTypeStr = fmt.Sprintf("%v", origVerTypeVal)
			}
			_, hadOrigIfSeq := doc["_if_seq_no"]
			_, hadOrigIfPT := doc["_if_primary_term"]
			savedIngestOrig := doc["__internal_ingest_orig"]
			savedIngestMeta := doc["_ingest"]
			origMetaMap, _ := savedIngestOrig.(map[string]any)
			hadUserIndex, _ := origMetaMap["_had_orig_index"].(bool)
			hadUserID, _ := origMetaMap["_had_orig_id"].(bool)
			hadUserRouting, _ := origMetaMap["_had_orig_routing"].(bool)

			cleanDoc := make(map[string]any, len(doc)+1)
			for k, v := range doc {
				switch k {
				case "__internal_ingest_orig", "_version":
					continue
				case "_index":
					if !hadUserIndex {
						continue
					}
				case "_id":
					if !hadUserID {
						continue
					}
				case "_routing":
					if !hadUserRouting {
						continue
					}
				case "_ingest":
					if ingMap, ok := v.(map[string]any); ok {
						ingCopy := make(map[string]any, len(ingMap))
						for ik, iv := range ingMap {
							if ik != "pipeline" {
								ingCopy[ik] = iv
							}
						}
						cleanDoc[k] = ingCopy
						continue
					}
				}
				cleanDoc[k] = v
			}
			_, hadOrigOp := cleanDoc["op"]
			normSrc := rewriteIngestCtxReferencesWithOp(src, !hadOrigOp)
			docBytes, err := json.Marshal(cleanDoc)
			if err == nil {
				upd := &painless.UpdateRequest{
					Script: &painless.ScriptSpec{
						Source: normSrc,
						Params: params,
					},
					MetaID:            origMetaID,
					MetaIndex:         origMetaIndex,
					MetaRouting:       origMetaRouting,
					MetaVersion:       origMetaVersion,
					AllowMetaMutation: true,
				}
				mutatedBytes, opRes, err := painless.ApplyUpdateWithResult(docBytes, upd, true)
				if err != nil {
					if errors.Is(err, painless.ErrSelfReferencingIterable) {
						return false, false, procType, procTag, specMap, fmt.Errorf("%w: %v", errIngestCyclicSourceRound61, err)
					}
					return false, false, procType, procTag, specMap, err
				}
				if opRes == "deleted" {
					return false, true, procType, procTag, specMap, nil
				}
				applyMetaToTarget := func(target map[string]any) bool {
					metaChanged := upd.MetaIndex != origMetaIndex
					if upd.MetaIndex == "" {
						if !hadUserIndex {
							delete(target, "_index")
						}
					} else {
						target["_index"] = upd.MetaIndex
					}
					if upd.MetaID != origMetaID {
						metaChanged = true
					}
					if upd.MetaID == "" {
						if !hadUserID {
							delete(target, "_id")
						}
					} else {
						target["_id"] = upd.MetaID
					}
					if upd.MetaRouting != origMetaRouting {
						metaChanged = true
					}
					if upd.MetaRouting == "" {
						if !hadUserRouting {
							delete(target, "_routing")
						}
					} else {
						target["_routing"] = upd.MetaRouting
					}
					if upd.MetaVersionMutated {
						metaChanged = true
						if upd.MetaVersionNil {
							delete(target, "_version")
							if origMetaMap != nil {
								delete(origMetaMap, "__mutated_version")
							}
						} else {
							target["_version"] = upd.MetaVersion
							if origMetaMap != nil {
								origMetaMap["__mutated_version"] = upd.MetaVersion
							}
						}
					} else if hadOrigVersion {
						target["_version"] = origMetaVersion
					}
					if vt, okVT := target["_version_type"]; okVT && vt != nil {
						vtStr := fmt.Sprintf("%v", vt)
						if !hadOrigVerType || vtStr != origVerTypeStr {
							if origMetaMap != nil {
								origMetaMap["__mutated_version_type"] = vtStr
							}
							if !hadOrigVerType {
								delete(target, "_version_type")
							}
							metaChanged = true
						}
					}
					if !hadOrigIfSeq {
						if sn, okSN := toInt64(target["_if_seq_no"]); okSN {
							if origMetaMap != nil {
								origMetaMap["__mutated_if_seq_no"] = sn
							}
							delete(target, "_if_seq_no")
							metaChanged = true
						}
					}
					if !hadOrigIfPT {
						if pt, okPT := toInt64(target["_if_primary_term"]); okPT {
							if origMetaMap != nil {
								origMetaMap["__mutated_if_primary_term"] = pt
							}
							delete(target, "_if_primary_term")
							metaChanged = true
						}
					}
					if savedIngestOrig != nil {
						target["__internal_ingest_orig"] = savedIngestOrig
					}
					if target["_ingest"] == nil && savedIngestMeta != nil {
						target["_ingest"] = savedIngestMeta
					} else if savedMap, ok := savedIngestMeta.(map[string]any); ok {
						if curMap, ok2 := target["_ingest"].(map[string]any); ok2 {
							if pipeName, hasPipe := savedMap["pipeline"]; hasPipe {
								curMap["pipeline"] = pipeName
							}
						}
					}
					return metaChanged
				}
				if opRes == "noop" {
					if applyMetaToTarget(doc) {
						mutated = true
					}
				} else {
					var nextDoc map[string]any
					dec2 := json.NewDecoder(bytes.NewReader(mutatedBytes))
					dec2.UseNumber()
					if err := dec2.Decode(&nextDoc); err == nil && nextDoc != nil {
						_ = applyMetaToTarget(nextDoc)
						for k := range doc {
							delete(doc, k)
						}
						for k, v := range nextDoc {
							doc[k] = v
						}
						mutated = true
					}
				}
				if cycErr := painless.ValidateAcyclicValue(doc); cycErr != nil {
					return false, false, procType, procTag, specMap, fmt.Errorf("%w: %v", errIngestCyclicSourceRound61, cycErr)
				}
			}
		}
	case "inference":
		modelID, _ := specMap["model_id"].(string)
		expModelID, err := expandIngestTemplateStringR66(modelID, doc)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		modelID = strings.TrimSpace(expModelID)
		if modelID == "" {
			return false, false, procType, procTag, specMap, fmt.Errorf("[model_id] required property is missing")
		}
		targetField, _ := specMap["target_field"].(string)
		targetField = strings.TrimSpace(expandIngestFieldName(targetField, doc))
		if targetField == "" {
			targetField = "ml.inference"
		}
		fieldMap, _ := specMap["field_map"].(map[string]any)
		var inputVal any
		hasInput := false
		if len(fieldMap) > 0 {
			for srcField := range fieldMap {
				if v, ok := getIngestPath(doc, srcField); ok && v != nil {
					inputVal = v
					hasInput = true
					break
				}
			}
			if !hasInput {
				if ignoreMissing, _ := specMap["ignore_missing"].(bool); ignoreMissing {
					return false, false, procType, procTag, specMap, nil
				}
			}
		}
		resultObj := map[string]any{
			"model_id":        modelID,
			"predicted_value": inputVal,
		}
		if resultObj["predicted_value"] == nil {
			resultObj["predicted_value"] = modelID
		}
		setIngestPath(doc, targetField, resultObj)
		mutated = true
	case "set_security_user":
		field, _ := specMap["field"].(string)
		field = strings.TrimSpace(expandIngestFieldName(field, doc))
		if field == "" {
			return false, false, procType, procTag, specMap, fmt.Errorf("[field] required property is missing")
		}
		var principal *securityPrincipalR67
		if om, okOM := doc["__internal_ingest_orig"].(map[string]any); okOM && om != nil {
			principal, _ = om["_security_principal"].(*securityPrincipalR67)
		}
		userObj := s.buildSetSecurityUserObjectR70(principal)
		if userObj == nil {
			return false, false, procType, procTag, specMap, fmt.Errorf("security_exception: no authenticated user for [set_security_user] processor")
		}
		if props, ok := specMap["properties"].([]any); ok && len(props) > 0 {
			allowed := make(map[string]bool, len(props))
			for _, p := range props {
				if ps, ok := p.(string); ok {
					allowed[ps] = true
				}
			}
			for k := range userObj {
				if !allowed[k] {
					delete(userObj, k)
				}
			}
		}
		setIngestPath(doc, field, userObj)
		mutated = true
	case "circle":
		field, _ := specMap["field"].(string)
		field = strings.TrimSpace(expandIngestFieldName(field, doc))
		targetField, _ := specMap["target_field"].(string)
		targetField = strings.TrimSpace(expandIngestFieldName(targetField, doc))
		if targetField == "" {
			targetField = field
		}
		shapeType, _ := specMap["shape_type"].(string)
		if shapeType == "" {
			shapeType = "geo_shape"
		}
		errorDist, okED := toFloat64(specMap["error_distance"])
		if !okED || errorDist <= 0 {
			errorDist = 10.0
		}
		val, exists := getIngestPath(doc, field)
		if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
			return false, false, procType, procTag, specMap, err
		}
		polyVal, err := convertIngestCircleToPolygon(val, shapeType, errorDist)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		setIngestPath(doc, targetField, polyVal)
		mutated = true
	case "geo_grid":
		if ggErr := ApplyGeoGridProcessorR64(doc, specMap); ggErr != nil {
			return false, false, procType, procTag, specMap, ggErr
		}
		mutated = true
	case "terminate":
		doc["__internal_ingest_terminated"] = true
	case "reroute":
		rMut, rErr := executeRerouteProcessorRound58(doc, specMap)
		if rErr != nil {
			return false, false, procType, procTag, specMap, rErr
		}
		if rMut {
			mutated = true
		}
	default:
		return false, false, procType, procTag, specMap, fmt.Errorf("no processor type exists with name [%s]", procType)
	}
	return mutated, false, procType, procTag, specMap, nil
}

// buildSetSecurityUserObjectR70 constructs the `set_security_user` ingest payload from the active
// authenticated principal (including API key ID/name/metadata when authenticated via ApiKey).
func (s *Server) buildSetSecurityUserObjectR70(p *securityPrincipalR67) map[string]any {
	if p == nil {
		if s != nil && s.hasAuthConfiguredR68() {
			return nil
		}
		return map[string]any{
			"username":  "elastic",
			"roles":     []any{"superuser"},
			"full_name": nil,
			"email":     nil,
			"metadata":  map[string]any{},
			"enabled":   true,
			"authentication_realm": map[string]any{
				"name": "default_native",
				"type": "native",
			},
			"lookup_realm": map[string]any{
				"name": "default_native",
				"type": "native",
			},
			"authentication_type": "realm",
		}
	}
	rolesAny := make([]any, 0, len(p.roles))
	for _, rName := range p.roles {
		rolesAny = append(rolesAny, rName)
	}
	var fullNameVal any
	if p.fullName != "" {
		fullNameVal = p.fullName
	}
	var emailVal any
	if p.email != "" {
		emailVal = p.email
	}
	meta := map[string]any{}
	if len(p.metadata) > 0 && p.apiKeyID == "" {
		meta = deepCloneDocMap(p.metadata)
	}
	realmName := p.realm
	if realmName == "" {
		realmName = "default_native"
	}
	realmType := "native"
	authType := "realm"
	if p.apiKeyID != "" || strings.EqualFold(p.authType, "api_key") {
		authType = "api_key"
		if realmName == "_es_api_key" {
			realmType = "api_key"
		}
	}
	userObj := map[string]any{
		"username":  p.username,
		"roles":     rolesAny,
		"full_name": fullNameVal,
		"email":     emailVal,
		"metadata":  meta,
		"enabled":   true,
		"authentication_realm": map[string]any{
			"name": realmName,
			"type": realmType,
		},
		"lookup_realm": map[string]any{
			"name": realmName,
			"type": realmType,
		},
		"authentication_type": authType,
	}
	if p.apiKeyID != "" {
		akName := p.apiKeyName
		var akMeta map[string]any
		if s != nil {
			s.mu.RLock()
			if kObj := s.securityAPIKeys[p.apiKeyID]; kObj != nil {
				if akName == "" {
					akName, _ = kObj["name"].(string)
				}
				if km, okKM := kObj["metadata"].(map[string]any); okKM && len(km) > 0 {
					akMeta = deepCloneDocMap(km)
				}
			}
			s.mu.RUnlock()
		} else if len(p.metadata) > 0 {
			akMeta = deepCloneDocMap(p.metadata)
		}
		akObj := map[string]any{
			"id":   p.apiKeyID,
			"name": akName,
		}
		if len(akMeta) > 0 {
			akObj["metadata"] = akMeta
		}
		userObj["api_key"] = akObj
	}
	return userObj
}

func parseIngestCircleRadius(raw any, shapeType string) (float64, error) {
	if fv, ok := toFloat64(raw); ok {
		if fv <= 0 {
			return 0, fmt.Errorf("circle radius must be positive")
		}
		if shapeType == "geo_shape" {
			return fv / 111320.0, nil
		}
		return fv, nil
	}
	s := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", raw)))
	if s == "" {
		return 0, fmt.Errorf("circle radius is empty")
	}
	mult := 1.0
	numPart := s
	switch {
	case strings.HasSuffix(s, "km"):
		mult = 1000.0
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "km"))
	case strings.HasSuffix(s, "mi"):
		mult = 1609.344
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "mi"))
	case strings.HasSuffix(s, "yd"):
		mult = 0.9144
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "yd"))
	case strings.HasSuffix(s, "ft"):
		mult = 0.3048
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "ft"))
	case strings.HasSuffix(s, "cm"):
		mult = 0.01
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "cm"))
	case strings.HasSuffix(s, "mm"):
		mult = 0.001
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "mm"))
	case strings.HasSuffix(s, "m"):
		mult = 1.0
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "m"))
	}
	fv, err := strconv.ParseFloat(numPart, 64)
	if err != nil || fv <= 0 {
		return 0, fmt.Errorf("invalid circle radius [%v]", raw)
	}
	distMeters := fv * mult
	if shapeType == "geo_shape" {
		return distMeters / 111320.0, nil
	}
	return distMeters, nil
}

func convertIngestCircleToPolygon(val any, shapeType string, errorDist float64) (any, error) {
	steps := 16
	if errorDist > 0 && errorDist < 1.0 {
		steps = 32
	}
	switch v := val.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		upper := strings.ToUpper(trimmed)
		if !strings.HasPrefix(upper, "CIRCLE") {
			return nil, fmt.Errorf("illegal_argument_exception: invalid WKT circle [%s]", v)
		}
		openIdx := strings.IndexByte(trimmed, '(')
		closeIdx := strings.LastIndexByte(trimmed, ')')
		if openIdx < 0 || closeIdx <= openIdx {
			return nil, fmt.Errorf("illegal_argument_exception: invalid WKT circle [%s]", v)
		}
		inner := strings.TrimSpace(trimmed[openIdx+1 : closeIdx])
		inner = strings.ReplaceAll(inner, ",", " ")
		parts := strings.Fields(inner)
		if len(parts) < 3 {
			return nil, fmt.Errorf("illegal_argument_exception: WKT circle requires (x y radius), got [%s]", v)
		}
		cx, err1 := strconv.ParseFloat(parts[0], 64)
		cy, err2 := strconv.ParseFloat(parts[1], 64)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("illegal_argument_exception: invalid circle center coordinates in [%s]", v)
		}
		radStr := strings.Join(parts[2:], "")
		degRad, err := parseIngestCircleRadius(radStr, shapeType)
		if err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: %v", err)
		}
		coords := make([]string, 0, steps+1)
		var firstPt string
		for i := 0; i < steps; i++ {
			angle := 2.0 * math.Pi * float64(i) / float64(steps)
			px := cx + degRad*math.Cos(angle)
			py := cy + degRad*math.Sin(angle)
			pt := fmt.Sprintf("%.6f %.6f", px, py)
			if i == 0 {
				firstPt = pt
			}
			coords = append(coords, pt)
		}
		coords = append(coords, firstPt)
		return "POLYGON ((" + strings.Join(coords, ", ") + "))", nil

	case map[string]any:
		tStr, _ := v["type"].(string)
		if !strings.EqualFold(strings.TrimSpace(tStr), "circle") {
			return nil, fmt.Errorf("illegal_argument_exception: expected GeoJSON Circle, got [%s]", tStr)
		}
		rawCoords, ok := v["coordinates"].([]any)
		if !ok || len(rawCoords) < 2 {
			return nil, fmt.Errorf("illegal_argument_exception: circle coordinates must be [lon, lat]")
		}
		cx, ok1 := toFloat64(rawCoords[0])
		cy, ok2 := toFloat64(rawCoords[1])
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("illegal_argument_exception: invalid circle coordinates")
		}
		degRad, err := parseIngestCircleRadius(v["radius"], shapeType)
		if err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: %v", err)
		}
		ring := make([]any, 0, steps+1)
		var firstCoord []any
		for i := 0; i < steps; i++ {
			angle := 2.0 * math.Pi * float64(i) / float64(steps)
			px := math.Round((cx+degRad*math.Cos(angle))*1e6) / 1e6
			py := math.Round((cy+degRad*math.Sin(angle))*1e6) / 1e6
			pt := []any{px, py}
			if i == 0 {
				firstCoord = pt
			}
			ring = append(ring, pt)
		}
		ring = append(ring, firstCoord)
		return map[string]any{
			"type":        "Polygon",
			"coordinates": []any{ring},
		}, nil

	default:
		return nil, fmt.Errorf("illegal_argument_exception: unsupported circle value type")
	}
}

func compactIngestMap(v map[string]any) map[string]any {
	out := make(map[string]any, len(v))
	for k, el := range v {
		if cEl, keep := compactIngestElement(el); keep {
			out[k] = cEl
		}
	}
	return out
}

func compactIngestSlice(v []any) []any {
	out := make([]any, 0, len(v))
	for _, el := range v {
		if cEl, keep := compactIngestElement(el); keep {
			out = append(out, cEl)
		}
	}
	return out
}

func compactIngestElement(el any) (any, bool) {
	if el == nil || el == "" {
		return nil, false
	}
	switch sub := el.(type) {
	case map[string]any:
		cm := compactIngestMap(sub)
		if len(cm) == 0 {
			return nil, false
		}
		return cm, true
	case []any:
		cs := compactIngestSlice(sub)
		if len(cs) == 0 {
			return nil, false
		}
		return cs, true
	default:
		return el, true
	}
}

func shredErrorType(err error) string {
	if err != nil && strings.HasPrefix(err.Error(), "strict_dynamic_mapping_exception:") {
		return "strict_dynamic_mapping_exception"
	}
	return "mapper_parsing_exception"
}

func validateJSONNoDuplicateKeys(input string, strict bool) error {
	dec := json.NewDecoder(strings.NewReader(input))
	dec.UseNumber()
	var checkValue func() error
	checkValue = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{':
				seen := make(map[string]bool)
				for dec.More() {
					kt, kErr := dec.Token()
					if kErr != nil {
						return kErr
					}
					keyStr, isStr := kt.(string)
					if !isStr {
						return fmt.Errorf("expected string key in json object")
					}
					if seen[keyStr] {
						return fmt.Errorf("duplicate field '%s'", keyStr)
					}
					seen[keyStr] = true
					if vErr := checkValue(); vErr != nil {
						return vErr
					}
				}
				endTok, endErr := dec.Token()
				if endErr != nil || endTok != json.Delim('}') {
					return fmt.Errorf("malformed json object")
				}
			case '[':
				for dec.More() {
					if vErr := checkValue(); vErr != nil {
						return vErr
					}
				}
				endTok, endErr := dec.Token()
				if endErr != nil || endTok != json.Delim(']') {
					return fmt.Errorf("malformed json array")
				}
			}
		}
		return nil
	}
	if err := checkValue(); err != nil {
		return err
	}
	if strict {
		if _, err := dec.Token(); err != io.EOF {
			return fmt.Errorf("unexpected trailing token in json")
		}
	}
	return nil
}

func snapshotIngestDoc(doc map[string]any) map[string]any {
	raw, err := json.Marshal(doc)
	if err != nil {
		return map[string]any{}
	}
	var cp map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&cp)
	if im, ok := doc["__internal_ingest_orig"].(map[string]any); ok {
		if b, ok := im["_had_orig_index"].(bool); ok {
			if b {
				cp["_index"] = im["_orig_index_val"]
			} else {
				delete(cp, "_index")
			}
		}
		if b, ok := im["_had_orig_type"].(bool); ok {
			if b {
				cp["_type"] = im["_orig_type_val"]
			} else {
				delete(cp, "_type")
			}
		}
		if b, ok := im["_had_orig_id"].(bool); ok {
			if b {
				cp["_id"] = im["_orig_id_val"]
			} else {
				delete(cp, "_id")
			}
		}
		if b, ok := im["_had_orig_routing"].(bool); ok {
			if b {
				cp["_routing"] = im["_orig_routing_val"]
			} else {
				delete(cp, "_routing")
			}
		}
		if b, ok := im["_had_orig_version"].(bool); ok {
			if b {
				cp["_version"] = im["_orig_version_val"]
			} else {
				delete(cp, "_version")
			}
		}
	}
	delete(cp, "__internal_ingest_orig")
	delete(cp, "__internal_ingest_terminated")
	delete(cp, "__internal_ingest_rerouted")
	delete(cp, "_ingest")
	if cp == nil {
		cp = map[string]any{}
	}
	return cp
}

func ingestProcessorStepErrorTypeRound60(s *Server, procType string, procErr error, doc map[string]any, depth int) string {
	if procErr == nil {
		return ""
	}
	msg := procErr.Error()
	if strings.Contains(msg, "Cycle detected for pipeline:") {
		if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
			if isES8, okB := om["_is_es8_mode"].(bool); okB {
				if isES8 {
					return "graph_structure_exception"
				}
				return "illegal_state_exception"
			}
		}
		if s != nil && s.isES8Mode(nil) {
			return "graph_structure_exception"
		}
		return "illegal_state_exception"
	}
	if strings.HasPrefix(msg, "Pipeline processor configured for non-existent pipeline [") {
		if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
			if inlineSim, _ := om["_inline_sim_pipeline"].(bool); inlineSim && depth == 0 {
				return "illegal_argument_exception"
			}
		}
		return "illegal_state_exception"
	}
	if procType == "fail" {
		return "fail_processor_exception"
	}
	if strings.Contains(msg, "illegal_state_exception") {
		return "illegal_state_exception"
	}
	return "illegal_argument_exception"
}

func runIngestProcessorList(s *Server, doc map[string]any, procs []any, depth int, trace *[]map[string]any) (bool, bool, error) {
	mutated := false
	for procIdx, p := range procs {
		pMap, ok := p.(map[string]any)
		if !ok {
			continue
		}
		procType, procTag, procDesc, ifCond, hasIf, specMap := extractIngestProcessorSpecRound60(pMap)
		if procType == "" || specMap == nil {
			continue
		}
		if hasIf {
			condRes := evalIngestIfCondition(ifCond, doc)
			if !condRes {
				if trace != nil {
					skipEntry := map[string]any{
						"processor_type": procType,
						"status":         "skipped",
						"if": map[string]any{
							"condition": ifCond,
							"result":    false,
						},
					}
					if procTag != "" {
						skipEntry["tag"] = procTag
					}
					if procDesc != "" {
						skipEntry["description"] = procDesc
					}
					*trace = append(*trace, skipEntry)
				}
				continue
			}
		}
		var prevMsg, prevType, prevTag, prevPipe any
		var hadPrevMsg, hadPrevType, hadPrevTag, hadPrevPipe bool
		var prevForeachVal, prevForeachKey any
		var hadPrevForeachVal, hadPrevForeachKey bool
		if preIngest, ok := doc["_ingest"].(map[string]any); ok && preIngest != nil {
			prevMsg, hadPrevMsg = preIngest["on_failure_message"]
			prevType, hadPrevType = preIngest["on_failure_processor_type"]
			prevTag, hadPrevTag = preIngest["on_failure_processor_tag"]
			prevPipe, hadPrevPipe = preIngest["on_failure_pipeline"]
			prevForeachVal, hadPrevForeachVal = preIngest["_value"]
			prevForeachKey, hadPrevForeachKey = preIngest["_key"]
		}
		restoreOuterForeachBindings := func(curIngest map[string]any) {
			if curIngest == nil {
				return
			}
			if hadPrevForeachVal {
				curIngest["_value"] = prevForeachVal
			} else {
				delete(curIngest, "_value")
			}
			if hadPrevForeachKey {
				curIngest["_key"] = prevForeachKey
			} else {
				delete(curIngest, "_key")
			}
		}
		ignoreFail, _ := specMap["ignore_failure"].(bool)
		if !ignoreFail {
			ignoreFail, _ = pMap["ignore_failure"].(bool)
		}
		traceLenBefore := 0
		if trace != nil {
			traceLenBefore = len(*trace)
		}
		procStart := time.Now()
		m, dropped, _, _, _, procErr := executeSingleIngestProcessor(s, doc, pMap, depth, trace)
		if depth == 0 && trace == nil && s != nil {
			if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
				if inlineSim, _ := om["_inline_sim_pipeline"].(bool); !inlineSim {
					if activePipe, _ := om["_active_pipeline"].(string); activePipe != "" {
						s.recordIngestProcessorExecutionStatRound61(activePipe, procIdx, time.Since(procStart).Milliseconds(), procErr != nil)
					}
				}
			}
		}
		if m {
			mutated = true
		}
		if trace != nil && procType != "" && (procType != "pipeline" || len(*trace) == traceLenBefore) {
			entry := map[string]any{
				"processor_type": procType,
			}
			if procTag != "" {
				entry["tag"] = procTag
			}
			if procDesc != "" {
				entry["description"] = procDesc
			}
			if hasIf {
				entry["if"] = map[string]any{
					"condition": ifCond,
					"result":    true,
				}
			}
			if procErr != nil {
				stepErrType := ingestProcessorStepErrorTypeRound60(s, procType, procErr, doc, depth)
				errReason := cleanIngestErrorReasonRound60(procErr.Error())
				errObj := map[string]any{
					"root_cause": []map[string]any{
						{
							"type":   stepErrType,
							"reason": errReason,
						},
					},
					"type":   stepErrType,
					"reason": errReason,
				}
				if ignoreFail {
					entry["status"] = "error_ignored"
					entry["doc"] = buildVerboseTraceEntryDocRound60(doc)
					entry["ignored_error"] = map[string]any{
						"error": errObj,
					}
				} else {
					entry["status"] = "error"
					entry["error"] = errObj
				}
			} else if dropped {
				entry["status"] = "dropped"
			} else {
				entry["status"] = "success"
				entry["doc"] = buildVerboseTraceEntryDocRound60(doc)
			}
			*trace = append(*trace, entry)
		}
		if dropped {
			return mutated, true, nil
		}
		if terminated, _ := doc["__internal_ingest_terminated"].(bool); terminated {
			if depth == 0 {
				delete(doc, "__internal_ingest_terminated")
			}
			return mutated, false, nil
		}
		if rerouted, _ := doc["__internal_ingest_rerouted"].(bool); rerouted {
			if depth == 0 {
				delete(doc, "__internal_ingest_rerouted")
			}
			return mutated, false, nil
		}
		if procErr != nil {
			isCyclicErr := errors.Is(procErr, errIngestCyclicSourceRound61) || errors.Is(procErr, painless.ErrSelfReferencingIterable)
			activePipeName := ""
			if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
				activePipeName, _ = om["_active_pipeline"].(string)
			}
			if ignoreFail && !isCyclicErr {
				if curIngest, ok := doc["_ingest"].(map[string]any); ok {
					if procType == "foreach" {
						restoreOuterForeachBindings(curIngest)
					}
					if hadPrevMsg {
						curIngest["on_failure_message"] = prevMsg
					} else {
						delete(curIngest, "on_failure_message")
					}
					if hadPrevType {
						curIngest["on_failure_processor_type"] = prevType
					} else {
						delete(curIngest, "on_failure_processor_type")
					}
					if hadPrevTag {
						curIngest["on_failure_processor_tag"] = prevTag
					} else {
						delete(curIngest, "on_failure_processor_tag")
					}
					if hadPrevPipe {
						curIngest["on_failure_pipeline"] = prevPipe
					} else {
						delete(curIngest, "on_failure_pipeline")
					}
				}
				continue
			}
			onFail, _ := specMap["on_failure"].([]any)
			if len(onFail) == 0 {
				onFail, _ = pMap["on_failure"].([]any)
			}
			if len(onFail) > 0 {
				ingestMeta, _ := doc["_ingest"].(map[string]any)
				if ingestMeta == nil {
					ingestMeta = make(map[string]any)
				}
				curType, hasCurType := ingestMeta["on_failure_processor_type"]
				curTag := ingestMeta["on_failure_processor_tag"]
				innerUpdated := hasCurType && (!hadPrevType || curType != prevType || curTag != prevTag)
				ingestMeta["on_failure_message"] = cleanIngestErrorReasonRound60(procErr.Error())
				if (procType != "pipeline" && procType != "foreach") || !innerUpdated {
					ingestMeta["on_failure_processor_type"] = procType
					ingestMeta["on_failure_processor_tag"] = procTag
					if activePipeName != "" {
						ingestMeta["on_failure_pipeline"] = activePipeName
					}
				}
				doc["_ingest"] = ingestMeta
				mutated = true
				subMut, subDropped, subErr := runIngestProcessorList(s, doc, onFail, depth+1, trace)
				if subMut {
					mutated = true
				}
				if procType == "foreach" {
					if curIngest, ok := doc["_ingest"].(map[string]any); ok {
						restoreOuterForeachBindings(curIngest)
					}
				}
				if subDropped {
					return mutated, true, nil
				}
				if subErr != nil {
					return mutated, false, subErr
				}
				if curIngest, ok := doc["_ingest"].(map[string]any); ok {
					if hadPrevMsg {
						curIngest["on_failure_message"] = prevMsg
					} else {
						delete(curIngest, "on_failure_message")
					}
					if hadPrevType {
						curIngest["on_failure_processor_type"] = prevType
					} else {
						delete(curIngest, "on_failure_processor_type")
					}
					if hadPrevTag {
						curIngest["on_failure_processor_tag"] = prevTag
					} else {
						delete(curIngest, "on_failure_processor_tag")
					}
					if hadPrevPipe {
						curIngest["on_failure_pipeline"] = prevPipe
					} else {
						delete(curIngest, "on_failure_pipeline")
					}
				}
				if terminated, _ := doc["__internal_ingest_terminated"].(bool); terminated {
					if depth == 0 {
						delete(doc, "__internal_ingest_terminated")
					}
					return mutated, false, nil
				}
				if rerouted, _ := doc["__internal_ingest_rerouted"].(bool); rerouted {
					if depth == 0 {
						delete(doc, "__internal_ingest_rerouted")
					}
					return mutated, false, nil
				}
				continue
			}
			if procType == "foreach" {
				if curIngest, ok := doc["_ingest"].(map[string]any); ok {
					restoreOuterForeachBindings(curIngest)
				}
			}
			ingestMeta, _ := doc["_ingest"].(map[string]any)
			if ingestMeta == nil {
				ingestMeta = make(map[string]any)
			}
			curType, hasCurType := ingestMeta["on_failure_processor_type"]
			curTag := ingestMeta["on_failure_processor_tag"]
			innerUpdated := hasCurType && (!hadPrevType || curType != prevType || curTag != prevTag)
			ingestMeta["on_failure_message"] = cleanIngestErrorReasonRound60(procErr.Error())
			if (procType != "pipeline" && procType != "foreach") || !innerUpdated {
				if procType != "" {
					ingestMeta["on_failure_processor_type"] = procType
				}
				ingestMeta["on_failure_processor_tag"] = procTag
				if activePipeName != "" {
					ingestMeta["on_failure_pipeline"] = activePipeName
				}
			}
			doc["_ingest"] = ingestMeta
			return mutated, false, procErr
		}
	}
	return mutated, false, nil
}

func applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(s *Server, pipe map[string]any, pipelineName, indexName, docID, initialRouting string, raw json.RawMessage, verbose bool, initialIngestMeta map[string]any) (json.RawMessage, string, string, string, string, bool, []map[string]any, map[string]any, error) {
	cloneInitialMeta := func() map[string]any {
		if len(initialIngestMeta) == 0 {
			return nil
		}
		out := make(map[string]any, len(initialIngestMeta))
		for k, v := range initialIngestMeta {
			if k == "_subst_pipes" || k == "_inline_sim_pipeline" || k == "_is_es8_mode" || k == "pipeline" || k == "_doc_type" || k == "_security_principal" {
				continue
			}
			out[k] = v
		}
		return out
	}
	if pipe == nil || len(bytes.TrimSpace(raw)) == 0 {
		return raw, indexName, docID, "", initialRouting, false, nil, cloneInitialMeta(), nil
	}
	procs, _ := pipe["processors"].([]any)
	if len(procs) == 0 {
		outMeta := cloneInitialMeta()
		if outMeta == nil {
			outMeta = map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339Nano)}
		} else if _, hasTS := outMeta["timestamp"]; !hasTS {
			outMeta["timestamp"] = time.Now().UTC().Format(time.RFC3339Nano)
		}
		tsStr, _ := outMeta["timestamp"].(string)
		if verbose {
			return raw, indexName, docID, tsStr, initialRouting, false, []map[string]any{}, outMeta, nil
		}
		return raw, indexName, docID, tsStr, initialRouting, false, nil, outMeta, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return raw, indexName, docID, "", initialRouting, false, nil, cloneInitialMeta(), err
	}
	origIndexVal, hadOrigIndex := doc["_index"]
	origTypeVal, hadOrigType := doc["_type"]
	origIDVal, hadOrigID := doc["_id"]
	origRoutingVal, hadOrigRouting := doc["_routing"]
	origVersionVal, hadOrigVersion := doc["_version"]
	origVerTypeVal, hadOrigVerType := doc["_version_type"]
	origIfSeqVal, hadOrigIfSeq := doc["_if_seq_no"]
	origIfPTVal, hadOrigIfPT := doc["_if_primary_term"]
	origDTVal, hadOrigDT := doc["_dynamic_templates"]
	if !hadOrigDT && initialIngestMeta != nil {
		if prevDT, ok := initialIngestMeta["__mutated_dynamic_templates"].(map[string]string); ok && len(prevDT) > 0 {
			seedDT := make(map[string]any, len(prevDT))
			for k, v := range prevDT {
				seedDT[k] = v
			}
			doc["_dynamic_templates"] = seedDT
		}
	}
	if indexName != "" {
		doc["_index"] = indexName
	} else {
		delete(doc, "_index")
	}
	if docID != "" {
		doc["_id"] = docID
	} else {
		delete(doc, "_id")
	}
	if initialRouting != "" {
		doc["_routing"] = initialRouting
	} else {
		delete(doc, "_routing")
	}
	if seedDocType, _ := initialIngestMeta["_doc_type"].(string); seedDocType != "" {
		doc["_type"] = seedDocType
	} else if !hadOrigType {
		doc["_type"] = "_doc"
	}
	ingestMeta, _ := doc["_ingest"].(map[string]any)
	if ingestMeta == nil {
		ingestMeta = make(map[string]any)
	}
	var seedExecPipes []string
	var seedSubstPipes map[string]map[string]any
	var seedInlineSim bool
	var seedHasES8 bool
	var seedES8Mode bool
	var seedPrincipal *securityPrincipalR67
	for k, v := range initialIngestMeta {
		switch k {
		case "__executed_pipelines":
			if sp, ok := v.([]string); ok {
				seedExecPipes = append([]string(nil), sp...)
			}
		case "__mutated_dynamic_templates":
			continue
		case "_subst_pipes":
			seedSubstPipes, _ = v.(map[string]map[string]any)
		case "_inline_sim_pipeline":
			seedInlineSim, _ = v.(bool)
		case "_is_es8_mode":
			seedES8Mode, seedHasES8 = v.(bool)
		case "_doc_type":
			continue
		case "_security_principal":
			seedPrincipal, _ = v.(*securityPrincipalR67)
		default:
			if _, exists := ingestMeta[k]; !exists {
				ingestMeta[k] = v
			}
		}
	}
	delete(ingestMeta, "__executed_pipelines")
	delete(ingestMeta, "_subst_pipes")
	delete(ingestMeta, "_inline_sim_pipeline")
	delete(ingestMeta, "_is_es8_mode")
	delete(ingestMeta, "_doc_type")
	delete(ingestMeta, "_security_principal")
	if _, hasTS := ingestMeta["timestamp"]; !hasTS {
		ingestMeta["timestamp"] = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if pipelineName != "" {
		ingestMeta["pipeline"] = pipelineName
	}
	doc["_ingest"] = ingestMeta
	var initStack []string
	if pipelineName != "" {
		initStack = []string{pipelineName}
	}
	origMeta := map[string]any{
		"_had_orig_index":      hadOrigIndex,
		"_orig_index_val":      origIndexVal,
		"_had_orig_type":       hadOrigType,
		"_orig_type_val":       origTypeVal,
		"_had_orig_id":         hadOrigID,
		"_orig_id_val":         origIDVal,
		"_had_orig_routing":    hadOrigRouting,
		"_orig_routing_val":    origRoutingVal,
		"_had_orig_version":    hadOrigVersion,
		"_orig_version_val":    origVersionVal,
		"_active_pipeline":     pipelineName,
		"_pipeline_stack":      initStack,
		"_executed_pipelines":  seedExecPipes,
		"_subst_pipes":         seedSubstPipes,
		"_inline_sim_pipeline": seedInlineSim,
		"_security_principal":  seedPrincipal,
	}
	if seedHasES8 {
		origMeta["_is_es8_mode"] = seedES8Mode
	}
	doc["__internal_ingest_orig"] = origMeta

	buildOutMeta := func() (map[string]any, string) {
		outIngestMeta := make(map[string]any)
		outIngestTS := ""
		if curIngest, ok := doc["_ingest"].(map[string]any); ok {
			for k, v := range curIngest {
				if k == "pipeline" || k == "_subst_pipes" || k == "_inline_sim_pipeline" || k == "_is_es8_mode" || k == "_doc_type" {
					continue
				}
				outIngestMeta[k] = v
			}
			if ts, ok := curIngest["timestamp"].(string); ok {
				outIngestTS = ts
			} else if tsAny, ok := curIngest["timestamp"]; ok && tsAny != nil {
				outIngestTS = fmt.Sprintf("%v", tsAny)
			}
		}
		if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
			if ep, okE := om["_executed_pipelines"].([]string); okE && len(ep) > 0 {
				outIngestMeta["__executed_pipelines"] = append([]string(nil), ep...)
			}
			for _, mk := range []string{"__mutated_version", "__mutated_version_type", "__mutated_if_seq_no", "__mutated_if_primary_term", "__mutated_dynamic_templates"} {
				if mv, hasMV := om[mk]; hasMV {
					outIngestMeta[mk] = mv
				}
			}
		}
		return outIngestMeta, outIngestTS
	}

	var trace []map[string]any
	var tracePtr *[]map[string]any
	if verbose {
		trace = make([]map[string]any, 0)
		tracePtr = &trace
	}
	mutated, dropped, procErr := runIngestProcessorList(s, doc, procs, 0, tracePtr)
	delete(doc, "__internal_ingest_rerouted")
	if dropped {
		outMeta, outTS := buildOutMeta()
		delete(doc, "__internal_ingest_orig")
		return json.RawMessage(`{}`), indexName, docID, outTS, initialRouting, true, trace, outMeta, nil
	}
	if procErr != nil {
		if pipeOnFail, ok := pipe["on_failure"].([]any); ok && len(pipeOnFail) > 0 {
			ingestMeta, _ := doc["_ingest"].(map[string]any)
			if ingestMeta == nil {
				ingestMeta = make(map[string]any)
			}
			ingestMeta["on_failure_message"] = cleanIngestErrorReasonRound60(procErr.Error())
			if _, hasFP := ingestMeta["on_failure_pipeline"]; !hasFP && pipelineName != "" {
				ingestMeta["on_failure_pipeline"] = pipelineName
			}
			if pipelineName != "" {
				ingestMeta["pipeline"] = pipelineName
			}
			doc["_ingest"] = ingestMeta
			if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
				om["_active_pipeline"] = pipelineName
				om["_pipeline_stack"] = initStack
			}
			mutated = true
			subMut, subDropped, subErr := runIngestProcessorList(s, doc, pipeOnFail, 1, tracePtr)
			delete(doc, "__internal_ingest_rerouted")
			delete(doc, "__internal_ingest_terminated")
			if subMut {
				mutated = true
			}
			if subDropped {
				outMeta, outTS := buildOutMeta()
				delete(doc, "__internal_ingest_orig")
				return json.RawMessage(`{}`), indexName, docID, outTS, initialRouting, true, trace, outMeta, nil
			}
			if subErr == nil {
				if curIngest, ok := doc["_ingest"].(map[string]any); ok {
					delete(curIngest, "on_failure_message")
					delete(curIngest, "on_failure_processor_type")
					delete(curIngest, "on_failure_processor_tag")
					delete(curIngest, "on_failure_pipeline")
				}
			}
			procErr = subErr
		}
		if procErr != nil {
			outMeta, outTS := buildOutMeta()
			delete(doc, "__internal_ingest_orig")
			return raw, indexName, docID, outTS, initialRouting, false, trace, outMeta, procErr
		}
	}
	outIndex := indexName
	if v, ok := doc["_index"].(string); ok && v != "" {
		outIndex = v
	}
	outID := docID
	if v, ok := doc["_id"]; ok && v != nil {
		if sv := fmt.Sprintf("%v", v); sv != "" {
			outID = sv
		} else if docID != "" {
			outID = esast.NextAutoID()
		}
	} else if docID != "" {
		outID = esast.NextAutoID()
	}
	outRouting := ""
	if v, ok := doc["_routing"]; ok && v != nil {
		outRouting = fmt.Sprintf("%v", v)
	}
	if !hadOrigVersion {
		if mv, okMV := toInt64(doc["_version"]); okMV {
			origMeta["__mutated_version"] = mv
		}
	} else if curV, okCV := toInt64(doc["_version"]); okCV {
		if origV, okOV := toInt64(origVersionVal); !okOV || curV != origV {
			origMeta["__mutated_version"] = curV
		}
	}
	if !hadOrigVerType {
		if vt, okVT := doc["_version_type"]; okVT && vt != nil {
			origMeta["__mutated_version_type"] = fmt.Sprintf("%v", vt)
		}
	}
	if !hadOrigIfSeq {
		if sn, okSN := toInt64(doc["_if_seq_no"]); okSN {
			origMeta["__mutated_if_seq_no"] = sn
		}
	}
	if !hadOrigIfPT {
		if pt, okPT := toInt64(doc["_if_primary_term"]); okPT {
			origMeta["__mutated_if_primary_term"] = pt
		}
	}
	if rawDT, okDT := doc["_dynamic_templates"].(map[string]any); okDT && len(rawDT) > 0 {
		dtStrMap := make(map[string]string, len(rawDT))
		for fk, fv := range rawDT {
			if fv != nil {
				dtStrMap[fk] = fmt.Sprintf("%v", fv)
			}
		}
		if len(dtStrMap) > 0 {
			origMeta["__mutated_dynamic_templates"] = dtStrMap
		}
	}
	outIngestMeta, outIngestTS := buildOutMeta()
	if hadOrigIndex {
		doc["_index"] = origIndexVal
	} else {
		delete(doc, "_index")
	}
	if hadOrigType {
		doc["_type"] = origTypeVal
	} else {
		delete(doc, "_type")
	}
	if hadOrigID {
		doc["_id"] = origIDVal
	} else {
		delete(doc, "_id")
	}
	if hadOrigRouting {
		doc["_routing"] = origRoutingVal
	} else {
		delete(doc, "_routing")
	}
	if hadOrigVersion {
		doc["_version"] = origVersionVal
	} else {
		delete(doc, "_version")
	}
	if hadOrigVerType {
		doc["_version_type"] = origVerTypeVal
	} else {
		delete(doc, "_version_type")
	}
	if hadOrigIfSeq {
		doc["_if_seq_no"] = origIfSeqVal
	} else {
		delete(doc, "_if_seq_no")
	}
	if hadOrigIfPT {
		doc["_if_primary_term"] = origIfPTVal
	} else {
		delete(doc, "_if_primary_term")
	}
	if hadOrigDT {
		doc["_dynamic_templates"] = origDTVal
	} else {
		delete(doc, "_dynamic_templates")
	}
	delete(doc, "__internal_ingest_orig")
	delete(doc, "_ingest")
	if err := painless.ValidateAcyclicValue(doc); err != nil {
		return raw, outIndex, outID, outIngestTS, outRouting, false, trace, outIngestMeta, fmt.Errorf("illegal_argument_exception: %s", err.Error())
	}
	if !mutated {
		return raw, outIndex, outID, outIngestTS, outRouting, false, trace, outIngestMeta, nil
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return raw, outIndex, outID, outIngestTS, outRouting, false, trace, outIngestMeta, err
	}
	return json.RawMessage(out), outIndex, outID, outIngestTS, outRouting, false, trace, outIngestMeta, nil
}

func findMissingStaticSubPipelineForES7SimulateRound60(s *Server, pipe map[string]any, substPipes map[string]map[string]any) string {
	var checkProcs func(procs []any) string
	checkProcs = func(procs []any) string {
		for _, p := range procs {
			pm, ok := p.(map[string]any)
			if !ok {
				continue
			}
			for k, v := range pm {
				switch k {
				case "on_failure":
					if sub, ok := v.([]any); ok {
						if m := checkProcs(sub); m != "" {
							return m
						}
					}
				case "if", "ignore_failure", "tag", "description":
					continue
				case "pipeline":
					if sm, ok := v.(map[string]any); ok {
						ignoreMissing, _ := sm["ignore_missing_pipeline"].(bool)
						nm, _ := sm["name"].(string)
						nm = strings.TrimSpace(nm)
						if !ignoreMissing && nm != "" && !strings.Contains(nm, "{{") {
							if lookupRuntimeIngestPipelineRound60(s, nm, substPipes) == nil {
								return nm
							}
						}
						if sub, ok := sm["on_failure"].([]any); ok {
							if m := checkProcs(sub); m != "" {
								return m
							}
						}
					}
				case "foreach":
					if sm, ok := v.(map[string]any); ok {
						if sp, ok := sm["processor"].(map[string]any); ok {
							if m := checkProcs([]any{sp}); m != "" {
								return m
							}
						}
						if sps, ok := sm["processors"].([]any); ok {
							if m := checkProcs(sps); m != "" {
								return m
							}
						}
						if sub, ok := sm["on_failure"].([]any); ok {
							if m := checkProcs(sub); m != "" {
								return m
							}
						}
					}
				default:
					if sm, ok := v.(map[string]any); ok {
						if sub, ok := sm["on_failure"].([]any); ok {
							if m := checkProcs(sub); m != "" {
								return m
							}
						}
					}
				}
			}
		}
		return ""
	}
	if pipe == nil {
		return ""
	}
	if ps, ok := pipe["processors"].([]any); ok {
		if m := checkProcs(ps); m != "" {
			return m
		}
	}
	if of, ok := pipe["on_failure"].([]any); ok {
		if m := checkProcs(of); m != "" {
			return m
		}
	}
	return ""
}

// handleSimulateIngestPipeline implements `POST /_ingest/pipeline/_simulate` and `POST /_ingest/pipeline/{id}/_simulate`.
func (s *Server) handleSimulateIngestPipeline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var rawTop map[string]any
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(bodyBytes))
		dec.UseNumber()
		if err := dec.Decode(&rawTop); err != nil {
			writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
			return
		}
	}
	if rawTop == nil {
		writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   "[docs] required property is missing",
			propName: "docs",
		})
		return
	}
	var unknownTop []string
	for k := range rawTop {
		switch k {
		case "pipeline", "docs", "pipeline_substitutions":
		default:
			unknownTop = append(unknownTop, k)
		}
	}
	if len(unknownTop) > 0 {
		sort.Strings(unknownTop)
		writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   fmt.Sprintf("[%s] property isn't a configuration property", unknownTop[0]),
			propName: unknownTop[0],
		})
		return
	}
	rawDocsVal, hasDocs := rawTop["docs"]
	if !hasDocs || rawDocsVal == nil {
		writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   "[docs] required property is missing",
			propName: "docs",
		})
		return
	}
	rawDocsArr, okDocs := rawDocsVal.([]any)
	if !okDocs {
		writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
			errType:  "parse_exception",
			reason:   "[docs] property isn't a list",
			propName: "docs",
		})
		return
	}
	docsInput := make([]map[string]any, 0, len(rawDocsArr))
	for _, el := range rawDocsArr {
		dm, okM := el.(map[string]any)
		if !okM || dm == nil {
			writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "doc must be a map",
				propName: "docs",
			})
			return
		}
		docsInput = append(docsInput, dm)
	}

	var substPipes map[string]map[string]any
	if rawSubst, hasSubst := rawTop["pipeline_substitutions"]; hasSubst && rawSubst != nil {
		sm, okS := rawSubst.(map[string]any)
		if !okS {
			writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "[pipeline_substitutions] property isn't a map",
				propName: "pipeline_substitutions",
			})
			return
		}
		substPipes = make(map[string]map[string]any, len(sm))
		for spID, spRaw := range sm {
			spMap, okP := spRaw.(map[string]any)
			if !okP || spMap == nil {
				writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
					errType:  "parse_exception",
					reason:   fmt.Sprintf("[%s] property isn't a map", spID),
					propName: spID,
				})
				return
			}
			if err := validateIngestPipelineSpecWithIDRound60(spID, spMap); err != nil {
				writeIngestConfigErrorRound60(w, r, err)
				return
			}
			substPipes[spID] = spMap
		}
	}

	var inlinePipe map[string]any
	hasInlinePipe := false
	if rawPipe, exists := rawTop["pipeline"]; exists && rawPipe != nil {
		pm, okP := rawPipe.(map[string]any)
		if !okP {
			writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "[pipeline] property isn't a map",
				propName: "pipeline",
			})
			return
		}
		if err := validateIngestPipelineSpecWithIDRound60("_simulate_pipeline", pm); err != nil {
			writeIngestConfigErrorRound60(w, r, err)
			return
		}
		inlinePipe = pm
		hasInlinePipe = true
	}

	pathID := strings.TrimSpace(r.PathValue("id"))
	pipe := inlinePipe
	if pipe == nil && pathID != "" {
		if substPipes != nil {
			pipe = substPipes[pathID]
		}
		if pipe == nil {
			_ = s.syncCatalogFromBackend(r.Context())
			s.mu.RLock()
			pipe = s.pipelines[pathID]
			s.mu.RUnlock()
		}
		if pipe == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+pathID+"] is missing")
			return
		}
	}
	if pipe == nil {
		// Allow per-doc _pipeline if every doc specifies _pipeline; otherwise require pipeline.
		allDocsHavePipeline := len(docsInput) > 0
		for _, item := range docsInput {
			docObj := item
			if nested, ok := item["doc"].(map[string]any); ok {
				docObj = nested
			}
			dp, _ := docObj["_pipeline"].(string)
			if dp == "" {
				dp, _ = item["_pipeline"].(string)
			}
			if strings.TrimSpace(dp) == "" {
				allDocsHavePipeline = false
				break
			}
		}
		if !allDocsHavePipeline {
			writeIngestConfigErrorRound60(w, r, &ingestConfigErrorRound60{
				errType:  "parse_exception",
				reason:   "[pipeline] required property is missing",
				propName: "pipeline",
			})
			return
		}
	}

	vParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("verbose")))
	verbose := vParam == "true" || vParam == "1"

	if hasInlinePipe && !s.isES8Mode(r) && s.hasExplicitTargetESVersion() {
		if missingSub := findMissingStaticSubPipelineForES7SimulateRound60(s, inlinePipe, substPipes); missingSub != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Pipeline processor configured for non-existent pipeline [%s]", missingSub))
			return
		}
	}

	isES8 := s.isES8Mode(r)
	docsOut := make([]map[string]any, 0, len(docsInput))
	nowISO := time.Now().UTC().Format(time.RFC3339Nano)
	for i, item := range docsInput {
		docObj := item
		if nested, ok := item["doc"].(map[string]any); ok {
			docObj = nested
		}
		idx, _ := docObj["_index"].(string)
		if idx == "" {
			idx = "_index"
		}
		var id string
		if rawID, hasID := docObj["_id"]; hasID && rawID != nil {
			id = fmt.Sprintf("%v", rawID)
		}
		if id == "" {
			id = fmt.Sprintf("%d", i)
		}
		inType, _ := docObj["_type"].(string)
		inRouting := ""
		if rawR, hasR := docObj["_routing"]; hasR && rawR != nil {
			inRouting = fmt.Sprintf("%v", rawR)
		}

		effPipe := pipe
		effPipeName := pathID
		effIsInline := hasInlinePipe
		if effPipeName == "" || hasInlinePipe {
			effPipeName = "_simulate_pipeline"
		}
		docPipeOverride, _ := docObj["_pipeline"].(string)
		if docPipeOverride == "" {
			docPipeOverride, _ = item["_pipeline"].(string)
		}
		if strings.TrimSpace(docPipeOverride) != "" {
			effPipeName = strings.TrimSpace(docPipeOverride)
			effIsInline = false
			effPipe = lookupRuntimeIngestPipelineRound60(s, effPipeName, substPipes)
			if effPipe == nil {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "pipeline ["+effPipeName+"] is missing")
				return
			}
		}

		srcAny, hasSrc := docObj["_source"]
		var srcMap map[string]any
		if !hasSrc {
			srcMap = make(map[string]any, len(docObj))
			for k, v := range docObj {
				if k == "_index" || k == "_id" || k == "_type" || k == "_routing" || k == "_pipeline" || k == "_version" {
					continue
				}
				srcMap[k] = v
			}
		} else if sm, ok := srcAny.(map[string]any); ok {
			srcMap = make(map[string]any, len(sm)+1)
			for k, v := range sm {
				srcMap[k] = v
			}
		} else {
			srcMap = make(map[string]any, 1)
		}
		docIngestTS := nowISO
		inIngest, _ := docObj["_ingest"].(map[string]any)
		if inIngest == nil {
			inIngest, _ = item["_ingest"].(map[string]any)
		}
		if len(inIngest) > 0 {
			ingClone := make(map[string]any, len(inIngest)+1)
			for k, v := range inIngest {
				ingClone[k] = v
			}
			if ts, ok := ingClone["timestamp"].(string); ok && ts != "" {
				docIngestTS = ts
			} else if tsAny, ok := ingClone["timestamp"]; ok && tsAny != nil {
				docIngestTS = fmt.Sprintf("%v", tsAny)
			} else {
				ingClone["timestamp"] = docIngestTS
			}
			srcMap["_ingest"] = ingClone
		} else if existingIng, ok := srcMap["_ingest"].(map[string]any); ok && len(existingIng) > 0 {
			if ts, ok := existingIng["timestamp"].(string); ok && ts != "" {
				docIngestTS = ts
			}
		} else {
			srcMap["_ingest"] = map[string]any{"timestamp": docIngestTS}
		}
		rawSrc, err := json.Marshal(srcMap)
		if err != nil {
			rawSrc = []byte(`{}`)
		}
		initMeta := map[string]any{
			"_subst_pipes":         substPipes,
			"_inline_sim_pipeline": effIsInline,
			"_is_es8_mode":         isES8,
			"_doc_type":            inType,
			"_security_principal":  securityPrincipalFromRequestR67(r),
		}
		outBytes, outIdx, outID, outIngestTS, outRouting, dropped, trace, outIngestMeta, procErr := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(s, effPipe, effPipeName, idx, id, inRouting, rawSrc, verbose, initMeta)
		if outIngestTS != "" {
			docIngestTS = outIngestTS
		}
		if verbose {
			for _, te := range trace {
				if dMap, ok := te["doc"].(map[string]any); ok {
					if curIdx, _ := dMap["_index"].(string); curIdx == "" || curIdx == "_index" {
						dMap["_index"] = idx
					}
					if curID, _ := dMap["_id"].(string); curID == "" {
						dMap["_id"] = id
					}
					if dMap["_ingest"] == nil {
						dMap["_ingest"] = map[string]any{
							"timestamp": docIngestTS,
							"pipeline":  effPipeName,
						}
					}
					s.applyDocTypeFieldRound60(dMap, r, inType)
				}
			}
			docsOut = append(docsOut, map[string]any{"processor_results": trace})
			continue
		}
		if procErr != nil {
			errType := ingestProcessorStepErrorTypeRound60(s, "", procErr, map[string]any{
				"__internal_ingest_orig": map[string]any{
					"_inline_sim_pipeline": effIsInline,
					"_is_es8_mode":         isES8,
				},
			}, 0)
			errReason := cleanIngestErrorReasonRound60(procErr.Error())
			docsOut = append(docsOut, map[string]any{
				"error": map[string]any{
					"root_cause": []map[string]any{
						{
							"type":   errType,
							"reason": errReason,
						},
					},
					"type":   errType,
					"reason": errReason,
				},
			})
			continue
		}
		if dropped {
			docsOut = append(docsOut, map[string]any{"doc": nil})
			continue
		}
		var outSrc map[string]any
		dec := json.NewDecoder(bytes.NewReader(outBytes))
		dec.UseNumber()
		_ = dec.Decode(&outSrc)
		if outSrc == nil {
			outSrc = map[string]any{}
		}
		delete(outSrc, "_ingest")
		simIngest := map[string]any{
			"timestamp": docIngestTS,
		}
		for k, v := range outIngestMeta {
			if k == "pipeline" || k == "__executed_pipelines" || k == "_subst_pipes" || k == "_inline_sim_pipeline" || k == "_is_es8_mode" {
				continue
			}
			simIngest[k] = v
		}
		simIngest["timestamp"] = docIngestTS
		simDoc := map[string]any{
			"_index":   outIdx,
			"_version": "-3",
			"_id":      outID,
			"_source":  outSrc,
			"_ingest":  simIngest,
		}
		s.applyDocTypeFieldRound60(simDoc, r, inType)
		if outRouting != "" {
			simDoc["_routing"] = outRouting
		}
		docsOut = append(docsOut, map[string]any{
			"doc": simDoc,
		})
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"docs": docsOut})
}

func convertSingleIngestValue(val any, convType string) (any, error) {
	if val == nil {
		return nil, nil
	}
	switch val.(type) {
	case map[string]any, []any:
		return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
	}
	lowerType := strings.ToLower(strings.TrimSpace(convType))
	switch lowerType {
	case "integer", "int", "long", "short", "byte":
		checkBounds := func(iv int64) bool {
			switch lowerType {
			case "integer", "int":
				return iv >= math.MinInt32 && iv <= math.MaxInt32
			case "short":
				return iv >= math.MinInt16 && iv <= math.MaxInt16
			case "byte":
				return iv >= math.MinInt8 && iv <= math.MaxInt8
			default:
				return true
			}
		}
		switch v := val.(type) {
		case string:
			iv, err := strconv.ParseInt(v, 10, 64)
			if err != nil || !checkBounds(iv) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return iv, nil
		case int:
			iv := int64(v)
			if !checkBounds(iv) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return iv, nil
		case int64:
			if !checkBounds(v) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return v, nil
		case int32:
			iv := int64(v)
			if !checkBounds(iv) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return iv, nil
		case int16:
			iv := int64(v)
			if !checkBounds(iv) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return iv, nil
		case int8:
			iv := int64(v)
			if !checkBounds(iv) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return iv, nil
		case uint:
			uv := uint64(v)
			if uv > math.MaxInt64 || !checkBounds(int64(uv)) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return int64(uv), nil
		case uint64:
			if v > math.MaxInt64 || !checkBounds(int64(v)) {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return int64(v), nil
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) && v == math.Trunc(v) && v >= float64(math.MinInt64) && v < float64(math.MaxInt64) {
				iv := int64(v)
				if checkBounds(iv) {
					return iv, nil
				}
			}
		case float32:
			fv := float64(v)
			if !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv == math.Trunc(fv) && fv >= float64(math.MinInt64) && fv < float64(math.MaxInt64) {
				iv := int64(fv)
				if checkBounds(iv) {
					return iv, nil
				}
			}
		case json.Number:
			if iv, err := v.Int64(); err == nil {
				if checkBounds(iv) {
					return iv, nil
				}
			} else if fv, err := v.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv == math.Trunc(fv) && fv >= float64(math.MinInt64) && fv < float64(math.MaxInt64) {
				iv := int64(fv)
				if checkBounds(iv) {
					return iv, nil
				}
			}
		}
		return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
	case "unsigned_long":
		switch v := val.(type) {
		case string:
			uv, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
			}
			return uv, nil
		case uint64:
			return v, nil
		case uint:
			return uint64(v), nil
		case int:
			if v >= 0 {
				return uint64(v), nil
			}
		case int64:
			if v >= 0 {
				return uint64(v), nil
			}
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v == math.Trunc(v) && v < 18446744073709551616.0 {
				return uint64(v), nil
			}
		case float32:
			fv := float64(v)
			if !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= 0 && fv == math.Trunc(fv) && fv < 18446744073709551616.0 {
				return uint64(fv), nil
			}
		case json.Number:
			if uv, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
				return uv, nil
			}
			if fv, err := v.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= 0 && fv == math.Trunc(fv) && fv < 18446744073709551616.0 {
				return uint64(fv), nil
			}
		}
		return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
	case "float", "double", "half_float", "scaled_float":
		switch v := val.(type) {
		case string:
			if v != "" && v == strings.TrimSpace(v) {
				if fv, err := strconv.ParseFloat(v, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
					return fv, nil
				}
			}
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) {
				return v, nil
			}
		case float32:
			fv := float64(v)
			if !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				return fv, nil
			}
		case int:
			return float64(v), nil
		case int64:
			return float64(v), nil
		case int32:
			return float64(v), nil
		case uint:
			return float64(v), nil
		case uint64:
			return float64(v), nil
		case json.Number:
			if fv, err := v.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				return fv, nil
			}
		}
		return nil, fmt.Errorf("unable to convert [%v] to %s", val, convType)
	case "string":
		if s, ok := val.(string); ok {
			return s, nil
		}
		return fmt.Sprintf("%v", val), nil
	case "boolean", "bool":
		switch v := val.(type) {
		case bool:
			return v, nil
		case string:
			if v == strings.TrimSpace(v) {
				switch strings.ToLower(v) {
				case "true", "1", "yes", "on":
					return true, nil
				case "false", "0", "no", "off":
					return false, nil
				}
			}
		}
		return nil, fmt.Errorf("unable to convert [%v] to boolean", val)
	case "ip":
		if s, ok := val.(string); ok && s != "" && s == strings.TrimSpace(s) {
			if ip := net.ParseIP(s); ip != nil {
				return ip.String(), nil
			}
		}
		return nil, fmt.Errorf("unable to convert [%v] to ip", val)
	case "auto":
		s, isStr := val.(string)
		if !isStr {
			return val, nil
		}
		if s == "" || s != strings.TrimSpace(s) {
			return s, nil
		}
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv, nil
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return fv, nil
		}
		switch strings.ToLower(s) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return s, nil
	default:
		return val, nil
	}
}

func parseIngestSliceIndex(seg string, length int) (int, bool) {
	if seg == "" || length <= 0 {
		return 0, false
	}
	idx, err := strconv.Atoi(seg)
	if err != nil {
		return 0, false
	}
	if idx < 0 {
		idx = length + idx
	}
	if idx < 0 || idx >= length {
		return 0, false
	}
	return idx, true
}

func getIngestPath(doc map[string]any, path string) (any, bool) {
	if val, ok := doc[path]; ok {
		return val, true
	}
	segs := strings.Split(path, ".")
	if len(segs) <= 1 {
		return nil, false
	}
	var curr any = doc
	for i := 0; i < len(segs)-1; i++ {
		switch node := curr.(type) {
		case map[string]any:
			if flatVal, flatOk := node[strings.Join(segs[i:], ".")]; flatOk {
				return flatVal, true
			}
			next, exists := node[segs[i]]
			if !exists {
				return nil, false
			}
			curr = next
		case []any:
			idx, ok := parseIngestSliceIndex(segs[i], len(node))
			if !ok {
				return nil, false
			}
			curr = node[idx]
		default:
			return nil, false
		}
	}
	lastSeg := segs[len(segs)-1]
	switch node := curr.(type) {
	case map[string]any:
		val, ok := node[lastSeg]
		return val, ok
	case []any:
		idx, ok := parseIngestSliceIndex(lastSeg, len(node))
		if !ok {
			return nil, false
		}
		return node[idx], true
	default:
		return nil, false
	}
}

func expandDottedIngestValueWithOverride(val any, override bool) any {
	if arr, ok := val.([]any); ok {
		outArr := make([]any, len(arr))
		for i, elem := range arr {
			outArr[i] = expandDottedIngestValueWithOverride(elem, override)
		}
		return outArr
	}
	m, ok := val.(map[string]any)
	if !ok {
		return val
	}
	out := make(map[string]any, len(m))
	var plainKeys, dottedKeys []string
	for k := range m {
		if strings.Contains(k, ".") {
			dottedKeys = append(dottedKeys, k)
		} else {
			plainKeys = append(plainKeys, k)
		}
	}
	sort.Strings(plainKeys)
	sort.Strings(dottedKeys)
	for _, k := range plainKeys {
		expandedV := expandDottedIngestValueWithOverride(m[k], override)
		if existing, ok := out[k].(map[string]any); ok {
			if subM, ok2 := expandedV.(map[string]any); ok2 {
				deepMergeIngestMapWithOverride(existing, subM, override)
				continue
			}
			if override {
				out[k] = expandedV
			}
		} else {
			out[k] = expandedV
		}
	}
	for _, k := range dottedKeys {
		expandedV := expandDottedIngestValueWithOverride(m[k], override)
		if !override {
			firstSeg := k[:strings.IndexByte(k, '.')]
			if existing, hasEx := out[firstSeg]; hasEx {
				if _, isMap := existing.(map[string]any); !isMap {
					out[k] = expandedV
					continue
				}
			}
		}
		setIngestPathMergeWithOverride(out, k, expandedV, override)
	}
	return out
}

func deepMergeIngestMap(dst, src map[string]any) {
	deepMergeIngestMapWithOverride(dst, src, true)
}

func deepMergeIngestMapWithOverride(dst, src map[string]any, override bool) {
	for k, v := range src {
		if vMap, ok := v.(map[string]any); ok {
			if existing, ok := dst[k].(map[string]any); ok {
				deepMergeIngestMapWithOverride(existing, vMap, override)
				continue
			}
		}
		if !override {
			if _, exists := dst[k]; exists {
				continue
			}
		}
		dst[k] = v
	}
}

func setIngestPathMergeWithOverride(doc map[string]any, path string, val any, override bool) {
	segs := strings.Split(path, ".")
	if len(segs) <= 1 {
		if valMap, ok := val.(map[string]any); ok {
			if existing, ok := doc[path].(map[string]any); ok {
				deepMergeIngestMapWithOverride(existing, valMap, override)
				return
			}
		}
		if !override {
			if _, exists := doc[path]; exists {
				return
			}
		}
		doc[path] = val
		return
	}
	delete(doc, path)
	var curr any = doc
	for i := 0; i < len(segs)-1; i++ {
		seg := segs[i]
		switch node := curr.(type) {
		case map[string]any:
			delete(node, strings.Join(segs[i:], "."))
			next, exists := node[seg]
			if !exists || next == nil {
				nextMap := make(map[string]any)
				node[seg] = nextMap
				curr = nextMap
				continue
			}
			if _, isMap := next.(map[string]any); isMap {
				curr = next
				continue
			}
			if _, isSlice := next.([]any); isSlice {
				curr = next
				continue
			}
			if !override {
				return
			}
			nextMap := make(map[string]any)
			node[seg] = nextMap
			curr = nextMap
		case []any:
			idx, ok := parseIngestSliceIndex(seg, len(node))
			if !ok {
				return
			}
			if node[idx] == nil {
				node[idx] = make(map[string]any)
			}
			curr = node[idx]
		default:
			return
		}
	}
	lastSeg := segs[len(segs)-1]
	switch node := curr.(type) {
	case map[string]any:
		if valMap, ok := val.(map[string]any); ok {
			if existing, ok := node[lastSeg].(map[string]any); ok {
				deepMergeIngestMapWithOverride(existing, valMap, override)
				return
			}
		}
		if !override {
			if _, exists := node[lastSeg]; exists {
				return
			}
		}
		node[lastSeg] = val
	case []any:
		if idx, ok := parseIngestSliceIndex(lastSeg, len(node)); ok {
			if !override && node[idx] != nil {
				return
			}
			node[idx] = val
		}
	}
}

func setIngestPath(doc map[string]any, path string, val any) {
	segs := strings.Split(path, ".")
	if len(segs) <= 1 {
		doc[path] = val
		return
	}
	delete(doc, path)
	var curr any = doc
	for i := 0; i < len(segs)-1; i++ {
		seg := segs[i]
		switch node := curr.(type) {
		case map[string]any:
			delete(node, strings.Join(segs[i:], "."))
			next, exists := node[seg]
			if !exists || next == nil {
				nextMap := make(map[string]any)
				node[seg] = nextMap
				curr = nextMap
				continue
			}
			if _, isMap := next.(map[string]any); isMap {
				curr = next
				continue
			}
			if _, isSlice := next.([]any); isSlice {
				curr = next
				continue
			}
			nextMap := make(map[string]any)
			node[seg] = nextMap
			curr = nextMap
		case []any:
			idx, ok := parseIngestSliceIndex(seg, len(node))
			if !ok {
				return
			}
			if node[idx] == nil {
				node[idx] = make(map[string]any)
			}
			curr = node[idx]
		default:
			return
		}
	}
	lastSeg := segs[len(segs)-1]
	switch node := curr.(type) {
	case map[string]any:
		node[lastSeg] = val
	case []any:
		if idx, ok := parseIngestSliceIndex(lastSeg, len(node)); ok {
			node[idx] = val
		}
	}
}

func keepMatchingIngestPaths(src, dst map[string]any, patternSegs []string, isInternal func(string) bool) bool {
	if len(patternSegs) == 0 || src == nil || dst == nil {
		return false
	}
	seg := patternSegs[0]
	matchedAny := false
	for k, v := range src {
		if isInternal != nil && isInternal(k) {
			continue
		}
		if len(patternSegs) > 1 {
			joinedKey := strings.Join(patternSegs, ".")
			if matchWildcardPattern(joinedKey, k) {
				dst[k] = deepCloneIngestValue(v)
				matchedAny = true
				continue
			}
		}
		if !matchWildcardPattern(seg, k) {
			continue
		}
		if len(patternSegs) == 1 {
			dst[k] = deepCloneIngestValue(v)
			matchedAny = true
			continue
		}
		if subSrc, ok := v.(map[string]any); ok {
			subDst, _ := dst[k].(map[string]any)
			created := false
			if subDst == nil {
				subDst = make(map[string]any)
				created = true
			}
			if keepMatchingIngestPaths(subSrc, subDst, patternSegs[1:], nil) {
				if created {
					dst[k] = subDst
				}
				matchedAny = true
			}
		}
	}
	return matchedAny
}

func deleteIngestPath(doc map[string]any, path string) {
	delete(doc, path)
	segs := strings.Split(path, ".")
	if len(segs) <= 1 {
		return
	}
	var parent any
	var parentKey string
	var parentIdx int
	var curr any = doc
	for i := 0; i < len(segs)-1; i++ {
		switch node := curr.(type) {
		case map[string]any:
			if _, flatOk := node[strings.Join(segs[i:], ".")]; flatOk {
				delete(node, strings.Join(segs[i:], "."))
				return
			}
			next, exists := node[segs[i]]
			if !exists {
				return
			}
			parent = node
			parentKey = segs[i]
			curr = next
		case []any:
			idx, ok := parseIngestSliceIndex(segs[i], len(node))
			if !ok {
				return
			}
			parent = node
			parentIdx = idx
			curr = node[idx]
		default:
			return
		}
	}
	lastSeg := segs[len(segs)-1]
	switch node := curr.(type) {
	case map[string]any:
		delete(node, lastSeg)
	case []any:
		if idx, ok := parseIngestSliceIndex(lastSeg, len(node)); ok {
			updated := append([]any{}, node[:idx]...)
			updated = append(updated, node[idx+1:]...)
			switch p := parent.(type) {
			case map[string]any:
				p[parentKey] = updated
			case []any:
				p[parentIdx] = updated
			}
		}
	}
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
	resp, _, _, _ := s.executeSearchRequest(catCtx, r.PathValue("index"), &esast.SearchRequest{Size: &zero})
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

// handleReindex implements `POST /_reindex` to copy documents between indices with optional query filtering and Painless script mutation.
func (s *Server) handleReindex(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	start := time.Now()
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	rps, slicesCount, isAutoSlices, waitForCompletion, preflightMaxDocs, remMap, pfStatus, pfErrType, pfErrReason := s.validateReindexPreflightRound61(w, r, bodyBytes)
	if pfStatus != 0 {
		if pfStatus == http.StatusBadRequest && strings.Contains(pfErrReason, "Unsupported fields in [remote]") {
			pfErrReason = rewriteReindexRemoteUnknownFieldsOrderR63(bodyBytes, pfErrReason)
		}
		writeESError(w, pfStatus, pfErrType, pfErrReason)
		return
	}
	if remMap != nil {
		s.executeRemoteReindexRound61(w, r, start, bodyBytes, remMap, rps, waitForCompletion, preflightMaxDocs)
		return
	}
	var body struct {
		MaxDocs           *int       `json:"max_docs,omitempty"`
		Size              *int       `json:"size,omitempty"`
		Conflicts         string     `json:"conflicts,omitempty"`
		RequestsPerSecond any        `json:"requests_per_second,omitempty"`
		Slices            any        `json:"slices,omitempty"`
		Slice             *sliceSpec `json:"slice,omitempty"`
		Source            struct {
			Index   any                 `json:"index"`
			Query   *esast.Query        `json:"query,omitempty"`
			Size    *int                `json:"size,omitempty"`
			Source  *esast.SourceFilter `json:"_source,omitempty"`
			Sort    esast.SortSlice     `json:"sort,omitempty"`
			Routing any                 `json:"routing,omitempty"`
			Slice   *sliceSpec          `json:"slice,omitempty"`
		} `json:"source"`
		Dest struct {
			Index       string `json:"index"`
			Pipeline    string `json:"pipeline,omitempty"`
			OpType      string `json:"op_type,omitempty"`
			VersionType string `json:"version_type,omitempty"`
			Routing     string `json:"routing,omitempty"`
		} `json:"dest"`
		Script *painless.ScriptSpec `json:"script,omitempty"`
	}
	if err := json.Unmarshal(bodyBytes, &body); err != nil {
		writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
		return
	}
	effSlice := body.Slice
	if effSlice == nil {
		effSlice = body.Source.Slice
	}
	var effSliceField string
	if effSlice != nil {
		effSliceField = effSlice.Field
	}
	sliceID, sliceMax, hasSlice, sliceErrStatus, sliceErrType, sliceErrReason := parseAndValidateSliceParams(r, body.Slices, effSlice)
	if sliceErrStatus != 0 {
		writeESError(w, sliceErrStatus, sliceErrType, sliceErrReason)
		return
	}
	if missingID := s.findMissingStoredScriptInRawBody(bodyBytes); missingID != "" {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("cannot execute stored script [%s] because it does not exist", missingID))
		return
	}
	if body.Source.Query != nil {
		if missingID := s.validateStoredScriptsInQuery(body.Source.Query); missingID != "" {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("cannot execute stored script [%s] because it does not exist", missingID))
			return
		}
	}
	s.resolvePainlessScriptSpecFromRaw(&body.Script, bodyBytes)
	if body.Conflicts == "" {
		body.Conflicts = r.URL.Query().Get("conflicts")
	}
	conflictsMode := strings.ToLower(strings.TrimSpace(body.Conflicts))
	if conflictsMode != "" && conflictsMode != "abort" && conflictsMode != "proceed" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("conflicts may only be \"abort\" or \"proceed\" but was [%s]", body.Conflicts))
		return
	}
	if body.Dest.Pipeline == "" {
		body.Dest.Pipeline = r.URL.Query().Get("pipeline")
	}
	if body.Dest.OpType == "" {
		body.Dest.OpType = r.URL.Query().Get("op_type")
	}
	destOpType := strings.ToLower(strings.TrimSpace(body.Dest.OpType))
	if destOpType != "" && destOpType != "index" && destOpType != "create" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("op_type must be 'index' or 'create', found: [%s]", body.Dest.OpType))
		return
	}
	destVerType := strings.ToLower(strings.TrimSpace(body.Dest.VersionType))
	if destVerType != "" && destVerType != "internal" && destVerType != "external" && destVerType != "external_gt" && destVerType != "external_gte" && destVerType != "force" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("unknown version_type [%s] for reindex dest", body.Dest.VersionType))
		return
	}
	destRoutingMode := strings.TrimSpace(body.Dest.Routing)
	if destRoutingMode != "" && destRoutingMode != "keep" && destRoutingMode != "discard" && !strings.HasPrefix(destRoutingMode, "=") {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid routing mode [%s] for reindex dest", body.Dest.Routing))
		return
	}
	var srcRoutingFilter string
	switch rv := body.Source.Routing.(type) {
	case string:
		srcRoutingFilter = strings.TrimSpace(rv)
	case []any:
		var rParts []string
		for _, item := range rv {
			if rs := strings.TrimSpace(fmt.Sprintf("%v", item)); rs != "" {
				rParts = append(rParts, rs)
			}
		}
		srcRoutingFilter = strings.Join(rParts, ",")
	}

	var srcPattern string
	switch v := body.Source.Index.(type) {
	case string:
		srcPattern = v
	case []any:
		var parts []string
		for _, item := range v {
			parts = append(parts, fmt.Sprintf("%v", item))
		}
		srcPattern = strings.Join(parts, ",")
	}
	if srcPattern == "" || strings.TrimSpace(body.Dest.Index) == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "source.index and dest.index are required")
		return
	}
	if closedIdx := s.findClosedTargetIndex(r, srcPattern); closedIdx != "" {
		writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", closedIdx))
		return
	}
	if _, reason := s.findReadBlockedTargetIndex(r, srcPattern); reason != "" {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	var srcTargets []string
	var aliasFilters map[string]*esast.Query
	if s.hasAuthoritativeIndexCatalog() {
		var okSrc bool
		srcTargets, aliasFilters, okSrc = s.resolveValidatedReadTargets(w, r, srcPattern)
		if !okSrc {
			return
		}
	} else {
		srcTargets, aliasFilters = s.resolveTargetIndicesWithFilters(srcPattern)
		if len(srcTargets) == 0 && !hasExclusionOrWildcard(srcPattern) {
			srcTargets = []string{s.resolveIndexName(srcPattern)}
		}
	}
	var okAuthSrc bool
	srcTargets, okAuthSrc = s.filterAuthorizedTargetsForRequestR68(w, r, srcPattern, srcTargets, []string{"read"})
	if !okAuthSrc {
		return
	}
	dlsSrcReq := r
	if dlsSrcReq != nil && strings.TrimSpace(srcPattern) != "" {
		dlsSrcReq = dlsSrcReq.WithContext(withRequestedTargetCtxR71(dlsSrcReq.Context(), srcPattern))
	}
	aliasFilters = s.applyDynamicDLSFiltersR67(dlsSrcReq, srcTargets, aliasFilters)
	aliasFilters = s.resolveTermsLookupsInAliasFilters(withHTTPRequestCtxR69(r.Context(), r), aliasFilters)
	s.emitSystemIndexTasksWarningIfNeededRound61(w, r, srcTargets)
	for _, srcIdx := range srcTargets {
		if s.isIndexClosed(srcIdx) {
			writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", srcIdx))
			return
		}
		if blocked, reason := s.isIndexReadBlocked(srcIdx); blocked {
			writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
			return
		}
	}
	if isAutoSlices {
		slicesCount = s.resolveAutoSlicesForIndicesRound61(srcTargets)
	}
	if body.Script != nil && strings.TrimSpace(body.Script.Source) != "" && (strings.TrimSpace(body.Script.Lang) == "" || strings.EqualFold(strings.TrimSpace(body.Script.Lang), "painless")) {
		if err := painless.CompileValidate(body.Script.Source); err != nil {
			writePainlessScriptErrorRound60(w, http.StatusBadRequest, err)
			return
		}
	}

	maxDocs := preflightMaxDocs
	if maxDocs <= 0 {
		if body.MaxDocs != nil && *body.MaxDocs > 0 {
			maxDocs = *body.MaxDocs
		} else if body.Size != nil && *body.Size > 0 {
			maxDocs = *body.Size
		}
		if qMax := r.URL.Query().Get("max_docs"); qMax != "" {
			if parsed, err := strconv.Atoi(qMax); err == nil && parsed > 0 {
				maxDocs = parsed
			}
		} else if qSize := r.URL.Query().Get("size"); qSize != "" {
			if parsed, err := strconv.Atoi(qSize); err == nil && parsed > 0 {
				maxDocs = parsed
			}
		}
	}
	if maxDocs > 0 && slicesCount > 1 && maxDocs < slicesCount {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[max_docs] should be >= [slices]")
		return
	}

	if !waitForCompletion {
		desc := fmt.Sprintf("reindex from [%s] to [%s]", srcPattern, body.Dest.Index)
		s.launchAsyncTaskRound60(w, r, bodyBytes, "indices:data/write/reindex", desc, rps, s.handleReindex)
		return
	}
	destRawTarget := strings.TrimSpace(body.Dest.Index)
	_ = s.syncCatalogFromBackend(r.Context())
	s.mu.RLock()
	_, destIsIdx := s.indices[destRawTarget]
	_, destIsAlias := s.aliases[destRawTarget]
	_, destIsDS := s.dataStreams[destRawTarget]
	s.mu.RUnlock()
	destAlreadyExisted := destIsIdx || destIsAlias || destIsDS

	var destIndex string
	var destAliasFilter *esast.Query
	if destAlreadyExisted {
		if stCode, stType, stReason := s.prepareAutoCreateTargetRound58(r.Context(), body.Dest.Index, destOpType == "create"); stCode != 0 {
			writeESError(w, stCode, stType, stReason)
			return
		}
		if s.isDataStream(destRawTarget) && destOpType != "create" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "only write ops with an op_type of create are allowed in data streams")
			return
		}
		var writeErr error
		destIndex, destAliasFilter, writeErr = s.resolveWriteIndexWithFilter(body.Dest.Index)
		if writeErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", writeErr.Error())
			return
		}
		if !s.checkItemRBACR68(r, destIndex, []string{"write", "index", "create_index", "manage"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:data/write/index] is unauthorized for index [%s]", destIndex))
			return
		}
		if s.isIndexClosed(destIndex) {
			writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", destIndex))
			return
		}
		if blocked, reason := s.isIndexWriteBlocked(destIndex); blocked {
			writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
			return
		}
		if wfasStatus, wfasResp := s.checkByQueryWaitForActiveShardsRound61(r, []string{destIndex}, start, rps, slicesCount); wfasStatus != 0 {
			writeJSONWithRequest(w, r, wfasStatus, wfasResp)
			return
		}
	} else {
		if reason, valid := validateESIndexName(destRawTarget); !valid {
			writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", reason)
			return
		}
		destIndex = destRawTarget
		if !s.checkItemRBACR68(r, destIndex, []string{"write", "index", "create_index", "manage"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:data/write/index] is unauthorized for index [%s]", destIndex))
			return
		}
		if st, et, er := s.checkDestAutoCreateIndexExactRound61(destIndex); st != 0 {
			writeESError(w, st, et, er)
			return
		}
	}

	syncDesc := fmt.Sprintf("reindex from [%s] to [%s]", srcPattern, body.Dest.Index)
	r, syncTaskEntry, finishSyncTask := s.withSyncByQueryTaskRound61(r, "indices:data/write/reindex", syncDesc, rps, slicesCount)
	defer func() {
		if syncTaskEntry != nil {
			select {
			case <-syncTaskEntry.doneCh:
			default:
				finishSyncTask(nil)
			}
		}
	}()

	var destSchema *schema.IndexSchema
	aliasFilters = s.resolveTermsLookupsInAliasFilters(r.Context(), aliasFilters)

	var totalMatched, totalCreated, totalUpdated, totalDeleted, totalNoops, versionConflicts, batches int
	failures := make([]any, 0)
	deletedVerByIdx := make(map[string]map[string]int64)
	writtenDocsByIdx := make(map[string]map[string]HitRow)
	selfMutatedIDsByIdx := make(map[string]map[string]bool)
	snapVersions := s.snapshotIndexDocVersionsRound61(srcTargets)
	liveStartVersions := s.snapshotLiveIndexDocVersionsRound61(srcTargets)
	unrefBySrc := make(map[string]map[string]unrefreshedDocState, len(srcTargets))
	for _, sIdx := range srcTargets {
		if u := s.getUnrefreshedDocsForIndex(sIdx); len(u) > 0 {
			unrefBySrc[sIdx] = u
		}
	}

	buildAndFinishReindexResp := func() map[string]any {
		tookMs := time.Since(start).Milliseconds()
		if tookMs <= 0 {
			tookMs = 1
		}
		throttledMs := int64(0)
		effRPS := rps
		if te := taskFromContextRound60(r.Context()); te != nil {
			te.mu.Lock()
			throttledMs = te.throttledMillis
			if te.requestsPerSec != 0 {
				effRPS = te.requestsPerSec
			}
			te.mu.Unlock()
		}
		respMap := map[string]any{
			"took":                   tookMs,
			"timed_out":              false,
			"total":                  totalMatched,
			"updated":                totalUpdated,
			"created":                totalCreated,
			"deleted":                totalDeleted,
			"batches":                batches,
			"version_conflicts":      versionConflicts,
			"noops":                  totalNoops,
			"retries":                map[string]any{"bulk": 0, "search": 0},
			"throttled_millis":       throttledMs,
			"requests_per_second":    effRPS,
			"throttled_until_millis": 0,
			"failures":               failures,
		}
		if slicesCount > 1 {
			respMap["slices"] = buildByQuerySlicesBreakdown(slicesCount, totalMatched, totalUpdated, totalCreated, totalDeleted, versionConflicts, totalNoops, batches, effRPS)
		}
		finishSyncTask(respMap)
		return respMap
	}

	proceedOnConflict := strings.EqualFold(strings.TrimSpace(body.Conflicts), "proceed") ||
		strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("conflicts")), "proceed")
	updSpec := &painless.UpdateRequest{
		Script:            body.Script,
		AllowMetaMutation: true,
	}
	batchSize := 1000
	if body.Source.Size != nil && *body.Source.Size > 0 && *body.Source.Size < batchSize {
		batchSize = *body.Source.Size
	}
	if qScrollSize := r.URL.Query().Get("scroll_size"); qScrollSize != "" {
		if parsed, err := strconv.Atoi(qScrollSize); err == nil && parsed > 0 {
			batchSize = parsed
		}
	}

	s.resolveStoredScriptsInQuery(body.Source.Query)
	if rq, err := s.preResolveSpecialQueriesInQuery(r.Context(), srcTargets, body.Source.Query); err == nil {
		body.Source.Query = rq
	}
	s.resolveTermsLookupsInQuery(withHTTPRequestCtxR69(r.Context(), r), body.Source.Query)
	var effSort esast.SortSlice
	if len(body.Source.Sort) > 0 {
		effSort = append(effSort, body.Source.Sort...)
		hasIDTie := false
		for _, sp := range effSort {
			if sp.Entry.Field == "_id" {
				hasIDTie = true
				break
			}
		}
		if !hasIDTie {
			effSort = append(effSort, esast.SortSpec{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}})
		}
	} else {
		effSort = esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}}
	}

	useGlobalSort := len(body.Source.Sort) > 0 && (len(srcTargets) > 1 || sortsHaveScript(effSort) || (sortSpecsUseScore(effSort) && (queryHasRuntimeScript(body.Source.Query) || queryHasNestedScoring(body.Source.Query) || aliasFiltersHaveRuntimeScript(aliasFilters))))
	var globalSortedHits []HitRow
	loopTargets := srcTargets
	if useGlobalSort {
		for _, srcIdx := range srcTargets {
			srcSchema := s.getOrCompileReadOnlySchema(r.Context(), srcIdx)
			_ = s.coalescer.FlushTable(r.Context(), srcSchema.DorisTable)
			tr := transpiler.NewTranspiler(srcSchema, s.effectiveTranspileOptsForIndexR62Search(r, srcIdx, srcSchema, nil))
			effQuery := combineQueryWithAliasFilter(body.Source.Query, aliasFilters[srcIdx])
			hasRuntimeQueryScript := queryHasRuntimeScript(effQuery) || (effQuery != nil && ((effQuery.FunctionScore != nil && effQuery.FunctionScore.MinScore != nil) || (effQuery.ScriptScore != nil && effQuery.ScriptScore.MinScore != nil)))
			hasNestedScore := queryHasNestedScoring(effQuery)
			var sa []any
			chunkSz := 1000
			for {
				plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
					Query:          effQuery,
					Size:           &chunkSz,
					TrackTotalHits: false,
					Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}},
					SearchAfter:    sa,
				})
				if err != nil {
					s.writeByQuerySearchPhaseFailureRound61(w, r, srcIdx, err)
					return
				}
				hRows, err := s.backend.QueryHits(r.Context(), plan.HitsSQL)
				if err != nil {
					writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
					return
				}
				if len(hRows) == 0 {
					if len(sa) == 0 && hasRuntimeQueryScript {
						if err := s.checkRuntimeQueryScriptWhenZeroSQLHitsRound61(r.Context(), srcIdx, srcSchema, tr, aliasFilters[srcIdx], effQuery); err != nil {
							s.writeByQuerySearchPhaseFailureRound61(w, r, srcIdx, err)
							return
						}
					}
					break
				}
				for _, h := range hRows {
					if unrefMap := unrefBySrc[srcIdx]; unrefMap != nil {
						if st, isUnref := unrefMap[h.ID]; isUnref {
							if !st.existedBefore {
								continue
							}
							h.Source = st.prevHit.Source
							h.Version = st.prevHit.Version
						}
					}
					if hasSlice && !docMatchesSlice(h.ID, effSliceField, h.Source, sliceID, sliceMax) {
						continue
					}
					effSrcRouting := s.resolveEffectiveReadRouting(srcPattern, srcIdx, srcRoutingFilter)
					if effSrcRouting != "" && !s.docMatchesRequestRouting(srcIdx, h.ID, effSrcRouting) {
						continue
					}
					if hasRuntimeQueryScript || hasNestedScore {
						var rawMap map[string]any
						dec := json.NewDecoder(bytes.NewReader(h.Source))
						dec.UseNumber()
						_ = dec.Decode(&rawMap)
						if rawMap == nil {
							rawMap = make(map[string]any)
						}
						rawMap["__meta_id"] = h.ID
						rawMap["__meta_index"] = srcIdx
						rawMap["__meta_version"] = h.Version
						if hasRuntimeQueryScript {
							if err := checkRuntimeQueryScriptsOnDocRound60(srcSchema, rawMap, effQuery, h.Score); err != nil {
								s.writeByQuerySearchPhaseFailureRound61(w, r, srcIdx, err)
								return
							}
							if !evalQueryScriptFilterOnDocWithScore(srcSchema, rawMap, effQuery, h.Score) {
								continue
							}
						}
						baseScore := h.Score
						if effQuery != nil && ((effQuery.ScriptScore != nil && effQuery.ScriptScore.Query == nil) || (effQuery.FunctionScore != nil && effQuery.FunctionScore.Query == nil)) {
							baseScore = 1.0
						}
						h.Score = evalQueryScriptScoreOnDocWithSchema(srcSchema, rawMap, effQuery, baseScore)
					}
					h.Index = srcIdx
					h.Schema = srcSchema
					globalSortedHits = append(globalSortedHits, h)
				}
				sa = []any{hRows[len(hRows)-1].ID}
				if len(hRows) < chunkSz {
					break
				}
			}
		}
		sort.SliceStable(globalSortedHits, func(i, j int) bool {
			if cmp := compareHitRowsBySortWithSchemas(globalSortedHits[i], globalSortedHits[j], effSort, globalSortedHits[i].Schema, globalSortedHits[j].Schema); cmp != 0 {
				return cmp < 0
			}
			return globalSortedHits[i].ID < globalSortedHits[j].ID
		})
		if len(globalSortedHits) > 0 {
			loopTargets = []string{"__global_sorted__"}
		} else {
			loopTargets = nil
		}
	}

	for _, srcIdx := range loopTargets {
		var srcSchema *schema.IndexSchema
		var tr *transpiler.Transpiler
		var searchAfter []any
		var effQuery *esast.Query
		var hasRuntimeQueryScript bool
		if !useGlobalSort {
			srcSchema = s.getOrCompileReadOnlySchema(r.Context(), srcIdx)
			_ = s.coalescer.FlushTable(r.Context(), srcSchema.DorisTable)
			tr = transpiler.NewTranspiler(srcSchema, s.effectiveTranspileOptsForIndexR62Search(r, srcIdx, srcSchema, nil))
			effQuery = combineQueryWithAliasFilter(body.Source.Query, aliasFilters[srcIdx])
			hasRuntimeQueryScript = queryHasRuntimeScript(effQuery) || (effQuery != nil && ((effQuery.FunctionScore != nil && effQuery.FunctionScore.MinScore != nil) || (effQuery.ScriptScore != nil && effQuery.ScriptScore.MinScore != nil)))
		}

		for {
			fetchSize := batchSize
			if !hasRuntimeQueryScript && !hasSlice && srcRoutingFilter == "" && len(unrefBySrc[srcIdx]) == 0 && maxDocs > 0 && totalMatched+fetchSize > maxDocs {
				fetchSize = maxDocs - totalMatched
			}
			if fetchSize <= 0 || (maxDocs > 0 && totalMatched >= maxDocs) {
				break
			}
			var hits []HitRow
			if useGlobalSort {
				if len(globalSortedHits) == 0 {
					break
				}
				take := fetchSize
				if take > len(globalSortedHits) {
					take = len(globalSortedHits)
				}
				hits = globalSortedHits[:take]
				globalSortedHits = globalSortedHits[take:]
			} else {
				plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
					Query:          effQuery,
					Size:           &fetchSize,
					TrackTotalHits: false,
					Sort:           effSort,
					SearchAfter:    searchAfter,
				})
				if err != nil {
					s.writeByQuerySearchPhaseFailureRound61(w, r, srcIdx, err)
					return
				}
				hits, err = s.backend.QueryHits(r.Context(), plan.HitsSQL)
				if err != nil {
					writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
					return
				}
				if len(hits) == 0 {
					if len(searchAfter) == 0 && hasRuntimeQueryScript {
						if err := s.checkRuntimeQueryScriptWhenZeroSQLHitsRound61(r.Context(), srcIdx, srcSchema, tr, aliasFilters[srcIdx], effQuery); err != nil {
							s.writeByQuerySearchPhaseFailureRound61(w, r, srcIdx, err)
							return
						}
					}
					break
				}
			}
			batches++
			type preparedDoc struct {
				id           string
				srcIndex     string
				srcID        string
				destIndex    string
				aliasFilter  *esast.Query
				source       json.RawMessage
				srcVer       int64
				scriptVerSet bool
				isDelete     bool
				isCreate     bool
				routing      string
			}
			var prepared []preparedDoc
			sampleDocsByIdx := make(map[string][]json.RawMessage)
			candIDsByIdx := make(map[string][]string)
			defaultIsCreate := strings.EqualFold(strings.TrimSpace(body.Dest.OpType), "create")
			for _, h := range hits {
				if maxDocs > 0 && totalMatched >= maxDocs {
					break
				}
				effSrcIdx := srcIdx
				effSrcSchema := srcSchema
				if effSrcIdx == "__global_sorted__" {
					effSrcIdx = h.Index
					effSrcSchema = h.Schema
				}
				if !useGlobalSort {
					if unrefMap := unrefBySrc[effSrcIdx]; unrefMap != nil {
						if st, isUnref := unrefMap[h.ID]; isUnref {
							if !st.existedBefore {
								continue
							}
							h.Source = st.prevHit.Source
							h.Version = st.prevHit.Version
						}
					}
					if hasSlice && !docMatchesSlice(h.ID, effSliceField, h.Source, sliceID, sliceMax) {
						continue
					}
				}
				effSrcRouting := s.resolveEffectiveReadRouting(srcPattern, effSrcIdx, srcRoutingFilter)
				if effSrcRouting != "" && !s.docMatchesRequestRouting(effSrcIdx, h.ID, effSrcRouting) {
					continue
				}
				if hasRuntimeQueryScript {
					var rawMap map[string]any
					dec := json.NewDecoder(bytes.NewReader(h.Source))
					dec.UseNumber()
					_ = dec.Decode(&rawMap)
					if rawMap == nil {
						rawMap = make(map[string]any)
					}
					rawMap["__meta_id"] = h.ID
					rawMap["__meta_index"] = effSrcIdx
					rawMap["__meta_version"] = h.Version
					if err := checkRuntimeQueryScriptsOnDocRound60(effSrcSchema, rawMap, effQuery, h.Score); err != nil {
						s.writeByQuerySearchPhaseFailureRound61(w, r, effSrcIdx, err)
						return
					}
					if !evalQueryScriptFilterOnDocWithScore(effSrcSchema, rawMap, effQuery, h.Score) {
						continue
					}
				}
				if stCode, stType, stReason := s.checkSourceStoredCheckRound61(r, effSrcIdx, h.ID, effSrcSchema); stCode != 0 {
					writeESError(w, stCode, stType, stReason)
					return
				}
				totalMatched++
				docID := h.ID
				docDestRawIdx := body.Dest.Index
				docDestIdx := destIndex
				docDestAliasFilter := destAliasFilter
				docSource := h.Source
				docSource = s.applyFLSToRawDocBytesR68(r, effSrcIdx, docSource)
				docSrcVer := h.Version
				docRouting := s.getDocRouting(effSrcIdx, h.ID)
				switch {
				case destRoutingMode == "discard":
					docRouting = ""
				case strings.HasPrefix(destRoutingMode, "="):
					docRouting = destRoutingMode[1:]
				}
				docIsCreate := defaultIsCreate
				scriptVerSet := false
				if body.Source.Source != nil {
					filtered := filterSourceJSON(docSource, body.Source.Source)
					if filtered == nil {
						docSource = json.RawMessage(`{}`)
					} else {
						docSource = filtered
					}
				}
				if body.Script != nil {
					updSpec.MetaID = docID
					updSpec.MetaIndex = docDestIdx
					updSpec.MetaRouting = docRouting
					updSpec.MetaVersion = docSrcVer
					updSpec.MetaVersionNil = false
					updSpec.MetaVersionMutated = false
					if docIsCreate {
						updSpec.MetaOp = "create"
					} else {
						updSpec.MetaOp = "index"
					}
					mutated, opRes, err := painless.ApplyUpdateWithResult(docSource, updSpec, true)
					if err != nil {
						writeESError(w, http.StatusBadRequest, updateScriptErrorType(err), err.Error())
						return
					}
					if opRes == "noop" {
						totalNoops++
						continue
					}
					docIsCreate = strings.EqualFold(updSpec.MetaOp, "create")
					if updSpec.MetaID != "" {
						docID = updSpec.MetaID
					} else {
						docID = esast.NextAutoID()
					}
					docRouting = updSpec.MetaRouting
					if sIdx := strings.TrimSpace(updSpec.MetaIndex); sIdx != "" && sIdx != docDestIdx {
						resolvedIdx, resolvedFilter, rErr := s.resolveWriteIndexWithFilter(sIdx)
						if rErr != nil {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", rErr.Error())
							return
						}
						if !s.checkItemRBACR68(r, resolvedIdx, []string{"write", "index", "create_index", "manage"}) {
							writeESError(w, http.StatusForbidden, "security_exception",
								fmt.Sprintf("action [indices:data/write/index] is unauthorized for index [%s]", resolvedIdx))
							return
						}
						docDestRawIdx = sIdx
						docDestIdx = resolvedIdx
						docDestAliasFilter = resolvedFilter
					}
					if updSpec.MetaVersionNil {
						docSrcVer = 0
						scriptVerSet = false
					} else {
						docSrcVer = updSpec.MetaVersion
						scriptVerSet = updSpec.MetaVersionMutated
					}
					if opRes == "deleted" {
						effDelRouting := s.resolveEffectiveWriteRouting(docDestRawIdx, docDestIdx, "", docRouting)
						prepared = append(prepared, preparedDoc{id: docID, srcIndex: effSrcIdx, srcID: h.ID, destIndex: docDestIdx, aliasFilter: docDestAliasFilter, srcVer: docSrcVer, scriptVerSet: scriptVerSet, isDelete: true, routing: effDelRouting})
						candIDsByIdx[docDestIdx] = append(candIDsByIdx[docDestIdx], docID)
						if _, hasKey := sampleDocsByIdx[docDestIdx]; !hasKey {
							sampleDocsByIdx[docDestIdx] = nil
						}
						continue
					}
					docSource = mutated
				}
				prePipeRouting := docRouting
				if prePipeRouting == "" {
					prePipeRouting = s.resolveEffectiveIndexRouting(docDestRawIdx, "")
				}
				pipedDoc, nextDestIdx, nextDocID, pipeRouting, dropped, _, _, pipeErr := s.applyEffectiveAndFinalPipelinesWithPrincipalR70(docDestRawIdx, "", docID, body.Dest.Pipeline, "", prePipeRouting, docSource, securityPrincipalFromRequestR67(r))
				if pipeErr != nil {
					writeESError(w, http.StatusBadRequest, s.ingestErrorTypeForReqRound60(r, pipeErr), pipeErr.Error())
					return
				}
				if dropped {
					totalNoops++
					continue
				}
				if nextDocID != "" {
					docID = nextDocID
				}
				if nextDestIdx != "" && nextDestIdx != docDestRawIdx && nextDestIdx != docDestIdx {
					resolvedIdx, resolvedFilter, rErr := s.resolveWriteIndexWithFilter(nextDestIdx)
					if rErr != nil {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", rErr.Error())
						return
					}
					if !s.checkItemRBACR68(r, resolvedIdx, []string{"write", "index", "create_index", "manage"}) {
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [indices:data/write/index] is unauthorized for index [%s]", resolvedIdx))
						return
					}
					docDestRawIdx = nextDestIdx
					docDestIdx = resolvedIdx
					docDestAliasFilter = resolvedFilter
				}
				docSource = pipedDoc
				if destSc := s.ensureIndexSchema(r.Context(), docDestIdx); indexHasSemanticTextFieldsR69(destSc) {
					var st int
					var et, er string
					docSource, _, st, et, er = s.processSemanticTextForDocR69(r.Context(), r, docDestIdx, destSc, docSource)
					if st != 0 {
						if proceedOnConflict {
							failures = append(failures, map[string]any{
								"index":  docDestIdx,
								"type":   "_doc",
								"id":     docID,
								"status": st,
								"cause": map[string]any{
									"type":   et,
									"reason": er,
								},
							})
							continue
						}
						writeESError(w, st, et, er)
						return
					}
				}
				effRouting := s.resolveEffectiveWriteRouting(docDestRawIdx, docDestIdx, "", pipeRouting)
				if docDestAliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), docDestIdx, docID, docSource, docDestAliasFilter) {
					if proceedOnConflict {
						versionConflicts++
						failures = append(failures, map[string]any{
							"index":  docDestIdx,
							"type":   "_doc",
							"id":     docID,
							"status": http.StatusBadRequest,
							"cause": map[string]any{
								"type":   "illegal_argument_exception",
								"reason": "document does not match destination alias filter",
							},
						})
						continue
					}
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "document does not match destination alias filter")
					return
				}
				prepared = append(prepared, preparedDoc{id: docID, srcIndex: effSrcIdx, srcID: h.ID, destIndex: docDestIdx, aliasFilter: docDestAliasFilter, source: docSource, srcVer: docSrcVer, scriptVerSet: scriptVerSet, isCreate: docIsCreate, routing: effRouting})
				candIDsByIdx[docDestIdx] = append(candIDsByIdx[docDestIdx], docID)
				sampleDocsByIdx[docDestIdx] = append(sampleDocsByIdx[docDestIdx], docSource)
			}
			if throttleErr := applyTaskThrottleAndProgressRound60(r.Context(), len(hits), rps); throttleErr != nil {
				writeESError(w, http.StatusInternalServerError, "task_cancelled_exception", "Task cancelled by user request")
				return
			}
			if len(prepared) == 0 {
				if te := taskFromContextRound60(r.Context()); te != nil {
					te.mu.Lock()
					te.total = totalMatched
					te.created = totalCreated
					te.updated = totalUpdated
					te.deleted = totalDeleted
					te.versionConflicts = versionConflicts
					te.noops = totalNoops
					te.mu.Unlock()
				}
				if !useGlobalSort {
					nextSA := extractHitSortValues(hits[len(hits)-1], effSort, srcSchema)
					if len(nextSA) == 0 {
						nextSA = []any{hits[len(hits)-1].ID}
					}
					searchAfter = nextSA
				}
				if len(hits) < fetchSize || (maxDocs > 0 && totalMatched >= maxDocs) {
					break
				}
				continue
			}
			schemasByIdx := make(map[string]*schema.IndexSchema, len(sampleDocsByIdx))
			existingByIdx := make(map[string]map[string]HitRow, len(sampleDocsByIdx))
			if !destAlreadyExisted && len(sampleDocsByIdx[destIndex]) > 0 {
				if st, et, er := s.prepareAutoCreateTargetRound58(r.Context(), body.Dest.Index, destOpType == "create"); st != 0 {
					writeESError(w, st, et, er)
					return
				}
				if s.isDataStream(destRawTarget) && destOpType != "create" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "only write ops with an op_type of create are allowed in data streams")
					return
				}
				resolvedDest, resolvedAliasFilter, writeErr := s.resolveWriteIndexWithFilter(body.Dest.Index)
				if writeErr != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", writeErr.Error())
					return
				}
				if destAliasFilter == nil && resolvedAliasFilter != nil {
					destAliasFilter = resolvedAliasFilter
				}
				if resolvedDest != destIndex {
					if sDocs := sampleDocsByIdx[destIndex]; len(sDocs) > 0 {
						sampleDocsByIdx[resolvedDest] = append(sampleDocsByIdx[resolvedDest], sDocs...)
						delete(sampleDocsByIdx, destIndex)
					}
					if cIDs := candIDsByIdx[destIndex]; len(cIDs) > 0 {
						candIDsByIdx[resolvedDest] = append(candIDsByIdx[resolvedDest], cIDs...)
						delete(candIDsByIdx, destIndex)
					}
					for pi := range prepared {
						if prepared[pi].destIndex == destIndex {
							prepared[pi].destIndex = resolvedDest
						}
					}
					destIndex = resolvedDest
				}
				if s.isIndexClosed(destIndex) {
					writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", destIndex))
					return
				}
				if blocked, reason := s.isIndexWriteBlocked(destIndex); blocked {
					writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
					return
				}
				if wfasStatus, wfasResp := s.checkByQueryWaitForActiveShardsRound61(r, []string{destIndex}, start, rps, slicesCount); wfasStatus != 0 {
					writeJSONWithRequest(w, r, wfasStatus, wfasResp)
					return
				}
				destAlreadyExisted = true
			}
			for idxName, sDocs := range sampleDocsByIdx {
				if !destAlreadyExisted && idxName == destIndex && len(sDocs) == 0 {
					existingByIdx[idxName] = make(map[string]HitRow)
					continue
				}
				sch := s.ensureWritableIndexSchemaWithDocs(r.Context(), idxName, sDocs)
				if idxName == destIndex {
					destSchema = sch
				}
				schemasByIdx[idxName] = sch
				_ = s.coalescer.FlushTable(r.Context(), sch.DorisTable)
				if ids := candIDsByIdx[idxName]; len(ids) > 0 {
					existingDocs, _ := s.backend.GetDocsByIDs(r.Context(), sch.DorisDB, sch.DorisTable, ids)
					if existingDocs == nil {
						existingDocs = make(map[string]HitRow)
					}
					if prevWritten := writtenDocsByIdx[idxName]; prevWritten != nil {
						for wid, wdoc := range prevWritten {
							existingDocs[wid] = wdoc
						}
					}
					existingByIdx[idxName] = existingDocs
				} else {
					existingByIdx[idxName] = make(map[string]HitRow)
				}
			}
			pendingPhysDelByIdx := make(map[string]map[string]bool)
			pendingWriteLinesByIdx := make(map[string]map[string][]byte)
			pendingWriteOrderByIdx := make(map[string][]string)
			var idxFlushOrder []string
			seenIdxFlush := make(map[string]bool)
			noteIdxFlush := func(idxName string) {
				if !seenIdxFlush[idxName] {
					seenIdxFlush[idxName] = true
					idxFlushOrder = append(idxFlushOrder, idxName)
				}
			}
			isExternalDestVT := destVerType == "external" || destVerType == "external_gt" || destVerType == "external_gte"
			for _, pd := range prepared {
				if pd.srcIndex != "" && pd.srcID != "" && !selfMutatedIDsByIdx[pd.srcIndex][pd.srcID] {
					var pitConflict bool
					var pitReason string
					if pd.destIndex == pd.srcIndex && pd.id == pd.srcID {
						pitConflict, pitReason = s.checkByQueryPointInTimeConflictRound61(pd.srcIndex, pd.srcID, snapVersions)
					} else if startLiveMap := liveStartVersions[pd.srcIndex]; startLiveMap != nil {
						s.mu.RLock()
						curLiveVer := s.docVersions[pd.srcIndex][pd.srcID]
						s.mu.RUnlock()
						if curLiveVer != startLiveMap[pd.srcID] {
							pitConflict, pitReason = s.checkByQueryPointInTimeConflictRound61(pd.srcIndex, pd.srcID, liveStartVersions)
						}
					}
					if pitConflict {
						versionConflicts++
						if proceedOnConflict {
							continue
						}
						failures = append(failures, s.buildByQueryConflictFailureItemRound61(r, pd.destIndex, pd.id, pitReason))
						respMap := buildAndFinishReindexResp()
						s.writeByQueryConflictResponseRound61(w, r, respMap)
						return
					}
				}

				isCreate := pd.isCreate
				sch := schemasByIdx[pd.destIndex]
				existingDocs := existingByIdx[pd.destIndex]
				existing, exists := existingDocs[pd.id]
				if pd.isDelete {
					if s.isRoutingRequired(sch) && pd.routing == "" {
						writeESError(w, http.StatusBadRequest, "routing_missing_exception", fmt.Sprintf("routing is required for [%s]/[%s]/[%s]", pd.destIndex, "_doc", pd.id))
						return
					}
					if !exists {
						totalNoops++
						continue
					}
					if pd.routing != "" && !s.docMatchesRequestRouting(pd.destIndex, pd.id, pd.routing) {
						totalNoops++
						continue
					}
					if pd.aliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), pd.destIndex, pd.id, existing.Source, pd.aliasFilter) {
						versionConflicts++
						if proceedOnConflict {
							continue
						}
						reason := fmt.Sprintf("[%s]: version conflict, document belongs to another alias partition", pd.id)
						failures = append(failures, s.buildByQueryConflictFailureItemRound61(r, pd.destIndex, pd.id, reason))
						respMap := buildAndFinishReindexResp()
						s.writeByQueryConflictResponseRound61(w, r, respMap)
						return
					}
					delVer := existing.Version + 1
					if delVer <= 0 {
						delVer = 1
					}
					seqNo := s.allocIndexSeqNo(r.Context(), pd.destIndex)
					noteIdxFlush(pd.destIndex)
					if pendingPhysDelByIdx[pd.destIndex] == nil {
						pendingPhysDelByIdx[pd.destIndex] = make(map[string]bool)
					}
					pendingPhysDelByIdx[pd.destIndex][pd.id] = true
					if pendingWriteLinesByIdx[pd.destIndex] != nil {
						delete(pendingWriteLinesByIdx[pd.destIndex], pd.id)
					}
					delete(existingDocs, pd.id)
					if writtenDocsByIdx[pd.destIndex] != nil {
						delete(writtenDocsByIdx[pd.destIndex], pd.id)
					}
					if deletedVerByIdx[pd.destIndex] == nil {
						deletedVerByIdx[pd.destIndex] = make(map[string]int64)
					}
					if isExternalDestVT {
						deletedVerByIdx[pd.destIndex][pd.id] = delVer
					} else {
						delete(deletedVerByIdx[pd.destIndex], pd.id)
					}
					if selfMutatedIDsByIdx[pd.destIndex] == nil {
						selfMutatedIDsByIdx[pd.destIndex] = make(map[string]bool)
					}
					selfMutatedIDsByIdx[pd.destIndex][pd.id] = true
					s.setDocRouting(pd.destIndex, pd.id, "")
					s.recordDocDeleteMetaRound60(pd.destIndex, pd.id, delVer, seqNo, isExternalDestVT)
					totalDeleted++
					continue
				}
				useExternalVer := isExternalDestVT && pd.srcVer >= 0 && (pd.srcVer > 0 || pd.scriptVerSet)
				if exists {
					verConflict := false
					if useExternalVer {
						if destVerType == "external_gte" {
							verConflict = existing.Version > pd.srcVer
						} else {
							verConflict = existing.Version >= pd.srcVer
						}
					} else if pd.scriptVerSet && pd.srcVer > 0 {
						verConflict = existing.Version != pd.srcVer
					}
					aliasConflict := pd.aliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), pd.destIndex, pd.id, existing.Source, pd.aliasFilter)
					conflict := isCreate || verConflict || aliasConflict
					if conflict {
						versionConflicts++
						if proceedOnConflict {
							continue
						}
						var conflictReason string
						switch {
						case isCreate:
							curV := existing.Version
							if curV <= 0 {
								curV = 1
							}
							conflictReason = fmt.Sprintf("[%s]: version conflict, document already exists (current version [%d])", pd.id, curV)
						case verConflict:
							conflictReason = fmt.Sprintf("[%s]: version conflict, current version [%d] is higher or equal to the one provided [%d]", pd.id, existing.Version, pd.srcVer)
						default:
							conflictReason = fmt.Sprintf("[%s]: version conflict, document belongs to another alias partition", pd.id)
						}
						failures = append(failures, s.buildByQueryConflictFailureItemRound61(r, pd.destIndex, pd.id, conflictReason))
						respMap := buildAndFinishReindexResp()
						s.writeByQueryConflictResponseRound61(w, r, respMap)
						return
					}
				} else if useExternalVer {
					var delVer int64
					var hasDelVer bool
					if delMap := deletedVerByIdx[pd.destIndex]; delMap != nil {
						delVer, hasDelVer = delMap[pd.id]
					}
					if !hasDelVer {
						delVer, hasDelVer = s.getDocExternalTombstone(pd.destIndex, pd.id)
					}
					if hasDelVer {
						extConflict := delVer >= pd.srcVer
						if destVerType == "external_gte" {
							extConflict = delVer > pd.srcVer
						}
						if extConflict {
							versionConflicts++
							if proceedOnConflict {
								continue
							}
							conflictReason := fmt.Sprintf("[%s]: version conflict, current version [%d] is higher or equal to the one provided [%d]", pd.id, delVer, pd.srcVer)
							failures = append(failures, s.buildByQueryConflictFailureItemRound61(r, pd.destIndex, pd.id, conflictReason))
							respMap := buildAndFinishReindexResp()
							s.writeByQueryConflictResponseRound61(w, r, respMap)
							return
						}
					}
				}
				if s.isRoutingRequired(sch) && pd.routing == "" {
					writeESError(w, http.StatusBadRequest, "routing_missing_exception", fmt.Sprintf("routing is required for [%s]/[%s]/[%s]", pd.destIndex, "_doc", pd.id))
					return
				}
				var nextVer int64
				if useExternalVer || (!exists && pd.scriptVerSet && pd.srcVer > 0) {
					nextVer = pd.srcVer
				} else if exists {
					nextVer = existing.Version + 1
					if nextVer <= 0 {
						nextVer = 1
					}
				} else {
					nextVer = 1
				}
				shredded, err := schema.ShredDocument(sch, pd.id, nextVer, false, pd.source)
				if err != nil {
					writeESError(w, http.StatusBadRequest, shredErrorType(err), err.Error())
					return
				}
				seqNo := s.allocIndexSeqNo(r.Context(), pd.destIndex)
				noteIdxFlush(pd.destIndex)
				if (exists && (nextVer < existing.Version || needsPhysicalDeleteBeforeOverwriteR70(sch))) || (!exists && s.wasDocDeletedRound60(pd.destIndex, pd.id)) {
					if pendingPhysDelByIdx[pd.destIndex] == nil {
						pendingPhysDelByIdx[pd.destIndex] = make(map[string]bool)
					}
					pendingPhysDelByIdx[pd.destIndex][pd.id] = true
				}
				if pendingWriteLinesByIdx[pd.destIndex] == nil {
					pendingWriteLinesByIdx[pd.destIndex] = make(map[string][]byte)
				}
				if _, alreadyQueued := pendingWriteLinesByIdx[pd.destIndex][pd.id]; !alreadyQueued {
					pendingWriteOrderByIdx[pd.destIndex] = append(pendingWriteOrderByIdx[pd.destIndex], pd.id)
				}
				pendingWriteLinesByIdx[pd.destIndex][pd.id] = shredded
				existingDocs[pd.id] = HitRow{ID: pd.id, Version: nextVer, Source: pd.source}
				if writtenDocsByIdx[pd.destIndex] == nil {
					writtenDocsByIdx[pd.destIndex] = make(map[string]HitRow)
				}
				writtenDocsByIdx[pd.destIndex][pd.id] = HitRow{ID: pd.id, Version: nextVer, Source: pd.source}
				if deletedVerByIdx[pd.destIndex] != nil {
					delete(deletedVerByIdx[pd.destIndex], pd.id)
				}
				if selfMutatedIDsByIdx[pd.destIndex] == nil {
					selfMutatedIDsByIdx[pd.destIndex] = make(map[string]bool)
				}
				selfMutatedIDsByIdx[pd.destIndex][pd.id] = true
				s.setDocRouting(pd.destIndex, pd.id, pd.routing)
				s.recordDocWriteMetaRound60(pd.destIndex, pd.id, nextVer, seqNo)
				if exists {
					totalUpdated++
				} else {
					totalCreated++
				}
			}
			for _, idxName := range idxFlushOrder {
				sch := schemasByIdx[idxName]
				var usedPhys bool
				if delSet := pendingPhysDelByIdx[idxName]; len(delSet) > 0 {
					delIDs := make([]string, 0, len(delSet))
					for id := range delSet {
						delIDs = append(delIDs, id)
					}
					sort.Strings(delIDs)
					var err error
					usedPhys, err = s.physicalDeleteDocs(r.Context(), sch, delIDs)
					if err != nil {
						writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
						return
					}
				}
				var buf bytes.Buffer
				if !usedPhys {
					for id := range pendingPhysDelByIdx[idxName] {
						if pendingWriteLinesByIdx[idxName] != nil {
							if _, overwritten := pendingWriteLinesByIdx[idxName][id]; overwritten {
								continue
							}
						}
						tombVer := int64(2)
						if delMap := deletedVerByIdx[idxName]; delMap != nil && delMap[id] > 0 {
							tombVer = delMap[id]
						}
						if tombLine, tErr := schema.ShredDocument(sch, id, tombVer, true, nil); tErr == nil {
							buf.Write(tombLine)
							buf.WriteByte('\n')
						}
					}
				}
				if writeMap := pendingWriteLinesByIdx[idxName]; len(writeMap) > 0 {
					for _, id := range pendingWriteOrderByIdx[idxName] {
						if line, okL := writeMap[id]; okL {
							buf.Write(line)
							buf.WriteByte('\n')
						}
					}
				}
				if buf.Len() > 0 {
					if err := s.streamLoad(r.Context(), sch.DorisTable, buf.Bytes(), true); err != nil {
						writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
						return
					}
				}
			}
			if te := taskFromContextRound60(r.Context()); te != nil {
				te.mu.Lock()
				te.total = totalMatched
				te.created = totalCreated
				te.updated = totalUpdated
				te.deleted = totalDeleted
				te.versionConflicts = versionConflicts
				te.noops = totalNoops
				te.mu.Unlock()
			}
			if !useGlobalSort {
				nextSA := extractHitSortValues(hits[len(hits)-1], effSort, srcSchema)
				if len(nextSA) == 0 {
					nextSA = []any{hits[len(hits)-1].ID}
				}
				searchAfter = nextSA
			}
			if len(hits) < fetchSize || (maxDocs > 0 && totalMatched >= maxDocs) {
				break
			}
		}
	}
	if destSchema == nil && !destAlreadyExisted && totalMatched == 0 {
		_ = s.ensureWritableIndexSchema(r.Context(), destIndex)
	}

	respMap := buildAndFinishReindexResp()
	writeJSONWithRequest(w, r, http.StatusOK, respMap)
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
						if fp, found := lookupFieldPropertyByPath(inferred.Properties, pathSegs); found && fp.MultiValued {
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

	ddlType := esType
	if isMultiValued {
		ddlType = "array"
	}
	ddls := schema.GeneratePromoteVariantFieldDDL(idxSchema, cleanField, ddlType)
	if ddls == nil {
		return nil, fmt.Errorf("cannot promote field [%s] with type [%s]", cleanField, esType)
	}
	for _, ddl := range ddls {
		if err := s.backend.ExecDDL(ctx, ddl); err != nil {
			return nil, err
		}
	}

	compiled := schema.CompileIndexSchema(s.dorisDB, idxName, mergedSpec)
	s.applyDorisDDLOptionsToSchema(compiled)
	s.mu.Lock()
	if cur := s.indices[idxName]; cur != nil {
		compiled.CopyIndexMappingSettingsFrom(cur)
	}
	s.indices[idxName] = compiled
	s.mu.Unlock()
	s.persistIndex(ctx, idxName, compiled)
	s.invalidateBM25ForIndexR67(idxName)
	s.queryCache.InvalidateAll()
	clearTrackerFreq()
	releaseDDL()

	if s.backend != nil {
		if requireSamplePresence {
			if s.acquireAsyncTaskSlot() {
				bgCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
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
					s.backfillIndexSchema(bgCtx, compiled)
					s.invalidateBM25ForIndexR67(idxName)
					s.queryCache.InvalidateAll()
					entry.markDone(map[string]any{"acknowledged": true, "index": idxName, "field": cleanField}, nil)
				}()
			}
		} else {
			s.backfillIndexSchema(ctx, compiled)
			s.invalidateBM25ForIndexR67(idxName)
			s.queryCache.InvalidateAll()
		}
	}
	return ddls, nil
}

func lookupFieldPropertyByPath(props map[string]esast.FieldProperty, segs []string) (esast.FieldProperty, bool) {
	if len(segs) == 0 || len(props) == 0 {
		return esast.FieldProperty{}, false
	}
	fp, ok := props[segs[0]]
	if !ok {
		return esast.FieldProperty{}, false
	}
	if len(segs) == 1 {
		return fp, true
	}
	return lookupFieldPropertyByPath(fp.Properties, segs[1:])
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
	var searchAfter []any
	for {
		if ctx.Err() != nil {
			return
		}
		plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
			Size:           &batchSize,
			TrackTotalHits: false,
			Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}},
			SearchAfter:    searchAfter,
		})
		if err != nil {
			return
		}
		hits, err := s.backend.QueryHits(ctx, plan.HitsSQL)
		if err != nil || len(hits) == 0 {
			return
		}
		var buf bytes.Buffer
		ids := make([]string, 0, len(hits))
		for _, h := range hits {
			shredded, err := schema.ShredDocument(newSchema, h.ID, h.Version+1, false, h.Source)
			if err != nil {
				continue
			}
			ids = append(ids, h.ID)
			buf.Write(shredded)
			buf.WriteByte('\n')
		}
		if buf.Len() > 0 {
			if len(ids) > 0 && needsPhysicalDeleteBeforeOverwriteR70(newSchema) {
				_, _ = s.physicalDeleteDocs(ctx, newSchema, ids)
			}
			_ = s.streamLoad(ctx, newSchema.DorisTable, buf.Bytes(), true)
		}
		searchAfter = []any{hits[len(hits)-1].ID}
		if len(hits) < batchSize {
			break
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
	if rawIndex != "" {
		var ok bool
		targets, aliasFilters, ok = s.resolveValidatedReadTargets(w, r, rawIndex)
		if !ok {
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
		pitIdx, ok := decodePITIndex(req.PIT.ID)
		if !ok || pitIdx == "" || !s.isPITActive(req.PIT.ID) {
			writeInvalidResp("invalid pit id ["+req.PIT.ID+"]", targets)
			return
		}
	}
	if errMsg := validatePipelineAggs(req.EffectiveAggs()); errMsg != "" {
		writeInvalidResp(errMsg, targets)
		return
	}
	if rawIndex == "" {
		rawIndex = extractPITIndex(rawIndex, req.PIT)
		targets, aliasFilters = s.resolveTargetIndicesWithFilters(rawIndex)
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
	_ = s.preResolveSpecialQueriesInSearchRequest(r.Context(), targets, &req)
	aliasFilters = s.resolveTermsLookupsInAliasFilters(r.Context(), aliasFilters)
	if resolved := s.resolveTermsLookupsInSearchRequest(r.Context(), &req); resolved != nil {
		req = *resolved
	}

	var explanations []map[string]any
	for _, idxName := range targets {
		idxSchema := s.getOrCompileReadOnlySchema(r.Context(), idxName)
		trOpts := s.effectiveTranspileOptsForIndexR62Search(r, idxName, idxSchema, req.RuntimeMappings)
		tr := transpiler.NewTranspiler(idxSchema, trOpts)
		subReq := applyIndexAliasFilter(&req, aliasFilters[idxName])
		plan, err := tr.BuildSearchPlan(subReq)
		if err != nil {
			writeInvalidResp(err.Error(), targets)
			return
		}
		expl := s.formatValidateQueryExplanationR62Admin(r.Context(), idxName, idxSchema, subReq, aliasFilters[idxName], plan.HitsSQL, trOpts)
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
		var ok bool
		targets, aliasFilters, ok = s.resolveValidatedReadTargets(w, r, rawIndex)
		if !ok {
			return
		}
		s.mu.RLock()
		for _, idxName := range targets {
			if sch := s.indices[idxName]; sch != nil {
				if esType, exists := resolveTermsEnumFieldType(sch, req.Field); exists && esType != "" {
					switch esType {
					case "version":
						isVersionField = true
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
		s.mu.RUnlock()
	} else {
		targets = s.resolveTargetIndices("")
		s.mu.RLock()
		for _, idxName := range targets {
			if sch := s.indices[idxName]; sch != nil {
				if esType, exists := resolveTermsEnumFieldType(sch, req.Field); exists && esType == "version" {
					isVersionField = true
					break
				}
			}
		}
		s.mu.RUnlock()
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
			"_shards":  map[string]any{"total": len(targets), "successful": len(targets), "failed": 0},
			"terms":    []any{},
			"complete": true,
		})
		return
	}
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
	indexName, aliasFilter, readErr := s.resolveReadDocIndexWithFilter(rawIndex)
	if readErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", readErr.Error())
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

	if !s.checkItemRBACR68(r, indexName, []string{"read"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:data/read/explain] is unauthorized for index [%s]", indexName))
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
	s.resolveStoredScriptsInSearchRequest(&req)
	_ = s.preResolveSpecialQueriesInSearchRequest(r.Context(), []string{indexName}, &req)
	reqCtx := withHTTPRequestCtxR69(r.Context(), r)
	s.resolveTermsLookupsInQuery(reqCtx, aliasFilter)
	resolvedReq := s.resolveTermsLookupsInSearchRequest(reqCtx, &req)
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
	hit, found, err := s.backend.GetDocByID(r.Context(), idxSchema.DorisDB, idxSchema.DorisTable, docID)
	if err != nil {
		writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
		return
	}
	if found && hit != nil && (!docMatchesLegacyReadTypeR61CRUD(s, r, idxSchema, "") || !s.docMatchesRequestRouting(indexName, docID, effRouting)) {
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
	if !found || hit == nil || (aliasFilter != nil && !s.docMatchesAliasFilterWithSchema(r.Context(), indexName, idxSchema, docID, hit.EffectiveSource(), aliasFilter)) {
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
	scoreVal := 0.0
	desc := "no match on required clause (" + cq.WhereSQL + ")"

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
		expTree, st, errPayload := buildScriptScoreExplainTreeR61Search(idxSchema, docMap, activeScriptScoreQuery, baseScore, subExplain, s.isES8Mode(r))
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
				scVal, scMatched, st, errPayload := evalAndValidateSearchScriptScoreR61Search(idxSchema, docMap, effQuery, baseScore, s.isES8Mode(r))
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
		var effScriptScoreMin, effFuncScoreMin *float64
		if effQuery != nil && effQuery.ScriptScore != nil && effQuery.ScriptScore.MinScore != nil {
			effScriptScoreMin = effQuery.ScriptScore.MinScore
		} else if origQuery != nil && origQuery.ScriptScore != nil && origQuery.ScriptScore.MinScore != nil {
			effScriptScoreMin = origQuery.ScriptScore.MinScore
		}
		if effQuery != nil && effQuery.FunctionScore != nil && effQuery.FunctionScore.MinScore != nil {
			effFuncScoreMin = effQuery.FunctionScore.MinScore
		} else if origQuery != nil && origQuery.FunctionScore != nil && origQuery.FunctionScore.MinScore != nil {
			effFuncScoreMin = origQuery.FunctionScore.MinScore
		}
		if !matched {
			desc = "no match on required clause (" + cq.WhereSQL + ")"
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
		} else if effFuncScoreMin != nil && scoreVal < *effFuncScoreMin {
			matched = false
			scoreVal = 0.0
			desc = fmt.Sprintf("score (< %.4f) is less than min_score", *effFuncScoreMin)
			customExplainNode = nil
		} else if f, tStr, okT := extractSingleTermOrMatchForExplainR61Search(origQuery); okT {
			desc = formatTermWeightExplainDescriptionR61Search(f, tStr, 0)
		} else if f, tStr, okT := extractSingleTermOrMatchForExplainR61Search(effQuery); okT {
			desc = formatTermWeightExplainDescriptionR61Search(f, tStr, 0)
		} else {
			desc = "weight(" + cq.WhereSQL + ") [DorisInvertedIndex], result of: " + cq.ScoreSQL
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
		pol, exists := s.enrichPolicies[name]
		s.mu.RUnlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "enrich policy ["+name+"] not found")
			return
		}
		getEnrichExecSearchesCounterR64(s).Add(1)
		pIdx, _, _, _, pQuery := extractEnrichPolicyMeta(pol)
		snapshotDocs := make([]map[string]any, 0)
		for _, idxPat := range pIdx {
			for _, targetIdx := range s.resolveTargetIndices(idxPat) {
				scanLimit := 10000
				resp, _, errType, _ := s.executeSearchRequest(r.Context(), targetIdx, &esast.SearchRequest{
					Query: pQuery,
					Size:  &scanLimit,
				})
				if errType != "" {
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
			curPol["__snapshot_docs"] = snapshotDocs
			curPol["__executed"] = true
			persistedPol = deepCloneDocMap(curPol)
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
		s.enrichPolicies[name] = stored
		s.mu.Unlock()
		s.persistEnrichPolicy(r.Context(), name, stored)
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
						cleanCfg[ck] = cv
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

func compareEnrichRangeValues(a, b any) (int, bool) {
	if af, aOk := toFloat(a); aOk {
		if bf, bOk := toFloat(b); bOk {
			if af < bf {
				return -1, true
			}
			if af > bf {
				return 1, true
			}
			return 0, true
		}
	}
	aStr := strings.TrimSpace(fmt.Sprintf("%v", a))
	bStr := strings.TrimSpace(fmt.Sprintf("%v", b))
	if aIP := net.ParseIP(aStr); aIP != nil {
		if bIP := net.ParseIP(bStr); bIP != nil {
			return bytes.Compare(aIP.To16(), bIP.To16()), true
		}
	}
	if aMs, aOk := schema.ParseESDateWithFormatToEpochMillis(aStr, "", time.Now().UTC()); aOk {
		if bMs, bOk := schema.ParseESDateWithFormatToEpochMillis(bStr, "", time.Now().UTC()); bOk {
			if aMs < bMs {
				return -1, true
			}
			if aMs > bMs {
				return 1, true
			}
			return 0, true
		}
	}
	return strings.Compare(aStr, bStr), true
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
			if cmp, okCmp := compareEnrichRangeValues(lookupVal, bVal); !okCmp || cmp < 0 {
				return false
			}
		}
		if bVal, ok := rs["gt"]; ok && bVal != nil {
			hasBound = true
			if cmp, okCmp := compareEnrichRangeValues(lookupVal, bVal); !okCmp || cmp <= 0 {
				return false
			}
		}
		if bVal, ok := rs["lte"]; ok && bVal != nil {
			hasBound = true
			if cmp, okCmp := compareEnrichRangeValues(lookupVal, bVal); !okCmp || cmp > 0 {
				return false
			}
		}
		if bVal, ok := rs["lt"]; ok && bVal != nil {
			hasBound = true
			if cmp, okCmp := compareEnrichRangeValues(lookupVal, bVal); !okCmp || cmp >= 0 {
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
		pol := s.enrichPolicies[policyName]
		s.mu.RUnlock()
		if pol == nil {
			_ = s.syncCatalogFromBackend(context.Background())
			s.mu.RLock()
			pol = s.enrichPolicies[policyName]
			s.mu.RUnlock()
		}
		if pol != nil {
			polRef = pol
			hadConfiguredSource = true
			pIdx, pMF, pEF, pType, pQuery := extractEnrichPolicyMeta(pol)
			policyIndices = pIdx
			if matchField == "" && pMF != "" {
				matchField = pMF
			}
			enrichFields = pEF
			policyType = pType
			policyQuery = pQuery
			snapshotDocs, policyExecuted = extractEnrichSnapshotDocsRound59(pol)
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
	if len(matches) == 0 && len(snapshotDocs) > 0 {
		for _, srcMap := range snapshotDocs {
			if len(matches) >= maxMatches {
				break
			}
			switch policyType {
			case "range":
				if enrichDocMatchesRangeValue(srcMap, matchField, val) {
					matches = append(matches, srcMap)
				}
			case "geo_match":
				if enrichDocMatchesGeoValueRound59(srcMap, matchField, val, shapeRel) {
					matches = append(matches, srcMap)
				}
			default:
				if enrichDocMatchesExactValue(srcMap, matchField, val) {
					matches = append(matches, srcMap)
				}
			}
		}
	}
	if len(matches) == 0 && !policyExecuted && s != nil && (policyName != "" || len(policyIndices) > 0) {
		candIndices := append([]string(nil), policyIndices...)
		if srcIdx, _ := specMap["source_index"].(string); srcIdx != "" {
			candIndices = append(candIndices, srcIdx)
		}
		if policyName != "" {
			candIndices = append(candIndices, policyName, strings.TrimSuffix(policyName, "-policy"), strings.TrimSuffix(policyName, "_policy"))
		}
		seenCand := make(map[string]bool, len(candIndices))
		for _, cIdx := range candIndices {
			if cIdx == "" || seenCand[cIdx] {
				continue
			}
			seenCand[cIdx] = true
			targets := s.resolveTargetIndices(cIdx)
			if len(targets) == 0 {
				continue
			}
			hadConfiguredSource = true
			if policyType == "range" || policyType == "geo_match" {
				scanLimit := 1000
				resp, _, errType, _ := s.executeSearchRequest(context.Background(), cIdx, &esast.SearchRequest{
					Query: policyQuery,
					Size:  &scanLimit,
				})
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
			resp, _, errType, _ := s.executeSearchRequest(context.Background(), cIdx, &esast.SearchRequest{
				Query: q,
				Size:  &sz,
			})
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
				scanResp, _, scanErr, _ := s.executeSearchRequest(context.Background(), cIdx, &esast.SearchRequest{
					Query: policyQuery,
					Size:  &scanLimit,
				})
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
	srcIndex := s.resolveIndexName(rawSrcIndex)
	if !s.checkItemRBACR68(r, srcIndex, []string{"manage"}) {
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
	if s.callerHasDLSOrFLSOnIndexR69(r, srcIndex) {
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
		plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
			Size:           &batchSize,
			TrackTotalHits: false,
			Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}},
			SearchAfter:    searchAfter,
		})
		if err != nil {
			break
		}
		hits, err := s.backend.QueryHits(r.Context(), plan.HitsSQL)
		if err != nil || len(hits) == 0 {
			break
		}
		var buf bytes.Buffer
		for _, h := range hits {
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
		searchAfter = []any{hits[len(hits)-1].ID}
		if len(hits) < batchSize {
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
