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
	"encoding/json"
	"fmt"
	"html"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/painless"
)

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

	const maxIngestGsubOutputBytes = 4 << 20
	const maxIngestGsubMatches = 100_000
	const maxIngestGsubMatchSlots = 400_000
	slotsPerMatch := 2 * (re.NumSubexp() + 1)
	maxMatches := maxIngestGsubMatches
	if slotsPerMatch > 0 && maxIngestGsubMatchSlots/slotsPerMatch < maxMatches {
		maxMatches = max(1, maxIngestGsubMatchSlots/slotsPerMatch)
	}
	// Pass an explicit match bound (derived from both match count and total index slots)
	// so memory stays strictly bounded while preserving full-string RE2 anchor semantics (^, \A, \b).
	matches := re.FindAllStringSubmatchIndex(src, maxMatches+1)
	if len(matches) == 0 {
		return src, nil
	}
	if len(matches) > maxMatches {
		return "", fmt.Errorf("illegal_argument_exception: gsub match count exceeds maximum allowed (%d)", maxMatches)
	}
	var out strings.Builder
	out.Grow(min(len(src)+16, maxIngestGsubOutputBytes))
	lastEnd := 0
	for _, loc := range matches {
		unmatchedLen := loc[0] - lastEnd
		if out.Len()+unmatchedLen > maxIngestGsubOutputBytes {
			return "", fmt.Errorf("illegal_argument_exception: gsub output exceeds maximum allowed bytes (%d)", maxIngestGsubOutputBytes)
		}
		out.WriteString(src[lastEnd:loc[0]])
		for _, tok := range tokens {
			if tok.groupIdx < 0 {
				if out.Len()+len(tok.lit) > maxIngestGsubOutputBytes {
					return "", fmt.Errorf("illegal_argument_exception: gsub output exceeds maximum allowed bytes (%d)", maxIngestGsubOutputBytes)
				}
				out.WriteString(tok.lit)
				continue
			}
			sIdx := loc[2*tok.groupIdx]
			eIdx := loc[2*tok.groupIdx+1]
			if sIdx >= 0 && eIdx >= sIdx {
				if out.Len()+(eIdx-sIdx) > maxIngestGsubOutputBytes {
					return "", fmt.Errorf("illegal_argument_exception: gsub output exceeds maximum allowed bytes (%d)", maxIngestGsubOutputBytes)
				}
				out.WriteString(src[sIdx:eIdx])
			}
		}
		lastEnd = loc[1]
	}
	if out.Len()+(len(src)-lastEnd) > maxIngestGsubOutputBytes {
		return "", fmt.Errorf("illegal_argument_exception: gsub output exceeds maximum allowed bytes (%d)", maxIngestGsubOutputBytes)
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

const maxGrokCompileCacheEntriesR97 = 256

type compiledGrokResultR97 struct {
	re            *regexp.Regexp
	groupKeyMap   map[string]string
	groupTypes    map[string]string
	groupPatNames map[string]string
}

var (
	grokCompileCacheMuR97    sync.Mutex
	grokCompileCacheMapR97   = make(map[string]compiledGrokResultR97)
	grokCompileCacheOrderR97 []string
)

func canonicalGrokCustomDefsKeyR97(customDefs map[string]any) string {
	if len(customDefs) == 0 {
		return ""
	}
	keys := make([]string, 0, len(customDefs))
	for k, v := range customDefs {
		if sv, ok := v.(string); ok && sv != "" {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		sv, _ := customDefs[k].(string)
		b.WriteString(strconv.Itoa(len(k)))
		b.WriteByte(':')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(strconv.Itoa(len(sv)))
		b.WriteByte(':')
		b.WriteString(sv)
		b.WriteByte(';')
	}
	return b.String()
}

func cloneStringMapR97(src map[string]string) map[string]string {
	if len(src) == 0 {
		return map[string]string{}
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func compileGrokRegex(pat string, customDefs map[string]any) (*regexp.Regexp, map[string]string, map[string]string, error) {
	re, groupKeyMap, groupTypes, _, err := compileGrokRegexWithMetaR65(pat, customDefs)
	return re, groupKeyMap, groupTypes, err
}

func compileGrokRegexWithMetaR65(pat string, customDefs map[string]any) (*regexp.Regexp, map[string]string, map[string]string, map[string]string, error) {
	if len(pat) > maxRegexPatternLen {
		return nil, nil, nil, nil, fmt.Errorf("illegal_argument_exception: grok pattern length [%d] exceeds maximum [%d]", len(pat), maxRegexPatternLen)
	}
	cacheKey := pat + "\x00" + canonicalGrokCustomDefsKeyR97(customDefs)
	if len(cacheKey) <= maxExpandedGrokRegexLen {
		grokCompileCacheMuR97.Lock()
		if cached, ok := grokCompileCacheMapR97[cacheKey]; ok {
			grokCompileCacheMuR97.Unlock()
			return cached.re, cloneStringMapR97(cached.groupKeyMap), cloneStringMapR97(cached.groupTypes), cloneStringMapR97(cached.groupPatNames), nil
		}
		grokCompileCacheMuR97.Unlock()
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
	if len(cacheKey) <= maxExpandedGrokRegexLen && len(expanded) <= maxExpandedGrokRegexLen {
		grokCompileCacheMuR97.Lock()
		if _, exists := grokCompileCacheMapR97[cacheKey]; !exists {
			if len(grokCompileCacheOrderR97) >= maxGrokCompileCacheEntriesR97 {
				evict := grokCompileCacheOrderR97[0]
				grokCompileCacheOrderR97[0] = ""
				grokCompileCacheOrderR97 = grokCompileCacheOrderR97[1:]
				delete(grokCompileCacheMapR97, evict)
				if cap(grokCompileCacheOrderR97) > 2*len(grokCompileCacheOrderR97) && len(grokCompileCacheOrderR97) > 0 {
					comp := make([]string, len(grokCompileCacheOrderR97))
					copy(comp, grokCompileCacheOrderR97)
					grokCompileCacheOrderR97 = comp
				}
			}
			grokCompileCacheMapR97[cacheKey] = compiledGrokResultR97{
				re:            re,
				groupKeyMap:   cloneStringMapR97(groupKeyMap),
				groupTypes:    cloneStringMapR97(groupTypes),
				groupPatNames: cloneStringMapR97(groupPatNames),
			}
			grokCompileCacheOrderR97 = append(grokCompileCacheOrderR97, cacheKey)
		}
		grokCompileCacheMuR97.Unlock()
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
	return parseNormalizedByteSizeFiniteR79(s, false, false, true, true)
}

func splitIngestKVPairs(s, fieldSplit string) ([]string, error) {
	const maxIngestKVPairs = 10_000
	var re *regexp.Regexp
	var reAnchored *regexp.Regexp
	if fieldSplit != "|" && fieldSplit != "." && fieldSplit != " " && fieldSplit != "," && fieldSplit != ";" && fieldSplit != "&" {
		var err error
		re, err = compileIngestJavaRegex(fieldSplit)
		if err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: invalid field_split [%s]: %v", fieldSplit, err)
		}
		reAnchored, err = compileIngestJavaRegex(`\A(?:` + fieldSplit + `)`)
		if err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: invalid field_split [%s]: %v", fieldSplit, err)
		}
	}
	if !strings.ContainsAny(s, `"'`) {
		if re != nil {
			parts := re.Split(s, maxIngestKVPairs+1)
			if len(parts) > maxIngestKVPairs {
				return nil, fmt.Errorf("illegal_argument_exception: kv pair count exceeds maximum allowed limit (%d)", maxIngestKVPairs)
			}
			return parts, nil
		}
		parts := strings.SplitN(s, fieldSplit, maxIngestKVPairs+1)
		if len(parts) > maxIngestKVPairs {
			return nil, fmt.Errorf("illegal_argument_exception: kv pair count exceeds maximum allowed limit (%d)", maxIngestKVPairs)
		}
		return parts, nil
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
		if reAnchored != nil {
			if loc := reAnchored.FindStringIndex(s[i:]); loc != nil && loc[0] == 0 && loc[1] > 0 {
				if len(pairs) >= maxIngestKVPairs {
					return nil, fmt.Errorf("illegal_argument_exception: kv pair count exceeds maximum allowed limit (%d)", maxIngestKVPairs)
				}
				pairs = append(pairs, cur.String())
				cur.Reset()
				i += loc[1]
				continue
			}
		} else if fieldSplit != "" && strings.HasPrefix(s[i:], fieldSplit) {
			if len(pairs) >= maxIngestKVPairs {
				return nil, fmt.Errorf("illegal_argument_exception: kv pair count exceeds maximum allowed limit (%d)", maxIngestKVPairs)
			}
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
