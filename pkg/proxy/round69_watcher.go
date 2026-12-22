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
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/painless"
)

const watcherRedactedSecretR69 = "::es_redacted::" // #nosec G101 -- Elasticsearch redaction placeholder sentinel, not a credential

func buildNestedSettingsMapR69(flat map[string]any) map[string]any {
	nested := make(map[string]any)
	for sk, sv := range flat {
		if sv == nil {
			continue
		}
		parts := strings.Split(sk, ".")
		cur := nested
		for i := 0; i < len(parts)-1; i++ {
			sub, ok := cur[parts[i]].(map[string]any)
			if !ok {
				sub = make(map[string]any)
				cur[parts[i]] = sub
			}
			cur = sub
		}
		cur[parts[len(parts)-1]] = fmt.Sprint(sv)
	}
	return nested
}

func applyWatcherSettingsUpdateR69(target map[string]any, prefix string, incoming map[string]any) {
	for k, v := range incoming {
		if prefix == "" && (k == "settings" || k == "persistent" || k == "transient") {
			if sub, ok := v.(map[string]any); ok {
				applyWatcherSettingsUpdateR69(target, "", sub)
				continue
			}
		}
		fullKey := k
		if prefix != "" {
			fullKey = prefix + "." + k
		}
		if v == nil {
			delete(target, fullKey)
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			applyWatcherSettingsUpdateR69(target, fullKey, sub)
			continue
		}
		target[fullKey] = fmt.Sprint(v)
	}
}

func validateWatcherPutBodyR69(body map[string]any) (string, string) {
	actions, _ := body["actions"].(map[string]any)
	for _, rawAct := range actions {
		actMap, _ := rawAct.(map[string]any)
		emailMap, _ := actMap["email"].(map[string]any)
		if emailMap == nil {
			continue
		}
		attachments, _ := emailMap["attachments"].(map[string]any)
		for _, rawAtt := range attachments {
			attMap, _ := rawAtt.(map[string]any)
			httpMap, _ := attMap["http"].(map[string]any)
			reqMap, _ := httpMap["request"].(map[string]any)
			if reqMap == nil {
				continue
			}
			rawURL, hasURL := reqMap["url"]
			if !hasURL {
				continue
			}
			urlStr := strings.TrimSpace(fmt.Sprint(rawURL))
			if urlStr == "" {
				return "Configured URL is empty", "illegal_argument_exception"
			}
			u, err := url.Parse(urlStr)
			if err != nil || u == nil || u.Scheme == "" || u.Host == "" {
				return "Malformed URL [" + urlStr + "]", "illegal_argument_exception"
			}
		}
	}
	return "", ""
}

func normalizeWatcherThrottlePeriodsR69(body map[string]any) {
	if tp, ok := body["throttle_period"].(string); ok && strings.TrimSpace(tp) != "" {
		if _, hasMS := body["throttle_period_in_millis"]; !hasMS {
			if ms, okMS := parsePositiveESDurationMillis(strings.TrimSpace(tp)); okMS {
				body["throttle_period_in_millis"] = ms
			}
		}
	}
	actions, _ := body["actions"].(map[string]any)
	for _, rawAct := range actions {
		actMap, ok := rawAct.(map[string]any)
		if !ok || actMap == nil {
			continue
		}
		if tp, ok := actMap["throttle_period"].(string); ok && strings.TrimSpace(tp) != "" {
			if _, hasMS := actMap["throttle_period_in_millis"]; !hasMS {
				if ms, okMS := parsePositiveESDurationMillis(strings.TrimSpace(tp)); okMS {
					actMap["throttle_period_in_millis"] = ms
				}
			}
		}
	}
}

func watchContainsIndicesOptionsR69(v any) bool {
	switch tv := v.(type) {
	case map[string]any:
		if _, exists := tv["indices_options"]; exists {
			return true
		}
		for _, val := range tv {
			if watchContainsIndicesOptionsR69(val) {
				return true
			}
		}
	case []any:
		for _, val := range tv {
			if watchContainsIndicesOptionsR69(val) {
				return true
			}
		}
	}
	return false
}

func watchContainsRedactedSecretR69(v any) bool {
	switch tv := v.(type) {
	case map[string]any:
		for k, val := range tv {
			if authMap, okA := tv["auth"].(map[string]any); okA {
				if basicMap, okB := authMap["basic"].(map[string]any); okB {
					if pw, _ := basicMap["password"].(string); pw == watcherRedactedSecretR69 {
						return true
					}
				}
			}
			if hdrMap, okH := tv["headers"].(map[string]any); okH {
				for hk, hv := range hdrMap {
					if strings.EqualFold(hk, "authorization") && hv == watcherRedactedSecretR69 {
						return true
					}
				}
			}
			_ = k
			if watchContainsRedactedSecretR69(val) {
				return true
			}
		}
	case []any:
		for _, val := range tv {
			if watchContainsRedactedSecretR69(val) {
				return true
			}
		}
	}
	return false
}

func redactWatcherSecretsR69(v any) {
	switch tv := v.(type) {
	case map[string]any:
		if authMap, okA := tv["auth"].(map[string]any); okA {
			if basicMap, okB := authMap["basic"].(map[string]any); okB {
				if _, hasPW := basicMap["password"]; hasPW {
					basicMap["password"] = watcherRedactedSecretR69
				}
			}
		}
		if hdrMap, okH := tv["headers"].(map[string]any); okH {
			for hk := range hdrMap {
				if strings.EqualFold(hk, "authorization") {
					hdrMap[hk] = watcherRedactedSecretR69
				}
			}
		}
		for _, val := range tv {
			redactWatcherSecretsR69(val)
		}
	case []any:
		for _, val := range tv {
			redactWatcherSecretsR69(val)
		}
	}
}

func watcherSecretDestinationMatchesR70(dstMap, prevMap map[string]any) bool {
	if dstMap == nil || prevMap == nil {
		return false
	}
	destKeys := []string{"scheme", "host", "port", "path", "url", "method"}
	for _, k := range destKeys {
		dv, hasD := dstMap[k]
		pv, hasP := prevMap[k]
		if !hasD && !hasP {
			continue
		}
		if hasD != hasP {
			return false
		}
		ds := strings.TrimSpace(fmt.Sprint(dv))
		ps := strings.TrimSpace(fmt.Sprint(pv))
		if k == "scheme" || k == "host" || k == "method" {
			if !strings.EqualFold(ds, ps) {
				return false
			}
		} else if ds != ps {
			return false
		}
	}
	return true
}

func restoreWatcherRedactedSecretsR69(dst, prev any) {
	switch dTyped := dst.(type) {
	case []any:
		pSlice, okP := prev.([]any)
		if !okP {
			return
		}
		for i := 0; i < len(dTyped) && i < len(pSlice); i++ {
			restoreWatcherRedactedSecretsR69(dTyped[i], pSlice[i])
		}
	case map[string]any:
		pMap, okP := prev.(map[string]any)
		if !okP || pMap == nil {
			return
		}
		destUnchanged := watcherSecretDestinationMatchesR70(dTyped, pMap)
		if destUnchanged {
			if dAuth, ok := dTyped["auth"].(map[string]any); ok {
				if pAuth, ok2 := pMap["auth"].(map[string]any); ok2 {
					if dBasic, okB := dAuth["basic"].(map[string]any); okB {
						if pBasic, okPB := pAuth["basic"].(map[string]any); okPB {
							if pw, _ := dBasic["password"].(string); pw == watcherRedactedSecretR69 {
								if origPW, has := pBasic["password"]; has {
									dBasic["password"] = origPW
								}
							}
						}
					}
				}
			}
			if dHdr, ok := dTyped["headers"].(map[string]any); ok {
				if pHdr, ok2 := pMap["headers"].(map[string]any); ok2 {
					for hk, hv := range dHdr {
						if strings.EqualFold(hk, "authorization") && hv == watcherRedactedSecretR69 {
							for phk, phv := range pHdr {
								if strings.EqualFold(phk, hk) {
									dHdr[hk] = phv
									break
								}
							}
						}
					}
				}
			}
		}
		for k, dv := range dTyped {
			if k == "auth" || k == "headers" {
				if !destUnchanged {
					continue
				}
			}
			if pv, exists := pMap[k]; exists {
				restoreWatcherRedactedSecretsR69(dv, pv)
			}
		}
	}
}

func collectWatcherInlineScriptsR69(body map[string]any) []map[string]any {
	var out []map[string]any
	addScriptHolder := func(holder any) {
		hm, _ := holder.(map[string]any)
		if hm == nil {
			return
		}
		if sm, ok := hm["script"].(map[string]any); ok && sm != nil {
			out = append(out, sm)
		} else if sStr, ok := hm["script"].(string); ok && strings.TrimSpace(sStr) != "" {
			out = append(out, map[string]any{"source": sStr, "lang": "painless"})
		}
	}
	addScriptHolder(body["condition"])
	addScriptHolder(body["transform"])
	if inMap, ok := body["input"].(map[string]any); ok {
		if chainMap, okC := inMap["chain"].(map[string]any); okC {
			if inputsArr, okA := chainMap["inputs"].([]any); okA {
				for _, item := range inputsArr {
					if im, okIM := item.(map[string]any); okIM {
						for _, subVal := range im {
							if sm, okSM := subVal.(map[string]any); okSM {
								addScriptHolder(sm["transform"])
							}
						}
					}
				}
			}
		}
	}
	if actions, ok := body["actions"].(map[string]any); ok {
		for _, rawAct := range actions {
			if am, okAM := rawAct.(map[string]any); okAM {
				addScriptHolder(am["condition"])
				addScriptHolder(am["transform"])
			}
		}
	}
	return out
}

func writeWatcherScriptCompileErrorR69(w http.ResponseWriter, src, reason string) {
	errObj := map[string]any{
		"root_cause": []any{
			map[string]any{
				"type":         "script_exception",
				"reason":       "compile error",
				"script_stack": []string{src, "^---- HERE"},
				"script":       src,
				"lang":         "painless",
			},
		},
		"type":         "script_exception",
		"reason":       "compile error",
		"script_stack": []string{src, "^---- HERE"},
		"script":       src,
		"lang":         "painless",
		"caused_by": map[string]any{
			"type":   "illegal_argument_exception",
			"reason": reason,
		},
	}
	writeJSON(w, http.StatusBadRequest, map[string]any{"error": errObj, "status": http.StatusBadRequest})
}

func (s *Server) validateWatcherScriptsAtPutR69(w http.ResponseWriter, body map[string]any) bool {
	for _, sm := range collectWatcherInlineScriptsR69(body) {
		lang, _ := sm["lang"].(string)
		lang = strings.TrimSpace(lang)
		if lang != "" && lang != "painless" {
			continue
		}
		src, _ := sm["source"].(string)
		if strings.TrimSpace(src) == "" {
			src, _ = sm["inline"].(string)
		}
		if strings.TrimSpace(src) == "" {
			continue
		}
		if err := painless.CompileValidate(src); err != nil {
			writeWatcherScriptCompileErrorR69(w, src, err.Error())
			return false
		}
		if trimmed := strings.TrimSpace(src); !strings.Contains(trimmed, "=") || strings.Contains(trimmed, "==") {
			// Check for undefined root symbol like `FOO == 1` in watch condition scripts.
			if idx := strings.Index(trimmed, "=="); idx > 0 {
				lhs := strings.TrimSpace(trimmed[:idx])
				if reUpperIdentWatcherR85.MatchString(lhs) {
					writeWatcherScriptCompileErrorR69(w, src, fmt.Sprintf("Variable [%s] is not defined.", lhs))
					return false
				}
			}
		}
	}
	return true
}

func parseWatcherISOTimeR69(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000Z",
		"2006-01-02T15:04:05",
		"2006-01-02T15:04",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func formatWatcherEventISO(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func formatWatcherCtxISO(t time.Time) string {
	u := t.UTC()
	if u.Second() == 0 && u.Nanosecond() == 0 {
		return u.Format("2006-01-02T15:04Z")
	}
	return u.Format("2006-01-02T15:04:05.000Z")
}

var (
	reMustacheTagR69       = regexp.MustCompile(`\{\{\{([\s\S]*?)\}\}\}|\{\{#url\}\}([\s\S]*?)\{\{/url\}\}|\{\{#toJson\}\}([\s\S]*?)\{\{/toJson\}\}|\{\{([^#/!^>{}][^{}]*?)\}\}`)
	reMustacheSecOpenR69   = regexp.MustCompile(`\{\{([#^])([A-Za-z0-9_.]+)\}\}`)
	reUpperIdentWatcherR85 = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
)

func replaceMustacheSectionsR69(tmpl string, fn func(kind, key, inner string) string) string {
	var b strings.Builder
	pos := 0
	for pos < len(tmpl) {
		loc := reMustacheSecOpenR69.FindStringSubmatchIndex(tmpl[pos:])
		if loc == nil {
			b.WriteString(tmpl[pos:])
			break
		}
		openStart := pos + loc[0]
		openEnd := pos + loc[1]
		kind := tmpl[pos+loc[2] : pos+loc[3]]
		key := tmpl[pos+loc[4] : pos+loc[5]]
		if key == "url" || key == "toJson" {
			b.WriteString(tmpl[pos:openEnd])
			pos = openEnd
			continue
		}
		openTagA := "{{#" + key + "}}"
		openTagB := "{{^" + key + "}}"
		closeTag := "{{/" + key + "}}"
		depth := 1
		scan := openEnd
		closeStart := -1
		for scan < len(tmpl) {
			nextClose := strings.Index(tmpl[scan:], closeTag)
			if nextClose < 0 {
				break
			}
			nextA := strings.Index(tmpl[scan:], openTagA)
			nextB := strings.Index(tmpl[scan:], openTagB)
			nextOpen := -1
			if nextA >= 0 && (nextB < 0 || nextA < nextB) {
				nextOpen = nextA
			} else if nextB >= 0 {
				nextOpen = nextB
			}
			if nextOpen >= 0 && nextOpen < nextClose {
				depth++
				scan += nextOpen + len(openTagA)
				continue
			}
			depth--
			if depth == 0 {
				closeStart = scan + nextClose
				break
			}
			scan += nextClose + len(closeTag)
		}
		if closeStart < 0 {
			b.WriteString(tmpl[pos:openEnd])
			pos = openEnd
			continue
		}
		b.WriteString(tmpl[pos:openStart])
		b.WriteString(fn(kind, key, tmpl[openEnd:closeStart]))
		pos = closeStart + len(closeTag)
	}
	return b.String()
}

func resolveMustachePathR69(scope any, path string) (any, bool) {
	path = strings.TrimSpace(path)
	if path == "" || path == "." {
		if m, ok := scope.(map[string]any); ok {
			if v, hasDot := m["."]; hasDot {
				return v, true
			}
		}
		return scope, scope != nil
	}
	cur := scope
	for _, seg := range strings.Split(path, ".") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		switch tv := cur.(type) {
		case map[string]any:
			v, ok := tv[seg]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(tv) {
				return nil, false
			}
			cur = tv[idx]
		case []map[string]any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(tv) {
				return nil, false
			}
			cur = tv[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func formatMustacheScalarR69(v any) string {
	if v == nil {
		return ""
	}
	switch tv := v.(type) {
	case string:
		return tv
	case map[string]any, []any:
		if b, err := json.Marshal(tv); err == nil {
			return string(b)
		}
	}
	return fmt.Sprint(v)
}

const (
	maxWatcherMustacheDepthR70     = 16
	maxWatcherMustacheStepsR70     = 10000
	maxWatcherMustacheOutBytesR70  = 1 << 20 // 1 MiB
	maxWatcherInProcessDepthR70    = 1
	maxWatcherInProcessRespBytes   = 16 << 20 // 16 MiB
	maxWatcherChainDepthR70        = 8
	maxWatcherChainStepsR70        = 64
	maxWatcherForeachIterationsR70 = 100
)

type mustacheBudgetR70 struct {
	depth       int
	maxDepth    int
	steps       int
	maxSteps    int
	outBytes    int
	maxOutBytes int
}

func newMustacheBudgetR70() *mustacheBudgetR70 {
	return &mustacheBudgetR70{
		maxDepth:    maxWatcherMustacheDepthR70,
		maxSteps:    maxWatcherMustacheStepsR70,
		maxOutBytes: maxWatcherMustacheOutBytesR70,
	}
}

func (b *mustacheBudgetR70) exhausted() bool {
	return b != nil && (b.depth > b.maxDepth || b.steps >= b.maxSteps || b.outBytes >= b.maxOutBytes)
}

func (b *mustacheBudgetR70) writeCapped(sb *strings.Builder, s string) bool {
	if s == "" {
		return true
	}
	if b == nil {
		sb.WriteString(s)
		return true
	}
	rem := b.maxOutBytes - b.outBytes
	if rem <= 0 {
		return false
	}
	if len(s) > rem {
		sb.WriteString(s[:rem])
		b.outBytes = b.maxOutBytes
		return false
	}
	sb.WriteString(s)
	b.outBytes += len(s)
	return true
}

func renderMustacheStringR69(tmpl string, scopes ...map[string]any) string {
	return renderMustacheStringWithBudgetR70(tmpl, newMustacheBudgetR70(), scopes...)
}

func renderMustacheStringWithBudgetR70(tmpl string, budget *mustacheBudgetR70, scopes ...map[string]any) string {
	if !strings.Contains(tmpl, "{{") || budget.exhausted() {
		if budget != nil && len(tmpl) > budget.maxOutBytes-budget.outBytes {
			rem := budget.maxOutBytes - budget.outBytes
			if rem <= 0 {
				return ""
			}
			return tmpl[:rem]
		}
		return tmpl
	}
	budget.depth++
	defer func() { budget.depth-- }()
	if budget.depth > budget.maxDepth {
		return tmpl
	}
	lookup := func(key string) (any, bool) {
		for _, sc := range scopes {
			if sc == nil {
				continue
			}
			if val, ok := resolveMustachePathR69(sc, key); ok {
				return val, true
			}
		}
		return nil, false
	}
	out := tmpl
	for iter := 0; iter < 8; iter++ {
		if budget.exhausted() {
			break
		}
		next := replaceMustacheSectionsR69(out, func(kind, key, inner string) string {
			budget.steps++
			if budget.exhausted() {
				return ""
			}
			val, ok := lookup(key)
			truthy := ok && isMustacheTruthy(val)
			if kind == "^" {
				if !truthy {
					return renderMustacheStringWithBudgetR70(inner, budget, scopes...)
				}
				return ""
			}
			if !truthy {
				return ""
			}
			if arr, okA := val.([]any); okA {
				var buf strings.Builder
				for _, el := range arr {
					budget.steps++
					if budget.exhausted() {
						break
					}
					elScope := make(map[string]any)
					if elMap, okM := el.(map[string]any); okM {
						for k, v := range elMap {
							elScope[k] = v
						}
					} else {
						elScope["."] = el
						elScope["_value"] = el
					}
					nextScopes := append([]map[string]any{elScope}, scopes...)
					rendered := renderMustacheStringWithBudgetR70(inner, budget, nextScopes...)
					if !budget.writeCapped(&buf, rendered) {
						break
					}
				}
				return buf.String()
			}
			if valMap, okM := val.(map[string]any); okM {
				nextScopes := append([]map[string]any{valMap}, scopes...)
				return renderMustacheStringWithBudgetR70(inner, budget, nextScopes...)
			}
			return renderMustacheStringWithBudgetR70(inner, budget, scopes...)
		})
		if next == out {
			break
		}
		if len(next) > budget.maxOutBytes {
			out = next[:budget.maxOutBytes]
			budget.outBytes = budget.maxOutBytes
			break
		}
		out = next
	}
	if budget.exhausted() {
		return out
	}
	out = reMustacheTagR69.ReplaceAllStringFunc(out, func(m string) string {
		budget.steps++
		if budget.exhausted() {
			return ""
		}
		sub := reMustacheTagR69.FindStringSubmatch(m)
		if len(sub) < 5 {
			return m
		}
		var rep string
		switch {
		case sub[1] != "":
			if val, ok := lookup(sub[1]); ok {
				rep = formatMustacheScalarR69(val)
			}
		case sub[2] != "":
			inner := renderMustacheStringWithBudgetR70(sub[2], budget, scopes...)
			rep = url.PathEscape(inner)
		case sub[3] != "":
			if val, ok := lookup(sub[3]); ok {
				if b, err := json.Marshal(val); err == nil {
					rep = string(b)
				} else {
					rep = "null"
				}
			} else {
				rep = "null"
			}
		case sub[4] != "":
			if val, ok := lookup(sub[4]); ok {
				rep = formatMustacheScalarR69(val)
			}
		default:
			return m
		}
		rem := budget.maxOutBytes - budget.outBytes
		if rem <= 0 {
			return ""
		}
		if len(rep) > rem {
			budget.outBytes = budget.maxOutBytes
			return rep[:rem]
		}
		budget.outBytes += len(rep)
		return rep
	})
	return out
}

func renderMustacheAnyR69(v any, scopes ...map[string]any) any {
	return renderMustacheAnyWithBudgetR70(v, newMustacheBudgetR70(), scopes...)
}

func renderMustacheAnyWithBudgetR70(v any, budget *mustacheBudgetR70, scopes ...map[string]any) any {
	switch tv := v.(type) {
	case string:
		return renderMustacheStringWithBudgetR70(tv, budget, scopes...)
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = renderMustacheAnyWithBudgetR70(val, budget, scopes...)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, val := range tv {
			out[i] = renderMustacheAnyWithBudgetR70(val, budget, scopes...)
		}
		return out
	default:
		return v
	}
}

type watcherRecursionDepthCtxKeyR70 struct{}

type boundedResponseRecorderR70 struct {
	header    http.Header
	body      bytes.Buffer
	code      int
	maxBytes  int
	truncated bool
}

func newBoundedResponseRecorderR70(maxBytes int) *boundedResponseRecorderR70 {
	return &boundedResponseRecorderR70{
		header:   make(http.Header),
		code:     http.StatusOK,
		maxBytes: maxBytes,
	}
}

func (rw *boundedResponseRecorderR70) Header() http.Header { return rw.header }

func (rw *boundedResponseRecorderR70) WriteHeader(statusCode int) {
	if statusCode > 0 {
		rw.code = statusCode
	}
}

func (rw *boundedResponseRecorderR70) Write(p []byte) (int, error) {
	rem := rw.maxBytes - rw.body.Len()
	if rem > 0 {
		n := len(p)
		if n > rem {
			n = rem
			rw.truncated = true
		}
		_, _ = rw.body.Write(p[:n])
	} else {
		rw.truncated = true
	}
	return len(p), nil
}

func isValidWatcherHTTPMethodR70(m string) bool {
	if m == "" {
		return false
	}
	for i := 0; i < len(m); i++ {
		c := m[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isRestrictedWatcherSelfPathR70(fullPath string) bool {
	pOnly := fullPath
	if idx := strings.IndexAny(pOnly, "?#"); idx >= 0 {
		pOnly = pOnly[:idx]
	}
	for range 3 {
		unesc, err := url.PathUnescape(pOnly)
		if err != nil || unesc == pOnly {
			break
		}
		pOnly = unesc
	}
	pOnly = strings.ReplaceAll(pOnly, "\\", "/")
	cleaned := strings.TrimPrefix(strings.ToLower(path.Clean("/"+pOnly)), "/")
	return cleaned == "_watcher" || strings.HasPrefix(cleaned, "_watcher/") ||
		cleaned == "_xpack/watcher" || strings.HasPrefix(cleaned, "_xpack/watcher/")
}

func (s *Server) doWatcherInProcessHTTPR69(r *http.Request, method, fullPath string, headers map[string]string, bodyBytes []byte) (int, map[string]any, []byte) {
	depth := 0
	var baseCtx context.Context
	if r != nil && r.Context() != nil {
		baseCtx = r.Context()
		if d, ok := baseCtx.Value(watcherRecursionDepthCtxKeyR70{}).(int); ok {
			depth = d
		}
	} else {
		baseCtx = context.Background()
	}
	if depth >= maxWatcherInProcessDepthR70 {
		errBody, _ := json.Marshal(map[string]any{
			"error": map[string]any{
				"type":   "illegal_argument_exception",
				"reason": "watcher in-process request recursion depth exceeded",
			},
			"status": http.StatusBadRequest,
		})
		return http.StatusBadRequest, map[string]any{"content-type": "application/json"}, errBody
	}
	normMethod := strings.ToUpper(strings.TrimSpace(method))
	if normMethod == "" {
		normMethod = http.MethodGet
	}
	if !isValidWatcherHTTPMethodR70(normMethod) {
		errBody, _ := json.Marshal(map[string]any{
			"error": map[string]any{
				"type":   "illegal_argument_exception",
				"reason": "invalid watcher HTTP method",
			},
			"status": http.StatusBadRequest,
		})
		return http.StatusBadRequest, map[string]any{"content-type": "application/json"}, errBody
	}
	normPath := strings.TrimSpace(fullPath)
	if !strings.HasPrefix(normPath, "/") {
		normPath = "/" + normPath
	}
	if isRestrictedWatcherSelfPathR70(normPath) {
		errBody, _ := json.Marshal(map[string]any{
			"error": map[string]any{
				"type":   "illegal_argument_exception",
				"reason": "watcher requests cannot target watcher management endpoints",
			},
			"status": http.StatusBadRequest,
		})
		return http.StatusBadRequest, map[string]any{"content-type": "application/json"}, errBody
	}
	ctx := context.WithValue(baseCtx, watcherRecursionDepthCtxKeyR70{}, depth+1)
	ctx = context.WithValue(ctx, securityPrincipalCtxKeyR67{}, (*securityPrincipalR67)(nil))
	ctx = context.WithValue(ctx, httpRequestCtxKeyR69{}, (*http.Request)(nil))
	if _, hasDL := ctx.Deadline(); !hasDL {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, normMethod, "http://127.0.0.1"+normPath, bytes.NewReader(bodyBytes))
	if err != nil {
		errBody, _ := json.Marshal(map[string]any{
			"error": map[string]any{
				"type":   "illegal_argument_exception",
				"reason": err.Error(),
			},
			"status": http.StatusBadRequest,
		})
		return http.StatusBadRequest, map[string]any{"content-type": "application/json"}, errBody
	}
	if r != nil {
		if authHdr := r.Header.Get("Authorization"); authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		if runAsHdr := r.Header.Get("Es-Security-Runas-User"); runAsHdr != "" {
			req.Header.Set("Es-Security-Runas-User", runAsHdr)
		}
	}
	for k, v := range headers {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "authorization", "es-security-runas-user", "x-forwarded-for", "x-real-ip", "cookie":
			continue
		}
		req.Header.Set(k, v)
	}
	if len(bodyBytes) > 0 && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := newBoundedResponseRecorderR70(maxWatcherInProcessRespBytes)
	s.Handler().ServeHTTP(rec, req)
	respHdrs := make(map[string]any, len(rec.Header()))
	for k, vals := range rec.Header() {
		if len(vals) == 1 {
			respHdrs[strings.ToLower(k)] = vals[0]
		} else if len(vals) > 1 {
			respHdrs[strings.ToLower(k)] = vals
		}
	}
	return rec.code, respHdrs, rec.body.Bytes()
}

func watcherCtxScopesR69(ctx map[string]any, extra ...map[string]any) []map[string]any {
	scopes := make([]map[string]any, 0, len(extra)+2)
	for _, e := range extra {
		if len(e) > 0 {
			scopes = append(scopes, e)
		}
	}
	if ctx != nil {
		scopes = append(scopes, map[string]any{"ctx": ctx}, ctx)
	}
	return scopes
}

func (s *Server) resolveWatcherSearchTemplateR69(reqMap map[string]any, ctx map[string]any) (any, error) {
	if tplObj, okT := reqMap["template"].(map[string]any); okT && tplObj != nil {
		var tplSrc any
		if src, hasS := tplObj["source"]; hasS && src != nil {
			tplSrc = src
		} else if inl, hasI := tplObj["inline"]; hasI && inl != nil {
			tplSrc = inl
		} else if tplID, _ := tplObj["id"].(string); strings.TrimSpace(tplID) != "" {
			s.mu.RLock()
			stored := s.scripts[strings.TrimSpace(tplID)]
			if stored != nil {
				tplSrc = deepCloneAnyR68(stored["source"])
			}
			s.mu.RUnlock()
			if tplSrc == nil {
				return nil, fmt.Errorf("stored script [%s] not found", tplID)
			}
		}
		paramsMap, _ := tplObj["params"].(map[string]any)
		rendered := renderMustacheAnyR69(tplSrc, watcherCtxScopesR69(ctx, paramsMap)...)
		if sStr, okS := rendered.(string); okS {
			var parsed any
			if err := json.Unmarshal([]byte(sStr), &parsed); err != nil {
				return nil, err
			}
			return parsed, nil
		}
		return rendered, nil
	}
	if bodyObj, hasB := reqMap["body"]; hasB && bodyObj != nil {
		rendered := renderMustacheAnyR69(bodyObj, watcherCtxScopesR69(ctx)...)
		if sStr, okS := rendered.(string); okS && strings.TrimSpace(sStr) != "" {
			var parsed any
			if err := json.Unmarshal([]byte(sStr), &parsed); err == nil {
				return parsed, nil
			}
		}
		return rendered, nil
	}
	return map[string]any{}, nil
}

func (s *Server) executeWatcherSearchReqR69(r *http.Request, reqMap map[string]any, ctx map[string]any) (map[string]any, map[string]any, error) {
	bodyVal, err := s.resolveWatcherSearchTemplateR69(reqMap, ctx)
	if err != nil {
		return nil, nil, err
	}
	bodyBytes, err := json.Marshal(bodyVal)
	if err != nil {
		return nil, nil, err
	}
	validateWatcherIndexTokenR71 := func(tok string) bool {
		if tok == "" || strings.Contains(tok, "..") || strings.ContainsAny(tok, "/\\?#%") {
			return false
		}
		return true
	}
	var idxTokens []string
	renderedIndices := renderMustacheAnyR69(reqMap["indices"], watcherCtxScopesR69(ctx)...)
	switch iv := renderedIndices.(type) {
	case string:
		if trimmed := strings.TrimSpace(iv); trimmed != "" {
			if !validateWatcherIndexTokenR71(trimmed) {
				return nil, nil, fmt.Errorf("invalid_index_name_exception: invalid watcher search index [%s]", trimmed)
			}
			idxTokens = append(idxTokens, trimmed)
		}
	case []any:
		for _, el := range iv {
			if es := strings.TrimSpace(fmt.Sprint(el)); es != "" {
				if !validateWatcherIndexTokenR71(es) {
					return nil, nil, fmt.Errorf("invalid_index_name_exception: invalid watcher search index [%s]", es)
				}
				idxTokens = append(idxTokens, es)
			}
		}
	}
	path := "/_search"
	if len(idxTokens) > 0 {
		path = "/" + strings.Join(idxTokens, ",") + "/_search"
	}
	q := url.Values{}
	if rth, has := reqMap["rest_total_hits_as_int"]; has {
		q.Set("rest_total_hits_as_int", fmt.Sprint(rth))
	}
	if st, _ := reqMap["search_type"].(string); strings.TrimSpace(st) != "" {
		q.Set("search_type", strings.TrimSpace(st))
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	code, _, respBytes := s.doWatcherInProcessHTTPR69(r, http.MethodPost, path, nil, bodyBytes)
	var respObj map[string]any
	if err := json.Unmarshal(respBytes, &respObj); err != nil {
		return nil, nil, err
	}
	renderedReq := deepCloneDocMap(reqMap)
	if renderedReq != nil {
		renderedReq["body"] = bodyVal
		if tplObj, okT := renderedReq["template"].(map[string]any); okT && tplObj != nil {
			if langStr, _ := tplObj["lang"].(string); strings.TrimSpace(langStr) == "" {
				tplObj["lang"] = "mustache"
			}
		}
	}
	if code >= 400 {
		errMsg := string(respBytes)
		if errMap, okE := respObj["error"].(map[string]any); okE {
			if rs, _ := errMap["reason"].(string); rs != "" {
				errMsg = rs
			}
		}
		errMsg = strings.ReplaceAll(errMsg, "unknown query clause [", "unknown query [")
		return nil, renderedReq, errors.New(errMsg)
	}
	return respObj, renderedReq, nil
}

func (s *Server) executeWatcherHTTPR69(r *http.Request, httpSpec map[string]any, ctx map[string]any) (map[string]any, map[string]any, error) {
	reqRaw, _ := httpSpec["request"].(map[string]any)
	if reqRaw == nil {
		return map[string]any{}, map[string]any{}, nil
	}
	reqMap := renderMustacheAnyR69(deepCloneDocMap(reqRaw), watcherCtxScopesR69(ctx)...).(map[string]any)
	method := strings.ToUpper(strings.TrimSpace(fmt.Sprint(reqMap["method"])))
	if method == "" || method == "<NIL>" {
		method = http.MethodGet
	}
	targetURL := ""
	if rawURL, _ := reqMap["url"].(string); strings.TrimSpace(rawURL) != "" {
		u, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil {
			return nil, reqMap, err
		}
		targetURL = u.EscapedPath()
		if u.RawQuery != "" {
			targetURL += "?" + u.RawQuery
		}
	} else {
		pStr, _ := reqMap["path"].(string)
		if !strings.HasPrefix(pStr, "/") {
			pStr = "/" + pStr
		}
		targetURL = pStr
	}
	if paramsMap, okP := reqMap["params"].(map[string]any); okP && len(paramsMap) > 0 {
		q := url.Values{}
		for pk, pv := range paramsMap {
			q.Set(pk, fmt.Sprint(pv))
		}
		sep := "?"
		if strings.Contains(targetURL, "?") {
			sep = "&"
		}
		targetURL += sep + q.Encode()
	}
	hdrs := make(map[string]string)
	if hMap, okH := reqMap["headers"].(map[string]any); okH {
		for hk, hv := range hMap {
			hdrs[hk] = fmt.Sprint(hv)
		}
	}
	if authMap, okA := reqMap["auth"].(map[string]any); okA {
		if basic, okB := authMap["basic"].(map[string]any); okB {
			uStr, _ := basic["username"].(string)
			pStr, _ := basic["password"].(string)
			if uStr != "" || pStr != "" {
				hdrs["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(uStr+":"+pStr))
			}
		}
	}
	var bodyBytes []byte
	if bRaw, hasB := reqMap["body"]; hasB && bRaw != nil {
		switch bv := bRaw.(type) {
		case string:
			bodyBytes = []byte(bv)
		case map[string]any:
			var srcVal any
			if src, hasSrc := bv["source"]; hasSrc && src != nil {
				srcVal = src
			} else if inl, hasInl := bv["inline"]; hasInl && inl != nil {
				srcVal = inl
			}
			if srcVal != nil {
				pScope, _ := bv["params"].(map[string]any)
				renderedSrc := renderMustacheAnyR69(srcVal, watcherCtxScopesR69(ctx, pScope)...)
				if ss, okS := renderedSrc.(string); okS {
					bodyBytes = []byte(ss)
				} else {
					bodyBytes, _ = json.Marshal(renderedSrc)
				}
			} else {
				bodyBytes, _ = json.Marshal(bv)
			}
		default:
			bodyBytes, _ = json.Marshal(bv)
		}
	}
	code, respHdrs, respBytes := s.doWatcherInProcessHTTPR69(r, method, targetURL, hdrs, bodyBytes)
	var parsedResp map[string]any
	_ = json.Unmarshal(respBytes, &parsedResp)
	if parsedResp == nil {
		parsedResp = map[string]any{}
	}
	payload := make(map[string]any)
	if extractRaw, okE := httpSpec["extract"].([]any); okE && len(extractRaw) > 0 {
		for _, ek := range extractRaw {
			ks := fmt.Sprint(ek)
			if v, exists := parsedResp[ks]; exists {
				payload[ks] = v
			}
		}
	} else {
		for k, v := range parsedResp {
			payload[k] = v
		}
	}
	payload["_status_code"] = code
	payload["_headers"] = respHdrs
	redactedReq := deepCloneDocMap(reqMap)
	redactWatcherSecretsR69(redactedReq)
	return payload, redactedReq, nil
}

func (s *Server) evalWatcherScriptR69(scriptVal any, ctx map[string]any) (any, error) {
	var src string
	var scriptParams map[string]any
	switch sv := scriptVal.(type) {
	case string:
		src = sv
	case map[string]any:
		if sStr, _ := sv["source"].(string); sStr != "" {
			src = sStr
		} else if iStr, _ := sv["inline"].(string); iStr != "" {
			src = iStr
		} else if idStr, _ := sv["id"].(string); strings.TrimSpace(idStr) != "" {
			s.mu.RLock()
			stored := s.scripts[strings.TrimSpace(idStr)]
			if stored != nil {
				src, _ = stored["source"].(string)
				if sp, okP := stored["params"].(map[string]any); okP {
					scriptParams = deepCloneDocMap(sp)
				}
			}
			s.mu.RUnlock()
			if src == "" {
				return nil, fmt.Errorf("stored script [%s] not found", idStr)
			}
		}
		if pMap, okP := sv["params"].(map[string]any); okP {
			if scriptParams == nil {
				scriptParams = make(map[string]any, len(pMap))
			}
			for k, v := range pMap {
				scriptParams[k] = v
			}
		}
	}
	if scriptParams == nil {
		scriptParams = make(map[string]any)
	}
	scriptParams = painless.StripInternalUserParams(scriptParams)
	if scriptParams == nil {
		scriptParams = make(map[string]any)
	}
	ctxCopy := deepCloneDocMap(ctx)
	scriptParams["ctx"] = ctxCopy
	res, err := painless.Eval(map[string]any{"ctx": ctxCopy}, src, scriptParams)
	if err != nil {
		return nil, err
	}
	if err := painless.ValidateAcyclicValue(ctxCopy); err != nil {
		return nil, err
	}
	sanitized, cycErr := painless.CloneValueCycleSafe(res)
	if cycErr != nil {
		return nil, cycErr
	}
	return sanitized, nil
}

func compareWatcherOpR69(val any, op string, expected any) bool {
	if val == nil || expected == nil {
		if op == "eq" {
			return val == expected
		}
		if op == "not_eq" {
			return val != expected
		}
		return false
	}
	fv, okFV := toFloat64(val)
	fe, okFE := toFloat64(expected)
	if okFV && okFE {
		switch op {
		case "eq":
			return fv == fe
		case "not_eq":
			return fv != fe
		case "gt":
			return fv > fe
		case "gte":
			return fv >= fe
		case "lt":
			return fv < fe
		case "lte":
			return fv <= fe
		}
	}
	sv := painless.FormatValueSafe(val)
	se := painless.FormatValueSafe(expected)
	switch op {
	case "eq":
		return sv == se
	case "not_eq":
		return sv != se
	case "gt":
		return sv > se
	case "gte":
		return sv >= se
	case "lt":
		return sv < se
	case "lte":
		return sv <= se
	}
	return false
}

func evalWatcherConditionSpecR69(s *Server, cond map[string]any, ctx map[string]any) (string, bool, error) {
	if len(cond) == 0 {
		return "always", true, nil
	}
	if _, ok := cond["always"]; ok {
		return "always", true, nil
	}
	if _, ok := cond["never"]; ok {
		return "never", false, nil
	}
	if cmpMap, ok := cond["compare"].(map[string]any); ok {
		for path, rawOps := range cmpMap {
			opsMap, _ := rawOps.(map[string]any)
			val, _ := resolveMustachePathR69(map[string]any{"ctx": ctx}, path)
			for op, exp := range opsMap {
				if !compareWatcherOpR69(val, op, exp) {
					return "compare", false, nil
				}
			}
		}
		return "compare", true, nil
	}
	if arrCmp, ok := cond["array_compare"].(map[string]any); ok {
		for arrPath, rawSpec := range arrCmp {
			specMap, _ := rawSpec.(map[string]any)
			arrVal, _ := resolveMustachePathR69(map[string]any{"ctx": ctx}, arrPath)
			slice, okS := arrVal.([]any)
			if !okS {
				return "array_compare", false, nil
			}
			elemPath, _ := specMap["path"].(string)
			for op, rawRule := range specMap {
				if op == "path" {
					continue
				}
				ruleMap, okR := rawRule.(map[string]any)
				if !okR {
					continue
				}
				quantifier, _ := ruleMap["quantifier"].(string)
				if quantifier == "" {
					quantifier = "some"
				}
				exp := ruleMap["value"]
				matches := 0
				for _, el := range slice {
					ev, _ := resolveMustachePathR69(el, elemPath)
					if compareWatcherOpR69(ev, op, exp) {
						matches++
					}
				}
				if quantifier == "all" && (len(slice) == 0 || matches != len(slice)) {
					return "array_compare", false, nil
				}
				if quantifier != "all" && matches == 0 {
					return "array_compare", false, nil
				}
			}
		}
		return "array_compare", true, nil
	}
	if scriptVal, ok := cond["script"]; ok {
		res, err := s.evalWatcherScriptR69(scriptVal, ctx)
		if err != nil {
			return "script", false, err
		}
		b, _ := res.(bool)
		return "script", b, nil
	}
	return "always", true, nil
}

func (s *Server) executeWatcherInputR69(r *http.Request, input map[string]any, altInput map[string]any, ctx map[string]any) (map[string]any, map[string]any, error) {
	return s.executeWatcherInputWithDepthR70(r, input, altInput, ctx, 0)
}

func (s *Server) executeWatcherInputWithDepthR70(r *http.Request, input map[string]any, altInput map[string]any, ctx map[string]any, depth int) (map[string]any, map[string]any, error) {
	if depth > maxWatcherChainDepthR70 {
		err := fmt.Errorf("watcher chain depth exceeds limit (%d)", maxWatcherChainDepthR70)
		return map[string]any{}, map[string]any{
			"type":   "chain",
			"status": "failure",
			"error":  map[string]any{"type": "illegal_argument_exception", "reason": err.Error()},
		}, err
	}
	if altInput != nil {
		payload := deepCloneDocMap(altInput)
		return payload, map[string]any{"type": "simple", "status": "success", "payload": payload}, nil
	}
	if len(input) == 0 {
		return map[string]any{}, map[string]any{"type": "none", "status": "success", "payload": map[string]any{}}, nil
	}
	if simp, ok := input["simple"].(map[string]any); ok {
		payload := deepCloneDocMap(simp)
		return payload, map[string]any{"type": "simple", "status": "success", "payload": payload}, nil
	}
	if _, ok := input["none"]; ok {
		return map[string]any{}, map[string]any{"type": "none", "status": "success", "payload": map[string]any{}}, nil
	}
	if searchSpec, ok := input["search"].(map[string]any); ok {
		reqSpec, _ := searchSpec["request"].(map[string]any)
		payload, renderedReq, err := s.executeWatcherSearchReqR69(r, reqSpec, ctx)
		if err != nil {
			return map[string]any{}, map[string]any{
				"type":   "search",
				"status": "failure",
				"error":  map[string]any{"type": "exception", "reason": err.Error()},
			}, err
		}
		return payload, map[string]any{
			"type":    "search",
			"status":  "success",
			"payload": payload,
			"search":  map[string]any{"request": renderedReq},
		}, nil
	}
	if httpSpec, ok := input["http"].(map[string]any); ok {
		payload, redReq, err := s.executeWatcherHTTPR69(r, httpSpec, ctx)
		if err != nil {
			return map[string]any{}, map[string]any{
				"type":   "http",
				"status": "failure",
				"error":  map[string]any{"type": "exception", "reason": err.Error()},
			}, err
		}
		return payload, map[string]any{
			"type":    "http",
			"status":  "success",
			"payload": payload,
			"http":    map[string]any{"request": redReq},
		}, nil
	}
	if chainSpec, ok := input["chain"].(map[string]any); ok {
		inputsArr, _ := chainSpec["inputs"].([]any)
		if len(inputsArr) > maxWatcherChainStepsR70 {
			err := fmt.Errorf("watcher chain inputs exceed max steps (%d)", maxWatcherChainStepsR70)
			return map[string]any{}, map[string]any{
				"type":   "chain",
				"status": "failure",
				"error":  map[string]any{"type": "illegal_argument_exception", "reason": err.Error()},
			}, err
		}
		combined := make(map[string]any)
		chainResults := make([]any, 0, len(inputsArr))
		stepCount := 0
		for _, item := range inputsArr {
			im, okIM := item.(map[string]any)
			if !okIM {
				continue
			}
			for key, subRaw := range im {
				stepCount++
				if stepCount > maxWatcherChainStepsR70 {
					err := fmt.Errorf("watcher chain inputs exceed max steps (%d)", maxWatcherChainStepsR70)
					return combined, map[string]any{
						"type":   "chain",
						"status": "failure",
						"error":  map[string]any{"type": "illegal_argument_exception", "reason": err.Error()},
					}, err
				}
				subMap, _ := subRaw.(map[string]any)
				ctx["payload"] = combined
				if trSpec, hasTr := subMap["transform"].(map[string]any); hasTr {
					trPayload, trRes, trErr := s.executeWatcherTransformWithDepthR70(r, trSpec, ctx, depth+1)
					if trErr != nil {
						return combined, map[string]any{"type": "chain", "status": "failure", "error": trRes["error"]}, trErr
					}
					combined[key] = trPayload
					chainResults = append(chainResults, map[string]any{key: trRes})
					continue
				}
				subPayload, subRes, subErr := s.executeWatcherInputWithDepthR70(r, subMap, nil, ctx, depth+1)
				if subErr != nil {
					return combined, map[string]any{"type": "chain", "status": "failure", "error": subRes["error"]}, subErr
				}
				combined[key] = subPayload
				chainResults = append(chainResults, map[string]any{key: subRes})
			}
		}
		return combined, map[string]any{"type": "chain", "status": "success", "payload": combined, "chain": map[string]any{"results": chainResults}}, nil
	}
	return map[string]any{}, map[string]any{"type": "simple", "status": "success", "payload": map[string]any{}}, nil
}

func (s *Server) executeWatcherTransformR69(r *http.Request, tr map[string]any, ctx map[string]any) (map[string]any, map[string]any, error) {
	return s.executeWatcherTransformWithDepthR70(r, tr, ctx, 0)
}

func (s *Server) executeWatcherTransformWithDepthR70(r *http.Request, tr map[string]any, ctx map[string]any, depth int) (map[string]any, map[string]any, error) {
	if depth > maxWatcherChainDepthR70 {
		err := fmt.Errorf("watcher transform chain depth exceeds limit (%d)", maxWatcherChainDepthR70)
		return nil, map[string]any{"type": "chain", "status": "failure", "reason": err.Error(), "error": map[string]any{"type": "illegal_argument_exception", "reason": err.Error()}}, err
	}
	if searchSpec, ok := tr["search"].(map[string]any); ok {
		reqSpec, _ := searchSpec["request"].(map[string]any)
		payload, renderedReq, err := s.executeWatcherSearchReqR69(r, reqSpec, ctx)
		if err != nil {
			errObj := map[string]any{"type": "search_phase_execution_exception", "reason": err.Error()}
			return nil, map[string]any{"type": "search", "status": "failure", "reason": err.Error(), "error": errObj}, err
		}
		return payload, map[string]any{"type": "search", "status": "success", "payload": payload, "search": map[string]any{"request": renderedReq}}, nil
	}
	if scriptVal, ok := tr["script"]; ok {
		res, err := s.evalWatcherScriptR69(scriptVal, ctx)
		if err != nil {
			errType := "script_exception"
			reason := err.Error()
			if errors.Is(err, painless.ErrSelfReferencingIterable) {
				errType = "illegal_argument_exception"
				reason = "Iterable object is self-referencing itself (watcher action payload)"
			}
			return nil, map[string]any{
				"type":   "script",
				"status": "failure",
				"reason": reason,
				"error":  map[string]any{"type": errType, "reason": reason},
			}, err
		}
		payloadMap, okM := res.(map[string]any)
		if !okM {
			payloadMap = map[string]any{"_value": res}
		}
		return payloadMap, map[string]any{"type": "script", "status": "success", "payload": payloadMap}, nil
	}
	if chainSpec, ok := tr["chain"].([]any); ok {
		if len(chainSpec) > maxWatcherChainStepsR70 {
			err := fmt.Errorf("watcher transform chain exceeds max steps (%d)", maxWatcherChainStepsR70)
			return nil, map[string]any{"type": "chain", "status": "failure", "reason": err.Error(), "error": map[string]any{"type": "illegal_argument_exception", "reason": err.Error()}}, err
		}
		curPayload, _ := ctx["payload"].(map[string]any)
		for _, stepRaw := range chainSpec {
			stepMap, _ := stepRaw.(map[string]any)
			ctx["payload"] = curPayload
			nextP, nextRes, err := s.executeWatcherTransformWithDepthR70(r, stepMap, ctx, depth+1)
			if err != nil {
				return nil, nextRes, err
			}
			curPayload = nextP
		}
		return curPayload, map[string]any{"type": "chain", "status": "success", "payload": curPayload}, nil
	}
	cur, _ := ctx["payload"].(map[string]any)
	return cur, map[string]any{"type": "simple", "status": "success", "payload": cur}, nil
}

func (s *Server) evalOrRenderWatcherTextR69(textSpec any, ctx map[string]any) (string, error) {
	switch tv := textSpec.(type) {
	case nil:
		return "", nil
	case string:
		return renderMustacheStringR69(tv, watcherCtxScopesR69(ctx)...), nil
	case map[string]any:
		lang, _ := tv["lang"].(string)
		lang = strings.TrimSpace(lang)
		src, _ := tv["source"].(string)
		if src == "" {
			src, _ = tv["inline"].(string)
		}
		paramsMap, _ := tv["params"].(map[string]any)
		mergedParams := deepCloneDocMap(paramsMap)
		if idStr, _ := tv["id"].(string); strings.TrimSpace(idStr) != "" {
			s.mu.RLock()
			stored := s.scripts[strings.TrimSpace(idStr)]
			if stored != nil {
				if lang == "" {
					lang, _ = stored["lang"].(string)
				}
				if src == "" {
					src, _ = stored["source"].(string)
				}
				if sp, okP := stored["params"].(map[string]any); okP {
					if mergedParams == nil {
						mergedParams = deepCloneDocMap(sp)
					} else {
						for k, v := range sp {
							if _, exists := mergedParams[k]; !exists {
								mergedParams[k] = v
							}
						}
					}
				}
			}
			s.mu.RUnlock()
		}
		if lang == "" || lang == "mustache" {
			return renderMustacheStringR69(src, watcherCtxScopesR69(ctx, mergedParams)...), nil
		}
		specCopy := map[string]any{"lang": lang, "source": src}
		if mergedParams != nil {
			specCopy["params"] = mergedParams
		}
		res, err := s.evalWatcherScriptR69(specCopy, ctx)
		if err != nil {
			return "", err
		}
		if res == nil {
			return "", nil
		}
		return painless.FormatValueSafe(res), nil
	default:
		return painless.FormatValueSafe(tv), nil
	}
}

func (s *Server) executeSingleWatcherActionR69(r *http.Request, actID string, actSpec map[string]any, mode string, ctx map[string]any) (string, map[string]any) {
	actRes := map[string]any{"id": actID}
	simulated := mode == "simulate" || mode == "force_simulate"
	successStatus := "success"
	if simulated {
		successStatus = "simulated"
	}

	if logSpec, ok := actSpec["logging"].(map[string]any); ok {
		actRes["type"] = "logging"
		rendered, err := s.evalOrRenderWatcherTextR69(logSpec["text"], ctx)
		if err != nil {
			actRes["status"] = "failure"
			actRes["reason"] = err.Error()
			return "failure", actRes
		}
		actRes["status"] = successStatus
		actRes["logging"] = map[string]any{"logged_text": rendered}
		return successStatus, actRes
	}

	if emailSpec, ok := actSpec["email"].(map[string]any); ok {
		actRes["type"] = "email"
		renderedEmail := renderMustacheAnyR69(emailSpec, watcherCtxScopesR69(ctx)...).(map[string]any)
		subj, err := s.evalOrRenderWatcherTextR69(renderedEmail["subject"], ctx)
		if err != nil {
			actRes["status"] = "failure"
			actRes["reason"] = err.Error()
			return "failure", actRes
		}
		msg := map[string]any{"subject": subj}
		if toVal, hasTo := renderedEmail["to"]; hasTo {
			msg["to"] = toVal
		}
		if bodyVal, hasBody := renderedEmail["body"]; hasBody {
			msg["body"] = bodyVal
		}
		actRes["status"] = successStatus
		actRes["email"] = map[string]any{"message": msg}
		return successStatus, actRes
	}

	if idxSpec, ok := actSpec["index"].(map[string]any); ok {
		actRes["type"] = "index"
		defIdx, _ := idxSpec["index"].(string)
		defDocID, _ := idxSpec["doc_id"].(string)
		payload, _ := ctx["payload"].(map[string]any)
		var docs []map[string]any
		isMulti := false
		if rawList, okL := payload["_doc"].([]any); okL {
			isMulti = true
			for _, item := range rawList {
				if dm, okM := item.(map[string]any); okM {
					docs = append(docs, deepCloneDocMap(dm))
				}
			}
		} else {
			docCopy := deepCloneDocMap(payload)
			if docCopy == nil {
				docCopy = map[string]any{}
			}
			docs = append(docs, docCopy)
		}
		if simulated {
			srcList := make([]any, 0, len(docs))
			for _, dm := range docs {
				entry := deepCloneDocMap(dm)
				if _, hasID := entry["_id"]; !hasID && defDocID != "" {
					entry["_id"] = defDocID
				}
				if _, hasIdx := entry["_index"]; !hasIdx && defIdx != "" {
					entry["_index"] = defIdx
				}
				srcList = append(srcList, entry)
			}
			actRes["status"] = "simulated"
			actRes["index"] = map[string]any{"request": map[string]any{"source": srcList}}
			return "simulated", actRes
		}
		responses := make([]any, 0, len(docs))
		for _, dm := range docs {
			tgtIdx := defIdx
			if ovIdx, okI := dm["_index"].(string); okI && ovIdx != "" {
				tgtIdx = ovIdx
			}
			delete(dm, "_index")
			tgtID := defDocID
			if ovID, okID := dm["_id"].(string); okID && ovID != "" {
				tgtID = ovID
			}
			delete(dm, "_id")
			docBytes, _ := json.Marshal(dm)
			targetPath := "/" + url.PathEscape(tgtIdx) + "/_doc"
			if tgtID != "" {
				targetPath += "/" + url.PathEscape(tgtID)
			}
			targetPath += "?refresh=true"
			code, _, respBytes := s.doWatcherInProcessHTTPR69(r, http.MethodPost, targetPath, nil, docBytes)
			var rMap map[string]any
			_ = json.Unmarshal(respBytes, &rMap)
			idOut, _ := rMap["_id"].(string)
			if idOut == "" {
				idOut = tgtID
			}
			verOut, _ := toInt64(rMap["_version"])
			if verOut == 0 {
				verOut = 1
			}
			resStr, _ := rMap["result"].(string)
			if resStr == "" {
				resStr = "created"
			}
			responses = append(responses, map[string]any{
				"id":      idOut,
				"_id":     idOut,
				"index":   tgtIdx,
				"version": verOut,
				"result":  resStr,
				"created": code == http.StatusCreated,
			})
		}
		actRes["status"] = "success"
		if isMulti {
			actRes["index"] = map[string]any{"response": responses}
		} else if len(responses) == 1 {
			actRes["index"] = map[string]any{"response": responses[0]}
		}
		return "success", actRes
	}

	if whSpec, ok := actSpec["webhook"].(map[string]any); ok {
		actRes["type"] = "webhook"
		if simulated {
			actRes["status"] = "simulated"
			return "simulated", actRes
		}
		_, redReq, err := s.executeWatcherHTTPR69(r, map[string]any{"request": whSpec}, ctx)
		if err != nil {
			actRes["status"] = "failure"
			actRes["reason"] = err.Error()
			return "failure", actRes
		}
		actRes["status"] = "success"
		actRes["webhook"] = map[string]any{"request": redReq}
		return "success", actRes
	}

	actRes["type"] = "logging"
	actRes["status"] = successStatus
	return successStatus, actRes
}

func (s *Server) executeWatcherWatchR69(w http.ResponseWriter, r *http.Request, id, nowISO string) {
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
	if id == "" && body != nil && body["watch"] == nil {
		for _, k := range []string{"trigger", "input", "condition", "actions"} {
			if body[k] != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception",
					fmt.Sprintf("please wrap watch including field [%s] inside a \"watch\" field", k))
				return
			}
		}
	}
	var watchDef, rawWatchDef, statusObj map[string]any
	if body != nil {
		if inlineW, okW := body["watch"].(map[string]any); okW {
			watchDef = deepCloneDocMap(inlineW)
			rawWatchDef = deepCloneDocMap(inlineW)
			normalizeWatcherThrottlePeriodsR69(watchDef)
			normalizeWatcherThrottlePeriodsR69(rawWatchDef)
			redactWatcherSecretsR69(watchDef)
		}
	}
	if id != "" {
		s.mu.RLock()
		entry, exists := s.watches[id]
		if exists && entry != nil {
			cloned := deepCloneDocMap(entry)
			watchDef, _ = cloned["watch"].(map[string]any)
			rawWatchDef, _ = cloned["__raw_watch"].(map[string]any)
			if rawWatchDef == nil {
				rawWatchDef = deepCloneDocMap(watchDef)
			}
			statusObj, _ = cloned["status"].(map[string]any)
		}
		s.mu.RUnlock()
		if !exists && watchDef == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("watch [%s] not found", id))
			return
		}
	} else if watchDef == nil {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
			"Validation Failed: 1: must specify either a watch id or an inline watch;")
		return
	}
	if id == "" {
		id = "_inlined_"
	}
	if statusObj == nil {
		statusObj = map[string]any{
			"state":   map[string]any{"active": true, "timestamp": nowISO},
			"actions": map[string]any{},
		}
	}
	trigTime := time.Now().UTC()
	schedTime := trigTime
	if td, okTD := body["trigger_data"].(map[string]any); okTD {
		if ttRaw, _ := td["triggered_time"].(string); ttRaw != "" {
			if parsed, okT := parseWatcherISOTimeR69(ttRaw); okT {
				trigTime = parsed
			}
		}
		if stRaw, _ := td["scheduled_time"].(string); stRaw != "" {
			if parsed, okT := parseWatcherISOTimeR69(stRaw); okT {
				schedTime = parsed
			}
		}
	}
	trigISO := formatWatcherEventISO(trigTime)
	schedISO := formatWatcherEventISO(schedTime)
	recordID := id + "_0-" + trigISO

	ignoreCond, _ := body["ignore_condition"].(bool)
	recordExec, _ := body["record_execution"].(bool)
	actionModes := make(map[string]string)
	if amMap, okAM := body["action_modes"].(map[string]any); okAM {
		for k, v := range amMap {
			actionModes[k] = strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
		}
	}
	var altInput map[string]any
	if ai, okAI := body["alternative_input"].(map[string]any); okAI {
		altInput = ai
	}

	startTime := time.Now()
	metadata, _ := watchDef["metadata"].(map[string]any)
	if metadata == nil {
		metadata = map[string]any{}
	}
	ctx := map[string]any{
		"watch_id":       id,
		"id":             recordID,
		"execution_time": trigISO,
		"trigger": map[string]any{
			"triggered_time": formatWatcherCtxISO(trigTime),
			"scheduled_time": formatWatcherCtxISO(schedTime),
		},
		"metadata": metadata,
		"payload":  map[string]any{},
		"vars":     map[string]any{},
	}

	rawInput, _ := rawWatchDef["input"].(map[string]any)
	payload, inputRes, inputErr := s.executeWatcherInputR69(r, rawInput, altInput, ctx)
	ctx["payload"] = payload

	var condType string
	var condMet bool
	var condErr error
	if ignoreCond {
		condType = "always"
		condMet = true
	} else {
		rawCond, _ := watchDef["condition"].(map[string]any)
		condType, condMet, condErr = evalWatcherConditionSpecR69(s, rawCond, ctx)
	}
	condRes := map[string]any{"type": condType, "status": "success", "met": condMet}
	if condErr != nil {
		condRes["status"] = "failure"
		condRes["error"] = map[string]any{"type": "script_exception", "reason": condErr.Error()}
	}

	resultObj := map[string]any{
		"execution_time": trigISO,
		"input":          inputRes,
		"condition":      condRes,
		"actions":        []any{},
	}

	execState := "executed"
	actionsStatus, _ := statusObj["actions"].(map[string]any)
	if actionsStatus == nil {
		actionsStatus = make(map[string]any)
		statusObj["actions"] = actionsStatus
	}

	if !condMet || inputErr != nil || condErr != nil {
		execState = "execution_not_needed"
		for actID := range actionsStatus {
			if am, ok := actionsStatus[actID].(map[string]any); ok {
				am["ack"] = map[string]any{"timestamp": trigISO, "state": "awaits_successful_execution"}
			}
		}
	} else {
		if rawTr, okTr := rawWatchDef["transform"].(map[string]any); okTr && rawTr != nil {
			trPayload, trRes, trErr := s.executeWatcherTransformR69(r, rawTr, ctx)
			resultObj["transform"] = trRes
			if trErr == nil && trPayload != nil {
				ctx["payload"] = trPayload
			}
		}

		watchThrottleMS, _ := toInt64(watchDef["throttle_period_in_millis"])
		watchPrevExec, _ := statusObj["last_execution_timestamp"].(string)
		actionsDef, _ := rawWatchDef["actions"].(map[string]any)
		if actionsDef == nil {
			actionsDef, _ = watchDef["actions"].(map[string]any)
		}
		actIDs := make([]string, 0, len(actionsDef))
		for actID := range actionsDef {
			actIDs = append(actIDs, actID)
		}
		sort.Strings(actIDs)

		actionResults := make([]any, 0, len(actIDs))
		throttledCount := 0
		for _, actID := range actIDs {
			actSpec, _ := actionsDef[actID].(map[string]any)
			mode := actionModes[actID]
			if mode == "" {
				mode = actionModes["_all"]
			}
			if mode == "" {
				mode = "execute"
			}
			if mode == "skip" {
				actionResults = append(actionResults, map[string]any{"id": actID, "status": "skipped"})
				continue
			}
			isForced := mode == "force_execute" || mode == "force_simulate"
			actThrottleMS, _ := toInt64(actSpec["throttle_period_in_millis"])
			isThrottled := false
			if !isForced {
				if watchThrottleMS > 0 && watchPrevExec != "" {
					if pt, ok := parseWatcherISOTimeR69(watchPrevExec); ok && trigTime.Sub(pt).Milliseconds() < watchThrottleMS {
						isThrottled = true
					}
				}
				if actThrottleMS > 0 {
					if stEntry, okSE := actionsStatus[actID].(map[string]any); okSE {
						if le, okLE := stEntry["last_execution"].(map[string]any); okLE {
							if tsStr, _ := le["timestamp"].(string); tsStr != "" {
								if pt, ok := parseWatcherISOTimeR69(tsStr); ok && trigTime.Sub(pt).Milliseconds() < actThrottleMS {
									isThrottled = true
								}
							}
						}
					}
				}
			}
			if isThrottled {
				throttledCount++
				actionResults = append(actionResults, map[string]any{"id": actID, "status": "throttled"})
				continue
			}

			actCtx := deepCloneDocMap(ctx)
			if actCond, okAC := actSpec["condition"].(map[string]any); okAC && len(actCond) > 0 {
				_, actMet, _ := evalWatcherConditionSpecR69(s, actCond, actCtx)
				if !actMet {
					actionResults = append(actionResults, map[string]any{"id": actID, "status": "skipped"})
					if stEntry, okSE := actionsStatus[actID].(map[string]any); okSE {
						stEntry["ack"] = map[string]any{"timestamp": trigISO, "state": "awaits_successful_execution"}
					}
					continue
				}
			}
			var preActTrRes map[string]any
			if actTr, okAT := actSpec["transform"].(map[string]any); okAT && len(actTr) > 0 {
				actTrPayload, actTrRes, actTrErr := s.executeWatcherTransformR69(r, actTr, actCtx)
				preActTrRes = actTrRes
				if actTrErr != nil {
					actionResults = append(actionResults, map[string]any{"id": actID, "status": "failure", "transform": actTrRes})
					continue
				}
				if actTrPayload != nil {
					actCtx["payload"] = actTrPayload
				}
			}

			if fePath, _ := actSpec["foreach"].(string); strings.TrimSpace(fePath) != "" {
				feArrVal, _ := resolveMustachePathR69(map[string]any{"ctx": actCtx}, strings.TrimSpace(fePath))
				feSlice, _ := feArrVal.([]any)
				if len(feSlice) > maxWatcherForeachIterationsR70 {
					feOut := map[string]any{
						"id":     actID,
						"status": "failure",
						"reason": fmt.Sprintf("foreach array size [%d] exceeds max_foreach_iterations [%d]", len(feSlice), maxWatcherForeachIterationsR70),
					}
					actionResults = append(actionResults, feOut)
					continue
				}
				feResults := make([]any, 0, len(feSlice))
				for _, item := range feSlice {
					itemCtx := deepCloneDocMap(actCtx)
					if itemMap, okM := item.(map[string]any); okM {
						itemCtx["payload"] = itemMap
					} else {
						itemCtx["payload"] = map[string]any{"_value": item}
					}
					_, subRes := s.executeSingleWatcherActionR69(r, actID, actSpec, mode, itemCtx)
					feResults = append(feResults, subRes)
				}
				feOut := map[string]any{"id": actID, "status": "success", "foreach": feResults}
				if mode == "simulate" || mode == "force_simulate" {
					feOut["status"] = "simulated"
				}
				actionResults = append(actionResults, feOut)
			} else {
				stStr, singleRes := s.executeSingleWatcherActionR69(r, actID, actSpec, mode, actCtx)
				if preActTrRes != nil {
					singleRes["transform"] = preActTrRes
				}
				actionResults = append(actionResults, singleRes)
				if stStr == "success" {
					actEntry, okAE := actionsStatus[actID].(map[string]any)
					if !okAE || actEntry == nil {
						actEntry = make(map[string]any)
						actionsStatus[actID] = actEntry
					}
					actEntry["ack"] = map[string]any{"timestamp": trigISO, "state": "ackable"}
					actEntry["last_execution"] = map[string]any{"timestamp": trigISO, "successful": true}
				}
			}
			if _, hasAE := actionsStatus[actID]; !hasAE {
				actionsStatus[actID] = map[string]any{"ack": map[string]any{"timestamp": trigISO, "state": "ackable"}}
			}
		}
		if len(actIDs) > 0 && throttledCount == len(actIDs) {
			execState = "throttled"
		} else {
			statusObj["last_execution_timestamp"] = trigISO
		}
		resultObj["actions"] = actionResults
	}

	durMS := time.Since(startTime).Milliseconds()
	if durMS <= 0 {
		durMS = 1
	}
	resultObj["execution_duration"] = durMS
	statusObj["execution_state"] = execState

	if recordExec && id != "_inlined_" {
		s.mu.Lock()
		if stored, exists := s.watches[id]; exists && stored != nil {
			stored["status"] = deepCloneDocMap(statusObj)
		}
		s.mu.Unlock()
	}

	redactWatcherSecretsR69(resultObj)
	redactedIn := deepCloneDocMap(watchDef)["input"]
	writeJSON(w, http.StatusOK, map[string]any{
		"_id": recordID,
		"watch_record": map[string]any{
			"watch_id": id,
			"user":     "elastic",
			"node":     "doris-fe-1",
			"state":    execState,
			"status":   statusObj,
			"trigger_event": map[string]any{
				"type":           "manual",
				"triggered_time": trigISO,
				"manual": map[string]any{
					"schedule": map[string]any{"scheduled_time": schedISO},
				},
			},
			"input":     redactedIn,
			"condition": watchDef["condition"],
			"result":    resultObj,
			"messages":  []any{},
		},
	})
}
